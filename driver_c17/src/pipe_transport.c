/*
 * Touch ID Enabler for Windows Boot Camp (t1-touchid-bootcamp-bridge)
 * Phase 4: Win32 Named Pipe Transport Implementation (driver_c17/src/pipe_transport.c)
 *
 * Compiler Standard : ISO/IEC 9899:2017 (/std:c17 /W4 /WX)
 * Target Platform   : Windows 10/11 x64 (WbioSrvc / User-Mode WBDI Driver)
 *
 * Wire Transport & Security Guarantees:
 *   1. Serializes all Named Pipe request/response pairs under `io_lock` so concurrent
 *      WbioSrvc sensor and engine threads cannot interleave byte-stream frames.
 *   2. Validates every incoming 24-byte header prefix via Rust `t1_parse_header_prefix`
 *      before allocating/reading `payload_len` bytes, then verifies IEEE 802.3 CRC-32
 *      via `t1_validate_frame`.
 *   3. Scrubs stack-allocated wire buffers carrying cryptographic digests or tokens
 *      via `t1_scrub_buffer` (Rust `zeroize`) prior to stack frame exit.
 */

#include "pipe_transport.h"

#include <string.h>

/* --------------------------------------------------------------------------
 * Internal Validation & Locking Helpers
 * -------------------------------------------------------------------------- */

static BOOL ValidateTransportHandle(const T1_PIPE_TRANSPORT *pTransport)
{
    if (pTransport == NULL) {
        return FALSE;
    }
    if (pTransport->magic != T1_PIPE_TRANSPORT_MAGIC) {
        return FALSE;
    }
    if (pTransport->struct_size != (uint32_t)sizeof(T1_PIPE_TRANSPORT)) {
        return FALSE;
    }
    if (pTransport->lock_initialized == 0u) {
        return FALSE;
    }
    return TRUE;
}

static BOOL IsRetryablePipeWin32Error(DWORD err)
{
    return (err == ERROR_BROKEN_PIPE ||
            err == ERROR_PIPE_NOT_CONNECTED ||
            err == ERROR_NO_DATA)
               ? TRUE
               : FALSE;
}

static VOID DisconnectLocked(T1_PIPE_TRANSPORT *pTransport)
{
    if (pTransport->h_pipe != INVALID_HANDLE_VALUE && pTransport->h_pipe != NULL) {
        (VOID)CloseHandle(pTransport->h_pipe);
        pTransport->h_pipe = INVALID_HANDLE_VALUE;
    }
    pTransport->is_connected = 0u;
}

static HRESULT ConnectLocked(T1_PIPE_TRANSPORT *pTransport)
{
    if (pTransport->is_connected != 0u &&
        pTransport->h_pipe != INVALID_HANDLE_VALUE &&
        pTransport->h_pipe != NULL) {
        return S_OK;
    }

    DisconnectLocked(pTransport);

    ULONGLONG deadline = GetTickCount64() + (ULONGLONG)pTransport->connect_timeout_ms;

    for (;;) {
        HANDLE hPipe = CreateFileW(
            pTransport->pipe_name,
            GENERIC_READ | GENERIC_WRITE,
            0u,
            NULL,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            NULL);

        if (hPipe != INVALID_HANDLE_VALUE) {
            DWORD pipeMode = PIPE_READMODE_BYTE;
            if (!SetNamedPipeHandleState(hPipe, &pipeMode, NULL, NULL)) {
                DWORD stateErr = GetLastError();
                (VOID)CloseHandle(hPipe);
                return HRESULT_FROM_WIN32(stateErr);
            }

            pTransport->h_pipe       = hPipe;
            pTransport->is_connected = 1u;
            return S_OK;
        }

        DWORD err = GetLastError();
        if (err == ERROR_PIPE_BUSY) {
            DWORD remainingMs = 0u;
            ULONGLONG now = GetTickCount64();
            if (now < deadline) {
                ULONGLONG diff = deadline - now;
                remainingMs = (diff > 250ULL) ? 250u : (DWORD)diff;
            }
            if (remainingMs > 0u && !WaitNamedPipeW(pTransport->pipe_name, remainingMs)) {
                DWORD waitErr = GetLastError();
                if (waitErr != ERROR_SEM_TIMEOUT && waitErr != ERROR_FILE_NOT_FOUND) {
                    return HRESULT_FROM_WIN32(waitErr);
                }
            }
        } else if (err != ERROR_FILE_NOT_FOUND) {
            return HRESULT_FROM_WIN32(err);
        }

        if (GetTickCount64() >= deadline) {
            return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
        }

        Sleep(T1_PIPE_RETRY_INTERVAL_MS);
    }
}

static HRESULT WriteAllLocked(
    T1_PIPE_TRANSPORT *pTransport,
    const uint8_t     *buf,
    size_t             len,
    BOOL              *pOutRetryable)
{
    if (pOutRetryable != NULL) {
        *pOutRetryable = FALSE;
    }

    if (len == 0u) {
        return S_OK;
    }
    if (buf == NULL) {
        return E_POINTER;
    }
    if (pTransport->h_pipe == INVALID_HANDLE_VALUE || pTransport->h_pipe == NULL) {
        if (pOutRetryable != NULL) {
            *pOutRetryable = TRUE;
        }
        return HRESULT_FROM_WIN32(ERROR_PIPE_NOT_CONNECTED);
    }

    size_t sent = 0u;
    while (sent < len) {
        size_t remaining = len - sent;
        DWORD chunk = (remaining > 0xFFFFu) ? 0xFFFFu : (DWORD)remaining;
        DWORD written = 0u;

        if (!WriteFile(pTransport->h_pipe, buf + sent, chunk, &written, NULL)) {
            DWORD err = GetLastError();
            if (pOutRetryable != NULL) {
                *pOutRetryable = IsRetryablePipeWin32Error(err);
            }
            return HRESULT_FROM_WIN32(err);
        }

        if (written == 0u) {
            if (pOutRetryable != NULL) {
                *pOutRetryable = TRUE;
            }
            return HRESULT_FROM_WIN32(ERROR_BROKEN_PIPE);
        }

        sent += (size_t)written;
        pTransport->bytes_tx += (ULONGLONG)written;
    }

    if (!FlushFileBuffers(pTransport->h_pipe)) {
        DWORD flushErr = GetLastError();
        if (pOutRetryable != NULL) {
            *pOutRetryable = IsRetryablePipeWin32Error(flushErr);
        }
        return HRESULT_FROM_WIN32(flushErr);
    }

    return S_OK;
}

static HRESULT ReadExactLocked(
    T1_PIPE_TRANSPORT *pTransport,
    uint8_t           *buf,
    size_t             len,
    BOOL              *pOutRetryable)
{
    if (pOutRetryable != NULL) {
        *pOutRetryable = FALSE;
    }

    if (len == 0u) {
        return S_OK;
    }
    if (buf == NULL) {
        return E_POINTER;
    }
    if (pTransport->h_pipe == INVALID_HANDLE_VALUE || pTransport->h_pipe == NULL) {
        if (pOutRetryable != NULL) {
            *pOutRetryable = TRUE;
        }
        return HRESULT_FROM_WIN32(ERROR_PIPE_NOT_CONNECTED);
    }

    size_t received = 0u;
    while (received < len) {
        size_t remaining = len - received;
        DWORD chunk = (remaining > 0xFFFFu) ? 0xFFFFu : (DWORD)remaining;
        DWORD bytesRead = 0u;

        if (!ReadFile(pTransport->h_pipe, buf + received, chunk, &bytesRead, NULL)) {
            DWORD err = GetLastError();
            if (pOutRetryable != NULL) {
                *pOutRetryable = IsRetryablePipeWin32Error(err);
            }
            return HRESULT_FROM_WIN32(err);
        }

        if (bytesRead == 0u) {
            if (pOutRetryable != NULL) {
                *pOutRetryable = TRUE;
            }
            return HRESULT_FROM_WIN32(ERROR_BROKEN_PIPE);
        }

        received += (size_t)bytesRead;
        pTransport->bytes_rx += (ULONGLONG)bytesRead;
    }

    return S_OK;
}

static HRESULT TransactOnceLocked(
    T1_PIPE_TRANSPORT *pTransport,
    const uint8_t     *tx_buf,
    size_t             tx_len,
    uint8_t           *rx_buf,
    size_t             rx_cap,
    T1PacketHeader    *pOutHeader,
    size_t            *pOutPayloadOffset,
    size_t            *pOutPayloadLen,
    BOOL              *pOutRetryable)
{
    if (pOutRetryable != NULL) {
        *pOutRetryable = FALSE;
    }

    HRESULT hr = ConnectLocked(pTransport);
    if (FAILED(hr)) {
        return hr;
    }

    hr = WriteAllLocked(pTransport, tx_buf, tx_len, pOutRetryable);
    if (FAILED(hr)) {
        return hr;
    }

    hr = ReadExactLocked(pTransport, rx_buf, T1_HEADER_SIZE, pOutRetryable);
    if (FAILED(hr)) {
        return hr;
    }

    T1PacketHeader prefixHdr;
    memset(&prefixHdr, 0, sizeof(prefixHdr));
    uint32_t rustRc = t1_parse_header_prefix(rx_buf, T1_HEADER_SIZE, &prefixHdr);
    if (rustRc != T1_STATUS_SUCCESS) {
        HRESULT mapHr = T1MapBridgeStatusToHresult(rustRc);
        T1DriverRecordProtocolError(mapHr);
        return mapHr;
    }

    size_t totalFrameLen = (size_t)T1_HEADER_SIZE + (size_t)prefixHdr.payload_len;
    if (totalFrameLen > rx_cap) {
        T1DriverRecordProtocolError(HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));
        return HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);
    }

    if (prefixHdr.payload_len > 0u) {
        hr = ReadExactLocked(
            pTransport,
            rx_buf + T1_HEADER_SIZE,
            (size_t)prefixHdr.payload_len,
            pOutRetryable);
        if (FAILED(hr)) {
            return hr;
        }
    }

    rustRc = t1_validate_frame(
        rx_buf,
        totalFrameLen,
        pOutHeader,
        pOutPayloadOffset,
        pOutPayloadLen);
    if (rustRc != T1_STATUS_SUCCESS) {
        HRESULT mapHr = T1MapBridgeStatusToHresult(rustRc);
        T1DriverRecordProtocolError(mapHr);
        return mapHr;
    }

    return S_OK;
}

/* --------------------------------------------------------------------------
 * Transport Lifecycle & Connection Management
 * -------------------------------------------------------------------------- */

HRESULT T1PipeTransportCreate(
    const wchar_t      *pipe_name,
    uint32_t            connect_timeout_ms,
    uint32_t            io_timeout_ms,
    T1_PIPE_TRANSPORT **ppOutTransport)
{
    if (ppOutTransport == NULL) {
        return E_POINTER;
    }
    *ppOutTransport = NULL;

    const wchar_t *effectivePipe = (pipe_name != NULL && pipe_name[0] != L'\0')
                                       ? pipe_name
                                       : T1_DRIVER_DEFAULT_PIPE_W;

    size_t pipeLen = wcsnlen(effectivePipe, T1_MAX_PIPE_NAME_CHARS);
    if (pipeLen == 0u || pipeLen >= T1_MAX_PIPE_NAME_CHARS) {
        return E_INVALIDARG;
    }

    T1_PIPE_TRANSPORT *pTp = (T1_PIPE_TRANSPORT *)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        sizeof(T1_PIPE_TRANSPORT));
    if (pTp == NULL) {
        return E_OUTOFMEMORY;
    }

    pTp->magic              = T1_PIPE_TRANSPORT_MAGIC;
    pTp->struct_size        = (uint32_t)sizeof(T1_PIPE_TRANSPORT);
    pTp->h_pipe             = INVALID_HANDLE_VALUE;
    pTp->connect_timeout_ms = (connect_timeout_ms > 0u)
                                  ? connect_timeout_ms
                                  : T1_DEFAULT_CONNECT_TIMEOUT_MS;
    pTp->io_timeout_ms      = (io_timeout_ms > 0u)
                                  ? io_timeout_ms
                                  : T1_DEFAULT_IO_TIMEOUT_MS;
    pTp->is_connected       = 0u;
    pTp->bytes_tx           = 0ULL;
    pTp->bytes_rx           = 0ULL;

    errno_t copyErr = wcsncpy_s(
        pTp->pipe_name,
        T1_MAX_PIPE_NAME_CHARS,
        effectivePipe,
        _TRUNCATE);
    if (copyErr != 0) {
        (VOID)HeapFree(GetProcessHeap(), 0u, pTp);
        return E_INVALIDARG;
    }

    InitializeCriticalSection(&pTp->io_lock);
    pTp->lock_initialized = 1u;

    *ppOutTransport = pTp;
    return S_OK;
}

VOID T1PipeTransportDestroy(T1_PIPE_TRANSPORT *pTransport)
{
    if (pTransport == NULL) {
        return;
    }

    if (pTransport->lock_initialized != 0u) {
        EnterCriticalSection(&pTransport->io_lock);
        DisconnectLocked(pTransport);
        LeaveCriticalSection(&pTransport->io_lock);

        DeleteCriticalSection(&pTransport->io_lock);
        pTransport->lock_initialized = 0u;
    } else {
        DisconnectLocked(pTransport);
    }

    (VOID)t1_scrub_buffer((uint8_t *)pTransport, sizeof(*pTransport));
    (VOID)HeapFree(GetProcessHeap(), 0u, pTransport);
}

HRESULT T1PipeTransportConnect(T1_PIPE_TRANSPORT *pTransport)
{
    if (!ValidateTransportHandle(pTransport)) {
        return E_INVALIDARG;
    }

    EnterCriticalSection(&pTransport->io_lock);
    HRESULT hr = ConnectLocked(pTransport);
    LeaveCriticalSection(&pTransport->io_lock);
    return hr;
}

VOID T1PipeTransportDisconnect(T1_PIPE_TRANSPORT *pTransport)
{
    if (!ValidateTransportHandle(pTransport)) {
        return;
    }

    EnterCriticalSection(&pTransport->io_lock);
    DisconnectLocked(pTransport);
    LeaveCriticalSection(&pTransport->io_lock);
}

BOOL T1PipeTransportIsConnected(const T1_PIPE_TRANSPORT *pTransport)
{
    if (!ValidateTransportHandle(pTransport)) {
        return FALSE;
    }
    return (pTransport->is_connected != 0u &&
            pTransport->h_pipe != INVALID_HANDLE_VALUE &&
            pTransport->h_pipe != NULL)
               ? TRUE
               : FALSE;
}

/* --------------------------------------------------------------------------
 * Low-Level Framed Wire Transaction (Thread-Safe + Single Broken-Pipe Retry)
 * -------------------------------------------------------------------------- */

HRESULT T1PipeTransportTransactRaw(
    T1_PIPE_TRANSPORT *pTransport,
    const uint8_t     *tx_buf,
    size_t             tx_len,
    uint8_t           *rx_buf,
    size_t             rx_cap,
    T1PacketHeader    *pOutHeader,
    size_t            *pOutPayloadOffset,
    size_t            *pOutPayloadLen)
{
    if (!ValidateTransportHandle(pTransport)) {
        return E_INVALIDARG;
    }
    if (tx_buf == NULL || rx_buf == NULL ||
        pOutHeader == NULL || pOutPayloadOffset == NULL || pOutPayloadLen == NULL) {
        return E_POINTER;
    }
    if (tx_len < T1_HEADER_SIZE || tx_len > T1_MAX_FRAME_SIZE || rx_cap < T1_MAX_FRAME_SIZE) {
        return E_INVALIDARG;
    }

    EnterCriticalSection(&pTransport->io_lock);

    BOOL retryable = FALSE;
    HRESULT hr = TransactOnceLocked(
        pTransport,
        tx_buf,
        tx_len,
        rx_buf,
        rx_cap,
        pOutHeader,
        pOutPayloadOffset,
        pOutPayloadLen,
        &retryable);

    if (FAILED(hr) && retryable) {
        DisconnectLocked(pTransport);
        BOOL secondRetry = FALSE;
        hr = TransactOnceLocked(
            pTransport,
            tx_buf,
            tx_len,
            rx_buf,
            rx_cap,
            pOutHeader,
            pOutPayloadOffset,
            pOutPayloadLen,
            &secondRetry);
        if (FAILED(hr)) {
            DisconnectLocked(pTransport);
        }
    } else if (FAILED(hr)) {
        DisconnectLocked(pTransport);
    }

    LeaveCriticalSection(&pTransport->io_lock);
    return hr;
}

/* --------------------------------------------------------------------------
 * Typed T1BI v1.0 Command Helpers
 * -------------------------------------------------------------------------- */

HRESULT T1PipeTransportPing(
    T1_PIPE_TRANSPORT *pTransport,
    uint32_t           seq_id,
    uint64_t           client_timestamp_ms,
    T1PongResponse    *pOutPong)
{
    if (!ValidateTransportHandle(pTransport) || pOutPong == NULL) {
        return (pOutPong == NULL) ? E_POINTER : E_INVALIDARG;
    }

    uint8_t txBuf[T1_MAX_FRAME_SIZE];
    uint8_t rxBuf[T1_MAX_FRAME_SIZE];
    memset(txBuf, 0, sizeof(txBuf));
    memset(rxBuf, 0, sizeof(rxBuf));

    HRESULT hr = E_FAIL;
    size_t txLen = 0u;
    uint32_t rustRc = t1_encode_ping_request(
        seq_id,
        client_timestamp_ms,
        txBuf,
        sizeof(txBuf),
        &txLen);
    if (rustRc != T1_STATUS_SUCCESS) {
        hr = T1MapBridgeStatusToHresult(rustRc);
        goto cleanup;
    }

    T1PacketHeader hdr;
    size_t payloadOff = 0u;
    size_t payloadLen = 0u;
    memset(&hdr, 0, sizeof(hdr));

    hr = T1PipeTransportTransactRaw(
        pTransport,
        txBuf,
        txLen,
        rxBuf,
        sizeof(rxBuf),
        &hdr,
        &payloadOff,
        &payloadLen);
    if (FAILED(hr)) {
        goto cleanup;
    }

    if (hdr.msg_type != T1_RSP_PONG || hdr.status != T1_STATUS_SUCCESS) {
        hr = (hdr.status != T1_STATUS_SUCCESS)
                 ? T1MapBridgeStatusToHresult(hdr.status)
                 : E_UNEXPECTED;
        T1DriverRecordProtocolError(hr);
        goto cleanup;
    }

    rustRc = t1_decode_pong_response(rxBuf + payloadOff, payloadLen, pOutPong);
    if (rustRc != T1_STATUS_SUCCESS) {
        hr = T1MapBridgeStatusToHresult(rustRc);
        T1DriverRecordProtocolError(hr);
        goto cleanup;
    }

    hr = S_OK;

cleanup:
    (VOID)t1_scrub_buffer(txBuf, sizeof(txBuf));
    (VOID)t1_scrub_buffer(rxBuf, sizeof(rxBuf));
    return hr;
}

HRESULT T1PipeTransportGetDeviceInfo(
    T1_PIPE_TRANSPORT *pTransport,
    uint32_t           seq_id,
    T1DeviceInfo      *pOutInfo)
{
    if (!ValidateTransportHandle(pTransport) || pOutInfo == NULL) {
        return (pOutInfo == NULL) ? E_POINTER : E_INVALIDARG;
    }

    uint8_t txBuf[T1_MAX_FRAME_SIZE];
    uint8_t rxBuf[T1_MAX_FRAME_SIZE];
    memset(txBuf, 0, sizeof(txBuf));
    memset(rxBuf, 0, sizeof(rxBuf));

    HRESULT hr = E_FAIL;
    size_t txLen = 0u;
    uint32_t rustRc = t1_encode_simple_command(
        T1_CMD_GET_DEVICE_INFO,
        seq_id,
        txBuf,
        sizeof(txBuf),
        &txLen);
    if (rustRc != T1_STATUS_SUCCESS) {
        hr = T1MapBridgeStatusToHresult(rustRc);
        goto cleanup;
    }

    T1PacketHeader hdr;
    size_t payloadOff = 0u;
    size_t payloadLen = 0u;
    memset(&hdr, 0, sizeof(hdr));

    hr = T1PipeTransportTransactRaw(
        pTransport,
        txBuf,
        txLen,
        rxBuf,
        sizeof(rxBuf),
        &hdr,
        &payloadOff,
        &payloadLen);
    if (FAILED(hr)) {
        goto cleanup;
    }

    if (hdr.msg_type != T1_RSP_DEVICE_INFO || hdr.status != T1_STATUS_SUCCESS) {
        hr = (hdr.status != T1_STATUS_SUCCESS)
                 ? T1MapBridgeStatusToHresult(hdr.status)
                 : E_UNEXPECTED;
        T1DriverRecordProtocolError(hr);
        goto cleanup;
    }

    rustRc = t1_decode_device_info_response(rxBuf + payloadOff, payloadLen, pOutInfo);
    if (rustRc != T1_STATUS_SUCCESS) {
        hr = T1MapBridgeStatusToHresult(rustRc);
        T1DriverRecordProtocolError(hr);
        goto cleanup;
    }

    hr = S_OK;

cleanup:
    (VOID)t1_scrub_buffer(txBuf, sizeof(txBuf));
    (VOID)t1_scrub_buffer(rxBuf, sizeof(rxBuf));
    return hr;
}

HRESULT T1PipeTransportCaptureSample(
    T1_PIPE_TRANSPORT *pTransport,
    uint32_t           seq_id,
    uint32_t           sim_mode,
    T1PacketHeader    *pOutHeader,
    T1CaptureResponse *pOutCapture)
{
    if (!ValidateTransportHandle(pTransport) || pOutHeader == NULL || pOutCapture == NULL) {
        return (pOutHeader == NULL || pOutCapture == NULL) ? E_POINTER : E_INVALIDARG;
    }

    memset(pOutHeader, 0, sizeof(*pOutHeader));
    (VOID)t1_scrub_capture_response(pOutCapture);

    uint8_t txBuf[T1_MAX_FRAME_SIZE];
    uint8_t rxBuf[T1_MAX_FRAME_SIZE];
    memset(txBuf, 0, sizeof(txBuf));
    memset(rxBuf, 0, sizeof(rxBuf));

    HRESULT hr = E_FAIL;
    size_t txLen = 0u;
    uint32_t rustRc = t1_encode_capture_request(
        seq_id,
        sim_mode,
        txBuf,
        sizeof(txBuf),
        &txLen);
    if (rustRc != T1_STATUS_SUCCESS) {
        hr = T1MapBridgeStatusToHresult(rustRc);
        goto cleanup;
    }

    size_t payloadOff = 0u;
    size_t payloadLen = 0u;

    hr = T1PipeTransportTransactRaw(
        pTransport,
        txBuf,
        txLen,
        rxBuf,
        sizeof(rxBuf),
        pOutHeader,
        &payloadOff,
        &payloadLen);
    if (FAILED(hr)) {
        goto cleanup;
    }

    if (pOutHeader->msg_type == T1_RSP_ERROR) {
        T1ErrorResponse errRsp;
        memset(&errRsp, 0, sizeof(errRsp));
        if (payloadLen == T1_ERROR_RSP_SIZE) {
            (VOID)t1_decode_error_response(rxBuf + payloadOff, payloadLen, &errRsp);
        }
        uint32_t effectiveStatus = (pOutHeader->status != T1_STATUS_SUCCESS)
                                       ? pOutHeader->status
                                       : errRsp.detail_code;
        hr = T1MapBridgeStatusToHresult(effectiveStatus);
        T1DriverRecordProtocolError(hr);
        goto cleanup;
    }

    if (pOutHeader->msg_type != T1_RSP_CAPTURE_RESULT) {
        hr = WINBIO_E_BAD_CAPTURE;
        T1DriverRecordProtocolError(hr);
        goto cleanup;
    }

    if (payloadLen == T1_CAPTURE_RSP_SIZE) {
        rustRc = t1_decode_capture_response(rxBuf + payloadOff, payloadLen, pOutCapture);
        if (rustRc != T1_STATUS_SUCCESS) {
            hr = T1MapBridgeStatusToHresult(rustRc);
            T1DriverRecordProtocolError(hr);
            goto cleanup;
        }
        hr = T1MapBridgeStatusToHresult(pOutHeader->status);
    } else if (payloadLen == 0u && pOutHeader->status != T1_STATUS_SUCCESS) {
        hr = T1MapBridgeStatusToHresult(pOutHeader->status);
    } else {
        hr = WINBIO_E_BAD_CAPTURE;
        T1DriverRecordProtocolError(hr);
    }

cleanup:
    (VOID)t1_scrub_buffer(txBuf, sizeof(txBuf));
    (VOID)t1_scrub_buffer(rxBuf, sizeof(rxBuf));
    return hr;
}

HRESULT T1PipeTransportVerifyToken(
    T1_PIPE_TRANSPORT     *pTransport,
    uint32_t               seq_id,
    const T1VerifyRequest *pVerifyReq,
    T1VerifyResponse      *pOutVerify)
{
    if (!ValidateTransportHandle(pTransport) || pVerifyReq == NULL || pOutVerify == NULL) {
        return (pVerifyReq == NULL || pOutVerify == NULL) ? E_POINTER : E_INVALIDARG;
    }

    memset(pOutVerify, 0, sizeof(*pOutVerify));

    uint8_t txBuf[T1_MAX_FRAME_SIZE];
    uint8_t rxBuf[T1_MAX_FRAME_SIZE];
    memset(txBuf, 0, sizeof(txBuf));
    memset(rxBuf, 0, sizeof(rxBuf));

    HRESULT hr = E_FAIL;
    size_t txLen = 0u;
    uint32_t rustRc = t1_encode_verify_request(
        seq_id,
        pVerifyReq,
        txBuf,
        sizeof(txBuf),
        &txLen);
    if (rustRc != T1_STATUS_SUCCESS) {
        hr = T1MapBridgeStatusToHresult(rustRc);
        goto cleanup;
    }

    T1PacketHeader hdr;
    size_t payloadOff = 0u;
    size_t payloadLen = 0u;
    memset(&hdr, 0, sizeof(hdr));

    hr = T1PipeTransportTransactRaw(
        pTransport,
        txBuf,
        txLen,
        rxBuf,
        sizeof(rxBuf),
        &hdr,
        &payloadOff,
        &payloadLen);
    if (FAILED(hr)) {
        goto cleanup;
    }

    if (hdr.msg_type != T1_RSP_VERIFY_RESULT) {
        hr = (hdr.status != T1_STATUS_SUCCESS)
                 ? T1MapBridgeStatusToHresult(hdr.status)
                 : WINBIO_E_DATA_PROTECTION_FAILURE;
        T1DriverRecordProtocolError(hr);
        goto cleanup;
    }

    rustRc = t1_decode_verify_response(rxBuf + payloadOff, payloadLen, pOutVerify);
    if (rustRc != T1_STATUS_SUCCESS) {
        hr = T1MapBridgeStatusToHresult(rustRc);
        T1DriverRecordProtocolError(hr);
        goto cleanup;
    }

    if (hdr.status != T1_STATUS_SUCCESS) {
        hr = T1MapBridgeStatusToHresult(hdr.status);
        goto cleanup;
    }

    if (pOutVerify->verified == 0u) {
        hr = WINBIO_E_DATA_PROTECTION_FAILURE;
        goto cleanup;
    }

    hr = S_OK;

cleanup:
    (VOID)t1_scrub_buffer(txBuf, sizeof(txBuf));
    (VOID)t1_scrub_buffer(rxBuf, sizeof(rxBuf));
    return hr;
}

HRESULT T1PipeTransportCancel(
    T1_PIPE_TRANSPORT *pTransport,
    uint32_t           seq_id,
    T1AckResponse     *pOutAck)
{
    if (!ValidateTransportHandle(pTransport) || pOutAck == NULL) {
        return (pOutAck == NULL) ? E_POINTER : E_INVALIDARG;
    }

    memset(pOutAck, 0, sizeof(*pOutAck));

    uint8_t txBuf[T1_MAX_FRAME_SIZE];
    uint8_t rxBuf[T1_MAX_FRAME_SIZE];
    memset(txBuf, 0, sizeof(txBuf));
    memset(rxBuf, 0, sizeof(rxBuf));

    HRESULT hr = E_FAIL;
    size_t txLen = 0u;
    uint32_t rustRc = t1_encode_simple_command(
        T1_CMD_CANCEL,
        seq_id,
        txBuf,
        sizeof(txBuf),
        &txLen);
    if (rustRc != T1_STATUS_SUCCESS) {
        hr = T1MapBridgeStatusToHresult(rustRc);
        goto cleanup;
    }

    T1PacketHeader hdr;
    size_t payloadOff = 0u;
    size_t payloadLen = 0u;
    memset(&hdr, 0, sizeof(hdr));

    hr = T1PipeTransportTransactRaw(
        pTransport,
        txBuf,
        txLen,
        rxBuf,
        sizeof(rxBuf),
        &hdr,
        &payloadOff,
        &payloadLen);
    if (FAILED(hr)) {
        goto cleanup;
    }

    if (hdr.msg_type != T1_RSP_ACK) {
        hr = (hdr.status != T1_STATUS_SUCCESS)
                 ? T1MapBridgeStatusToHresult(hdr.status)
                 : E_UNEXPECTED;
        T1DriverRecordProtocolError(hr);
        goto cleanup;
    }

    rustRc = t1_decode_ack_response(rxBuf + payloadOff, payloadLen, pOutAck);
    if (rustRc != T1_STATUS_SUCCESS) {
        hr = T1MapBridgeStatusToHresult(rustRc);
        T1DriverRecordProtocolError(hr);
        goto cleanup;
    }

    if (hdr.status != T1_STATUS_CANCELED && hdr.status != T1_STATUS_SUCCESS) {
        hr = T1MapBridgeStatusToHresult(hdr.status);
        goto cleanup;
    }

    hr = S_OK;

cleanup:
    (VOID)t1_scrub_buffer(txBuf, sizeof(txBuf));
    (VOID)t1_scrub_buffer(rxBuf, sizeof(rxBuf));
    return hr;
}

static HRESULT WriteAllTransient(HANDLE hPipe, const uint8_t *buf, size_t len)
{
    size_t offset = 0u;
    while (offset < len) {
        DWORD chunk = (DWORD)((len - offset) > 65536u ? 65536u : (len - offset));
        DWORD written = 0u;
        if (!WriteFile(hPipe, buf + offset, chunk, &written, NULL)) {
            return HRESULT_FROM_WIN32(GetLastError());
        }
        if (written == 0u) {
            return HRESULT_FROM_WIN32(ERROR_BROKEN_PIPE);
        }
        offset += (size_t)written;
    }
    (VOID)FlushFileBuffers(hPipe);
    return S_OK;
}

static HRESULT ReadExactTransient(HANDLE hPipe, uint8_t *buf, size_t len)
{
    size_t offset = 0u;
    while (offset < len) {
        DWORD chunk = (DWORD)((len - offset) > 65536u ? 65536u : (len - offset));
        DWORD got = 0u;
        if (!ReadFile(hPipe, buf + offset, chunk, &got, NULL)) {
            return HRESULT_FROM_WIN32(GetLastError());
        }
        if (got == 0u) {
            return HRESULT_FROM_WIN32(ERROR_BROKEN_PIPE);
        }
        offset += (size_t)got;
    }
    return S_OK;
}

HRESULT T1PipeTransportCancelOutOfBand(
    T1_PIPE_TRANSPORT *pTransport,
    uint32_t           seq_id,
    T1AckResponse     *pOutAck)
{
    if (!ValidateTransportHandle(pTransport) || pOutAck == NULL) {
        return (pOutAck == NULL) ? E_POINTER : E_INVALIDARG;
    }

    memset(pOutAck, 0, sizeof(*pOutAck));

    wchar_t pipeName[T1_MAX_PIPE_NAME_CHARS];
    memcpy(pipeName, pTransport->pipe_name, sizeof(pipeName));
    pipeName[T1_MAX_PIPE_NAME_CHARS - 1u] = L'\0';

    uint8_t txBuf[T1_MAX_FRAME_SIZE];
    uint8_t rxBuf[T1_MAX_FRAME_SIZE];
    memset(txBuf, 0, sizeof(txBuf));
    memset(rxBuf, 0, sizeof(rxBuf));

    HRESULT hr = E_FAIL;
    HANDLE hPipe = INVALID_HANDLE_VALUE;
    size_t txLen = 0u;

    uint32_t rustRc = t1_encode_simple_command(
        T1_CMD_CANCEL,
        seq_id,
        txBuf,
        sizeof(txBuf),
        &txLen);
    if (rustRc != T1_STATUS_SUCCESS) {
        hr = T1MapBridgeStatusToHresult(rustRc);
        goto cleanup;
    }

    ULONGLONG deadline = GetTickCount64() + 1000ULL;
    for (;;) {
        hPipe = CreateFileW(
            pipeName,
            GENERIC_READ | GENERIC_WRITE,
            0u,
            NULL,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            NULL);
        if (hPipe != INVALID_HANDLE_VALUE) {
            break;
        }
        DWORD err = GetLastError();
        if (err == ERROR_PIPE_BUSY) {
            (VOID)WaitNamedPipeW(pipeName, 100u);
        } else if (err != ERROR_FILE_NOT_FOUND) {
            hr = HRESULT_FROM_WIN32(err);
            goto cleanup;
        }
        if (GetTickCount64() >= deadline) {
            hr = HRESULT_FROM_WIN32(ERROR_TIMEOUT);
            goto cleanup;
        }
        Sleep(T1_PIPE_RETRY_INTERVAL_MS);
    }

    DWORD pipeMode = PIPE_READMODE_BYTE;
    if (!SetNamedPipeHandleState(hPipe, &pipeMode, NULL, NULL)) {
        hr = HRESULT_FROM_WIN32(GetLastError());
        goto cleanup;
    }

    hr = WriteAllTransient(hPipe, txBuf, txLen);
    if (FAILED(hr)) {
        goto cleanup;
    }

    hr = ReadExactTransient(hPipe, rxBuf, T1_HEADER_SIZE);
    if (FAILED(hr)) {
        goto cleanup;
    }

    T1PacketHeader prefixHdr;
    memset(&prefixHdr, 0, sizeof(prefixHdr));
    rustRc = t1_parse_header_prefix(rxBuf, T1_HEADER_SIZE, &prefixHdr);
    if (rustRc != T1_STATUS_SUCCESS) {
        hr = T1MapBridgeStatusToHresult(rustRc);
        goto cleanup;
    }

    size_t totalFrameLen = (size_t)T1_HEADER_SIZE + (size_t)prefixHdr.payload_len;
    if (totalFrameLen > sizeof(rxBuf)) {
        hr = HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);
        goto cleanup;
    }

    if (prefixHdr.payload_len > 0u) {
        hr = ReadExactTransient(hPipe, rxBuf + T1_HEADER_SIZE, (size_t)prefixHdr.payload_len);
        if (FAILED(hr)) {
            goto cleanup;
        }
    }

    T1PacketHeader hdr;
    size_t payloadOff = 0u;
    size_t payloadLen = 0u;
    memset(&hdr, 0, sizeof(hdr));
    rustRc = t1_validate_frame(rxBuf, totalFrameLen, &hdr, &payloadOff, &payloadLen);
    if (rustRc != T1_STATUS_SUCCESS) {
        hr = T1MapBridgeStatusToHresult(rustRc);
        goto cleanup;
    }

    if (hdr.msg_type != T1_RSP_ACK) {
        hr = (hdr.status != T1_STATUS_SUCCESS)
                 ? T1MapBridgeStatusToHresult(hdr.status)
                 : E_UNEXPECTED;
        goto cleanup;
    }

    rustRc = t1_decode_ack_response(rxBuf + payloadOff, payloadLen, pOutAck);
    if (rustRc != T1_STATUS_SUCCESS) {
        hr = T1MapBridgeStatusToHresult(rustRc);
        goto cleanup;
    }

    hr = (hdr.status == T1_STATUS_CANCELED || hdr.status == T1_STATUS_SUCCESS)
             ? S_OK
             : T1MapBridgeStatusToHresult(hdr.status);

cleanup:
    if (hPipe != INVALID_HANDLE_VALUE) {
        (VOID)CloseHandle(hPipe);
    }
    (VOID)t1_scrub_buffer(txBuf, sizeof(txBuf));
    (VOID)t1_scrub_buffer(rxBuf, sizeof(rxBuf));
    return hr;
}

HRESULT T1PipeTransportClearIdentitiesOutOfBand(
    T1_PIPE_TRANSPORT *pTransport,
    uint32_t           seq_id,
    T1AckResponse     *pOutAck)
{
    if (!ValidateTransportHandle(pTransport) || pOutAck == NULL) {
        return (pOutAck == NULL) ? E_POINTER : E_INVALIDARG;
    }

    memset(pOutAck, 0, sizeof(*pOutAck));

    wchar_t pipeName[T1_MAX_PIPE_NAME_CHARS];
    memcpy(pipeName, pTransport->pipe_name, sizeof(pipeName));
    pipeName[T1_MAX_PIPE_NAME_CHARS - 1u] = L'\0';

    uint8_t txBuf[T1_MAX_FRAME_SIZE];
    uint8_t rxBuf[T1_MAX_FRAME_SIZE];
    memset(txBuf, 0, sizeof(txBuf));
    memset(rxBuf, 0, sizeof(rxBuf));

    HRESULT hr = E_FAIL;
    HANDLE hPipe = INVALID_HANDLE_VALUE;
    size_t txLen = 0u;

    uint32_t rustRc = t1_encode_simple_command(
        T1_CMD_CLEAR_IDENTITIES,
        seq_id,
        txBuf,
        sizeof(txBuf),
        &txLen);
    if (rustRc != T1_STATUS_SUCCESS) {
        hr = T1MapBridgeStatusToHresult(rustRc);
        goto cleanup;
    }

    ULONGLONG deadline = GetTickCount64() + 5000ULL;
    for (;;) {
        hPipe = CreateFileW(
            pipeName,
            GENERIC_READ | GENERIC_WRITE,
            0u,
            NULL,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            NULL);
        if (hPipe != INVALID_HANDLE_VALUE) {
            break;
        }
        DWORD err = GetLastError();
        if (err == ERROR_PIPE_BUSY) {
            (VOID)WaitNamedPipeW(pipeName, 100u);
        } else if (err != ERROR_FILE_NOT_FOUND) {
            hr = HRESULT_FROM_WIN32(err);
            goto cleanup;
        }
        if (GetTickCount64() >= deadline) {
            hr = HRESULT_FROM_WIN32(ERROR_TIMEOUT);
            goto cleanup;
        }
        Sleep(T1_PIPE_RETRY_INTERVAL_MS);
    }

    DWORD pipeMode = PIPE_READMODE_BYTE;
    if (!SetNamedPipeHandleState(hPipe, &pipeMode, NULL, NULL)) {
        hr = HRESULT_FROM_WIN32(GetLastError());
        goto cleanup;
    }

    hr = WriteAllTransient(hPipe, txBuf, txLen);
    if (FAILED(hr)) {
        goto cleanup;
    }

    hr = ReadExactTransient(hPipe, rxBuf, T1_HEADER_SIZE);
    if (FAILED(hr)) {
        goto cleanup;
    }

    T1PacketHeader prefixHdr;
    memset(&prefixHdr, 0, sizeof(prefixHdr));
    rustRc = t1_parse_header_prefix(rxBuf, T1_HEADER_SIZE, &prefixHdr);
    if (rustRc != T1_STATUS_SUCCESS) {
        hr = T1MapBridgeStatusToHresult(rustRc);
        goto cleanup;
    }

    size_t totalFrameLen = (size_t)T1_HEADER_SIZE + (size_t)prefixHdr.payload_len;
    if (totalFrameLen > sizeof(rxBuf)) {
        hr = HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);
        goto cleanup;
    }

    if (prefixHdr.payload_len > 0u) {
        hr = ReadExactTransient(hPipe, rxBuf + T1_HEADER_SIZE, (size_t)prefixHdr.payload_len);
        if (FAILED(hr)) {
            goto cleanup;
        }
    }

    T1PacketHeader hdr;
    size_t payloadOff = 0u;
    size_t payloadLen = 0u;
    memset(&hdr, 0, sizeof(hdr));
    rustRc = t1_validate_frame(rxBuf, totalFrameLen, &hdr, &payloadOff, &payloadLen);
    if (rustRc != T1_STATUS_SUCCESS) {
        hr = T1MapBridgeStatusToHresult(rustRc);
        goto cleanup;
    }

    if (hdr.msg_type != T1_RSP_ACK) {
        hr = (hdr.status != T1_STATUS_SUCCESS)
                 ? T1MapBridgeStatusToHresult(hdr.status)
                 : E_UNEXPECTED;
        goto cleanup;
    }

    rustRc = t1_decode_ack_response(rxBuf + payloadOff, payloadLen, pOutAck);
    if (rustRc != T1_STATUS_SUCCESS) {
        hr = T1MapBridgeStatusToHresult(rustRc);
        goto cleanup;
    }

    hr = (hdr.status == T1_STATUS_SUCCESS)
             ? S_OK
             : T1MapBridgeStatusToHresult(hdr.status);

cleanup:
    if (hPipe != INVALID_HANDLE_VALUE) {
        (VOID)CloseHandle(hPipe);
    }
    (VOID)t1_scrub_buffer(txBuf, sizeof(txBuf));
    (VOID)t1_scrub_buffer(rxBuf, sizeof(rxBuf));
    return hr;
}
