/*
 * Touch ID Enabler for Windows Boot Camp (t1-touchid-bootcamp-bridge)
 * Phase 4: Win32 Named Pipe Transport Header (driver_c17/include/pipe_transport.h)
 *
 * Compiler Standard : ISO/IEC 9899:2017 (/std:c17 /W4 /WX)
 * Target Platform   : Windows 10/11 x64 (User-Mode Named Pipe Client)
 *
 * Explicit x64 ABI Memory Layout (Zero Implicit Padding):
 *   T1_PIPE_TRANSPORT : 344 bytes (0x158), 8-byte aligned
 */

#ifndef T1_PIPE_TRANSPORT_H
#define T1_PIPE_TRANSPORT_H

#include "driver.h"

/* --------------------------------------------------------------------------
 * Transport Constants & Magic Signature
 * -------------------------------------------------------------------------- */

/* Little-endian ASCII "T1TP" (0x54, 0x31, 0x54, 0x50) */
#define T1_PIPE_TRANSPORT_MAGIC   0x50543154u

/* Maximum wide-character buffer length for Named Pipe path (including NUL) */
#define T1_MAX_PIPE_NAME_CHARS    128u

/* Polling interval (ms) while waiting for Named Pipe server availability */
#define T1_PIPE_RETRY_INTERVAL_MS 25u

/* --------------------------------------------------------------------------
 * Named Pipe Transport Instance Structure (344 bytes / 0x158, 8-byte aligned)
 *
 * Offset  Size  Field
 * ------  ----  ------------------------------------------------------------
 * 0x00    4     magic (T1_PIPE_TRANSPORT_MAGIC == 0x50543154)
 * 0x04    4     struct_size (sizeof(T1_PIPE_TRANSPORT) == 344)
 * 0x08    8     h_pipe (Win32 HANDLE, INVALID_HANDLE_VALUE when closed)
 * 0x10    40    io_lock (CRITICAL_SECTION serializing full-duplex frames)
 * 0x38    4     connect_timeout_ms
 * 0x3C    4     io_timeout_ms
 * 0x40    4     is_connected (1 = open pipe handle, 0 = disconnected)
 * 0x44    4     lock_initialized (1 = CRITICAL_SECTION active)
 * 0x48    8     bytes_tx (cumulative wire bytes written)
 * 0x50    8     bytes_rx (cumulative wire bytes read)
 * 0x58    256   pipe_name (NUL-terminated UTF-16LE Named Pipe path)
 * -------------------------------------------------------------------------- */
struct T1_PIPE_TRANSPORT {
    uint32_t         magic;
    uint32_t         struct_size;
    HANDLE           h_pipe;
    CRITICAL_SECTION io_lock;
    uint32_t         connect_timeout_ms;
    uint32_t         io_timeout_ms;
    uint32_t         is_connected;
    uint32_t         lock_initialized;
    ULONGLONG        bytes_tx;
    ULONGLONG        bytes_rx;
    wchar_t          pipe_name[T1_MAX_PIPE_NAME_CHARS];
};

_Static_assert(sizeof(CRITICAL_SECTION) == 40u, "CRITICAL_SECTION must be 40 bytes on x64");
_Static_assert(sizeof(T1_PIPE_TRANSPORT) == 344u, "T1_PIPE_TRANSPORT must be 344 bytes");
_Static_assert(offsetof(T1_PIPE_TRANSPORT, h_pipe) == 0x08u, "h_pipe offset must be 0x08");
_Static_assert(offsetof(T1_PIPE_TRANSPORT, io_lock) == 0x10u, "io_lock offset must be 0x10");
_Static_assert(offsetof(T1_PIPE_TRANSPORT, bytes_tx) == 0x48u, "bytes_tx offset must be 0x48");
_Static_assert(offsetof(T1_PIPE_TRANSPORT, pipe_name) == 0x58u, "pipe_name offset must be 0x58");

/* --------------------------------------------------------------------------
 * Transport Lifecycle & Connection Management (Implemented in pipe_transport.c)
 * -------------------------------------------------------------------------- */

HRESULT T1PipeTransportCreate(
    const wchar_t      *pipe_name,
    uint32_t            connect_timeout_ms,
    uint32_t            io_timeout_ms,
    T1_PIPE_TRANSPORT **ppOutTransport);

VOID T1PipeTransportDestroy(
    T1_PIPE_TRANSPORT *pTransport);

HRESULT T1PipeTransportConnect(
    T1_PIPE_TRANSPORT *pTransport);

VOID T1PipeTransportDisconnect(
    T1_PIPE_TRANSPORT *pTransport);

BOOL T1PipeTransportIsConnected(
    const T1_PIPE_TRANSPORT *pTransport);

/* --------------------------------------------------------------------------
 * Low-Level Framed Wire Transaction (Implemented in pipe_transport.c)
 *
 * Thread-safe request/response exchange over the Named Pipe byte stream:
 *   1. Acquires pTransport->io_lock and connects on demand if disconnected.
 *   2. Writes complete tx_buf[0..tx_len] and flushes pipe buffers.
 *   3. Reads T1_HEADER_SIZE (24B) and validates framing via t1_parse_header_prefix.
 *   4. Reads payload_len bytes and verifies CRC-32 via t1_validate_frame.
 *   5. Retries once automatically if the server recycled a broken pipe handle.
 * -------------------------------------------------------------------------- */

HRESULT T1PipeTransportTransactRaw(
    T1_PIPE_TRANSPORT *pTransport,
    const uint8_t     *tx_buf,
    size_t             tx_len,
    uint8_t           *rx_buf,
    size_t             rx_cap,
    T1PacketHeader    *pOutHeader,
    size_t            *pOutPayloadOffset,
    size_t            *pOutPayloadLen);

/* --------------------------------------------------------------------------
 * Typed T1BI v1.0 Command Helpers (Implemented in pipe_transport.c)
 * -------------------------------------------------------------------------- */

HRESULT T1PipeTransportPing(
    T1_PIPE_TRANSPORT *pTransport,
    uint32_t           seq_id,
    uint64_t           client_timestamp_ms,
    T1PongResponse    *pOutPong);

HRESULT T1PipeTransportGetDeviceInfo(
    T1_PIPE_TRANSPORT *pTransport,
    uint32_t           seq_id,
    T1DeviceInfo      *pOutInfo);

HRESULT T1PipeTransportCaptureSample(
    T1_PIPE_TRANSPORT *pTransport,
    uint32_t           seq_id,
    uint32_t           sim_mode,
    T1PacketHeader    *pOutHeader,
    T1CaptureResponse *pOutCapture);

HRESULT T1PipeTransportVerifyToken(
    T1_PIPE_TRANSPORT     *pTransport,
    uint32_t               seq_id,
    const T1VerifyRequest *pVerifyReq,
    T1VerifyResponse      *pOutVerify);

HRESULT T1PipeTransportCancel(
    T1_PIPE_TRANSPORT *pTransport,
    uint32_t           seq_id,
    T1AckResponse     *pOutAck);

HRESULT T1PipeTransportCancelOutOfBand(
    T1_PIPE_TRANSPORT *pTransport,
    uint32_t           seq_id,
    T1AckResponse     *pOutAck);

#ifndef T1_CMD_CLEAR_IDENTITIES
#define T1_CMD_CLEAR_IDENTITIES        ((uint16_t)0x0007u)
#endif

HRESULT T1PipeTransportClearIdentitiesOutOfBand(
    T1_PIPE_TRANSPORT *pTransport,
    uint32_t           seq_id,
    T1AckResponse     *pOutAck);

#endif /* T1_PIPE_TRANSPORT_H */