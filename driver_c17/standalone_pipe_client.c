/*
 * Touch ID Enabler for Windows Boot Camp (t1-touchid-bootcamp-bridge)
 * Phase 3: Standalone C17 Console Client & Rust FFI Verification Harness
 * File: driver_c17/standalone_pipe_client.c
 *
 * Compiler Standard : ISO/IEC 9899:2017 (/std:c17 /W4 /WX)
 * Target Platform   : Windows 10/11 x64 (User-Mode Win32 Named Pipe Client)
 * Linked Core       : core_rust/target/release/t1_touchid_core.lib
 *
 * Verified Wire Memory Layout (Little-Endian, Zero Implicit Padding):
 *   T1PacketHeader    : 24 bytes (0x18), 4-byte aligned
 *   T1PongResponse    : 16 bytes (0x10), 8-byte aligned
 *   T1DeviceInfo      : 36 bytes (0x24), 4-byte aligned
 *   T1CaptureResponse : 80 bytes (0x50), 4-byte aligned
 *   T1VerifyRequest   : 68 bytes (0x44), 4-byte aligned
 *   T1VerifyResponse  :  8 bytes (0x08), 4-byte aligned
 *   T1AckResponse     :  8 bytes (0x08), 4-byte aligned
 *   T1ErrorResponse   :  8 bytes (0x08), 4-byte aligned
 */

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "rust_bridge.h"

/* Required Windows system import libraries for Rust x86_64-pc-windows-msvc staticlib */
#pragma comment(lib, "kernel32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "userenv.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "synchronization.lib")

/* Compile-time C17 ABI size assertions matching Rust #[repr(C)] and Python struct */
_Static_assert(sizeof(T1PacketHeader) == 24u, "T1PacketHeader must be exactly 24 bytes");
_Static_assert(sizeof(T1PongResponse) == 16u, "T1PongResponse must be exactly 16 bytes");
_Static_assert(sizeof(T1DeviceInfo) == 36u, "T1DeviceInfo must be exactly 36 bytes");
_Static_assert(sizeof(T1CaptureResponse) == 80u, "T1CaptureResponse must be exactly 80 bytes");
_Static_assert(sizeof(T1VerifyRequest) == 68u, "T1VerifyRequest must be exactly 68 bytes");
_Static_assert(sizeof(T1VerifyResponse) == 8u, "T1VerifyResponse must be exactly 8 bytes");
_Static_assert(sizeof(T1AckResponse) == 8u, "T1AckResponse must be exactly 8 bytes");
_Static_assert(sizeof(T1ErrorResponse) == 8u, "T1ErrorResponse must be exactly 8 bytes");

#define T1_DEFAULT_PIPE_PATHW L"\\\\.\\pipe\\TouchIDBridge"
#define T1_CONNECT_TIMEOUT_MS 3000u

static void print_hex_preview(const char *label, const uint8_t *buf, size_t len)
{
    size_t limit = (len < 16u) ? len : 16u;
    printf("    %-18s: ", label);
    for (size_t i = 0u; i < limit; ++i) {
        printf("%02X", (unsigned int)buf[i]);
    }
    if (len > limit) {
        printf("... (%zu bytes)", len);
    }
    printf("\n");
}

static bool is_buffer_all_zero(const uint8_t *buf, size_t len)
{
    uint8_t acc = 0u;
    for (size_t i = 0u; i < len; ++i) {
        acc |= buf[i];
    }
    return acc == 0u;
}

static HANDLE connect_named_pipe_with_retry(LPCWSTR pipe_path, DWORD timeout_ms)
{
    ULONGLONG deadline = GetTickCount64() + (ULONGLONG)timeout_ms;

    for (;;) {
        HANDLE hPipe = CreateFileW(
            pipe_path,
            GENERIC_READ | GENERIC_WRITE,
            0u,
            NULL,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            NULL);

        if (hPipe != INVALID_HANDLE_VALUE) {
            DWORD pipe_mode = PIPE_READMODE_BYTE;
            if (!SetNamedPipeHandleState(hPipe, &pipe_mode, NULL, NULL)) {
                fprintf(stderr, "[ERROR] SetNamedPipeHandleState failed (Win32=%lu)\n", GetLastError());
                CloseHandle(hPipe);
                return INVALID_HANDLE_VALUE;
            }
            return hPipe;
        }

        DWORD err = GetLastError();
        if (err == ERROR_PIPE_BUSY) {
            if (!WaitNamedPipeW(pipe_path, 250u)) {
                DWORD wait_err = GetLastError();
                if (wait_err != ERROR_SEM_TIMEOUT && wait_err != ERROR_FILE_NOT_FOUND) {
                    fprintf(stderr, "[ERROR] WaitNamedPipeW failed (Win32=%lu)\n", wait_err);
                    return INVALID_HANDLE_VALUE;
                }
            }
        } else if (err != ERROR_FILE_NOT_FOUND) {
            fprintf(stderr, "[ERROR] CreateFileW failed for Named Pipe (Win32=%lu)\n", err);
            return INVALID_HANDLE_VALUE;
        }

        if (GetTickCount64() >= deadline) {
            fprintf(stderr, "[ERROR] Timed out waiting for TouchIDBridge Named Pipe\n");
            return INVALID_HANDLE_VALUE;
        }

        Sleep(25u);
    }
}

static bool write_all_pipe(HANDLE hPipe, const uint8_t *buf, size_t len)
{
    if (hPipe == INVALID_HANDLE_VALUE || hPipe == NULL || (buf == NULL && len > 0u)) {
        return false;
    }

    size_t sent = 0u;
    while (sent < len) {
        DWORD chunk = (DWORD)((len - sent) > 0xFFFFu ? 0xFFFFu : (len - sent));
        DWORD written = 0u;
        if (!WriteFile(hPipe, buf + sent, chunk, &written, NULL)) {
            fprintf(stderr, "[ERROR] WriteFile failed (Win32=%lu)\n", GetLastError());
            return false;
        }
        if (written == 0u) {
            fprintf(stderr, "[ERROR] WriteFile wrote 0 bytes unexpectedly\n");
            return false;
        }
        sent += (size_t)written;
    }

    if (!FlushFileBuffers(hPipe)) {
        fprintf(stderr, "[ERROR] FlushFileBuffers failed (Win32=%lu)\n", GetLastError());
        return false;
    }

    return true;
}

static bool read_exact_pipe(HANDLE hPipe, uint8_t *buf, size_t len)
{
    if (hPipe == INVALID_HANDLE_VALUE || hPipe == NULL || (buf == NULL && len > 0u)) {
        return false;
    }

    size_t received = 0u;
    while (received < len) {
        DWORD chunk = (DWORD)((len - received) > 0xFFFFu ? 0xFFFFu : (len - received));
        DWORD bytes_read = 0u;
        if (!ReadFile(hPipe, buf + received, chunk, &bytes_read, NULL)) {
            fprintf(stderr, "[ERROR] ReadFile failed (Win32=%lu)\n", GetLastError());
            return false;
        }
        if (bytes_read == 0u) {
            fprintf(stderr, "[ERROR] Named Pipe closed prematurely (EOF at %zu/%zu bytes)\n", received, len);
            return false;
        }
        received += (size_t)bytes_read;
    }

    return true;
}

static bool transact_frame(
    HANDLE hPipe,
    const uint8_t *tx_buf,
    size_t tx_len,
    uint8_t *rx_buf,
    size_t rx_cap,
    T1PacketHeader *out_hdr,
    size_t *out_payload_offset,
    size_t *out_payload_len)
{
    if (rx_cap < T1_MAX_FRAME_SIZE || out_hdr == NULL || out_payload_offset == NULL || out_payload_len == NULL) {
        return false;
    }

    if (!write_all_pipe(hPipe, tx_buf, tx_len)) {
        return false;
    }

    if (!read_exact_pipe(hPipe, rx_buf, T1_HEADER_SIZE)) {
        return false;
    }

    T1PacketHeader prefix_hdr;
    memset(&prefix_hdr, 0, sizeof(prefix_hdr));
    uint32_t rc = t1_parse_header_prefix(rx_buf, T1_HEADER_SIZE, &prefix_hdr);
    if (rc != T1_STATUS_SUCCESS) {
        fprintf(stderr, "[ERROR] Rust t1_parse_header_prefix rejected response header (0x%08X)\n", rc);
        return false;
    }

    size_t total_frame_len = (size_t)T1_HEADER_SIZE + (size_t)prefix_hdr.payload_len;
    if (total_frame_len > rx_cap) {
        fprintf(stderr, "[ERROR] Frame length %zu exceeds rx_cap %zu\n", total_frame_len, rx_cap);
        return false;
    }

    if (prefix_hdr.payload_len > 0u) {
        if (!read_exact_pipe(hPipe, rx_buf + T1_HEADER_SIZE, (size_t)prefix_hdr.payload_len)) {
            return false;
        }
    }

    rc = t1_validate_frame(rx_buf, total_frame_len, out_hdr, out_payload_offset, out_payload_len);
    if (rc != T1_STATUS_SUCCESS) {
        fprintf(stderr, "[ERROR] Rust t1_validate_frame failed CRC/framing check (0x%08X)\n", rc);
        return false;
    }

    return true;
}

int main(void)
{
    int exit_code = 1;
    HANDLE hPipe = INVALID_HANDLE_VALUE;

    uint8_t tx_buf[T1_MAX_FRAME_SIZE];
    uint8_t rx_buf[T1_MAX_FRAME_SIZE];
    memset(tx_buf, 0, sizeof(tx_buf));
    memset(rx_buf, 0, sizeof(rx_buf));

    T1CaptureResponse capture_rsp;
    T1VerifyRequest verify_req;
    memset(&capture_rsp, 0, sizeof(capture_rsp));
    memset(&verify_req, 0, sizeof(verify_req));

    printf("======================================================================\n");
    printf("Touch ID Enabler for Windows Boot Camp - Phase 3 C17/Rust FFI Harness\n");
    printf("======================================================================\n");

    uint32_t abi_ver = t1_core_abi_version();
    printf("[1/7] Rust staticlib ABI version: 0x%08X\n", abi_ver);
    if (abi_ver != T1_CORE_ABI_VERSION) {
        fprintf(stderr, "[ERROR] ABI mismatch: expected 0x%08X, got 0x%08X\n", T1_CORE_ABI_VERSION, abi_ver);
        goto cleanup;
    }

    hPipe = connect_named_pipe_with_retry(T1_DEFAULT_PIPE_PATHW, T1_CONNECT_TIMEOUT_MS);
    if (hPipe == INVALID_HANDLE_VALUE) {
        goto cleanup;
    }
    printf("[2/7] Connected to Named Pipe \\\\.\\pipe\\TouchIDBridge\n");

    /* Step 3: T1_CMD_PING -> T1_RSP_PONG */
    {
        size_t tx_len = 0u;
        uint64_t sent_ts = 0x00000193A1B2C3D4ULL;
        uint32_t rc = t1_encode_ping_request(1u, sent_ts, tx_buf, sizeof(tx_buf), &tx_len);
        if (rc != T1_STATUS_SUCCESS) {
            fprintf(stderr, "[ERROR] t1_encode_ping_request failed (0x%08X)\n", rc);
            goto cleanup;
        }

        T1PacketHeader hdr;
        size_t payload_off = 0u;
        size_t payload_len = 0u;
        if (!transact_frame(hPipe, tx_buf, tx_len, rx_buf, sizeof(rx_buf), &hdr, &payload_off, &payload_len)) {
            goto cleanup;
        }

        if (hdr.msg_type != T1_RSP_PONG || hdr.status != T1_STATUS_SUCCESS) {
            fprintf(stderr, "[ERROR] Unexpected PONG header: msg=0x%04X status=0x%08X\n", hdr.msg_type, hdr.status);
            goto cleanup;
        }

        T1PongResponse pong;
        rc = t1_decode_pong_response(rx_buf + payload_off, payload_len, &pong);
        if (rc != T1_STATUS_SUCCESS || pong.client_timestamp_ms != sent_ts) {
            fprintf(stderr, "[ERROR] PONG decode/timestamp mismatch (rc=0x%08X)\n", rc);
            goto cleanup;
        }
        printf("[3/7] T1_CMD_PING -> T1_RSP_PONG verified (uptime=%llu ms)\n",
               (unsigned long long)pong.server_uptime_ms);
    }

    /* Step 4: T1_CMD_GET_DEVICE_INFO -> T1_RSP_DEVICE_INFO */
    {
        size_t tx_len = 0u;
        uint32_t rc = t1_encode_simple_command(T1_CMD_GET_DEVICE_INFO, 2u, tx_buf, sizeof(tx_buf), &tx_len);
        if (rc != T1_STATUS_SUCCESS) {
            fprintf(stderr, "[ERROR] t1_encode_simple_command(GET_DEVICE_INFO) failed (0x%08X)\n", rc);
            goto cleanup;
        }

        T1PacketHeader hdr;
        size_t payload_off = 0u;
        size_t payload_len = 0u;
        if (!transact_frame(hPipe, tx_buf, tx_len, rx_buf, sizeof(rx_buf), &hdr, &payload_off, &payload_len)) {
            goto cleanup;
        }

        if (hdr.msg_type != T1_RSP_DEVICE_INFO || hdr.status != T1_STATUS_SUCCESS) {
            fprintf(stderr, "[ERROR] Unexpected DEVICE_INFO header: msg=0x%04X status=0x%08X\n", hdr.msg_type, hdr.status);
            goto cleanup;
        }

        T1DeviceInfo dev_info;
        rc = t1_decode_device_info_response(rx_buf + payload_off, payload_len, &dev_info);
        if (rc != T1_STATUS_SUCCESS || dev_info.vid != T1_APPLE_VID || dev_info.pid != T1_IBRIDGE_PID) {
            fprintf(stderr, "[ERROR] Invalid Apple T1 device info (rc=0x%08X, vid=0x%04X, pid=0x%04X)\n",
                    rc, (unsigned int)dev_info.vid, (unsigned int)dev_info.pid);
            goto cleanup;
        }

        char safe_tag[T1_DEVICE_TAG_LEN + 1u];
        memcpy(safe_tag, dev_info.device_tag, T1_DEVICE_TAG_LEN);
        safe_tag[T1_DEVICE_TAG_LEN] = '\0';

        printf("[4/7] T1_RSP_DEVICE_INFO verified: VID=0x%04X PID=0x%04X FW=%u.%u Sensor=%ux%u Tag=\"%s\"\n",
               (unsigned int)dev_info.vid,
               (unsigned int)dev_info.pid,
               dev_info.fw_major,
               dev_info.fw_minor,
               dev_info.sensor_width,
               dev_info.sensor_height,
               safe_tag);
    }

    /* Step 5: T1_CMD_CAPTURE_SAMPLE (MATCH) + Constant-Time HMAC-SHA256 Verification */
    {
        const uint32_t capture_seq = 3u;
        size_t tx_len = 0u;
        uint32_t rc = t1_encode_capture_request(capture_seq, T1_SIM_MODE_MATCH, tx_buf, sizeof(tx_buf), &tx_len);
        if (rc != T1_STATUS_SUCCESS) {
            fprintf(stderr, "[ERROR] t1_encode_capture_request failed (0x%08X)\n", rc);
            goto cleanup;
        }

        T1PacketHeader hdr;
        size_t payload_off = 0u;
        size_t payload_len = 0u;
        if (!transact_frame(hPipe, tx_buf, tx_len, rx_buf, sizeof(rx_buf), &hdr, &payload_off, &payload_len)) {
            goto cleanup;
        }

        if (hdr.msg_type != T1_RSP_CAPTURE_RESULT || hdr.status != T1_STATUS_SUCCESS) {
            fprintf(stderr, "[ERROR] Unexpected CAPTURE_RESULT status: msg=0x%04X status=0x%08X\n",
                    hdr.msg_type, hdr.status);
            goto cleanup;
        }

        rc = t1_decode_capture_response(rx_buf + payload_off, payload_len, &capture_rsp);
        if (rc != T1_STATUS_SUCCESS) {
            fprintf(stderr, "[ERROR] t1_decode_capture_response failed (0x%08X)\n", rc);
            goto cleanup;
        }

        rc = t1_verify_capture_assertion(capture_seq, &capture_rsp, true);
        if (rc != T1_STATUS_SUCCESS) {
            fprintf(stderr, "[ERROR] Rust constant-time HMAC-SHA256 verification failed (0x%08X)\n", rc);
            goto cleanup;
        }

        printf("[5/7] T1_RSP_CAPTURE_RESULT + Rust HMAC-SHA256 verified (finger_id=%u, quality=%u%%)\n",
               capture_rsp.finger_id,
               capture_rsp.image_quality);
        print_hex_preview("Template Digest", capture_rsp.template_digest, T1_CRYPTO_BYTES);
        print_hex_preview("Assertion Token", capture_rsp.assertion_token, T1_CRYPTO_BYTES);
    }

    /* Step 6: T1_CMD_VERIFY_TOKEN Roundtrip + Cancel Verification */
    {
        verify_req.finger_id = capture_rsp.finger_id;
        memcpy(verify_req.template_digest, capture_rsp.template_digest, T1_CRYPTO_BYTES);
        memcpy(verify_req.assertion_token, capture_rsp.assertion_token, T1_CRYPTO_BYTES);

        size_t tx_len = 0u;
        uint32_t rc = t1_encode_verify_request(4u, &verify_req, tx_buf, sizeof(tx_buf), &tx_len);
        if (rc != T1_STATUS_SUCCESS) {
            fprintf(stderr, "[ERROR] t1_encode_verify_request failed (0x%08X)\n", rc);
            goto cleanup;
        }

        T1PacketHeader hdr;
        size_t payload_off = 0u;
        size_t payload_len = 0u;
        if (!transact_frame(hPipe, tx_buf, tx_len, rx_buf, sizeof(rx_buf), &hdr, &payload_off, &payload_len)) {
            goto cleanup;
        }

        T1VerifyResponse verify_rsp;
        rc = t1_decode_verify_response(rx_buf + payload_off, payload_len, &verify_rsp);
        if (rc != T1_STATUS_SUCCESS || hdr.status != T1_STATUS_SUCCESS || verify_rsp.verified != 1u) {
            fprintf(stderr, "[ERROR] Server rejected valid assertion token (rc=0x%08X, status=0x%08X, verified=%u)\n",
                    rc, hdr.status, verify_rsp.verified);
            goto cleanup;
        }

        /* Also verify T1_CMD_CANCEL -> T1_RSP_ACK */
        rc = t1_encode_simple_command(T1_CMD_CANCEL, 5u, tx_buf, sizeof(tx_buf), &tx_len);
        if (rc != T1_STATUS_SUCCESS ||
            !transact_frame(hPipe, tx_buf, tx_len, rx_buf, sizeof(rx_buf), &hdr, &payload_off, &payload_len)) {
            goto cleanup;
        }

        T1AckResponse ack_rsp;
        rc = t1_decode_ack_response(rx_buf + payload_off, payload_len, &ack_rsp);
        if (rc != T1_STATUS_SUCCESS || hdr.msg_type != T1_RSP_ACK || hdr.status != T1_STATUS_CANCELED || ack_rsp.target_seq_id != 5u) {
            fprintf(stderr, "[ERROR] Cancel acknowledgment mismatch (rc=0x%08X, status=0x%08X)\n", rc, hdr.status);
            goto cleanup;
        }

        printf("[6/7] T1_CMD_VERIFY_TOKEN (verified=1) & T1_CMD_CANCEL (ACK seq=5) verified\n");
    }

    /* Step 7: Volatile Zeroization Verification via Rust FFI */
    {
        uint32_t rc1 = t1_scrub_capture_response(&capture_rsp);
        uint32_t rc2 = t1_scrub_verify_request(&verify_req);
        uint32_t rc3 = t1_scrub_buffer(tx_buf, sizeof(tx_buf));
        uint32_t rc4 = t1_scrub_buffer(rx_buf, sizeof(rx_buf));

        if (rc1 != T1_STATUS_SUCCESS || rc2 != T1_STATUS_SUCCESS ||
            rc3 != T1_STATUS_SUCCESS || rc4 != T1_STATUS_SUCCESS) {
            fprintf(stderr, "[ERROR] Rust zeroize FFI call returned error\n");
            goto cleanup;
        }

        if (!is_buffer_all_zero((const uint8_t *)&capture_rsp, sizeof(capture_rsp)) ||
            !is_buffer_all_zero((const uint8_t *)&verify_req, sizeof(verify_req)) ||
            !is_buffer_all_zero(tx_buf, sizeof(tx_buf)) ||
            !is_buffer_all_zero(rx_buf, sizeof(rx_buf))) {
            fprintf(stderr, "[ERROR] Memory buffer was not completely zeroized!\n");
            goto cleanup;
        }

        printf("[7/7] Volatile zeroize memory scrubbing verified across all C17 buffers\n");
    }

    printf("======================================================================\n");
    printf("ALL PHASE 3 C17 <-> RUST FFI <-> PYTHON NAMED PIPE CHECKS PASSED.\n");
    printf("======================================================================\n");
    exit_code = 0;

cleanup:
    t1_scrub_capture_response(&capture_rsp);
    t1_scrub_verify_request(&verify_req);
    t1_scrub_buffer(tx_buf, sizeof(tx_buf));
    t1_scrub_buffer(rx_buf, sizeof(rx_buf));

    if (hPipe != INVALID_HANDLE_VALUE && hPipe != NULL) {
        CloseHandle(hPipe);
        hPipe = INVALID_HANDLE_VALUE;
    }

    return exit_code;
}