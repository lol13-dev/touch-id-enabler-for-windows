r"""
Touch ID Enabler for Windows Boot Camp (t1-touchid-bootcamp-bridge)
Phase 1: Binary Protocol & Named Pipe Fuzz/Integration Tester (sim_python/protocol_tester.py)

Target Runtime : Python 3.11+ (Windows 10/11 x64)
Purpose        : Verifies T1BI v1.0 wire framing invariants, CRC-32 integrity checks,
                 HMAC-SHA256 token verification, and Named Pipe error resilience
                 before building the Rust FFI parser (Phase 2) and C17 driver (Phase 3/4).
"""

from __future__ import annotations

import os
import sys
import threading
import time
import unittest
from pathlib import Path

import pywintypes
import win32file
import win32pipe
import winerror

# Ensure sibling module `sensor_server.py` is importable regardless of working directory
SIM_DIR = Path(__file__).resolve().parent
if str(SIM_DIR) not in sys.path:
    sys.path.insert(0, str(SIM_DIR))

from sensor_server import (  # noqa: E402
    ACK_RSP_STRUCT,
    APPLE_VID,
    CAPTURE_REQ_STRUCT,
    CAPTURE_RSP_STRUCT,
    CMD_CANCEL,
    CMD_CAPTURE_SAMPLE,
    CMD_GET_DEVICE_INFO,
    CMD_PING,
    CMD_VERIFY_TOKEN,
    DEVINFO_RSP_STRUCT,
    ERROR_RSP_STRUCT,
    FLAG_ENCLAVE_SIGNED,
    HEADER_SIZE,
    HEADER_STRUCT,
    IBRIDGE_T1_PID,
    MAX_PAYLOAD_LEN,
    PING_REQ_STRUCT,
    PONG_RSP_STRUCT,
    PROTOCOL_MAGIC,
    PROTOCOL_VERSION,
    RSP_ACK,
    RSP_CAPTURE_RESULT,
    RSP_DEVICE_INFO,
    RSP_ERROR,
    RSP_PONG,
    RSP_VERIFY_RESULT,
    SIM_MODE_MATCH,
    SIM_MODE_NO_MATCH,
    SIM_MODE_POOR_QUALITY,
    SIM_MODE_TIMEOUT,
    STATUS_AUTH_FAILED,
    STATUS_BAD_MATCH,
    STATUS_CANCELED,
    STATUS_CRC_MISMATCH,
    STATUS_INVALID_FRAME,
    STATUS_POOR_QUALITY,
    STATUS_SUCCESS,
    STATUS_TIMEOUT,
    STATUS_UNSUPPORTED_CMD,
    VERIFY_REQ_STRUCT,
    VERIFY_RSP_STRUCT,
    PacketFrame,
    TouchIDSensorServer,
    decode_and_validate_packet,
    encode_packet,
    read_exact_pipe,
    write_all_pipe,
)


def connect_pipe_with_retry(pipe_name: str, timeout_sec: float = 3.0) -> int:
    """Opens a duplex Win32 Named Pipe client handle, waiting briefly if the server is recycling."""
    deadline = time.monotonic() + timeout_sec
    while True:
        try:
            handle = win32file.CreateFile(
                pipe_name,
                win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                0,
                None,
                win32file.OPEN_EXISTING,
                0,
                None,
            )
            if handle != win32file.INVALID_HANDLE_VALUE:
                return handle
        except pywintypes.error as exc:
            if exc.winerror == winerror.ERROR_PIPE_BUSY:
                try:
                    win32pipe.WaitNamedPipe(pipe_name, 200)
                except pywintypes.error as wait_exc:
                    if wait_exc.winerror not in (
                        winerror.ERROR_SEM_TIMEOUT,
                        winerror.ERROR_FILE_NOT_FOUND,
                    ):
                        raise
            elif exc.winerror != winerror.ERROR_FILE_NOT_FOUND:
                raise

        if time.monotonic() >= deadline:
            raise TimeoutError(f"Timed out waiting for Named Pipe {pipe_name}")
        time.sleep(0.02)


class TestProtocolCodecOffline(unittest.TestCase):
    """Verifies T1BI v1.0 wire layout and boundary rejection rules without IPC."""

    def test_header_wire_layout_is_24_bytes(self) -> None:
        raw = encode_packet(CMD_PING, seq_id=0x11223344, status=STATUS_SUCCESS, payload=b"\xAA\xBB")
        self.assertEqual(len(raw), HEADER_SIZE + 2)
        self.assertEqual(HEADER_SIZE, 24)

        # Verify exact little-endian magic bytes "T1BI" at offset 0x00..0x04
        self.assertEqual(raw[0:4], b"T1BI")
        magic, version, msg_type, seq_id, status, payload_len, wire_crc = HEADER_STRUCT.unpack(
            raw[:HEADER_SIZE]
        )
        self.assertEqual(magic, PROTOCOL_MAGIC)
        self.assertEqual(version, PROTOCOL_VERSION)
        self.assertEqual(msg_type, CMD_PING)
        self.assertEqual(seq_id, 0x11223344)
        self.assertEqual(status, STATUS_SUCCESS)
        self.assertEqual(payload_len, 2)
        self.assertNotEqual(wire_crc, 0)

    def test_rejects_truncated_headers(self) -> None:
        for bad_len in (0, 1, 12, HEADER_SIZE - 1):
            frame, status = decode_and_validate_packet(b"\x00" * bad_len, b"")
            self.assertIsNone(frame)
            self.assertEqual(status, STATUS_INVALID_FRAME)

    def test_rejects_corrupt_magic(self) -> None:
        raw = bytearray(encode_packet(CMD_PING, seq_id=1, status=STATUS_SUCCESS))
        raw[0] ^= 0xFF
        frame, status = decode_and_validate_packet(bytes(raw[:HEADER_SIZE]), bytes(raw[HEADER_SIZE:]))
        self.assertIsNone(frame)
        self.assertEqual(status, STATUS_INVALID_FRAME)

    def test_rejects_unsupported_protocol_version(self) -> None:
        bad_header = HEADER_STRUCT.pack(
            PROTOCOL_MAGIC,
            0x0002,  # Unsupported future version
            CMD_PING,
            1,
            STATUS_SUCCESS,
            0,
            0,
        )
        frame, status = decode_and_validate_packet(bad_header, b"")
        self.assertIsNone(frame)
        self.assertEqual(status, STATUS_INVALID_FRAME)

    def test_rejects_oversized_payload_header(self) -> None:
        oversized_len = MAX_PAYLOAD_LEN + 1
        bad_header = HEADER_STRUCT.pack(
            PROTOCOL_MAGIC,
            PROTOCOL_VERSION,
            CMD_PING,
            1,
            STATUS_SUCCESS,
            oversized_len,
            0,
        )
        frame, status = decode_and_validate_packet(bad_header, b"\x00" * oversized_len)
        self.assertIsNone(frame)
        self.assertEqual(status, STATUS_INVALID_FRAME)

    def test_rejects_payload_length_mismatch(self) -> None:
        raw = encode_packet(CMD_PING, seq_id=7, status=STATUS_SUCCESS, payload=b"\x01\x02\x03\x04")
        frame, status = decode_and_validate_packet(raw[:HEADER_SIZE], b"\x01\x02")
        self.assertIsNone(frame)
        self.assertEqual(status, STATUS_INVALID_FRAME)

    def test_rejects_single_bit_crc_corruption(self) -> None:
        raw = bytearray(
            encode_packet(CMD_PING, seq_id=9, status=STATUS_SUCCESS, payload=b"\x10\x20\x30\x40")
        )
        # Flip 1 bit inside payload without recomputing trailing CRC-32
        raw[HEADER_SIZE + 2] ^= 0x01
        frame, status = decode_and_validate_packet(bytes(raw[:HEADER_SIZE]), bytes(raw[HEADER_SIZE:]))
        self.assertIsNone(frame)
        self.assertEqual(status, STATUS_CRC_MISMATCH)


class TestNamedPipeBridgeIntegration(unittest.TestCase):
    """End-to-end Named Pipe client tests against an isolated TouchIDSensorServer instance."""

    pipe_name: str = ""
    server: TouchIDSensorServer
    server_thread: threading.Thread
    client_handle: int = win32file.INVALID_HANDLE_VALUE

    @classmethod
    def setUpClass(cls) -> None:
        cls.pipe_name = rf"\\.\pipe\TouchIDBridge_Test_{os.getpid()}"
        cls.server = TouchIDSensorServer(
            pipe_name=cls.pipe_name,
            default_sim_mode=SIM_MODE_MATCH,
            verbose=False,
        )
        cls.server_thread = threading.Thread(
            target=cls.server.serve_forever,
            kwargs={"single_session": False},
            name="TouchIDTestServerThread",
            daemon=True,
        )
        cls.server_thread.start()
        cls.client_handle = connect_pipe_with_retry(cls.pipe_name)

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.client_handle != win32file.INVALID_HANDLE_VALUE:
            try:
                win32file.CloseHandle(cls.client_handle)
            except pywintypes.error:
                pass
            cls.client_handle = win32file.INVALID_HANDLE_VALUE

        cls.server.running = False
        cls.server_thread.join(timeout=3.0)

    def _transact_raw(self, raw_request: bytes, handle: int | None = None) -> PacketFrame:
        pipe_h = self.client_handle if handle is None else handle
        self.assertTrue(write_all_pipe(pipe_h, raw_request), "Failed to write request to Named Pipe")

        rsp_header = read_exact_pipe(pipe_h, HEADER_SIZE)
        self.assertIsNotNone(rsp_header, "Pipe closed unexpectedly while reading response header")
        assert rsp_header is not None

        magic, version, _msg_type, _seq_id, _status, payload_len, _crc = HEADER_STRUCT.unpack(
            rsp_header
        )
        self.assertEqual(magic, PROTOCOL_MAGIC)
        self.assertEqual(version, PROTOCOL_VERSION)
        self.assertLessEqual(payload_len, MAX_PAYLOAD_LEN)

        rsp_payload = read_exact_pipe(pipe_h, payload_len)
        self.assertIsNotNone(rsp_payload, "Pipe closed unexpectedly while reading response payload")
        assert rsp_payload is not None

        frame, decode_status = decode_and_validate_packet(rsp_header, rsp_payload)
        self.assertEqual(decode_status, STATUS_SUCCESS)
        self.assertIsNotNone(frame)
        assert frame is not None
        return frame

    def _transact_cmd(self, msg_type: int, seq_id: int, payload: bytes = b"") -> PacketFrame:
        wire = encode_packet(msg_type, seq_id=seq_id, status=STATUS_SUCCESS, payload=payload)
        return self._transact_raw(wire)

    def test_01_ping_pong_roundtrip(self) -> None:
        client_ts = 0x0102030405060708
        rsp = self._transact_cmd(CMD_PING, seq_id=101, payload=PING_REQ_STRUCT.pack(client_ts))

        self.assertEqual(rsp.msg_type, RSP_PONG)
        self.assertEqual(rsp.seq_id, 101)
        self.assertEqual(rsp.status, STATUS_SUCCESS)
        self.assertEqual(len(rsp.payload), PONG_RSP_STRUCT.size)

        echoed_ts, server_uptime_ms = PONG_RSP_STRUCT.unpack(rsp.payload)
        self.assertEqual(echoed_ts, client_ts)
        self.assertGreaterEqual(server_uptime_ms, 0)

    def test_02_get_device_info_apple_t1(self) -> None:
        rsp = self._transact_cmd(CMD_GET_DEVICE_INFO, seq_id=102)

        self.assertEqual(rsp.msg_type, RSP_DEVICE_INFO)
        self.assertEqual(rsp.seq_id, 102)
        self.assertEqual(rsp.status, STATUS_SUCCESS)
        self.assertEqual(len(rsp.payload), DEVINFO_RSP_STRUCT.size)

        vid, pid, fw_maj, fw_min, width, height, tag = DEVINFO_RSP_STRUCT.unpack(rsp.payload)
        self.assertEqual(vid, APPLE_VID)
        self.assertEqual(pid, IBRIDGE_T1_PID)
        self.assertEqual((fw_maj, fw_min), (1, 4))
        self.assertEqual((width, height), (88, 88))
        self.assertEqual(tag.rstrip(b"\x00"), b"APPLE-T1-MESA")

    def test_03_capture_match_and_verify_hmac_token(self) -> None:
        cap_rsp = self._transact_cmd(
            CMD_CAPTURE_SAMPLE,
            seq_id=103,
            payload=CAPTURE_REQ_STRUCT.pack(SIM_MODE_MATCH),
        )
        self.assertEqual(cap_rsp.msg_type, RSP_CAPTURE_RESULT)
        self.assertEqual(cap_rsp.status, STATUS_SUCCESS)
        self.assertEqual(len(cap_rsp.payload), CAPTURE_RSP_STRUCT.size)

        finger_id, quality, reject_detail, flags, digest, token = CAPTURE_RSP_STRUCT.unpack(
            cap_rsp.payload
        )
        self.assertEqual(finger_id, 1)
        self.assertGreaterEqual(quality, 90)
        self.assertEqual(reject_detail, 0)
        self.assertEqual(flags & FLAG_ENCLAVE_SIGNED, FLAG_ENCLAVE_SIGNED)
        self.assertEqual(len(digest), 32)
        self.assertEqual(len(token), 32)
        self.assertNotEqual(token, b"\x00" * 32)

        # Submit captured digest + HMAC-SHA256 assertion token back for verification
        ver_rsp = self._transact_cmd(
            CMD_VERIFY_TOKEN,
            seq_id=104,
            payload=VERIFY_REQ_STRUCT.pack(finger_id, digest, token),
        )
        self.assertEqual(ver_rsp.msg_type, RSP_VERIFY_RESULT)
        self.assertEqual(ver_rsp.status, STATUS_SUCCESS)
        self.assertEqual(len(ver_rsp.payload), VERIFY_RSP_STRUCT.size)

        verified, _reserved = VERIFY_RSP_STRUCT.unpack(ver_rsp.payload)
        self.assertEqual(verified, 1)

    def test_04_verify_rejects_tampered_token(self) -> None:
        cap_rsp = self._transact_cmd(
            CMD_CAPTURE_SAMPLE,
            seq_id=105,
            payload=CAPTURE_REQ_STRUCT.pack(SIM_MODE_MATCH),
        )
        finger_id, _quality, _reject, _flags, digest, token = CAPTURE_RSP_STRUCT.unpack(
            cap_rsp.payload
        )

        tampered = bytearray(token)
        tampered[0] ^= 0x80

        ver_rsp = self._transact_cmd(
            CMD_VERIFY_TOKEN,
            seq_id=106,
            payload=VERIFY_REQ_STRUCT.pack(finger_id, digest, bytes(tampered)),
        )
        self.assertEqual(ver_rsp.msg_type, RSP_VERIFY_RESULT)
        self.assertEqual(ver_rsp.status, STATUS_AUTH_FAILED)
        verified, _ = VERIFY_RSP_STRUCT.unpack(ver_rsp.payload)
        self.assertEqual(verified, 0)

    def test_05_capture_non_match_and_error_modes(self) -> None:
        scenarios = (
            (SIM_MODE_NO_MATCH, STATUS_BAD_MATCH, 0),
            (SIM_MODE_POOR_QUALITY, STATUS_POOR_QUALITY, 5),
            (SIM_MODE_TIMEOUT, STATUS_TIMEOUT, 0),
        )
        for idx, (mode, expected_status, expected_reject) in enumerate(scenarios, start=107):
            rsp = self._transact_cmd(
                CMD_CAPTURE_SAMPLE,
                seq_id=idx,
                payload=CAPTURE_REQ_STRUCT.pack(mode),
            )
            self.assertEqual(rsp.msg_type, RSP_CAPTURE_RESULT)
            self.assertEqual(rsp.status, expected_status)
            finger_id, _quality, reject_detail, _flags, _digest, _token = CAPTURE_RSP_STRUCT.unpack(
                rsp.payload
            )
            self.assertEqual(finger_id, 0)
            self.assertEqual(reject_detail, expected_reject)

    def test_06_cancel_command(self) -> None:
        rsp = self._transact_cmd(CMD_CANCEL, seq_id=110)
        self.assertEqual(rsp.msg_type, RSP_ACK)
        self.assertEqual(rsp.status, STATUS_CANCELED)
        target_seq_id, _ = ACK_RSP_STRUCT.unpack(rsp.payload)
        self.assertEqual(target_seq_id, 110)

    def test_07_malformed_crc_over_pipe_returns_error_without_dropping_session(self) -> None:
        corrupt = bytearray(
            encode_packet(CMD_PING, seq_id=111, status=STATUS_SUCCESS, payload=PING_REQ_STRUCT.pack(42))
        )
        corrupt[HEADER_SIZE] ^= 0x5A  # Corrupt payload byte after CRC calculation

        rsp = self._transact_raw(bytes(corrupt))
        self.assertEqual(rsp.msg_type, RSP_ERROR)
        self.assertEqual(rsp.seq_id, 111)
        self.assertEqual(rsp.status, STATUS_CRC_MISMATCH)

        offending_op, detail_code = ERROR_RSP_STRUCT.unpack(rsp.payload)
        self.assertEqual(offending_op, CMD_PING)
        self.assertEqual(detail_code, STATUS_CRC_MISMATCH)

    def test_08_unsupported_opcode_returns_error(self) -> None:
        rsp = self._transact_cmd(0x00FE, seq_id=112)
        self.assertEqual(rsp.msg_type, RSP_ERROR)
        self.assertEqual(rsp.seq_id, 112)
        self.assertEqual(rsp.status, STATUS_UNSUPPORTED_CMD)

        offending_op, _ = ERROR_RSP_STRUCT.unpack(rsp.payload)
        self.assertEqual(offending_op, 0x00FE)

    def test_09_invalid_payload_length_for_ping_returns_error(self) -> None:
        rsp = self._transact_cmd(CMD_PING, seq_id=113, payload=b"\x01\x02\x03")
        self.assertEqual(rsp.msg_type, RSP_ERROR)
        self.assertEqual(rsp.seq_id, 113)
        self.assertEqual(rsp.status, STATUS_INVALID_FRAME)

    def test_10_invalid_magic_on_transient_client_does_not_crash_server(self) -> None:
        # Release the persistent session so the single-instance server recycles for the transient client
        if self.__class__.client_handle != win32file.INVALID_HANDLE_VALUE:
            win32file.CloseHandle(self.__class__.client_handle)
            self.__class__.client_handle = win32file.INVALID_HANDLE_VALUE

        transient_h = connect_pipe_with_retry(self.pipe_name)
        try:
            bad_header = HEADER_STRUCT.pack(
                0xDEADBEEF,  # Invalid magic
                PROTOCOL_VERSION,
                CMD_PING,
                114,
                STATUS_SUCCESS,
                0,
                0,
            )
            rsp = self._transact_raw(bad_header, handle=transient_h)
            self.assertEqual(rsp.msg_type, RSP_ERROR)
            self.assertEqual(rsp.status, STATUS_INVALID_FRAME)
        finally:
            win32file.CloseHandle(transient_h)

        # Reconnect a fresh session and confirm the server survived the corrupt client cleanly
        self.__class__.client_handle = connect_pipe_with_retry(self.pipe_name)
        follow_up = self._transact_cmd(CMD_PING, seq_id=115)
        self.assertEqual(follow_up.msg_type, RSP_PONG)
        self.assertEqual(follow_up.status, STATUS_SUCCESS)


if __name__ == "__main__":
    unittest.main(verbosity=2)