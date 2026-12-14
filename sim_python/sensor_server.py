r"""
Touch ID Enabler for Windows Boot Camp (t1-touchid-bootcamp-bridge)
Phase 1: Windows Named Pipe Biometric Sensor Simulator (sim_python/sensor_server.py)

Target Runtime : Python 3.11+ (Windows 10/11 x64)
Transport      : Win32 Named Pipe (\\.\pipe\TouchIDBridge), Byte-Stream Mode
Wire Protocol  : T1BI v1.0 (Little-Endian, 24-byte naturally aligned header + payload)

Header Wire Layout (24 bytes total, zero implicit padding):
  Offset  Size  Type      Field         Description
  ------  ----  --------  ------------  ---------------------------------------------
  0x00    4     uint32_t  magic         0x49423154 ("T1BI" in little-endian ASCII)
  0x04    2     uint16_t  version       0x0001 (Protocol version 1)
  0x06    2     uint16_t  msg_type      Command (0x00xx) or Response (0x80xx) opcode
  0x08    4     uint32_t  seq_id        Monotonic request/response sequence number
  0x0C    4     uint32_t  status        STATUS_* result code (0x00000000 = SUCCESS)
  0x10    4     uint32_t  payload_len   Byte length of payload (0 .. 1024)
  0x14    4     uint32_t  crc32         CRC-32 over header[0x00..0x14] + payload
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import logging
import signal
import struct
import sys
import threading
import time
import zlib
from dataclasses import dataclass
from typing import Optional

import pywintypes
import win32api
import win32con
import win32event
import win32file
import win32pipe
import winerror

# ------------------------------------------------------------------------------
# Protocol Constants & Framing Layout (Must match core_rust & driver_c17)
# ------------------------------------------------------------------------------

DEFAULT_PIPE_NAME: str = r"\\.\pipe\TouchIDBridge"
PIPE_BUFFER_SIZE: int = 4096
ACCEPT_POLL_TIMEOUT_MS: int = 250

PROTOCOL_MAGIC: int = 0x49423154  # "T1BI" (little-endian: 54 31 42 49)
PROTOCOL_VERSION: int = 0x0001
MAX_PAYLOAD_LEN: int = 1024

# 24-byte header struct: magic(I), version(H), msg_type(H), seq_id(I), status(I), payload_len(I), crc32(I)
HEADER_STRUCT = struct.Struct("<IHHIIII")
HEADER_SIZE: int = HEADER_STRUCT.size  # 24 bytes
CRC_COVERED_HEADER_BYTES: int = 20     # Offsets 0x00..0x14 (excludes trailing crc32 field)

# Payload structs (all little-endian, naturally aligned)
PING_REQ_STRUCT = struct.Struct("<Q")             # 8 bytes: client_timestamp_ms
PONG_RSP_STRUCT = struct.Struct("<QQ")            # 16 bytes: client_timestamp_ms, server_uptime_ms
DEVINFO_RSP_STRUCT = struct.Struct("<HHIIII16s")  # 32 bytes: vid, pid, fw_maj, fw_min, width, height, tag
CAPTURE_REQ_STRUCT = struct.Struct("<I")          # 4 bytes: sim_mode
CAPTURE_RSP_STRUCT = struct.Struct("<IIII32s32s") # 72 bytes: finger_id, quality, reject_detail, flags, digest, token
VERIFY_REQ_STRUCT = struct.Struct("<I32s32s")     # 68 bytes: finger_id, digest, token
VERIFY_RSP_STRUCT = struct.Struct("<II")          # 8 bytes: verified (1/0), reserved
ACK_RSP_STRUCT = struct.Struct("<II")             # 8 bytes: target_seq_id, reserved
ERROR_RSP_STRUCT = struct.Struct("<II")           # 8 bytes: offending_opcode, detail_code

# Command Opcodes (Client -> Server)
CMD_PING: int = 0x0001
CMD_GET_DEVICE_INFO: int = 0x0002
CMD_CAPTURE_SAMPLE: int = 0x0003
CMD_VERIFY_TOKEN: int = 0x0004
CMD_CANCEL: int = 0x0005
CMD_CLEAR_IDENTITIES: int = 0x0007

# Response Opcodes (Server -> Client)
RSP_PONG: int = 0x8001
RSP_DEVICE_INFO: int = 0x8002
RSP_CAPTURE_RESULT: int = 0x8003
RSP_VERIFY_RESULT: int = 0x8004
RSP_ACK: int = 0x8005
RSP_ERROR: int = 0x80FF

# Protocol & Sensor Status Codes
STATUS_SUCCESS: int = 0x00000000
STATUS_BAD_MATCH: int = 0x00000001
STATUS_POOR_QUALITY: int = 0x00000002
STATUS_TIMEOUT: int = 0x00000003
STATUS_CANCELED: int = 0x00000004
STATUS_INVALID_FRAME: int = 0xC0000001
STATUS_CRC_MISMATCH: int = 0xC0000002
STATUS_UNSUPPORTED_CMD: int = 0xC0000003
STATUS_AUTH_FAILED: int = 0xC0000004

# Simulated Capture Modes
SIM_MODE_MATCH: int = 0x01
SIM_MODE_NO_MATCH: int = 0x02
SIM_MODE_POOR_QUALITY: int = 0x03
SIM_MODE_TIMEOUT: int = 0x04

SIM_MODE_NAMES: dict[str, int] = {
    "match": SIM_MODE_MATCH,
    "nomatch": SIM_MODE_NO_MATCH,
    "poor": SIM_MODE_POOR_QUALITY,
    "timeout": SIM_MODE_TIMEOUT,
}

# Hardware Identifiers (Apple MacBook Pro A1707 T1 iBridge)
APPLE_VID: int = 0x05AC
IBRIDGE_T1_PID: int = 0x8600
FLAG_ENCLAVE_SIGNED: int = 0x00000001

# Deterministic Development Bridge Key (32 bytes) used for HMAC-SHA256 token verification
BRIDGE_HMAC_KEY: bytes = bytes.fromhex(
    "4170706c6554314d6573614272696467654b657956315f574244495f506f7274"
)

# Deterministic Enrolled Finger #1 Reference Template Digest (32 bytes)
ENROLLED_FINGER_1_DIGEST: bytes = hashlib.sha256(
    b"A1707-T1-MESA-ENROLLED-RIGHT-INDEX-FINGER-V1"
).digest()

# Deterministic Unenrolled Finger Sample Digest (32 bytes)
UNENROLLED_FINGER_DIGEST: bytes = hashlib.sha256(
    b"A1707-T1-MESA-UNENROLLED-GUEST-FINGER-V1"
).digest()


# ------------------------------------------------------------------------------
# Packet Codec & Cryptographic Token Helpers
# ------------------------------------------------------------------------------

@dataclass(frozen=True)
class PacketFrame:
    """Represents a decoded T1BI v1.0 wire packet."""
    version: int
    msg_type: int
    seq_id: int
    status: int
    payload: bytes


def compute_crc32(header_prefix_20b: bytes, payload: bytes) -> int:
    """Computes IEEE 802.3 CRC-32 over header[0:20] concatenated with payload."""
    crc = zlib.crc32(header_prefix_20b)
    crc = zlib.crc32(payload, crc)
    return crc & 0xFFFFFFFF


def compute_assertion_token(seq_id: int, finger_id: int, template_digest: bytes) -> bytes:
    """Computes a 32-byte HMAC-SHA256 biometric assertion token."""
    mac = hmac.new(BRIDGE_HMAC_KEY, digestmod=hashlib.sha256)
    mac.update(b"T1BI-ASSERT-V1")
    mac.update(struct.pack("<II", seq_id, finger_id))
    mac.update(template_digest)
    return mac.digest()


def encode_packet(msg_type: int, seq_id: int, status: int, payload: bytes = b"") -> bytes:
    """Serializes a T1BI v1.0 packet with little-endian framing and CRC-32."""
    if len(payload) > MAX_PAYLOAD_LEN:
        raise ValueError(f"Payload length {len(payload)} exceeds MAX_PAYLOAD_LEN ({MAX_PAYLOAD_LEN})")

    header_no_crc = HEADER_STRUCT.pack(
        PROTOCOL_MAGIC,
        PROTOCOL_VERSION,
        msg_type,
        seq_id,
        status,
        len(payload),
        0,
    )
    crc = compute_crc32(header_no_crc[:CRC_COVERED_HEADER_BYTES], payload)
    full_header = HEADER_STRUCT.pack(
        PROTOCOL_MAGIC,
        PROTOCOL_VERSION,
        msg_type,
        seq_id,
        status,
        len(payload),
        crc,
    )
    return full_header + payload


def decode_and_validate_packet(header_bytes: bytes, payload: bytes) -> tuple[Optional[PacketFrame], int]:
    """
    Validates a 24-byte header and payload buffer.
    Returns (PacketFrame, STATUS_SUCCESS) on success or (None, STATUS_*) on error.
    """
    if len(header_bytes) != HEADER_SIZE:
        return None, STATUS_INVALID_FRAME

    magic, version, msg_type, seq_id, status, payload_len, wire_crc = HEADER_STRUCT.unpack(header_bytes)

    if magic != PROTOCOL_MAGIC:
        return None, STATUS_INVALID_FRAME
    if version != PROTOCOL_VERSION:
        return None, STATUS_INVALID_FRAME
    if payload_len != len(payload) or payload_len > MAX_PAYLOAD_LEN:
        return None, STATUS_INVALID_FRAME

    expected_crc = compute_crc32(header_bytes[:CRC_COVERED_HEADER_BYTES], payload)
    if wire_crc != expected_crc:
        return None, STATUS_CRC_MISMATCH

    return PacketFrame(
        version=version,
        msg_type=msg_type,
        seq_id=seq_id,
        status=status,
        payload=payload,
    ), STATUS_SUCCESS


# ------------------------------------------------------------------------------
# Win32 Overlapped Named Pipe Transport Helpers
# ------------------------------------------------------------------------------

def read_exact_pipe(pipe_handle: int, num_bytes: int) -> Optional[bytes]:
    """
    Reads exactly `num_bytes` from a Win32 Named Pipe handle.
    Returns None cleanly if the client disconnects (broken pipe / EOF).
    """
    if num_bytes == 0:
        return b""

    chunks: list[bytes] = []
    remaining = num_bytes

    while remaining > 0:
        try:
            hr, data = win32file.ReadFile(pipe_handle, remaining)
        except pywintypes.error as exc:
            if exc.winerror in (
                winerror.ERROR_BROKEN_PIPE,
                winerror.ERROR_PIPE_NOT_CONNECTED,
                winerror.ERROR_NO_DATA,
            ):
                return None
            raise

        if not data:
            return None

        chunks.append(data)
        remaining -= len(data)

    return b"".join(chunks)


def write_all_pipe(pipe_handle: int, data: bytes) -> bool:
    """
    Writes the complete `data` buffer to a Win32 Named Pipe handle.
    Returns False if the client disconnected mid-write.
    """
    view = memoryview(data)
    total_sent = 0
    total_len = len(data)

    while total_sent < total_len:
        try:
            _, written = win32file.WriteFile(pipe_handle, view[total_sent:])
        except pywintypes.error as exc:
            if exc.winerror in (
                winerror.ERROR_BROKEN_PIPE,
                winerror.ERROR_PIPE_NOT_CONNECTED,
                winerror.ERROR_NO_DATA,
            ):
                return False
            raise

        if written <= 0:
            return False
        total_sent += written

    win32file.FlushFileBuffers(pipe_handle)
    return True


# ------------------------------------------------------------------------------
# Simulated T1 Biometric Sensor Request Dispatcher
# ------------------------------------------------------------------------------

class TouchIDSensorServer:
    """Stateful simulator for the Apple T1 Mesa biometric bridge over Named Pipes."""

    def __init__(self, pipe_name: str, default_sim_mode: int, verbose: bool = False) -> None:
        self.pipe_name = pipe_name
        self.default_sim_mode = default_sim_mode
        self.verbose = verbose
        self.start_time_monotonic = time.monotonic()
        self.running = True
        self.last_issued_seq_id: int = 0
        self.last_issued_token: bytes = b"\x00" * 32

    def uptime_ms(self) -> int:
        return int((time.monotonic() - self.start_time_monotonic) * 1000)

    def handle_frame(self, frame: PacketFrame) -> bytes:
        """Processes a validated T1BI command frame and returns an encoded response frame."""
        cmd = frame.msg_type
        seq = frame.seq_id

        if cmd == CMD_PING:
            client_ts = 0
            if len(frame.payload) == PING_REQ_STRUCT.size:
                (client_ts,) = PING_REQ_STRUCT.unpack(frame.payload)
            elif len(frame.payload) != 0:
                err_payload = ERROR_RSP_STRUCT.pack(cmd, len(frame.payload))
                return encode_packet(RSP_ERROR, seq, STATUS_INVALID_FRAME, err_payload)

            rsp_payload = PONG_RSP_STRUCT.pack(client_ts, self.uptime_ms())
            return encode_packet(RSP_PONG, seq, STATUS_SUCCESS, rsp_payload)

        if cmd == CMD_GET_DEVICE_INFO:
            if len(frame.payload) != 0:
                err_payload = ERROR_RSP_STRUCT.pack(cmd, len(frame.payload))
                return encode_packet(RSP_ERROR, seq, STATUS_INVALID_FRAME, err_payload)

            rsp_payload = DEVINFO_RSP_STRUCT.pack(
                APPLE_VID,
                IBRIDGE_T1_PID,
                1,
                4,
                88,
                88,
                b"APPLE-T1-MESA\x00\x00\x00",
            )
            return encode_packet(RSP_DEVICE_INFO, seq, STATUS_SUCCESS, rsp_payload)

        if cmd == CMD_CAPTURE_SAMPLE:
            sim_mode = self.default_sim_mode
            if len(frame.payload) == CAPTURE_REQ_STRUCT.size:
                (requested_mode,) = CAPTURE_REQ_STRUCT.unpack(frame.payload)
                if requested_mode != 0:
                    sim_mode = requested_mode
            elif len(frame.payload) != 0:
                err_payload = ERROR_RSP_STRUCT.pack(cmd, len(frame.payload))
                return encode_packet(RSP_ERROR, seq, STATUS_INVALID_FRAME, err_payload)

            return self._build_capture_response(seq, sim_mode)

        if cmd == CMD_VERIFY_TOKEN:
            if len(frame.payload) != VERIFY_REQ_STRUCT.size:
                err_payload = ERROR_RSP_STRUCT.pack(cmd, len(frame.payload))
                return encode_packet(RSP_ERROR, seq, STATUS_INVALID_FRAME, err_payload)

            finger_id, digest, candidate_token = VERIFY_REQ_STRUCT.unpack(frame.payload)
            expected_token = compute_assertion_token(self.last_issued_seq_id, finger_id, digest)
            is_valid = (
                finger_id == 1
                and hmac.compare_digest(digest, ENROLLED_FINGER_1_DIGEST)
                and hmac.compare_digest(candidate_token, expected_token)
            )
            status = STATUS_SUCCESS if is_valid else STATUS_AUTH_FAILED
            rsp_payload = VERIFY_RSP_STRUCT.pack(1 if is_valid else 0, 0)
            return encode_packet(RSP_VERIFY_RESULT, seq, status, rsp_payload)

        if cmd == CMD_CANCEL:
            rsp_payload = ACK_RSP_STRUCT.pack(seq, 0)
            return encode_packet(RSP_ACK, seq, STATUS_CANCELED, rsp_payload)

        if cmd == CMD_CLEAR_IDENTITIES:
            rsp_payload = ACK_RSP_STRUCT.pack(seq, 0)
            return encode_packet(RSP_ACK, seq, STATUS_SUCCESS, rsp_payload)

        err_payload = ERROR_RSP_STRUCT.pack(cmd, 0)
        return encode_packet(RSP_ERROR, seq, STATUS_UNSUPPORTED_CMD, err_payload)

    def _build_capture_response(self, seq_id: int, sim_mode: int) -> bytes:
        """Constructs a simulated Touch ID capture result packet for the requested mode."""
        if sim_mode == SIM_MODE_MATCH:
            digest = ENROLLED_FINGER_1_DIGEST
            token = compute_assertion_token(seq_id, 1, digest)
            self.last_issued_seq_id = seq_id
            self.last_issued_token = token
            payload = CAPTURE_RSP_STRUCT.pack(
                1,                    # finger_id = 1 (enrolled right index)
                96,                   # image_quality = 96/100
                0,                    # reject_detail = 0 (WINBIO_REJECT_DETAIL_NONE)
                FLAG_ENCLAVE_SIGNED,  # flags
                digest,
                token,
            )
            return encode_packet(RSP_CAPTURE_RESULT, seq_id, STATUS_SUCCESS, payload)

        if sim_mode == SIM_MODE_NO_MATCH:
            digest = UNENROLLED_FINGER_DIGEST
            token = compute_assertion_token(seq_id, 0, digest)
            payload = CAPTURE_RSP_STRUCT.pack(
                0,                    # finger_id = 0 (unenrolled)
                91,                   # image_quality = 91/100
                0,                    # reject_detail = 0
                FLAG_ENCLAVE_SIGNED,
                digest,
                token,
            )
            return encode_packet(RSP_CAPTURE_RESULT, seq_id, STATUS_BAD_MATCH, payload)

        if sim_mode == SIM_MODE_POOR_QUALITY:
            payload = CAPTURE_RSP_STRUCT.pack(
                0,
                32,                   # image_quality = 32/100
                5,                    # reject_detail = 5 (poor image quality)
                0,
                b"\x00" * 32,
                b"\x00" * 32,
            )
            return encode_packet(RSP_CAPTURE_RESULT, seq_id, STATUS_POOR_QUALITY, payload)

        if sim_mode == SIM_MODE_TIMEOUT:
            payload = CAPTURE_RSP_STRUCT.pack(
                0,
                0,
                0,
                0,
                b"\x00" * 32,
                b"\x00" * 32,
            )
            return encode_packet(RSP_CAPTURE_RESULT, seq_id, STATUS_TIMEOUT, payload)

        err_payload = ERROR_RSP_STRUCT.pack(CMD_CAPTURE_SAMPLE, sim_mode)
        return encode_packet(RSP_ERROR, seq_id, STATUS_INVALID_FRAME, err_payload)

    def _create_pipe_instance(self) -> int:
        """Creates a Win32 Named Pipe server instance with overlapped I/O enabled."""
        import win32security

        sd = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            "D:(A;;GA;;;SY)(A;;GA;;;BA)",
            win32security.SDDL_REVISION_1,
        )
        sa = win32security.SECURITY_ATTRIBUTES()
        sa.SECURITY_DESCRIPTOR = sd
        sa.bInheritHandle = False

        handle = win32pipe.CreateNamedPipe(
            self.pipe_name,
            win32con.PIPE_ACCESS_DUPLEX | win32file.FILE_FLAG_OVERLAPPED,
            win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT,
            win32pipe.PIPE_UNLIMITED_INSTANCES,
            PIPE_BUFFER_SIZE,
            PIPE_BUFFER_SIZE,
            0,
            sa,
        )
        if handle == win32file.INVALID_HANDLE_VALUE:
            raise RuntimeError(f"CreateNamedPipe failed for {self.pipe_name}")
        return handle

    def _wait_for_client(self, pipe_handle: int) -> bool:
        """
        Waits for a Named Pipe client connection using overlapped events so Python
        can process Ctrl+C (SIGINT) cleanly every ACCEPT_POLL_TIMEOUT_MS.
        """
        overlapped = pywintypes.OVERLAPPED()
        overlapped.hEvent = win32event.CreateEvent(None, True, False, None)
        try:
            try:
                hr = win32pipe.ConnectNamedPipe(pipe_handle, overlapped)
            except pywintypes.error as exc:
                if exc.winerror == winerror.ERROR_PIPE_CONNECTED:
                    return True
                if exc.winerror == winerror.ERROR_IO_PENDING:
                    hr = winerror.ERROR_IO_PENDING
                else:
                    raise

            if hr == 0:
                return True

            while self.running:
                wait_rc = win32event.WaitForSingleObject(overlapped.hEvent, ACCEPT_POLL_TIMEOUT_MS)
                if wait_rc == win32event.WAIT_OBJECT_0:
                    win32file.GetOverlappedResult(pipe_handle, overlapped, False)
                    return True
                if wait_rc != win32event.WAIT_TIMEOUT:
                    return False

            win32file.CancelIo(pipe_handle)
            return False
        finally:
            win32api.CloseHandle(overlapped.hEvent)

    def _serve_client_session(self, pipe_handle: int) -> None:
        """Processes framed T1BI packets from a connected client until EOF or disconnect."""
        logging.info("Client connected to %s", self.pipe_name)
        while self.running:
            header_bytes = read_exact_pipe(pipe_handle, HEADER_SIZE)
            if header_bytes is None:
                logging.info("Client disconnected from %s", self.pipe_name)
                return

            if len(header_bytes) < HEADER_SIZE:
                logging.warning("Truncated header (%d bytes); closing session", len(header_bytes))
                return

            magic, version, msg_type, seq_id, _status, payload_len, _crc = HEADER_STRUCT.unpack(
                header_bytes
            )

            if magic != PROTOCOL_MAGIC or version != PROTOCOL_VERSION or payload_len > MAX_PAYLOAD_LEN:
                logging.warning(
                    "Invalid header framing (magic=0x%08X, ver=%d, len=%d); returning RSP_ERROR",
                    magic,
                    version,
                    payload_len,
                )
                err_rsp = encode_packet(
                    RSP_ERROR,
                    seq_id,
                    STATUS_INVALID_FRAME,
                    ERROR_RSP_STRUCT.pack(msg_type, payload_len),
                )
                write_all_pipe(pipe_handle, err_rsp)
                return

            payload = read_exact_pipe(pipe_handle, payload_len)
            if payload is None:
                logging.warning("Client disconnected mid-payload (seq=%d)", seq_id)
                return

            if self.verbose:
                logging.debug("RX [%dB]: %s", HEADER_SIZE + payload_len, (header_bytes + payload).hex())

            frame, decode_status = decode_and_validate_packet(header_bytes, payload)
            if frame is None:
                logging.warning("Packet validation failed (seq=%d, status=0x%08X)", seq_id, decode_status)
                err_rsp = encode_packet(
                    RSP_ERROR,
                    seq_id,
                    decode_status,
                    ERROR_RSP_STRUCT.pack(msg_type, decode_status),
                )
                if not write_all_pipe(pipe_handle, err_rsp):
                    return
                continue

            response_bytes = self.handle_frame(frame)
            if self.verbose:
                logging.debug("TX [%dB]: %s", len(response_bytes), response_bytes.hex())

            if not write_all_pipe(pipe_handle, response_bytes):
                logging.info("Client closed pipe before response delivery (seq=%d)", seq_id)
                return

            logging.info(
                "Handled cmd=0x%04X seq=%d -> %d-byte response",
                frame.msg_type,
                frame.seq_id,
                len(response_bytes),
            )

    def _run_client_worker(self, pipe_handle: int) -> None:
        try:
            self._serve_client_session(pipe_handle)
            try:
                win32pipe.DisconnectNamedPipe(pipe_handle)
            except pywintypes.error:
                pass
        finally:
            try:
                win32api.CloseHandle(pipe_handle)
            except pywintypes.error:
                pass

    def _serve_and_close_session(self, pipe_handle: int) -> None:
        try:
            self._serve_client_session(pipe_handle)
        finally:
            try:
                win32pipe.DisconnectNamedPipe(pipe_handle)
            except Exception:
                pass
            try:
                win32api.CloseHandle(pipe_handle)
            except Exception:
                pass

    def serve_forever(self, single_session: bool = False) -> None:
        """Accepts Named Pipe clients concurrently so out-of-band CMD_CANCEL never blocks."""
        logging.info(
            "TouchIDSensorServer listening on %s (default_mode=0x%02X, multi_client=%s)",
            self.pipe_name,
            self.default_sim_mode,
            not single_session,
        )
        while self.running:
            pipe_handle = self._create_pipe_instance()
            if not self._wait_for_client(pipe_handle):
                try:
                    win32api.CloseHandle(pipe_handle)
                except Exception:
                    pass
                continue

            if single_session:
                self._serve_and_close_session(pipe_handle)
                break

            threading.Thread(
                target=self._serve_and_close_session,
                args=(pipe_handle,),
                name="t1-pipe-client",
                daemon=True,
            ).start()


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Windows Named Pipe Touch ID Sensor Simulator (Apple T1 iBridge Bridge)"
    )
    parser.add_argument(
        "--pipe-name",
        default=DEFAULT_PIPE_NAME,
        help=f"Win32 Named Pipe path (default: {DEFAULT_PIPE_NAME})",
    )
    parser.add_argument(
        "--default-mode",
        choices=tuple(SIM_MODE_NAMES.keys()),
        default="match",
        help="Default simulated Touch ID capture outcome when request payload is omitted (default: match)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Exit cleanly after serving a single client session",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable hex-level wire packet logging",
    )
    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
    )

    server = TouchIDSensorServer(
        pipe_name=args.pipe_name,
        default_sim_mode=SIM_MODE_NAMES[args.default_mode],
        verbose=args.verbose,
    )

    def _handle_sigint(_signum: int, _frame: object) -> None:
        logging.info("Shutdown signal received; closing Named Pipe listener...")
        server.running = False

    signal.signal(signal.SIGINT, _handle_sigint)
    signal.signal(signal.SIGTERM, _handle_sigint)

    try:
        server.serve_forever(single_session=args.once)
    except KeyboardInterrupt:
        server.running = False

    return 0


if __name__ == "__main__":
    sys.exit(main())