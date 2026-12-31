r"""
Touch ID Enabler for Windows Boot Camp (t1-touchid-bootcamp-bridge)
User-Mode T1 iBridge Hardware, CDC-NCM IPv6, BridgeXPC & FDRData Bridge (sim_python/t1_live_bridge.py)

Modes:
  offline   : Loads and verifies fdr_backup\FDRData, then serves \\.\pipe\TouchIDBridge
              in ring 3 with zero hardware calls (default, 100% safe).
  usb-probe : Read-only registry and WinUSB endpoint probe on 0x05AC:0x8600 MI_04/MI_05/MI_07.
  live-t1   : Drives CDC-NCM (NTH16/NDP16) + IPv6 link-local + TCP directly over WinUSB
              (MI_04 / MI_05 Alt 1), multiplexing TCP 52032 (bkremoted) and TCP 61500
              (xartstorageremoted), and bridges live Touch ID to \\.\pipe\TouchIDBridge.
  live-usb  : Alias for live-t1.
"""

from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
import hashlib
import json
import logging
import logging.handlers
import os
import pathlib
import plistlib
import random
import signal
import struct
import sys
import threading
import time
import uuid
import winreg
from dataclasses import dataclass
from typing import Any, Optional

from sep_acm_helper import T1SepKeybagAcmLease, encode_bk_authorization, publish_keybag_first_unlock

from sensor_server import (
    ACK_RSP_STRUCT,
    APPLE_VID,
    CAPTURE_RSP_STRUCT,
    CMD_CANCEL,
    CMD_CLEAR_IDENTITIES,
    CMD_CAPTURE_SAMPLE,
    CMD_GET_DEVICE_INFO,
    CMD_PING,
    DEFAULT_PIPE_NAME,
    DEVINFO_RSP_STRUCT,
    ENROLLED_FINGER_1_DIGEST,
    ERROR_RSP_STRUCT,
    FLAG_ENCLAVE_SIGNED,
    IBRIDGE_T1_PID,
    PING_REQ_STRUCT,
    PONG_RSP_STRUCT,
    RSP_ACK,
    RSP_CAPTURE_RESULT,
    RSP_DEVICE_INFO,
    RSP_ERROR,
    RSP_PONG,
    SIM_MODE_NAMES,
    STATUS_BAD_MATCH,
    STATUS_INVALID_FRAME,
    STATUS_SUCCESS,
    STATUS_CANCELED,
    STATUS_TIMEOUT,
    UNENROLLED_FINGER_DIGEST,
    PacketFrame,
    TouchIDSensorServer,
    compute_assertion_token,
    encode_packet,
)

SIM_MODE_ENROLL: int = 5
CAPTURE_REQ_STRUCT = struct.Struct("<I")

# ------------------------------------------------------------------------------
# Paths & Hardware / Protocol Constants (Apple T1 iBridge1,1 on MacBookPro14,3)
# ------------------------------------------------------------------------------

DEFAULT_FDR_PATH = (
    pathlib.Path(__file__).resolve().parent.parent / "fdr_backup" / "FDRData"
)
DEFAULT_XART_PATH = (
    pathlib.Path(__file__).resolve().parent.parent / "fdr_backup" / "record.xart"
)
DEFAULT_VOLUME_UUID_PATH = (
    pathlib.Path(__file__).resolve().parent.parent / "fdr_backup" / "volume.uuid"
)

NCM_CTRL_INTERFACE: int = 4
NCM_DATA_INTERFACE: int = 5
NCM_EP_BULK_IN: int = 0x86
NCM_EP_BULK_OUT: int = 0x04

MESA_INTERFACE_NUM: int = 7
MESA_EP_BULK_OUT: int = 0x05
MESA_EP_BULK_IN: int = 0x88
TARGET_USB_CONFIG: int = 2

HOST_MAC: bytes = bytes.fromhex("acde48001122")
PEER_MAC: bytes = bytes.fromhex("acde48334455")
HOST_IPV6: bytes = bytes.fromhex("fe80000000000000aede48fffe001122")
PEER_IPV6: bytes = bytes.fromhex("fe80000000000000aede48fffe334455")

BIOMETRIC_SERVICE_PORT: int = 52032
XART_SERVICE_PORT: int = 61500
BRIDGEXPC_PROCESS_NAME: str = "t1-touchid"

# CDC-NCM Framing (12-byte NTH16 + 16-byte NDP16)
NTH16_SIG: int = 0x484D434E  # "NCMH"
NDP16_SIG: int = 0x304D434E  # "NCM0"
NTH16_STRUCT = struct.Struct("<IHHHH")
NDP16_HEADER_STRUCT = struct.Struct("<IHH")
NDP16_ENTRY_STRUCT = struct.Struct("<HH")
NTB_PARAMETERS_STRUCT = struct.Struct("<HHIHHHHIHHHH")

# BridgeXPC Wire Framing (16-byte header: magic, version, msg_type, body_len)
BRIDGEXPC_MAGIC: int = 0xB892
BRIDGEXPC_VERSION: int = 1
FRAME_HELLO: int = 1
FRAME_BINARY_PLIST: int = 2
FRAME_HEADER_STRUCT = struct.Struct("<HHIQ")
MAX_FRAME_BODY_LEN: int = 16 * 1024 * 1024
BRIDGEXPC_NIL: str = "d4161201-daf5-4bbd-ae4f-9bf319fabbe0"

# BridgeXPC RPC Ordinals
RPC_PROTOCOL_VERSION: int = 1
RPC_ORD_SET_CLIENT_VERSION: int = 1
RPC_ORD_BIOMETRIC_CMD: int = 3
RPC_ORD_SERVICE_STATUS: tuple[int, int] = (9, 10)

# BiometricKit Command Header & Opcodes ("MB" = 0x4D42)
BIOMETRIC_MAGIC: int = 0x4D42
BIOMETRIC_VERSION: int = 1
BIOMETRIC_CMD_HEADER = struct.Struct("<HHHH")

CMD_BK_START_ENROLLMENT: int = 0x03
CMD_BK_START_MATCH: int = 0x04
CMD_BK_CANCEL_OPERATION: int = 0x0C
CMD_BK_REMOVE_IDENTITY: int = 0x0D
CMD_BK_CONTINUE_ENROLLMENT: int = 0x0E
CMD_BK_GET_CALIBRATION_STATUS: int = 0x1D
CMD_BK_LOAD_CALIBRATION: int = 0x20
CMD_BK_GET_MODULE_SERIAL: int = 0x22
CMD_BK_GET_DAEMON_INFO: int = 0x28
CMD_BK_GET_IDENTITIES: int = 0x42
CMD_BK_IS_XART_AVAILABLE: int = 0x4C

# Mesa Service-Status Callback Constants
MESA_SERVICE_MESSAGE: int = 0xE3FF8000
MESA_ENROLLMENT_STATUS: int = 0xE3FF8001
MESA_MATCH_RESULT: int = 0xE3FF8002
MESA_ENROLLMENT_COMPLETE: int = 0xE3FF8003
MESA_MESSAGE_HEADER = struct.Struct("<QIIQQQ")  # 48 bytes: res, status, msg_type, ts, in_val, payload_len
MESA_ENROLLMENT_CONTINUE_MIN: int = 0x64
MESA_ENROLLMENT_CONTINUE_MAX: int = 0x163
MESA_MATCH_RESULT_MIN_SIZE: int = 0x0C70
IDENTITY_V1_SIZE: int = 20

# xART Storage Listener Constants (TCP 61500)
XART_FETCH_COMMAND: int = 100
XART_SAVE_COMMAND: int = 150
XART_MAX_RECORD_LEN: int = 0x3FEF
XART_UINT64_KEY: str = "__com.apple.BridgeXPC.uint64"

REQUIRED_FDR_PREFIXES: tuple[str, ...] = (
    "hop0-",
    "FSCl-",
    "NvMR-",
    "scrt-",
    "seal-",
    "ccrt-",
    "trustobject-",
)


# ------------------------------------------------------------------------------
# Factory Calibration Archive (FDRData)
# ------------------------------------------------------------------------------

@dataclass(frozen=True)
class FDRRecord:
    key: str
    tag: str
    data: bytes
    sha256_hex: str


class FDRDataArchive:
    """Read-only loader and validator for Apple's per-unit FDRData XML plist."""

    def __init__(self, fdr_path: pathlib.Path) -> None:
        self.fdr_path = fdr_path
        self.records: dict[str, FDRRecord] = {}
        self.board_serial: str = "UNKNOWN"
        self.chip_ecid_tag: str = "UNKNOWN"
        self._load()

    def _load(self) -> None:
        if not self.fdr_path.is_file():
            raise FileNotFoundError(f"FDRData backup not found at: {self.fdr_path}")

        raw_bytes = self.fdr_path.read_bytes()
        parsed = plistlib.loads(raw_bytes)
        if not isinstance(parsed, dict):
            raise ValueError("FDRData root plist is not a dictionary")

        for key, value in parsed.items():
            if not isinstance(value, bytes):
                continue
            tag = value[6:10].decode("ascii", errors="replace") if len(value) >= 10 else "raw"
            digest = hashlib.sha256(value).hexdigest()
            self.records[key] = FDRRecord(key=key, tag=tag, data=value, sha256_hex=digest)

            if key.startswith("hop0-"):
                self.board_serial = key.split("-", 1)[1]
            elif key.startswith("scrt-"):
                self.chip_ecid_tag = key.split("-", 1)[1]

        missing = [
            prefix
            for prefix in REQUIRED_FDR_PREFIXES
            if not any(k.startswith(prefix) for k in self.records)
        ]
        if missing:
            raise ValueError(f"FDRData missing required factory records: {missing}")

    def get_by_prefix(self, prefix: str) -> Optional[FDRRecord]:
        for key, rec in self.records.items():
            if key.startswith(prefix):
                return rec
        return None

    def total_payload_bytes(self) -> int:
        return sum(len(r.data) for r in self.records.values())

    def log_summary(self) -> None:
        logging.info(
            "Loaded FDRData (%d records, %d bytes) | Serial=%s | T1=%s",
            len(self.records),
            self.total_payload_bytes(),
            self.board_serial,
            self.chip_ecid_tag,
        )
        for rec in sorted(self.records.values(), key=lambda r: r.key):
            logging.debug(
                "  FDR %-32s tag=%-4s size=%6dB sha256=%s...",
                rec.key,
                rec.tag,
                len(rec.data),
                rec.sha256_hex[:12],
            )


# ------------------------------------------------------------------------------
# WinUSB Device Discovery & CDC-NCM Link (MI_04 + MI_05 Alt 1)
# ------------------------------------------------------------------------------

class _WINUSB_SETUP_PACKET(ctypes.Structure):
    _pack_ = 1
    _fields_ = [
        ("RequestType", ctypes.c_ubyte),
        ("Request", ctypes.c_ubyte),
        ("Value", ctypes.c_ushort),
        ("Index", ctypes.c_ushort),
        ("Length", ctypes.c_ushort),
    ]


class WinUsbApi:
    """Thin ctypes binding around kernel32.dll and winusb.dll."""

    def __init__(self) -> None:
        self.kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        self.winusb = ctypes.WinDLL("winusb.dll", use_last_error=True)

        self.kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
            wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
        ]
        self.kernel32.CreateFileW.restype = wintypes.HANDLE
        self.kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        self.kernel32.CloseHandle.restype = wintypes.BOOL

        self.winusb.WinUsb_Initialize.argtypes = [wintypes.HANDLE, ctypes.POINTER(ctypes.c_void_p)]
        self.winusb.WinUsb_Initialize.restype = wintypes.BOOL
        self.winusb.WinUsb_Free.argtypes = [ctypes.c_void_p]
        self.winusb.WinUsb_Free.restype = wintypes.BOOL
        self.winusb.WinUsb_SetCurrentAlternateSetting.argtypes = [ctypes.c_void_p, ctypes.c_ubyte]
        self.winusb.WinUsb_SetCurrentAlternateSetting.restype = wintypes.BOOL
        self.winusb.WinUsb_ControlTransfer.argtypes = [
            ctypes.c_void_p, _WINUSB_SETUP_PACKET, ctypes.c_void_p, wintypes.ULONG,
            ctypes.POINTER(wintypes.ULONG), ctypes.c_void_p,
        ]
        self.winusb.WinUsb_ControlTransfer.restype = wintypes.BOOL
        self.winusb.WinUsb_SetPipePolicy.argtypes = [
            ctypes.c_void_p, ctypes.c_ubyte, wintypes.ULONG, wintypes.ULONG, ctypes.c_void_p,
        ]
        self.winusb.WinUsb_SetPipePolicy.restype = wintypes.BOOL
        self.winusb.WinUsb_WritePipe.argtypes = [
            ctypes.c_void_p, ctypes.c_ubyte, ctypes.c_void_p, wintypes.ULONG,
            ctypes.POINTER(wintypes.ULONG), ctypes.c_void_p,
        ]
        self.winusb.WinUsb_WritePipe.restype = wintypes.BOOL
        self.winusb.WinUsb_ReadPipe.argtypes = [
            ctypes.c_void_p, ctypes.c_ubyte, ctypes.c_void_p, wintypes.ULONG,
            ctypes.POINTER(wintypes.ULONG), ctypes.c_void_p,
        ]
        self.winusb.WinUsb_ReadPipe.restype = wintypes.BOOL


def find_winusb_interface_paths(vid: int, pid: int, mi: int) -> list[str]:
    """Scans DeviceClasses registry keys for all matching USB interface device paths."""
    target = f"vid_{vid:04x}&pid_{pid:04x}&mi_{mi:02d}"
    base = r"SYSTEM\CurrentControlSet\Control\DeviceClasses"
    paths: list[str] = []
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as root:
        g_idx = 0
        while True:
            try:
                guid_name = winreg.EnumKey(root, g_idx)
                g_idx += 1
            except OSError:
                break
            try:
                with winreg.OpenKey(root, guid_name) as g_key:
                    d_idx = 0
                    while True:
                        try:
                            dev_name = winreg.EnumKey(g_key, d_idx)
                            d_idx += 1
                        except OSError:
                            break
                        if target in dev_name.lower() and dev_name.startswith("##?#"):
                            paths.append(r"\\?" + "\\" + dev_name[4:])
            except OSError:
                continue
    return paths


class T1MesaUsbTransport:
    """Read-only registry/WinUSB probe helper for Apple T1 iBridge (0x05AC:0x8600)."""

    def __init__(self, vid: int = APPLE_VID, pid: int = IBRIDGE_T1_PID) -> None:
        self.vid = vid
        self.pid = pid

    def probe_readonly(self) -> dict[str, object]:
        return {
            "vid": hex(self.vid),
            "pid": hex(self.pid),
            "active_config": TARGET_USB_CONFIG,
            "mi04_paths": find_winusb_interface_paths(self.vid, self.pid, NCM_CTRL_INTERFACE),
            "mi05_paths": find_winusb_interface_paths(self.vid, self.pid, NCM_DATA_INTERFACE),
            "mi07_paths": find_winusb_interface_paths(self.vid, self.pid, MESA_INTERFACE_NUM),
        }


class WinUsbNcmLink:
    """User-space CDC-NCM (NTH16/NDP16) Ethernet link over WinUSB MI_04 and MI_05 Alt 1."""

    def __init__(self, vid: int = APPLE_VID, pid: int = IBRIDGE_T1_PID) -> None:
        self.vid = vid
        self.pid = pid
        self.api = WinUsbApi()
        self.h_dev4 = None
        self.h_usb4 = ctypes.c_void_p()
        self.h_dev5 = None
        self.h_usb5 = ctypes.c_void_p()
        self.tx_seq: int = 1
        self.in_max: int = 12144
        self.out_max: int = 12144
        self.out_align: int = 4
        self.io_lock = threading.Lock()

    def _open_interface(self, mi: int) -> tuple[int, ctypes.c_void_p, str]:
        candidates = find_winusb_interface_paths(self.vid, self.pid, mi)
        if not candidates:
            raise RuntimeError(f"MI_{mi:02d} device path not found in registry")
        last_err = 0
        for path in candidates:
            h_dev = self.api.kernel32.CreateFileW(
                path, 0xC0000000, 3, None, 3, 0x40000000, None
            )
            if not h_dev or h_dev == ctypes.c_void_p(-1).value:
                last_err = ctypes.get_last_error()
                continue
            h_usb = ctypes.c_void_p()
            if self.api.winusb.WinUsb_Initialize(h_dev, ctypes.byref(h_usb)):
                return h_dev, h_usb, path
            last_err = ctypes.get_last_error()
            self.api.kernel32.CloseHandle(h_dev)
        raise OSError(last_err, f"Failed to open WinUSB handle on MI_{mi:02d} (tried {candidates})")

    def _ctrl_transfer(
        self, req_type: int, request: int, value: int, index: int, data: bytes = b"", read_len: int = 0
    ) -> bytes:
        length = read_len if read_len > 0 else len(data)
        pkt = _WINUSB_SETUP_PACKET(req_type, request, value, index, length)
        buf = ctypes.create_string_buffer(length) if length > 0 else None
        if data and buf is not None:
            ctypes.memmove(buf, data, len(data))
        transferred = wintypes.ULONG(0)
        ok = self.api.winusb.WinUsb_ControlTransfer(
            self.h_usb4, pkt, buf, length, ctypes.byref(transferred), None
        )
        if not ok:
            raise OSError(ctypes.get_last_error(), f"WinUsb_ControlTransfer(0x{request:02X}) failed")
        if read_len > 0 and buf is not None:
            return buf.raw[: transferred.value]
        return b""

    def open(self) -> None:
        self.h_dev4, self.h_usb4, path4 = self._open_interface(NCM_CTRL_INTERFACE)
        try:
            self.h_dev5, self.h_usb5, path5 = self._open_interface(NCM_DATA_INTERFACE)
        except Exception:
            self.close()
            raise

        logging.info("Opened WinUSB CDC-NCM Control (MI_04): %s", path4)
        logging.info("Opened WinUSB CDC-NCM Data    (MI_05): %s", path5)

        ntb_raw = self._ctrl_transfer(0xA1, 0x80, 0, NCM_CTRL_INTERFACE, read_len=28)
        if len(ntb_raw) >= 28:
            (
                _len, _fmts, self.in_max, _in_div, _in_rem, _in_align,
                _pad, self.out_max, _out_div, _out_rem, self.out_align, _max_dg,
            ) = NTB_PARAMETERS_STRUCT.unpack_from(ntb_raw, 0)
            self.out_align = max(4, self.out_align)

        target_in = min(self.in_max, 12144)
        self._ctrl_transfer(0x21, 0x86, 0, NCM_CTRL_INTERFACE, data=struct.pack("<I", target_in))

        if not self.api.winusb.WinUsb_SetCurrentAlternateSetting(self.h_usb5, 1):
            raise OSError(ctypes.get_last_error(), "WinUsb_SetCurrentAlternateSetting(MI_05, 1) failed")

        # Packet filter: Directed (0x01) | All Multicast (0x02) | Broadcast (0x04) | Promiscuous (0x08)
        self._ctrl_transfer(0x21, 0x43, 0x000F, NCM_CTRL_INTERFACE)

        t_in = wintypes.ULONG(30)
        t_out = wintypes.ULONG(500)
        self.api.winusb.WinUsb_SetPipePolicy(self.h_usb5, NCM_EP_BULK_IN, 0x03, 4, ctypes.byref(t_in))
        self.api.winusb.WinUsb_SetPipePolicy(self.h_usb5, NCM_EP_BULK_OUT, 0x03, 4, ctypes.byref(t_out))
        logging.info(
            "CDC-NCM Alt=1 active (in_max=%d, out_max=%d, align=%d)",
            self.in_max, self.out_max, self.out_align,
        )

    def send_eth_frame(self, eth_frame: bytes) -> None:
        with self.io_lock:
            ndp_offset = 12
            dg_offset = 28  # 12 (NTH16) + 16 (NDP16 with 1 entry + 1 zero terminator)
            block_len = dg_offset + len(eth_frame)
            rem = block_len % self.out_align
            if rem:
                block_len += self.out_align - rem
            if block_len % 512 == 0:
                block_len += self.out_align

            nth = NTH16_STRUCT.pack(NTH16_SIG, 12, self.tx_seq & 0xFFFF, block_len, ndp_offset)
            self.tx_seq = (self.tx_seq + 1) & 0xFFFF
            ndp = (
                NDP16_HEADER_STRUCT.pack(NDP16_SIG, 16, 0)
                + NDP16_ENTRY_STRUCT.pack(dg_offset, len(eth_frame))
                + NDP16_ENTRY_STRUCT.pack(0, 0)
            )
            ntb = bytearray(block_len)
            ntb[0:12] = nth
            ntb[12:28] = ndp
            ntb[28 : 28 + len(eth_frame)] = eth_frame

            tx_buf = ctypes.create_string_buffer(bytes(ntb), len(ntb))
            written = wintypes.ULONG(0)
            ok = self.api.winusb.WinUsb_WritePipe(
                self.h_usb5, NCM_EP_BULK_OUT, tx_buf, len(ntb), ctypes.byref(written), None
            )
            if not ok:
                raise OSError(ctypes.get_last_error(), "WinUsb_WritePipe(0x04) failed")
            if written.value != len(ntb):
                raise OSError(f"WinUsb_WritePipe(0x04) short write: {written.value}/{len(ntb)} bytes")

    def recv_eth_frames(self) -> list[bytes]:
        rx_buf = ctypes.create_string_buffer(self.in_max)
        read_bytes = wintypes.ULONG(0)
        ok = self.api.winusb.WinUsb_ReadPipe(
            self.h_usb5, NCM_EP_BULK_IN, rx_buf, self.in_max, ctypes.byref(read_bytes), None
        )
        if not ok:
            err = ctypes.get_last_error()
            if err == 121:  # ERROR_SEM_TIMEOUT
                return []
            raise OSError(err, "WinUsb_ReadPipe(0x86) failed")

        raw = rx_buf.raw[: read_bytes.value]
        if len(raw) < 12:
            return []
        sig, _hdr_len, _seq, block_len, ndp_idx = NTH16_STRUCT.unpack_from(raw, 0)
        if sig != NTH16_SIG or ndp_idx == 0 or ndp_idx + 8 > len(raw):
            return []

        frames: list[bytes] = []
        cur_ndp = ndp_idx
        while cur_ndp != 0 and cur_ndp + 8 <= len(raw):
            ndp_sig, ndp_len, next_ndp = NDP16_HEADER_STRUCT.unpack_from(raw, cur_ndp)
            if ndp_sig != NDP16_SIG or ndp_len < 12:
                break
            entry_off = cur_ndp + 8
            end_off = min(cur_ndp + ndp_len, len(raw))
            while entry_off + 4 <= end_off:
                dg_idx, dg_len = NDP16_ENTRY_STRUCT.unpack_from(raw, entry_off)
                entry_off += 4
                if dg_idx == 0 and dg_len == 0:
                    break
                if dg_idx + dg_len <= min(block_len, len(raw)):
                    frames.append(raw[dg_idx : dg_idx + dg_len])
            cur_ndp = next_ndp
        return frames

    def close(self) -> None:
        with self.io_lock:
            if self.h_usb5:
                self.api.winusb.WinUsb_Free(self.h_usb5)
                self.h_usb5 = ctypes.c_void_p()
            if self.h_dev5 is not None:
                self.api.kernel32.CloseHandle(self.h_dev5)
                self.h_dev5 = None
            if self.h_usb4:
                self.api.winusb.WinUsb_Free(self.h_usb4)
                self.h_usb4 = ctypes.c_void_p()
            if self.h_dev4 is not None:
                self.api.kernel32.CloseHandle(self.h_dev4)
                self.h_dev4 = None


# ------------------------------------------------------------------------------
# Minimal User-Space IPv6 Link-Local + ICMPv6 NDP + Dual-Port TCP Engine
# ------------------------------------------------------------------------------

def _ipv6_checksum(src_ip: bytes, dst_ip: bytes, next_hdr: int, payload: bytes) -> int:
    pseudo = src_ip + dst_ip + struct.pack("!II", len(payload), next_hdr)
    data = pseudo + payload
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


class _TcpConn:
    def __init__(self, local_port: int, remote_port: int, state: str, iss: int) -> None:
        self.local_port = local_port
        self.remote_port = remote_port
        self.state = state
        self.snd_nxt = iss & 0xFFFFFFFF
        self.rcv_nxt = 0
        self.rx_buf = bytearray()
        self.lock = threading.Lock()
        self.event = threading.Event()


class UserSpaceIpv6TcpStack:
    """
    Background pump over WinUsbNcmLink providing:
      - ICMPv6 Neighbor Solicitation / Advertisement for fe80::aede:48ff:fe00:1122
      - Outbound TCP connection to [fe80::aede:48ff:fe33:4455]:52032 (bkremoted)
      - Inbound TCP listener on [fe80::aede:48ff:fe00:1122]:61500 (xartstorageremoted)
    """

    def __init__(self, link: WinUsbNcmLink) -> None:
        self.link = link
        self.peer_mac: Optional[bytes] = None
        self.conns: dict[tuple[int, int], _TcpConn] = {}
        self.xart_accepted: list[_TcpConn] = []
        self.xart_event = threading.Event()
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._pump_loop, name="t1-ncm-ipv6", daemon=True)

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        if self.thread.is_alive():
            self.thread.join(timeout=1.5)

    def _send_ipv6(self, dst_mac: bytes, dst_ip: bytes, next_hdr: int, hop_limit: int, payload: bytes) -> None:
        ipv6_hdr = struct.pack(
            "!IHBB16s16s",
            0x60000000,
            len(payload),
            next_hdr,
            hop_limit,
            HOST_IPV6,
            dst_ip,
        )
        eth = dst_mac + HOST_MAC + b"\x86\xdd" + ipv6_hdr + payload
        self.link.send_eth_frame(eth)

    def _send_icmpv6_ns(self, target_ip: bytes) -> None:
        sol_mac = bytes([0x33, 0x33, 0xFF, target_ip[13], target_ip[14], target_ip[15]])
        sol_ip = bytes.fromhex("ff0200000000000000000001ff") + target_ip[13:16]
        body_wo_csum = struct.pack("!BBHI16sBB6s", 135, 0, 0, 0, target_ip, 1, 1, HOST_MAC)
        csum = _ipv6_checksum(HOST_IPV6, sol_ip, 58, body_wo_csum)
        body = struct.pack("!BBHI16sBB6s", 135, 0, csum, 0, target_ip, 1, 1, HOST_MAC)
        self._send_ipv6(sol_mac, sol_ip, 58, 255, body)

    def _send_icmpv6_na(self, dst_mac: bytes, dst_ip: bytes, target_ip: bytes) -> None:
        flags = 0x60000000  # Solicited + Override
        body_wo_csum = struct.pack("!BBHI16sBB6s", 136, 0, 0, flags, target_ip, 2, 1, HOST_MAC)
        csum = _ipv6_checksum(HOST_IPV6, dst_ip, 58, body_wo_csum)
        body = struct.pack("!BBHI16sBB6s", 136, 0, csum, flags, target_ip, 2, 1, HOST_MAC)
        self._send_ipv6(dst_mac, dst_ip, 58, 255, body)

    def _send_tcp_segment(self, conn: _TcpConn, flags: int, payload: bytes = b"") -> None:
        dst_mac = self.peer_mac or PEER_MAC
        doff = (5 << 4)
        tcp_wo_csum = struct.pack(
            "!HHIIBBHHH",
            conn.local_port,
            conn.remote_port,
            conn.snd_nxt & 0xFFFFFFFF,
            conn.rcv_nxt & 0xFFFFFFFF,
            doff,
            flags,
            65535,
            0,
            0,
        ) + payload
        csum = _ipv6_checksum(HOST_IPV6, PEER_IPV6, 6, tcp_wo_csum)
        tcp_seg = struct.pack(
            "!HHIIBBHHH",
            conn.local_port,
            conn.remote_port,
            conn.snd_nxt & 0xFFFFFFFF,
            conn.rcv_nxt & 0xFFFFFFFF,
            doff,
            flags,
            65535,
            csum,
            0,
        ) + payload
        self._send_ipv6(dst_mac, PEER_IPV6, 6, 64, tcp_seg)

    def resolve_peer_mac(self, timeout_s: float = 3.0) -> bytes:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if self.peer_mac is not None:
                return self.peer_mac
            self._send_icmpv6_ns(PEER_IPV6)
            time.sleep(0.25)
        raise TimeoutError("Timed out resolving T1 BridgeOS IPv6 neighbor fe80::aede:48ff:fe33:4455")

    def connect_tcp(self, remote_port: int, timeout_s: float = 5.0) -> _TcpConn:
        self.resolve_peer_mac(timeout_s=3.0)
        local_port = random.randint(49152, 60999)
        while (local_port, remote_port) in self.conns:
            local_port = random.randint(49152, 60999)

        iss = random.randint(0x100000, 0x7FFFFFFF)
        conn = _TcpConn(local_port=local_port, remote_port=remote_port, state="SYN_SENT", iss=iss)
        self.conns[(local_port, remote_port)] = conn

        self._send_tcp_segment(conn, 0x02)  # SYN
        conn.snd_nxt = (conn.snd_nxt + 1) & 0xFFFFFFFF

        if not conn.event.wait(timeout=timeout_s) or conn.state != "ESTABLISHED":
            self.conns.pop((local_port, remote_port), None)
            raise TimeoutError(f"TCP SYN to [fe80::aede:48ff:fe33:4455]:{remote_port} timed out")
        return conn

    def accept_xart(self, timeout_s: float = 1.0) -> Optional[_TcpConn]:
        if not self.xart_accepted:
            self.xart_event.wait(timeout=timeout_s)
        if self.xart_accepted:
            conn = self.xart_accepted.pop(0)
            if not self.xart_accepted:
                self.xart_event.clear()
            return conn
        return None

    def send_tcp(self, conn: _TcpConn, data: bytes) -> None:
        if conn.state != "ESTABLISHED":
            raise ConnectionError("TCP connection is not established")
        with conn.lock:
            for off in range(0, len(data), 1380):
                chunk = data[off : off + 1380]
                self._send_tcp_segment(conn, 0x18, chunk)  # PSH | ACK
                conn.snd_nxt = (conn.snd_nxt + len(chunk)) & 0xFFFFFFFF

    def recv_tcp_exact(self, conn: _TcpConn, size: int, timeout_s: float) -> bytes:
        deadline = time.monotonic() + timeout_s
        while True:
            with conn.lock:
                if len(conn.rx_buf) >= size:
                    out = bytes(conn.rx_buf[:size])
                    del conn.rx_buf[:size]
                    return out
                if conn.state == "CLOSED":
                    raise ConnectionError("Peer closed TCP stream")
                conn.event.clear()
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"TCP read timed out waiting for {size} bytes")
            conn.event.wait(timeout=min(0.1, rem))

    def close_tcp(self, conn: _TcpConn) -> None:
        if conn.state == "ESTABLISHED":
            with conn.lock:
                self._send_tcp_segment(conn, 0x11)  # FIN | ACK
                conn.snd_nxt = (conn.snd_nxt + 1) & 0xFFFFFFFF
                conn.state = "CLOSED"
        self.conns.pop((conn.local_port, conn.remote_port), None)

    def _handle_eth_frame(self, eth: bytes) -> None:
        if len(eth) < 54:
            return
        src_mac = eth[6:12]
        ether_type = struct.unpack_from("!H", eth, 12)[0]
        if ether_type != 0x86DD:
            return

        ver_tc_fl, plen, next_hdr, _hop, src_ip, dst_ip = struct.unpack_from("!IHBB16s16s", eth, 14)
        if (ver_tc_fl >> 28) != 6 or len(eth) < 54 + plen:
            return
        payload = eth[54 : 54 + plen]

        if src_ip == PEER_IPV6:
            self.peer_mac = src_mac

        # ICMPv6
        if next_hdr == 58 and len(payload) >= 24:
            icmp_type = payload[0]
            if icmp_type == 135:  # Neighbor Solicitation
                target_ip = payload[8:24]
                if target_ip == HOST_IPV6:
                    self._send_icmpv6_na(src_mac, src_ip, HOST_IPV6)
            elif icmp_type == 136:  # Neighbor Advertisement
                target_ip = payload[8:24]
                if target_ip == PEER_IPV6:
                    self.peer_mac = src_mac
            return

        # TCP
        if next_hdr == 6 and dst_ip == HOST_IPV6 and len(payload) >= 20:
            src_port, dst_port, seq, ack, doff_byte, flags, _win, _csum, _urg = struct.unpack_from(
                "!HHIIBBHHH", payload, 0
            )
            hdr_len = (doff_byte >> 4) * 4
            if hdr_len < 20 or hdr_len > len(payload):
                return
            tcp_data = payload[hdr_len:]
            key = (dst_port, src_port)
            conn = self.conns.get(key)

            # Inbound SYN to xART port 61500
            if (flags & 0x02) and not (flags & 0x10) and dst_port == XART_SERVICE_PORT:
                iss = random.randint(0x100000, 0x7FFFFFFF)
                conn = _TcpConn(local_port=dst_port, remote_port=src_port, state="SYN_RCVD", iss=iss)
                conn.rcv_nxt = (seq + 1) & 0xFFFFFFFF
                self.conns[key] = conn
                self._send_tcp_segment(conn, 0x12)  # SYN | ACK
                conn.snd_nxt = (conn.snd_nxt + 1) & 0xFFFFFFFF
                return

            if conn is None:
                return

            with conn.lock:
                if flags & 0x04:  # RST
                    conn.state = "CLOSED"
                    conn.event.set()
                    return

                if conn.state == "SYN_SENT" and (flags & 0x12) == 0x12 and ack == conn.snd_nxt:
                    conn.rcv_nxt = (seq + 1) & 0xFFFFFFFF
                    conn.state = "ESTABLISHED"
                    self._send_tcp_segment(conn, 0x10)  # ACK
                    conn.event.set()
                    return

                if conn.state == "SYN_RCVD" and (flags & 0x10) and ack == conn.snd_nxt:
                    conn.state = "ESTABLISHED"
                    self.xart_accepted.append(conn)
                    self.xart_event.set()

                if tcp_data and seq == conn.rcv_nxt:
                    conn.rx_buf.extend(tcp_data)
                    conn.rcv_nxt = (conn.rcv_nxt + len(tcp_data)) & 0xFFFFFFFF
                    self._send_tcp_segment(conn, 0x10)  # ACK
                    conn.event.set()
                elif tcp_data and seq != conn.rcv_nxt:
                    # Duplicate / out-of-order retransmit -> re-ACK expected rcv_nxt
                    self._send_tcp_segment(conn, 0x10)

                if flags & 0x01:  # FIN
                    if seq == conn.rcv_nxt:
                        conn.rcv_nxt = (conn.rcv_nxt + 1) & 0xFFFFFFFF
                    self._send_tcp_segment(conn, 0x10)
                    conn.state = "CLOSED"
                    conn.event.set()

    def _pump_loop(self) -> None:
        err_backoff = 0.05
        consecutive_fatal = 0
        while not self.stop_event.is_set():
            try:
                frames = self.link.recv_eth_frames()
                err_backoff = 0.05
                consecutive_fatal = 0
                for eth in frames:
                    self._handle_eth_frame(eth)
            except Exception as exc:
                if not self.stop_event.is_set():
                    err_no = getattr(exc, "errno", None)
                    if isinstance(exc, OSError) and err_no in (2, 5, 6, 19, 22, 31, 433, 1167):
                        consecutive_fatal += 1
                        if consecutive_fatal >= 3:
                            logging.warning(
                                "CDC-NCM USB pipe lost after %d consecutive fatal errors (%s); stopping pump loop.",
                                consecutive_fatal,
                                exc,
                            )
                            self.stop_event.set()
                            break
                    logging.debug("CDC-NCM pump notice: %s", exc)
                    time.sleep(err_backoff)
                    err_backoff = min(0.5, err_backoff * 2.0)


# ------------------------------------------------------------------------------
# BridgeXPC Framing & BiometricKit RPC Client (Port 52032)
# ------------------------------------------------------------------------------

def send_bridgexpc_frame(stack: UserSpaceIpv6TcpStack, conn: _TcpConn, msg_type: int, body: bytes) -> None:
    if len(body) > MAX_FRAME_BODY_LEN:
        raise ValueError(f"BridgeXPC frame too large: {len(body)}")
    header = FRAME_HEADER_STRUCT.pack(BRIDGEXPC_MAGIC, BRIDGEXPC_VERSION, msg_type, len(body))
    stack.send_tcp(conn, header + body)


def recv_bridgexpc_frame(stack: UserSpaceIpv6TcpStack, conn: _TcpConn, timeout_s: float) -> tuple[int, bytes]:
    hdr_bytes = stack.recv_tcp_exact(conn, FRAME_HEADER_STRUCT.size, timeout_s=timeout_s)
    magic, version, msg_type, body_len = FRAME_HEADER_STRUCT.unpack(hdr_bytes)
    if magic != BRIDGEXPC_MAGIC:
        raise ValueError(f"Invalid BridgeXPC magic: 0x{magic:04X}")
    if version != BRIDGEXPC_VERSION:
        raise ValueError(f"Unsupported BridgeXPC version: {version}")
    if body_len > MAX_FRAME_BODY_LEN:
        raise ValueError(f"BridgeXPC body length exceeds limit: {body_len}")
    body = stack.recv_tcp_exact(conn, body_len, timeout_s=timeout_s) if body_len > 0 else b""
    return msg_type, body


def perform_client_hello(stack: UserSpaceIpv6TcpStack, conn: _TcpConn, process_name: str) -> None:
    msg_type, body = recv_bridgexpc_frame(stack, conn, timeout_s=5.0)
    if msg_type != FRAME_HELLO:
        raise ValueError(f"Expected BridgeXPC HELLO (1), got {msg_type}")
    peer_info = json.loads(body.decode("utf-8"))
    logging.info("Peer HELLO: %s", peer_info)
    hello_payload = json.dumps(
        {
            "OSBuild": "Linux",
            "BridgeXPCVersion": 1.35,
            "ProcessName": process_name,
            "MaxSupportedProtocolVersion": 1,
        },
        separators=(",", ":"),
    ).encode("utf-8")
    send_bridgexpc_frame(stack, conn, FRAME_HELLO, hello_payload)


def perform_server_hello(stack: UserSpaceIpv6TcpStack, conn: _TcpConn, process_name: str) -> None:
    hello_payload = json.dumps(
        {
            "OSBuild": "Linux",
            "BridgeXPCVersion": 1.35,
            "ProcessName": process_name,
            "MaxSupportedProtocolVersion": 1,
        },
        separators=(",", ":"),
    ).encode("utf-8")
    send_bridgexpc_frame(stack, conn, FRAME_HELLO, hello_payload)
    msg_type, body = recv_bridgexpc_frame(stack, conn, timeout_s=5.0)
    if msg_type != FRAME_HELLO:
        raise ValueError(f"Expected peer HELLO (1), got {msg_type}")
    logging.info("xART peer HELLO: %s", json.loads(body.decode("utf-8")))


@dataclass
class MesaServiceEvent:
    service: int
    data: bytes
    reference_timestamp: int
    continuous_time_delta: int


T1_MAX_ENROLLED_FINGERS = 10


def _is_xart_replay_mismatch(exc: BaseException) -> bool:
    """Return True when BridgeOS 0x40 rejects stale xART anti-replay state (0x8002 / 32770)."""
    msg = str(exc).lower()
    return "32770" in msg or "0x8002" in msg


def _quarantine_stale_xart_state(
    state_dir: pathlib.Path,
    xart_path: pathlib.Path,
    user_id: int,
) -> pathlib.Path | None:
    """
    Quarantine stale Windows catacomb + record.xart files after macOS advances the T1
    hardware xART counter, preserving FDRData, volume.uuid, and keybag.state.
    """
    candidates = [
        state_dir / "catacomb_master.bin",
        state_dir / f"catacomb_{user_id}.bin",
        state_dir / "finger_map.json",
        xart_path,
    ]
    existing_files = [p for p in candidates if p.is_file()]
    if not existing_files:
        return None

    stamp = time.strftime("%Y%m%d_%H%M%S")
    backup_dir = state_dir.parent / f"t1_state_backup_xart_{stamp}"
    backup_dir.mkdir(parents=True, exist_ok=True)
    for src in existing_files:
        dst = backup_dir / src.name
        src.replace(dst)
    return backup_dir


class T1BiometricClient:
    """Live BridgeXPC RPC client for Apple T1 bkremoted (port 52032)."""

    def __init__(self, stack: UserSpaceIpv6TcpStack, port: int = BIOMETRIC_SERVICE_PORT) -> None:
        self.stack = stack
        self.port = port
        self.conn: Optional[_TcpConn] = None
        self.queued_events: list[MesaServiceEvent] = []
        self._lock = threading.Lock()

    def connect(self) -> None:
        conn = self.stack.connect_tcp(self.port, timeout_s=5.0)
        try:
            perform_client_hello(self.stack, conn, BRIDGEXPC_PROCESS_NAME)
            self.conn = conn
            self._set_client_version(2)
            logging.info("Connected to T1 bkremoted ([fe80::aede:48ff:fe33:4455]:%d)", self.port)
        except Exception:
            self.stack.close_tcp(conn)
            self.conn = None
            raise

    def close(self) -> None:
        if self.conn is not None:
            try:
                self.stack.close_tcp(self.conn)
            finally:
                self.conn = None

    def _send_envelope(self, is_reply: bool, req_id: str, payload: list[Any]) -> None:
        assert self.conn is not None
        envelope = [RPC_PROTOCOL_VERSION, is_reply, req_id, payload]
        raw = plistlib.dumps(envelope, fmt=plistlib.FMT_BINARY)
        send_bridgexpc_frame(self.stack, self.conn, FRAME_BINARY_PLIST, raw)

    def _handle_inbound_request(self, req_id: str, payload: list[Any]) -> None:
        if (
            len(payload) == 5
            and isinstance(payload[0], int)
            and payload[0] in RPC_ORD_SERVICE_STATUS
            and isinstance(payload[1], int)
            and (isinstance(payload[2], (bytes, bytearray)) or payload[2] == BRIDGEXPC_NIL)
        ):
            raw_data = b"" if payload[2] == BRIDGEXPC_NIL else bytes(payload[2])
            evt = MesaServiceEvent(
                service=int(payload[1]),
                data=raw_data,
                reference_timestamp=int(payload[3]) if isinstance(payload[3], int) else 0,
                continuous_time_delta=int(payload[4]) if isinstance(payload[4], int) else 0,
            )
            self.queued_events.append(evt)
            self._send_envelope(True, req_id, [0])
        else:
            logging.debug("Unhandled inbound BridgeXPC request: ord=%r len=%d", payload[0] if payload else None, len(payload))
            self._send_envelope(True, req_id, [22])

    def _rpc_call(self, payload: list[Any], timeout_s: float = 10.0) -> list[Any]:
        if self.conn is None:
            raise RuntimeError("T1BiometricClient is not connected")
        req_id = str(uuid.uuid4()).upper()
        self._send_envelope(False, req_id, payload)

        deadline = time.monotonic() + timeout_s
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("RPC call timed out waiting for bkremoted reply")
            msg_type, body = recv_bridgexpc_frame(self.stack, self.conn, timeout_s=rem)
            if msg_type != FRAME_BINARY_PLIST:
                continue
            decoded = plistlib.loads(body)
            if not (isinstance(decoded, list) and len(decoded) == 4):
                raise ValueError("Malformed BridgeXPC RPC envelope")
            _ver, is_reply, wire_id, inner = decoded
            if is_reply is True and wire_id == req_id:
                if not isinstance(inner, list):
                    raise ValueError("Malformed BridgeXPC RPC reply payload")
                return inner
            if is_reply is False and isinstance(wire_id, str) and isinstance(inner, list):
                self._handle_inbound_request(wire_id, inner)

    def _set_client_version(self, version: int = 2) -> None:
        result = self._rpc_call([RPC_ORD_SET_CLIENT_VERSION, version])
        if result != [0, True]:
            raise RuntimeError(f"BridgeXPC setClientVersion({version}) failed: {result!r}")

    def perform_biometric_command(
        self, command_code: int, value: int = 0, body: bytes = b"", response_capacity: int = 0
    ) -> bytes:
        hdr = BIOMETRIC_CMD_HEADER.pack(BIOMETRIC_MAGIC, command_code, BIOMETRIC_VERSION, value)
        packet = hdr + body
        result = self._rpc_call([RPC_ORD_BIOMETRIC_CMD, 0, packet, response_capacity])
        if len(result) != 2 or not isinstance(result[0], int):
            raise RuntimeError(f"Invalid performBiometricCommand reply: {result!r}")
        status, data_or_nil = result
        if status != 0:
            raise RuntimeError(f"BiometricKit command 0x{command_code:02X} failed with status {status}")
        if data_or_nil is None or data_or_nil == BRIDGEXPC_NIL:
            return b""
        if isinstance(data_or_nil, (bytes, bytearray)):
            return bytes(data_or_nil)
        raise RuntimeError(f"Unexpected BiometricKit reply payload type: {type(data_or_nil).__name__}")

    def wait_for_mesa_message(self, timeout_s: float = 10.0) -> Optional[tuple[int, int, int, bytes]]:
        assert self.conn is not None
        deadline = time.monotonic() + timeout_s
        while True:
            while self.queued_events:
                evt = self.queued_events.pop(0)
                if evt.service != MESA_SERVICE_MESSAGE or len(evt.data) < MESA_MESSAGE_HEADER.size:
                    logging.debug("Skipped callback: service=0x%08X data_len=%d", evt.service, len(evt.data))
                    continue
                res, status, msg_type, _ts, in_val, declared_len = MESA_MESSAGE_HEADER.unpack_from(
                    evt.data, 0
                )
                if res != 0:
                    raise RuntimeError(f"Mesa service message returned error {res}")
                payload = evt.data[MESA_MESSAGE_HEADER.size : MESA_MESSAGE_HEADER.size + declared_len]
                return status, msg_type, in_val, payload

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None

            try:
                msg_type, body = recv_bridgexpc_frame(self.stack, self.conn, timeout_s=min(0.25, remaining))
                if msg_type == FRAME_BINARY_PLIST:
                    decoded = plistlib.loads(body)
                    if (
                        isinstance(decoded, list)
                        and len(decoded) == 4
                        and decoded[1] is False
                        and isinstance(decoded[2], str)
                        and isinstance(decoded[3], list)
                    ):
                        self._handle_inbound_request(decoded[2], decoded[3])
            except TimeoutError:
                continue

    def ensure_fdr_calibration(self, fdr: FDRDataArchive) -> None:
        with self._lock:
            cal_status = self.perform_biometric_command(
                CMD_BK_GET_CALIBRATION_STATUS, response_capacity=1
            )
            daemon_info = self.perform_biometric_command(
                CMD_BK_GET_DAEMON_INFO, response_capacity=23
            )
            serial_raw = self.perform_biometric_command(
                CMD_BK_GET_MODULE_SERIAL, response_capacity=64
            )
            xart_avail = self.perform_biometric_command(
                CMD_BK_IS_XART_AVAILABLE, response_capacity=1
            )
            cal_loaded = bool(daemon_info[22]) if len(daemon_info) >= 23 else False
            logging.info(
                "T1 Mesa state: cal_status=%s | daemon_cal_loaded=%s | xart_available=%s | module_serial=%s",
                cal_status.hex(),
                cal_loaded,
                xart_avail.hex(),
                serial_raw.rstrip(b"\x00").decode("ascii", errors="replace"),
            )
            if cal_loaded:
                return

            rec = fdr.get_by_prefix("FSCl-")
            if rec is None:
                raise RuntimeError("FDRData missing required FSCl- calibration record")
            logging.info("Uploading FDR calibration record %s (%d bytes)...", rec.key, len(rec.data))
            self.perform_biometric_command(
                CMD_BK_LOAD_CALIBRATION, value=3, body=rec.data, response_capacity=0
            )
            post_info = self.perform_biometric_command(
                CMD_BK_GET_DAEMON_INFO, response_capacity=23
            )
            post_loaded = bool(post_info[22]) if len(post_info) >= 23 else False
            logging.info("Post-load T1 Mesa state: daemon_cal_loaded=%s", post_loaded)
            if not post_loaded:
                raise RuntimeError("T1 Mesa reported daemon_cal_loaded=False after FSCl upload")

    def get_identities(self, user_id: int = 501) -> list[tuple[int, bytes]]:
        with self._lock:
            self.perform_biometric_command(
                0x31, body=struct.pack("<I", user_id), response_capacity=64
            )
            raw = self.perform_biometric_command(
                CMD_BK_GET_IDENTITIES, body=struct.pack("<I", user_id), response_capacity=256
            )
        identities: list[tuple[int, bytes]] = []
        if len(raw) == 36 and all(32 <= b < 127 for b in raw):
            return identities
        for offset in range(0, len(raw), IDENTITY_V1_SIZE):
            chunk = raw[offset : offset + IDENTITY_V1_SIZE]
            if len(chunk) == IDENTITY_V1_SIZE:
                uid, ident = struct.unpack("<i16s", chunk)
                if ident != b"\x00" * 16:
                    identities.append((uid, ident))
        return identities

    def cancel_operation(self) -> None:
        try:
            self.perform_biometric_command(CMD_BK_CANCEL_OPERATION, response_capacity=0)
        except Exception as exc:
            logging.debug("Cancel operation returned: %s", exc)

    def match_once(self, user_id: int = 501, timeout_s: float = 120.0, stop_event: Optional[threading.Event] = None, cancel_event: Optional[threading.Event] = None) -> tuple[str, int, bytes]:
        from contextlib import ExitStack
        keybag_path = pathlib.Path(__file__).resolve().parent.parent / "t1_state" / "keybag.state"
        with self._lock, ExitStack() as stack:
            if keybag_path.is_file():
                cred = stack.enter_context(T1SepKeybagAcmLease(keybag_path, for_enrollment=False))
                self._reassert_user_policy_with_cred(user_id, cred)
            pre_states = self._read_catacomb_states()
            pre_ids = self._list_identities_unlocked(user_id)
            if not pre_ids:
                map_path = pathlib.Path(__file__).resolve().parent.parent / "t1_state" / "finger_map.json"
                with _FINGER_MAP_LOCK:
                    known_entries = _load_finger_map_unlocked(map_path)
                if not known_entries:
                    logging.info("T1 Mesa has 0 enrolled identities (0x3C=%s); returning no_identities for WinBioLocateSensor.", pre_states)
                    return "no_identities", 0, b"\x00" * 16
                raise RuntimeError(f"No live Mesa identities loaded for uid={user_id} before START_MATCH (0x3C={pre_states})")
            sks_raw = self.perform_biometric_command(0x27, body=struct.pack("<I", user_id), response_capacity=4)
            sks_val = struct.unpack("<I", sks_raw)[0] if len(sks_raw) == 4 else -1
            logging.info("Pre-match state: 0x3C=%s | 0x42_count=%d | 0x27_sks=0x%08X", pre_states, len(pre_ids), sks_val & 0xFFFFFFFF)
            self.queued_events.clear()
            descriptor = struct.pack("<II60s", 0, user_id, b"\x00" * 60)
            self.perform_biometric_command(
                CMD_BK_START_MATCH, value=0, body=descriptor, response_capacity=0
            )
            deadline = time.monotonic() + timeout_s
            try:
                while True:
                    if cancel_event is not None and cancel_event.is_set():
                        return "canceled", 0, b"\x00" * 16
                    if stop_event is not None and stop_event.is_set():
                        return "canceled", 0, b"\x00" * 16
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return "timeout", 0, b"\x00" * 16
                    msg = self.wait_for_mesa_message(timeout_s=min(0.15, remaining))
                    if msg is None:
                        continue
                    status, _msg_type, _in_val, payload = msg
                    extra = f" hex={payload[:24].hex()}" if status != MESA_ENROLLMENT_STATUS and payload else ""
                    logging.debug(
                        "Mesa match event: status=0x%08X msg_type=%d in_val=0x%X payload=%dB%s",
                        status,
                        _msg_type,
                        _in_val,
                        len(payload),
                        extra,
                    )
                    if status == MESA_MATCH_RESULT and len(payload) >= MESA_MATCH_RESULT_MIN_SIZE:
                        matched_uid, ident = struct.unpack_from("<i16s", payload, 0)
                        if matched_uid != -1 and ident != b"\x00" * 16:
                            return "matched", matched_uid, ident
                        return "nomatch", matched_uid, ident
            finally:
                self.cancel_operation()

    def _enable_policies_with_cred(self, user_id: int, cred: bytes) -> None:
        auth = encode_bk_authorization(cred)
        sys_raw = self.perform_biometric_command(0x43, response_capacity=28)
        if len(sys_raw) == 28:
            sys_vals = struct.unpack("<7i", sys_raw)
            logging.info("Mesa system policy (0x43) before: %s", sys_vals)
            if sys_vals[3:7] != (1, 1, 1, 1):
                sys_payload = struct.pack("<7i", -1, -1, -1, 1, 1, 1, 1) + auth
                for delay in (0.05, 0.15, 0.30, None):
                    try:
                        self.perform_biometric_command(0x44, body=sys_payload, response_capacity=0)
                        logging.info("Enabled Mesa system Touch ID policy (0x44)")
                        break
                    except Exception as exc:
                        if "status 16" in str(exc):
                            if delay is not None:
                                time.sleep(delay)
                                continue
                            sys_after = self.perform_biometric_command(0x43, response_capacity=28)
                            logging.warning(
                                "0x44 remained EBUSY (16); continuing with system policy=%s",
                                struct.unpack("<7i", sys_after) if len(sys_after) == 28 else sys_after,
                            )
                            break
                        if "-536870186" in str(exc):
                            break
                        raise

        usr_raw = self.perform_biometric_command(0x2E, body=struct.pack("<I", user_id), response_capacity=32)
        if len(usr_raw) == 32:
            vals = struct.unpack("<8i", usr_raw)
            logging.info("Mesa user policy (0x2E) before: req=%s eff=%s", vals[:4], vals[4:])
            apple_pay = vals[3] if vals[3] in (-1, 0, 1) else -1
            payload = struct.pack("<I4i", user_id, 1, 1, 1, apple_pay) + auth
            for delay in (0.05, 0.15, 0.30, None):
                try:
                    self.perform_biometric_command(0x2F, body=payload, response_capacity=0)
                    logging.info("Reasserted Mesa user policy (0x2F) for uid=%d", user_id)
                    break
                except Exception as exc:
                    if "status 16" in str(exc):
                        if delay is not None:
                            time.sleep(delay)
                            continue
                        usr_after = self.perform_biometric_command(
                            0x2E, body=struct.pack("<I", user_id), response_capacity=32
                        )
                        if len(usr_after) == 32:
                            after_vals = struct.unpack("<8i", usr_after)
                            logging.warning("0x2F remained EBUSY (16); readback req=%s eff=%s", after_vals[:4], after_vals[4:])
                        break
                    if "-536870186" in str(exc):
                        break
                    raise

    def _read_catacomb_states(self) -> list[tuple[int, int]]:
        dinfo = self.perform_biometric_command(CMD_BK_GET_DAEMON_INFO, response_capacity=23)
        comp_count = struct.unpack_from("<I", dinfo, 0)[0] if len(dinfo) >= 4 else 5
        raw = self.perform_biometric_command(0x3C, response_capacity=(comp_count + 1) * 8)
        entries: list[tuple[int, int]] = []
        for off in range(0, len(raw) - 7, 8):
            uid_u32, st_u32 = struct.unpack_from("<II", raw, off)
            entries.append((uid_u32, st_u32))
        return entries

    def _catacomb_is_secure(self, states: list[tuple[int, int]], user_id: int) -> bool:
        return any(uid == (user_id & 0xFFFFFFFF) and (st & 3) == 3 for uid, st in states)

    def _list_identities_unlocked(self, user_id: int) -> list[tuple[int, bytes]]:
        raw = self.perform_biometric_command(
            CMD_BK_GET_IDENTITIES, body=struct.pack("<I", user_id), response_capacity=100
        )
        out: list[tuple[int, bytes]] = []
        if len(raw) == 36 and all(32 <= b < 127 for b in raw):
            return out
        for off in range(0, len(raw), IDENTITY_V1_SIZE):
            chunk = raw[off : off + IDENTITY_V1_SIZE]
            if len(chunk) == IDENTITY_V1_SIZE:
                uid, ident = struct.unpack("<i16s", chunk)
                if ident != b"\x00" * 16:
                    out.append((uid, ident))
        return out

    def _prepare_and_ensure_secure_user(self, user_id: int) -> list[tuple[int, bytes]]:
        # Guard: if user catacomb is already securely loaded with >=1 enrolled identity,
        # do NOT issue 0x31(user_id) or 0x48 so existing enrolled fingers are preserved.
        pre_states = self._read_catacomb_states()
        pre_ids = self._list_identities_unlocked(user_id)
        if self._catacomb_is_secure(pre_states, user_id) and len(pre_ids) > 0:
            logging.info(
                "User %d catacomb already securely loaded (%d existing identities, 0x3C=%s); skipping 0x31/0x48 to preserve enrolled fingers",
                user_id,
                len(pre_ids),
                pre_states,
            )
            return pre_ids
        # Exact prepare_user + guarded rebind_empty_user sequence (enrollment_transaction.rs)
        self.perform_biometric_command(0x31, body=struct.pack("<I", user_id), response_capacity=0)
        states = self._read_catacomb_states()
        identities = self._list_identities_unlocked(user_id)
        logging.info("Pre-rebind catacomb states (0x3C): %s | identities=%d", states, len(identities))

        user_state = next((st for uid, st in states if uid == (user_id & 0xFFFFFFFF)), None)
        if not self._catacomb_is_secure(states, user_id) or (len(identities) == 0 and user_state != 3):
            if identities:
                raise RuntimeError("Refusing to rebind user with existing enrolled identities")
            logging.info("User %d catacomb not securely loaded (state & 3 != 3); running rebind_empty_user (0x48)...", user_id)
            self.perform_biometric_command(0x48, body=struct.pack("<I", user_id), response_capacity=0)
            self.perform_biometric_command(0x31, body=struct.pack("<I", 0xFFFFFFFF), response_capacity=0)
            self._read_catacomb_states()
            self.perform_biometric_command(0x31, body=struct.pack("<I", user_id), response_capacity=0)
            states = self._read_catacomb_states()
            identities = self._list_identities_unlocked(user_id)
            logging.info("Post-rebind catacomb states (0x3C): %s | identities=%d", states, len(identities))

        if not self._catacomb_is_secure(states, user_id):
            raise RuntimeError(f"Mesa user {user_id} catacomb still not securely loaded: {states}")
        return identities

    def _save_catacombs(self, user_id: int, state_dir: pathlib.Path) -> None:
        state_dir.mkdir(parents=True, exist_ok=True)
        # User first, then master (-1 / 0xFFFFFFFF) per catacomb_session.rs
        for uid, fname in ((user_id & 0xFFFFFFFF, f"catacomb_{user_id}.bin"), (0xFFFFFFFF, "catacomb_master.bin")):
            uid_wire = struct.pack("<I", uid)
            try:
                sz_raw = self.perform_biometric_command(0x3D, body=uid_wire, response_capacity=4)
                if len(sz_raw) != 4:
                    raise RuntimeError(f"0x3D returned invalid size length {len(sz_raw)} for uid=0x{uid:08X}")
                (export_sz,) = struct.unpack("<I", sz_raw)
                if export_sz == 0:
                    raise RuntimeError(f"0x3D returned zero export size for uid=0x{uid:08X}")
                blob = self.perform_biometric_command(0x3E, body=uid_wire, response_capacity=export_sz)
                if len(blob) != export_sz:
                    raise RuntimeError(f"0x3E returned {len(blob)} bytes (expected {export_sz}) for uid=0x{uid:08X}")
                out_path = state_dir / fname
                tmp_path = out_path.with_suffix(".bin.tmp")
                tmp_path.write_bytes(blob)
                tmp_path.replace(out_path)
                self.perform_biometric_command(0x3F, body=uid_wire, response_capacity=0)
                logging.info("Persisted %s (%d bytes)", out_path.name, len(blob))
            except RuntimeError as exc:
                if uid == 0xFFFFFFFF:
                    logging.warning("Master catacomb (0xFFFFFFFF) export failed (%s)", exc)
                    continue
                raise

    def _reassert_user_policy_with_cred(self, user_id: int, cred: bytes) -> None:
        auth = encode_bk_authorization(cred)
        usr_raw = self.perform_biometric_command(0x2E, body=struct.pack("<I", user_id), response_capacity=32)
        if len(usr_raw) != 32:
            return
        vals = struct.unpack("<8i", usr_raw)
        if vals[:4] == (1, 1, 1, 1) and vals[4:] == (1, 1, 1, 1):
            logging.debug("User policy (0x2E) already active: req=%s eff=%s", vals[:4], vals[4:])
            return
        logging.info("Restore user policy (0x2E) before: req=%s eff=%s", vals[:4], vals[4:])
        req_vals = tuple(v if v in (-1, 0, 1) else -1 for v in vals[:4])
        payload = struct.pack("<I4i", user_id, *req_vals) + auth
        for delay in (0.05, 0.15, 0.30, None):
            try:
                self.perform_biometric_command(0x2F, body=payload, response_capacity=0)
                usr_after = self.perform_biometric_command(0x2E, body=struct.pack("<I", user_id), response_capacity=32)
                if len(usr_after) == 32:
                    av = struct.unpack("<8i", usr_after)
                    logging.info("Restore user policy (0x2F->0x2E) after: req=%s eff=%s", av[:4], av[4:])
                return
            except Exception as exc:
                if "status 16" in str(exc) and delay is not None:
                    time.sleep(delay)
                    continue
                if "-536870186" in str(exc) or "status 16" in str(exc):
                    logging.warning("Restore 0x2F returned %s; continuing with existing user policy", exc)
                    return
                raise

    def restore_catacombs(self, user_id: int = 501, xart_path: Optional[pathlib.Path] = None, force_restore: bool = False) -> list[tuple[int, bytes]]:
        state_dir = pathlib.Path(__file__).resolve().parent.parent / "t1_state"
        keybag_path = state_dir / "keybag.state"
        master_path = state_dir / "catacomb_master.bin"
        user_path = state_dir / f"catacomb_{user_id}.bin"
        try:
            with self._lock:
                if not keybag_path.is_file():
                    self.perform_biometric_command(0x31, body=struct.pack("<I", user_id), response_capacity=0)
                    return self._list_identities_unlocked(user_id)

                publish_keybag_first_unlock(keybag_path)

                xart_deadline = time.monotonic() + 4.0
                while True:
                    xart_avail = self.perform_biometric_command(CMD_BK_IS_XART_AVAILABLE, response_capacity=1)
                    if xart_avail == b"\x01" or time.monotonic() >= xart_deadline:
                        logging.info("Pre-restore xart_available=%s", xart_avail.hex())
                        break
                    time.sleep(0.25)

                with T1SepKeybagAcmLease(keybag_path, for_enrollment=False) as cred:
                    self._reassert_user_policy_with_cred(user_id, cred)

                    # Fast path: ONLY short-circuit when live 0x42 identities are non-empty (catacomb_restore.rs:375-385)
                    existing = self._list_identities_unlocked(user_id)
                    if existing and not force_restore:
                        logging.info("T1 Mesa already has %d live identity(ies) loaded in RAM; skipping 0x40 restore.", len(existing))
                        return existing

                    if not (master_path.is_file() and user_path.is_file()):
                        if user_path.is_file() and not master_path.is_file():
                            logging.warning("Ignoring unpaired %s because %s is missing; re-enroll after T1 reset.", user_path.name, master_path.name)
                        return existing

                    master_blob = master_path.read_bytes()
                    user_blob = user_path.read_bytes()

                    # Exact native restore sequence (catacomb_restore.rs:387-436):
                    # 0x31(-1) -> 0x28/0x3C -> 0x40(master) -> 0x28/0x3C -> 0x40(user) -> 0x28/0x3C -> 0x42(user) -> 0x27(user)
                    self.perform_biometric_command(0x31, body=struct.pack("<I", 0xFFFFFFFF), response_capacity=0)
                    pre_states = self._read_catacomb_states()
                    logging.info("Pre-restore catacomb states (0x3C): %s", pre_states)

                    logging.info("Loading master catacomb via 0x40 (%s, %d bytes)...", master_path.name, len(master_blob))
                    try:
                        self.perform_biometric_command(0x40, body=master_blob, response_capacity=0)
                    except Exception as exc:
                        raise RuntimeError(f"0x40 master catacomb ({len(master_blob)}B) failed: {exc}") from exc

                    master_states = self._read_catacomb_states()
                    logging.info("Post-master catacomb states (0x3C): %s", master_states)
                    master_st = next((st for uid, st in master_states if uid == 0xFFFFFFFF), None)
                    if master_st is None or (master_st & 1) == 0:
                        raise RuntimeError(f"Master catacomb not loaded after 0x40 (state={master_st!r}, states={master_states})")

                    logging.info("Loading user catacomb via 0x40 (%s, %d bytes)...", user_path.name, len(user_blob))
                    try:
                        self.perform_biometric_command(0x40, body=user_blob, response_capacity=0)
                    except Exception as exc:
                        raise RuntimeError(f"0x40 user catacomb ({len(user_blob)}B) failed: {exc}") from exc

                    user_states = self._read_catacomb_states()
                    logging.info("Post-user catacomb states (0x3C): %s", user_states)
                    user_st = next((st for uid, st in user_states if uid == (user_id & 0xFFFFFFFF)), None)
                    if user_st is None or (user_st & 3) != 3:
                        raise RuntimeError(f"User {user_id} catacomb not securely loaded after 0x40 (state={user_st!r}, states={user_states})")

                    restored = self._list_identities_unlocked(user_id)
                    logging.info("Restored T1 Mesa identities count: %d (%s)", len(restored), [ident.hex() for _, ident in restored])

                    sks_raw = self.perform_biometric_command(0x27, body=struct.pack("<I", user_id), response_capacity=4)
                    if len(sks_raw) == 4:
                        (sks_state,) = struct.unpack("<I", sks_raw)
                        logging.info("Post-restore SEP SKS lock state (0x27): 0x%08X", sks_state)
                        if (sks_state & 0x80) != 0:
                            raise RuntimeError(f"SEP SKS reports restored catacomb corrupted (0x{sks_state:08X})")

                    return restored
        except RuntimeError as exc:
            if _is_xart_replay_mismatch(exc):
                base_dir = pathlib.Path(__file__).resolve().parent.parent
                resolved_xart = xart_path if xart_path is not None else (base_dir / "fdr_backup" / "record.xart")
                backup_dir = _quarantine_stale_xart_state(base_dir / "t1_state", resolved_xart, user_id)
                logging.warning(
                    "Dual-boot xART anti-replay mismatch (0x8002): macOS advanced the T1 hardware counter. "
                    "Quarantined stale Windows catacomb/xART files to %s (FDRData preserved). "
                    "Re-enroll your fingerprint in Windows Settings -> Sign-in options.",
                    backup_dir if backup_dir is not None else "<none>",
                )
                self.perform_biometric_command(0x31, body=struct.pack("<I", user_id), response_capacity=0)
                return []
            raise

    def enroll_finger(self, user_id: int = 501, timeout_s: float = 45.0, stop_event: Optional[threading.Event] = None, cancel_event: Optional[threading.Event] = None) -> Optional[bytes]:
        state_dir = pathlib.Path(__file__).resolve().parent.parent / "t1_state"
        with self._lock:
            publish_keybag_first_unlock(state_dir / "keybag.state")
            with T1SepKeybagAcmLease(state_dir / "keybag.state", for_enrollment=True) as cred:
                existing_ids = self._prepare_and_ensure_secure_user(user_id)
                if len(existing_ids) >= T1_MAX_ENROLLED_FINGERS:
                    logging.warning(
                        "T1 Mesa already has %d/%d enrolled fingers (uid=%d); refusing additional enrollment.",
                        len(existing_ids),
                        T1_MAX_ENROLLED_FINGERS,
                        user_id,
                    )
                    return None
                if existing_ids:
                    import shutil as _shutil
                    ts_tag = time.strftime("%Y%m%d_%H%M%S")
                    bk_dir = state_dir.parent / f"t1_state_backup_{ts_tag}"
                    bk_dir.mkdir(parents=True, exist_ok=True)
                    for fname in ("catacomb_501.bin", "catacomb_master.bin", "finger_map.json", "keybag.state"):
                        src_f = state_dir / fname
                        if src_f.is_file():
                            _shutil.copy2(src_f, bk_dir / fname)
                    xart_src = state_dir.parent / "fdr_backup" / "record.xart"
                    if xart_src.is_file():
                        _shutil.copy2(xart_src, bk_dir / "record.xart")
                    logging.info("Backed up existing %d-finger state to %s", len(existing_ids), bk_dir)
                logging.info("Starting Touch ID enrollment for finger #%d (uid=%d)...", len(existing_ids) + 1, user_id)
                self._enable_policies_with_cred(user_id, cred)

                descriptor = struct.pack("<II", 0, user_id) + encode_bk_authorization(cred)
                self.perform_biometric_command(
                    CMD_BK_START_ENROLLMENT, value=1, body=descriptor, response_capacity=0
                )
                completed = False
                deadline = time.monotonic() + timeout_s
                try:
                    while True:
                        if cancel_event is not None and cancel_event.is_set():
                            logging.info("Touch ID enrollment canceled via cancel_event")
                            return None
                        if stop_event is not None and stop_event.is_set():
                            logging.info("Touch ID enrollment stopped via stop_event")
                            return None
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            logging.warning("Enrollment timed out waiting for finger taps")
                            return None
                        msg = self.wait_for_mesa_message(timeout_s=min(0.15, remaining))
                        if msg is None:
                            continue
                        status, _msg_type, in_val, payload = msg
                        if status == MESA_ENROLLMENT_STATUS:
                            logging.info("Touch ID enrollment progress: step/code=0x%X (%d)", in_val, in_val)
                            if MESA_ENROLLMENT_CONTINUE_MIN <= in_val <= MESA_ENROLLMENT_CONTINUE_MAX:
                                self.perform_biometric_command(
                                    CMD_BK_CONTINUE_ENROLLMENT, response_capacity=0
                                )
                        elif status == MESA_ENROLLMENT_COMPLETE and len(payload) >= IDENTITY_V1_SIZE:
                            enrolled_uid, ident = struct.unpack_from("<i16s", payload, 0)
                            logging.info(
                                "Touch ID enrollment COMPLETE for uid=%d | id=%s",
                                enrolled_uid,
                                ident.hex(),
                            )
                            fresh = self._list_identities_unlocked(user_id)
                            logging.info("Verified fresh identities after completion: count=%d", len(fresh))
                            already_existed = any(ex_ident == ident for _, ex_ident in existing_ids)
                            if existing_ids and len(fresh) < len(existing_ids):
                                raise RuntimeError(
                                    f"Refusing to overwrite catacombs: expected >= {len(existing_ids)} identities, got {len(fresh)}"
                                )
                            completed = True
                            if not already_existed:
                                self._save_catacombs(user_id, state_dir)
                            else:
                                logging.info(
                                    "Touch ID enrollment returned already-enrolled identity %s...; forwarding to Windows Hello duplicate check",
                                    ident.hex()[:12],
                                )
                            sync_finger_map(fresh, map_path=state_dir / "finger_map.json")
                            return ident
                finally:
                    if not completed:
                        self.cancel_operation()

    def remove_finger(self, selector: str, user_id: int = 501) -> bytes:
        """Removes one enrolled T1 Mesa identity (by finger_id 1..3 or UUID prefix) via BiometricKit 0x0D."""
        state_dir = pathlib.Path(__file__).resolve().parent.parent / "t1_state"
        map_path = state_dir / "finger_map.json"
        self.restore_catacombs(user_id=user_id)

        with self._lock:
            existing_ids = self._list_identities_unlocked(user_id)
            if not existing_ids:
                raise RuntimeError(f"No enrolled Touch ID identities found on T1 for uid={user_id}")

            with _FINGER_MAP_LOCK:
                entries = _load_finger_map_unlocked(map_path)

            sel = selector.strip().lower()
            target_ident: Optional[bytes] = None
            target_fid: Optional[int] = None

            if sel.isdigit():
                wanted_fid = int(sel)
                for _uid, ident in existing_ids:
                    info = entries.get(ident.hex().lower())
                    if info is not None and info.get("finger_id") == wanted_fid:
                        target_ident = ident
                        target_fid = wanted_fid
                        break
                if target_ident is None and 1 <= wanted_fid <= len(existing_ids):
                    target_ident = existing_ids[wanted_fid - 1][1]
                    target_fid = wanted_fid
            else:
                matches = [
                    ident for _uid, ident in existing_ids
                    if ident.hex().lower() == sel or ident.hex().lower().startswith(sel)
                ]
                if len(matches) > 1:
                    raise ValueError(f"Ambiguous UUID prefix '{selector}' matched {len(matches)} identities")
                if len(matches) == 1:
                    target_ident = matches[0]
                    info = entries.get(target_ident.hex().lower())
                    target_fid = info.get("finger_id") if info else None

            if target_ident is None:
                avail = [
                    f"finger_id={entries.get(ident.hex().lower(), {}).get('finger_id', '?')}:{ident.hex()}"
                    for _uid, ident in existing_ids
                ]
                raise ValueError(f"No T1 identity matched '{selector}'. Available: {', '.join(avail)}")

            import shutil as _shutil
            ts_tag = time.strftime("%Y%m%d_%H%M%S")
            bk_dir = state_dir.parent / f"t1_state_backup_rm_{ts_tag}"
            bk_dir.mkdir(parents=True, exist_ok=True)
            for fname in ("catacomb_501.bin", "catacomb_master.bin", "finger_map.json", "keybag.state"):
                src_f = state_dir / fname
                if src_f.is_file():
                    _shutil.copy2(src_f, bk_dir / fname)
            xart_src = state_dir.parent / "fdr_backup" / "record.xart"
            if xart_src.is_file():
                _shutil.copy2(xart_src, bk_dir / "record.xart")
            logging.info("Backed up pre-removal state to %s", bk_dir)

            publish_keybag_first_unlock(state_dir / "keybag.state")
            with T1SepKeybagAcmLease(state_dir / "keybag.state", for_enrollment=True) as cred:
                self._enable_policies_with_cred(user_id, cred)
                base_payload = struct.pack("<i16s", user_id, target_ident)
                try:
                    self.perform_biometric_command(
                        CMD_BK_REMOVE_IDENTITY, body=base_payload, response_capacity=0
                    )
                except Exception as first_exc:
                    logging.debug("0x0D without ACM auth returned %s; retrying with ACM auth...", first_exc)
                    self.perform_biometric_command(
                        CMD_BK_REMOVE_IDENTITY,
                        body=base_payload + encode_bk_authorization(cred),
                        response_capacity=0,
                    )

            remaining = self._list_identities_unlocked(user_id)
            if any(ident == target_ident for _uid, ident in remaining):
                raise RuntimeError(f"T1 Secure Enclave still reports {target_ident.hex()} after 0x0D removal")

            self._save_catacombs(user_id, state_dir)

            with _FINGER_MAP_LOCK:
                updated_entries = _load_finger_map_unlocked(map_path)
                updated_entries.pop(target_ident.hex().lower(), None)
                _save_finger_map_unlocked(map_path, updated_entries)
            sync_finger_map(remaining, map_path=map_path)

            logging.info(
                "Removed T1 Touch ID slot (finger_id=%s, ident=%s); %d identity(ies) remaining.",
                target_fid if target_fid is not None else "?",
                target_ident.hex(),
                len(remaining),
            )
            return target_ident

    def clear_all_identities(self, user_id: int = 501) -> int:
        state_dir = pathlib.Path(__file__).resolve().parent.parent / "t1_state"
        map_path = state_dir / "finger_map.json"
        self.restore_catacombs(user_id=user_id)

        with self._lock:
            existing_ids = self._list_identities_unlocked(user_id)
            if not existing_ids:
                with _FINGER_MAP_LOCK:
                    _save_finger_map_unlocked(map_path, {})
                logging.info("T1 Secure Enclave already has 0 identities for uid=%d", user_id)
                return 0

            import shutil as _shutil
            ts_tag = time.strftime("%Y%m%d_%H%M%S")
            bk_dir = state_dir.parent / f"t1_state_backup_clear_{ts_tag}"
            bk_dir.mkdir(parents=True, exist_ok=True)
            for fname in ("catacomb_501.bin", "catacomb_master.bin", "finger_map.json", "keybag.state"):
                src_f = state_dir / fname
                if src_f.is_file():
                    _shutil.copy2(src_f, bk_dir / fname)
            xart_src = state_dir.parent / "fdr_backup" / "record.xart"
            if xart_src.is_file():
                _shutil.copy2(xart_src, bk_dir / "record.xart")
            logging.info("Backed up pre-clear T1 state to %s", bk_dir)

            publish_keybag_first_unlock(state_dir / "keybag.state")
            removed = 0
            with T1SepKeybagAcmLease(state_dir / "keybag.state", for_enrollment=True) as cred:
                self._enable_policies_with_cred(user_id, cred)
                for _uid, target_ident in existing_ids:
                    base_payload = struct.pack("<i16s", user_id, target_ident)
                    try:
                        self.perform_biometric_command(
                            CMD_BK_REMOVE_IDENTITY, body=base_payload, response_capacity=0
                        )
                    except Exception as first_exc:
                        logging.debug("0x0D without ACM auth returned %s; retrying with ACM auth...", first_exc)
                        self.perform_biometric_command(
                            CMD_BK_REMOVE_IDENTITY,
                            body=base_payload + encode_bk_authorization(cred),
                            response_capacity=0,
                        )
                    removed += 1

            remaining = self._list_identities_unlocked(user_id)
            self._save_catacombs(user_id, state_dir)

            with _FINGER_MAP_LOCK:
                _save_finger_map_unlocked(map_path, {})
            if remaining:
                sync_finger_map(remaining, map_path=map_path)

            logging.info(
                "Cleared %d T1 Touch ID identity(ies) via 0x0D; %d remaining.",
                removed,
                len(remaining),
            )
            return removed


# ------------------------------------------------------------------------------
# Inbound xART Storage Service Listener (Host Port 61500)
# ------------------------------------------------------------------------------


# ------------------------------------------------------------------------------
# Multi-Finger Persistent Map (T1 16-byte ident UUID -> finger_id 1..20 + SHA256)
# ------------------------------------------------------------------------------

DEFAULT_FINGER_MAP_PATH = (
    pathlib.Path(__file__).resolve().parent.parent / "t1_state" / "finger_map.json"
)
_FINGER_MAP_LOCK = threading.Lock()


def _load_finger_map_unlocked(map_path: pathlib.Path) -> dict[str, dict[str, int]]:
    if not map_path.is_file():
        return {}
    try:
        raw = json.loads(map_path.read_text(encoding="utf-8"))
        entries = raw.get("entries", {})
        if isinstance(entries, dict):
            return {
                str(k).lower(): {
                    "finger_id": int(v["finger_id"]),
                    "uid": int(v.get("uid", 501)),
                }
                for k, v in entries.items()
                if isinstance(v, dict) and 1 <= int(v.get("finger_id", 0)) <= 20
            }
    except Exception as exc:
        logging.warning("Could not parse %s (%s); rebuilding finger map", map_path.name, exc)
    return {}


def _save_finger_map_unlocked(map_path: pathlib.Path, entries: dict[str, dict[str, int]]) -> None:
    map_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = map_path.with_suffix(".json.tmp")
    payload = {"version": 1, "entries": entries}
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, map_path)


def resolve_finger_id_and_digest(
    uid: int,
    ident: bytes,
    map_path: pathlib.Path = DEFAULT_FINGER_MAP_PATH,
) -> tuple[int, bytes]:
    ident_hex = ident.hex().lower()
    with _FINGER_MAP_LOCK:
        entries = _load_finger_map_unlocked(map_path)
        if ident_hex in entries:
            finger_id = entries[ident_hex]["finger_id"]
        else:
            used_ids = {v["finger_id"] for v in entries.values()}
            finger_id = next((fid for fid in range(1, 21) if fid not in used_ids), 1)
            entries[ident_hex] = {"finger_id": finger_id, "uid": int(uid)}
            _save_finger_map_unlocked(map_path, entries)
            logging.info(
                "Registered T1 finger UUID %s... -> finger_id=%d (uid=%d)",
                ident_hex[:12],
                finger_id,
                uid,
            )
    if finger_id == 1:
        return 1, ENROLLED_FINGER_1_DIGEST
    return finger_id, hashlib.sha256(b"A1707-T1-MESA-FINGER-" + ident).digest()


def sync_finger_map(
    identities: list[tuple[int, bytes]],
    map_path: pathlib.Path = DEFAULT_FINGER_MAP_PATH,
) -> None:
    for uid, ident in identities:
        if len(ident) == 16 and ident != b"\x00" * 16:
            resolve_finger_id_and_digest(uid, ident, map_path=map_path)


class XartStorageServer(threading.Thread):
    """
    Inbound BridgeXPC raw-dictionary responder on [fe80::aede:48ff:fe00:1122]:61500.
    Implements xartstorageremoted (xart-msg.command 100 fetch / 150 save).
    """

    XART_UUID_KEY: str = "__com.apple.BridgeXPC.UUID"

    def __init__(
        self,
        stack: UserSpaceIpv6TcpStack,
        xart_path: pathlib.Path,
        volume_uuid_path: pathlib.Path = DEFAULT_VOLUME_UUID_PATH,
    ) -> None:
        super().__init__(name="t1-xart-server", daemon=True)
        self.stack = stack
        self.xart_path = xart_path
        self.volume_uuid = self._load_or_create_volume_uuid(volume_uuid_path)
        self.stop_event = threading.Event()

    @staticmethod
    def _load_or_create_volume_uuid(path: pathlib.Path) -> bytes:
        if path.is_file():
            raw = path.read_bytes()
            if len(raw) == 16:
                return raw
        path.parent.mkdir(parents=True, exist_ok=True)
        new_uuid = uuid.uuid4().bytes
        path.write_bytes(new_uuid)
        return new_uuid

    @staticmethod
    def _unwrap_u64(val: Any) -> Optional[int]:
        if isinstance(val, int):
            return val
        if isinstance(val, dict) and XART_UINT64_KEY in val and isinstance(val[XART_UINT64_KEY], int):
            return val[XART_UINT64_KEY]
        return None

    def _handle_xart_dict(self, req: Any) -> dict[str, Any]:
        ver_u64 = {XART_UINT64_KEY: 1}
        if not isinstance(req, dict):
            logging.warning("xART RX non-dict payload: %r", type(req).__name__)
            return {"xart-msg.version": ver_u64, "xart-msg.success": False, "xart-msg.error": "not a dictionary"}

        cmd = self._unwrap_u64(req.get("xart-msg.command"))
        logging.info("xART RX command=%s keys=%s", cmd, sorted(req.keys()))

        if cmd == XART_FETCH_COMMAND:
            if self.xart_path.is_file():
                wire_xart = self.xart_path.read_bytes()
                logging.info("xART FETCH (100): served %d bytes from %s", len(wire_xart), self.xart_path.name)
            else:
                wire_xart = b"\x00\x00\x00\x00"
                logging.info("xART FETCH (100): served initial empty record (00 00 00 00)")
            return {
                "xart-msg.version": ver_u64,
                "xart-msg.success": True,
                "xart-msg.xart": wire_xart,
                "xart-msg.volume-uuid": {self.XART_UUID_KEY: self.volume_uuid},
                "xart-msg.volume-external?": False,
            }

        if cmd == XART_SAVE_COMMAND:
            raw_blob = req.get("xart-msg.xart")
            if not isinstance(raw_blob, (bytes, bytearray)) or len(raw_blob) < 4 or len(raw_blob) > XART_MAX_RECORD_LEN + 4:
                logging.warning("xART SAVE (150): rejected invalid blob type=%s len=%s", type(raw_blob).__name__, len(raw_blob) if isinstance(raw_blob, (bytes, bytearray)) else -1)
                return {
                    "xart-msg.version": ver_u64,
                    "xart-msg.success": False,
                    "xart-msg.error": "missing or invalid xart bytes",
                }
            self.xart_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.xart_path.with_suffix(".tmp")
            tmp.write_bytes(bytes(raw_blob))
            os.replace(tmp, self.xart_path)
            logging.info("xART SAVE (150): persisted %d bytes to %s", len(raw_blob), self.xart_path.name)
            return {
                "xart-msg.version": ver_u64,
                "xart-msg.success": True,
            }

        logging.warning("xART RX unsupported command=%r", cmd)
        return {
            "xart-msg.version": ver_u64,
            "xart-msg.success": False,
            "xart-msg.error": f"unsupported xART command {cmd!r}",
        }

    def _serve_client(self, conn: _TcpConn) -> None:
        logging.info("xART inbound TCP connection accepted from port %d", conn.remote_port)
        try:
            perform_server_hello(self.stack, conn, "xartstorageremoted")
            while not self.stop_event.is_set() and conn.state == "ESTABLISHED":
                try:
                    msg_type, body = recv_bridgexpc_frame(self.stack, conn, timeout_s=0.5)
                except TimeoutError:
                    continue
                if msg_type != FRAME_BINARY_PLIST:
                    continue
                req_obj = plistlib.loads(body)
                rsp_dict = self._handle_xart_dict(req_obj)
                rsp_bytes = plistlib.dumps(rsp_dict, fmt=plistlib.FMT_BINARY)
                send_bridgexpc_frame(self.stack, conn, FRAME_BINARY_PLIST, rsp_bytes)
        except Exception as exc:
            logging.info("xART client session ended: %s", exc)
        finally:
            self.stack.close_tcp(conn)

    def run(self) -> None:
        logging.info("Listening for T1 xART connections on [fe80::aede:48ff:fe00:1122]:%d", XART_SERVICE_PORT)
        while not self.stop_event.is_set():
            conn = self.stack.accept_xart(timeout_s=0.5)
            if conn is not None:
                threading.Thread(
                    target=self._serve_client, args=(conn,), name="t1-xart-client", daemon=True
                ).start()


# ------------------------------------------------------------------------------
# Named Pipe Server Backed by Live T1 BiometricKit + FDRData
# ------------------------------------------------------------------------------

class T1LiveBridgeServer(TouchIDSensorServer):
    """Named Pipe server backed by verified FDRData and live T1 BridgeXPC Touch ID."""

    def __init__(
        self,
        pipe_name: str,
        default_sim_mode: int,
        fdr: FDRDataArchive,
        biometric_client: Optional[T1BiometricClient] = None,
        biometric_user_id: int = 501,
        capture_timeout_s: float = 120.0,
        t1_ready_event: Optional[threading.Event] = None,
        t1_init_failed: Optional[threading.Event] = None,
        verbose: bool = False,
    ) -> None:
        super().__init__(pipe_name=pipe_name, default_sim_mode=default_sim_mode, verbose=verbose)
        self.fdr = fdr
        self.biometric_client = biometric_client
        self.biometric_user_id = biometric_user_id
        self.capture_timeout_s = capture_timeout_s
        self.t1_ready_event = t1_ready_event
        self.t1_init_failed = t1_init_failed
        self._had_client: bool = False
        self._reinit_lock = threading.Lock()
        self._last_wall_s: float = time.time()
        self._last_mono_s: float = time.monotonic()
        self.reinit_callback: Optional[Any] = None
        self._cached_match_expires_mono: float = 0.0
        self._cached_match_uses_left: int = 0
        self._cached_match_uid: int = 0
        self._cached_match_ident: bytes = b"\x00" * 16

    def sync_wake_clocks(self) -> None:
        self._last_wall_s = time.time()
        self._last_mono_s = time.monotonic()

    def _check_sleep_wake_and_recover(self, force: bool = False) -> None:
        if self.reinit_callback is None:
            return
        if getattr(self, "_suspending", None) is not None and self._suspending.is_set():
            return
        now_wall = time.time()
        now_mono = time.monotonic()
        drift = (now_wall - self._last_wall_s) - (now_mono - self._last_mono_s)
        self.sync_wake_clocks()
        if not force and drift < 4.0:
            return
        logging.info(
            "Wake / USB reset recovery triggered (clock_drift=%.1fs, force=%s)...",
            drift,
            force,
        )
        self.reinit_callback()

    def handle_frame(self, frame: PacketFrame) -> bytes:
        self._had_client = True
        if frame.msg_type == CMD_CANCEL and (
            (self.t1_init_failed is not None and self.t1_init_failed.is_set())
            or (self.t1_ready_event is not None and not self.t1_ready_event.is_set())
        ):
            self._cached_match_expires_mono = 0.0
            self._cached_match_uses_left = 0
            return encode_packet(
                RSP_ACK, frame.seq_id, STATUS_CANCELED, ACK_RSP_STRUCT.pack(frame.seq_id, 0)
            )
        if frame.msg_type not in (CMD_PING, CMD_CANCEL):
            self._check_sleep_wake_and_recover()
        if self.t1_init_failed is not None and self.t1_init_failed.is_set():
            if frame.msg_type == CMD_CAPTURE_SAMPLE:
                return encode_packet(RSP_CAPTURE_RESULT, frame.seq_id, STATUS_CANCELED, b"")
            if frame.msg_type != CMD_PING:
                return encode_packet(
                    RSP_ERROR, frame.seq_id, STATUS_CANCELED, ERROR_RSP_STRUCT.pack(frame.msg_type, STATUS_CANCELED)
                )
        if self.t1_ready_event is not None and not self.t1_ready_event.is_set():
            if frame.msg_type == CMD_CANCEL:
                self._cached_match_expires_mono = 0.0
                self._cached_match_uses_left = 0
                return encode_packet(
                    RSP_ACK, frame.seq_id, STATUS_CANCELED, ACK_RSP_STRUCT.pack(frame.seq_id, 0)
                )
            if (
                getattr(self, "_suspending", None) is not None
                and self._suspending.is_set()
                and frame.msg_type != CMD_PING
            ):
                if frame.msg_type == CMD_CAPTURE_SAMPLE:
                    time.sleep(0.25)
                    return encode_packet(RSP_CAPTURE_RESULT, frame.seq_id, STATUS_CANCELED, b"")
                return encode_packet(
                    RSP_ERROR, frame.seq_id, STATUS_CANCELED, ERROR_RSP_STRUCT.pack(frame.msg_type, STATUS_CANCELED)
                )
            if frame.msg_type != CMD_PING:
                now_m = time.monotonic()
                if (now_m - getattr(self, "_last_hold_log_mono", 0.0)) >= 5.0:
                    self._last_hold_log_mono = now_m
                    logging.info(
                        "Holding Named Pipe cmd=0x%04X while T1 hardware finishes init/wake...",
                        frame.msg_type,
                    )
                self.t1_ready_event.wait(timeout=3.5)
        if (self.t1_init_failed is not None and self.t1_init_failed.is_set()) or (
            self.t1_ready_event is not None and not self.t1_ready_event.is_set()
        ):
            if frame.msg_type == CMD_CANCEL:
                self._cached_match_expires_mono = 0.0
                self._cached_match_uses_left = 0
                return encode_packet(
                    RSP_ACK, frame.seq_id, STATUS_CANCELED, ACK_RSP_STRUCT.pack(frame.seq_id, 0)
                )
            if frame.msg_type == CMD_CAPTURE_SAMPLE:
                return encode_packet(RSP_CAPTURE_RESULT, frame.seq_id, STATUS_CANCELED, b"")
            if frame.msg_type != CMD_PING:
                return encode_packet(
                    RSP_ERROR, frame.seq_id, STATUS_CANCELED, ERROR_RSP_STRUCT.pack(frame.msg_type, STATUS_CANCELED)
                )
        if self.biometric_client is None:
            return super().handle_frame(frame)

        cmd = frame.msg_type
        seq = frame.seq_id

        if cmd == CMD_PING:
            client_ts = 0
            if len(frame.payload) == PING_REQ_STRUCT.size:
                (client_ts,) = PING_REQ_STRUCT.unpack(frame.payload)
            elif len(frame.payload) != 0:
                return encode_packet(
                    RSP_ERROR, seq, STATUS_INVALID_FRAME, ERROR_RSP_STRUCT.pack(cmd, len(frame.payload))
                )
            return encode_packet(
                RSP_PONG, seq, STATUS_SUCCESS, PONG_RSP_STRUCT.pack(client_ts, self.uptime_ms())
            )

        if cmd == CMD_GET_DEVICE_INFO:
            if len(frame.payload) != 0:
                return encode_packet(
                    RSP_ERROR, seq, STATUS_INVALID_FRAME, ERROR_RSP_STRUCT.pack(cmd, len(frame.payload))
                )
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

        cancel_lock = self.__dict__.setdefault("_cancel_state_lock", threading.Lock())
        cancel_evt = self.__dict__.setdefault("_capture_cancel_event", threading.Event())
        self.__dict__.setdefault("_capture_in_flight", False)
        self.__dict__.setdefault("_recent_enroll_ident", b"\x00" * 16)
        self.__dict__.setdefault("_recent_enroll_expires_mono", 0.0)
        self.__dict__.setdefault("_recent_enroll_uses_left", 0)

        if cmd == CMD_CANCEL:
            with cancel_lock:
                self._cached_match_expires_mono = 0.0
                self._cached_match_uses_left = 0
                self._recent_enroll_expires_mono = 0.0
                self._recent_enroll_uses_left = 0
                if self._capture_in_flight:
                    cancel_evt.set()
            if self.biometric_client._lock.acquire(blocking=False):
                try:
                    self.biometric_client.cancel_operation()
                finally:
                    self.biometric_client._lock.release()
            logging.info("CMD_CANCEL (seq=%d): signaled active capture abort", seq)
            return encode_packet(RSP_ACK, seq, STATUS_CANCELED, ACK_RSP_STRUCT.pack(seq, 0))

        if cmd == CMD_CLEAR_IDENTITIES:
            with cancel_lock:
                self._cached_match_expires_mono = 0.0
                self._cached_match_uses_left = 0
                self._recent_enroll_expires_mono = 0.0
                self._recent_enroll_uses_left = 0
                if self._capture_in_flight:
                    cancel_evt.set()
            logging.info("CMD_CLEAR_IDENTITIES (seq=%d): clearing all T1 Secure Enclave identities...", seq)
            try:
                removed_count = self.biometric_client.clear_all_identities(user_id=getattr(self, "biometric_user_id", 501))
            except Exception as exc:
                logging.error("CMD_CLEAR_IDENTITIES failed: %s", exc)
                return encode_packet(
                    RSP_ERROR, seq, STATUS_TIMEOUT, ERROR_RSP_STRUCT.pack(cmd, 0x06)
                )
            logging.info("CMD_CLEAR_IDENTITIES (seq=%d): cleared %d T1 identity(ies)", seq, removed_count)
            return encode_packet(RSP_ACK, seq, STATUS_SUCCESS, ACK_RSP_STRUCT.pack(seq, removed_count))

        if cmd == CMD_CAPTURE_SAMPLE:
            requested_mode = self.default_sim_mode
            if len(frame.payload) == CAPTURE_REQ_STRUCT.size:
                (req_val,) = CAPTURE_REQ_STRUCT.unpack(frame.payload)
                if req_val != 0:
                    requested_mode = req_val

            if requested_mode == SIM_MODE_ENROLL:
                self._cached_match_expires_mono = 0.0
                self._cached_match_uses_left = 0
                now_enroll_mono = time.monotonic()
                if (
                    self._recent_enroll_uses_left > 0
                    and now_enroll_mono < self._recent_enroll_expires_mono
                    and len(self._recent_enroll_ident) == 16
                    and self._recent_enroll_ident != b"\x00" * 16
                ):
                    self._recent_enroll_uses_left -= 1
                    reused_ident = self._recent_enroll_ident
                    finger_id, digest = resolve_finger_id_and_digest(self.biometric_user_id, reused_ident)
                    token = compute_assertion_token(seq, finger_id, digest)
                    self.last_issued_seq_id = seq
                    self.last_issued_token = token
                    logging.info(
                        "Reusing just-completed T1 enrollment within 2.5s window (seq=%d, uid=%d, finger_id=%d, ident=%s..., uses_left=%d)",
                        seq,
                        self.biometric_user_id,
                        finger_id,
                        reused_ident.hex()[:12],
                        self._recent_enroll_uses_left,
                    )
                    time.sleep(0.05)
                    payload = CAPTURE_RSP_STRUCT.pack(
                        finger_id,
                        98,
                        0,
                        FLAG_ENCLAVE_SIGNED,
                        digest,
                        token,
                    )
                    return encode_packet(RSP_CAPTURE_RESULT, seq, STATUS_SUCCESS, payload)
                logging.info(
                    "Starting live T1 Touch ID enrollment on A1707 sensor (seq=%d, uid=%d) — place and lift finger ~6-8 times...",
                    seq,
                    self.biometric_user_id,
                )
                with cancel_lock:
                    cancel_evt.clear()
                    self._capture_in_flight = True
                enrolled_ident: Optional[bytes] = None
                try:
                    try:
                        existing_t1_ids = self.biometric_client.restore_catacombs(
                            user_id=self.biometric_user_id
                        )
                        if len(existing_t1_ids) >= 3:
                            logging.info(
                                "T1 Secure Enclave already has %d/3 fingers enrolled; touch your enrolled finger on the sensor to link it to Windows Hello (seq=%d, uid=%d)...",
                                len(existing_t1_ids),
                                seq,
                                self.biometric_user_id,
                            )
                            outcome, _m_uid, m_ident = self.biometric_client.match_once(
                                user_id=self.biometric_user_id,
                                timeout_s=max(self.capture_timeout_s, 30.0),
                                stop_event=getattr(self, "service_stop_event", None),
                            )
                            if outcome == "matched" and len(m_ident) == 16:
                                enrolled_ident = m_ident
                        else:
                            enrolled_ident = self.biometric_client.enroll_finger(
                                user_id=self.biometric_user_id,
                                timeout_s=max(self.capture_timeout_s, 60.0),
                                stop_event=getattr(self, "service_stop_event", None),
                                cancel_event=cancel_evt,
                            )
                    except Exception as exc:
                        if cancel_evt.is_set():
                            enrolled_ident = None
                        else:
                            logging.error("Live T1 enroll_finger error: %s", exc)
                            return encode_packet(
                                RSP_ERROR, seq, STATUS_TIMEOUT, ERROR_RSP_STRUCT.pack(cmd, 0x05)
                            )
                finally:
                    with cancel_lock:
                        self._capture_in_flight = False

                if cancel_evt.is_set() or (
                    getattr(self, "service_stop_event", None) is not None
                    and self.service_stop_event.is_set()
                ):
                    logging.info("Live Touch ID enrollment canceled (seq=%d)", seq)
                    return encode_packet(RSP_CAPTURE_RESULT, seq, STATUS_CANCELED, b"")

                if enrolled_ident is None or len(enrolled_ident) != 16:
                    logging.info("Live Touch ID enrollment timed out or returned no identity (seq=%d)", seq)
                    payload = CAPTURE_RSP_STRUCT.pack(0, 0, 0, 0, b"\x00" * 32, b"\x00" * 32)
                    return encode_packet(RSP_CAPTURE_RESULT, seq, STATUS_TIMEOUT, payload)

                finger_id, digest = resolve_finger_id_and_digest(self.biometric_user_id, enrolled_ident)
                logging.info(
                    "Enrolled T1 identity resolved to slot %d/%d (uid=%d, ident=%s...)",
                    finger_id,
                    T1_MAX_ENROLLED_FINGERS,
                    self.biometric_user_id,
                    enrolled_ident.hex()[:12],
                )
                token = compute_assertion_token(seq, finger_id, digest)
                self.last_issued_seq_id = seq
                self.last_issued_token = token
                logging.info(
                    "LIVE TOUCH ID ENROLLED (uid=%d, finger_id=%d, ident=%s...)",
                    self.biometric_user_id,
                    finger_id,
                    enrolled_ident.hex()[:12],
                )
                self._recent_enroll_ident = enrolled_ident
                self._recent_enroll_expires_mono = time.monotonic() + 2.5
                self._recent_enroll_uses_left = 1
                payload = CAPTURE_RSP_STRUCT.pack(
                    finger_id,
                    98,
                    0,
                    FLAG_ENCLAVE_SIGNED,
                    digest,
                    token,
                )
                return encode_packet(RSP_CAPTURE_RESULT, seq, STATUS_SUCCESS, payload)

            self._recent_enroll_expires_mono = 0.0
            self._recent_enroll_uses_left = 0
            now_mono = time.monotonic()
            if (
                self._cached_match_uses_left > 0
                and now_mono < self._cached_match_expires_mono
                and self._cached_match_ident != b"\x00" * 16
            ):
                self._cached_match_uses_left -= 1
                outcome = "matched"
                matched_uid = self._cached_match_uid
                ident = self._cached_match_ident
                logging.info(
                    "Reusing fresh Touch ID match within 2.0s window (seq=%d, uid=%d, ident=%s..., uses_left=%d)",
                    seq,
                    matched_uid,
                    ident.hex()[:12],
                    self._cached_match_uses_left,
                )
                time.sleep(0.03)
            else:
                logging.info("Waiting for live Touch ID finger touch on A1707 sensor (seq=%d)...", seq)
                with cancel_lock:
                    cancel_evt.clear()
                    self._capture_in_flight = True
                try:
                    try:
                        outcome, matched_uid, ident = self.biometric_client.match_once(
                            user_id=self.biometric_user_id,
                            timeout_s=self.capture_timeout_s,
                            stop_event=getattr(self, "service_stop_event", None),
                            cancel_event=cancel_evt,
                        )
                    except Exception as exc:
                        if cancel_evt.is_set():
                            outcome, matched_uid, ident = "canceled", 0, b"\x00" * 16
                        else:
                            if getattr(self, "_suspending", None) is not None and self._suspending.is_set():
                                logging.info("Skipping S3 wake re-init for match_once during active suspend (%s).", exc)
                                return encode_packet(RSP_CAPTURE_RESULT, seq, STATUS_CANCELED, b"")
                            logging.warning("Live T1 match_once error (%s); attempting S3 wake re-init...", exc)
                            try:
                                self._check_sleep_wake_and_recover(force=True)
                                outcome, matched_uid, ident = self.biometric_client.match_once(
                                    user_id=self.biometric_user_id,
                                    timeout_s=self.capture_timeout_s,
                                    stop_event=getattr(self, "service_stop_event", None),
                                    cancel_event=cancel_evt,
                                )
                            except Exception as exc2:
                                logging.error("Live T1 match_once failed after wake recovery: %s", exc2)
                                return encode_packet(
                                    RSP_ERROR, seq, STATUS_TIMEOUT, ERROR_RSP_STRUCT.pack(cmd, 0x04)
                                )
                finally:
                    with cancel_lock:
                        self._capture_in_flight = False
                if outcome == "matched":
                    self._cached_match_uid = matched_uid
                    self._cached_match_ident = ident
                    self._cached_match_expires_mono = time.monotonic() + 2.0
                    self._cached_match_uses_left = 6
                else:
                    self._cached_match_expires_mono = 0.0
                    self._cached_match_uses_left = 0

            if outcome == "no_identities":
                logging.info(
                    "Zero enrolled T1 identities (seq=%d); returning signed empty sample so WinBioLocateSensor can proceed to enrollment.",
                    seq,
                )
                empty_digest = b"\x00" * 32
                token = compute_assertion_token(seq, 0, empty_digest)
                payload = CAPTURE_RSP_STRUCT.pack(
                    0,
                    80,
                    0,
                    FLAG_ENCLAVE_SIGNED,
                    empty_digest,
                    token,
                )
                return encode_packet(RSP_CAPTURE_RESULT, seq, STATUS_BAD_MATCH, payload)

            if outcome == "canceled":
                logging.info("Live Touch ID capture canceled (seq=%d)", seq)
                return encode_packet(RSP_CAPTURE_RESULT, seq, STATUS_CANCELED, b"")

            if outcome == "matched":
                finger_id, digest = resolve_finger_id_and_digest(matched_uid, ident)
                token = compute_assertion_token(seq, finger_id, digest)
                self.last_issued_seq_id = seq
                self.last_issued_token = token
                logging.info(
                    "LIVE TOUCH ID MATCHED (uid=%d, finger_id=%d, ident=%s...)",
                    matched_uid,
                    finger_id,
                    ident.hex()[:12],
                )
                payload = CAPTURE_RSP_STRUCT.pack(
                    finger_id,
                    98,
                    0,
                    FLAG_ENCLAVE_SIGNED,
                    digest,
                    token,
                )
                return encode_packet(RSP_CAPTURE_RESULT, seq, STATUS_SUCCESS, payload)

            if outcome == "nomatch":
                digest = UNENROLLED_FINGER_DIGEST
                token = compute_assertion_token(seq, 0, digest)
                logging.warning("LIVE TOUCH ID NO-MATCH (unrecognized finger)")
                payload = CAPTURE_RSP_STRUCT.pack(
                    0,
                    90,
                    0,
                    FLAG_ENCLAVE_SIGNED,
                    digest,
                    token,
                )
                return encode_packet(RSP_CAPTURE_RESULT, seq, STATUS_BAD_MATCH, payload)

            logging.info("Live Touch ID capture timed out (seq=%d)", seq)
            payload = CAPTURE_RSP_STRUCT.pack(0, 0, 0, 0, b"\x00" * 32, b"\x00" * 32)
            return encode_packet(RSP_CAPTURE_RESULT, seq, STATUS_TIMEOUT, payload)

        return super().handle_frame(frame)


# ------------------------------------------------------------------------------
# CLI Entry Point
# ------------------------------------------------------------------------------

def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Apple T1 Touch ID User-Mode Bridge (FDRData + WinUSB CDC-NCM + BridgeXPC + Named Pipe)"
    )
    parser.add_argument(
        "--mode",
        choices=("offline", "usb-probe", "live-t1", "live-usb"),
        default="offline",
        help="Bridge operating mode (default: offline)",
    )
    parser.add_argument(
        "--fdr-path",
        type=pathlib.Path,
        default=DEFAULT_FDR_PATH,
        help=f"Path to local FDRData backup (default: {DEFAULT_FDR_PATH})",
    )
    parser.add_argument(
        "--xart-path",
        type=pathlib.Path,
        default=DEFAULT_XART_PATH,
        help=f"Path to persistent xART record file (default: {DEFAULT_XART_PATH})",
    )
    parser.add_argument(
        "--pipe-name",
        default=DEFAULT_PIPE_NAME,
        help=f"Win32 Named Pipe path (default: {DEFAULT_PIPE_NAME})",
    )
    parser.add_argument(
        "--user-id",
        type=int,
        default=501,
        help="Biometric user ID on T1 Mesa (default: 501)",
    )
    parser.add_argument(
        "--enroll",
        action="store_true",
        help="Run an interactive Touch ID fingerprint enrollment on the live T1 before serving",
    )
    parser.add_argument(
        "--list-fingers",
        action="store_true",
        help="List enrolled Touch ID identities stored in the T1 Secure Enclave and exit",
    )
    parser.add_argument(
        "--remove-finger",
        default=None,
        metavar="SLOT_OR_UUID",
        help="Remove one enrolled T1 fingerprint slot (finger_id 1..3 or UUID prefix) via BiometricKit 0x0D and exit",
    )
    parser.add_argument(
        "--match-test",
        action="store_true",
        help="Run a single live Touch ID fingerprint match test and exit",
    )
    parser.add_argument(
        "--default-mode",
        choices=tuple(SIM_MODE_NAMES.keys()),
        default="match",
        help="Fallback capture mode when offline (default: match)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Exit after serving one client session",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable debug-level hex and FDR logging",
    )
    parser.add_argument(
        "--force-restore",
        action="store_true",
        help="Force 0x40 master+user catacomb restore even if identities are already loaded in RAM",
    )
    parser.add_argument(
        "--service",
        action="store_true",
        help="Run as a native Win32 SCM Windows Service (T1TouchIDBridge)",
    )
    parser.add_argument(
        "--capture-timeout",
        type=float,
        default=120.0,
        help="Seconds to wait for a finger touch during CMD_CAPTURE_SAMPLE (default: 120.0)",
    )
    parser.add_argument(
        "--log-file",
        type=pathlib.Path,
        default=None,
        help="Optional log file path (used in --service mode)",
    )
    return parser.parse_args(argv)


def main(
    argv: Optional[list[str]] = None,
    service_ready_event: Optional[threading.Event] = None,
    service_stop_event: Optional[threading.Event] = None,
) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    logging.root.handlers.clear()
    log_handlers: list[logging.Handler] = []
    if args.log_file is not None:
        args.log_file.parent.mkdir(parents=True, exist_ok=True)
        log_handlers.append(logging.handlers.RotatingFileHandler(args.log_file, maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8"))
    if not args.service or args.log_file is None:
        log_handlers.append(logging.StreamHandler())
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
        handlers=log_handlers,
    )
    if args.service:
        logging.info("=== T1TouchIDBridge SCM Service starting (PID=%d) ===", os.getpid())

    fdr = FDRDataArchive(args.fdr_path)
    fdr.log_summary()

    if args.mode == "usb-probe":
        transport = T1MesaUsbTransport()
        info = transport.probe_readonly()
        logging.info("Read-only USB probe result: %s", info)
        return 0

    ncm_link: Optional[WinUsbNcmLink] = None
    ipv6_stack: Optional[UserSpaceIpv6TcpStack] = None
    biometric_client: Optional[T1BiometricClient] = None
    xart_server: Optional[XartStorageServer] = None
    t1_ready_event: Optional[threading.Event] = None
    t1_init_failed: Optional[threading.Event] = None

    def _init_live_t1() -> None:
        nonlocal ncm_link, ipv6_stack, biometric_client, xart_server
        ncm_link = WinUsbNcmLink()
        ncm_link.open()
        ipv6_stack = UserSpaceIpv6TcpStack(ncm_link)
        ipv6_stack.start()

        xart_server = XartStorageServer(stack=ipv6_stack, xart_path=args.xart_path)
        xart_server.start()

        biometric_client = T1BiometricClient(stack=ipv6_stack, port=BIOMETRIC_SERVICE_PORT)
        biometric_client.connect()
        biometric_client.ensure_fdr_calibration(fdr)
        enrolled = biometric_client.restore_catacombs(user_id=args.user_id, force_restore=args.force_restore)
        sync_finger_map(enrolled)
        logging.info("T1 Mesa enrolled identities count: %d", len(enrolled))

    def _cold_boot_rearm_wbiosrvc(srv: T1LiveBridgeServer) -> None:
        import subprocess
        time.sleep(0.6)
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetTickCount64.restype = ctypes.c_uint64
        uptime_ms = int(k32.GetTickCount64())
        if uptime_ms >= 120_000 or srv._had_client:
            return
        logging.info(
            "Cold-boot startup detected (uptime=%.1fs, no WbioSrvc client yet); restarting WbioSrvc to re-arm Windows Hello...",
            uptime_ms / 1000.0,
        )
        try:
            subprocess.run(["sc.exe", "stop", "WbioSrvc"], capture_output=True, timeout=10)
            for _ in range(18):
                q = subprocess.run(["sc.exe", "query", "WbioSrvc"], capture_output=True, text=True, timeout=5)
                if "STOPPED" in q.stdout:
                    break
                time.sleep(0.3)
            subprocess.run(["sc.exe", "start", "WbioSrvc"], capture_output=True, timeout=10)
            logging.info("Cold-boot WbioSrvc re-arm complete.")
        except Exception as exc:
            logging.warning("Cold-boot WbioSrvc re-arm skipped: %s", exc)

    if args.mode in ("live-t1", "live-usb"):
        if args.enroll or args.match_test or getattr(args, "list_fingers", False) or getattr(args, "remove_finger", None):
            try:
                _init_live_t1()
                assert biometric_client is not None
                if getattr(args, "list_fingers", False):
                    ids = biometric_client.restore_catacombs(user_id=args.user_id)
                    entries = _load_finger_map_unlocked(DEFAULT_FINGER_MAP_PATH)
                    logging.info("Enrolled T1 identities for uid=%d: count=%d", args.user_id, len(ids))
                    for idx, (uid, ident) in enumerate(ids, start=1):
                        fid = entries.get(ident.hex().lower(), {}).get("finger_id", "?")
                        logging.info("  [%d] finger_id=%s uid=%d ident=%s", idx, fid, uid, ident.hex())
                    return 0
                if getattr(args, "remove_finger", None):
                    removed = biometric_client.remove_finger(args.remove_finger, user_id=args.user_id)
                    logging.info("Successfully deleted T1 identity %s", removed.hex())
                    return 0
                if args.enroll:
                    logging.info("Place and lift your finger repeatedly on the Touch ID sensor to enroll...")
                    new_id = biometric_client.enroll_finger(user_id=args.user_id)
                    if new_id is None:
                        logging.error("Touch ID enrollment did not complete.")
                        return 1
                if args.match_test:
                    logging.info("Touch the Touch ID sensor now to test live matching...")
                    outcome, uid, ident = biometric_client.match_once(user_id=args.user_id, timeout_s=15.0)
                    logging.info("Live match test result: outcome=%s uid=%d ident=%s", outcome, uid, ident.hex())
                    return 0 if outcome == "matched" else 2
            except Exception as exc:
                logging.error("Live T1 BiometricKit / SEP session error: %s", exc)
                return 1
            finally:
                if xart_server is not None:
                    xart_server.stop_event.set()
                if biometric_client is not None:
                    biometric_client.close()
                if ipv6_stack is not None:
                    ipv6_stack.stop()
                if ncm_link is not None:
                    ncm_link.close()
        else:
            t1_ready_event = threading.Event()
            t1_init_failed = threading.Event()

    server = T1LiveBridgeServer(
        pipe_name=args.pipe_name,
        default_sim_mode=SIM_MODE_NAMES[args.default_mode],
        fdr=fdr,
        biometric_client=biometric_client,
        biometric_user_id=args.user_id,
        capture_timeout_s=args.capture_timeout,
        t1_ready_event=t1_ready_event,
        t1_init_failed=t1_init_failed,
        verbose=args.verbose,
    )

    def _signal_scm_ready() -> None:
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.OpenEventW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
            k32.OpenEventW.restype = wintypes.HANDLE
            k32.SetEvent.argtypes = [wintypes.HANDLE]
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            h_ev = k32.OpenEventW(0x0002, False, "Global\\T1TouchIDBridgeReady")
            if h_ev:
                k32.SetEvent(h_ev)
                k32.CloseHandle(h_ev)
                logging.info("Signaled Global\\T1TouchIDBridgeReady to Windows SCM.")
        except Exception as exc:
            logging.debug("Global\\T1TouchIDBridgeReady signal skipped: %s", exc)

    def _probe_live_winusb_ready() -> bool:
        k32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        k32.CreateFileW.restype = wintypes.HANDLE
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        invalid_handle = ctypes.c_void_p(-1).value
        for mi in (4, 5, 7):
            paths = find_winusb_interface_paths(APPLE_VID, IBRIDGE_T1_PID, mi)
            if not paths:
                return False
            opened = False
            for p_str in paths:
                h = k32.CreateFileW(p_str, 0xC0000000, 3, None, 3, 0x40000000, None)
                if h and h != invalid_handle:
                    k32.CloseHandle(h)
                    opened = True
                    break
            if not opened:
                return False
        return True

    def _is_t1_usb_phantom() -> bool:
        try:
            cfg = ctypes.WinDLL("cfgmgr32.dll")
            cfg.CM_Locate_DevNodeW.argtypes = [ctypes.POINTER(wintypes.DWORD), wintypes.LPCWSTR, wintypes.ULONG]
            cfg.CM_Locate_DevNodeW.restype = wintypes.DWORD
            cfg.CM_Get_DevNode_Status.argtypes = [
                ctypes.POINTER(wintypes.ULONG),
                ctypes.POINTER(wintypes.ULONG),
                wintypes.DWORD,
                wintypes.ULONG,
            ]
            cfg.CM_Get_DevNode_Status.restype = wintypes.DWORD
            devinst = wintypes.DWORD(0)
            status = wintypes.ULONG(0)
            problem = wintypes.ULONG(0)
            import winreg
            inst_ids: list[str] = []
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SYSTEM\CurrentControlSet\Enum\USB\VID_05AC&PID_8600",
                ) as enum_key:
                    idx = 0
                    while True:
                        try:
                            sub = winreg.EnumKey(enum_key, idx)
                            inst_ids.append(rf"USB\VID_05AC&PID_8600\{sub}")
                            idx += 1
                        except OSError:
                            break
            except OSError:
                pass
            if not inst_ids:
                return False
            saw_phantom = False
            for inst_id in inst_ids:
                # CM_LOCATE_DEVNODE_NORMAL = 0x0, CM_LOCATE_DEVNODE_PHANTOM = 0x1, CR_NO_SUCH_DEVNODE = 0x0D
                cr_norm = cfg.CM_Locate_DevNodeW(ctypes.byref(devinst), inst_id, 0x0)
                if cr_norm == 0:
                    cr_st = cfg.CM_Get_DevNode_Status(ctypes.byref(status), ctypes.byref(problem), devinst, 0)
                    if cr_st == 0 and int(problem.value) != 45:
                        return False
                    if cr_st == 0 and int(problem.value) == 45:
                        saw_phantom = True
                elif cr_norm == 0x0D:
                    cr_ph = cfg.CM_Locate_DevNodeW(ctypes.byref(devinst), inst_id, 0x1)
                    if cr_ph == 0:
                        saw_phantom = True
            return saw_phantom
        except Exception:
            return False

    def _wait_for_t1_usb_interfaces(timeout_s: float = 15.0) -> bool:
        import subprocess
        start_m = time.monotonic()
        time.sleep(0.5)
        deadline = start_m + timeout_s
        rescanned = False
        while time.monotonic() < deadline:
            if _probe_live_winusb_ready():
                return True
            elapsed = time.monotonic() - start_m
            if not rescanned and elapsed >= 1.5:
                rescanned = True
                logging.info("T1 MI_04/MI_05/MI_07 not present yet after wake; running pnputil /scan-devices...")
                try:
                    subprocess.run(["pnputil", "/scan-devices"], capture_output=True, timeout=4)
                except Exception as scan_exc:
                    logging.debug("pnputil /scan-devices notice: %s", scan_exc)
                if _probe_live_winusb_ready():
                    return True
            if elapsed >= 3.0 and _is_t1_usb_phantom():
                logging.warning("T1 PID_8600 confirmed CM_PROB_PHANTOM (Error 45) after %.1fs; fast-failing to clean PIN fallback.", elapsed)
                return False
            time.sleep(0.25)
        logging.warning("Timed out waiting %.1fs for live T1 MI_04/MI_05/MI_07 interfaces after wake (CM_PROB_PHANTOM).", timeout_s)
        return False

    def _teardown_live_t1_locked() -> None:
        nonlocal ncm_link, ipv6_stack, biometric_client, xart_server
        server._cached_match_expires_mono = 0.0
        server._cached_match_uses_left = 0
        if t1_ready_event is not None:
            t1_ready_event.clear()
        server.biometric_client = None
        for obj, method in (
            (biometric_client, "close"),
            (ipv6_stack, "stop"),
        ):
            if obj is not None:
                try:
                    getattr(obj, method)()
                except Exception:
                    pass
        if xart_server is not None:
            xart_server.stop_event.set()
        if ncm_link is not None:
            try:
                ncm_link.close()
            except Exception:
                pass
        ncm_link = None
        ipv6_stack = None
        biometric_client = None
        xart_server = None

    def _reinit_live_t1() -> None:
        with server._reinit_lock:
            _teardown_live_t1_locked()
            if not _wait_for_t1_usb_interfaces(timeout_s=15.0):
                if t1_init_failed is not None:
                    t1_init_failed.set()
                if t1_ready_event is not None:
                    t1_ready_event.set()
                raise RuntimeError("T1 USB device dropped to CM_PROB_PHANTOM after S3 sleep; Windows Restart required.")
            if t1_init_failed is not None:
                t1_init_failed.clear()
            try:
                _init_live_t1()
            except Exception:
                _teardown_live_t1_locked()
                if t1_init_failed is not None:
                    t1_init_failed.set()
                if t1_ready_event is not None:
                    t1_ready_event.set()
                raise
            server.biometric_client = biometric_client
            server.sync_wake_clocks()
            if t1_ready_event is not None:
                t1_ready_event.set()

    def _power_event_watcher() -> None:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
        k32.CreateEventW.restype = wintypes.HANDLE
        k32.WaitForMultipleObjects.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE), wintypes.BOOL, wintypes.DWORD]
        k32.WaitForMultipleObjects.restype = wintypes.DWORD
        k32.CloseHandle.argtypes = [wintypes.HANDLE]

        def _try_degraded_recovery() -> None:
            if t1_init_failed is None or not t1_init_failed.is_set():
                return
            if not _probe_live_winusb_ready():
                return
            logging.info("T1 USB interfaces returned; auto-recovering from degraded/phantom standby...")
            try:
                _reinit_live_t1()
                logging.info("T1 Touch ID hardware auto-recovered from degraded/phantom standby.")
            except Exception as exc:
                logging.warning("Degraded-standby auto-recovery failed: %s", exc)

        h_susp = k32.CreateEventW(None, False, False, "Global\\T1TouchIDBridgeSuspend")
        h_resm = k32.CreateEventW(None, False, False, "Global\\T1TouchIDBridgeResume")
        if not h_susp or not h_resm:
            logging.warning("Global S3 power events unavailable; running degraded-standby USB watcher only.")
            if h_susp:
                k32.CloseHandle(h_susp)
            if h_resm:
                k32.CloseHandle(h_resm)
            while getattr(server, "running", True):
                time.sleep(5.0)
                _try_degraded_recovery()
            return

        handles = (wintypes.HANDLE * 2)(h_susp, h_resm)
        last_resume_mono = 0.0
        last_degraded_probe_mono = 0.0
        try:
            while getattr(server, "running", True):
                rc = k32.WaitForMultipleObjects(2, handles, False, 1000)
                if rc == 0:
                    logging.info("SCM PBT_APMSUSPEND received; releasing T1 WinUSB handles cleanly before S3 sleep...")
                    susp_evt = getattr(server, "_suspending", None)
                    if susp_evt is not None:
                        susp_evt.set()
                    last_resume_mono = 0.0
                    with server._reinit_lock:
                        _teardown_live_t1_locked()
                elif rc == 1:
                    now_m = time.monotonic()
                    if last_resume_mono > 0.0 and (now_m - last_resume_mono) < 5.0:
                        logging.debug(
                            "Skipping duplicate SCM PBT_APMRESUME (%.1fs since last wake attempt).",
                            now_m - last_resume_mono,
                        )
                        continue
                    susp_evt = getattr(server, "_suspending", None)
                    if susp_evt is not None:
                        susp_evt.clear()
                    logging.info("SCM PBT_APMRESUME received; re-initializing T1 Touch ID hardware after S3 wake...")
                    try:
                        _reinit_live_t1()
                        logging.info("T1 Touch ID hardware re-initialized and ready after S3 wake.")
                    except Exception as exc:
                        logging.error("Proactive S3 wake recovery failed: %s", exc)
                    finally:
                        last_resume_mono = time.monotonic()
                elif rc == 258:
                    now_m = time.monotonic()
                    stk = ipv6_stack
                    if (
                        stk is not None
                        and stk.stop_event.is_set()
                        and (t1_init_failed is None or not t1_init_failed.is_set())
                    ):
                        if server._reinit_lock.acquire(blocking=False):
                            try:
                                if ipv6_stack is not None and ipv6_stack.stop_event.is_set():
                                    logging.warning(
                                        "CDC-NCM pump loop stopped; tearing down stale T1 handles and entering degraded/phantom standby."
                                    )
                                    _teardown_live_t1_locked()
                                    if t1_init_failed is not None:
                                        t1_init_failed.set()
                                    if t1_ready_event is not None:
                                        t1_ready_event.set()
                                    last_degraded_probe_mono = 0.0
                            finally:
                                server._reinit_lock.release()
                    if (
                        t1_init_failed is not None
                        and t1_init_failed.is_set()
                        and (now_m - last_degraded_probe_mono) >= 5.0
                    ):
                        last_degraded_probe_mono = now_m
                        _try_degraded_recovery()
        finally:
            k32.CloseHandle(h_susp)
            k32.CloseHandle(h_resm)

    server._suspending = threading.Event()
    server.reinit_callback = _reinit_live_t1

    if t1_ready_event is not None and t1_init_failed is not None:
        def _bg_init() -> None:
            max_attempts = 6 if args.service else 1
            for attempt in range(1, max_attempts + 1):
                try:
                    _init_live_t1()
                    server.biometric_client = biometric_client
                    server.sync_wake_clocks()
                    t1_ready_event.set()
                    _signal_scm_ready()
                    threading.Thread(target=_power_event_watcher, name="t1-power-watcher", daemon=True).start()
                    if service_ready_event is not None:
                        time.sleep(0.15)
                        service_ready_event.set()
                    if not args.service:
                        _cold_boot_rearm_wbiosrvc(server)
                    return
                except Exception as exc:
                    if attempt < max_attempts:
                        logging.warning(
                            "T1 init attempt %d/%d not ready yet (%s); retrying in 1.5s...",
                            attempt,
                            max_attempts,
                            exc,
                        )
                        with server._reinit_lock:
                            _teardown_live_t1_locked()
                        time.sleep(1.5)
                        continue
                    if isinstance(exc, OSError):
                        logging.error(
                            "WinUSB / CDC-NCM transport error (%s). Verify MI_04, MI_05, and MI_07 are bound to WinUSB.",
                            exc,
                        )
                    else:
                        logging.error("Live T1 BiometricKit / SEP session error: %s", exc)
                    with server._reinit_lock:
                        _teardown_live_t1_locked()
                    t1_init_failed.set()
                    t1_ready_event.set()
                    if args.service:
                        logging.warning(
                            "Entering degraded/phantom standby (keeping T1TouchIDBridge and Named Pipe alive; polling every 5.0s for MI_04/MI_05/MI_07)."
                        )
                        _signal_scm_ready()
                        threading.Thread(target=_power_event_watcher, name="t1-power-watcher", daemon=True).start()
                    else:
                        server.running = False
                    if service_ready_event is not None:
                        service_ready_event.set()

        threading.Thread(target=_bg_init, name="t1-live-init", daemon=True).start()
    elif service_ready_event is not None:
        service_ready_event.set()

    def _request_stop(reason: str) -> None:
        logging.info("%s; stopping bridge...", reason)
        server.running = False
        if xart_server is not None:
            xart_server.stop_event.set()
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CreateFileW.argtypes = [
                wintypes.LPCWSTR,
                wintypes.DWORD,
                wintypes.DWORD,
                wintypes.LPVOID,
                wintypes.DWORD,
                wintypes.DWORD,
                wintypes.HANDLE,
            ]
            k32.CreateFileW.restype = wintypes.HANDLE
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            h = k32.CreateFileW(args.pipe_name, 0xC0000000, 0, None, 3, 0, None)
            if h and h != wintypes.HANDLE(-1).value:
                k32.CloseHandle(h)
        except Exception:
            pass

    server.service_stop_event = service_stop_event
    if service_stop_event is not None:
        def _watch_service_stop() -> None:
            service_stop_event.wait()
            _request_stop("SCM stop/shutdown control received")

        threading.Thread(target=_watch_service_stop, name="t1-svc-stop-watch", daemon=True).start()
    else:
        def _handle_sigint(_signum: int, _frame: object) -> None:
            _request_stop("Shutdown signal received")

        signal.signal(signal.SIGINT, _handle_sigint)
        signal.signal(signal.SIGTERM, _handle_sigint)

    try:
        server.serve_forever(single_session=args.once)
    finally:
        if xart_server is not None:
            xart_server.stop_event.set()
        if biometric_client is not None:
            biometric_client.close()
        if ipv6_stack is not None:
            ipv6_stack.stop()
        if ncm_link is not None:
            ncm_link.close()

    return 1 if (t1_init_failed is not None and t1_init_failed.is_set()) else 0


def run_windows_service(service_name: str = "T1TouchIDBridge") -> int:
    """Hosts main() inside the Windows Service Control Manager (SCM)."""
    SERVICE_WIN32_OWN_PROCESS = 0x00000010
    SERVICE_STOPPED = 0x00000001
    SERVICE_START_PENDING = 0x00000002
    SERVICE_STOP_PENDING = 0x00000003
    SERVICE_RUNNING = 0x00000004
    SERVICE_ACCEPT_STOP = 0x00000001
    SERVICE_ACCEPT_SHUTDOWN = 0x00000004
    SERVICE_ACCEPT_POWEREVENT = 0x00000040
    SERVICE_CONTROL_STOP = 0x00000001
    SERVICE_CONTROL_INTERROGATE = 0x00000004
    SERVICE_CONTROL_SHUTDOWN = 0x00000005
    SERVICE_CONTROL_POWEREVENT = 0x0000000D
    PBT_APMSUSPEND = 0x0004
    PBT_APMRESUMESUSPEND = 0x0007
    PBT_APMRESUMEAUTOMATIC = 0x0012

    class SERVICE_STATUS(ctypes.Structure):
        _fields_ = [
            ("dwServiceType", wintypes.DWORD),
            ("dwCurrentState", wintypes.DWORD),
            ("dwControlsAccepted", wintypes.DWORD),
            ("dwWin32ExitCode", wintypes.DWORD),
            ("dwServiceSpecificExitCode", wintypes.DWORD),
            ("dwCheckPoint", wintypes.DWORD),
            ("dwWaitHint", wintypes.DWORD),
        ]

    LPSERVICE_MAIN_FUNCTIONW = ctypes.WINFUNCTYPE(
        None, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR)
    )
    LPHANDLER_FUNCTION_EX = ctypes.WINFUNCTYPE(
        wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.LPVOID
    )

    class SERVICE_TABLE_ENTRYW(ctypes.Structure):
        _fields_ = [
            ("lpServiceName", wintypes.LPCWSTR),
            ("lpServiceProc", LPSERVICE_MAIN_FUNCTIONW),
        ]

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    advapi32.RegisterServiceCtrlHandlerExW.argtypes = [
        wintypes.LPCWSTR,
        LPHANDLER_FUNCTION_EX,
        wintypes.LPVOID,
    ]
    advapi32.RegisterServiceCtrlHandlerExW.restype = ctypes.c_void_p
    advapi32.SetServiceStatus.argtypes = [ctypes.c_void_p, ctypes.POINTER(SERVICE_STATUS)]
    advapi32.SetServiceStatus.restype = wintypes.BOOL
    advapi32.StartServiceCtrlDispatcherW.argtypes = [ctypes.POINTER(SERVICE_TABLE_ENTRYW)]
    advapi32.StartServiceCtrlDispatcherW.restype = wintypes.BOOL

    status_handle_box: list[Optional[int]] = [None]
    current_status = SERVICE_STATUS(
        dwServiceType=SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState=SERVICE_START_PENDING,
        dwControlsAccepted=0,
        dwWin32ExitCode=0,
        dwServiceSpecificExitCode=0,
        dwCheckPoint=1,
        dwWaitHint=20000,
    )
    status_lock = threading.Lock()
    stop_event = threading.Event()
    ready_event = threading.Event()

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateEventW.argtypes = [
        ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR
    ]
    kernel32.CreateEventW.restype = wintypes.HANDLE
    kernel32.SetEvent.argtypes = [wintypes.HANDLE]
    kernel32.SetEvent.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    h_suspend_event = kernel32.CreateEventW(None, False, False, "Global\\T1TouchIDBridgeSuspend")
    h_resume_event = kernel32.CreateEventW(None, False, False, "Global\\T1TouchIDBridgeResume")

    def _report_status(
        state: int,
        controls: int = 0,
        exit_code: int = 0,
        checkpoint: int = 0,
        wait_hint: int = 0,
    ) -> None:
        with status_lock:
            current_status.dwCurrentState = state
            current_status.dwControlsAccepted = controls
            current_status.dwWin32ExitCode = exit_code
            current_status.dwCheckPoint = checkpoint
            current_status.dwWaitHint = wait_hint
            h = status_handle_box[0]
            if h:
                advapi32.SetServiceStatus(ctypes.c_void_p(h), ctypes.byref(current_status))

    def _ctrl_handler(
        dw_control: int, dw_event_type: int, _lp_event_data: int, _lp_context: int
    ) -> int:
        if dw_control in (SERVICE_CONTROL_STOP, SERVICE_CONTROL_SHUTDOWN):
            _report_status(SERVICE_STOP_PENDING, checkpoint=1, wait_hint=5000)
            stop_event.set()
            return 0
        if dw_control == SERVICE_CONTROL_POWEREVENT:
            if dw_event_type == PBT_APMSUSPEND:
                if h_suspend_event:
                    kernel32.SetEvent(h_suspend_event)
            elif dw_event_type in (PBT_APMRESUMESUSPEND, PBT_APMRESUMEAUTOMATIC):
                if h_resume_event:
                    kernel32.SetEvent(h_resume_event)
            return 0
        if dw_control == SERVICE_CONTROL_INTERROGATE:
            with status_lock:
                h = status_handle_box[0]
                if h:
                    advapi32.SetServiceStatus(ctypes.c_void_p(h), ctypes.byref(current_status))
            return 0
        return 120

    ctrl_handler_cb = LPHANDLER_FUNCTION_EX(_ctrl_handler)

    def _service_main(_argc: int, _argv: object) -> None:
        h = advapi32.RegisterServiceCtrlHandlerExW(service_name, ctrl_handler_cb, None)
        if not h:
            return
        status_handle_box[0] = h
        _report_status(SERVICE_START_PENDING, checkpoint=1, wait_hint=20000)

        exit_codes: list[int] = []

        def _worker() -> None:
            rc = main(service_ready_event=ready_event, service_stop_event=stop_event)
            exit_codes.append(rc)

        t = threading.Thread(target=_worker, name="t1-bridge-main", daemon=False)
        t.start()

        checkpoint = 2
        deadline = time.monotonic() + 35.0
        while t.is_alive() and not ready_event.is_set() and time.monotonic() < deadline:
            ready_event.wait(timeout=1.0)
            if not ready_event.is_set() and t.is_alive():
                _report_status(SERVICE_START_PENDING, checkpoint=checkpoint, wait_hint=15000)
                checkpoint += 1

        if t.is_alive() and ready_event.is_set():
            _report_status(
                SERVICE_RUNNING,
                controls=SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_POWEREVENT,
            )

        t.join()
        final_rc = exit_codes[0] if exit_codes else 1
        _report_status(SERVICE_STOPPED, exit_code=final_rc)

    service_main_cb = LPSERVICE_MAIN_FUNCTIONW(_service_main)
    table = (SERVICE_TABLE_ENTRYW * 2)(
        SERVICE_TABLE_ENTRYW(lpServiceName=service_name, lpServiceProc=service_main_cb),
        SERVICE_TABLE_ENTRYW(lpServiceName=None, lpServiceProc=ctypes.cast(None, LPSERVICE_MAIN_FUNCTIONW)),
    )
    try:
        if not advapi32.StartServiceCtrlDispatcherW(table):
            return ctypes.get_last_error() or 1
        return 0
    finally:
        for h_evt in (h_suspend_event, h_resume_event):
            if h_evt:
                kernel32.CloseHandle(h_evt)


if __name__ == "__main__":
    if "--service" in sys.argv[1:]:
        sys.exit(run_windows_service())
    sys.exit(main())
