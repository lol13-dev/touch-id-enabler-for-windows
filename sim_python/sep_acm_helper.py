r"""
Apple T1 MI_07 KernelRelay v2 + AppleKeyStore (ep=3) + AppleCredentialManager (ep=1)
Windows WinUSB helper matching standardagents/t1bridge sep-probe wire layouts.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import hashlib
import logging
import os
import pathlib
import secrets
import struct
import time
import winreg
from typing import Optional

MI07_GUID_KEY = r"SYSTEM\CurrentControlSet\Control\DeviceClasses\{8a71b200-05ac-8600-a170-705431424900}"
RELAY_BUF_SIZE = 0x4400
RELAY_DATA_CAP = 0x4000
RELAY_MSG_OFF = 0x4000
RELAY_V2_HDR_SIZE = 0xB4

EP_CONTROL = 0xFFFFFFFF
EP_ACM = 1
EP_KEYSTORE = 3

# AppleKeyStore selectors (sep_keystore.h)
AKS_CREATE = 0x01
AKS_SERIALIZE = 0x02
AKS_LOAD = 0x03
AKS_LOCK_STATE = 0x04
AKS_COPY_UUID = 0x06
AKS_MAKE_SYSTEM = 0x0D
AKS_UNLOCK = 0x18
AKS_DEVICE_STATE = 0x19
AKS_VERIFY_SECRET = 0x21
AKS_GET_CONFIG = 0x23
AKS_SET_CONFIG = 0x24
AKS_SET_ENV = 0x2A

# ACM selectors (sep_acm.c)
ACM_MAGIC = 0x53435244
ACM_CONTEXT_CREATE = 0x01
ACM_CONTEXT_DELETE = 0x02
ACM_CONTEXT_VERIFY_POLICY = 0x03
ACM_CONTEXT_CONTAINS_CREDENTIAL = 0x04
ACM_INITIALIZE = 0x0A
ACM_CONTEXT_REPLACE_PASSPHRASE = 0x0F
ACM_CONTEXT_GET_EXTERNAL_FORM = 0x13

KEYBAG_DEVICE_HANDLE = 0
KEYBAG_DEFAULT_SYSTEM_HANDLE = -3
KEYBAG_BIOMETRIC_HANDLE = -501
BIOMETRIC_UID = 501
KEYBAG_STATE_BEEN_UNLOCKED = 0x04

COMPAT_USER_UUID = bytes([
    0xFF, 0xFF, 0xEE, 0xEE, 0xDD, 0xDD, 0xCC, 0xCC,
    0xBB, 0xBB, 0xAA, 0xAA, 0x00, 0x00, 0x01, 0xF5,
])

KEYBAG_FILE_MAGIC = b"T1KBAG02"
ERROR_IO_PENDING = 997
WAIT_OBJECT_0 = 0x00000000


class OVERLAPPED(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_void_p),
        ("InternalHigh", ctypes.c_void_p),
        ("Offset", wintypes.DWORD),
        ("OffsetHigh", wintypes.DWORD),
        ("hEvent", wintypes.HANDLE),
    ]


def encode_bk_authorization(credential_16b: Optional[bytes]) -> bytes:
    """Encodes Mesa's 40-byte authorization block (policy.rs)."""
    if credential_16b is None:
        return struct.pack("<I", 1) + b"\x00" * 36
    if len(credential_16b) != 16:
        raise ValueError(f"ACM external form must be 16 bytes, got {len(credential_16b)}")
    return struct.pack("<II", 0, 16) + credential_16b + b"\x00" * 16


def _pad4(n: int) -> int:
    return (n + 3) & ~3


def _der_number_for_key(blob: bytes, key: bytes) -> Optional[int]:
    needle = bytes([0x0C, len(key)]) + key
    idx = blob.find(needle)
    if idx < 0:
        return None
    cur = idx + len(needle)
    end = min(len(blob), cur + 8)
    while cur < end and blob[cur] != 0x02:
        cur += 1
    if cur + 2 > len(blob) or blob[cur] != 0x02 or (blob[cur + 1] & 0x80):
        return None
    nlen = blob[cur + 1]
    if nlen == 0 or cur + 2 + nlen > len(blob):
        return None
    return int.from_bytes(blob[cur + 2 : cur + 2 + nlen], "big")


def _device_state_is_unlocked(opaque: bytes) -> bool:
    ss = _der_number_for_key(opaque, b"ss")
    sls = _der_number_for_key(opaque, b"sls")
    return ss is not None and sls is not None and (ss & KEYBAG_STATE_BEEN_UNLOCKED) != 0 and sls == 0


def _build_protected_user_config(secret: bytes) -> bytes:
    # Exact 68-byte DER layout from sep_keybag.c
    out = bytearray(68)
    out[0:9] = bytes([0x31, 0x42, 0x30, 0x25, 0x0C, 0x01, ord("p"), 0x04, 32])
    out[9:41] = secret
    out[41:52] = bytes([0x30, 0x19, 0x0C, 0x05]) + b"uuuid" + bytes([0x04, 16])
    out[52:68] = COMPAT_USER_UUID
    return bytes(out)


def _find_mi07_path() -> str:
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, MI07_GUID_KEY) as root:
        idx = 0
        while True:
            try:
                name = winreg.EnumKey(root, idx)
                idx += 1
            except OSError:
                break
            if "vid_05ac&pid_8600&mi_07" in name.lower():
                return r"\\?" + "\\" + name[4:]
    raise RuntimeError("MI_07 WinUSB interface path not found")


def _load_keybag_state(path: pathlib.Path) -> Optional[tuple[bytes, bytes]]:
    if not path.is_file():
        return None
    raw = path.read_bytes()
    if len(raw) < 56 + 33 or raw[:8] not in (KEYBAG_FILE_MAGIC, b"T1KBAG01"):
        raise ValueError(f"Corrupt keybag state file: {path}")
    ver, sec_len, blob_len, rsv = struct.unpack_from("<IIII", raw, 8)
    digest = raw[24:56]
    if ver != 1 or sec_len != 32 or rsv != 0 or len(raw) != 56 + 32 + blob_len:
        raise ValueError(f"Invalid keybag state header: {path}")
    calc = hashlib.sha256(raw[:24] + raw[56:]).digest()
    if calc != digest:
        raise ValueError(f"Keybag state SHA-256 mismatch: {path}")
    return raw[56:88], raw[88:]


def _save_keybag_state(path: pathlib.Path, secret: bytes, blob: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    prefix = KEYBAG_FILE_MAGIC + struct.pack("<IIII", 1, len(secret), len(blob), 0)
    body = secret + blob
    digest = hashlib.sha256(prefix + body).digest()
    tmp = path.with_suffix(".state.tmp")
    tmp.write_bytes(prefix + digest + body)
    os.replace(tmp, path)


class T1SepKeybagAcmLease:
    """
    Context manager that opens MI_07, prepares/unlocks biometric keybag -501,
    creates and authorizes an ACM context (enrollment or authentication),
    lends the 16-byte external_form, and deletes the ACM context on exit.
    """

    def __init__(
        self,
        state_path: pathlib.Path,
        for_enrollment: bool = True,
        timeout_ms: int = 5000,
    ) -> None:
        self.state_path = state_path
        self.for_enrollment = for_enrollment
        self.timeout_ms = timeout_ms

        self.k32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        self.wu = ctypes.WinDLL("winusb.dll", use_last_error=True)
        self._bind_win32()

        self.h_dev = None
        self.h_wu = ctypes.c_void_p()
        self.ev_tx = None
        self.ev_rx = None

        self.next_token = int.from_bytes(secrets.token_bytes(8), "little") & 0x7FFFFFFFFFFFFFFF or 1
        self.next_msg_idx = int.from_bytes(secrets.token_bytes(4), "little") & 0x3FFFFFFF
        self.ks_ctx = int.from_bytes(secrets.token_bytes(8), "little") or 1
        self.ks_tx = 1
        self.ts_us = int(time.monotonic() * 1_000_000)

        self.credential: Optional[bytes] = None
        self._acm_active = False

    def _bind_win32(self) -> None:
        c, w = ctypes, wintypes
        self.k32.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, c.c_void_p, w.DWORD, w.DWORD, w.HANDLE]
        self.k32.CreateFileW.restype = w.HANDLE
        self.k32.CreateEventW.argtypes = [c.c_void_p, w.BOOL, w.BOOL, w.LPCWSTR]
        self.k32.CreateEventW.restype = w.HANDLE
        self.k32.ResetEvent.argtypes = [w.HANDLE]
        self.k32.WaitForSingleObject.argtypes = [w.HANDLE, w.DWORD]
        self.k32.WaitForSingleObject.restype = w.DWORD
        self.k32.CloseHandle.argtypes = [w.HANDLE]

        self.wu.WinUsb_Initialize.argtypes = [w.HANDLE, c.POINTER(c.c_void_p)]
        self.wu.WinUsb_Initialize.restype = w.BOOL
        self.wu.WinUsb_WritePipe.argtypes = [c.c_void_p, c.c_ubyte, c.c_void_p, w.ULONG, c.POINTER(w.ULONG), c.POINTER(OVERLAPPED)]
        self.wu.WinUsb_WritePipe.restype = w.BOOL
        self.wu.WinUsb_ReadPipe.argtypes = [c.c_void_p, c.c_ubyte, c.c_void_p, w.ULONG, c.POINTER(w.ULONG), c.POINTER(OVERLAPPED)]
        self.wu.WinUsb_ReadPipe.restype = w.BOOL
        self.wu.WinUsb_GetOverlappedResult.argtypes = [c.c_void_p, c.POINTER(OVERLAPPED), c.POINTER(w.ULONG), w.BOOL]
        self.wu.WinUsb_GetOverlappedResult.restype = w.BOOL
        self.wu.WinUsb_AbortPipe.argtypes = [c.c_void_p, c.c_ubyte]
        self.wu.WinUsb_AbortPipe.restype = w.BOOL
        self.wu.WinUsb_Free.argtypes = [c.c_void_p]

    def __enter__(self) -> bytes:
        try:
            self._open_usb()
            self._negotiate()
            secret = self._ensure_biometric_keybag()
            self.credential = self._authorize_acm(secret)
            return self.credential
        except Exception:
            self.close()
            raise

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _open_usb(self) -> None:
        path = _find_mi07_path()
        h_dev = self.k32.CreateFileW(path, 0xC0000000, 3, None, 3, 0x40000000, None)
        if not h_dev or h_dev == ctypes.c_void_p(-1).value:
            raise OSError(ctypes.get_last_error(), f"CreateFileW(MI_07) failed: {path}")
        self.h_dev = h_dev
        h_wu = ctypes.c_void_p()
        if not self.wu.WinUsb_Initialize(h_dev, ctypes.byref(h_wu)):
            raise OSError(ctypes.get_last_error(), "WinUsb_Initialize(MI_07) failed")
        self.h_wu = h_wu
        self.ev_tx = self.k32.CreateEventW(None, True, False, None)
        self.ev_rx = self.k32.CreateEventW(None, True, False, None)

    def close(self) -> None:
        if self._acm_active and self.credential is not None and self.h_wu:
            try:
                self._acm_call(ACM_CONTEXT_DELETE, 0, self.credential)
            except Exception as exc:
                logging.debug("ACM_CONTEXT_DELETE cleanup warning: %s", exc)
            self._acm_active = False
        self.credential = None
        if self.ev_tx:
            self.k32.CloseHandle(self.ev_tx)
            self.ev_tx = None
        if self.ev_rx:
            self.k32.CloseHandle(self.ev_rx)
            self.ev_rx = None
        if self.h_wu:
            self.wu.WinUsb_Free(self.h_wu)
            self.h_wu = ctypes.c_void_p()
        if self.h_dev is not None:
            self.k32.CloseHandle(self.h_dev)
            self.h_dev = None

    # --- Overlapped WinUSB transfers (IN armed before OUT, matching sep_urb.c) ---

    def _finish_ov(self, ov: OVERLAPPED, pipe_id: int) -> int:
        rc = self.k32.WaitForSingleObject(ov.hEvent, self.timeout_ms)
        if rc != WAIT_OBJECT_0:
            self.wu.WinUsb_AbortPipe(self.h_wu, pipe_id)
            raise TimeoutError(f"MI_07 pipe 0x{pipe_id:02X} timed out")
        xfer = wintypes.ULONG(0)
        if not self.wu.WinUsb_GetOverlappedResult(self.h_wu, ctypes.byref(ov), ctypes.byref(xfer), False):
            raise OSError(ctypes.get_last_error(), f"WinUsb_GetOverlappedResult(0x{pipe_id:02X}) failed")
        return xfer.value

    def _send_only(self, frame: bytes) -> None:
        self.k32.ResetEvent(self.ev_tx)
        ov_tx = OVERLAPPED(hEvent=self.ev_tx)
        tx_buf = ctypes.create_string_buffer(frame, RELAY_BUF_SIZE)
        written = wintypes.ULONG(0)
        ok = self.wu.WinUsb_WritePipe(self.h_wu, 0x05, tx_buf, RELAY_BUF_SIZE, ctypes.byref(written), ctypes.byref(ov_tx))
        if not ok:
            err = ctypes.get_last_error()
            if err != ERROR_IO_PENDING:
                raise OSError(err, "WinUsb_WritePipe(0x05) failed")
            n = self._finish_ov(ov_tx, 0x05)
        else:
            n = written.value
        if n != RELAY_BUF_SIZE:
            raise IOError(f"MI_07 short OUT transfer: {n}")

    def _recv_only(self) -> bytes:
        self.k32.ResetEvent(self.ev_rx)
        ov_rx = OVERLAPPED(hEvent=self.ev_rx)
        rx_buf = ctypes.create_string_buffer(RELAY_BUF_SIZE)
        got = wintypes.ULONG(0)
        ok = self.wu.WinUsb_ReadPipe(self.h_wu, 0x88, rx_buf, RELAY_BUF_SIZE, ctypes.byref(got), ctypes.byref(ov_rx))
        if not ok:
            err = ctypes.get_last_error()
            if err != ERROR_IO_PENDING:
                raise OSError(err, "WinUsb_ReadPipe(0x88) failed")
            n = self._finish_ov(ov_rx, 0x88)
        else:
            n = got.value
        if n != RELAY_BUF_SIZE:
            raise IOError(f"MI_07 short IN transfer: {n}")
        return rx_buf.raw

    def _exchange(self, frame: bytes) -> bytes:
        # Arm Bulk IN before Bulk OUT (exact sep_urb.c ordering)
        self.k32.ResetEvent(self.ev_rx)
        ov_rx = OVERLAPPED(hEvent=self.ev_rx)
        rx_buf = ctypes.create_string_buffer(RELAY_BUF_SIZE)
        got = wintypes.ULONG(0)
        rx_done = self.wu.WinUsb_ReadPipe(self.h_wu, 0x88, rx_buf, RELAY_BUF_SIZE, ctypes.byref(got), ctypes.byref(ov_rx))
        if not rx_done:
            err = ctypes.get_last_error()
            if err != ERROR_IO_PENDING:
                raise OSError(err, "WinUsb_ReadPipe(0x88) submit failed")

        try:
            self._send_only(frame)
        except Exception:
            if not rx_done:
                self.wu.WinUsb_AbortPipe(self.h_wu, 0x88)
            raise

        n = got.value if rx_done else self._finish_ov(ov_rx, 0x88)
        if n != RELAY_BUF_SIZE:
            raise IOError(f"MI_07 short IN transfer: {n}")
        return rx_buf.raw

    # --- KernelRelay v2 framing (sep_relay.c) ---

    def _build_relay(
        self, endpoint: int, msg_bytes: bytes, data: bytes = b"", msg_idx_override: Optional[int] = None
    ) -> tuple[bytes, int]:
        token = self.next_token
        self.next_token += 1
        if msg_idx_override is None:
            msg_idx = self.next_msg_idx
            self.next_msg_idx += 1
        else:
            msg_idx = msg_idx_override

        buf = bytearray(RELAY_BUF_SIZE)
        if data:
            buf[: len(data)] = data
        hdr = bytearray(RELAY_V2_HDR_SIZE)
        hdr[0] = 2
        struct.pack_into("<I", hdr, 4, endpoint & 0xFFFFFFFF)
        hdr[8 : 8 + len(msg_bytes)] = msg_bytes
        struct.pack_into("<I", hdr, 0x88, msg_idx)
        struct.pack_into("<Q", hdr, 0x98, token)
        struct.pack_into("<III", hdr, 0xA0, 1, len(msg_bytes), len(data))
        buf[RELAY_MSG_OFF : RELAY_MSG_OFF + RELAY_V2_HDR_SIZE] = hdr
        return bytes(buf), msg_idx

    def _negotiate(self) -> None:
        f_ver, _ = self._build_relay(EP_CONTROL, bytes([1]))
        r_ver = self._exchange(f_ver)
        if r_ver[RELAY_MSG_OFF + 8] != 1:
            raise RuntimeError(f"MI_07 GET_VERSION failed: {r_ver[RELAY_MSG_OFF + 8]}")

        f_st, _ = self._build_relay(EP_CONTROL, bytes([6, 10]) + bytes(10))
        r_st = self._exchange(f_st)
        if r_st[RELAY_MSG_OFF + 8] != 6:
            raise RuntimeError("MI_07 ENDPOINT_STATUS failed")

        for ep in (1, 2, 3):
            f_en, _ = self._build_relay(EP_CONTROL, struct.pack("<BII", 2, ep, 1))
            self._send_only(f_en)
        logging.debug("MI_07 SEP Relay negotiated (endpoints 1, 2, 3 enabled)")

    # --- AppleKeyStore (ep=3, sep_keystore.c) ---

    def _ks_call(self, selector: int, req: bytearray) -> tuple[int, int, bytes]:
        self.ts_us = max(self.ts_us + 1, int(time.monotonic() * 1_000_000))
        struct.pack_into("<I", req, 0, 0x50)
        req[4:20] = b"\x00" * 16
        struct.pack_into("<I", req, 0x14, 1)
        struct.pack_into("<Q", req, 0x18, self.ts_us)
        digest = hashlib.sha256(bytes(req[0x14:0x4C]) + bytes(req[0x54:])).digest()
        req[4:20] = digest[:16]

        tx = self.ks_tx
        self.ks_tx += 1
        if self.ks_tx > 255:
            raise RuntimeError("AKS transaction counter exhausted")

        msg = struct.pack("<BBBBHH", 0, selector, tx, 0, 0, len(req))
        frame, _ = self._build_relay(EP_KEYSTORE, msg, bytes(req))

        reply = self._exchange(frame)
        for _ in range(4):
            hdr = reply[RELAY_MSG_OFF : RELAY_MSG_OFF + RELAY_V2_HDR_SIZE]
            ep = struct.unpack_from("<I", hdr, 4)[0]
            if ep == EP_KEYSTORE and hdr[9] == (selector | 0x80) and hdr[10] == tx:
                outer = struct.unpack_from("<b", hdr, 11)[0]
                decl_len = struct.unpack_from("<H", hdr, 14)[0]
                if outer != 0:
                    return outer, 0, b""
                ipc = reply[:decl_len]
                hdr_len = struct.unpack_from("<I", ipc, 0)[0]
                res_off = 4 + hdr_len
                inner = struct.unpack_from("<i", ipc, res_off)[0]
                return 0, inner, ipc[res_off + 4 :]
            reply = self._recv_only()
        raise RuntimeError(f"AKS selector 0x{selector:02X} exceeded skip limit")

    def _ks_set_environment(self) -> None:
        req = bytearray(0x470)
        struct.pack_into("<Q", req, 0x58, 1)
        struct.pack_into("<I", req, 0x60, 0x40C)
        struct.pack_into("<I", req, 0x64, 1)
        o, i, _ = self._ks_call(AKS_SET_ENV, req)
        if o != 0 or i != 0:
            raise RuntimeError(f"AKS SET_ENVIRONMENT failed: outer={o} inner={i}")

    def _ks_device_state(self, handle: int) -> Optional[bytes]:
        req = bytearray(0x68)
        struct.pack_into("<Q", req, 0x58, self.ks_ctx)
        struct.pack_into("<iI", req, 0x60, handle, 0)
        o, i, out = self._ks_call(AKS_DEVICE_STATE, req)
        if (o == -3 and i == 0) or (o == 0 and i == -3):
            return None
        if o != 0 or i != 0 or len(out) < 4:
            raise RuntimeError(f"AKS DEVICE_STATE({handle}) failed: outer={o} inner={i}")
        olen = struct.unpack_from("<I", out, 0)[0]
        return out[4 : 4 + olen]

    def _ks_create(self, secret: bytes) -> int:
        req = bytearray(0x8C)
        struct.pack_into("<Q", req, 0x58, self.ks_ctx)
        struct.pack_into("<III", req, 0x60, 0, 0xFFFFFFFF, 32)
        req[0x6C:0x8C] = secret
        o, i, out = self._ks_call(AKS_CREATE, req)
        if o != 0 or i != 0 or len(out) < 4:
            raise RuntimeError(f"AKS CREATE failed: outer={o} inner={i}")
        return struct.unpack_from("<I", out, 0)[0]

    def _ks_load(self, blob: bytes) -> int:
        req = bytearray(0x64 + _pad4(len(blob)))
        struct.pack_into("<Q", req, 0x58, self.ks_ctx)
        struct.pack_into("<I", req, 0x60, len(blob))
        req[0x64 : 0x64 + len(blob)] = blob
        o, i, out = self._ks_call(AKS_LOAD, req)
        if o != 0 or i != 0 or len(out) < 4:
            raise RuntimeError(f"AKS LOAD failed: outer={o} inner={i}")
        return struct.unpack_from("<I", out, 0)[0]

    def _ks_make_system(self, src_handle: int, target_handle: int, secret: Optional[bytes]) -> None:
        slen = len(secret) if secret else 0
        req = bytearray(0x6C + slen)
        struct.pack_into("<Q", req, 0x58, self.ks_ctx)
        struct.pack_into("<IiI", req, 0x60, src_handle, target_handle, slen)
        if secret:
            req[0x6C : 0x6C + slen] = secret
        o, i, _ = self._ks_call(AKS_MAKE_SYSTEM, req)
        if o != 0 or i != 0:
            raise RuntimeError(f"AKS MAKE_SYSTEM({src_handle}->{target_handle}) failed: outer={o} inner={i}")

    def _ks_lock_state(self, handle: int) -> tuple[int, int]:
        req = bytearray(0x6C)
        struct.pack_into("<Q", req, 0x58, self.ks_ctx)
        struct.pack_into("<iII", req, 0x60, handle, 0xFFFFFFFF, 0)
        o, i, out = self._ks_call(AKS_LOCK_STATE, req)
        if o != 0 or i != 0 or len(out) < 12:
            raise RuntimeError(f"AKS LOCK_STATE({handle}) failed: outer={o} inner={i}")
        return struct.unpack_from("<IQ", out, 0)

    def _ks_get_config(self, handle: int) -> bytes:
        req = bytearray(0x64)
        struct.pack_into("<Q", req, 0x58, self.ks_ctx)
        struct.pack_into("<i", req, 0x60, handle)
        o, i, out = self._ks_call(AKS_GET_CONFIG, req)
        if o != 0 or i != 0 or len(out) < 4:
            raise RuntimeError(f"AKS GET_CONFIG({handle}) failed: outer={o} inner={i}")
        olen = struct.unpack_from("<I", out, 0)[0]
        return out[4 : 4 + olen]

    def _ks_set_config(self, handle: int, cfg: bytes) -> None:
        req = bytearray(0x6C + _pad4(len(cfg)))
        struct.pack_into("<Q", req, 0x58, self.ks_ctx)
        struct.pack_into("<iII", req, 0x60, handle, 2, len(cfg))
        req[0x6C : 0x6C + len(cfg)] = cfg
        o, i, _ = self._ks_call(AKS_SET_CONFIG, req)
        if o != 0 or i != 0:
            raise RuntimeError(f"AKS SET_CONFIG({handle}) failed: outer={o} inner={i}")

    def _ks_unlock(self, handle: int, secret: bytes) -> None:
        req = bytearray(0x94)
        struct.pack_into("<Q", req, 0x58, self.ks_ctx)
        struct.pack_into("<iIQ", req, 0x60, handle, 0, 0)
        struct.pack_into("<I", req, 0x70, 32)
        req[0x74:0x94] = secret
        o, i, _ = self._ks_call(AKS_UNLOCK, req)
        if o != 0 or i != 0:
            raise RuntimeError(f"AKS UNLOCK({handle}) failed: outer={o} inner={i}")

    def _ks_serialize(self, handle: int) -> bytes:
        req = bytearray(0x64)
        struct.pack_into("<Q", req, 0x58, self.ks_ctx)
        struct.pack_into("<i", req, 0x60, handle)
        o, i, out = self._ks_call(AKS_SERIALIZE, req)
        if o != 0 or i != 0 or len(out) < 4:
            raise RuntimeError(f"AKS SERIALIZE({handle}) failed: outer={o} inner={i}")
        olen = struct.unpack_from("<I", out, 0)[0]
        return out[4 : 4 + olen]

    def _ks_verify_secret(self, handle: int, secret: bytes, ext_form: bytes) -> None:
        req = bytearray(0x9C)
        struct.pack_into("<Q", req, 0x58, self.ks_ctx)
        struct.pack_into("<iI", req, 0x60, handle, 32)
        req[0x68:0x88] = secret
        struct.pack_into("<I", req, 0x88, 16)
        req[0x8C:0x9C] = ext_form
        o, i, _ = self._ks_call(AKS_VERIFY_SECRET, req)
        if o != 0 or i != 0:
            raise RuntimeError(f"AKS VERIFY_SECRET({handle}) failed: outer={o} inner={i}")

    def _ks_copy_uuid(self, handle: int) -> bytes:
        req = bytearray(0x64)
        struct.pack_into("<Q", req, 0x58, self.ks_ctx)
        struct.pack_into("<i", req, 0x60, handle)
        o, i, out = self._ks_call(AKS_COPY_UUID, req)
        if o != 0 or i != 0 or len(out) < 20:
            raise RuntimeError(f"AKS COPY_UUID({handle}) failed: outer={o} inner={i}")
        olen = struct.unpack_from("<I", out, 0)[0]
        if olen != 16:
            raise RuntimeError(f"AKS COPY_UUID unexpected length: {olen}")
        return out[4:20]

    def _ensure_boot_keybag(self, target_handle: int, promote_with_secret: bool) -> None:
        st = self._ks_device_state(target_handle)
        if st is not None:
            if not _device_state_is_unlocked(st):
                raise RuntimeError(f"Existing boot keybag {target_handle} is locked")
            return
        sec = secrets.token_bytes(32)
        src = self._ks_create(sec)
        self._ks_make_system(src, target_handle, sec if promote_with_secret else None)
        self._ks_lock_state(target_handle)
        if not promote_with_secret:
            self._ks_unlock(target_handle, sec)
            val, flags = self._ks_lock_state(target_handle)
            if (val & KEYBAG_STATE_BEEN_UNLOCKED) == 0 or flags != 0:
                raise RuntimeError(f"Boot keybag {target_handle} unlock check failed")
        st2 = self._ks_device_state(target_handle)
        if st2 is None or not _device_state_is_unlocked(st2):
            raise RuntimeError(f"Boot keybag {target_handle} device state verification failed")

    def _ensure_biometric_keybag(self) -> bytes:
        self._ks_set_environment()
        stored = _load_keybag_state(self.state_path)
        live_bio = self._ks_device_state(KEYBAG_BIOMETRIC_HANDLE)

        if stored is not None:
            secret, blob = stored
            self._ensure_boot_keybag(KEYBAG_DEVICE_HANDLE, True)
            self._ensure_boot_keybag(KEYBAG_DEFAULT_SYSTEM_HANDLE, False)
            if live_bio is not None and _device_state_is_unlocked(live_bio):
                logging.info("MI_07: Reusing already-promoted biometric keybag (-501)")
                return secret
            logging.info("MI_07: Restoring persisted biometric keybag (-501)...")
            self._ensure_boot_keybag(KEYBAG_DEVICE_HANDLE, True)
            self._ensure_boot_keybag(KEYBAG_DEFAULT_SYSTEM_HANDLE, False)
            src = self._ks_load(blob)
            self._ks_make_system(src, KEYBAG_BIOMETRIC_HANDLE, None)
            self._ks_lock_state(KEYBAG_BIOMETRIC_HANDLE)
            self._ks_get_config(KEYBAG_BIOMETRIC_HANDLE)
            self._ks_unlock(KEYBAG_BIOMETRIC_HANDLE, secret)
            val, flags = self._ks_lock_state(KEYBAG_BIOMETRIC_HANDLE)
            if (val & KEYBAG_STATE_BEEN_UNLOCKED) == 0 or flags != 0:
                raise RuntimeError("Biometric keybag (-501) failed post-unlock check")
            st = self._ks_device_state(KEYBAG_BIOMETRIC_HANDLE)
            if st is None or not _device_state_is_unlocked(st):
                raise RuntimeError("Biometric keybag (-501) device state check failed")
            return secret

        # First-time bootstrap (no local keybag.state yet)
        logging.info("MI_07: Bootstrapping new biometric keybag (-501)...")
        self._ensure_boot_keybag(KEYBAG_DEVICE_HANDLE, True)
        secret = secrets.token_bytes(32)
        src = self._ks_create(secret)
        self._ks_make_system(src, KEYBAG_BIOMETRIC_HANDLE, secret)
        val, flags = self._ks_lock_state(KEYBAG_BIOMETRIC_HANDLE)
        if (val & KEYBAG_STATE_BEEN_UNLOCKED) == 0 or flags != 0:
            raise RuntimeError("New biometric keybag (-501) did not report unlocked")
        self._ks_set_config(KEYBAG_BIOMETRIC_HANDLE, _build_protected_user_config(secret))
        blob = self._ks_serialize(KEYBAG_BIOMETRIC_HANDLE)
        _save_keybag_state(self.state_path, secret, blob)
        logging.info("MI_07: Persisted biometric keybag to %s (%dB blob)", self.state_path, len(blob))
        return secret

    # --- AppleCredentialManager (ep=1, sep_acm.c) ---

    def _acm_call(self, selector: int, param: int, payload: bytes = b"") -> bytes:
        ver = 0 if selector == ACM_INITIALIZE else 1
        cmd = struct.pack("<IBBBB", ACM_MAGIC, selector, param, 0, ver) + payload
        msg = struct.pack("<BBII", 1, 1, len(cmd), 0)
        frame, completed_idx = self._build_relay(EP_ACM, msg, cmd)

        reply = self._exchange(frame)
        for _ in range(4):
            hdr = reply[RELAY_MSG_OFF : RELAY_MSG_OFF + RELAY_V2_HDR_SIZE]
            ep = struct.unpack_from("<I", hdr, 4)[0]
            if ep == EP_ACM and hdr[9] == 1:
                decl_len, remote_res = struct.unpack_from("<Ii", hdr, 10)
                # Mandatory OUT-only ENDPOINT_READY acknowledgement (sep_session.c)
                ack_frame, _ = self._build_relay(
                    EP_CONTROL,
                    struct.pack("<BII", 4, EP_ACM, 1),
                    msg_idx_override=(completed_idx | 0x80000000),
                )
                self._send_only(ack_frame)
                if remote_res != 0:
                    raise RuntimeError(f"ACM selector 0x{selector:02X} rejected: remote_result={remote_res}")
                return reply[:decl_len]
            reply = self._recv_only()
        raise RuntimeError(f"ACM selector 0x{selector:02X} exceeded skip limit")

    def _authorize_acm(self, secret: bytes) -> bytes:
        self._acm_call(ACM_INITIALIZE, 0x28)
        create_rsp = self._acm_call(ACM_CONTEXT_CREATE, 0, struct.pack("<I", BIOMETRIC_UID))
        if len(create_rsp) != 17:
            raise RuntimeError(f"Unexpected ACM_CONTEXT_CREATE reply length: {len(create_rsp)}")
        ext_form = create_rsp[:16]
        self._acm_active = True

        self._acm_call(ACM_CONTEXT_GET_EXTERNAL_FORM, 0, ext_form)
        self._ks_verify_secret(KEYBAG_BIOMETRIC_HANDLE, secret, ext_form)
        kb_uuid = self._ks_copy_uuid(KEYBAG_BIOMETRIC_HANDLE)

        if not self.for_enrollment:
            st = self._ks_device_state(KEYBAG_BIOMETRIC_HANDLE)
            if st is None or not _device_state_is_unlocked(st):
                raise RuntimeError("Biometric keybag state invalid before auth")
            logging.info("MI_07: Authorized ACM authentication context ready")
            return ext_form

        # Exact enrollment authorization sequence (sep_keybag.c: authorize_and_lend_credential)
        self._acm_call(ACM_CONTEXT_CONTAINS_CREDENTIAL, 0, ext_form + struct.pack("<II", 1, 0))
        self._acm_call(ACM_CONTEXT_CONTAINS_CREDENTIAL, 0, ext_form + struct.pack("<II", 2, 0))

        cred_block = bytearray(0xA8)
        struct.pack_into("<II", cred_block, 0, 2, 1)
        struct.pack_into("<I", cred_block, 0x0C, 0xFFFFFFFF)
        struct.pack_into("<I", cred_block, 0x1C, 0x88)
        struct.pack_into("<II", cred_block, 0x20, 0, len(secret))
        cred_block[0x28 : 0x28 + len(secret)] = secret
        replace_payload = ext_form + bytes(cred_block) + struct.pack("<I", 1)
        self._acm_call(ACM_CONTEXT_REPLACE_PASSPHRASE, 0, replace_payload)

        self._acm_call(ACM_CONTEXT_CONTAINS_CREDENTIAL, 0, ext_form + struct.pack("<II", 1, 0))
        c2 = self._acm_call(ACM_CONTEXT_CONTAINS_CREDENTIAL, 0, ext_form + struct.pack("<II", 2, 0))
        if len(c2) != 4 or struct.unpack("<I", c2)[0] != 1:
            raise RuntimeError("ACM passphrase credential not present after replace")

        policy_str = b"TouchIdEnrollment\x00"
        v_unbound = self._acm_call(
            ACM_CONTEXT_VERIFY_POLICY, 0, ext_form + policy_str + b"\x01" + struct.pack("<II", 0, 0)
        )
        if len(v_unbound) < 4 or struct.unpack_from("<I", v_unbound, 0)[0] != 1:
            raise RuntimeError("ACM unbound TouchIdEnrollment policy rejected")

        v_bound = self._acm_call(
            ACM_CONTEXT_VERIFY_POLICY,
            0,
            ext_form + policy_str + b"\x00" + struct.pack("<IIII", 0, 1, 2, 16) + kb_uuid,
        )
        if len(v_bound) < 4 or struct.unpack_from("<I", v_bound, 0)[0] != 1:
            raise RuntimeError("ACM bound TouchIdEnrollment policy rejected")

        logging.info("MI_07: Authorized ACM TouchIdEnrollment context ready!")
        return ext_form


def publish_keybag_first_unlock(state_path: pathlib.Path, drain_ms: int = 300) -> None:
    """
    Replays sep_keybag.c keybag_relay_callback() in its own MI_07 session:
      SET_ENV -> boot keybags (0, -3) -> AKS_LOAD(blob) -> MAKE_SYSTEM(-501, None)
      -> LOCK_STATE -> GET_CONFIG -> AKS_UNLOCK(0x18, secret) -> LOCK_STATE
      -> ACM_INITIALIZE -> DEVICE_STATE(-501) -> drain notifications -> close MI_07.
    This binds the serialized user record and publishes first-unlock state to Mesa.
    """
    stored = _load_keybag_state(state_path)
    if stored is None:
        return
    secret, blob = stored
    lease = T1SepKeybagAcmLease(state_path, for_enrollment=False, timeout_ms=5000)
    try:
        lease._open_usb()
        lease._negotiate()
        lease._ks_set_environment()
        lease._ensure_boot_keybag(KEYBAG_DEVICE_HANDLE, True)
        lease._ensure_boot_keybag(KEYBAG_DEFAULT_SYSTEM_HANDLE, False)

        live_bio = lease._ks_device_state(KEYBAG_BIOMETRIC_HANDLE)
        if live_bio is not None and _device_state_is_unlocked(live_bio):
            logging.info("MI_07: Biometric keybag (-501) already promoted & unlocked; skipping redundant AKS_LOAD/0x18")
            return

        src = lease._ks_load(blob)
        lease._ks_make_system(src, KEYBAG_BIOMETRIC_HANDLE, None)
        lease._ks_lock_state(KEYBAG_BIOMETRIC_HANDLE)
        lease._ks_get_config(KEYBAG_BIOMETRIC_HANDLE)
        lease._ks_unlock(KEYBAG_BIOMETRIC_HANDLE, secret)
        val, flags = lease._ks_lock_state(KEYBAG_BIOMETRIC_HANDLE)
        if (val & KEYBAG_STATE_BEEN_UNLOCKED) == 0 or flags != 0:
            raise RuntimeError(f"Post-0x18 unlock state invalid: val={val:#x} flags={flags:#x}")

        lease._acm_call(ACM_INITIALIZE, 0x28)
        st = lease._ks_device_state(KEYBAG_BIOMETRIC_HANDLE)
        if st is None or not _device_state_is_unlocked(st):
            raise RuntimeError("Biometric keybag (-501) device state invalid after 0x18 unlock")

        # Drain any pending SEP keystore notifications briefly (matching sep_keybag.c relay)
        lease.timeout_ms = drain_ms
        drained = 0
        for _ in range(4):
            try:
                lease._recv_only()
                drained += 1
            except TimeoutError:
                break
        logging.info(
            "MI_07: Published keybag (-501) first-unlock via AKS_UNLOCK(0x18) (drained %d notif)",
            drained,
        )
    finally:
        lease.close()
