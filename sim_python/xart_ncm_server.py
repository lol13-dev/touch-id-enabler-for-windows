import ctypes
from ctypes import wintypes
import json
import os
import plistlib
import random
import socket
import struct
import tempfile
import time
import uuid
import winreg
from pathlib import Path

# --- T1 CDC-NCM Link Identities (verified from MI_04 String 0x0A & NDP) ---
HOST_MAC = bytes.fromhex("ACDE48001122")
PEER_MAC = bytes.fromhex("ACDE48334455")
HOST_IPV6 = socket.inet_pton(socket.AF_INET6, "fe80::aede:48ff:fe00:1122")
HOST_IPV6_ALT = socket.inet_pton(socket.AF_INET6, "fe80::aede:48ff:fe33:4456")
PEER_IPV6 = socket.inet_pton(socket.AF_INET6, "fe80::aede:48ff:fe33:4455")

XART_PORT = 61500
BKR_PORT = 52032

# --- Persistent xART Storage ---
STORE_DIR = Path(r"C:\ProgramData\AppleTouchID")
RECORD_PATH = STORE_DIR / "record.xart"
VOLUME_UUID_PATH = STORE_DIR / "volume.uuid"
XART_MAX_PAYLOAD_SIZE = 0x3FEF

# --- BridgeXPC Framing ---
BRIDGEXPC_MAGIC = 0xB892
BRIDGEXPC_VERSION = 1
FRAME_HELLO = 1
FRAME_BINARY_PLIST = 2
BXP_HDR = struct.Struct("<HHIQ")


# ============================================================================
# 1. WinUSB / SetupAPI Helpers (MI_04 & MI_05)
# ============================================================================
class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class SP_DEVICE_INTERFACE_DATA(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("InterfaceClassGuid", GUID),
        ("Flags", wintypes.DWORD),
        ("Reserved", ctypes.c_size_t),
    ]


class WINUSB_SETUP_PACKET(ctypes.Structure):
    _pack_ = 1
    _fields_ = [
        ("RequestType", ctypes.c_ubyte),
        ("Request", ctypes.c_ubyte),
        ("Value", wintypes.WORD),
        ("Index", wintypes.WORD),
        ("Length", wintypes.WORD),
    ]


kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
setupapi = ctypes.WinDLL("setupapi.dll", use_last_error=True)
winusb = ctypes.WinDLL("winusb.dll", use_last_error=True)

kernel32.CreateFileW.argtypes = [
    wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
    ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
]
kernel32.CreateFileW.restype = wintypes.HANDLE
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

setupapi.SetupDiGetClassDevsW.argtypes = [ctypes.POINTER(GUID), wintypes.LPCWSTR, wintypes.HWND, wintypes.DWORD]
setupapi.SetupDiGetClassDevsW.restype = ctypes.c_void_p
setupapi.SetupDiEnumDeviceInterfaces.argtypes = [
    ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(GUID), wintypes.DWORD, ctypes.POINTER(SP_DEVICE_INTERFACE_DATA),
]
setupapi.SetupDiEnumDeviceInterfaces.restype = wintypes.BOOL
setupapi.SetupDiGetDeviceInterfaceDetailW.argtypes = [
    ctypes.c_void_p, ctypes.POINTER(SP_DEVICE_INTERFACE_DATA), ctypes.c_void_p,
    wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
]
setupapi.SetupDiGetDeviceInterfaceDetailW.restype = wintypes.BOOL
setupapi.SetupDiDestroyDeviceInfoList.argtypes = [ctypes.c_void_p]

winusb.WinUsb_Initialize.argtypes = [wintypes.HANDLE, ctypes.POINTER(ctypes.c_void_p)]
winusb.WinUsb_Initialize.restype = wintypes.BOOL
winusb.WinUsb_Free.argtypes = [ctypes.c_void_p]
winusb.WinUsb_SetCurrentAlternateSetting.argtypes = [ctypes.c_void_p, ctypes.c_ubyte]
winusb.WinUsb_SetCurrentAlternateSetting.restype = wintypes.BOOL
winusb.WinUsb_SetPipePolicy.argtypes = [ctypes.c_void_p, ctypes.c_ubyte, wintypes.ULONG, wintypes.ULONG, ctypes.c_void_p]
winusb.WinUsb_SetPipePolicy.restype = wintypes.BOOL
winusb.WinUsb_ControlTransfer.argtypes = [
    ctypes.c_void_p, WINUSB_SETUP_PACKET, ctypes.c_void_p, wintypes.ULONG,
    ctypes.POINTER(wintypes.ULONG), ctypes.c_void_p,
]
winusb.WinUsb_ControlTransfer.restype = wintypes.BOOL
winusb.WinUsb_ReadPipe.argtypes = [
    ctypes.c_void_p, ctypes.c_ubyte, ctypes.c_void_p, wintypes.ULONG,
    ctypes.POINTER(wintypes.ULONG), ctypes.c_void_p,
]
winusb.WinUsb_ReadPipe.restype = wintypes.BOOL
winusb.WinUsb_WritePipe.argtypes = [
    ctypes.c_void_p, ctypes.c_ubyte, ctypes.c_void_p, wintypes.ULONG,
    ctypes.POINTER(wintypes.ULONG), ctypes.c_void_p,
]
winusb.WinUsb_WritePipe.restype = wintypes.BOOL


def parse_guid(s: str) -> GUID:
    parts = s.strip().strip("{}").split("-")
    b4 = bytes.fromhex(parts[3] + parts[4])
    return GUID(int(parts[0], 16), int(parts[1], 16), int(parts[2], 16), (ctypes.c_ubyte * 8)(*b4))


def find_mi_device_path(mi_num: int) -> str:
    base_key = rf"SYSTEM\CurrentControlSet\Enum\USB\VID_05AC&PID_8600&MI_{mi_num:02d}"
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base_key) as parent:
        sub_name = winreg.EnumKey(parent, 0)
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rf"{base_key}\{sub_name}\Device Parameters") as dp:
        guids, _ = winreg.QueryValueEx(dp, "DeviceInterfaceGUIDs")
    guid = parse_guid(guids[0])

    h_info = setupapi.SetupDiGetClassDevsW(ctypes.byref(guid), None, None, 0x12)  # PRESENT | DEVICEINTERFACE
    try:
        did = SP_DEVICE_INTERFACE_DATA(cbSize=ctypes.sizeof(SP_DEVICE_INTERFACE_DATA))
        idx = 0
        tag = f"vid_05ac&pid_8600&mi_{mi_num:02d}"
        while setupapi.SetupDiEnumDeviceInterfaces(h_info, None, ctypes.byref(guid), idx, ctypes.byref(did)):
            idx += 1
            req = wintypes.DWORD(0)
            setupapi.SetupDiGetDeviceInterfaceDetailW(h_info, ctypes.byref(did), None, 0, ctypes.byref(req), None)
            buf = ctypes.create_string_buffer(req.value)
            struct.pack_into("<I", buf, 0, 8 if ctypes.sizeof(ctypes.c_void_p) == 8 else 6)
            if setupapi.SetupDiGetDeviceInterfaceDetailW(h_info, ctypes.byref(did), buf, req.value, None, None):
                path = ctypes.wstring_at(ctypes.addressof(buf) + 4)
                if tag in path.lower():
                    return path
    finally:
        setupapi.SetupDiDestroyDeviceInfoList(h_info)
    raise RuntimeError(f"Could not resolve WinUSB path for MI_{mi_num:02d}")


class WinUsbNcmDevice:
    def __init__(self) -> None:
        self.h_dev4 = self._open_handle(find_mi_device_path(4))
        self.h_dev5 = self._open_handle(find_mi_device_path(5))
        self.h_usb4 = ctypes.c_void_p()
        self.h_usb5 = ctypes.c_void_p()
        assert winusb.WinUsb_Initialize(self.h_dev4, ctypes.byref(self.h_usb4))
        assert winusb.WinUsb_Initialize(self.h_dev5, ctypes.byref(self.h_usb5))

        # Activate MI_05 Alt 1 (Bulk IN 0x86 / Bulk OUT 0x04)
        assert winusb.WinUsb_SetCurrentAlternateSetting(self.h_usb5, 1)
        timeout_ms = wintypes.ULONG(25)
        winusb.WinUsb_SetPipePolicy(self.h_usb5, 0x86, 0x03, 4, ctypes.byref(timeout_ms))
        raw_io = ctypes.c_ubyte(1)
        winusb.WinUsb_SetPipePolicy(self.h_usb5, 0x86, 0x07, 1, ctypes.byref(raw_io))
        winusb.WinUsb_ResetPipe(self.h_usb5, 0x86)
        winusb.WinUsb_ResetPipe(self.h_usb5, 0x04)

        # Enable Ethernet frame forwarding on MI_04
        pkt = WINUSB_SETUP_PACKET(0x21, 0x43, 0x000F, 0x0004, 0)
        xfer = wintypes.ULONG(0)
        assert winusb.WinUsb_ControlTransfer(self.h_usb4, pkt, None, 0, ctypes.byref(xfer), None)
        self.tx_seq = 0
        self.rx_buf = ctypes.create_string_buffer(12288)

    @staticmethod
    def _open_handle(path: str) -> wintypes.HANDLE:
        h = kernel32.CreateFileW(path, 0xC0000000, 3, None, 3, 0x40000000, None)
        if not h or h == ctypes.c_void_p(-1).value:
            raise OSError(f"CreateFileW failed ({ctypes.get_last_error()}) for {path}")
        return h

    def send_eth(self, eth_frame: bytes) -> None:
        # NTH16 (12B) + NDP16 (16B) = 28B (already 4-byte aligned)
        dg_offset = 28
        total_len = dg_offset + len(eth_frame)
        nth16 = struct.pack("<4sHHHH", b"NCMH", 12, self.tx_seq & 0xFFFF, total_len, 12)
        ndp16 = struct.pack("<4sHHHHHH", b"NCM0", 16, 0, dg_offset, len(eth_frame), 0, 0)
        self.tx_seq += 1
        ntb = nth16 + ndp16 + eth_frame
        written = wintypes.ULONG(0)
        winusb.WinUsb_WritePipe(self.h_usb5, 0x04, ntb, len(ntb), ctypes.byref(written), None)

    def recv_eth_frames(self) -> list[bytes]:
        xfer = wintypes.ULONG(0)
        ok = winusb.WinUsb_ReadPipe(self.h_usb5, 0x86, self.rx_buf, 12288, ctypes.byref(xfer), None)
        if not ok:
            err = ctypes.get_last_error()
            if err != 121:
                print(f"[USB] WinUsb_ReadPipe(0x86) Win32 error={err}")
            return []
        if xfer.value < 28:
            return []
        ntb = self.rx_buf.raw[: xfer.value]
        sig, hdr_len, _seq, blk_len, ndp_idx = struct.unpack_from("<4sHHHH", ntb, 0)
        if sig != b"NCMH" or hdr_len != 12 or blk_len > len(ntb):
            return []
        frames = []
        while 0 < ndp_idx <= blk_len - 16:
            ndp_sig, ndp_len, next_ndp = struct.unpack_from("<4sHH", ntb, ndp_idx)
            if ndp_sig not in (b"NCM0", b"NCM1") or ndp_len < 16:
                break
            pos = ndp_idx + 8
            end = min(ndp_idx + ndp_len, blk_len)
            while pos + 4 <= end:
                dg_idx, dg_len = struct.unpack_from("<HH", ntb, pos)
                pos += 4
                if dg_idx == 0 and dg_len == 0:
                    break
                if dg_idx + dg_len <= blk_len and dg_len >= 14:
                    frames.append(ntb[dg_idx : dg_idx + dg_len])
            ndp_idx = next_ndp
        return frames

    def close(self) -> None:
        if self.h_usb5:
            winusb.WinUsb_Free(self.h_usb5)
        if self.h_usb4:
            winusb.WinUsb_Free(self.h_usb4)
        kernel32.CloseHandle(self.h_dev5)
        kernel32.CloseHandle(self.h_dev4)


# ============================================================================
# 2. xART Storage & Protocol Handler (cmd=100 / cmd=150)
# ============================================================================
def atomic_write_bytes(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".xart_", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, target)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def load_or_create_volume_uuid() -> bytes:
    STORE_DIR.mkdir(parents=True, exist_ok=True)
    if VOLUME_UUID_PATH.exists():
        raw = VOLUME_UUID_PATH.read_bytes()
        if len(raw) == 16:
            return raw
    vol_id = uuid.uuid4().bytes
    atomic_write_bytes(VOLUME_UUID_PATH, vol_id)
    return vol_id


def decode_uint64(val) -> int | None:
    if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
        return val
    if isinstance(val, dict) and len(val) == 1 and "__com.apple.BridgeXPC.uint64" in val:
        inner = val["__com.apple.BridgeXPC.uint64"]
        if isinstance(inner, int) and not isinstance(inner, bool) and inner >= 0:
            return inner
    return None


def handle_xart_request(req: object, volume_id: bytes) -> dict:
    def fail(msg: str) -> dict:
        return {
            "xart-msg.version": {"__com.apple.BridgeXPC.uint64": 1},
            "xart-msg.success": False,
            "xart-msg.error": msg,
        }

    if not isinstance(req, dict) or decode_uint64(req.get("xart-msg.version")) != 1:
        return fail("invalid or missing protocol version")

    cmd = decode_uint64(req.get("xart-msg.command"))
    if cmd == 100:  # FETCH
        try:
            payload = RECORD_PATH.read_bytes()
            wire_blob = struct.pack("<I", len(payload)) + payload
            print(f"[xART] FETCH (100): returning {len(payload)}B record")
        except FileNotFoundError:
            wire_blob = b"\x00\x00\x00\x00"
            print("[xART] FETCH (100): ENOENT -> returning 4-byte bootstrap (00000000)")
        return {
            "xart-msg.version": {"__com.apple.BridgeXPC.uint64": 1},
            "xart-msg.success": True,
            "xart-msg.xart": wire_blob,
            "xart-msg.volume-uuid": {"__com.apple.BridgeXPC.UUID": volume_id},
            "xart-msg.volume-external?": False,
        }

    if cmd == 150:  # SAVE
        wire_blob = req.get("xart-msg.xart")
        if not isinstance(wire_blob, (bytes, bytearray)) or len(wire_blob) < 4:
            return fail("save request contained an invalid xART")
        (plen,) = struct.unpack("<I", wire_blob[:4])
        if not (1 <= plen <= XART_MAX_PAYLOAD_SIZE) or len(wire_blob) != 4 + plen:
            return fail("save request contained an invalid xART")
        atomic_write_bytes(RECORD_PATH, bytes(wire_blob[4:]))
        print(f"[xART] SAVE (150): atomically wrote {plen}B -> {RECORD_PATH}")
        return {
            "xart-msg.version": {"__com.apple.BridgeXPC.uint64": 1},
            "xart-msg.success": True,
        }

    return fail("unsupported command")


# ============================================================================
# 3. Minimal User-Space IPv6 + ICMPv6 NDP + TCP Stack
# ============================================================================
def ipv6_checksum(src: bytes, dst: bytes, next_hdr: int, payload: bytes) -> int:
    pseudo = src + dst + struct.pack("!I3xB", len(payload), next_hdr) + payload
    if len(pseudo) % 2:
        pseudo += b"\x00"
    total = sum(struct.unpack(f"!{len(pseudo) // 2}H", pseudo))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


class TcpSession:
    def __init__(self, local_ip: bytes, local_port: int, remote_port: int, is_server: bool) -> None:
        self.local_ip = local_ip
        self.local_port = local_port
        self.remote_port = remote_port
        self.is_server = is_server
        self.snd_nxt = random.randint(0x10000000, 0x7FFFFFFF)
        self.rcv_nxt = 0
        self.state = "LISTEN" if is_server else "SYN_SENT"
        self.rx_stream = bytearray()
        self.tx_queue = bytearray()
        self.hello_sent = False


class UserSpaceNcmStack:
    def __init__(self, nic: WinUsbNcmDevice, volume_id: bytes) -> None:
        self.nic = nic
        self.volume_id = volume_id
        self.conns: dict[tuple[int, int], TcpSession] = {}

    def _send_ipv6(self, src_ip: bytes, dst_ip: bytes, next_hdr: int, payload: bytes) -> None:
        eth = PEER_MAC + HOST_MAC + b"\x86\xdd"
        ip6 = struct.pack("!IHBB", 0x60000000, len(payload), next_hdr, 255) + src_ip + dst_ip
        self.nic.send_eth(eth + ip6 + payload)

    def _send_tcp(self, sess: TcpSession, flags: int, data: bytes = b"") -> None:
        tcp_wo_csum = struct.pack(
            "!HHIIBBHHH",
            sess.local_port,
            sess.remote_port,
            sess.snd_nxt & 0xFFFFFFFF,
            sess.rcv_nxt & 0xFFFFFFFF,
            5 << 4,
            flags,
            32768,
            0,
            0,
        ) + data
        csum = ipv6_checksum(sess.local_ip, PEER_IPV6, 6, tcp_wo_csum)
        tcp_seg = tcp_wo_csum[:16] + struct.pack("!H", csum) + tcp_wo_csum[18:]
        self._send_ipv6(sess.local_ip, PEER_IPV6, 6, tcp_seg)
        sess.snd_nxt = (sess.snd_nxt + len(data) + (1 if (flags & 0x03) else 0)) & 0xFFFFFFFF

    def _queue_bxp_hello(self, sess: TcpSession, proc_name: str) -> None:
        body = json.dumps(
            {
                "OSBuild": "Windows10",
                "BridgeXPCVersion": 1.35,
                "ProcessName": proc_name,
                "MaxSupportedProtocolVersion": 1,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        sess.tx_queue.extend(BXP_HDR.pack(BRIDGEXPC_MAGIC, BRIDGEXPC_VERSION, FRAME_HELLO, len(body)) + body)
        sess.hello_sent = True

    def _drain_xart_server(self, sess: TcpSession) -> None:
        while len(sess.rx_stream) >= BXP_HDR.size:
            magic, ver, mtype, blen = BXP_HDR.unpack_from(sess.rx_stream, 0)
            if magic != BRIDGEXPC_MAGIC or ver != BRIDGEXPC_VERSION or blen > 65536:
                print(f"[xART] Bad BridgeXPC header: {bytes(sess.rx_stream[:16]).hex(' ')}")
                sess.rx_stream.clear()
                return
            if len(sess.rx_stream) < BXP_HDR.size + blen:
                return
            raw_frame = bytes(sess.rx_stream[: BXP_HDR.size + blen])
            body = raw_frame[BXP_HDR.size :]
            del sess.rx_stream[: BXP_HDR.size + blen]
            print(f"[xART RX] type={mtype} len={len(raw_frame)}B raw={raw_frame.hex(' ')}")

            if mtype == FRAME_HELLO:
                print(f"[xART] Peer HELLO: {body.decode('utf-8', errors='replace')}")
            elif mtype == FRAME_BINARY_PLIST:
                req = plistlib.loads(body)
                rsp = handle_xart_request(req, self.volume_id)
                rsp_body = plistlib.dumps(rsp, fmt=plistlib.FMT_BINARY)
                rsp_frame = BXP_HDR.pack(BRIDGEXPC_MAGIC, BRIDGEXPC_VERSION, FRAME_BINARY_PLIST, len(rsp_body)) + rsp_body
                print(f"[xART TX] type=2 len={len(rsp_frame)}B")
                sess.tx_queue.extend(rsp_frame)

    def poll(self) -> None:
        for eth in self.nic.recv_eth_frames():
            if len(eth) < 54 or eth[12:14] != b"\x86\xdd":
                continue
            plen, next_hdr, _hop = struct.unpack_from("!HBB", eth, 18)
            src_ip = eth[22:38]
            dst_ip = eth[38:54]
            l4 = eth[54 : 54 + plen]

            # ICMPv6 Neighbor Solicitation (type 135)
            if next_hdr == 58 and len(l4) >= 24 and l4[0] == 135:
                target_ip = l4[8:24]
                if target_ip in (HOST_IPV6, HOST_IPV6_ALT):
                    na = struct.pack("!BBHI", 136, 0, 0, 0x60000000) + target_ip + b"\x02\x01" + HOST_MAC
                    csum = ipv6_checksum(target_ip, src_ip, 58, na)
                    na = na[:2] + struct.pack("!H", csum) + na[4:]
                    self._send_ipv6(target_ip, src_ip, 58, na)
                    print(f"[NDP] Answered NS for {socket.inet_ntop(socket.AF_INET6, target_ip)}")
                continue

            # TCP (next_hdr == 6)
            if next_hdr == 6 and len(l4) >= 20:
                sp, dp, sq, ak, df, fl = struct.unpack_from("!HHIIBB", l4, 0)
                print(f"[IPv6 TCP] {socket.inet_ntop(socket.AF_INET6, src_ip)}:{sp} -> {socket.inet_ntop(socket.AF_INET6, dst_ip)}:{dp} flags=0x{fl:02x} len={len(l4)-(df>>4)*4}")
            if next_hdr == 6 and len(l4) >= 20 and src_ip == PEER_IPV6:
                rport, lport, seq, _ack, doff_flags, flags = struct.unpack_from("!HHIIBB", l4, 0)
                hdr_len = (doff_flags >> 4) * 4
                payload = l4[hdr_len:]
                key = (lport, rport)

                if lport == XART_PORT and (flags & 0x02):  # Inbound SYN to 61500
                    sess = TcpSession(dst_ip, lport, rport, is_server=True)
                    sess.rcv_nxt = (seq + 1) & 0xFFFFFFFF
                    self.conns[key] = sess
                    self._send_tcp(sess, 0x12)  # SYN+ACK
                    sess.state = "ESTABLISHED"
                    self._queue_bxp_hello(sess, "xartstorageremoted")
                    print(f"[xART] Inbound TCP SYN from {rport} -> 61500")
                    continue

                sess = self.conns.get(key)
                if not sess:
                    continue

                if sess.state == "SYN_SENT" and (flags & 0x12) == 0x12:
                    sess.rcv_nxt = (seq + 1) & 0xFFFFFFFF
                    sess.state = "ESTABLISHED"
                    self._send_tcp(sess, 0x10)  # ACK

                if payload:
                    sess.rx_stream.extend(payload)
                    sess.rcv_nxt = (sess.rcv_nxt + len(payload)) & 0xFFFFFFFF
                    self._send_tcp(sess, 0x10)  # ACK
                    if sess.is_server and sess.local_port == XART_PORT:
                        self._drain_xart_server(sess)

                if flags & 0x01:  # FIN
                    sess.rcv_nxt = (sess.rcv_nxt + 1) & 0xFFFFFFFF
                    self._send_tcp(sess, 0x11)  # FIN+ACK
                    del self.conns[key]

        # Flush queued TX payloads across all active sessions
        for sess in list(self.conns.values()):
            while sess.state == "ESTABLISHED" and sess.tx_queue:
                chunk = bytes(sess.tx_queue[:1400])
                del sess.tx_queue[:1400]
                self._send_tcp(sess, 0x18, chunk)  # PSH+ACK

    def connect_bkremoted(self) -> TcpSession:
        lport = random.randint(50000, 60000)
        sess = TcpSession(HOST_IPV6, lport, BKR_PORT, is_server=False)
        self.conns[(lport, BKR_PORT)] = sess
        # Trigger neighbor resolution + SYN
        ns = struct.pack("!BBH4x", 135, 0, 0) + PEER_IPV6 + b"\x01\x01" + HOST_MAC
        csum = ipv6_checksum(HOST_IPV6, PEER_IPV6, 58, ns)
        self._send_ipv6(HOST_IPV6, PEER_IPV6, 58, ns[:2] + struct.pack("!H", csum) + ns[4:])
        self._send_tcp(sess, 0x02)  # SYN
        deadline = time.time() + 3.0
        while sess.state != "ESTABLISHED" and time.time() < deadline:
            self.poll()
        if sess.state != "ESTABLISHED":
            raise TimeoutError("Timed out connecting to bkremoted:52032")
        return sess


# ============================================================================
# 4. Step 3 Verification: IS_XART_AVAILABLE (0x004C) + Calibration Check
# ============================================================================
def bkr_recv_frame(stack: UserSpaceNcmStack, sess: TcpSession, timeout: float = 3.0) -> tuple[int, bytes]:
    deadline = time.time() + timeout
    while time.time() < deadline:
        stack.poll()
        if len(sess.rx_stream) >= BXP_HDR.size:
            magic, ver, mtype, blen = BXP_HDR.unpack_from(sess.rx_stream, 0)
            if magic == BRIDGEXPC_MAGIC and ver == BRIDGEXPC_VERSION and len(sess.rx_stream) >= BXP_HDR.size + blen:
                body = bytes(sess.rx_stream[BXP_HDR.size : BXP_HDR.size + blen])
                del sess.rx_stream[: BXP_HDR.size + blen]
                return mtype, body
    raise TimeoutError("Timed out waiting for bkremoted frame")


def bkr_rpc(stack: UserSpaceNcmStack, sess: TcpSession, payload: list, timeout: float = 4.0):
    req_id = str(uuid.uuid4()).upper()
    req = [1, False, req_id, payload]
    body = plistlib.dumps(req, fmt=plistlib.FMT_BINARY)
    sess.tx_queue.extend(BXP_HDR.pack(BRIDGEXPC_MAGIC, BRIDGEXPC_VERSION, FRAME_BINARY_PLIST, len(body)) + body)
    deadline = time.time() + timeout
    while time.time() < deadline:
        mtype, rsp_body = bkr_recv_frame(stack, sess, timeout=max(0.1, deadline - time.time()))
        if mtype != FRAME_BINARY_PLIST:
            continue
        env = plistlib.loads(rsp_body)
        if isinstance(env, list) and len(env) >= 4 and env[0] == 1:
            _, is_reply, mid, mpayload = env[:4]
            if is_reply and mid == req_id:
                return mpayload
            if not is_reply:
                ack_rc = 0 if (isinstance(mpayload, list) and mpayload and mpayload[0] in (9, 10)) else 22
                ack = plistlib.dumps([1, True, mid, [ack_rc]], fmt=plistlib.FMT_BINARY)
                sess.tx_queue.extend(BXP_HDR.pack(BRIDGEXPC_MAGIC, BRIDGEXPC_VERSION, FRAME_BINARY_PLIST, len(ack)) + ack)
    raise TimeoutError(f"Timed out waiting for RPC reply {req_id}")


def main() -> None:
    volume_id = load_or_create_volume_uuid()
    nic = WinUsbNcmDevice()
    stack = UserSpaceNcmStack(nic, volume_id)
    print(f"[NCM] User-space xartstorageremoted ready on [fe80::aede:48ff:fe00:1122]:{XART_PORT}")

    try:
        bkr = stack.connect_bkremoted()
        mtype, hello_raw = bkr_recv_frame(stack, bkr)
        print(f"[BKR] Peer HELLO (type={mtype}): {hello_raw.decode('utf-8', errors='replace')}")
        stack._queue_bxp_hello(bkr, "biometrickitd")

        # 1. SET_CLIENT_VERSION(2) -> ordinal 1
        print("[BKR] SET_CLIENT_VERSION(2):", bkr_rpc(stack, bkr, [1, 2]))

        # 2. Check calibration_data_loaded via GET_DAEMON_INFO (0x0028, resp_cap=23) using [3, 0, cmd, cap]
        bm_daemon_info = struct.pack("<HHHH", 0x4D42, 0x0028, 1, 0)
        daemon_info = bkr_rpc(stack, bkr, [3, 0, bm_daemon_info, 23])
        print(f"[BKR] GET_DAEMON_INFO raw reply: {daemon_info}")
        cal_loaded = (
            daemon_info[1][8]
            if isinstance(daemon_info, list)
            and len(daemon_info) >= 2
            and daemon_info[0] == 0
            and isinstance(daemon_info[1], (bytes, bytearray))
            and len(daemon_info[1]) > 8
            else 0
        )
        print(f"[BKR] GET_DAEMON_INFO (0x28): status={daemon_info[0]} calibration_data_loaded=0x{cal_loaded:02X}")

        # 3. Query GET_CATACOMB_STATE (0x0009) + IS_XART_AVAILABLE (0x004C) while TCP 61500 is active
        comp_count = (
            int.from_bytes(daemon_info[1][0:4], "little")
            if isinstance(daemon_info, list)
            and len(daemon_info) >= 2
            and isinstance(daemon_info[1], (bytes, bytearray))
            and len(daemon_info[1]) >= 4
            else 5
        )
        bm_cat_state = struct.pack("<HHHH", 0x4D42, 0x0009, 1, 0)
        cat_res = bkr_rpc(stack, bkr, [3, 0, bm_cat_state, comp_count * 8])
        print(f"[BKR] GET_CATACOMB_STATE (0x09): {cat_res}")

        bm_xart_avail = struct.pack("<HHHH", 0x4D42, 0x004C, 1, 0)
        xart_res = bkr_rpc(stack, bkr, [3, 0, bm_xart_avail, 1])
        print(f"[BKR] IS_XART_AVAILABLE (0x4C): {xart_res}  <-- expect [0, b'\x01']")

        print("[NCM] Serving TCP 61500 (Ctrl+C to stop)...")
        while True:
            stack.poll()
            time.sleep(0.002)
    finally:
        nic.close()


if __name__ == "__main__":
    main()
