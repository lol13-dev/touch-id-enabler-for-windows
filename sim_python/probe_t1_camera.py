from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
import pathlib
import struct
import time

CAM_INTERFACE_GUID = "{91A274E1-05AC-8600-0001-543143414D01}"
UVC_SET_CUR = 0x01
UVC_GET_CUR = 0x81
VS_PROBE_CONTROL = 0x0100
VS_COMMIT_CONTROL = 0x0200
EP_VIDEO_IN = 0x81

# Exact 48-byte UVC 1.5 uvc_streaming_control (22 fields)
UVC_STREAM_CTRL_15 = struct.Struct("<HBBIHHHHHIIIBBBBBBBBH8s")
assert UVC_STREAM_CTRL_15.size == 48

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
        ("Reserved", ctypes.c_void_p),
    ]

class WINUSB_SETUP_PACKET(ctypes.Structure):
    _pack_ = 1
    _fields_ = [
        ("RequestType", ctypes.c_ubyte),
        ("Request", ctypes.c_ubyte),
        ("Value", wintypes.USHORT),
        ("Index", wintypes.USHORT),
        ("Length", wintypes.USHORT),
    ]

def parse_guid(text: str) -> GUID:
    s = text.strip("{}")
    p = s.split("-")
    b = bytes.fromhex(p[3] + p[4])
    return GUID(int(p[0], 16), int(p[1], 16), int(p[2], 16), (ctypes.c_ubyte * 8)(*b))

def find_device_path(guid_str: str) -> str:
    setupapi = ctypes.WinDLL("setupapi", use_last_error=True)
    setupapi.SetupDiGetClassDevsW.restype = wintypes.HANDLE
    setupapi.SetupDiGetClassDevsW.argtypes = [ctypes.POINTER(GUID), wintypes.LPCWSTR, wintypes.HWND, wintypes.DWORD]
    setupapi.SetupDiEnumDeviceInterfaces.restype = wintypes.BOOL
    setupapi.SetupDiEnumDeviceInterfaces.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(GUID), wintypes.DWORD, ctypes.POINTER(SP_DEVICE_INTERFACE_DATA)]
    setupapi.SetupDiGetDeviceInterfaceDetailW.restype = wintypes.BOOL
    setupapi.SetupDiGetDeviceInterfaceDetailW.argtypes = [wintypes.HANDLE, ctypes.POINTER(SP_DEVICE_INTERFACE_DATA), ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
    setupapi.SetupDiDestroyDeviceInfoList.argtypes = [wintypes.HANDLE]

    guid = parse_guid(guid_str)
    hdev = setupapi.SetupDiGetClassDevsW(ctypes.byref(guid), None, None, 0x12)
    if hdev == wintypes.HANDLE(-1).value:
        raise OSError(ctypes.get_last_error(), "SetupDiGetClassDevsW failed")
    try:
        ifdata = SP_DEVICE_INTERFACE_DATA(cbSize=ctypes.sizeof(SP_DEVICE_INTERFACE_DATA))
        if not setupapi.SetupDiEnumDeviceInterfaces(hdev, None, ctypes.byref(guid), 0, ctypes.byref(ifdata)):
            raise FileNotFoundError(f"Camera WinUSB interface {guid_str} not found")
        req = wintypes.DWORD(0)
        setupapi.SetupDiGetDeviceInterfaceDetailW(hdev, ctypes.byref(ifdata), None, 0, ctypes.byref(req), None)
        buf = ctypes.create_string_buffer(req.value)
        ctypes.cast(buf, ctypes.POINTER(wintypes.DWORD))[0] = 8 if ctypes.sizeof(ctypes.c_void_p) == 8 else 6
        if not setupapi.SetupDiGetDeviceInterfaceDetailW(hdev, ctypes.byref(ifdata), buf, req.value, None, None):
            raise OSError(ctypes.get_last_error(), "SetupDiGetDeviceInterfaceDetailW failed")
        return ctypes.wstring_at(ctypes.addressof(buf) + 4)
    finally:
        setupapi.SetupDiDestroyDeviceInfoList(hdev)

def main() -> int:
    ap = argparse.ArgumentParser(description="Apple T1 FaceTime HD Camera (MI_00/MI_01) UVC 1.5 H.264 Probe")
    ap.add_argument("--frame-index", type=int, default=2, choices=(1, 2), help="1=1280x720, 2=640x480 (default: 2)")
    ap.add_argument("--frames", type=int, default=60, help="Number of H.264 frames to capture (default: 60)")
    ap.add_argument("--out", type=pathlib.Path, default=pathlib.Path("capture_test.h264"))
    args = ap.parse_args()

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    winusb = ctypes.WinDLL("winusb", use_last_error=True)

    k32.CreateFileW.restype = wintypes.HANDLE
    k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    k32.CloseHandle.argtypes = [wintypes.HANDLE]

    winusb.WinUsb_Initialize.restype = wintypes.BOOL
    winusb.WinUsb_Initialize.argtypes = [wintypes.HANDLE, ctypes.POINTER(ctypes.c_void_p)]
    winusb.WinUsb_Free.restype = wintypes.BOOL
    winusb.WinUsb_Free.argtypes = [ctypes.c_void_p]
    winusb.WinUsb_GetAssociatedInterface.restype = wintypes.BOOL
    winusb.WinUsb_GetAssociatedInterface.argtypes = [ctypes.c_void_p, ctypes.c_ubyte, ctypes.POINTER(ctypes.c_void_p)]
    winusb.WinUsb_ControlTransfer.restype = wintypes.BOOL
    winusb.WinUsb_ControlTransfer.argtypes = [ctypes.c_void_p, WINUSB_SETUP_PACKET, ctypes.c_void_p, wintypes.ULONG, ctypes.POINTER(wintypes.ULONG), ctypes.c_void_p]
    winusb.WinUsb_SetPipePolicy.restype = wintypes.BOOL
    winusb.WinUsb_SetPipePolicy.argtypes = [ctypes.c_void_p, ctypes.c_ubyte, wintypes.ULONG, wintypes.ULONG, ctypes.c_void_p]
    winusb.WinUsb_ReadPipe.restype = wintypes.BOOL
    winusb.WinUsb_ReadPipe.argtypes = [ctypes.c_void_p, ctypes.c_ubyte, ctypes.c_void_p, wintypes.ULONG, ctypes.POINTER(wintypes.ULONG), ctypes.c_void_p]

    dev_path = find_device_path(CAM_INTERFACE_GUID)
    print(f"[OK] Found T1 Camera WinUSB path: {dev_path}")

    hf = k32.CreateFileW(dev_path, 0xC0000000, 3, None, 3, 0x40000080, None)
    if hf == wintypes.HANDLE(-1).value:
        raise OSError(ctypes.get_last_error(), "CreateFileW failed")

    h_mi00 = ctypes.c_void_p()
    h_mi01 = ctypes.c_void_p()
    try:
        if not winusb.WinUsb_Initialize(hf, ctypes.byref(h_mi00)):
            raise OSError(ctypes.get_last_error(), "WinUsb_Initialize(MI_00) failed")
        if not winusb.WinUsb_GetAssociatedInterface(h_mi00, 0, ctypes.byref(h_mi01)):
            raise OSError(ctypes.get_last_error(), "WinUsb_GetAssociatedInterface(MI_01) failed")
        print("[OK] Initialized MI_00 (VideoControl) + associated MI_01 (VideoStreaming)")

        def ctrl_xfer(handle: ctypes.c_void_p, req_type: int, req: int, val: int, idx: int, data: bytes) -> bytes:
            pkt = WINUSB_SETUP_PACKET(req_type, req, val, idx, len(data))
            buf = ctypes.create_string_buffer(data, len(data))
            transferred = wintypes.ULONG(0)
            if not winusb.WinUsb_ControlTransfer(handle, pkt, buf, len(data), ctypes.byref(transferred), None):
                raise OSError(ctypes.get_last_error(), f"ControlTransfer req=0x{req:02X} val=0x{val:04X} idx=0x{idx:04X} failed")
            return buf.raw[: transferred.value]

        # 1. Read T1's native 48-byte UVC 1.5 streaming control block
        probe_cur = ctrl_xfer(h_mi01, 0xA1, UVC_GET_CUR, VS_PROBE_CONTROL, 0x0001, b"\x00" * 48)
        fields = list(UVC_STREAM_CTRL_15.unpack(probe_cur))
        print(f"[OK] GET_CUR(VS_PROBE) -> maxFrame={fields[9]}B, maxPayload={fields[10]}B, clock={fields[11]}Hz")

        # 2. Request Format 1 (H.264), Frame 1 (720p) or 2 (480p), 30fps (333333)
        w, h = (1280, 720) if args.frame_index == 1 else (640, 480)
        fields[0] = 0x0001              # bmHint: dwFrameInterval
        fields[1] = 1                   # bFormatIndex: H.264
        fields[2] = args.frame_index    # bFrameIndex: 1=720p, 2=480p
        fields[3] = 333333              # dwFrameInterval: 30 fps
        probe_req = UVC_STREAM_CTRL_15.pack(*fields)

        ctrl_xfer(h_mi01, 0x21, UVC_SET_CUR, VS_PROBE_CONTROL, 0x0001, probe_req)
        negotiated = ctrl_xfer(h_mi01, 0xA1, UVC_GET_CUR, VS_PROBE_CONTROL, 0x0001, b"\x00" * 48)
        neg_fields = UVC_STREAM_CTRL_15.unpack(negotiated)
        print(f"[OK] Negotiated VS_PROBE -> fmt={neg_fields[1]} frame={neg_fields[2]} interval={neg_fields[3]} maxPayload={neg_fields[10]}B")

        # 3. Commit stream parameters on MI_01 (starts ISP H.264 stream on Bulk IN 0x81)
        ctrl_xfer(h_mi01, 0x21, UVC_SET_CUR, VS_COMMIT_CONTROL, 0x0001, negotiated)
        print(f"[OK] Committed {w}x{h} H.264 @ 30fps on MI_01 — green camera LED should light up!")

        timeout_ms = wintypes.ULONG(2000)
        winusb.WinUsb_SetPipePolicy(h_mi01, EP_VIDEO_IN, 0x03, ctypes.sizeof(timeout_ms), ctypes.byref(timeout_ms))

        # 128 KB read buffer (>= dwMaxPayloadTransferSize 92,172B)
        rx_buf = ctypes.create_string_buffer(131072)
        rx_len = wintypes.ULONG(0)
        frames_done = 0
        packets_rx = 0
        last_fid = None
        cur_frame = bytearray()
        h264_out = bytearray()

        t0 = time.monotonic()
        while frames_done < args.frames and (time.monotonic() - t0) < 8.0:
            if not winusb.WinUsb_ReadPipe(h_mi01, EP_VIDEO_IN, rx_buf, len(rx_buf), ctypes.byref(rx_len), None):
                err = ctypes.get_last_error()
                print(f"[WARN] WinUsb_ReadPipe(0x81) ended after {packets_rx} packets / {frames_done} frames (err={err})")
                break
            pkt = rx_buf.raw[: rx_len.value]
            packets_rx += 1
            if packets_rx <= 3:
                print(f"[PKT #{packets_rx}] len={len(pkt)} head={pkt[:24].hex(' ')}")
            if len(pkt) < 2:
                continue
            hlen = pkt[0]
            hinfo = pkt[1]
            if hlen < 2 or hlen > len(pkt):
                continue
            fid = hinfo & 0x01
            eof = (hinfo >> 1) & 0x01
            if last_fid is not None and fid != last_fid and cur_frame:
                h264_out.extend(cur_frame)
                cur_frame.clear()
                frames_done += 1
            last_fid = fid
            cur_frame.extend(pkt[hlen:])
            if eof and cur_frame:
                h264_out.extend(cur_frame)
                cur_frame.clear()
                frames_done += 1
                last_fid = None

        args.out.write_bytes(h264_out)
        print(f"[SUCCESS] Captured {frames_done} H.264 frames ({len(h264_out)} bytes, {packets_rx} USB packets) -> {args.out}")
        if h264_out:
            print(f"          First 32B NAL header: {bytes(h264_out[:32]).hex(' ')}")
        return 0
    finally:
        if h_mi01.value:
            winusb.WinUsb_Free(h_mi01)
        if h_mi00.value:
            winusb.WinUsb_Free(h_mi00)
        k32.CloseHandle(hf)

if __name__ == "__main__":
    raise SystemExit(main())
