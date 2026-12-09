"""
Read-only live listener for Apple T1 iBridge HID collection (VID_05AC&PID_8600&MI_03&Col02).
Captures 10-byte input reports in real time when touching or pressing the Touch ID sensor.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import struct
import time

setupapi = ctypes.WinDLL("setupapi", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

DIGCF_PRESENT = 0x00000002
DIGCF_DEVICEINTERFACE = 0x00000010
GENERIC_READ = 0x80000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
OPEN_EXISTING = 3
FILE_FLAG_OVERLAPPED = 0x40000000
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
WAIT_OBJECT_0 = 0x00000000
ERROR_IO_PENDING = 997


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_uint8 * 8),
    ]


class SP_DEVICE_INTERFACE_DATA(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("InterfaceClassGuid", GUID),
        ("Flags", wintypes.DWORD),
        ("Reserved", ctypes.POINTER(ctypes.c_ulong)),
    ]


class OVERLAPPED(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.POINTER(ctypes.c_ulong)),
        ("InternalHigh", ctypes.POINTER(ctypes.c_ulong)),
        ("Offset", wintypes.DWORD),
        ("OffsetHigh", wintypes.DWORD),
        ("hEvent", wintypes.HANDLE),
    ]


GUID_DEVINTERFACE_HID = GUID(
    0x4D1E55B2, 0xF16F, 0x11CF, (ctypes.c_uint8 * 8)(0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30)
)

setupapi.SetupDiGetClassDevsW.argtypes = [ctypes.POINTER(GUID), wintypes.LPCWSTR, wintypes.HWND, wintypes.DWORD]
setupapi.SetupDiGetClassDevsW.restype = ctypes.c_void_p
setupapi.SetupDiEnumDeviceInterfaces.argtypes = [
    ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(GUID), wintypes.DWORD, ctypes.POINTER(SP_DEVICE_INTERFACE_DATA)
]
setupapi.SetupDiEnumDeviceInterfaces.restype = wintypes.BOOL
setupapi.SetupDiGetDeviceInterfaceDetailW.argtypes = [
    ctypes.c_void_p, ctypes.POINTER(SP_DEVICE_INTERFACE_DATA), ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p
]
setupapi.SetupDiGetDeviceInterfaceDetailW.restype = wintypes.BOOL
setupapi.SetupDiDestroyDeviceInfoList.argtypes = [ctypes.c_void_p]
setupapi.SetupDiDestroyDeviceInfoList.restype = wintypes.BOOL

kernel32.CreateFileW.argtypes = [
    wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE
]
kernel32.CreateFileW.restype = wintypes.HANDLE
kernel32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
kernel32.CreateEventW.restype = wintypes.HANDLE
kernel32.ReadFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(OVERLAPPED)]
kernel32.ReadFile.restype = wintypes.BOOL
kernel32.GetOverlappedResult.argtypes = [wintypes.HANDLE, ctypes.POINTER(OVERLAPPED), ctypes.POINTER(wintypes.DWORD), wintypes.BOOL]
kernel32.GetOverlappedResult.restype = wintypes.BOOL
kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
kernel32.WaitForSingleObject.restype = wintypes.DWORD
kernel32.CancelIo.argtypes = [wintypes.HANDLE]
kernel32.CancelIo.restype = wintypes.BOOL
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL


def find_target_hid() -> str | None:
    h_info = setupapi.SetupDiGetClassDevsW(ctypes.byref(GUID_DEVINTERFACE_HID), None, None, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE)
    if not h_info or h_info == INVALID_HANDLE_VALUE:
        return None
    try:
        idx = 0
        if_data = SP_DEVICE_INTERFACE_DATA()
        if_data.cbSize = ctypes.sizeof(SP_DEVICE_INTERFACE_DATA)
        while setupapi.SetupDiEnumDeviceInterfaces(h_info, None, ctypes.byref(GUID_DEVINTERFACE_HID), idx, ctypes.byref(if_data)):
            idx += 1
            req = wintypes.DWORD(0)
            setupapi.SetupDiGetDeviceInterfaceDetailW(h_info, ctypes.byref(if_data), None, 0, ctypes.byref(req), None)
            if req.value == 0:
                continue
            buf = ctypes.create_string_buffer(req.value)
            struct.pack_into("<I", buf, 0, 8)
            if setupapi.SetupDiGetDeviceInterfaceDetailW(h_info, ctypes.byref(if_data), buf, req.value, None, None):
                path = buf.raw[4 : req.value].decode("utf-16-le", errors="ignore").rstrip("\x00")
                if "vid_05ac&pid_8600&mi_03&col02" in path.lower():
                    return path
    finally:
        setupapi.SetupDiDestroyDeviceInfoList(h_info)
    return None


def main() -> None:
    path = find_target_hid()
    if not path:
        print("[FAIL] Could not locate vid_05ac&pid_8600&mi_03&col02 HID path.")
        return

    h_dev = kernel32.CreateFileW(
        path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, None, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, None
    )
    if h_dev == INVALID_HANDLE_VALUE:
        print(f"[FAIL] CreateFileW failed (Win32 error {ctypes.get_last_error()}).")
        return

    h_evt = kernel32.CreateEventW(None, True, False, None)
    print(f"Listening on {path}")
    print("Rest your finger on (or lightly press) the Touch ID sensor for 15 seconds...")

    deadline = time.monotonic() + 15.0
    try:
        while time.monotonic() < deadline:
            buf = ctypes.create_string_buffer(64)
            bytes_read = wintypes.DWORD(0)
            ov = OVERLAPPED()
            ov.hEvent = h_evt
            kernel32.ResetEvent(h_evt)

            ok = kernel32.ReadFile(h_dev, buf, 10, ctypes.byref(bytes_read), ctypes.byref(ov))
            if not ok:
                err = ctypes.get_last_error()
                if err != ERROR_IO_PENDING:
                    print(f"[ERR] ReadFile failed: {err}")
                    break
                wait_rc = kernel32.WaitForSingleObject(h_evt, 250)
                if wait_rc != WAIT_OBJECT_0:
                    kernel32.CancelIo(h_dev)
                    continue
                if not kernel32.GetOverlappedResult(h_dev, ctypes.byref(ov), ctypes.byref(bytes_read), False):
                    continue

            if bytes_read.value > 0:
                hex_bytes = " ".join(f"{b:02X}" for b in buf.raw[: bytes_read.value])
                print(f"[{time.strftime('%H:%M:%S')}] IN ({bytes_read.value}B): {hex_bytes}")
    finally:
        kernel32.CloseHandle(h_evt)
        kernel32.CloseHandle(h_dev)
    print("Done listening.")


if __name__ == "__main__":
    main()