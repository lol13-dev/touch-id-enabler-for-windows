"""
Read-only hardware reconnaissance for Apple T1 iBridge (VID_05AC&PID_8600) on Windows.
Dumps all USB Configuration/Interface/Endpoint descriptors from the parent USB hub
and inspects unclaimed VID_05AC HID collections without altering any drivers.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import struct
import sys

setupapi = ctypes.WinDLL("setupapi", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
hid = ctypes.WinDLL("hid", use_last_error=True)

DIGCF_PRESENT = 0x00000002
DIGCF_DEVICEINTERFACE = 0x00000010
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX = 0x00220448
IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION = 0x00220410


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


class HIDD_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("Size", wintypes.ULONG),
        ("VendorID", ctypes.c_ushort),
        ("ProductID", ctypes.c_ushort),
        ("VersionNumber", ctypes.c_ushort),
    ]


class HIDP_CAPS(ctypes.Structure):
    _fields_ = [
        ("Usage", ctypes.c_ushort),
        ("UsagePage", ctypes.c_ushort),
        ("InputReportByteLength", ctypes.c_ushort),
        ("OutputReportByteLength", ctypes.c_ushort),
        ("FeatureReportByteLength", ctypes.c_ushort),
        ("Reserved", ctypes.c_ushort * 17),
        ("NumberLinkCollectionNodes", ctypes.c_ushort),
        ("NumberInputButtonCaps", ctypes.c_ushort),
        ("NumberInputValueCaps", ctypes.c_ushort),
        ("NumberInputDataIndices", ctypes.c_ushort),
        ("NumberOutputButtonCaps", ctypes.c_ushort),
        ("NumberOutputValueCaps", ctypes.c_ushort),
        ("NumberOutputDataIndices", ctypes.c_ushort),
        ("NumberFeatureButtonCaps", ctypes.c_ushort),
        ("NumberFeatureValueCaps", ctypes.c_ushort),
        ("NumberFeatureDataIndices", ctypes.c_ushort),
    ]


GUID_DEVINTERFACE_USB_HUB = GUID(
    0xF18A0E88, 0xC30C, 0x11D0, (ctypes.c_uint8 * 8)(0x88, 0x15, 0x00, 0xA0, 0xC9, 0x06, 0xBE, 0xD8)
)
GUID_DEVINTERFACE_HID = GUID(
    0x4D1E55B2, 0xF16F, 0x11CF, (ctypes.c_uint8 * 8)(0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30)
)

setupapi.SetupDiGetClassDevsW.argtypes = [ctypes.POINTER(GUID), wintypes.LPCWSTR, wintypes.HWND, wintypes.DWORD]
setupapi.SetupDiGetClassDevsW.restype = ctypes.c_void_p
setupapi.SetupDiEnumDeviceInterfaces.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.POINTER(GUID),
    wintypes.DWORD,
    ctypes.POINTER(SP_DEVICE_INTERFACE_DATA),
]
setupapi.SetupDiEnumDeviceInterfaces.restype = wintypes.BOOL
setupapi.SetupDiGetDeviceInterfaceDetailW.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(SP_DEVICE_INTERFACE_DATA),
    ctypes.c_void_p,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
    ctypes.c_void_p,
]
setupapi.SetupDiGetDeviceInterfaceDetailW.restype = wintypes.BOOL
setupapi.SetupDiDestroyDeviceInfoList.argtypes = [ctypes.c_void_p]
setupapi.SetupDiDestroyDeviceInfoList.restype = wintypes.BOOL

kernel32.CreateFileW.argtypes = [
    wintypes.LPCWSTR,
    wintypes.DWORD,
    wintypes.DWORD,
    ctypes.c_void_p,
    wintypes.DWORD,
    wintypes.DWORD,
    wintypes.HANDLE,
]
kernel32.CreateFileW.restype = wintypes.HANDLE
kernel32.DeviceIoControl.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    ctypes.c_void_p,
    wintypes.DWORD,
    ctypes.c_void_p,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
    ctypes.c_void_p,
]
kernel32.DeviceIoControl.restype = wintypes.BOOL
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL

hid.HidD_GetAttributes.argtypes = [wintypes.HANDLE, ctypes.POINTER(HIDD_ATTRIBUTES)]
hid.HidD_GetAttributes.restype = wintypes.BOOL
hid.HidD_GetPreparsedData.argtypes = [wintypes.HANDLE, ctypes.POINTER(ctypes.c_void_p)]
hid.HidD_GetPreparsedData.restype = wintypes.BOOL
hid.HidD_FreePreparsedData.argtypes = [ctypes.c_void_p]
hid.HidD_FreePreparsedData.restype = wintypes.BOOL
hid.HidP_GetCaps.argtypes = [ctypes.c_void_p, ctypes.POINTER(HIDP_CAPS)]
hid.HidP_GetCaps.restype = ctypes.c_long


def enum_device_paths(class_guid: GUID) -> list[str]:
    paths: list[str] = []
    h_info = setupapi.SetupDiGetClassDevsW(ctypes.byref(class_guid), None, None, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE)
    if not h_info or h_info == INVALID_HANDLE_VALUE:
        return paths

    try:
        idx = 0
        if_data = SP_DEVICE_INTERFACE_DATA()
        if_data.cbSize = ctypes.sizeof(SP_DEVICE_INTERFACE_DATA)
        while setupapi.SetupDiEnumDeviceInterfaces(h_info, None, ctypes.byref(class_guid), idx, ctypes.byref(if_data)):
            idx += 1
            req_size = wintypes.DWORD(0)
            setupapi.SetupDiGetDeviceInterfaceDetailW(h_info, ctypes.byref(if_data), None, 0, ctypes.byref(req_size), None)
            if req_size.value == 0:
                continue
            buf = ctypes.create_string_buffer(req_size.value)
            # cbSize on x64 SP_DEVICE_INTERFACE_DETAIL_DATA_W is 8
            struct.pack_into("<I", buf, 0, 8)
            if setupapi.SetupDiGetDeviceInterfaceDetailW(h_info, ctypes.byref(if_data), buf, req_size.value, None, None):
                raw_path = buf.raw[4 : req_size.value].decode("utf-16-le", errors="ignore").rstrip("\x00")
                paths.append(raw_path)
    finally:
        setupapi.SetupDiDestroyDeviceInfoList(h_info)
    return paths


def parse_config_blob(blob: bytes) -> None:
    pos = 0
    while pos + 2 <= len(blob):
        b_len = blob[pos]
        b_type = blob[pos + 1]
        if b_len < 2 or pos + b_len > len(blob):
            break
        rec = blob[pos : pos + b_len]
        if b_type == 0x02 and b_len >= 9:
            total_len, num_if, cfg_val, i_cfg, bm_attr, max_pwr = struct.unpack_from("<HBBBBB", rec, 2)
            print(f"  [Config {cfg_val}] bNumInterfaces={num_if} | TotalLen={total_len}B | Attr=0x{bm_attr:02X} | MaxPower={max_pwr * 2}mA")
        elif b_type == 0x04 and b_len >= 9:
            if_num, alt_set, num_ep, if_cls, if_sub, if_proto, i_if = struct.unpack_from("<BBBBBBB", rec, 2)
            print(
                f"    -> Interface MI_{if_num:02X} (Alt={alt_set}): "
                f"Class=0x{if_cls:02X} SubClass=0x{if_sub:02X} Proto=0x{if_proto:02X} Endpoints={num_ep}"
            )
        elif b_type == 0x05 and b_len >= 7:
            ep_addr, ep_attr, max_pkt, interval = struct.unpack_from("<BBHB", rec, 2)
            direction = "IN " if (ep_addr & 0x80) else "OUT"
            xfer_types = {0: "Control", 1: "Isoch", 2: "Bulk", 3: "Interrupt"}
            print(
                f"       * Endpoint 0x{ep_addr:02X} ({direction}, {xfer_types.get(ep_attr & 0x03, '?')}): "
                f"MaxPacket={max_pkt}B Interval={interval}"
            )
        pos += b_len


def probe_usb_hubs() -> None:
    print("=== 1. USB Hub Descriptor Scan for Apple T1 (VID_05AC) ===")
    found_any = False
    for hub_path in enum_device_paths(GUID_DEVINTERFACE_USB_HUB):
        h_hub = kernel32.CreateFileW(
            hub_path,
            GENERIC_WRITE | GENERIC_READ,
            FILE_SHARE_WRITE | FILE_SHARE_READ,
            None,
            OPEN_EXISTING,
            0,
            None,
        )
        if h_hub == INVALID_HANDLE_VALUE:
            continue
        try:
            for port in range(1, 32):
                conn_buf = ctypes.create_string_buffer(4096)
                struct.pack_into("<I", conn_buf, 0, port)
                bytes_ret = wintypes.DWORD(0)
                ok = kernel32.DeviceIoControl(
                    h_hub,
                    IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX,
                    conn_buf,
                    len(conn_buf),
                    conn_buf,
                    len(conn_buf),
                    ctypes.byref(bytes_ret),
                    None,
                )
                if not ok or bytes_ret.value < 23:
                    continue
                vid, pid, bcd_dev = struct.unpack_from("<HHH", conn_buf.raw, 12)
                num_configs = conn_buf.raw[21]
                cur_cfg = conn_buf.raw[22]
                if vid != 0x05AC:
                    continue

                found_any = True
                print(f"\nFound Apple USB Device on Hub Port {port}: VID=0x{vid:04X} PID=0x{pid:04X} bcdDevice=0x{bcd_dev:04X}")
                print(f"  bNumConfigurations={num_configs} | ActiveConfiguration={cur_cfg}")
                for cfg_idx in range(num_configs):
                    req_buf = ctypes.create_string_buffer(4096)
                    # ConnectionIndex (4B), bmRequest=0x80, bRequest=0x06 (GET_DESCRIPTOR),
                    # wValue=(0x02 << 8) | cfg_idx, wIndex=0, wLength=4084
                    struct.pack_into("<IBBHHH", req_buf, 0, port, 0x80, 0x06, (0x02 << 8) | cfg_idx, 0, 4084)
                    desc_ret = wintypes.DWORD(0)
                    if kernel32.DeviceIoControl(
                        h_hub,
                        IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION,
                        req_buf,
                        len(req_buf),
                        req_buf,
                        len(req_buf),
                        ctypes.byref(desc_ret),
                        None,
                    ) and desc_ret.value > 12:
                        parse_config_blob(req_buf.raw[12 : desc_ret.value])
        finally:
            kernel32.CloseHandle(h_hub)

    if not found_any:
        print("No VID_05AC devices accessible via USB hub IOCTLs (try running PowerShell as Administrator).")


def probe_hid_collections() -> None:
    print("\n=== 2. Unclaimed Apple HID Collections (VID_05AC) ===")
    for hid_path in enum_device_paths(GUID_DEVINTERFACE_HID):
        if "vid_05ac" not in hid_path.lower():
            continue
        h_dev = kernel32.CreateFileW(
            hid_path,
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            0,
            None,
        )
        if h_dev == INVALID_HANDLE_VALUE:
            print(f"[LOCKED] {hid_path}")
            continue
        try:
            attr = HIDD_ATTRIBUTES()
            attr.Size = ctypes.sizeof(HIDD_ATTRIBUTES)
            if not hid.HidD_GetAttributes(h_dev, ctypes.byref(attr)):
                continue
            ppd = ctypes.c_void_p()
            if hid.HidD_GetPreparsedData(h_dev, ctypes.byref(ppd)):
                try:
                    caps = HIDP_CAPS()
                    if hid.HidP_GetCaps(ppd, ctypes.byref(caps)) == 0x00110000:
                        print(
                            f"[OPEN] PID=0x{attr.ProductID:04X} | UsagePage=0x{caps.UsagePage:04X} Usage=0x{caps.Usage:04X} | "
                            f"In={caps.InputReportByteLength}B Out={caps.OutputReportByteLength}B Feat={caps.FeatureReportByteLength}B"
                        )
                        print(f"       Path: {hid_path}")
                finally:
                    hid.HidD_FreePreparsedData(ppd)
        finally:
            kernel32.CloseHandle(h_dev)


if __name__ == "__main__":
    probe_usb_hubs()
    probe_hid_collections()