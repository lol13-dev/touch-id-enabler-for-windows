r"""
Touch ID Enabler for Windows Boot Camp (t1-touchid-bootcamp-bridge)
Phase 1: Read-Only Apple T1 iBridge USB Descriptor Prober (sim_python/ibridge_probe.py)

Target Runtime : Python 3.11+ (Windows 10/11 x64)
Hardware Target: Apple MacBook Pro (A1707) T1 Security Chip / Apple iBridge (VID: 0x05AC)
Safety Policy  : STRICTLY READ-ONLY. Never calls set_configuration(), reset_device(),
                 or claim_interface() so active Apple T1 USB composite interfaces
                 (Touch Bar, ALS, iBridge) are never disrupted.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import sys
from ctypes import wintypes
from dataclasses import asdict, dataclass, field
from typing import Any, Optional

try:
    import usb.core
    import usb.util

    PYUSB_AVAILABLE = True
except ImportError:
    usb = None  # type: ignore[assignment]
    PYUSB_AVAILABLE = False

# ------------------------------------------------------------------------------
# Apple USB Vendor & Known T1 iBridge Product Identifiers (MacBook Pro A1707)
# ------------------------------------------------------------------------------

APPLE_VID: int = 0x05AC

KNOWN_APPLE_T1_PIDS: dict[int, str] = {
    0x8600: "Apple iBridge (T1 Control / SEP Bridge)",
    0x8102: "Apple iBridge Display (Touch Bar OLED)",
    0x8103: "Apple iBridge Ambient Light Sensor (ALS)",
    0x8262: "Apple iBridge FaceTime HD Camera",
    0x8302: "Apple iBridge Touch Bar Backlight",
    0x027A: "Apple Internal Keyboard / Trackpad (T1 HID)",
    0x027B: "Apple Internal Keyboard / Trackpad (T1 HID ISO)",
    0x027C: "Apple Internal Keyboard / Trackpad (T1 HID JIS)",
}

USB_CLASS_NAMES: dict[int, str] = {
    0x00: "Defined at Interface Level",
    0x01: "Audio",
    0x02: "Communications / CDC",
    0x03: "HID (Human Interface Device)",
    0x05: "Physical",
    0x06: "Image",
    0x07: "Printer",
    0x08: "Mass Storage",
    0x09: "Hub",
    0x0A: "CDC-Data",
    0x0B: "Smart Card",
    0x0D: "Content Security (Biometric / Security)",
    0x0E: "Video",
    0x0F: "Personal Healthcare",
    0x10: "Audio/Video Devices",
    0xDC: "Diagnostic Device",
    0xE0: "Wireless Controller",
    0xEF: "Miscellaneous (IAD Composite)",
    0xFE: "Application Specific",
    0xFF: "Vendor Specific (Apple Proprietary)",
}

ENDPOINT_TRANSFER_TYPES: dict[int, str] = {
    0x00: "Control",
    0x01: "Isochronous",
    0x02: "Bulk",
    0x03: "Interrupt",
}


# ------------------------------------------------------------------------------
# Structured Descriptor Data Models (JSON-Serializable for Portfolio Reports)
# ------------------------------------------------------------------------------

@dataclass(frozen=True)
class EndpointDescriptorInfo:
    address: str
    direction: str
    transfer_type: str
    max_packet_size: int
    interval: int


@dataclass(frozen=True)
class InterfaceDescriptorInfo:
    interface_number: int
    alternate_setting: int
    interface_class: str
    interface_subclass: int
    interface_protocol: int
    description: Optional[str]
    endpoints: list[EndpointDescriptorInfo] = field(default_factory=list)


@dataclass(frozen=True)
class ConfigurationDescriptorInfo:
    configuration_value: int
    attributes: str
    max_power_ma: int
    interfaces: list[InterfaceDescriptorInfo] = field(default_factory=list)


@dataclass(frozen=True)
class UsbDeviceReport:
    backend: str
    vid: str
    pid: str
    known_role: str
    bcd_usb: Optional[str]
    bcd_device: Optional[str]
    device_class: str
    manufacturer: Optional[str]
    product: Optional[str]
    serial_number: Optional[str]
    bus: Optional[int]
    address: Optional[int]
    windows_instance_id: Optional[str] = None
    windows_service: Optional[str] = None
    windows_driver_class: Optional[str] = None
    configurations: list[ConfigurationDescriptorInfo] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


# ------------------------------------------------------------------------------
# Read-Only LibUSB / PyUSB Descriptor Enumeration
# ------------------------------------------------------------------------------

def _safe_usb_string(dev: Any, index: int) -> Optional[str]:
    """Reads a standard USB string descriptor (GET_DESCRIPTOR) without altering device state."""
    if not index:
        return None
    try:
        value = usb.util.get_string(dev, index)
        return value.strip() if value else None
    except (usb.core.USBError, ValueError, NotImplementedError):
        return None


def _format_bcd(bcd_val: int) -> str:
    major = (bcd_val >> 8) & 0xFF
    minor = (bcd_val >> 4) & 0x0F
    patch = bcd_val & 0x0F
    return f"{major}.{minor}{patch}"


def probe_via_pyusb(target_vid: int, target_pid: Optional[int]) -> tuple[list[UsbDeviceReport], Optional[str]]:
    """
    Enumerates USB descriptors using PyUSB / libusb-1.0 in strictly read-only mode.
    Returns (reports, backend_error_message).
    """
    if not PYUSB_AVAILABLE:
        return [], "pyusb Python package is not installed."

    find_kwargs: dict[str, Any] = {"find_all": True, "idVendor": target_vid}
    if target_pid is not None:
        find_kwargs["idProduct"] = target_pid

    try:
        devices = list(usb.core.find(**find_kwargs))
    except usb.core.NoBackendError as exc:
        return [], f"libusb-1.0 backend DLL not found in PATH ({exc})."
    except usb.core.USBError as exc:
        return [], f"libusb enumeration failed ({exc})."

    reports: list[UsbDeviceReport] = []
    for dev in devices:
        pid = int(dev.idProduct)
        dev_class_code = int(dev.bDeviceClass)
        class_label = f"0x{dev_class_code:02X} ({USB_CLASS_NAMES.get(dev_class_code, 'Unknown')})"
        known_role = KNOWN_APPLE_T1_PIDS.get(pid, "Apple USB Peripheral")
        notes: list[str] = []

        if pid == 0x8600:
            notes.append(
                "T1 iBridge Control endpoint detected: Secure Enclave (Mesa) biometric templates "
                "remain hardware-isolated inside Apple T1 and are never exposed over USB to Windows."
            )

        configs: list[ConfigurationDescriptorInfo] = []
        try:
            for cfg in dev:
                interfaces: list[InterfaceDescriptorInfo] = []
                for intf in cfg:
                    ic_code = int(intf.bInterfaceClass)
                    ic_label = f"0x{ic_code:02X} ({USB_CLASS_NAMES.get(ic_code, 'Unknown')})"
                    endpoints: list[EndpointDescriptorInfo] = []
                    for ep in intf:
                        ep_addr = int(ep.bEndpointAddress)
                        direction = "IN (Device->Host)" if (ep_addr & 0x80) else "OUT (Host->Device)"
                        xfer_type = ENDPOINT_TRANSFER_TYPES.get(int(ep.bmAttributes) & 0x03, "Unknown")
                        endpoints.append(
                            EndpointDescriptorInfo(
                                address=f"0x{ep_addr:02X}",
                                direction=direction,
                                transfer_type=xfer_type,
                                max_packet_size=int(ep.wMaxPacketSize),
                                interval=int(ep.bInterval),
                            )
                        )
                    interfaces.append(
                        InterfaceDescriptorInfo(
                            interface_number=int(intf.bInterfaceNumber),
                            alternate_setting=int(intf.bAlternateSetting),
                            interface_class=ic_label,
                            interface_subclass=int(intf.bInterfaceSubClass),
                            interface_protocol=int(intf.bInterfaceProtocol),
                            description=_safe_usb_string(dev, int(getattr(intf, "iInterface", 0))),
                            endpoints=endpoints,
                        )
                    )
                configs.append(
                    ConfigurationDescriptorInfo(
                        configuration_value=int(cfg.bConfigurationValue),
                        attributes=f"0x{int(cfg.bmAttributes):02X}",
                        max_power_ma=int(cfg.bMaxPower) * 2,
                        interfaces=interfaces,
                    )
                )
        except usb.core.USBError as exc:
            notes.append(f"Partial descriptor read (Windows kernel driver owns interface): {exc}")

        reports.append(
            UsbDeviceReport(
                backend="pyusb/libusb-1.0",
                vid=f"0x{int(dev.idVendor):04X}",
                pid=f"0x{pid:04X}",
                known_role=known_role,
                bcd_usb=_format_bcd(int(dev.bcdUSB)),
                bcd_device=_format_bcd(int(dev.bcdDevice)),
                device_class=class_label,
                manufacturer=_safe_usb_string(dev, int(dev.iManufacturer)),
                product=_safe_usb_string(dev, int(dev.iProduct)),
                serial_number=_safe_usb_string(dev, int(dev.iSerialNumber)),
                bus=int(dev.bus) if getattr(dev, "bus", None) is not None else None,
                address=int(dev.address) if getattr(dev, "address", None) is not None else None,
                configurations=configs,
                notes=notes,
            )
        )

    return reports, None


# ------------------------------------------------------------------------------
# Read-Only Native Win32 CfgMgr32 PnP Fallback (Zero External DLL Dependencies)
# ------------------------------------------------------------------------------

CR_SUCCESS: int = 0x00000000
CM_GETIDLIST_FILTER_ENUMERATOR: int = 0x00000001
CM_GETIDLIST_FILTER_PRESENT: int = 0x00000100
CM_LOCATE_DEVNODE_NORMAL: int = 0x00000000

CM_DRP_DEVICEDESC: int = 0x00000001
CM_DRP_SERVICE: int = 0x00000005
CM_DRP_CLASS: int = 0x00000008
CM_DRP_MFG: int = 0x0000000C
CM_DRP_FRIENDLYNAME: int = 0x0000000D


def _get_devnode_string_property(cfgmgr32: ctypes.WinDLL, devinst: int, prop_id: int) -> Optional[str]:
    reg_type = wintypes.ULONG(0)
    buf_bytes = wintypes.ULONG(0)

    rc = cfgmgr32.CM_Get_DevNode_Registry_PropertyW(
        devinst, prop_id, ctypes.byref(reg_type), None, ctypes.byref(buf_bytes), 0
    )
    if buf_bytes.value <= 2:
        return None

    wchar_count = (buf_bytes.value // 2) + 1
    buf = ctypes.create_unicode_buffer(wchar_count)
    rc = cfgmgr32.CM_Get_DevNode_Registry_PropertyW(
        devinst, prop_id, ctypes.byref(reg_type), buf, ctypes.byref(buf_bytes), 0
    )
    if rc != CR_SUCCESS:
        return None
    text = buf.value.strip()
    return text if text else None


def _extract_vid_pid_from_instance_id(instance_id: str) -> tuple[Optional[int], Optional[int]]:
    upper = instance_id.upper()
    vid: Optional[int] = None
    pid: Optional[int] = None

    vid_idx = upper.find("VID_")
    if vid_idx != -1 and len(upper) >= vid_idx + 8:
        try:
            vid = int(upper[vid_idx + 4 : vid_idx + 8], 16)
        except ValueError:
            vid = None

    pid_idx = upper.find("PID_")
    if pid_idx != -1 and len(upper) >= pid_idx + 8:
        try:
            pid = int(upper[pid_idx + 4 : pid_idx + 8], 16)
        except ValueError:
            pid = None

    return vid, pid


def probe_via_win32_cfgmgr32(target_vid: int, target_pid: Optional[int]) -> list[UsbDeviceReport]:
    """
    Enumerates present Windows PnP USB device nodes via CfgMgr32.dll (strictly read-only).
    Works out-of-the-box on Windows 10/11 Boot Camp without libusb-1.0.dll.
    """
    cfgmgr32 = ctypes.WinDLL("CfgMgr32.dll")

    cfgmgr32.CM_Get_Device_ID_List_SizeW.argtypes = [
        ctypes.POINTER(wintypes.ULONG),
        wintypes.LPCWSTR,
        wintypes.ULONG,
    ]
    cfgmgr32.CM_Get_Device_ID_List_SizeW.restype = wintypes.DWORD

    cfgmgr32.CM_Get_Device_ID_ListW.argtypes = [
        wintypes.LPCWSTR,
        ctypes.POINTER(ctypes.c_wchar),
        wintypes.ULONG,
        wintypes.ULONG,
    ]
    cfgmgr32.CM_Get_Device_ID_ListW.restype = wintypes.DWORD

    cfgmgr32.CM_Locate_DevNodeW.argtypes = [
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPCWSTR,
        wintypes.ULONG,
    ]
    cfgmgr32.CM_Locate_DevNodeW.restype = wintypes.DWORD

    cfgmgr32.CM_Get_DevNode_Registry_PropertyW.argtypes = [
        wintypes.DWORD,
        wintypes.ULONG,
        ctypes.POINTER(wintypes.ULONG),
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.ULONG),
        wintypes.ULONG,
    ]
    cfgmgr32.CM_Get_DevNode_Registry_PropertyW.restype = wintypes.DWORD

    flags = CM_GETIDLIST_FILTER_ENUMERATOR | CM_GETIDLIST_FILTER_PRESENT
    list_len = wintypes.ULONG(0)
    if cfgmgr32.CM_Get_Device_ID_List_SizeW(ctypes.byref(list_len), "USB", flags) != CR_SUCCESS:
        return []
    if list_len.value == 0:
        return []

    raw_buf = ctypes.create_unicode_buffer(list_len.value)
    if cfgmgr32.CM_Get_Device_ID_ListW("USB", raw_buf, list_len.value, flags) != CR_SUCCESS:
        return []

    # REG_MULTI_SZ buffer contains null-separated strings terminated by an empty string
    multi_sz = raw_buf[: list_len.value]
    instance_ids = [entry for entry in multi_sz.split("\x00") if entry]

    reports: list[UsbDeviceReport] = []
    for inst_id in instance_ids:
        vid, pid = _extract_vid_pid_from_instance_id(inst_id)
        if vid != target_vid:
            continue
        if target_pid is not None and pid != target_pid:
            continue

        devinst = wintypes.DWORD(0)
        if cfgmgr32.CM_Locate_DevNodeW(ctypes.byref(devinst), inst_id, CM_LOCATE_DEVNODE_NORMAL) != CR_SUCCESS:
            continue

        desc = _get_devnode_string_property(cfgmgr32, devinst.value, CM_DRP_DEVICEDESC)
        friendly = _get_devnode_string_property(cfgmgr32, devinst.value, CM_DRP_FRIENDLYNAME)
        mfg = _get_devnode_string_property(cfgmgr32, devinst.value, CM_DRP_MFG)
        service = _get_devnode_string_property(cfgmgr32, devinst.value, CM_DRP_SERVICE)
        dev_class = _get_devnode_string_property(cfgmgr32, devinst.value, CM_DRP_CLASS)

        pid_val = pid if pid is not None else 0x0000
        known_role = KNOWN_APPLE_T1_PIDS.get(pid_val, desc or "Apple USB Device Node")
        notes: list[str] = []
        if pid_val == 0x8600:
            notes.append(
                "Apple T1 iBridge device node present in Windows PnP tree; Mesa fingerprint enclave "
                "remains isolated from Windows user/kernel mode."
            )

        reports.append(
            UsbDeviceReport(
                backend="win32-cfgmgr32-pnp",
                vid=f"0x{vid:04X}",
                pid=f"0x{pid_val:04X}",
                known_role=known_role,
                bcd_usb=None,
                bcd_device=None,
                device_class=dev_class or "USB",
                manufacturer=mfg,
                product=friendly or desc,
                serial_number=None,
                bus=None,
                address=None,
                windows_instance_id=inst_id,
                windows_service=service,
                windows_driver_class=dev_class,
                configurations=[],
                notes=notes,
            )
        )

    return reports


# ------------------------------------------------------------------------------
# CLI Presentation & Report Output
# ------------------------------------------------------------------------------

def print_human_report(reports: list[UsbDeviceReport], pyusb_note: Optional[str]) -> None:
    print("=" * 78)
    print("Apple T1 iBridge / USB Read-Only Hardware Descriptor Probe (VID: 0x05AC)")
    print("=" * 78)
    if pyusb_note:
        print(f"[Info] PyUSB raw descriptor backend notice: {pyusb_note}")
        print("[Info] Using native Windows CfgMgr32 read-only PnP enumeration.\n")

    if not reports:
        print("No matching Apple USB devices (VID: 0x05AC) detected on this host.")
        print(
            "Note: On non-Apple test workstations or VMs without USB passthrough, "
            "this is expected; the WBDI driver stack uses \\\\.\\pipe\\TouchIDBridge."
        )
        return

    print(f"Discovered {len(reports)} matching USB device node(s):\n")
    for idx, dev in enumerate(reports, start=1):
        print(f"[{idx}] {dev.known_role}")
        print(f"    Backend          : {dev.backend}")
        print(f"    VID / PID        : {dev.vid} / {dev.pid}")
        if dev.product:
            print(f"    Product          : {dev.product}")
        if dev.manufacturer:
            print(f"    Manufacturer     : {dev.manufacturer}")
        if dev.bcd_usb or dev.bcd_device:
            print(f"    USB / Device Rev : bcdUSB={dev.bcd_usb or 'N/A'}, bcdDevice={dev.bcd_device or 'N/A'}")
        print(f"    Device Class     : {dev.device_class}")
        if dev.windows_instance_id:
            print(f"    PnP Instance ID  : {dev.windows_instance_id}")
        if dev.windows_service:
            print(f"    Bound Driver     : {dev.windows_service}")
        if dev.bus is not None and dev.address is not None:
            print(f"    USB Topology     : Bus {dev.bus:03d}, Address {dev.address:03d}")

        for cfg in dev.configurations:
            print(
                f"    Configuration #{cfg.configuration_value}: "
                f"bmAttributes={cfg.attributes}, MaxPower={cfg.max_power_ma}mA"
            )
            for intf in cfg.interfaces:
                desc_suffix = f" ({intf.description})" if intf.description else ""
                print(
                    f"      Interface {intf.interface_number} (Alt {intf.alternate_setting}): "
                    f"Class={intf.interface_class}, SubClass=0x{intf.interface_subclass:02X}, "
                    f"Proto=0x{intf.interface_protocol:02X}{desc_suffix}"
                )
                for ep in intf.endpoints:
                    print(
                        f"        Endpoint {ep.address} [{ep.direction}] "
                        f"{ep.transfer_type}, MaxPacket={ep.max_packet_size}B, Interval={ep.interval}"
                    )

        for note in dev.notes:
            print(f"    [Architecture Note] {note}")
        print()


def parse_hex_u16(value: str) -> int:
    parsed = int(value, 0)
    if not (0 <= parsed <= 0xFFFF):
        raise argparse.ArgumentTypeError(f"Value {value!r} out of uint16 range (0x0000..0xFFFF)")
    return parsed


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Read-only USB descriptor & PnP enumerator for Apple T1 iBridge (VID: 0x05AC)"
    )
    parser.add_argument(
        "--vid",
        type=parse_hex_u16,
        default=APPLE_VID,
        help="USB Vendor ID to filter in hex or decimal (default: 0x05AC)",
    )
    parser.add_argument(
        "--pid",
        type=parse_hex_u16,
        default=None,
        help="Optional USB Product ID filter (e.g., 0x8600 for Apple iBridge)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON output instead of human-readable text",
    )
    parser.add_argument(
        "--out",
        default=None,
        help="Optional file path to write JSON report output",
    )
    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)

    reports, pyusb_err = probe_via_pyusb(args.vid, args.pid)
    if not reports:
        reports = probe_via_win32_cfgmgr32(args.vid, args.pid)

    payload = {
        "filter_vid": f"0x{args.vid:04X}",
        "filter_pid": f"0x{args.pid:04X}" if args.pid is not None else None,
        "pyusb_notice": pyusb_err,
        "device_count": len(reports),
        "devices": [asdict(r) for r in reports],
    }

    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)

    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print_human_report(reports, pyusb_err)

    return 0


if __name__ == "__main__":
    sys.exit(main())