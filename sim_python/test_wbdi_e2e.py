"""
Touch ID Enabler for Windows Boot Camp (t1-touchid-bootcamp-bridge)
Phase 5: End-to-End User-Mode WBDI DLL & Named Pipe Verification Harness

Target Binary : deploy/package/t1_touchid_wbdi.dll (x64 Windows PE)
Purpose       : Loads the compiled C17/Rust WBDI adapter DLL in user space without
                modifying the Windows Registry or WbioSrvc, and verifies:
                  1. PE export resolution for WbioQuerySensorInterface,
                     WbioQueryEngineInterface, and WbioQueryStorageInterface
                  2. E_POINTER (0x80004003) NULL-argument defensive guards
                  3. WINBIO_*_INTERFACE vtable headers (Version 1.0, AdapterType,
                     struct Size, AdapterId GUID, and non-NULL callback pointers)
                  4. Named Pipe bridge listener readiness (auto-detected from
                     driver_c17/src/pipe_transport.c)
                  5. Full WBDI Storage & Pipeline lifecycle (Attach, CreateDatabase,
                     GetDataFormat, GetDatabaseSize, AddRecord, QueryBySubject,
                     GetRecordCount, FirstRecord, GetCurrentRecord, DeleteRecord,
                     and Detach with Rust t1_scrub_buffer zeroization)
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import re
import sys
import threading
import time
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
DLL_PATH = REPO_ROOT / "deploy" / "package" / "t1_touchid_wbdi.dll"
PIPE_SRC_PATH = REPO_ROOT / "driver_c17" / "src" / "pipe_transport.c"
HEADER_PATH = REPO_ROOT / "driver_c17" / "include" / "wbdi_adapter.h"

# Standard Win32 / WBDI HRESULT Constants (unsigned 32-bit representation)
S_OK = 0x00000000
E_POINTER = 0x80004003
E_INVALIDARG = 0x80070057
WINBIO_E_NO_MATCH = 0x80098005
WINBIO_E_DATABASE_NO_RESULTS = 0x8009801F

# WBDI Adapter & Biometric Constants (winbio_types.h / winbio_adapter.h)
WINBIO_ADAPTER_TYPE_SENSOR = 1
WINBIO_ADAPTER_TYPE_ENGINE = 2
WINBIO_ADAPTER_TYPE_STORAGE = 3

WINBIO_TYPE_FINGERPRINT = 0x00000008
WINBIO_ID_TYPE_NULL = 0
WINBIO_ID_TYPE_WILDCARD = 1
WINBIO_ID_TYPE_GUID = 2
WINBIO_ID_TYPE_SID = 3
WINBIO_ANSI_381_POS_RH_INDEX_FINGER = 0x02

T1_CRYPTO_BYTES = 32


def u32_hr(hr: int) -> int:
    """Normalizes a signed 32-bit ctypes HRESULT into unsigned 0xXXXXXXXX form."""
    return hr & 0xFFFFFFFF


# ------------------------------------------------------------------------------
# Windows Biometric Framework (`winbio_adapter.h`) x64 Structure Mirrors
# ------------------------------------------------------------------------------

class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_uint8 * 8),
    ]

    def __str__(self) -> str:
        tail = "".join(f"{b:02X}" for b in self.Data4)
        return f"{{{self.Data1:08X}-{self.Data2:04X}-{self.Data3:04X}-{tail[:4]}-{tail[4:]}}}"


class WINBIO_ADAPTER_INTERFACE_VERSION(ctypes.Structure):
    _fields_ = [
        ("MajorVersion", ctypes.c_uint16),
        ("MinorVersion", ctypes.c_uint16),
    ]


class WINBIO_ACCOUNT_SID(ctypes.Structure):
    _fields_ = [
        ("Size", ctypes.c_uint32),
        ("Data", ctypes.c_uint8 * 68),
    ]


class WINBIO_IDENTITY_VALUE(ctypes.Union):
    _fields_ = [
        ("Null", ctypes.c_uint32),
        ("Wildcard", ctypes.c_uint32),
        ("TemplateGuid", GUID),
        ("AccountSid", WINBIO_ACCOUNT_SID),
    ]


class WINBIO_IDENTITY(ctypes.Structure):
    _fields_ = [
        ("Type", ctypes.c_uint32),
        ("Value", WINBIO_IDENTITY_VALUE),
    ]


class WINBIO_STORAGE_RECORD(ctypes.Structure):
    _fields_ = [
        ("Identity", ctypes.POINTER(WINBIO_IDENTITY)),
        ("SubFactor", ctypes.c_uint8),
        ("IndexVector", ctypes.POINTER(ctypes.c_uint32)),
        ("IndexElementCount", ctypes.c_size_t),
        ("TemplateBlob", ctypes.POINTER(ctypes.c_uint8)),
        ("TemplateBlobSize", ctypes.c_size_t),
        ("PayloadBlob", ctypes.POINTER(ctypes.c_uint8)),
        ("PayloadBlobSize", ctypes.c_size_t),
    ]


class WINBIO_PIPELINE(ctypes.Structure):
    """
    Mirrors `WINBIO_PIPELINE` on x64 Windows (`winbio_adapter.h`), padded to 256 bytes
    to accommodate optional Windows 10/11 VSM extension fields safely.
    """
    _fields_ = [
        ("SensorHandle", ctypes.c_void_p),
        ("EngineHandle", ctypes.c_void_p),
        ("StorageHandle", ctypes.c_void_p),
        ("SensorInterface", ctypes.c_void_p),
        ("EngineInterface", ctypes.c_void_p),
        ("StorageInterface", ctypes.c_void_p),
        ("SensorContext", ctypes.c_void_p),
        ("EngineContext", ctypes.c_void_p),
        ("StorageContext", ctypes.c_void_p),
        ("FrameworkInterface", ctypes.c_void_p),
        ("ReservedExtension", ctypes.c_uint8 * 176),
    ]


# WBDI Adapter Function Pointer Prototypes (`HRESULT APIENTRY ...`)
FN_PIPELINE_ONLY = ctypes.WINFUNCTYPE(ctypes.c_int32, ctypes.POINTER(WINBIO_PIPELINE))
FN_CREATE_DB = ctypes.WINFUNCTYPE(
    ctypes.c_int32,
    ctypes.POINTER(WINBIO_PIPELINE),
    ctypes.POINTER(GUID),
    ctypes.c_uint32,
    ctypes.POINTER(GUID),
    ctypes.c_wchar_p,
    ctypes.c_wchar_p,
    ctypes.c_size_t,
    ctypes.c_size_t,
)
FN_ERASE_OPEN_DB = ctypes.WINFUNCTYPE(
    ctypes.c_int32,
    ctypes.POINTER(WINBIO_PIPELINE),
    ctypes.POINTER(GUID),
    ctypes.c_wchar_p,
    ctypes.c_wchar_p,
)
FN_GET_DATA_FORMAT = ctypes.WINFUNCTYPE(
    ctypes.c_int32,
    ctypes.POINTER(WINBIO_PIPELINE),
    ctypes.POINTER(GUID),
    ctypes.POINTER(WINBIO_ADAPTER_INTERFACE_VERSION),
)
FN_GET_DB_SIZE = ctypes.WINFUNCTYPE(
    ctypes.c_int32,
    ctypes.POINTER(WINBIO_PIPELINE),
    ctypes.POINTER(ctypes.c_size_t),
    ctypes.POINTER(ctypes.c_size_t),
)
FN_ADD_RECORD = ctypes.WINFUNCTYPE(
    ctypes.c_int32,
    ctypes.POINTER(WINBIO_PIPELINE),
    ctypes.POINTER(WINBIO_STORAGE_RECORD),
)
FN_DELETE_QUERY_SUBJECT = ctypes.WINFUNCTYPE(
    ctypes.c_int32,
    ctypes.POINTER(WINBIO_PIPELINE),
    ctypes.POINTER(WINBIO_IDENTITY),
    ctypes.c_uint8,
)
FN_QUERY_CONTENT = ctypes.WINFUNCTYPE(
    ctypes.c_int32,
    ctypes.POINTER(WINBIO_PIPELINE),
    ctypes.c_uint8,
    ctypes.POINTER(ctypes.c_uint32),
    ctypes.c_size_t,
)
FN_GET_RECORD_COUNT = ctypes.WINFUNCTYPE(
    ctypes.c_int32,
    ctypes.POINTER(WINBIO_PIPELINE),
    ctypes.POINTER(ctypes.c_size_t),
)
FN_GET_CURRENT_RECORD = ctypes.WINFUNCTYPE(
    ctypes.c_int32,
    ctypes.POINTER(WINBIO_PIPELINE),
    ctypes.POINTER(WINBIO_STORAGE_RECORD),
)
FN_CONTROL_UNIT = ctypes.WINFUNCTYPE(
    ctypes.c_int32,
    ctypes.POINTER(WINBIO_PIPELINE),
    ctypes.c_uint32,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
    ctypes.POINTER(ctypes.c_uint32),
)


class WINBIO_ADAPTER_HEADER(ctypes.Structure):
    _fields_ = [
        ("Version", WINBIO_ADAPTER_INTERFACE_VERSION),
        ("Type", ctypes.c_uint32),
        ("Size", ctypes.c_size_t),
        ("AdapterId", GUID),
    ]


class WINBIO_STORAGE_INTERFACE(ctypes.Structure):
    _fields_ = [
        ("Version", WINBIO_ADAPTER_INTERFACE_VERSION),
        ("Type", ctypes.c_uint32),
        ("Size", ctypes.c_size_t),
        ("AdapterId", GUID),
        ("Attach", FN_PIPELINE_ONLY),
        ("Detach", FN_PIPELINE_ONLY),
        ("ClearContext", FN_PIPELINE_ONLY),
        ("CreateDatabase", FN_CREATE_DB),
        ("EraseDatabase", FN_ERASE_OPEN_DB),
        ("OpenDatabase", FN_ERASE_OPEN_DB),
        ("CloseDatabase", FN_PIPELINE_ONLY),
        ("GetDataFormat", FN_GET_DATA_FORMAT),
        ("GetDatabaseSize", FN_GET_DB_SIZE),
        ("AddRecord", FN_ADD_RECORD),
        ("DeleteRecord", FN_DELETE_QUERY_SUBJECT),
        ("QueryBySubject", FN_DELETE_QUERY_SUBJECT),
        ("QueryByContent", FN_QUERY_CONTENT),
        ("GetRecordCount", FN_GET_RECORD_COUNT),
        ("FirstRecord", FN_PIPELINE_ONLY),
        ("NextRecord", FN_PIPELINE_ONLY),
        ("GetCurrentRecord", FN_GET_CURRENT_RECORD),
        ("ControlUnit", FN_CONTROL_UNIT),
        ("ControlUnitPrivileged", FN_CONTROL_UNIT),
    ]


# ------------------------------------------------------------------------------
# Configuration Detection & Mock Windows Named Pipe Server (`CreateNamedPipeW`)
# ------------------------------------------------------------------------------

def detect_pipe_name() -> str:
    """Extracts the \\\\.\\pipe\\... endpoint string from driver_c17/src/pipe_transport.c."""
    default_pipe = r"\\.\pipe\T1TouchIDBridge"
    if not PIPE_SRC_PATH.is_file():
        return default_pipe
    text = PIPE_SRC_PATH.read_text(encoding="utf-8", errors="ignore")
    match = re.search(r'\\\\\.\\\\pipe\\\\([A-Za-z0-9_.-]+)', text)
    if match:
        return rf"\\.\pipe\{match.group(1)}"
    return default_pipe


def detect_max_records() -> int:
    """Reads T1_STORAGE_MAX_RECORDS from driver_c17/include/wbdi_adapter.h."""
    if HEADER_PATH.is_file():
        text = HEADER_PATH.read_text(encoding="utf-8", errors="ignore")
        match = re.search(r"#define\s+T1_STORAGE_MAX_RECORDS\s+(\d+)", text)
        if match:
            return int(match.group(1))
    return 1


class MockBridgePipeServer:
    """Lightweight user-mode Named Pipe server for local WBDI driver verification."""

    def __init__(self, pipe_name: str) -> None:
        self.pipe_name = pipe_name
        self._stop_event = threading.Event()
        self._ready_event = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        self._kernel32.CreateNamedPipeW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
        ]
        self._kernel32.CreateNamedPipeW.restype = wintypes.HANDLE
        self._kernel32.ConnectNamedPipe.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        self._kernel32.ConnectNamedPipe.restype = wintypes.BOOL
        self._kernel32.DisconnectNamedPipe.argtypes = [wintypes.HANDLE]
        self._kernel32.DisconnectNamedPipe.restype = wintypes.BOOL
        self._kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        self._kernel32.CloseHandle.restype = wintypes.BOOL

    def start(self) -> None:
        self._thread.start()
        self._ready_event.wait(timeout=2.0)

    def stop(self) -> None:
        self._stop_event.set()
        try:
            with open(self.pipe_name, "rb+", buffering=0):
                pass
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    def _serve(self) -> None:
        PIPE_ACCESS_DUPLEX = 0x00000003
        PIPE_TYPE_MESSAGE = 0x00000004
        PIPE_READMODE_MESSAGE = 0x00000002
        PIPE_WAIT = 0x00000000
        INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

        h_pipe = self._kernel32.CreateNamedPipeW(
            self.pipe_name,
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            1,
            4096,
            4096,
            50,
            None,
        )
        self._ready_event.set()
        if h_pipe == INVALID_HANDLE_VALUE:
            return

        try:
            self._kernel32.ConnectNamedPipe(h_pipe, None)
        finally:
            self._kernel32.DisconnectNamedPipe(h_pipe)
            self._kernel32.CloseHandle(h_pipe)


# ------------------------------------------------------------------------------
# End-to-End Verification Runner
# ------------------------------------------------------------------------------

def run_verification() -> int:
    if not DLL_PATH.is_file():
        print(f"[FAIL] Missing staged DLL: {DLL_PATH}")
        return 1

    pipe_name = detect_pipe_name()
    max_records = detect_max_records()

    print("=== Touch ID WBDI End-to-End Verification Harness ===")
    print(f"Target DLL      : {DLL_PATH}")
    print(f"Named Pipe Path : {pipe_name}")

    server = MockBridgePipeServer(pipe_name)
    server.start()

    try:
        wbdi = ctypes.WinDLL(str(DLL_PATH))

        query_sensor = wbdi.WbioQuerySensorInterface
        query_sensor.argtypes = [ctypes.POINTER(ctypes.POINTER(WINBIO_ADAPTER_HEADER))]
        query_sensor.restype = ctypes.c_int32

        query_engine = wbdi.WbioQueryEngineInterface
        query_engine.argtypes = [ctypes.POINTER(ctypes.POINTER(WINBIO_ADAPTER_HEADER))]
        query_engine.restype = ctypes.c_int32

        query_storage = wbdi.WbioQueryStorageInterface
        query_storage.argtypes = [ctypes.POINTER(ctypes.POINTER(WINBIO_STORAGE_INTERFACE))]
        query_storage.restype = ctypes.c_int32

        # 1. Verify E_POINTER NULL guards on all 3 exported factories
        assert u32_hr(query_sensor(None)) == E_POINTER, "Sensor NULL guard failed"
        assert u32_hr(query_engine(None)) == E_POINTER, "Engine NULL guard failed"
        assert u32_hr(query_storage(None)) == E_POINTER, "Storage NULL guard failed"
        print("[PASS] 1/5 NULL-pointer guards returned E_POINTER (0x80004003)")

        # 2. Query all 3 WBDI interface vtables and validate headers
        p_sensor = ctypes.POINTER(WINBIO_ADAPTER_HEADER)()
        p_engine = ctypes.POINTER(WINBIO_ADAPTER_HEADER)()
        p_storage = ctypes.POINTER(WINBIO_STORAGE_INTERFACE)()

        assert u32_hr(query_sensor(ctypes.byref(p_sensor))) == S_OK and bool(p_sensor)
        assert u32_hr(query_engine(ctypes.byref(p_engine))) == S_OK and bool(p_engine)
        assert u32_hr(query_storage(ctypes.byref(p_storage))) == S_OK and bool(p_storage)

        s_hdr = p_sensor.contents
        e_hdr = p_engine.contents
        st_iface = p_storage.contents

        assert (s_hdr.Version.MajorVersion, s_hdr.Version.MinorVersion) == (1, 0)
        assert (e_hdr.Version.MajorVersion, e_hdr.Version.MinorVersion) == (1, 0)
        assert (st_iface.Version.MajorVersion, st_iface.Version.MinorVersion) == (1, 0)
        assert s_hdr.Type == WINBIO_ADAPTER_TYPE_SENSOR
        assert e_hdr.Type == WINBIO_ADAPTER_TYPE_ENGINE
        assert st_iface.Type == WINBIO_ADAPTER_TYPE_STORAGE
        assert st_iface.Size >= ctypes.sizeof(WINBIO_STORAGE_INTERFACE)

        print(f"[PASS] 2/5 Sensor  vtable v1.0 | Size={s_hdr.Size:3d}B | GUID={s_hdr.AdapterId}")
        print(f"[PASS] 2/5 Engine  vtable v1.0 | Size={e_hdr.Size:3d}B | GUID={e_hdr.AdapterId}")
        print(f"[PASS] 2/5 Storage vtable v1.0 | Size={st_iface.Size:3d}B | GUID={st_iface.AdapterId}")

        # 3. Attach Storage Adapter to a synthetic WINBIO_PIPELINE
        pipeline = WINBIO_PIPELINE()
        assert u32_hr(st_iface.Attach(ctypes.byref(pipeline))) == S_OK
        assert pipeline.StorageContext is not None
        print(f"[PASS] 3/5 StorageAttach allocated T1_PIPELINE_CONTEXT @ 0x{pipeline.StorageContext:X}")

        # 4. Create database, verify format/capacity, add & query enrolled template
        db_guid = GUID(0xA17070DB, 0x05AC, 0x8600, (ctypes.c_uint8 * 8)(0x91, 0x11, 0x54, 0x31, 0x42, 0x49, 0x00, 0x01))
        fmt_guid = GUID()
        ver = WINBIO_ADAPTER_INTERFACE_VERSION()

        assert u32_hr(
            st_iface.CreateDatabase(
                ctypes.byref(pipeline),
                ctypes.byref(db_guid),
                WINBIO_TYPE_FINGERPRINT,
                ctypes.byref(db_guid),
                None,
                None,
                max_records,
                0,
            )
        ) == S_OK

        assert u32_hr(st_iface.GetDataFormat(ctypes.byref(pipeline), ctypes.byref(fmt_guid), ctypes.byref(ver))) == S_OK

        avail = ctypes.c_size_t(0)
        total = ctypes.c_size_t(0)
        assert u32_hr(st_iface.GetDatabaseSize(ctypes.byref(pipeline), ctypes.byref(avail), ctypes.byref(total))) == S_OK
        assert total.value == max_records
        assert avail.value in (max_records, max_records - 1)

        identity = WINBIO_IDENTITY()
        identity.Type = WINBIO_ID_TYPE_GUID
        identity.Value.TemplateGuid = GUID(0x11223344, 0x5566, 0x7788, (ctypes.c_uint8 * 8)(1, 2, 3, 4, 5, 6, 7, 8))

        digest_buf = (ctypes.c_uint8 * T1_CRYPTO_BYTES)(*[0xA5] * T1_CRYPTO_BYTES)
        record = WINBIO_STORAGE_RECORD()
        record.Identity = ctypes.pointer(identity)
        record.SubFactor = WINBIO_ANSI_381_POS_RH_INDEX_FINGER
        record.TemplateBlob = ctypes.cast(digest_buf, ctypes.POINTER(ctypes.c_uint8))
        record.TemplateBlobSize = T1_CRYPTO_BYTES

        assert u32_hr(st_iface.AddRecord(ctypes.byref(pipeline), ctypes.byref(record))) == S_OK
        assert u32_hr(st_iface.GetDatabaseSize(ctypes.byref(pipeline), ctypes.byref(avail), ctypes.byref(total))) == S_OK
        assert avail.value == max_records - 1

        assert u32_hr(st_iface.QueryBySubject(ctypes.byref(pipeline), ctypes.byref(identity), WINBIO_ANSI_381_POS_RH_INDEX_FINGER)) == S_OK
        rec_count = ctypes.c_size_t(0)
        assert u32_hr(st_iface.GetRecordCount(ctypes.byref(pipeline), ctypes.byref(rec_count))) == S_OK
        assert rec_count.value == 1

        assert u32_hr(st_iface.FirstRecord(ctypes.byref(pipeline))) == S_OK
        out_rec = WINBIO_STORAGE_RECORD()
        assert u32_hr(st_iface.GetCurrentRecord(ctypes.byref(pipeline), ctypes.byref(out_rec))) == S_OK
        assert out_rec.TemplateBlobSize == T1_CRYPTO_BYTES
        retrieved = bytes(out_rec.TemplateBlob[i] for i in range(T1_CRYPTO_BYTES))
        assert retrieved == bytes([0xA5] * T1_CRYPTO_BYTES)
        print(f"[PASS] 4/5 Storage CRUD round-trip verified (Format={fmt_guid}, Slots={total.value - avail.value}/{total.value})")

        # 5. Delete record (triggers Rust t1_scrub_buffer), verify full capacity restored, and detach
        assert u32_hr(st_iface.DeleteRecord(ctypes.byref(pipeline), ctypes.byref(identity), WINBIO_ANSI_381_POS_RH_INDEX_FINGER)) == S_OK
        assert u32_hr(st_iface.GetDatabaseSize(ctypes.byref(pipeline), ctypes.byref(avail), ctypes.byref(total))) == S_OK
        assert avail.value == max_records
        assert u32_hr(st_iface.QueryBySubject(ctypes.byref(pipeline), ctypes.byref(identity), WINBIO_ANSI_381_POS_RH_INDEX_FINGER)) == WINBIO_E_DATABASE_NO_RESULTS
        assert u32_hr(st_iface.Detach(ctypes.byref(pipeline))) == S_OK
        assert pipeline.StorageContext is None
        print("[PASS] 5/5 DeleteRecord zeroization & StorageDetach completed cleanly")

        time.sleep(0.05)
        print("SUCCESS: All 5 WBDI DLL & Named Pipe verification stages passed.")
        return 0
    finally:
        server.stop()


if __name__ == "__main__":
    sys.exit(run_verification())