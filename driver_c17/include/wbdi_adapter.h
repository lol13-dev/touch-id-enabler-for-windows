/*
 * Touch ID Enabler for Windows Boot Camp (t1-touchid-bootcamp-bridge)
 * Phase 7 / v0.9.4: WBDI Sensor / Engine / Storage Adapter Header (driver_c17/include/wbdi_adapter.h)
 *
 * Compiler Standard : ISO/IEC 9899:2017 (/std:c17 /W4 /WX)
 * Target Platform   : Windows 10/11 x64 (WbioSrvc / Windows Biometric Framework)
 *
 * Explicit x64 ABI Memory Layouts (Zero Implicit Padding):
 *   T1_WBDI_BIR_CONTAINER  : 160 bytes (0xA0), 4-byte aligned
 *   T1_STORAGE_SLOT_RECORD : 4216 bytes (0x1078), 4-byte aligned
 */

#ifndef T1_WBDI_ADAPTER_H
#define T1_WBDI_ADAPTER_H

#include "driver.h"

/* Capture mode extension: trigger T1 Secure Enclave multi-tap enrollment */
#define T1_SIM_MODE_ENROLL 5u

BOOL T1EngineIsEnrollmentInProgress(VOID);

/* --------------------------------------------------------------------------
 * Apple T1 WBDI Format Identifiers & Vendor Control Codes
 * -------------------------------------------------------------------------- */

/* Registered IANA/IBIA Biometric Format Owner (Apple Inc. USB VID 0x05AC) */
#define T1_WBDI_FORMAT_OWNER           ((USHORT)0x05ACu)
#define T1_WBDI_FORMAT_TYPE            ((USHORT)0x8600u)

/* Maximum virtual biometric records (up to 20 fingers across Windows accounts) and NGC PayloadBlob capacity */
#define T1_STORAGE_MAX_RECORDS         3u
#define T1_STORAGE_MAX_PAYLOAD_BYTES   4096u

/* Vendor-specific ControlUnit codes (callable via WinBioControlUnit) */
#define T1_CONTROL_SET_SIM_MODE        0x80001001u
#define T1_CONTROL_QUERY_STATS         0x80001002u
#define T1_CONTROL_PING_BRIDGE         0x80001003u

/* --------------------------------------------------------------------------
 * WBDI Biometric Information Record (BIR) Wire Container (160 bytes / 0xA0)
 * -------------------------------------------------------------------------- */
typedef struct T1_WBDI_BIR_CONTAINER {
    WINBIO_BIR        bir_header;
    WINBIO_BIR_HEADER standard_header;
    T1CaptureResponse vendor_capture;
} T1_WBDI_BIR_CONTAINER;

_Static_assert(sizeof(WINBIO_BIR) == 32u, "WINBIO_BIR must be 32 bytes");
_Static_assert(sizeof(WINBIO_BIR_HEADER) == 48u, "WINBIO_BIR_HEADER must be 48 bytes");
_Static_assert(sizeof(T1_WBDI_BIR_CONTAINER) == 160u, "T1_WBDI_BIR_CONTAINER must be 160 bytes");
_Static_assert(offsetof(T1_WBDI_BIR_CONTAINER, vendor_capture) == 0x50u,
               "vendor_capture offset must be 0x50");

/* --------------------------------------------------------------------------
 * Virtual Biometric Storage Record (4216 bytes / 0x1078, 4-byte aligned)
 *
 * Offset  Size  Field
 * ------  ----  ------------------------------------------------------------
 * 0x0000  4     in_use (1 = occupied, 0 = empty)
 * 0x0004  1     sub_factor (WINBIO_SUBTYPE_*)
 * 0x0005  1     finger_id (1..20 T1 Mesa slot ID; 0 in legacy v1 records -> 1)
 * 0x0006  2     padding (must be 0)
 * 0x0008  76    identity (WINBIO_IDENTITY: 4B Type + 4B Size + 68B SID)
 * 0x0054  32    template_digest (SHA-256 reference digest)
 * 0x0074  4     payload_blob_size (bytes in payload_blob, 0..4096)
 * 0x0078  4096  payload_blob (Windows Hello NGC protected payload)
 * -------------------------------------------------------------------------- */
typedef struct T1_STORAGE_SLOT_RECORD {
    uint32_t                 in_use;
    WINBIO_BIOMETRIC_SUBTYPE sub_factor;
    uint8_t                  finger_id;
    uint8_t                  padding[2];
    WINBIO_IDENTITY          identity;
    uint8_t                  template_digest[T1_CRYPTO_BYTES];
    uint32_t                 payload_blob_size;
    uint8_t                  payload_blob[T1_STORAGE_MAX_PAYLOAD_BYTES];
} T1_STORAGE_SLOT_RECORD;

_Static_assert(sizeof(WINBIO_IDENTITY) == 76u, "WINBIO_IDENTITY must be 76 bytes on x64");
_Static_assert(offsetof(T1_STORAGE_SLOT_RECORD, finger_id) == 0x05u,
               "finger_id offset must be 0x05");
_Static_assert(offsetof(T1_STORAGE_SLOT_RECORD, identity) == 0x08u,
               "identity offset must be 0x08");
_Static_assert(offsetof(T1_STORAGE_SLOT_RECORD, template_digest) == 0x54u,
               "template_digest offset must be 0x54");
_Static_assert(offsetof(T1_STORAGE_SLOT_RECORD, payload_blob_size) == 0x74u,
               "payload_blob_size offset must be 0x74");
_Static_assert(offsetof(T1_STORAGE_SLOT_RECORD, payload_blob) == 0x78u,
               "payload_blob offset must be 0x78");
_Static_assert(sizeof(T1_STORAGE_SLOT_RECORD) == 4216u,
               "T1_STORAGE_SLOT_RECORD must be 4216 bytes");

/* --------------------------------------------------------------------------
 * WBDI Adapter Pipeline Context Helper
 * -------------------------------------------------------------------------- */

HRESULT T1AdapterGetContext(
    PWINBIO_PIPELINE       Pipeline,
    T1_PIPELINE_CONTEXT  **ppOutContext);

/* --------------------------------------------------------------------------
 * 1. WBDI Sensor Adapter Functions (Implemented in sensor_adapter.c)
 * -------------------------------------------------------------------------- */

HRESULT APIENTRY T1SensorAttach(
    PWINBIO_PIPELINE Pipeline);

HRESULT APIENTRY T1SensorDetach(
    PWINBIO_PIPELINE Pipeline);

HRESULT APIENTRY T1SensorClearContext(
    PWINBIO_PIPELINE Pipeline);

HRESULT APIENTRY T1SensorQueryStatus(
    PWINBIO_PIPELINE        Pipeline,
    PWINBIO_SENSOR_STATUS   Status);

HRESULT APIENTRY T1SensorReset(
    PWINBIO_PIPELINE Pipeline);

HRESULT APIENTRY T1SensorSetMode(
    PWINBIO_PIPELINE    Pipeline,
    WINBIO_SENSOR_MODE  Mode);

HRESULT APIENTRY T1SensorSetIndicatorStatus(
    PWINBIO_PIPELINE        Pipeline,
    WINBIO_INDICATOR_STATUS IndicatorStatus);

HRESULT APIENTRY T1SensorGetIndicatorStatus(
    PWINBIO_PIPELINE         Pipeline,
    PWINBIO_INDICATOR_STATUS IndicatorStatus);

HRESULT APIENTRY T1SensorStartCapture(
    PWINBIO_PIPELINE    Pipeline,
    WINBIO_BIR_PURPOSE  Purpose,
    LPOVERLAPPED       *Overlapped);

HRESULT APIENTRY T1SensorFinishCapture(
    PWINBIO_PIPELINE        Pipeline,
    PWINBIO_REJECT_DETAIL   RejectDetail);

HRESULT APIENTRY T1SensorExportSensorData(
    PWINBIO_PIPELINE    Pipeline,
    PWINBIO_BIR        *SampleBuffer,
    PSIZE_T             SampleSize);

HRESULT APIENTRY T1SensorCancel(
    PWINBIO_PIPELINE Pipeline);

HRESULT APIENTRY T1SensorPushDataToEngine(
    PWINBIO_PIPELINE        Pipeline,
    WINBIO_BIR_PURPOSE      Purpose,
    WINBIO_BIR_DATA_FLAGS   Flags,
    PWINBIO_REJECT_DETAIL   RejectDetail);

HRESULT APIENTRY T1SensorControlUnit(
    PWINBIO_PIPELINE    Pipeline,
    ULONG               ControlCode,
    PUCHAR              SendBuffer,
    SIZE_T              SendBufferSize,
    PUCHAR              ReceiveBuffer,
    SIZE_T              ReceiveBufferSize,
    PSIZE_T             ReceiveDataSize,
    PULONG              OperationStatus);

HRESULT APIENTRY T1SensorControlUnitPrivileged(
    PWINBIO_PIPELINE    Pipeline,
    ULONG               ControlCode,
    PUCHAR              SendBuffer,
    SIZE_T              SendBufferSize,
    PUCHAR              ReceiveBuffer,
    SIZE_T              ReceiveBufferSize,
    PSIZE_T             ReceiveDataSize,
    PULONG              OperationStatus);

/* --------------------------------------------------------------------------
 * 2. WBDI Engine Adapter Functions (Implemented in engine_adapter.c)
 * -------------------------------------------------------------------------- */

HRESULT APIENTRY T1EngineAttach(
    PWINBIO_PIPELINE Pipeline);

HRESULT APIENTRY T1EngineDetach(
    PWINBIO_PIPELINE Pipeline);

HRESULT APIENTRY T1EngineClearContext(
    PWINBIO_PIPELINE Pipeline);

HRESULT APIENTRY T1EngineQueryPreferredFormat(
    PWINBIO_PIPELINE            Pipeline,
    PWINBIO_REGISTERED_FORMAT   StandardFormat,
    PWINBIO_UUID                VendorFormat);

HRESULT APIENTRY T1EngineQueryIndexVectorSize(
    PWINBIO_PIPELINE    Pipeline,
    PSIZE_T             IndexElementCount);

HRESULT APIENTRY T1EngineQueryHashAlgorithms(
    PWINBIO_PIPELINE    Pipeline,
    PSIZE_T             AlgorithmCount,
    PSIZE_T             AlgorithmBufferSize,
    PUCHAR             *AlgorithmBuffer);

HRESULT APIENTRY T1EngineSetHashAlgorithm(
    PWINBIO_PIPELINE    Pipeline,
    SIZE_T              AlgorithmBufferSize,
    PUCHAR              AlgorithmBuffer);

HRESULT APIENTRY T1EngineQuerySampleHint(
    PWINBIO_PIPELINE    Pipeline,
    PSIZE_T             SampleHint);

HRESULT APIENTRY T1EngineAcceptSampleData(
    PWINBIO_PIPELINE        Pipeline,
    PWINBIO_BIR             Sample,
    SIZE_T                  SampleSize,
    WINBIO_BIR_PURPOSE      Purpose,
    PWINBIO_REJECT_DETAIL   RejectDetail);

HRESULT APIENTRY T1EngineExportEngineData(
    PWINBIO_PIPELINE        Pipeline,
    WINBIO_BIR_DATA_FLAGS   Flags,
    PWINBIO_BIR            *SampleBuffer,
    PSIZE_T                 SampleSize);

HRESULT APIENTRY T1EngineVerifyFeatureSet(
    PWINBIO_PIPELINE            Pipeline,
    PWINBIO_IDENTITY            Identity,
    WINBIO_BIOMETRIC_SUBTYPE    SubFactor,
    PBOOLEAN                    Match,
    PUCHAR                     *PayloadBlob,
    PSIZE_T                     PayloadBlobSize,
    PUCHAR                     *HashValue,
    PSIZE_T                     HashSize,
    PWINBIO_REJECT_DETAIL       RejectDetail);

HRESULT APIENTRY T1EngineIdentifyFeatureSet(
    PWINBIO_PIPELINE            Pipeline,
    PWINBIO_IDENTITY            Identity,
    PWINBIO_BIOMETRIC_SUBTYPE    SubFactor,
    PUCHAR                     *PayloadBlob,
    PSIZE_T                     PayloadBlobSize,
    PUCHAR                     *HashValue,
    PSIZE_T                     HashSize,
    PWINBIO_REJECT_DETAIL       RejectDetail);

HRESULT APIENTRY T1EngineCreateEnrollment(
    PWINBIO_PIPELINE Pipeline);

HRESULT APIENTRY T1EngineUpdateEnrollment(
    PWINBIO_PIPELINE        Pipeline,
    PWINBIO_REJECT_DETAIL   RejectDetail);

HRESULT APIENTRY T1EngineGetEnrollmentStatus(
    PWINBIO_PIPELINE        Pipeline,
    PWINBIO_REJECT_DETAIL   RejectDetail);

HRESULT APIENTRY T1EngineGetEnrollmentHash(
    PWINBIO_PIPELINE    Pipeline,
    PUCHAR             *HashValue,
    PSIZE_T             HashSize);

HRESULT APIENTRY T1EngineCheckForDuplicate(
    PWINBIO_PIPELINE            Pipeline,
    PWINBIO_IDENTITY            Identity,
    PWINBIO_BIOMETRIC_SUBTYPE    SubFactor,
    PBOOLEAN                    Duplicate);

HRESULT APIENTRY T1EngineCommitEnrollment(
    PWINBIO_PIPELINE            Pipeline,
    PWINBIO_IDENTITY            Identity,
    WINBIO_BIOMETRIC_SUBTYPE    SubFactor,
    PUCHAR                      PayloadBlob,
    SIZE_T                      PayloadBlobSize);

HRESULT APIENTRY T1EngineDiscardEnrollment(
    PWINBIO_PIPELINE Pipeline);

HRESULT APIENTRY T1EngineControlUnit(
    PWINBIO_PIPELINE    Pipeline,
    ULONG               ControlCode,
    PUCHAR              SendBuffer,
    SIZE_T              SendBufferSize,
    PUCHAR              ReceiveBuffer,
    SIZE_T              ReceiveBufferSize,
    PSIZE_T             ReceiveDataSize,
    PULONG              OperationStatus);

HRESULT APIENTRY T1EngineControlUnitPrivileged(
    PWINBIO_PIPELINE    Pipeline,
    ULONG               ControlCode,
    PUCHAR              SendBuffer,
    SIZE_T              SendBufferSize,
    PUCHAR              ReceiveBuffer,
    SIZE_T              ReceiveBufferSize,
    PSIZE_T             ReceiveDataSize,
    PULONG              OperationStatus);

/* --------------------------------------------------------------------------
 * 3. WBDI Storage Adapter Functions (Implemented in storage_adapter.c)
 * -------------------------------------------------------------------------- */

HRESULT APIENTRY T1StorageAttach(
    PWINBIO_PIPELINE Pipeline);

HRESULT APIENTRY T1StorageDetach(
    PWINBIO_PIPELINE Pipeline);

HRESULT APIENTRY T1StorageClearContext(
    PWINBIO_PIPELINE Pipeline);

HRESULT APIENTRY T1StorageCreateDatabase(
    PWINBIO_PIPELINE        Pipeline,
    PWINBIO_UUID            DatabaseId,
    WINBIO_BIOMETRIC_TYPE   Factor,
    PWINBIO_UUID            Format,
    LPCWSTR                 FilePath,
    LPCWSTR                 ConnectString,
    SIZE_T                  IndexElementCount,
    SIZE_T                  InitialSize);

HRESULT APIENTRY T1StorageEraseDatabase(
    PWINBIO_PIPELINE    Pipeline,
    PWINBIO_UUID        DatabaseId,
    LPCWSTR             FilePath,
    LPCWSTR             ConnectString);

HRESULT APIENTRY T1StorageOpenDatabase(
    PWINBIO_PIPELINE    Pipeline,
    PWINBIO_UUID        DatabaseId,
    LPCWSTR             FilePath,
    LPCWSTR             ConnectString);

HRESULT APIENTRY T1StorageCloseDatabase(
    PWINBIO_PIPELINE Pipeline);

HRESULT APIENTRY T1StorageGetDataFormat(
    PWINBIO_PIPELINE    Pipeline,
    PWINBIO_UUID        Format,
    PWINBIO_VERSION     Version);

HRESULT APIENTRY T1StorageGetDatabaseSize(
    PWINBIO_PIPELINE    Pipeline,
    PSIZE_T             AvailableRecordCount,
    PSIZE_T             TotalRecordCount);

HRESULT APIENTRY T1StorageAddRecord(
    PWINBIO_PIPELINE        Pipeline,
    PWINBIO_STORAGE_RECORD  RecordContents);

HRESULT APIENTRY T1StorageDeleteRecord(
    PWINBIO_PIPELINE            Pipeline,
    PWINBIO_IDENTITY            Identity,
    WINBIO_BIOMETRIC_SUBTYPE    SubFactor);

HRESULT APIENTRY T1StorageQueryBySubject(
    PWINBIO_PIPELINE            Pipeline,
    PWINBIO_IDENTITY            Identity,
    WINBIO_BIOMETRIC_SUBTYPE    SubFactor);

HRESULT APIENTRY T1StorageQueryByContent(
    PWINBIO_PIPELINE            Pipeline,
    WINBIO_BIOMETRIC_SUBTYPE    SubFactor,
    ULONG                       IndexVector[],
    SIZE_T                      IndexElementCount);

HRESULT APIENTRY T1StorageGetRecordCount(
    PWINBIO_PIPELINE    Pipeline,
    PSIZE_T             RecordCount);

HRESULT APIENTRY T1StorageFirstRecord(
    PWINBIO_PIPELINE Pipeline);

HRESULT APIENTRY T1StorageNextRecord(
    PWINBIO_PIPELINE Pipeline);

HRESULT APIENTRY T1StorageGetCurrentRecord(
    PWINBIO_PIPELINE        Pipeline,
    PWINBIO_STORAGE_RECORD  RecordContents);

HRESULT APIENTRY T1StorageControlUnit(
    PWINBIO_PIPELINE    Pipeline,
    ULONG               ControlCode,
    PUCHAR              SendBuffer,
    SIZE_T              SendBufferSize,
    PUCHAR              ReceiveBuffer,
    SIZE_T              ReceiveBufferSize,
    PSIZE_T             ReceiveDataSize,
    PULONG              OperationStatus);

HRESULT APIENTRY T1StorageControlUnitPrivileged(
    PWINBIO_PIPELINE    Pipeline,
    ULONG               ControlCode,
    PUCHAR              SendBuffer,
    SIZE_T              SendBufferSize,
    PUCHAR              ReceiveBuffer,
    SIZE_T              ReceiveBufferSize,
    PSIZE_T             ReceiveDataSize,
    PULONG              OperationStatus);

/* --------------------------------------------------------------------------
 * Standard WBDI DLL Export Entry Points (Resolved by WbioSrvc via GetProcAddress)
 * -------------------------------------------------------------------------- */

HRESULT APIENTRY WbioQuerySensorInterface(
    PWINBIO_SENSOR_INTERFACE *SensorInterface);

HRESULT APIENTRY WbioQueryEngineInterface(
    PWINBIO_ENGINE_INTERFACE *EngineInterface);

HRESULT APIENTRY WbioQueryStorageInterface(
    PWINBIO_STORAGE_INTERFACE *StorageInterface);

#endif /* T1_WBDI_ADAPTER_H */