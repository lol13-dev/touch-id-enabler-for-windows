/*
 * Touch ID Enabler for Windows Boot Camp (t1-touchid-bootcamp-bridge)
 * Phase 7 / v0.9.4: WBDI Storage Adapter Implementation (driver_c17/src/storage_adapter.c)
 *
 * Compiler Standard : ISO/IEC 9899:2017 (/std:c17 /W4 /WX)
 * Target Platform   : Windows 10/11 x64 (WbioSrvc / WBDI User-Mode Driver DLL)
 *
 * Responsibilities:
 *   1. Implements WINBIO_STORAGE_INTERFACE v1 and exports WbioQueryStorageInterface.
 *   2. Persists up to T1_STORAGE_MAX_RECORDS (20) biometric records across multiple
 *      Windows accounts (WINBIO_ID_TYPE_SID) and finger SubFactors to the WinBioDatabase
 *      .DAT file using atomic write-flush-rename semantics, protected by an SRWLOCK.
 *   3. Isolates Windows Hello NGC PayloadBlobs per Windows SID while propagating an
 *      account's NGC PayloadBlob across multiple fingers enrolled by that same user.
 *   4. Zeroizes all template digests, SIDs, and payload blobs via Rust
 *      `t1_scrub_buffer` on database erase, record deletion, or teardown.
 */

#include "wbdi_adapter.h"
#include "pipe_transport.h"

#include <string.h>

/* Vendor-specific WBDI Storage Adapter GUID: {8A71B203-05AC-8600-A170-705431424903} */
static const GUID kT1StorageAdapterId = {
    0x8A71B203u,
    0x05ACu,
    0x8600u,
    { 0xA1u, 0x70u, 0x70u, 0x54u, 0x31u, 0x42u, 0x49u, 0x03u }
};

/* Storage Database Format GUID: {A17070DB-05AC-8600-9111-543142490001} */
static const WINBIO_UUID kT1StorageFormatGuid = {
    0xA17070DBu,
    0x05ACu,
    0x8600u,
    { 0x91u, 0x11u, 0x54u, 0x31u, 0x42u, 0x49u, 0x00u, 0x01u }
};

/* On-disk .DAT binary file header (64 bytes) */
#define T1_STORAGE_DAT_MAGIC_BYTES 8u
#define T1_STORAGE_DAT_VERSION     1u

typedef struct T1_STORAGE_DAT_HEADER {
    uint8_t     magic[T1_STORAGE_DAT_MAGIC_BYTES];
    uint32_t    version;
    uint32_t    record_count;
    WINBIO_UUID database_id;
    uint8_t     reserved[32];
} T1_STORAGE_DAT_HEADER;

_Static_assert(sizeof(T1_STORAGE_DAT_HEADER) == 64u, "T1_STORAGE_DAT_HEADER must be 64 bytes");

/* Thread-safe virtual + disk-backed storage state */
typedef struct T1_VIRTUAL_STORAGE_STATE {
    BOOL                   db_open;
    WINBIO_UUID            database_id;
    WCHAR                  db_file_path[MAX_PATH];
    T1_STORAGE_SLOT_RECORD slots[T1_STORAGE_MAX_RECORDS];
    size_t                 result_set_indices[T1_STORAGE_MAX_RECORDS];
    size_t                 result_set_count;
    size_t                 cursor_pos;
    BOOL                   cursor_valid;
} T1_VIRTUAL_STORAGE_STATE;

static SRWLOCK                  g_storage_lock = SRWLOCK_INIT;
static T1_VIRTUAL_STORAGE_STATE g_storage_state;

/* --------------------------------------------------------------------------
 * Internal Helpers: Scrubbing, Cursor, Disk Persistence & Slot Sync
 * -------------------------------------------------------------------------- */

static BOOL PathTargetsWinBioDatabase(LPCWSTR path)
{
    if (path == NULL || path[0] == L'\0') {
        return FALSE;
    }
    static const WCHAR kNeedle[] = L"winbiodatabase";
    const size_t needleLen = (sizeof(kNeedle) / sizeof(kNeedle[0])) - 1u;
    for (const WCHAR *p = path; *p != L'\0'; ++p) {
        size_t j = 0u;
        while (j < needleLen && p[j] != L'\0') {
            WCHAR c = p[j];
            if (c >= L'A' && c <= L'Z') {
                c = (WCHAR)(c + (L'a' - L'A'));
            }
            if (c != kNeedle[j]) {
                break;
            }
            ++j;
        }
        if (j == needleLen) {
            return TRUE;
        }
    }
    return FALSE;
}

static VOID NotifyBridgeClearIdentities(T1_PIPELINE_CONTEXT *pCtx)
{
    if (pCtx == NULL || pCtx->transport == NULL) {
        return;
    }
    T1AckResponse ack;
    memset(&ack, 0, sizeof(ack));
    uint32_t seqId = T1DriverNextSequenceId(pCtx);
    HRESULT clearHr = T1PipeTransportClearIdentitiesOutOfBand(pCtx->transport, seqId, &ack);
    T1DriverTrace("StorageClearT1Identities", clearHr);
}

static VOID ClearResultSetCursorLocked(VOID)
{
    memset(g_storage_state.result_set_indices, 0, sizeof(g_storage_state.result_set_indices));
    g_storage_state.result_set_count = 0u;
    g_storage_state.cursor_pos       = 0u;
    g_storage_state.cursor_valid     = FALSE;
}

static VOID ScrubSlotRecordLocked(T1_STORAGE_SLOT_RECORD *pSlot)
{
    if (pSlot == NULL) {
        return;
    }
    (VOID)t1_scrub_buffer((uint8_t *)pSlot, sizeof(*pSlot));
}

static VOID SetCachedFilePathLocked(LPCWSTR filePath)
{
    if (filePath == NULL || filePath[0] == L'\0') {
        return;
    }

    size_t len = wcsnlen(filePath, MAX_PATH);
    if (len > 0u && len < MAX_PATH) {
        memcpy(g_storage_state.db_file_path, filePath, (len + 1u) * sizeof(WCHAR));
    }
}

static VOID SyncContextFromSlotLocked(T1_PIPELINE_CONTEXT *pCtx)
{
    if (pCtx == NULL) {
        return;
    }

    for (size_t i = 0u; i < T1_STORAGE_MAX_RECORDS; ++i) {
        const T1_STORAGE_SLOT_RECORD *pSlot = &g_storage_state.slots[i];
        if (pSlot->in_use != 0u) {
            memcpy(pCtx->enrolled_digest, pSlot->template_digest, T1_CRYPTO_BYTES);
            pCtx->enrolled_slot_active = 1u;
            pCtx->enrolled_finger_id   = (pSlot->finger_id != 0u) ? pSlot->finger_id : (uint32_t)(i + 1u);
            return;
        }
    }

    pCtx->enrolled_slot_active = 0u;
    pCtx->enrolled_finger_id   = 0u;
    (VOID)t1_scrub_buffer(pCtx->enrolled_digest, sizeof(pCtx->enrolled_digest));
}

static HRESULT PersistDatabaseLocked(LPCWSTR overridePath)
{
    LPCWSTR targetPath = (overridePath != NULL && overridePath[0] != L'\0')
                             ? overridePath
                             : g_storage_state.db_file_path;
    if (targetPath == NULL || targetPath[0] == L'\0') {
        return S_OK;
    }

    size_t pathLen = wcsnlen(targetPath, MAX_PATH - 5u);
    if (pathLen == 0u || pathLen >= (MAX_PATH - 5u)) {
        return E_INVALIDARG;
    }

    WCHAR tmpPath[MAX_PATH];
    memcpy(tmpPath, targetPath, pathLen * sizeof(WCHAR));
    tmpPath[pathLen + 0u] = L'.';
    tmpPath[pathLen + 1u] = L't';
    tmpPath[pathLen + 2u] = L'm';
    tmpPath[pathLen + 3u] = L'p';
    tmpPath[pathLen + 4u] = L'\0';

    HANDLE hFile = CreateFileW(
        tmpPath,
        GENERIC_WRITE,
        0u,
        NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        return HRESULT_FROM_WIN32(GetLastError());
    }

    uint32_t activeCount = 0u;
    for (size_t i = 0u; i < T1_STORAGE_MAX_RECORDS; ++i) {
        if (g_storage_state.slots[i].in_use != 0u) {
            ++activeCount;
        }
    }

    T1_STORAGE_DAT_HEADER hdr;
    memset(&hdr, 0, sizeof(hdr));
    memcpy(hdr.magic, "T1WBDI01", T1_STORAGE_DAT_MAGIC_BYTES);
    hdr.version      = T1_STORAGE_DAT_VERSION;
    hdr.record_count = activeCount;
    memcpy(&hdr.database_id, &g_storage_state.database_id, sizeof(WINBIO_UUID));

    DWORD bytesWritten = 0u;
    if (!WriteFile(hFile, &hdr, (DWORD)sizeof(hdr), &bytesWritten, NULL) ||
        bytesWritten != (DWORD)sizeof(hdr)) {
        DWORD err = GetLastError();
        CloseHandle(hFile);
        DeleteFileW(tmpPath);
        return HRESULT_FROM_WIN32(err);
    }

    for (size_t i = 0u; i < T1_STORAGE_MAX_RECORDS; ++i) {
        if (g_storage_state.slots[i].in_use != 0u) {
            bytesWritten = 0u;
            if (!WriteFile(
                    hFile,
                    &g_storage_state.slots[i],
                    (DWORD)sizeof(T1_STORAGE_SLOT_RECORD),
                    &bytesWritten,
                    NULL) ||
                bytesWritten != (DWORD)sizeof(T1_STORAGE_SLOT_RECORD)) {
                DWORD err = GetLastError();
                CloseHandle(hFile);
                DeleteFileW(tmpPath);
                return HRESULT_FROM_WIN32(err);
            }
        }
    }

    (VOID)FlushFileBuffers(hFile);
    CloseHandle(hFile);

    if (!MoveFileExW(
            tmpPath,
            targetPath,
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DWORD err = GetLastError();
        DeleteFileW(tmpPath);
        return HRESULT_FROM_WIN32(err);
    }

    return S_OK;
}

static HRESULT LoadDatabaseFromFileLocked(LPCWSTR filePath)
{
    if (filePath == NULL || filePath[0] == L'\0') {
        return S_OK;
    }

    HANDLE hFile = CreateFileW(
        filePath,
        GENERIC_READ,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
            return WINBIO_E_DATABASE_CANT_FIND;
        }
        return HRESULT_FROM_WIN32(err);
    }

    T1_STORAGE_DAT_HEADER hdr;
    memset(&hdr, 0, sizeof(hdr));
    DWORD bytesRead = 0u;
    if (!ReadFile(hFile, &hdr, (DWORD)sizeof(hdr), &bytesRead, NULL) ||
        bytesRead != (DWORD)sizeof(hdr)) {
        CloseHandle(hFile);
        return WINBIO_E_DATABASE_CORRUPTED;
    }

    if (memcmp(hdr.magic, "T1WBDI01", T1_STORAGE_DAT_MAGIC_BYTES) != 0 ||
        hdr.version != T1_STORAGE_DAT_VERSION ||
        hdr.record_count > T1_STORAGE_MAX_RECORDS) {
        CloseHandle(hFile);
        return WINBIO_E_DATABASE_CORRUPTED;
    }

    for (size_t i = 0u; i < T1_STORAGE_MAX_RECORDS; ++i) {
        ScrubSlotRecordLocked(&g_storage_state.slots[i]);
    }

    for (uint32_t r = 0u; r < hdr.record_count; ++r) {
        T1_STORAGE_SLOT_RECORD loaded;
        memset(&loaded, 0, sizeof(loaded));
        bytesRead = 0u;
        if (!ReadFile(
                hFile,
                &loaded,
                (DWORD)sizeof(T1_STORAGE_SLOT_RECORD),
                &bytesRead,
                NULL) ||
            bytesRead != (DWORD)sizeof(T1_STORAGE_SLOT_RECORD)) {
            (VOID)t1_scrub_buffer((uint8_t *)&loaded, sizeof(loaded));
            CloseHandle(hFile);
            return WINBIO_E_DATABASE_CORRUPTED;
        }

        if (loaded.in_use != 1u ||
            loaded.payload_blob_size > T1_STORAGE_MAX_PAYLOAD_BYTES) {
            (VOID)t1_scrub_buffer((uint8_t *)&loaded, sizeof(loaded));
            CloseHandle(hFile);
            return WINBIO_E_DATABASE_CORRUPTED;
        }

        if (loaded.finger_id == 0u) {
            loaded.finger_id = 1u;
        }

        memcpy(&g_storage_state.slots[r], &loaded, sizeof(T1_STORAGE_SLOT_RECORD));
        (VOID)t1_scrub_buffer((uint8_t *)&loaded, sizeof(loaded));
    }

    CloseHandle(hFile);
    return S_OK;
}

static BOOL IdentitiesMatch(
    const WINBIO_IDENTITY *a,
    const WINBIO_IDENTITY *b)
{
    if (a == NULL || b == NULL) {
        return FALSE;
    }

    if (a->Type == WINBIO_ID_TYPE_WILDCARD || b->Type == WINBIO_ID_TYPE_WILDCARD) {
        return TRUE;
    }

    if (a->Type != b->Type) {
        return FALSE;
    }

    switch (a->Type) {
    case WINBIO_ID_TYPE_NULL:
        return TRUE;

    case WINBIO_ID_TYPE_GUID:
        return (memcmp(&a->Value.TemplateGuid, &b->Value.TemplateGuid, sizeof(GUID)) == 0)
                   ? TRUE
                   : FALSE;

    case WINBIO_ID_TYPE_SID:
        if (a->Value.AccountSid.Size != b->Value.AccountSid.Size ||
            a->Value.AccountSid.Size > sizeof(a->Value.AccountSid.Data)) {
            return FALSE;
        }
        return (memcmp(
                    a->Value.AccountSid.Data,
                    b->Value.AccountSid.Data,
                    (size_t)a->Value.AccountSid.Size) == 0)
                   ? TRUE
                   : FALSE;

    default:
        return FALSE;
    }
}

static BOOL SubFactorsMatch(
    WINBIO_BIOMETRIC_SUBTYPE filterSubFactor,
    WINBIO_BIOMETRIC_SUBTYPE recordSubFactor)
{
    if (filterSubFactor == WINBIO_SUBTYPE_ANY ||
        filterSubFactor == WINBIO_SUBTYPE_NO_INFORMATION) {
        return TRUE;
    }
    return (filterSubFactor == recordSubFactor) ? TRUE : FALSE;
}

/* --------------------------------------------------------------------------
 * WBDI Storage Adapter Methods
 * -------------------------------------------------------------------------- */

HRESULT APIENTRY T1StorageAttach(PWINBIO_PIPELINE Pipeline)
{
    if (Pipeline == NULL) {
        return E_POINTER;
    }

    if (T1DriverValidatePipelineContext((const T1_PIPELINE_CONTEXT *)Pipeline->StorageContext)) {
        AcquireSRWLockExclusive(&g_storage_lock);
        SyncContextFromSlotLocked((T1_PIPELINE_CONTEXT *)Pipeline->StorageContext);
        ReleaseSRWLockExclusive(&g_storage_lock);
        return S_OK;
    }

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    if (SUCCEEDED(T1AdapterGetContext(Pipeline, &pCtx)) && pCtx != NULL) {
        Pipeline->StorageContext = (PWINIBIO_STORAGE_CONTEXT)pCtx;
        AcquireSRWLockExclusive(&g_storage_lock);
        SyncContextFromSlotLocked(pCtx);
        ReleaseSRWLockExclusive(&g_storage_lock);
        return S_OK;
    }

    HRESULT hr = T1DriverCreatePipelineContext(&pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    Pipeline->StorageContext = (PWINIBIO_STORAGE_CONTEXT)pCtx;
    AcquireSRWLockExclusive(&g_storage_lock);
    SyncContextFromSlotLocked(pCtx);
    ReleaseSRWLockExclusive(&g_storage_lock);
    return S_OK;
}

HRESULT APIENTRY T1StorageDetach(PWINBIO_PIPELINE Pipeline)
{
    if (Pipeline == NULL) {
        return E_POINTER;
    }

    T1_PIPELINE_CONTEXT *pCtx = (T1_PIPELINE_CONTEXT *)Pipeline->StorageContext;
    Pipeline->StorageContext = NULL;

    AcquireSRWLockExclusive(&g_storage_lock);
    ClearResultSetCursorLocked();
    for (size_t i = 0u; i < T1_STORAGE_MAX_RECORDS; ++i) {
        ScrubSlotRecordLocked(&g_storage_state.slots[i]);
    }
    g_storage_state.db_open = FALSE;
    ReleaseSRWLockExclusive(&g_storage_lock);

    if (T1DriverValidatePipelineContext(pCtx) &&
        Pipeline->SensorContext != (PWINIBIO_SENSOR_CONTEXT)pCtx &&
        Pipeline->EngineContext != (PWINIBIO_ENGINE_CONTEXT)pCtx) {
        T1DriverDestroyPipelineContext(pCtx);
    }

    return S_OK;
}

HRESULT APIENTRY T1StorageClearContext(PWINBIO_PIPELINE Pipeline)
{
    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    AcquireSRWLockExclusive(&g_storage_lock);
    ClearResultSetCursorLocked();
    ReleaseSRWLockExclusive(&g_storage_lock);
    return S_OK;
}

HRESULT APIENTRY T1StorageCreateDatabase(
    PWINBIO_PIPELINE      Pipeline,
    PWINBIO_UUID          DatabaseId,
    WINBIO_BIOMETRIC_TYPE Factor,
    PWINBIO_UUID          Format,
    LPCWSTR               FilePath,
    LPCWSTR               ConnectString,
    SIZE_T                IndexElementCount,
    SIZE_T                InitialSize)
{
    (VOID)ConnectString;
    (VOID)InitialSize;

    if (DatabaseId == NULL || Format == NULL) {
        return E_POINTER;
    }
    if (Factor != WINBIO_TYPE_FINGERPRINT || IndexElementCount == 0u) {
        return E_INVALIDARG;
    }

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    AcquireSRWLockExclusive(&g_storage_lock);
    ClearResultSetCursorLocked();
    for (size_t i = 0u; i < T1_STORAGE_MAX_RECORDS; ++i) {
        ScrubSlotRecordLocked(&g_storage_state.slots[i]);
    }

    memcpy(&g_storage_state.database_id, DatabaseId, sizeof(WINBIO_UUID));
    SetCachedFilePathLocked(FilePath);
    g_storage_state.db_open = TRUE;

    pCtx->enrolled_slot_active = 0u;
    pCtx->enrolled_finger_id   = 0u;
    (VOID)t1_scrub_buffer(pCtx->enrolled_digest, sizeof(pCtx->enrolled_digest));

    hr = PersistDatabaseLocked(FilePath);
    ReleaseSRWLockExclusive(&g_storage_lock);
    T1DriverTrace("StorageCreateDatabase", hr);
    return hr;
}

HRESULT APIENTRY T1StorageEraseDatabase(
    PWINBIO_PIPELINE Pipeline,
    PWINBIO_UUID     DatabaseId,
    LPCWSTR          FilePath,
    LPCWSTR          ConnectString)
{
    (VOID)DatabaseId;
    (VOID)ConnectString;

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    AcquireSRWLockExclusive(&g_storage_lock);
    ClearResultSetCursorLocked();
    for (size_t i = 0u; i < T1_STORAGE_MAX_RECORDS; ++i) {
        ScrubSlotRecordLocked(&g_storage_state.slots[i]);
    }

    pCtx->enrolled_slot_active = 0u;
    pCtx->enrolled_finger_id   = 0u;
    (VOID)t1_scrub_buffer(pCtx->enrolled_digest, sizeof(pCtx->enrolled_digest));

    if (FilePath != NULL && FilePath[0] != L'\0') {
        SetCachedFilePathLocked(FilePath);
    }
    BOOL shouldClearT1 = PathTargetsWinBioDatabase(g_storage_state.db_file_path);
    hr = PersistDatabaseLocked(FilePath);
    ReleaseSRWLockExclusive(&g_storage_lock);
    if (SUCCEEDED(hr) && shouldClearT1) {
        NotifyBridgeClearIdentities(pCtx);
    }
    T1DriverTrace("StorageEraseDatabase", hr);
    return hr;
}

HRESULT APIENTRY T1StorageOpenDatabase(
    PWINBIO_PIPELINE Pipeline,
    PWINBIO_UUID     DatabaseId,
    LPCWSTR          FilePath,
    LPCWSTR          ConnectString)
{
    (VOID)ConnectString;

    if (DatabaseId == NULL) {
        return E_POINTER;
    }

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    AcquireSRWLockExclusive(&g_storage_lock);
    SetCachedFilePathLocked(FilePath);
    hr = LoadDatabaseFromFileLocked(FilePath);
    if (FAILED(hr)) {
        ReleaseSRWLockExclusive(&g_storage_lock);
        T1DriverTrace("StorageOpenDatabase", hr);
        return hr;
    }

    memcpy(&g_storage_state.database_id, DatabaseId, sizeof(WINBIO_UUID));
    g_storage_state.db_open = TRUE;
    ClearResultSetCursorLocked();
    SyncContextFromSlotLocked(pCtx);
    ReleaseSRWLockExclusive(&g_storage_lock);

    T1DriverTrace("StorageOpenDatabase", S_OK);
    return S_OK;
}

HRESULT APIENTRY T1StorageCloseDatabase(PWINBIO_PIPELINE Pipeline)
{
    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    AcquireSRWLockExclusive(&g_storage_lock);
    ClearResultSetCursorLocked();
    g_storage_state.db_open = FALSE;
    ReleaseSRWLockExclusive(&g_storage_lock);
    return S_OK;
}

HRESULT APIENTRY T1StorageGetDataFormat(
    PWINBIO_PIPELINE Pipeline,
    PWINBIO_UUID     Format,
    PWINBIO_VERSION  Version)
{
    if (Format == NULL || Version == NULL) {
        return E_POINTER;
    }

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    memcpy(Format, &kT1StorageFormatGuid, sizeof(WINBIO_UUID));
    Version->MajorVersion = T1_DRIVER_VERSION_MAJOR;
    Version->MinorVersion = T1_DRIVER_VERSION_MINOR;
    return S_OK;
}

HRESULT APIENTRY T1StorageGetDatabaseSize(
    PWINBIO_PIPELINE Pipeline,
    PSIZE_T          AvailableRecordCount,
    PSIZE_T          TotalRecordCount)
{
    if (AvailableRecordCount == NULL || TotalRecordCount == NULL) {
        return E_POINTER;
    }

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    AcquireSRWLockShared(&g_storage_lock);
    size_t used = 0u;
    for (size_t i = 0u; i < T1_STORAGE_MAX_RECORDS; ++i) {
        if (g_storage_state.slots[i].in_use != 0u) {
            ++used;
        }
    }
    ReleaseSRWLockShared(&g_storage_lock);

    *TotalRecordCount     = T1_STORAGE_MAX_RECORDS;
    *AvailableRecordCount = (T1_STORAGE_MAX_RECORDS >= used)
                                ? (T1_STORAGE_MAX_RECORDS - used)
                                : 0u;
    return S_OK;
}

HRESULT APIENTRY T1StorageAddRecord(
    PWINBIO_PIPELINE       Pipeline,
    PWINBIO_STORAGE_RECORD RecordContents)
{
    if (RecordContents == NULL) {
        return E_POINTER;
    }
    if (RecordContents->Identity == NULL) {
        return E_INVALIDARG;
    }
    if (RecordContents->PayloadBlobSize > 0u && RecordContents->PayloadBlob == NULL) {
        return E_INVALIDARG;
    }
    if (RecordContents->PayloadBlobSize > T1_STORAGE_MAX_PAYLOAD_BYTES) {
        return E_INVALIDARG;
    }

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    if (RecordContents->TemplateBlob != NULL &&
        RecordContents->TemplateBlobSize < T1_CRYPTO_BYTES) {
        return E_INVALIDARG;
    }

    WINBIO_BIOMETRIC_SUBTYPE targetSubFactor =
        (RecordContents->SubFactor != WINBIO_SUBTYPE_NO_INFORMATION)
            ? RecordContents->SubFactor
            : WINBIO_ANSI_381_POS_RH_INDEX_FINGER;

    uint8_t newDigest[T1_CRYPTO_BYTES];
    uint8_t newFingerId = 0u;
    memset(newDigest, 0, sizeof(newDigest));

    if (RecordContents->TemplateBlob != NULL &&
        RecordContents->TemplateBlobSize >= sizeof(T1_WBDI_BIR_CONTAINER)) {
        const T1_WBDI_BIR_CONTAINER *pBir =
            (const T1_WBDI_BIR_CONTAINER *)RecordContents->TemplateBlob;
        memcpy(newDigest, pBir->vendor_capture.template_digest, T1_CRYPTO_BYTES);
        newFingerId = (uint8_t)pBir->vendor_capture.finger_id;
    } else if (RecordContents->TemplateBlob != NULL &&
               RecordContents->TemplateBlobSize >= T1_CRYPTO_BYTES) {
        memcpy(newDigest, RecordContents->TemplateBlob, T1_CRYPTO_BYTES);
    } else {
        memcpy(newDigest, pCtx->enrolled_digest, T1_CRYPTO_BYTES);
    }

    if (newFingerId == 0u) {
        newFingerId = (uint8_t)((pCtx->enrolled_finger_id != 0u) ? pCtx->enrolled_finger_id : 1u);
    }

    AcquireSRWLockExclusive(&g_storage_lock);

    /*
     * Slot selection:
     *   1. Reuse existing slot with matching (Identity, SubFactor).
     *   2. Else reuse existing slot with identical template_digest.
     *   3. Else allocate first free slot in 0..T1_STORAGE_MAX_RECORDS-1.
     */
    size_t targetIdx = T1_STORAGE_MAX_RECORDS;
    for (size_t i = 0u; i < T1_STORAGE_MAX_RECORDS; ++i) {
        const T1_STORAGE_SLOT_RECORD *pCand = &g_storage_state.slots[i];
        if (pCand->in_use != 0u &&
            IdentitiesMatch(RecordContents->Identity, &pCand->identity) &&
            pCand->sub_factor == targetSubFactor) {
            targetIdx = i;
            break;
        }
    }
    if (targetIdx == T1_STORAGE_MAX_RECORDS) {
        for (size_t i = 0u; i < T1_STORAGE_MAX_RECORDS; ++i) {
            const T1_STORAGE_SLOT_RECORD *pCand = &g_storage_state.slots[i];
            if (pCand->in_use != 0u &&
                memcmp(pCand->template_digest, newDigest, T1_CRYPTO_BYTES) == 0) {
                targetIdx = i;
                break;
            }
        }
    }
    if (targetIdx == T1_STORAGE_MAX_RECORDS) {
        for (size_t i = 0u; i < T1_STORAGE_MAX_RECORDS; ++i) {
            if (g_storage_state.slots[i].in_use == 0u) {
                targetIdx = i;
                break;
            }
        }
    }

    if (targetIdx >= T1_STORAGE_MAX_RECORDS) {
        ReleaseSRWLockExclusive(&g_storage_lock);
        (VOID)t1_scrub_buffer(newDigest, sizeof(newDigest));
        T1DriverTrace("StorageAddRecordFull", WINBIO_E_DATABASE_FULL);
        return WINBIO_E_DATABASE_FULL;
    }

    T1_STORAGE_SLOT_RECORD *pSlot = &g_storage_state.slots[targetIdx];

    /*
     * Preserve or inherit an existing NGC PayloadBlob belonging to the same Windows
     * account (Identity SID) when Windows enrolls a secondary finger with PayloadBlob == NULL.
     */
    PUCHAR   pSavedPayload   = NULL;
    uint32_t savedPayloadLen = 0u;

    if (RecordContents->PayloadBlob == NULL || RecordContents->PayloadBlobSize == 0u) {
        const T1_STORAGE_SLOT_RECORD *pPayloadDonor = NULL;
        if (pSlot->in_use != 0u &&
            pSlot->payload_blob_size > 0u &&
            pSlot->payload_blob_size <= T1_STORAGE_MAX_PAYLOAD_BYTES &&
            IdentitiesMatch(RecordContents->Identity, &pSlot->identity)) {
            pPayloadDonor = pSlot;
        } else {
            for (size_t i = 0u; i < T1_STORAGE_MAX_RECORDS; ++i) {
                const T1_STORAGE_SLOT_RECORD *pOther = &g_storage_state.slots[i];
                if (pOther->in_use != 0u &&
                    pOther->payload_blob_size > 0u &&
                    pOther->payload_blob_size <= T1_STORAGE_MAX_PAYLOAD_BYTES &&
                    IdentitiesMatch(RecordContents->Identity, &pOther->identity)) {
                    pPayloadDonor = pOther;
                    break;
                }
            }
        }

        if (pPayloadDonor != NULL) {
            pSavedPayload = (PUCHAR)HeapAlloc(
                GetProcessHeap(),
                HEAP_ZERO_MEMORY,
                (SIZE_T)pPayloadDonor->payload_blob_size);
            if (pSavedPayload != NULL) {
                savedPayloadLen = pPayloadDonor->payload_blob_size;
                memcpy(pSavedPayload, pPayloadDonor->payload_blob, (size_t)savedPayloadLen);
            }
        }
    }

    ScrubSlotRecordLocked(pSlot);

    pSlot->in_use     = 1u;
    pSlot->sub_factor = targetSubFactor;
    pSlot->finger_id  = newFingerId;
    memcpy(&pSlot->identity, RecordContents->Identity, sizeof(WINBIO_IDENTITY));
    memcpy(pSlot->template_digest, newDigest, T1_CRYPTO_BYTES);

    if (RecordContents->PayloadBlob != NULL && RecordContents->PayloadBlobSize > 0u) {
        pSlot->payload_blob_size = (uint32_t)RecordContents->PayloadBlobSize;
        memcpy(pSlot->payload_blob, RecordContents->PayloadBlob, RecordContents->PayloadBlobSize);

        /* Propagate this account's NGC PayloadBlob to any sibling slots of the same SID */
        for (size_t i = 0u; i < T1_STORAGE_MAX_RECORDS; ++i) {
            T1_STORAGE_SLOT_RECORD *pSibling = &g_storage_state.slots[i];
            if (i != targetIdx &&
                pSibling->in_use != 0u &&
                pSibling->payload_blob_size == 0u &&
                IdentitiesMatch(RecordContents->Identity, &pSibling->identity)) {
                pSibling->payload_blob_size = (uint32_t)RecordContents->PayloadBlobSize;
                memcpy(pSibling->payload_blob, RecordContents->PayloadBlob, RecordContents->PayloadBlobSize);
            }
        }
    } else if (pSavedPayload != NULL && savedPayloadLen > 0u) {
        pSlot->payload_blob_size = savedPayloadLen;
        memcpy(pSlot->payload_blob, pSavedPayload, (size_t)savedPayloadLen);
    } else {
        pSlot->payload_blob_size = 0u;
    }

    if (pSavedPayload != NULL) {
        (VOID)t1_scrub_buffer(pSavedPayload, (size_t)savedPayloadLen);
        HeapFree(GetProcessHeap(), 0u, pSavedPayload);
    }
    (VOID)t1_scrub_buffer(newDigest, sizeof(newDigest));

    SyncContextFromSlotLocked(pCtx);
    hr = PersistDatabaseLocked(NULL);
    ReleaseSRWLockExclusive(&g_storage_lock);

    T1DriverTrace("StorageAddRecord", hr);
    return hr;
}

HRESULT APIENTRY T1StorageDeleteRecord(
    PWINBIO_PIPELINE         Pipeline,
    PWINBIO_IDENTITY         Identity,
    WINBIO_BIOMETRIC_SUBTYPE SubFactor)
{
    if (Identity == NULL) {
        return E_POINTER;
    }

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    AcquireSRWLockExclusive(&g_storage_lock);

    size_t deleted = 0u;
    for (size_t i = 0u; i < T1_STORAGE_MAX_RECORDS; ++i) {
        T1_STORAGE_SLOT_RECORD *pSlot = &g_storage_state.slots[i];
        if (pSlot->in_use != 0u &&
            IdentitiesMatch(Identity, &pSlot->identity) &&
            SubFactorsMatch(SubFactor, pSlot->sub_factor)) {
            ScrubSlotRecordLocked(pSlot);
            ++deleted;
        }
    }

    if (deleted == 0u) {
        ReleaseSRWLockExclusive(&g_storage_lock);
        return WINBIO_E_NO_MATCH;
    }

    ClearResultSetCursorLocked();
    SyncContextFromSlotLocked(pCtx);

    size_t remaining = 0u;
    for (size_t i = 0u; i < T1_STORAGE_MAX_RECORDS; ++i) {
        if (g_storage_state.slots[i].in_use != 0u) {
            ++remaining;
        }
    }
    BOOL shouldClearT1 = (remaining == 0u) && PathTargetsWinBioDatabase(g_storage_state.db_file_path);

    hr = PersistDatabaseLocked(NULL);
    ReleaseSRWLockExclusive(&g_storage_lock);
    if (SUCCEEDED(hr) && shouldClearT1) {
        NotifyBridgeClearIdentities(pCtx);
    }
    T1DriverTrace("StorageDeleteRecord", hr);
    return hr;
}

HRESULT APIENTRY T1StorageQueryBySubject(
    PWINBIO_PIPELINE         Pipeline,
    PWINBIO_IDENTITY         Identity,
    WINBIO_BIOMETRIC_SUBTYPE SubFactor)
{
    if (Identity == NULL) {
        return E_POINTER;
    }

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    AcquireSRWLockExclusive(&g_storage_lock);
    SyncContextFromSlotLocked(pCtx);
    ClearResultSetCursorLocked();

    for (size_t i = 0u; i < T1_STORAGE_MAX_RECORDS; ++i) {
        const T1_STORAGE_SLOT_RECORD *pSlot = &g_storage_state.slots[i];
        if (pSlot->in_use != 0u &&
            IdentitiesMatch(Identity, &pSlot->identity) &&
            SubFactorsMatch(SubFactor, pSlot->sub_factor)) {
            g_storage_state.result_set_indices[g_storage_state.result_set_count++] = i;
        }
    }

    if (g_storage_state.result_set_count == 0u) {
        ReleaseSRWLockExclusive(&g_storage_lock);
        T1DriverTrace("StorageQueryEmpty", WINBIO_E_DATABASE_NO_RESULTS);
        return WINBIO_E_DATABASE_NO_RESULTS;
    }

    g_storage_state.cursor_pos   = 0u;
    g_storage_state.cursor_valid = TRUE;
    ReleaseSRWLockExclusive(&g_storage_lock);
    return S_OK;
}

HRESULT APIENTRY T1StorageQueryByContent(
    PWINBIO_PIPELINE         Pipeline,
    WINBIO_BIOMETRIC_SUBTYPE SubFactor,
    ULONG                    IndexVector[],
    SIZE_T                   IndexElementCount)
{
    (VOID)IndexVector;
    (VOID)IndexElementCount;

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    AcquireSRWLockExclusive(&g_storage_lock);
    SyncContextFromSlotLocked(pCtx);
    ClearResultSetCursorLocked();

    for (size_t i = 0u; i < T1_STORAGE_MAX_RECORDS; ++i) {
        const T1_STORAGE_SLOT_RECORD *pSlot = &g_storage_state.slots[i];
        if (pSlot->in_use != 0u && SubFactorsMatch(SubFactor, pSlot->sub_factor)) {
            g_storage_state.result_set_indices[g_storage_state.result_set_count++] = i;
        }
    }

    if (g_storage_state.result_set_count == 0u) {
        ReleaseSRWLockExclusive(&g_storage_lock);
        T1DriverTrace("StorageQueryEmpty", WINBIO_E_DATABASE_NO_RESULTS);
        return WINBIO_E_DATABASE_NO_RESULTS;
    }

    g_storage_state.cursor_pos   = 0u;
    g_storage_state.cursor_valid = TRUE;
    ReleaseSRWLockExclusive(&g_storage_lock);
    return S_OK;
}

HRESULT APIENTRY T1StorageGetRecordCount(
    PWINBIO_PIPELINE Pipeline,
    PSIZE_T          RecordCount)
{
    if (RecordCount == NULL) {
        return E_POINTER;
    }

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    AcquireSRWLockShared(&g_storage_lock);
    *RecordCount = g_storage_state.result_set_count;
    ReleaseSRWLockShared(&g_storage_lock);
    return S_OK;
}

HRESULT APIENTRY T1StorageFirstRecord(PWINBIO_PIPELINE Pipeline)
{
    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    AcquireSRWLockExclusive(&g_storage_lock);
    if (g_storage_state.result_set_count == 0u) {
        g_storage_state.cursor_valid = FALSE;
        ReleaseSRWLockExclusive(&g_storage_lock);
        return WINBIO_E_DATABASE_NO_RESULTS;
    }

    g_storage_state.cursor_pos   = 0u;
    g_storage_state.cursor_valid = TRUE;
    ReleaseSRWLockExclusive(&g_storage_lock);
    return S_OK;
}

HRESULT APIENTRY T1StorageNextRecord(PWINBIO_PIPELINE Pipeline)
{
    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    AcquireSRWLockExclusive(&g_storage_lock);
    if (!g_storage_state.cursor_valid ||
        (g_storage_state.cursor_pos + 1u) >= g_storage_state.result_set_count) {
        g_storage_state.cursor_valid = FALSE;
        ReleaseSRWLockExclusive(&g_storage_lock);
        return WINBIO_E_DATABASE_NO_MORE_RECORDS;
    }

    g_storage_state.cursor_pos += 1u;
    ReleaseSRWLockExclusive(&g_storage_lock);
    return S_OK;
}

HRESULT APIENTRY T1StorageGetCurrentRecord(
    PWINBIO_PIPELINE       Pipeline,
    PWINBIO_STORAGE_RECORD RecordContents)
{
    if (RecordContents == NULL) {
        return E_POINTER;
    }

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    AcquireSRWLockShared(&g_storage_lock);
    if (!g_storage_state.cursor_valid ||
        g_storage_state.cursor_pos >= g_storage_state.result_set_count) {
        ReleaseSRWLockShared(&g_storage_lock);
        return WINBIO_E_DATABASE_NO_MORE_RECORDS;
    }

    size_t slotIdx = g_storage_state.result_set_indices[g_storage_state.cursor_pos];
    if (slotIdx >= T1_STORAGE_MAX_RECORDS || g_storage_state.slots[slotIdx].in_use == 0u) {
        ReleaseSRWLockShared(&g_storage_lock);
        return WINBIO_E_DATABASE_NO_MORE_RECORDS;
    }

    T1_STORAGE_SLOT_RECORD *pSlot = &g_storage_state.slots[slotIdx];

    RecordContents->Identity          = &pSlot->identity;
    RecordContents->SubFactor         = pSlot->sub_factor;
    RecordContents->IndexVector       = NULL;
    RecordContents->IndexElementCount = 0u;
    RecordContents->TemplateBlob      = pSlot->template_digest;
    RecordContents->TemplateBlobSize  = T1_CRYPTO_BYTES;
    RecordContents->PayloadBlob       = (pSlot->payload_blob_size > 0u) ? pSlot->payload_blob : NULL;
    RecordContents->PayloadBlobSize   = (SIZE_T)pSlot->payload_blob_size;
    ReleaseSRWLockShared(&g_storage_lock);
    return S_OK;
}

HRESULT APIENTRY T1StorageControlUnit(
    PWINBIO_PIPELINE Pipeline,
    ULONG            ControlCode,
    PUCHAR           SendBuffer,
    SIZE_T           SendBufferSize,
    PUCHAR           ReceiveBuffer,
    SIZE_T           ReceiveBufferSize,
    PSIZE_T          ReceiveDataSize,
    PULONG           OperationStatus)
{
    return T1SensorControlUnit(
        Pipeline,
        ControlCode,
        SendBuffer,
        SendBufferSize,
        ReceiveBuffer,
        ReceiveBufferSize,
        ReceiveDataSize,
        OperationStatus);
}

HRESULT APIENTRY T1StorageControlUnitPrivileged(
    PWINBIO_PIPELINE Pipeline,
    ULONG            ControlCode,
    PUCHAR           SendBuffer,
    SIZE_T           SendBufferSize,
    PUCHAR           ReceiveBuffer,
    SIZE_T           ReceiveBufferSize,
    PSIZE_T          ReceiveDataSize,
    PULONG           OperationStatus)
{
    return T1StorageControlUnit(
        Pipeline,
        ControlCode,
        SendBuffer,
        SendBufferSize,
        ReceiveBuffer,
        ReceiveBufferSize,
        ReceiveDataSize,
        OperationStatus);
}

/* --------------------------------------------------------------------------
 * WBDI Storage Interface Vtable & DLL Export Entry Point
 * -------------------------------------------------------------------------- */

static WINBIO_STORAGE_INTERFACE g_T1StorageInterface = {
    WINBIO_STORAGE_INTERFACE_VERSION_1,
    WINBIO_ADAPTER_TYPE_STORAGE,
    sizeof(WINBIO_STORAGE_INTERFACE),
    {
        0x8A71B203u,
        0x05ACu,
        0x8600u,
        { 0xA1u, 0x70u, 0x70u, 0x54u, 0x31u, 0x42u, 0x49u, 0x03u }
    },
    T1StorageAttach,
    T1StorageDetach,
    T1StorageClearContext,
    T1StorageCreateDatabase,
    T1StorageEraseDatabase,
    T1StorageOpenDatabase,
    T1StorageCloseDatabase,
    T1StorageGetDataFormat,
    T1StorageGetDatabaseSize,
    T1StorageAddRecord,
    T1StorageDeleteRecord,
    T1StorageQueryBySubject,
    T1StorageQueryByContent,
    T1StorageGetRecordCount,
    T1StorageFirstRecord,
    T1StorageNextRecord,
    T1StorageGetCurrentRecord,
    T1StorageControlUnit,
    T1StorageControlUnitPrivileged
};

HRESULT APIENTRY WbioQueryStorageInterface(PWINBIO_STORAGE_INTERFACE *StorageInterface)
{
    if (StorageInterface == NULL) {
        return E_POINTER;
    }

    (VOID)kT1StorageAdapterId;
    *StorageInterface = &g_T1StorageInterface;
    return S_OK;
}