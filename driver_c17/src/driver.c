/*
 * Touch ID Enabler for Windows Boot Camp (t1-touchid-bootcamp-bridge)
 * Phase 4: WBDI Driver Lifecycle, Context & Telemetry Core (driver_c17/src/driver.c)
 *
 * Compiler Standard : ISO/IEC 9899:2017 (/std:c17 /W4 /WX)
 * Target Platform   : Windows 10/11 x64 (WbioSrvc / WBDI User-Mode Driver DLL)
 *
 * Responsibilities:
 *   1. Loader-lock-safe global initialization and shutdown (T1DriverInitialize/Shutdown).
 *   2. Allocation, magic-signature validation, and zeroized teardown of per-pipeline
 *      T1_PIPELINE_CONTEXT instances shared across Sensor, Engine, and Storage adapters.
 *   3. Thread-safe Interlocked telemetry counters and T1BI status -> WinBio HRESULT mapping.
 */

#include "wbdi_adapter.h"
#include "pipe_transport.h"

#include <bcrypt.h>
#include <stdio.h>
#include <string.h>

/* Reference label matching core_rust/src/crypto.rs and sim_python/sensor_server.py */
static const uint8_t kEnrolledFinger1Label[] = "A1707-T1-MESA-ENROLLED-RIGHT-INDEX-FINGER-V1";

/* Global driver singleton state */
static volatile LONG    g_driver_initialized = 0;
static HINSTANCE        g_module_instance    = NULL;
static T1_DRIVER_STATS  g_driver_stats;
static wchar_t          g_configured_pipe_name[T1_MAX_PIPE_NAME_CHARS];
static uint32_t         g_configured_sim_mode = T1_SIM_MODE_MATCH;

/* --------------------------------------------------------------------------
 * Internal Helper: Compute SHA-256 Digest via Windows CNG (bcrypt.dll)
 * -------------------------------------------------------------------------- */
static HRESULT ComputeSha256DigestCng(
    const uint8_t *data,
    size_t         data_len,
    uint8_t        out_digest[T1_CRYPTO_BYTES])
{
    if (data == NULL || out_digest == NULL) {
        return E_POINTER;
    }

    BCRYPT_ALG_HANDLE  hAlg       = NULL;
    BCRYPT_HASH_HANDLE hHash      = NULL;
    PUCHAR             pHashObj   = NULL;
    DWORD              cbHashObj  = 0u;
    DWORD              cbData     = 0u;
    HRESULT            hr         = E_FAIL;

    NTSTATUS status = BCryptOpenAlgorithmProvider(
        &hAlg,
        BCRYPT_SHA256_ALGORITHM,
        NULL,
        0u);
    if (status < 0) {
        hr = HRESULT_FROM_NT(status);
        goto cleanup;
    }

    status = BCryptGetProperty(
        hAlg,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&cbHashObj,
        sizeof(cbHashObj),
        &cbData,
        0u);
    if (status < 0 || cbHashObj == 0u) {
        hr = (status < 0) ? HRESULT_FROM_NT(status) : E_UNEXPECTED;
        goto cleanup;
    }

    pHashObj = (PUCHAR)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (SIZE_T)cbHashObj);
    if (pHashObj == NULL) {
        hr = E_OUTOFMEMORY;
        goto cleanup;
    }

    status = BCryptCreateHash(
        hAlg,
        &hHash,
        pHashObj,
        cbHashObj,
        NULL,
        0u,
        0u);
    if (status < 0) {
        hr = HRESULT_FROM_NT(status);
        goto cleanup;
    }

    status = BCryptHashData(
        hHash,
        (PUCHAR)data,
        (ULONG)data_len,
        0u);
    if (status < 0) {
        hr = HRESULT_FROM_NT(status);
        goto cleanup;
    }

    status = BCryptFinishHash(
        hHash,
        out_digest,
        (ULONG)T1_CRYPTO_BYTES,
        0u);
    if (status < 0) {
        hr = HRESULT_FROM_NT(status);
        goto cleanup;
    }

    hr = S_OK;

cleanup:
    if (hHash != NULL) {
        (VOID)BCryptDestroyHash(hHash);
    }
    if (pHashObj != NULL) {
        (VOID)t1_scrub_buffer(pHashObj, (size_t)cbHashObj);
        (VOID)HeapFree(GetProcessHeap(), 0u, pHashObj);
    }
    if (hAlg != NULL) {
        (VOID)BCryptCloseAlgorithmProvider(hAlg, 0u);
    }

    return hr;
}

/* --------------------------------------------------------------------------
 * Internal Helper: Load Optional Process Environment Overrides (Loader-Safe)
 * -------------------------------------------------------------------------- */
static VOID LoadEnvironmentOverrides(VOID)
{
    /* Default pipe path */
    (VOID)wcsncpy_s(
        g_configured_pipe_name,
        T1_MAX_PIPE_NAME_CHARS,
        T1_DRIVER_DEFAULT_PIPE_W,
        _TRUNCATE);

    wchar_t envPipe[T1_MAX_PIPE_NAME_CHARS];
    DWORD pipeChars = GetEnvironmentVariableW(
        L"T1_BRIDGE_PIPE_NAME",
        envPipe,
        T1_MAX_PIPE_NAME_CHARS);
    if (pipeChars > 0u && pipeChars < T1_MAX_PIPE_NAME_CHARS) {
        (VOID)wcsncpy_s(
            g_configured_pipe_name,
            T1_MAX_PIPE_NAME_CHARS,
            envPipe,
            _TRUNCATE);
    }

    /* Default capture simulation mode */
    g_configured_sim_mode = T1_SIM_MODE_MATCH;

    wchar_t envMode[32];
    DWORD modeChars = GetEnvironmentVariableW(
        L"T1_BRIDGE_SIM_MODE",
        envMode,
        (DWORD)(sizeof(envMode) / sizeof(envMode[0])));
    if (modeChars > 0u && modeChars < (DWORD)(sizeof(envMode) / sizeof(envMode[0]))) {
        if (_wcsicmp(envMode, L"match") == 0) {
            g_configured_sim_mode = T1_SIM_MODE_MATCH;
        } else if (_wcsicmp(envMode, L"no_match") == 0) {
            g_configured_sim_mode = T1_SIM_MODE_NO_MATCH;
        } else if (_wcsicmp(envMode, L"poor_quality") == 0) {
            g_configured_sim_mode = T1_SIM_MODE_POOR_QUALITY;
        } else if (_wcsicmp(envMode, L"timeout") == 0) {
            g_configured_sim_mode = T1_SIM_MODE_TIMEOUT;
        } else if (_wcsicmp(envMode, L"default") == 0) {
            g_configured_sim_mode = T1_SIM_MODE_DEFAULT;
        }
    }
}

/* --------------------------------------------------------------------------
 * Driver Lifecycle & Configuration API
 * -------------------------------------------------------------------------- */

HRESULT T1DriverInitialize(HINSTANCE hInstance)
{
    if (hInstance == NULL) {
        return E_INVALIDARG;
    }

    /* Verify linked Rust staticlib ABI compatibility before accepting requests */
    if (t1_core_abi_version() != T1_CORE_ABI_VERSION) {
        return HRESULT_FROM_WIN32(ERROR_REVISION_MISMATCH);
    }

    if (InterlockedCompareExchange(&g_driver_initialized, 1, 0) != 0) {
        /* Already initialized; idempotent success */
        return S_OK;
    }

    g_module_instance = hInstance;
    memset(&g_driver_stats, 0, sizeof(g_driver_stats));
    g_driver_stats.last_hresult = S_OK;

    LoadEnvironmentOverrides();
    return S_OK;
}

VOID T1DriverShutdown(VOID)
{
    if (InterlockedCompareExchange(&g_driver_initialized, 0, 1) != 1) {
        return;
    }

    g_module_instance = NULL;
    (VOID)t1_scrub_buffer((uint8_t *)&g_driver_stats, sizeof(g_driver_stats));
}

BOOL T1DriverIsInitialized(VOID)
{
    return (InterlockedCompareExchange(&g_driver_initialized, 1, 1) == 1) ? TRUE : FALSE;
}

HINSTANCE T1DriverGetModuleInstance(VOID)
{
    return g_module_instance;
}

VOID T1DriverGetDefaultConfig(T1_DRIVER_CONFIG *pOutConfig)
{
    if (pOutConfig == NULL) {
        return;
    }

    memset(pOutConfig, 0, sizeof(*pOutConfig));
    pOutConfig->struct_size             = (uint32_t)sizeof(T1_DRIVER_CONFIG);
    pOutConfig->connect_timeout_ms      = T1_DEFAULT_CONNECT_TIMEOUT_MS;
    pOutConfig->io_timeout_ms           = T1_DEFAULT_IO_TIMEOUT_MS;
    pOutConfig->default_sim_mode        = g_configured_sim_mode;
    pOutConfig->pipe_name               = (g_configured_pipe_name[0] != L'\0')
                                              ? g_configured_pipe_name
                                              : T1_DRIVER_DEFAULT_PIPE_W;
    pOutConfig->enforce_enrolled_digest = 1u;
    pOutConfig->reserved                = 0u;
}

/* --------------------------------------------------------------------------
 * Per-Pipeline Context Lifecycle & Validation
 * -------------------------------------------------------------------------- */

HRESULT T1DriverCreatePipelineContext(T1_PIPELINE_CONTEXT **ppContext)
{
    if (ppContext == NULL) {
        return E_POINTER;
    }
    *ppContext = NULL;

    T1_PIPELINE_CONTEXT *pCtx = (T1_PIPELINE_CONTEXT *)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        sizeof(T1_PIPELINE_CONTEXT));
    if (pCtx == NULL) {
        return E_OUTOFMEMORY;
    }

    T1_DRIVER_CONFIG cfg;
    T1DriverGetDefaultConfig(&cfg);

    pCtx->magic                = T1_PIPELINE_CONTEXT_MAGIC;
    pCtx->struct_size          = (uint32_t)sizeof(T1_PIPELINE_CONTEXT);
    pCtx->seq_counter          = 0;
    pCtx->sensor_state         = T1_SENSOR_STATE_READY;
    pCtx->default_sim_mode     = cfg.default_sim_mode;
    pCtx->has_valid_capture    = 0u;
    pCtx->last_capture_seq_id  = 0u;
    pCtx->enrolled_slot_active = 0u;
    pCtx->enrolled_finger_id   = 0u;
    pCtx->reserved             = 0u;
    memset(pCtx->enrolled_digest, 0, sizeof(pCtx->enrolled_digest));

    pCtx->capture_overlapped.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (pCtx->capture_overlapped.hEvent == NULL) {
        HRESULT hrEvent = HRESULT_FROM_WIN32(GetLastError());
        T1DriverDestroyPipelineContext(pCtx);
        return hrEvent;
    }

    HRESULT hr = T1PipeTransportCreate(
        cfg.pipe_name,
        cfg.connect_timeout_ms,
        cfg.io_timeout_ms,
        &pCtx->transport);
    if (FAILED(hr)) {
        T1DriverDestroyPipelineContext(pCtx);
        return hr;
    }

    *ppContext = pCtx;
    return S_OK;
}

VOID T1DriverDestroyPipelineContext(T1_PIPELINE_CONTEXT *pContext)
{
    if (pContext == NULL) {
        return;
    }

    T1DriverClearCaptureState(pContext);

    if (pContext->capture_overlapped.hEvent != NULL) {
        (VOID)CloseHandle(pContext->capture_overlapped.hEvent);
        pContext->capture_overlapped.hEvent = NULL;
    }

    if (pContext->transport != NULL) {
        T1PipeTransportDestroy(pContext->transport);
        pContext->transport = NULL;
    }

    (VOID)t1_scrub_buffer((uint8_t *)pContext, sizeof(*pContext));
    (VOID)HeapFree(GetProcessHeap(), 0u, pContext);
}

BOOL T1DriverValidatePipelineContext(const T1_PIPELINE_CONTEXT *pContext)
{
    if (pContext == NULL) {
        return FALSE;
    }
    if (pContext->magic != T1_PIPELINE_CONTEXT_MAGIC) {
        return FALSE;
    }
    if (pContext->struct_size != (uint32_t)sizeof(T1_PIPELINE_CONTEXT)) {
        return FALSE;
    }
    if (pContext->transport == NULL) {
        return FALSE;
    }
    return TRUE;
}

HRESULT T1AdapterGetContext(
    PWINBIO_PIPELINE       Pipeline,
    T1_PIPELINE_CONTEXT  **ppOutContext)
{
    if (Pipeline == NULL || ppOutContext == NULL) {
        return E_POINTER;
    }
    *ppOutContext = NULL;

    const T1_PIPELINE_CONTEXT *candidate =
        (const T1_PIPELINE_CONTEXT *)Pipeline->SensorContext;
    if (T1DriverValidatePipelineContext(candidate)) {
        *ppOutContext = (T1_PIPELINE_CONTEXT *)candidate;
        return S_OK;
    }

    candidate = (const T1_PIPELINE_CONTEXT *)Pipeline->EngineContext;
    if (T1DriverValidatePipelineContext(candidate)) {
        *ppOutContext = (T1_PIPELINE_CONTEXT *)candidate;
        return S_OK;
    }

    candidate = (const T1_PIPELINE_CONTEXT *)Pipeline->StorageContext;
    if (T1DriverValidatePipelineContext(candidate)) {
        *ppOutContext = (T1_PIPELINE_CONTEXT *)candidate;
        return S_OK;
    }

    return WINBIO_E_INVALID_DEVICE_STATE;
}

uint32_t T1DriverNextSequenceId(T1_PIPELINE_CONTEXT *pContext)
{
    if (pContext == NULL) {
        return 0u;
    }

    LONG next = InterlockedIncrement(&pContext->seq_counter);
    if (next == 0) {
        next = InterlockedIncrement(&pContext->seq_counter);
    }
    return (uint32_t)next;
}

VOID T1DriverClearCaptureState(T1_PIPELINE_CONTEXT *pContext)
{
    if (pContext == NULL) {
        return;
    }

    pContext->has_valid_capture   = 0u;
    pContext->last_capture_seq_id = 0u;
    (VOID)t1_scrub_capture_response(&pContext->last_capture);
}

/* --------------------------------------------------------------------------
 * Atomic Telemetry Counters
 * -------------------------------------------------------------------------- */

VOID T1DriverRecordRequest(VOID)
{
    (VOID)InterlockedIncrement64(&g_driver_stats.total_requests);
}

VOID T1DriverRecordCaptureOutcome(HRESULT hrResult, BOOL matched)
{
    (VOID)InterlockedIncrement64(&g_driver_stats.total_captures);
    if (SUCCEEDED(hrResult) && matched) {
        (VOID)InterlockedIncrement64(&g_driver_stats.successful_matches);
    } else {
        (VOID)InterlockedIncrement64(&g_driver_stats.rejected_captures);
    }
    (VOID)InterlockedExchange(&g_driver_stats.last_hresult, (LONG)hrResult);
}

VOID T1DriverRecordProtocolError(HRESULT hrError)
{
    (VOID)InterlockedIncrement64(&g_driver_stats.protocol_errors);
    (VOID)InterlockedExchange(&g_driver_stats.last_hresult, (LONG)hrError);
}

VOID T1DriverGetStatsSnapshot(T1_DRIVER_STATS *pOutStats)
{
    if (pOutStats == NULL) {
        return;
    }

    memset(pOutStats, 0, sizeof(*pOutStats));
    pOutStats->total_requests     = InterlockedCompareExchange64(&g_driver_stats.total_requests, 0, 0);
    pOutStats->total_captures     = InterlockedCompareExchange64(&g_driver_stats.total_captures, 0, 0);
    pOutStats->successful_matches = InterlockedCompareExchange64(&g_driver_stats.successful_matches, 0, 0);
    pOutStats->rejected_captures  = InterlockedCompareExchange64(&g_driver_stats.rejected_captures, 0, 0);
    pOutStats->protocol_errors    = InterlockedCompareExchange64(&g_driver_stats.protocol_errors, 0, 0);
    pOutStats->last_hresult       = InterlockedCompareExchange(&g_driver_stats.last_hresult, 0, 0);
    pOutStats->reserved           = 0u;
}

/* --------------------------------------------------------------------------
 * Protocol / Sensor Status -> Windows Biometric Framework HRESULT Mapping
 * -------------------------------------------------------------------------- */

HRESULT T1MapBridgeStatusToHresult(uint32_t bridgeStatus)
{
    switch (bridgeStatus) {
    case T1_STATUS_SUCCESS:
        return S_OK;
    case T1_STATUS_BAD_MATCH:
        return WINBIO_E_NO_MATCH;
    case T1_STATUS_POOR_QUALITY:
        return WINBIO_E_BAD_CAPTURE;
    case T1_STATUS_TIMEOUT:
        return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
    case T1_STATUS_CANCELED:
        return WINBIO_E_CANCELED;
    case T1_STATUS_INVALID_FRAME:
        return WINBIO_E_BAD_CAPTURE;
    case T1_STATUS_CRC_MISMATCH:
        return HRESULT_FROM_WIN32(ERROR_CRC);
    case T1_STATUS_UNSUPPORTED_CMD:
        return WINBIO_E_INVALID_CONTROL_CODE;
    case T1_STATUS_AUTH_FAILED:
        return WINBIO_E_DATA_PROTECTION_FAILURE;
    case T1_STATUS_NULL_POINTER:
        return E_POINTER;
    case T1_STATUS_BUFFER_TOO_SMALL:
        return HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);
    default:
        return E_FAIL;
    }
}
VOID T1DriverTrace(const char *tag, HRESULT hr)
{
    char logPath[MAX_PATH];
    DWORD dirLen = GetTempPathA((DWORD)(sizeof(logPath) - 32u), logPath);
    if (dirLen == 0u || dirLen >= (DWORD)(sizeof(logPath) - 32u)) {
        return;
    }
    memcpy(logPath + dirLen, "t1_wbdi_trace.log", 18u);

    FILE *fp = NULL;
    if (fopen_s(&fp, logPath, "a") == 0 && fp != NULL) {
        SYSTEMTIME st;
        GetLocalTime(&st);
        (VOID)fprintf(
            fp,
            "%02u:%02u:%02u.%03u | %-32s | hr=0x%08lX\n",
            (unsigned)st.wHour,
            (unsigned)st.wMinute,
            (unsigned)st.wSecond,
            (unsigned)st.wMilliseconds,
            (tag != NULL) ? tag : "?",
            (unsigned long)hr);
        (VOID)fclose(fp);
    }
}