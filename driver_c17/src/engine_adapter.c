/*
 * Touch ID Enabler for Windows Boot Camp (t1-touchid-bootcamp-bridge)
 * Phase 4 / v0.9.4: WBDI Engine Adapter Implementation (driver_c17/src/engine_adapter.c)
 *
 * Compiler Standard : ISO/IEC 9899:2017 (/std:c17 /W4 /WX)
 * Target Platform   : Windows 10/11 x64 (WbioSrvc / WBDI User-Mode Driver DLL)
 *
 * Responsibilities:
 *   1. Validates incoming WINBIO_BIR containers in AcceptSampleData and verifies
 *      the 32-byte HMAC-SHA256 assertion token via Rust FFI
 *      (`t1_verify_capture_assertion`).
 *   2. Executes constant-time 1:1 verification (`VerifyFeatureSet`) and 1:N
 *      identification (`IdentifyFeatureSet`) across all enrolled biometric records
 *      (up to 20 fingers across multiple Windows accounts), scrubbing single-use
 *      captures after evaluation.
 *   3. Implements the full WBF enrollment state machine (`CreateEnrollment`,
 *      `UpdateEnrollment`, `GetEnrollmentStatus`, `GetEnrollmentHash`,
 *      `CheckForDuplicate`, `CommitEnrollment`, `DiscardEnrollment`).
 */

#include "wbdi_adapter.h"
#include "pipe_transport.h"

#include <string.h>

/* Vendor-specific WBDI Engine Adapter GUID: {8A71B202-05AC-8600-A170-705431424902} */
static const GUID kT1EngineAdapterId = {
    0x8A71B202u,
    0x05ACu,
    0x8600u,
    { 0xA1u, 0x70u, 0x70u, 0x54u, 0x31u, 0x42u, 0x49u, 0x02u }
};

/* Default enrolled template GUID for Finger #1 (Right Index Finger) */
// static const GUID kT1DefaultTemplateGuid = {
//     0xA1707001u,
//     0x05ACu,
//     0x4B10u,
//     { 0x91u, 0x11u, 0x54u, 0x31u, 0x4Du, 0x45u, 0x53u, 0x41u }
// };

/* SHA-256 hash algorithm identifier reported to WbioSrvc */
static const WINBIO_UUID kT1Sha256AlgorithmId = {
    0x2B0962D4u,
    0x5B28u,
    0x4F3Au,
    { 0x89u, 0x41u, 0x12u, 0x78u, 0x65u, 0x54u, 0x31u, 0x01u }
};

/* Per-pipeline transient enrollment staging state */
typedef struct T1_ENROLLMENT_STATE {
    BOOL    in_progress;
    BOOL    has_staged_digest;
    uint8_t staged_finger_id;
    uint8_t staged_digest[T1_CRYPTO_BYTES];
} T1_ENROLLMENT_STATE;

static T1_ENROLLMENT_STATE g_enrollment_state = { FALSE, FALSE, 0u, { 0u } };

/* --------------------------------------------------------------------------
 * Internal Helpers: Constant-Time Comparison, Heap Allocation & Storage Match
 * -------------------------------------------------------------------------- */

static BOOL ConstantTimeEqual32(
    const uint8_t a[T1_CRYPTO_BYTES],
    const uint8_t b[T1_CRYPTO_BYTES])
{
    if (a == NULL || b == NULL) {
        return FALSE;
    }

    volatile uint8_t diff = 0u;
    for (size_t i = 0u; i < T1_CRYPTO_BYTES; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return (diff == 0u) ? TRUE : FALSE;
}

static HRESULT AllocateHeapDigestCopy(
    const uint8_t srcDigest[T1_CRYPTO_BYTES],
    PUCHAR       *ppOutHashValue,
    PSIZE_T       pOutHashSize)
{
    if (srcDigest == NULL || ppOutHashValue == NULL || pOutHashSize == NULL) {
        return E_POINTER;
    }

    *ppOutHashValue = NULL;
    *pOutHashSize   = 0u;

    PUCHAR pBuf = (PUCHAR)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, T1_CRYPTO_BYTES);
    if (pBuf == NULL) {
        return E_OUTOFMEMORY;
    }

    memcpy(pBuf, srcDigest, T1_CRYPTO_BYTES);
    *ppOutHashValue = pBuf;
    *pOutHashSize   = T1_CRYPTO_BYTES;
    return S_OK;
}

static HRESULT VerifyStagedCaptureIntegrity(T1_PIPELINE_CONTEXT *pCtx)
{
    if (pCtx == NULL) {
        return E_POINTER;
    }

    if (pCtx->has_valid_capture == 0u || pCtx->last_capture_seq_id == 0u) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }

    /*
     * An explicit non-match capture (T1_SIM_MODE_NO_MATCH) carries finger_id == 0
     * so VerifyFeatureSet / IdentifyFeatureSet can return Match = FALSE or
     * WINBIO_E_UNKNOWN_ID rather than a cryptographic tampering fault.
     */
    if (pCtx->last_capture.finger_id == 0u) {
        return S_OK;
    }

    uint32_t macRc = t1_verify_capture_assertion(
        pCtx->last_capture_seq_id,
        &pCtx->last_capture,
        false);
    if (macRc != T1_STATUS_SUCCESS) {
        HRESULT hr = T1MapBridgeStatusToHresult(macRc);
        T1DriverRecordProtocolError(hr);
        T1DriverClearCaptureState(pCtx);
        return WINBIO_E_DATA_PROTECTION_FAILURE;
    }

    return S_OK;
}

static HRESULT MatchCaptureAgainstStorage(
    PWINBIO_PIPELINE          Pipeline,
    const T1_PIPELINE_CONTEXT *pCtx,
    const WINBIO_IDENTITY    *pFilterIdentity,
    WINBIO_BIOMETRIC_SUBTYPE  filterSubFactor,
    PBOOLEAN                  pOutMatched,
    PWINBIO_IDENTITY          pOutIdentity,
    PWINBIO_BIOMETRIC_SUBTYPE pOutSubFactor,
    uint8_t                   outMatchedDigest[T1_CRYPTO_BYTES],
    PUCHAR                   *ppOutPayloadBlob,
    PSIZE_T                   pOutPayloadBlobSize)
{
    if (pOutMatched == NULL) {
        return E_POINTER;
    }

    *pOutMatched = FALSE;
    if (pOutIdentity != NULL) {
        memset(pOutIdentity, 0, sizeof(WINBIO_IDENTITY));
    }
    if (pOutSubFactor != NULL) {
        *pOutSubFactor = WINBIO_SUBTYPE_NO_INFORMATION;
    }
    if (outMatchedDigest != NULL) {
        memset(outMatchedDigest, 0, T1_CRYPTO_BYTES);
    }
    if (ppOutPayloadBlob != NULL) {
        *ppOutPayloadBlob = NULL;
    }
    if (pOutPayloadBlobSize != NULL) {
        *pOutPayloadBlobSize = 0u;
    }

    if (pCtx == NULL ||
        pCtx->last_capture.finger_id == 0u ||
        (pCtx->last_capture.flags & T1_FLAG_ENCLAVE_SIGNED) == 0u) {
        return S_OK;
    }

    if (Pipeline == NULL || Pipeline->StorageInterface == NULL) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }

    HRESULT hr = S_OK;
    if (pFilterIdentity != NULL) {
        if (Pipeline->StorageInterface->QueryBySubject == NULL) {
            return WINBIO_E_INVALID_DEVICE_STATE;
        }
        hr = Pipeline->StorageInterface->QueryBySubject(
            Pipeline,
            (PWINBIO_IDENTITY)pFilterIdentity,
            filterSubFactor);
    } else {
        if (Pipeline->StorageInterface->QueryByContent == NULL) {
            return WINBIO_E_INVALID_DEVICE_STATE;
        }
        hr = Pipeline->StorageInterface->QueryByContent(
            Pipeline,
            filterSubFactor,
            NULL,
            0u);
    }

    if (hr == WINBIO_E_DATABASE_NO_RESULTS || hr == WINBIO_E_NO_MATCH) {
        return S_OK;
    }
    if (FAILED(hr)) {
        return hr;
    }

    if (Pipeline->StorageInterface->FirstRecord == NULL ||
        Pipeline->StorageInterface->GetCurrentRecord == NULL) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }

    hr = Pipeline->StorageInterface->FirstRecord(Pipeline);
    if (hr == WINBIO_E_DATABASE_NO_RESULTS || hr == WINBIO_E_DATABASE_NO_MORE_RECORDS) {
        return S_OK;
    }
    if (FAILED(hr)) {
        return hr;
    }

    while (SUCCEEDED(hr)) {
        WINBIO_STORAGE_RECORD rec;
        memset(&rec, 0, sizeof(rec));
        hr = Pipeline->StorageInterface->GetCurrentRecord(Pipeline, &rec);
        if (FAILED(hr)) {
            if (hr == WINBIO_E_DATABASE_NO_MORE_RECORDS) {
                return S_OK;
            }
            return hr;
        }

        if (rec.Identity != NULL &&
            rec.TemplateBlob != NULL &&
            rec.TemplateBlobSize >= T1_CRYPTO_BYTES &&
            ConstantTimeEqual32(
                pCtx->last_capture.template_digest,
                (const uint8_t *)rec.TemplateBlob)) {
            *pOutMatched = TRUE;
            if (pOutIdentity != NULL) {
                memcpy(pOutIdentity, rec.Identity, sizeof(WINBIO_IDENTITY));
            }
            if (pOutSubFactor != NULL) {
                *pOutSubFactor = rec.SubFactor;
            }
            if (outMatchedDigest != NULL) {
                memcpy(outMatchedDigest, rec.TemplateBlob, T1_CRYPTO_BYTES);
            }
            if (ppOutPayloadBlob != NULL && pOutPayloadBlobSize != NULL) {
                if (rec.PayloadBlob != NULL && rec.PayloadBlobSize > 0u) {
                    PUCHAR pCopy = (PUCHAR)HeapAlloc(
                        GetProcessHeap(),
                        HEAP_ZERO_MEMORY,
                        rec.PayloadBlobSize);
                    if (pCopy == NULL) {
                        return E_OUTOFMEMORY;
                    }
                    memcpy(pCopy, rec.PayloadBlob, rec.PayloadBlobSize);
                    *ppOutPayloadBlob     = pCopy;
                    *pOutPayloadBlobSize = rec.PayloadBlobSize;
                }
            }
            return S_OK;
        }

        if (Pipeline->StorageInterface->NextRecord == NULL) {
            break;
        }
        hr = Pipeline->StorageInterface->NextRecord(Pipeline);
        if (hr == WINBIO_E_DATABASE_NO_MORE_RECORDS) {
            return S_OK;
        }
    }

    return FAILED(hr) ? hr : S_OK;
}

static VOID ClearEnrollmentStaging(VOID)
{
    g_enrollment_state.in_progress       = FALSE;
    g_enrollment_state.has_staged_digest = FALSE;
    g_enrollment_state.staged_finger_id  = 0u;
    (VOID)t1_scrub_buffer(
        g_enrollment_state.staged_digest,
        sizeof(g_enrollment_state.staged_digest));
}

/* --------------------------------------------------------------------------
 * WBDI Engine Adapter Methods
 * -------------------------------------------------------------------------- */

HRESULT APIENTRY T1EngineAttach(PWINBIO_PIPELINE Pipeline)
{
    if (Pipeline == NULL) {
        return E_POINTER;
    }

    if (T1DriverValidatePipelineContext((const T1_PIPELINE_CONTEXT *)Pipeline->EngineContext)) {
        return S_OK;
    }

    /* Share existing T1_PIPELINE_CONTEXT if Sensor or Storage attached first */
    T1_PIPELINE_CONTEXT *pCtx = NULL;
    if (SUCCEEDED(T1AdapterGetContext(Pipeline, &pCtx)) && pCtx != NULL) {
        Pipeline->EngineContext = (PWINIBIO_ENGINE_CONTEXT)pCtx;
        return S_OK;
    }

    HRESULT hr = T1DriverCreatePipelineContext(&pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    Pipeline->EngineContext = (PWINIBIO_ENGINE_CONTEXT)pCtx;
    return S_OK;
}

HRESULT APIENTRY T1EngineDetach(PWINBIO_PIPELINE Pipeline)
{
    if (Pipeline == NULL) {
        return E_POINTER;
    }

    T1_PIPELINE_CONTEXT *pCtx = (T1_PIPELINE_CONTEXT *)Pipeline->EngineContext;
    Pipeline->EngineContext = NULL;

    ClearEnrollmentStaging();

    if (T1DriverValidatePipelineContext(pCtx) &&
        Pipeline->SensorContext != (PWINIBIO_SENSOR_CONTEXT)pCtx &&
        Pipeline->StorageContext != (PWINIBIO_STORAGE_CONTEXT)pCtx) {
        T1DriverDestroyPipelineContext(pCtx);
    }

    return S_OK;
}

HRESULT APIENTRY T1EngineClearContext(PWINBIO_PIPELINE Pipeline)
{
    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    T1DriverClearCaptureState(pCtx);
    ClearEnrollmentStaging();
    T1DriverClearCaptureState(pCtx);
    return S_OK;
}

HRESULT APIENTRY T1EngineQueryPreferredFormat(
    PWINBIO_PIPELINE          Pipeline,
    PWINBIO_REGISTERED_FORMAT StandardFormat,
    PWINBIO_UUID              VendorFormat)
{
    if (StandardFormat == NULL || VendorFormat == NULL) {
        return E_POINTER;
    }

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    StandardFormat->Owner = T1_WBDI_FORMAT_OWNER;
    StandardFormat->Type  = T1_WBDI_FORMAT_TYPE;
    memset(VendorFormat, 0, sizeof(*VendorFormat));
    return S_OK;
}

HRESULT APIENTRY T1EngineQueryIndexVectorSize(
    PWINBIO_PIPELINE Pipeline,
    PSIZE_T          IndexElementCount)
{
    if (IndexElementCount == NULL) {
        return E_POINTER;
    }

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    *IndexElementCount = 1u;
    return S_OK;
}

HRESULT APIENTRY T1EngineQueryHashAlgorithms(
    PWINBIO_PIPELINE Pipeline,
    PSIZE_T          AlgorithmCount,
    PSIZE_T          AlgorithmBufferSize,
    PUCHAR          *AlgorithmBuffer)
{
    if (AlgorithmCount == NULL || AlgorithmBufferSize == NULL || AlgorithmBuffer == NULL) {
        return E_POINTER;
    }

    *AlgorithmCount      = 0u;
    *AlgorithmBufferSize = 0u;
    *AlgorithmBuffer     = NULL;

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    PUCHAR pBuf = (PUCHAR)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(WINBIO_UUID));
    if (pBuf == NULL) {
        return E_OUTOFMEMORY;
    }

    memcpy(pBuf, &kT1Sha256AlgorithmId, sizeof(WINBIO_UUID));
    *AlgorithmCount      = 1u;
    *AlgorithmBufferSize = sizeof(WINBIO_UUID);
    *AlgorithmBuffer     = pBuf;
    return S_OK;
}

HRESULT APIENTRY T1EngineSetHashAlgorithm(
    PWINBIO_PIPELINE Pipeline,
    SIZE_T           AlgorithmBufferSize,
    PUCHAR           AlgorithmBuffer)
{
    if (AlgorithmBuffer == NULL) {
        return E_POINTER;
    }
    if (AlgorithmBufferSize != sizeof(WINBIO_UUID)) {
        return E_INVALIDARG;
    }

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    if (memcmp(AlgorithmBuffer, &kT1Sha256AlgorithmId, sizeof(WINBIO_UUID)) != 0) {
        return E_INVALIDARG;
    }

    return S_OK;
}

HRESULT APIENTRY T1EngineQuerySampleHint(
    PWINBIO_PIPELINE Pipeline,
    PSIZE_T          SampleHint)
{
    if (SampleHint == NULL) {
        return E_POINTER;
    }

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    *SampleHint = 1u;
    return S_OK;
}

HRESULT APIENTRY T1EngineAcceptSampleData(
    PWINBIO_PIPELINE      Pipeline,
    PWINBIO_BIR           Sample,
    SIZE_T                SampleSize,
    WINBIO_BIR_PURPOSE    Purpose,
    PWINBIO_REJECT_DETAIL RejectDetail)
{
    if (Sample == NULL || RejectDetail == NULL) {
        return E_POINTER;
    }

    *RejectDetail = 0u;

    if (Purpose == WINBIO_NO_PURPOSE_AVAILABLE) {
        return E_INVALIDARG;
    }

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    if (SampleSize < sizeof(T1_WBDI_BIR_CONTAINER)) {
        *RejectDetail = WINBIO_FP_POOR_QUALITY;
        return WINBIO_E_BAD_CAPTURE;
    }

    if (Sample->VendorDataBlock.Size != sizeof(T1CaptureResponse) ||
        (SIZE_T)Sample->VendorDataBlock.Offset + sizeof(T1CaptureResponse) > SampleSize) {
        *RejectDetail = WINBIO_FP_POOR_QUALITY;
        return WINBIO_E_BAD_CAPTURE;
    }

    const T1CaptureResponse *pSampleCapture =
        (const T1CaptureResponse *)((const uint8_t *)Sample + Sample->VendorDataBlock.Offset);

    if (pCtx->has_valid_capture == 0u || pCtx->last_capture_seq_id == 0u) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }

    /* Ensure the BIR vendor payload matches the pipeline's bound capture digest & assertion */
    if (pSampleCapture->finger_id != pCtx->last_capture.finger_id ||
        !ConstantTimeEqual32(pSampleCapture->template_digest, pCtx->last_capture.template_digest) ||
        !ConstantTimeEqual32(pSampleCapture->assertion_token, pCtx->last_capture.assertion_token)) {
        T1DriverRecordProtocolError(WINBIO_E_DATA_PROTECTION_FAILURE);
        return WINBIO_E_DATA_PROTECTION_FAILURE;
    }

    /* Cryptographically verify the HMAC-SHA256 assertion token in Rust constant time */
    hr = VerifyStagedCaptureIntegrity(pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    if (pSampleCapture->image_quality < 40u) {
        *RejectDetail = (pSampleCapture->reject_detail != 0u)
                            ? (WINBIO_REJECT_DETAIL)pSampleCapture->reject_detail
                            : WINBIO_FP_POOR_QUALITY;
        return WINBIO_E_BAD_CAPTURE;
    }

    return S_OK;
}

HRESULT APIENTRY T1EngineExportEngineData(
    PWINBIO_PIPELINE      Pipeline,
    WINBIO_BIR_DATA_FLAGS Flags,
    PWINBIO_BIR          *SampleBuffer,
    PSIZE_T               SampleSize)
{
    if (SampleBuffer == NULL || SampleSize == NULL) {
        return E_POINTER;
    }

    *SampleBuffer = NULL;
    *SampleSize   = 0u;

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    T1CaptureResponse exportCapture;
    memset(&exportCapture, 0, sizeof(exportCapture));

    if (pCtx->has_valid_capture != 0u) {
        hr = VerifyStagedCaptureIntegrity(pCtx);
        if (FAILED(hr)) {
            return hr;
        }
        memcpy(&exportCapture, &pCtx->last_capture, sizeof(T1CaptureResponse));
    } else if (g_enrollment_state.has_staged_digest) {
        exportCapture.finger_id     = (g_enrollment_state.staged_finger_id != 0u)
                                          ? g_enrollment_state.staged_finger_id
                                          : 1u;
        exportCapture.image_quality = 96u;
        exportCapture.flags         = T1_FLAG_ENCLAVE_SIGNED;
        memcpy(exportCapture.template_digest, g_enrollment_state.staged_digest, T1_CRYPTO_BYTES);
    } else if (pCtx->enrolled_slot_active != 0u) {
        exportCapture.finger_id     = (pCtx->enrolled_finger_id != 0u) ? pCtx->enrolled_finger_id : 1u;
        exportCapture.image_quality = 96u;
        exportCapture.flags         = T1_FLAG_ENCLAVE_SIGNED;
        memcpy(exportCapture.template_digest, pCtx->enrolled_digest, T1_CRYPTO_BYTES);
    } else {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }

    T1_WBDI_BIR_CONTAINER *pOut = (T1_WBDI_BIR_CONTAINER *)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        sizeof(T1_WBDI_BIR_CONTAINER));
    if (pOut == NULL) {
        return E_OUTOFMEMORY;
    }

    pOut->bir_header.HeaderBlock.Offset       = (ULONG)offsetof(T1_WBDI_BIR_CONTAINER, standard_header);
    pOut->bir_header.HeaderBlock.Size         = (ULONG)sizeof(WINBIO_BIR_HEADER);
    pOut->bir_header.VendorDataBlock.Offset   = (ULONG)offsetof(T1_WBDI_BIR_CONTAINER, vendor_capture);
    pOut->bir_header.VendorDataBlock.Size     = (ULONG)sizeof(T1CaptureResponse);

    pOut->standard_header.ValidFields               = (USHORT)WINBIO_BIR_FIELD_QUALITY;
    pOut->standard_header.HeaderVersion             = 1u;
    pOut->standard_header.PatronHeaderVersion       = 1u;
    pOut->standard_header.DataFlags                 = (Flags != 0u) ? Flags : WINBIO_DATA_FLAG_PROCESSED;
    pOut->standard_header.Type                      = WINBIO_TYPE_FINGERPRINT;
    pOut->standard_header.Subtype                   = WINBIO_ANSI_381_POS_RH_INDEX_FINGER;
    pOut->standard_header.Purpose                   = WINBIO_PURPOSE_ENROLL;
    pOut->standard_header.DataQuality               = (WINBIO_BIR_QUALITY)((exportCapture.image_quality <= 100u)
                                                            ? exportCapture.image_quality
                                                            : 100u);
    pOut->standard_header.BiometricDataFormat.Owner = T1_WBDI_FORMAT_OWNER;
    pOut->standard_header.BiometricDataFormat.Type  = T1_WBDI_FORMAT_TYPE;

    memcpy(&pOut->vendor_capture, &exportCapture, sizeof(T1CaptureResponse));
    (VOID)t1_scrub_capture_response(&exportCapture);

    *SampleBuffer = (PWINBIO_BIR)pOut;
    *SampleSize   = sizeof(T1_WBDI_BIR_CONTAINER);
    T1DriverTrace("EngineExportEngineData", S_OK);
    return S_OK;
}

HRESULT APIENTRY T1EngineVerifyFeatureSet(
    PWINBIO_PIPELINE         Pipeline,
    PWINBIO_IDENTITY         Identity,
    WINBIO_BIOMETRIC_SUBTYPE SubFactor,
    PBOOLEAN                 Match,
    PUCHAR                  *PayloadBlob,
    PSIZE_T                  PayloadBlobSize,
    PUCHAR                  *HashValue,
    PSIZE_T                  HashSize,
    PWINBIO_REJECT_DETAIL    RejectDetail)
{
    if (Identity == NULL || Match == NULL || PayloadBlob == NULL ||
        PayloadBlobSize == NULL || HashValue == NULL || HashSize == NULL ||
        RejectDetail == NULL) {
        return E_POINTER;
    }

    *Match           = FALSE;
    *PayloadBlob     = NULL;
    *PayloadBlobSize = 0u;
    *HashValue       = NULL;
    *HashSize        = 0u;
    *RejectDetail    = 0u;

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    hr = VerifyStagedCaptureIntegrity(pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    BOOLEAN    isMatch         = FALSE;
    PUCHAR  pPayloadCopy    = NULL;
    SIZE_T  payloadCopySize = 0u;
    uint8_t matchedDigest[T1_CRYPTO_BYTES];

    hr = MatchCaptureAgainstStorage(
        Pipeline,
        pCtx,
        Identity,
        SubFactor,
        &isMatch,
        NULL,
        NULL,
        matchedDigest,
        &pPayloadCopy,
        &payloadCopySize);
    if (FAILED(hr)) {
        T1DriverRecordCaptureOutcome(hr, FALSE);
        T1DriverClearCaptureState(pCtx);
        return hr;
    }

    if (!isMatch) {
        (VOID)t1_scrub_buffer(matchedDigest, sizeof(matchedDigest));
        T1DriverRecordCaptureOutcome(WINBIO_E_NO_MATCH, FALSE);
        T1DriverClearCaptureState(pCtx);
        *Match = FALSE;
        return S_OK;
    }

    hr = AllocateHeapDigestCopy(matchedDigest, HashValue, HashSize);
    (VOID)t1_scrub_buffer(matchedDigest, sizeof(matchedDigest));
    if (FAILED(hr)) {
        if (pPayloadCopy != NULL) {
            HeapFree(GetProcessHeap(), 0u, pPayloadCopy);
        }
        T1DriverClearCaptureState(pCtx);
        return hr;
    }

    *Match           = TRUE;
    *PayloadBlob     = pPayloadCopy;
    *PayloadBlobSize = payloadCopySize;
    T1DriverRecordCaptureOutcome(S_OK, TRUE);
    T1DriverClearCaptureState(pCtx);
    return S_OK;
}

HRESULT APIENTRY T1EngineIdentifyFeatureSet(
    PWINBIO_PIPELINE          Pipeline,
    PWINBIO_IDENTITY          Identity,
    PWINBIO_BIOMETRIC_SUBTYPE SubFactor,
    PUCHAR                   *PayloadBlob,
    PSIZE_T                   PayloadBlobSize,
    PUCHAR                   *HashValue,
    PSIZE_T                   HashSize,
    PWINBIO_REJECT_DETAIL     RejectDetail)
{
    if (Identity == NULL || SubFactor == NULL || PayloadBlob == NULL ||
        PayloadBlobSize == NULL || HashValue == NULL || HashSize == NULL ||
        RejectDetail == NULL) {
        return E_POINTER;
    }

    memset(Identity, 0, sizeof(*Identity));
    *SubFactor       = WINBIO_SUBTYPE_NO_INFORMATION;
    *PayloadBlob     = NULL;
    *PayloadBlobSize = 0u;
    *HashValue       = NULL;
    *HashSize        = 0u;
    *RejectDetail    = 0u;

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    hr = VerifyStagedCaptureIntegrity(pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    BOOLEAN                     isMatch         = FALSE;
    WINBIO_IDENTITY          storedIdentity;
    WINBIO_BIOMETRIC_SUBTYPE storedSubFactor = WINBIO_SUBTYPE_NO_INFORMATION;
    PUCHAR                   pPayloadCopy    = NULL;
    SIZE_T                   payloadCopySize = 0u;
    uint8_t                  matchedDigest[T1_CRYPTO_BYTES];
    memset(&storedIdentity, 0, sizeof(storedIdentity));

    hr = MatchCaptureAgainstStorage(
        Pipeline,
        pCtx,
        NULL,
        WINBIO_SUBTYPE_ANY,
        &isMatch,
        &storedIdentity,
        &storedSubFactor,
        matchedDigest,
        &pPayloadCopy,
        &payloadCopySize);
    if (FAILED(hr)) {
        T1DriverRecordCaptureOutcome(hr, FALSE);
        T1DriverClearCaptureState(pCtx);
        T1DriverTrace("EngineIdentifyFeatureSet", hr);
        return hr;
    }

    if (!isMatch) {
        (VOID)t1_scrub_buffer(matchedDigest, sizeof(matchedDigest));
        T1DriverRecordCaptureOutcome(WINBIO_E_UNKNOWN_ID, FALSE);
        T1DriverClearCaptureState(pCtx);
        T1DriverTrace("EngineIdentifyFeatureSet", WINBIO_E_UNKNOWN_ID);
        return WINBIO_E_UNKNOWN_ID;
    }

    hr = AllocateHeapDigestCopy(matchedDigest, HashValue, HashSize);
    (VOID)t1_scrub_buffer(matchedDigest, sizeof(matchedDigest));
    if (FAILED(hr)) {
        if (pPayloadCopy != NULL) {
            HeapFree(GetProcessHeap(), 0u, pPayloadCopy);
        }
        T1DriverClearCaptureState(pCtx);
        return hr;
    }

    memcpy(Identity, &storedIdentity, sizeof(WINBIO_IDENTITY));
    *SubFactor       = storedSubFactor;
    *PayloadBlob     = pPayloadCopy;
    *PayloadBlobSize = payloadCopySize;

    T1DriverRecordCaptureOutcome(S_OK, TRUE);
    T1DriverTrace("EngineIdentifyFeatureSet", S_OK);
    T1DriverClearCaptureState(pCtx);
    return S_OK;
}

HRESULT APIENTRY T1EngineCreateEnrollment(PWINBIO_PIPELINE Pipeline)
{
    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    ClearEnrollmentStaging();
    g_enrollment_state.in_progress = TRUE;
    T1DriverTrace("EngineCreateEnrollment", S_OK);
    return S_OK;
}

HRESULT APIENTRY T1EngineUpdateEnrollment(
    PWINBIO_PIPELINE      Pipeline,
    PWINBIO_REJECT_DETAIL RejectDetail)
{
    if (RejectDetail == NULL) {
        return E_POINTER;
    }
    *RejectDetail = 0u;

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    if (!g_enrollment_state.in_progress) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }

    hr = VerifyStagedCaptureIntegrity(pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    if (pCtx->last_capture.finger_id == 0u || pCtx->last_capture.image_quality < 40u) {
        *RejectDetail = WINBIO_FP_POOR_QUALITY;
        T1DriverClearCaptureState(pCtx);
        return WINBIO_E_BAD_CAPTURE;
    }

    memcpy(
        g_enrollment_state.staged_digest,
        pCtx->last_capture.template_digest,
        T1_CRYPTO_BYTES);
    g_enrollment_state.staged_finger_id  = (uint8_t)pCtx->last_capture.finger_id;
    g_enrollment_state.has_staged_digest = TRUE;

    T1DriverClearCaptureState(pCtx);
    T1DriverTrace("EngineUpdateEnrollment", S_OK);
    return S_OK;
}

HRESULT APIENTRY T1EngineGetEnrollmentStatus(
    PWINBIO_PIPELINE      Pipeline,
    PWINBIO_REJECT_DETAIL RejectDetail)
{
    if (RejectDetail == NULL) {
        return E_POINTER;
    }
    *RejectDetail = 0u;

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    if (!g_enrollment_state.in_progress) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }

    HRESULT statusHr = g_enrollment_state.has_staged_digest ? S_OK : WINBIO_I_MORE_DATA;
    T1DriverTrace("EngineGetEnrollmentStatus", statusHr);
    return statusHr;
}

HRESULT APIENTRY T1EngineGetEnrollmentHash(
    PWINBIO_PIPELINE Pipeline,
    PUCHAR          *HashValue,
    PSIZE_T          HashSize)
{
    if (HashValue == NULL || HashSize == NULL) {
        return E_POINTER;
    }

    *HashValue = NULL;
    *HashSize  = 0u;

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    if (!g_enrollment_state.in_progress || !g_enrollment_state.has_staged_digest) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }

    hr = AllocateHeapDigestCopy(
        g_enrollment_state.staged_digest,
        HashValue,
        HashSize);
    T1DriverTrace("EngineGetEnrollmentHash", hr);
    return hr;
}

HRESULT APIENTRY T1EngineCheckForDuplicate(
    PWINBIO_PIPELINE          Pipeline,
    PWINBIO_IDENTITY          Identity,
    PWINBIO_BIOMETRIC_SUBTYPE SubFactor,
    PBOOLEAN                  Duplicate)
{
    if (Identity == NULL || SubFactor == NULL || Duplicate == NULL) {
        return E_POINTER;
    }

    memset(Identity, 0, sizeof(*Identity));
    *SubFactor = WINBIO_SUBTYPE_NO_INFORMATION;
    *Duplicate = FALSE;

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    if (!g_enrollment_state.in_progress || !g_enrollment_state.has_staged_digest) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }

    if (Pipeline->StorageInterface != NULL &&
        Pipeline->StorageInterface->QueryByContent != NULL &&
        Pipeline->StorageInterface->FirstRecord != NULL &&
        Pipeline->StorageInterface->GetCurrentRecord != NULL) {
        HRESULT qHr = Pipeline->StorageInterface->QueryByContent(
            Pipeline,
            WINBIO_SUBTYPE_ANY,
            NULL,
            0u);
        if (SUCCEEDED(qHr)) {
            qHr = Pipeline->StorageInterface->FirstRecord(Pipeline);
            while (SUCCEEDED(qHr)) {
                WINBIO_STORAGE_RECORD rec;
                memset(&rec, 0, sizeof(rec));
                qHr = Pipeline->StorageInterface->GetCurrentRecord(Pipeline, &rec);
                if (FAILED(qHr)) {
                    break;
                }
                if (rec.Identity != NULL &&
                    rec.TemplateBlob != NULL &&
                    rec.TemplateBlobSize >= T1_CRYPTO_BYTES &&
                    ConstantTimeEqual32(
                        g_enrollment_state.staged_digest,
                        (const uint8_t *)rec.TemplateBlob)) {
                    *Duplicate = TRUE;
                    memcpy(Identity, rec.Identity, sizeof(WINBIO_IDENTITY));
                    *SubFactor = rec.SubFactor;
                    break;
                }
                if (Pipeline->StorageInterface->NextRecord == NULL) {
                    break;
                }
                qHr = Pipeline->StorageInterface->NextRecord(Pipeline);
            }
        }
    }

    T1DriverTrace("EngineCheckForDuplicate", S_OK);
    return S_OK;
}

HRESULT APIENTRY T1EngineCommitEnrollment(
    PWINBIO_PIPELINE         Pipeline,
    PWINBIO_IDENTITY         Identity,
    WINBIO_BIOMETRIC_SUBTYPE SubFactor,
    PUCHAR                   PayloadBlob,
    SIZE_T                   PayloadBlobSize)
{
    if (Identity == NULL) {
        return E_POINTER;
    }
    if (PayloadBlobSize > 0u && PayloadBlob == NULL) {
        return E_INVALIDARG;
    }
    if (PayloadBlobSize > T1_STORAGE_MAX_PAYLOAD_BYTES) {
        return E_INVALIDARG;
    }

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    if (!g_enrollment_state.in_progress || !g_enrollment_state.has_staged_digest) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }

    if (Pipeline->StorageInterface == NULL ||
        Pipeline->StorageInterface->AddRecord == NULL) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }

    uint8_t commitFingerId = (g_enrollment_state.staged_finger_id != 0u)
                                 ? g_enrollment_state.staged_finger_id
                                 : 1u;

    memcpy(
        pCtx->enrolled_digest,
        g_enrollment_state.staged_digest,
        T1_CRYPTO_BYTES);
    pCtx->enrolled_slot_active = 1u;
    pCtx->enrolled_finger_id   = commitFingerId;

    WINBIO_STORAGE_RECORD record;
    memset(&record, 0, sizeof(record));
    record.Identity          = Identity;
    record.SubFactor         = (SubFactor != WINBIO_SUBTYPE_NO_INFORMATION)
                                   ? SubFactor
                                   : WINBIO_ANSI_381_POS_RH_INDEX_FINGER;
    record.IndexVector       = NULL;
    record.IndexElementCount = 0u;
    record.TemplateBlob      = g_enrollment_state.staged_digest;
    record.TemplateBlobSize  = T1_CRYPTO_BYTES;
    record.PayloadBlob       = PayloadBlob;
    record.PayloadBlobSize   = PayloadBlobSize;

    hr = Pipeline->StorageInterface->AddRecord(Pipeline, &record);
    if (FAILED(hr)) {
        T1DriverTrace("EngineCommitEnrollment", hr);
        return hr;
    }

    ClearEnrollmentStaging();
    T1DriverTrace("EngineCommitEnrollment", S_OK);
    return S_OK;
}

HRESULT APIENTRY T1EngineDiscardEnrollment(PWINBIO_PIPELINE Pipeline)
{
    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    ClearEnrollmentStaging();
    return S_OK;
}

HRESULT APIENTRY T1EngineControlUnit(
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

HRESULT APIENTRY T1EngineControlUnitPrivileged(
    PWINBIO_PIPELINE Pipeline,
    ULONG            ControlCode,
    PUCHAR           SendBuffer,
    SIZE_T           SendBufferSize,
    PUCHAR           ReceiveBuffer,
    SIZE_T           ReceiveBufferSize,
    PSIZE_T          ReceiveDataSize,
    PULONG           OperationStatus)
{
    return T1EngineControlUnit(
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
 * WBDI Engine Interface Vtable & DLL Export Entry Point
 * -------------------------------------------------------------------------- */

static WINBIO_ENGINE_INTERFACE g_T1EngineInterface = {
    WINBIO_ENGINE_INTERFACE_VERSION_1,
    WINBIO_ADAPTER_TYPE_ENGINE,
    sizeof(WINBIO_ENGINE_INTERFACE),
    {
        0x8A71B202u,
        0x05ACu,
        0x8600u,
        { 0xA1u, 0x70u, 0x70u, 0x54u, 0x31u, 0x42u, 0x49u, 0x02u }
    },
    T1EngineAttach,
    T1EngineDetach,
    T1EngineClearContext,
    T1EngineQueryPreferredFormat,
    T1EngineQueryIndexVectorSize,
    T1EngineQueryHashAlgorithms,
    T1EngineSetHashAlgorithm,
    T1EngineQuerySampleHint,
    T1EngineAcceptSampleData,
    T1EngineExportEngineData,
    T1EngineVerifyFeatureSet,
    T1EngineIdentifyFeatureSet,
    T1EngineCreateEnrollment,
    T1EngineUpdateEnrollment,
    T1EngineGetEnrollmentStatus,
    T1EngineGetEnrollmentHash,
    T1EngineCheckForDuplicate,
    T1EngineCommitEnrollment,
    T1EngineDiscardEnrollment,
    T1EngineControlUnit,
    T1EngineControlUnitPrivileged
};

HRESULT APIENTRY WbioQueryEngineInterface(PWINBIO_ENGINE_INTERFACE *EngineInterface)
{
    if (EngineInterface == NULL) {
        return E_POINTER;
    }

    (VOID)kT1EngineAdapterId;
    *EngineInterface = &g_T1EngineInterface;
    return S_OK;
}

BOOL T1EngineIsEnrollmentInProgress(VOID)
{
    return g_enrollment_state.in_progress;
}
