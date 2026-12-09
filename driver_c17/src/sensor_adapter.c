/*
 * Touch ID Enabler for Windows Boot Camp (t1-touchid-bootcamp-bridge)
 * Phase 4: WBDI Sensor Adapter Implementation (driver_c17/src/sensor_adapter.c)
 *
 * Compiler Standard : ISO/IEC 9899:2017 (/std:c17 /W4 /WX)
 * Target Platform   : Windows 10/11 x64 (WbioSrvc / WBDI User-Mode Driver DLL)
 *
 * Responsibilities:
 *   1. Manages pipeline attachment/detachment and shares T1_PIPELINE_CONTEXT
 *      across Sensor, Engine, and Storage adapters on the same WINBIO_PIPELINE.
 *   2. Executes T1_CMD_CAPTURE_SAMPLE and T1_CMD_CANCEL over Named Pipes via
 *      pipe_transport.c + Rust FFI CRC-32 validation.
 *   3. Wraps captured samples in 160-byte T1_WBDI_BIR_CONTAINER structures
 *      (WINBIO_BIR + WINBIO_BIR_HEADER + 80-byte T1CaptureResponse) allocated
 *      from the process heap per WBF memory ownership rules.
 */

#include "wbdi_adapter.h"
#include "pipe_transport.h"

#include <string.h>

/* --------------------------------------------------------------------------
 * Internal Helpers: BIR Packaging & Capture Execution
 * -------------------------------------------------------------------------- */

static HRESULT BuildBirContainerFromCapture(
    const T1CaptureResponse *pCapture,
    WINBIO_BIR_PURPOSE       purpose,
    WINBIO_BIOMETRIC_SUBTYPE subtype,
    PWINBIO_BIR             *ppOutSample,
    PSIZE_T                  pOutSampleSize)
{
    if (pCapture == NULL || ppOutSample == NULL || pOutSampleSize == NULL) {
        return E_POINTER;
    }

    *ppOutSample    = NULL;
    *pOutSampleSize = 0u;

    T1_WBDI_BIR_CONTAINER *pBir = (T1_WBDI_BIR_CONTAINER *)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        sizeof(T1_WBDI_BIR_CONTAINER));
    if (pBir == NULL) {
        return E_OUTOFMEMORY;
    }

    /* Populate outer WINBIO_BIR block descriptors */
    pBir->bir_header.HeaderBlock.Offset       = (ULONG)offsetof(T1_WBDI_BIR_CONTAINER, standard_header);
    pBir->bir_header.HeaderBlock.Size         = (ULONG)sizeof(WINBIO_BIR_HEADER);
    pBir->bir_header.StandardDataBlock.Offset = 0u;
    pBir->bir_header.StandardDataBlock.Size   = 0u;
    pBir->bir_header.VendorDataBlock.Offset   = (ULONG)offsetof(T1_WBDI_BIR_CONTAINER, vendor_capture);
    pBir->bir_header.VendorDataBlock.Size     = (ULONG)sizeof(T1CaptureResponse);
    pBir->bir_header.SignatureBlock.Offset    = 0u;
    pBir->bir_header.SignatureBlock.Size      = 0u;

    /* Populate standard WINBIO_BIR_HEADER per Windows SDK winbio_types.h */
    pBir->standard_header.ValidFields               = (USHORT)WINBIO_BIR_FIELD_QUALITY;
    pBir->standard_header.HeaderVersion             = 1u;
    pBir->standard_header.PatronHeaderVersion       = 1u;
    pBir->standard_header.DataFlags                 = WINBIO_DATA_FLAG_RAW;
    pBir->standard_header.Type                      = WINBIO_TYPE_FINGERPRINT;
    pBir->standard_header.Subtype                   = subtype;
    pBir->standard_header.Purpose                   = purpose;
    pBir->standard_header.DataQuality               = (WINBIO_BIR_QUALITY)((pCapture->image_quality <= 100u)
                                                            ? pCapture->image_quality
                                                            : 100u);
    pBir->standard_header.BiometricDataFormat.Owner = T1_WBDI_FORMAT_OWNER;
    pBir->standard_header.BiometricDataFormat.Type  = T1_WBDI_FORMAT_TYPE;

    /* Copy 80-byte Rust-verified vendor payload */
    memcpy(&pBir->vendor_capture, pCapture, sizeof(T1CaptureResponse));

    *ppOutSample    = (PWINBIO_BIR)pBir;
    *pOutSampleSize = sizeof(T1_WBDI_BIR_CONTAINER);
    return S_OK;
}

static HRESULT ExecuteBridgeCapture(
    T1_PIPELINE_CONTEXT  *pCtx,
    PWINBIO_REJECT_DETAIL pOutRejectDetail)
{
    if (pCtx == NULL) {
        return E_POINTER;
    }

    if (pOutRejectDetail != NULL) {
        *pOutRejectDetail = 0u;
    }

    T1DriverClearCaptureState(pCtx);
    pCtx->sensor_state = T1_SENSOR_STATE_CAPTURING;

    uint32_t seqId = T1DriverNextSequenceId(pCtx);
    T1PacketHeader rspHeader;
    T1CaptureResponse captureRsp;
    memset(&rspHeader, 0, sizeof(rspHeader));
    memset(&captureRsp, 0, sizeof(captureRsp));

    HRESULT hr = T1PipeTransportCaptureSample(
        pCtx->transport,
        seqId,
        pCtx->default_sim_mode,
        &rspHeader,
        &captureRsp);

    if (hr == WINBIO_E_BAD_CAPTURE) {
        pCtx->sensor_state = T1_SENSOR_STATE_READY;
        if (pOutRejectDetail != NULL) {
            *pOutRejectDetail = (captureRsp.reject_detail != 0u)
                                    ? (WINBIO_REJECT_DETAIL)captureRsp.reject_detail
                                    : WINBIO_FP_POOR_QUALITY;
        }
        T1DriverRecordCaptureOutcome(WINBIO_E_BAD_CAPTURE, FALSE);
        (VOID)t1_scrub_capture_response(&captureRsp);
        return WINBIO_E_BAD_CAPTURE;
    }

    /*
     * Note: When sim_mode == T1_SIM_MODE_NO_MATCH, the sensor returns a valid
     * sample with finger_id == 0 and header status == T1_STATUS_BAD_MATCH
     * (mapped to WINBIO_E_NO_MATCH) so the WBDI Engine Adapter can inspect the
     * BIR and return Match = FALSE during Verify/Identify.
     */
    if (SUCCEEDED(hr) || (hr == WINBIO_E_NO_MATCH && rspHeader.payload_len == T1_CAPTURE_RSP_SIZE)) {
        memcpy(&pCtx->last_capture, &captureRsp, sizeof(T1CaptureResponse));
        pCtx->last_capture_seq_id = seqId;
        pCtx->has_valid_capture   = 1u;
        pCtx->sensor_state        = T1_SENSOR_STATE_READY;
        (VOID)t1_scrub_capture_response(&captureRsp);
        return S_OK;
    }

    pCtx->sensor_state = (hr == HRESULT_FROM_WIN32(ERROR_TIMEOUT))
                             ? T1_SENSOR_STATE_READY
                             : T1_SENSOR_STATE_ERROR;
    T1DriverRecordCaptureOutcome(hr, FALSE);
    (VOID)t1_scrub_capture_response(&captureRsp);
    return hr;
}

/* --------------------------------------------------------------------------
 * WBDI Sensor Adapter Methods
 * -------------------------------------------------------------------------- */

HRESULT APIENTRY T1SensorAttach(PWINBIO_PIPELINE Pipeline)
{
    if (Pipeline == NULL) {
        return E_POINTER;
    }

    if (T1DriverValidatePipelineContext((const T1_PIPELINE_CONTEXT *)Pipeline->SensorContext)) {
        return S_OK;
    }

    /* Reuse context if Engine or Storage adapter attached first on this pipeline */
    T1_PIPELINE_CONTEXT *pCtx = NULL;
    if (SUCCEEDED(T1AdapterGetContext(Pipeline, &pCtx)) && pCtx != NULL) {
        Pipeline->SensorContext = (PWINIBIO_SENSOR_CONTEXT)pCtx;
        return S_OK;
    }

    HRESULT hr = T1DriverCreatePipelineContext(&pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    Pipeline->SensorContext = (PWINIBIO_SENSOR_CONTEXT)pCtx;
    return S_OK;
}

HRESULT APIENTRY T1SensorDetach(PWINBIO_PIPELINE Pipeline)
{
    if (Pipeline == NULL) {
        return E_POINTER;
    }

    T1_PIPELINE_CONTEXT *pCtx = (T1_PIPELINE_CONTEXT *)Pipeline->SensorContext;
    Pipeline->SensorContext = NULL;

    if (T1DriverValidatePipelineContext(pCtx) &&
        Pipeline->EngineContext != (PWINIBIO_ENGINE_CONTEXT)pCtx &&
        Pipeline->StorageContext != (PWINIBIO_STORAGE_CONTEXT)pCtx) {
        T1DriverDestroyPipelineContext(pCtx);
    }

    return S_OK;
}

HRESULT APIENTRY T1SensorClearContext(PWINBIO_PIPELINE Pipeline)
{
    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    T1DriverClearCaptureState(pCtx);
    pCtx->sensor_state = T1_SENSOR_STATE_READY;
    return S_OK;
}

HRESULT APIENTRY T1SensorQueryStatus(
    PWINBIO_PIPELINE      Pipeline,
    PWINBIO_SENSOR_STATUS Status)
{
    if (Status == NULL) {
        return E_POINTER;
    }

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        *Status = WINBIO_SENSOR_FAILURE;
        return hr;
    }

    switch (pCtx->sensor_state) {
    case T1_SENSOR_STATE_READY:
        *Status = WINBIO_SENSOR_READY;
        break;
    case T1_SENSOR_STATE_CAPTURING:
        *Status = WINBIO_SENSOR_BUSY;
        break;
    case T1_SENSOR_STATE_ERROR:
    case T1_SENSOR_STATE_UNINITIALIZED:
    default:
        *Status = WINBIO_SENSOR_FAILURE;
        break;
    }

    return S_OK;
}

HRESULT APIENTRY T1SensorReset(PWINBIO_PIPELINE Pipeline)
{
    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    T1DriverClearCaptureState(pCtx);
    if (pCtx->capture_overlapped.hEvent != NULL) {
        (VOID)ResetEvent(pCtx->capture_overlapped.hEvent);
    }
    T1PipeTransportDisconnect(pCtx->transport);
    pCtx->sensor_state = T1_SENSOR_STATE_READY;
    return S_OK;
}

HRESULT APIENTRY T1SensorSetMode(
    PWINBIO_PIPELINE   Pipeline,
    WINBIO_SENSOR_MODE Mode)
{
    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    if (Mode != WINBIO_SENSOR_BASIC_MODE && Mode != WINBIO_SENSOR_ADVANCED_MODE) {
        return E_INVALIDARG;
    }

    return S_OK;
}

HRESULT APIENTRY T1SensorSetIndicatorStatus(
    PWINBIO_PIPELINE        Pipeline,
    WINBIO_INDICATOR_STATUS IndicatorStatus)
{
    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    if (IndicatorStatus != WINBIO_INDICATOR_ON && IndicatorStatus != WINBIO_INDICATOR_OFF) {
        return E_INVALIDARG;
    }

    pCtx->reserved = (uint32_t)IndicatorStatus;
    return S_OK;
}

HRESULT APIENTRY T1SensorGetIndicatorStatus(
    PWINBIO_PIPELINE         Pipeline,
    PWINBIO_INDICATOR_STATUS IndicatorStatus)
{
    if (IndicatorStatus == NULL) {
        return E_POINTER;
    }

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    *IndicatorStatus = (pCtx->reserved == (uint32_t)WINBIO_INDICATOR_ON)
                           ? WINBIO_INDICATOR_ON
                           : WINBIO_INDICATOR_OFF;
    return S_OK;
}

HRESULT APIENTRY T1SensorStartCapture(
    PWINBIO_PIPELINE   Pipeline,
    WINBIO_BIR_PURPOSE Purpose,
    LPOVERLAPPED      *Overlapped)
{
    if (Overlapped == NULL) {
        return E_POINTER;
    }
    *Overlapped = NULL;

    if (Purpose == WINBIO_NO_PURPOSE_AVAILABLE) {
        return E_INVALIDARG;
    }

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    if (pCtx->capture_overlapped.hEvent == NULL) {
        pCtx->capture_overlapped.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (pCtx->capture_overlapped.hEvent == NULL) {
            return HRESULT_FROM_WIN32(GetLastError());
        }
    } else {
        (VOID)ResetEvent(pCtx->capture_overlapped.hEvent);
    }

    pCtx->capture_overlapped.Internal     = 0u;
    pCtx->capture_overlapped.InternalHigh = 0u;

    T1DriverRecordRequest();
    WINBIO_REJECT_DETAIL rejectDetail = 0u;
    hr = ExecuteBridgeCapture(pCtx, &rejectDetail);

    /*
     * Store rejectDetail in high 16 bits of reserved when capture was rejected
     * for poor quality so FinishCapture can report it cleanly per WBF semantics.
     */
    if (hr == WINBIO_E_BAD_CAPTURE) {
        pCtx->reserved = (pCtx->reserved & 0x0000FFFFu) | ((uint32_t)rejectDetail << 16u);
        (VOID)SetEvent(pCtx->capture_overlapped.hEvent);
        *Overlapped = &pCtx->capture_overlapped;
        return S_OK;
    }

    pCtx->reserved &= 0x0000FFFFu;
    if (SUCCEEDED(hr)) {
        (VOID)SetEvent(pCtx->capture_overlapped.hEvent);
        *Overlapped = &pCtx->capture_overlapped;
    }
    return hr;
}

HRESULT APIENTRY T1SensorFinishCapture(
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

    if (pCtx->capture_overlapped.hEvent != NULL) {
        (VOID)ResetEvent(pCtx->capture_overlapped.hEvent);
    }

    /* Check if StartCapture recorded a poor-quality rejection */
    uint32_t pendingReject = (pCtx->reserved >> 16u) & 0xFFFFu;
    if (pendingReject != 0u) {
        pCtx->reserved &= 0x0000FFFFu;
        *RejectDetail = (WINBIO_REJECT_DETAIL)pendingReject;
        return WINBIO_E_BAD_CAPTURE;
    }

    /* Support direct FinishCapture calls even if StartCapture was not called separately */
    if (pCtx->has_valid_capture == 0u) {
        T1DriverRecordRequest();
        hr = ExecuteBridgeCapture(pCtx, RejectDetail);
        if (FAILED(hr)) {
            return hr;
        }
    }

    pCtx->sensor_state = T1_SENSOR_STATE_READY;
    return S_OK;
}

HRESULT APIENTRY T1SensorExportSensorData(
    PWINBIO_PIPELINE Pipeline,
    PWINBIO_BIR     *SampleBuffer,
    PSIZE_T          SampleSize)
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

    if (pCtx->has_valid_capture == 0u) {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }

    WINBIO_BIOMETRIC_SUBTYPE subtype = (pCtx->last_capture.finger_id == 1u)
                                           ? WINBIO_ANSI_381_POS_RH_INDEX_FINGER
                                           : WINBIO_SUBTYPE_NO_INFORMATION;

    return BuildBirContainerFromCapture(
        &pCtx->last_capture,
        WINBIO_PURPOSE_VERIFY,
        subtype,
        SampleBuffer,
        SampleSize);
}

HRESULT APIENTRY T1SensorCancel(PWINBIO_PIPELINE Pipeline)
{
    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    T1DriverRecordRequest();
    uint32_t seqId = T1DriverNextSequenceId(pCtx);

    T1AckResponse ackRsp;
    memset(&ackRsp, 0, sizeof(ackRsp));

    hr = T1PipeTransportCancel(pCtx->transport, seqId, &ackRsp);
    T1DriverClearCaptureState(pCtx);
    pCtx->sensor_state = T1_SENSOR_STATE_READY;
    return hr;
}

HRESULT APIENTRY T1SensorPushDataToEngine(
    PWINBIO_PIPELINE      Pipeline,
    WINBIO_BIR_PURPOSE    Purpose,
    WINBIO_BIR_DATA_FLAGS Flags,
    PWINBIO_REJECT_DETAIL RejectDetail)
{
    (VOID)Flags;

    if (RejectDetail == NULL) {
        return E_POINTER;
    }
    *RejectDetail = 0u;

    if (Pipeline == NULL ||
        Pipeline->EngineInterface == NULL ||
        Pipeline->EngineInterface->AcceptSampleData == NULL) {
        return E_INVALIDARG;
    }

    LPOVERLAPPED overlapped = NULL;
    HRESULT hr = T1SensorStartCapture(Pipeline, Purpose, &overlapped);
    if (FAILED(hr)) {
        return hr;
    }

    hr = T1SensorFinishCapture(Pipeline, RejectDetail);
    if (FAILED(hr)) {
        return hr;
    }

    PWINBIO_BIR pSample = NULL;
    SIZE_T sampleSize   = 0u;
    hr = T1SensorExportSensorData(Pipeline, &pSample, &sampleSize);
    if (FAILED(hr)) {
        return hr;
    }

    hr = Pipeline->EngineInterface->AcceptSampleData(
        Pipeline,
        pSample,
        sampleSize,
        Purpose,
        RejectDetail);

    if (pSample != NULL) {
        (VOID)t1_scrub_buffer((uint8_t *)pSample, sampleSize);
        (VOID)HeapFree(GetProcessHeap(), 0u, pSample);
    }

    return hr;
}

HRESULT APIENTRY T1SensorControlUnit(
    PWINBIO_PIPELINE Pipeline,
    ULONG            ControlCode,
    PUCHAR           SendBuffer,
    SIZE_T           SendBufferSize,
    PUCHAR           ReceiveBuffer,
    SIZE_T           ReceiveBufferSize,
    PSIZE_T          ReceiveDataSize,
    PULONG           OperationStatus)
{
    if (ReceiveDataSize == NULL || OperationStatus == NULL) {
        return E_POINTER;
    }

    *ReceiveDataSize = 0u;
    *OperationStatus = T1_STATUS_UNSUPPORTED_CMD;

    T1_PIPELINE_CONTEXT *pCtx = NULL;
    HRESULT hr = T1AdapterGetContext(Pipeline, &pCtx);
    if (FAILED(hr)) {
        return hr;
    }

    T1DriverRecordRequest();

    switch (ControlCode) {
    case T1_CONTROL_SET_SIM_MODE: {
        if (SendBuffer == NULL || SendBufferSize < sizeof(uint32_t)) {
            return E_INVALIDARG;
        }
        uint32_t newMode = 0u;
        memcpy(&newMode, SendBuffer, sizeof(uint32_t));
        if (newMode > T1_SIM_MODE_TIMEOUT) {
            return E_INVALIDARG;
        }
        pCtx->default_sim_mode = newMode;
        *OperationStatus       = T1_STATUS_SUCCESS;

        if (ReceiveBuffer != NULL && ReceiveBufferSize >= sizeof(uint32_t)) {
            memcpy(ReceiveBuffer, &newMode, sizeof(uint32_t));
            *ReceiveDataSize = sizeof(uint32_t);
        }
        return S_OK;
    }

    case T1_CONTROL_QUERY_STATS: {
        if (ReceiveBuffer == NULL || ReceiveBufferSize < sizeof(T1_DRIVER_STATS)) {
            *ReceiveDataSize = sizeof(T1_DRIVER_STATS);
            return HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);
        }
        T1_DRIVER_STATS snapshot;
        T1DriverGetStatsSnapshot(&snapshot);
        memcpy(ReceiveBuffer, &snapshot, sizeof(T1_DRIVER_STATS));
        *ReceiveDataSize = sizeof(T1_DRIVER_STATS);
        *OperationStatus = T1_STATUS_SUCCESS;
        return S_OK;
    }

    case T1_CONTROL_PING_BRIDGE: {
        if (ReceiveBuffer == NULL || ReceiveBufferSize < sizeof(T1PongResponse)) {
            *ReceiveDataSize = sizeof(T1PongResponse);
            return HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);
        }
        uint32_t seqId = T1DriverNextSequenceId(pCtx);
        T1PongResponse pong;
        memset(&pong, 0, sizeof(pong));
        hr = T1PipeTransportPing(pCtx->transport, seqId, GetTickCount64(), &pong);
        if (FAILED(hr)) {
            *OperationStatus = T1_STATUS_TIMEOUT;
            return hr;
        }
        memcpy(ReceiveBuffer, &pong, sizeof(T1PongResponse));
        *ReceiveDataSize = sizeof(T1PongResponse);
        *OperationStatus = T1_STATUS_SUCCESS;
        return S_OK;
    }

    default:
        return WINBIO_E_INVALID_CONTROL_CODE;
    }
}

HRESULT APIENTRY T1SensorControlUnitPrivileged(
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

/* --------------------------------------------------------------------------
 * WBDI Sensor Interface Vtable & DLL Export Entry Point
 * -------------------------------------------------------------------------- */

static WINBIO_SENSOR_INTERFACE g_T1SensorInterface = {
    WINBIO_SENSOR_INTERFACE_VERSION_1,
    WINBIO_ADAPTER_TYPE_SENSOR,
    sizeof(WINBIO_SENSOR_INTERFACE),
    {
        0x8A71B201u,
        0x05ACu,
        0x8600u,
        { 0xA1u, 0x70u, 0x70u, 0x54u, 0x31u, 0x42u, 0x49u, 0x01u }
    },
    T1SensorAttach,
    T1SensorDetach,
    T1SensorClearContext,
    T1SensorQueryStatus,
    T1SensorReset,
    T1SensorSetMode,
    T1SensorSetIndicatorStatus,
    T1SensorGetIndicatorStatus,
    T1SensorStartCapture,
    T1SensorFinishCapture,
    T1SensorExportSensorData,
    T1SensorCancel,
    T1SensorPushDataToEngine,
    T1SensorControlUnit,
    T1SensorControlUnitPrivileged
};

HRESULT APIENTRY WbioQuerySensorInterface(PWINBIO_SENSOR_INTERFACE *SensorInterface)
{
    if (SensorInterface == NULL) {
        return E_POINTER;
    }

    *SensorInterface = &g_T1SensorInterface;
    return S_OK;
}