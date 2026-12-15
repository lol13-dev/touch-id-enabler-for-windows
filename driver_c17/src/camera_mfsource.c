#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#define INITGUID

#pragma warning(push, 3)
#include <windows.h>
#include <setupapi.h>
#include <winusb.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <mfobjects.h>
#include <ks.h>
#include <ksmedia.h>
#include <ksproxy.h>
#include <icodecapi.h>
#pragma warning(pop)

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

DEFINE_GUID(GUID_DEVINTERFACE_T1_CAMERA,
    0x91a274e1, 0x05ac, 0x8600, 0x00, 0x01, 0x54, 0x31, 0x43, 0x41, 0x4d, 0x01);

DEFINE_GUID(CLSID_T1CameraMFSource,
    0x91a274e1, 0x05ac, 0x8600, 0x00, 0x03, 0x54, 0x31, 0x43, 0x41, 0x4d, 0x03);

DEFINE_GUID(CLSID_T1_CMSH264DecoderMFT,
    0x62ce7e72, 0x4c71, 0x4d20, 0xb1, 0x5d, 0x45, 0x28, 0x31, 0xa8, 0x7d, 0x9d);

DEFINE_GUID(T1_MF_LOW_LATENCY,
    0x9c27891a, 0xed7a, 0x40e1, 0x88, 0xe8, 0xb2, 0x27, 0x27, 0xa0, 0x24, 0xee);

DEFINE_GUID(T1_IID_ICodecAPI,
    0x901db4c7, 0x31ce, 0x41a2, 0x85, 0xdc, 0x8f, 0xa0, 0xbf, 0x41, 0xb8, 0xda);

DEFINE_GUID(T1_CODECAPI_AVDecNumWorkerThreads,
    0x9561c3e8, 0xea9e, 0x4435, 0x9b, 0x1e, 0xa9, 0x3e, 0x69, 0x18, 0x94, 0xd8);

DEFINE_GUID(T1_IID_IKsControl,
    0x28f54685, 0x06fd, 0x11d2, 0xb2, 0x7a, 0x00, 0xa0, 0xc9, 0x22, 0x31, 0x96);

DEFINE_GUID(T1_PINNAME_VIDEO_CAPTURE,
    0xfb6c4281, 0x0353, 0x11d1, 0x90, 0x5f, 0x00, 0x00, 0xc0, 0xcc, 0x16, 0xba);

DEFINE_GUID(T1_KSCATEGORY_VIDEO_CAMERA,
    0xe5323777, 0xf976, 0x4f5b, 0x9b, 0x55, 0xb9, 0x46, 0x99, 0xc4, 0x6e, 0x44);

DEFINE_GUID(T1_MF_DEVICESTREAM_STREAM_ID,
    0x11bd5120, 0xd124, 0x446b, 0x88, 0xe6, 0x17, 0x06, 0x02, 0x57, 0xff, 0xf9);

DEFINE_GUID(T1_MF_DEVICESTREAM_STREAM_CATEGORY,
    0x2939e7b8, 0xa62e, 0x4579, 0xb6, 0x74, 0xd4, 0x07, 0x3d, 0xfa, 0xbb, 0xba);

DEFINE_GUID(T1_MF_DEVICESTREAM_FRAMESERVER_SHARED,
    0x1cb378e9, 0xb279, 0x41d4, 0xaf, 0x97, 0x34, 0xa2, 0x43, 0xe6, 0x83, 0x20);

DEFINE_GUID(T1_MF_DEVICESTREAM_ATTRIBUTE_FRAMESOURCE_TYPES,
    0x17145fd1, 0x1b2b, 0x423c, 0x80, 0x01, 0x2b, 0x68, 0x33, 0xed, 0x35, 0x88);

#define T1_MF_CLSID_STR    L"{91A274E1-05AC-8600-0003-543143414D03}"
#define T1_LOG_PATH        L"C:\\ProgramData\\T1TouchIDBridge\\camera\\mfsource.log"
#define UVC_SET_CUR        0x01
#define UVC_GET_CUR        0x81
#define VS_PROBE_CONTROL   0x0100
#define VS_COMMIT_CONTROL  0x0200
#define EP_VIDEO_IN        0x81
#define TOKEN_QUEUE_CAP    64
#define AU_RING_CAP        16

#pragma pack(push, 1)
typedef struct _UVC_STREAM_CTRL_15 {
    uint16_t bmHint;
    uint8_t  bFormatIndex;
    uint8_t  bFrameIndex;
    uint32_t dwFrameInterval;
    uint16_t wKeyFrameRate;
    uint16_t wPFrameRate;
    uint16_t wCompQuality;
    uint16_t wCompWindowSize;
    uint16_t wDelay;
    uint32_t dwMaxVideoFrameSize;
    uint32_t dwMaxPayloadTransferSize;
    uint32_t dwClockFrequency;
    uint8_t  bmFramingInfo;
    uint8_t  bPreferedVersion;
    uint8_t  bMinVersion;
    uint8_t  bMaxVersion;
    uint8_t  bUsage;
    uint8_t  bBitDepthLuma;
    uint8_t  bmSettings;
    uint8_t  bMaxNumberOfRefFramesPlus1;
    uint16_t bmRateControlModes;
    uint64_t bmLayoutPerStream;
} UVC_STREAM_CTRL_15;
#pragma pack(pop)

/* Complete 6-slot C++ compatible IKsControl vtable */
typedef struct _T1IKsControlVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IKsControl *This, REFIID riid, void **ppvObject);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IKsControl *This);
    ULONG   (STDMETHODCALLTYPE *Release)(IKsControl *This);
    HRESULT (STDMETHODCALLTYPE *KsProperty)(IKsControl *This, PKSPROPERTY Property, ULONG PropertyLength, LPVOID PropertyData, ULONG DataLength, ULONG *BytesReturned);
    HRESULT (STDMETHODCALLTYPE *KsMethod)(IKsControl *This, PKSMETHOD Method, ULONG MethodLength, LPVOID MethodData, ULONG DataLength, ULONG *BytesReturned);
    HRESULT (STDMETHODCALLTYPE *KsEvent)(IKsControl *This, PKSEVENT Event, ULONG EventLength, LPVOID EventData, ULONG DataLength, ULONG *BytesReturned);
} T1IKsControlVtbl;

static volatile LONG g_dllRef = 0;
static HMODULE g_hModule = NULL;

static void CamLog(const char *fmt, ...) {
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    OutputDebugStringA(msg);

    SYSTEMTIME st;
    GetLocalTime(&st);
    char line[640];
    int len = snprintf(line, sizeof(line), "%02u:%02u:%02u.%03u [pid=%lu tid=%lu] %s\r\n",
                       st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
                       GetCurrentProcessId(), GetCurrentThreadId(), msg);
    if (len <= 0) return;

    HANDLE hf = CreateFileW(T1_LOG_PATH, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(hf, line, (DWORD)len, &written, NULL);
        CloseHandle(hf);
    }
}

/* Forward declarations */
typedef struct _T1MFSource T1MFSource;
typedef struct _T1MFStream T1MFStream;

static HRESULT STDMETHODCALLTYPE Stream_QueryInterface(IMFMediaStream2 *iface, REFIID riid, void **ppv);
static ULONG   STDMETHODCALLTYPE Stream_AddRef(IMFMediaStream2 *iface);
static ULONG   STDMETHODCALLTYPE Stream_Release(IMFMediaStream2 *iface);

static HRESULT STDMETHODCALLTYPE Source_QueryInterface(IMFMediaSourceEx *iface, REFIID riid, void **ppv);
static ULONG   STDMETHODCALLTYPE Source_AddRef(IMFMediaSourceEx *iface);
static ULONG   STDMETHODCALLTYPE Source_Release(IMFMediaSourceEx *iface);
static HRESULT CreateT1MFSource(REFIID riid, void **ppv);

struct _T1MFStream {
    const IMFMediaStream2Vtbl *lpVtbl;
    const IMFAttributesVtbl   *lpStreamAttrsVtbl;
    const IMFGetServiceVtbl   *lpStreamGetServiceVtbl;
    const T1IKsControlVtbl    *lpStreamKsControlVtbl;
    volatile LONG              refCount;
    CRITICAL_SECTION           lock;
    IUnknown                  *ftm;
    T1MFSource                *parent;
    IMFAttributes             *attrs;
    IMFMediaEventQueue        *eventQueue;
    IMFStreamDescriptor       *sd;
    MF_STREAM_STATE            state;
    BOOL                       isShutdown;
    IUnknown                  *tokens[TOKEN_QUEUE_CAP];
    size_t                     tokHead;
    size_t                     tokTail;
    size_t                     tokCount;
};

struct _T1MFSource {
    const IMFMediaSourceExVtbl *lpVtbl;
    const IMFGetServiceVtbl    *lpGetServiceVtbl;
    const T1IKsControlVtbl     *lpKsControlVtbl;
    const IMFActivateVtbl      *lpActivateVtbl;
    const IMFShutdownVtbl      *lpShutdownVtbl;
    volatile LONG               refCount;
    CRITICAL_SECTION            lock;
    IUnknown                   *ftm;
    IMFAttributes              *attrs;
    IMFMediaEventQueue         *eventQueue;
    IMFPresentationDescriptor  *pd;
    T1MFStream                 *stream;
    BOOL                        isShutdown;
    BOOL                        isStarted;
    BOOL                        everStarted;
    int                         width;
    int                         height;
    HANDLE                      workerThread;
    HANDLE                      stopEvent;
};

/* =========================================================================
 * Thread-Safe H.264 Access Unit Ring Queue (Decouples USB Read from Decode)
 * ========================================================================= */
typedef struct _T1AuPacket {
    uint8_t *data;
    size_t   len;
    LONGLONG captureTs;
    BOOL     discontinuity;
} T1AuPacket;

typedef struct _T1AuQueue {
    CRITICAL_SECTION lock;
    HANDLE           semReady;
    T1AuPacket       slots[AU_RING_CAP];
    size_t           head;
    size_t           tail;
    size_t           count;
    BOOL             stopped;
    volatile LONG    errDrops;
    volatile LONG    truncDrops;
    volatile LONG    ringDrops;
    volatile LONG    idrResyncs;
} T1AuQueue;

static BOOL AuQueue_Init(T1AuQueue *q) {
    ZeroMemory(q, sizeof(*q));
    InitializeCriticalSection(&q->lock);
    q->semReady = CreateSemaphoreW(NULL, 0, AU_RING_CAP, NULL);
    if (!q->semReady) {
        DeleteCriticalSection(&q->lock);
        return FALSE;
    }
    return TRUE;
}

static void AuQueue_Stop(T1AuQueue *q) {
    EnterCriticalSection(&q->lock);
    q->stopped = TRUE;
    LeaveCriticalSection(&q->lock);
}

static BOOL AuQueue_Push(T1AuQueue *q, const uint8_t *data, size_t len, LONGLONG ts, BOOL discontinuity) {
    uint8_t *copy = (uint8_t *)malloc(len);
    if (!copy) {
        InterlockedIncrement(&q->ringDrops);
        return FALSE;
    }
    memcpy(copy, data, len);

    EnterCriticalSection(&q->lock);
    if (q->stopped || q->count >= AU_RING_CAP) {
        if (!q->stopped) {
            InterlockedIncrement(&q->ringDrops);
        }
        LeaveCriticalSection(&q->lock);
        free(copy);
        return FALSE;
    }

    q->slots[q->tail].data          = copy;
    q->slots[q->tail].len           = len;
    q->slots[q->tail].captureTs     = ts;
    q->slots[q->tail].discontinuity = discontinuity;
    q->tail = (q->tail + 1) % AU_RING_CAP;
    q->count++;
    LeaveCriticalSection(&q->lock);

    ReleaseSemaphore(q->semReady, 1, NULL);
    return TRUE;
}

static BOOL AuQueue_Pop(T1AuQueue *q, T1AuPacket *outPkt) {
    BOOL got = FALSE;
    EnterCriticalSection(&q->lock);
    if (q->count > 0) {
        *outPkt = q->slots[q->head];
        ZeroMemory(&q->slots[q->head], sizeof(T1AuPacket));
        q->head = (q->head + 1) % AU_RING_CAP;
        q->count--;
        got = TRUE;
    }
    LeaveCriticalSection(&q->lock);
    return got;
}

static void AuQueue_Destroy(T1AuQueue *q) {
    EnterCriticalSection(&q->lock);
    while (q->count > 0) {
        free(q->slots[q->head].data);
        ZeroMemory(&q->slots[q->head], sizeof(T1AuPacket));
        q->head = (q->head + 1) % AU_RING_CAP;
        q->count--;
    }
    LeaveCriticalSection(&q->lock);
    if (q->semReady) {
        CloseHandle(q->semReady);
        q->semReady = NULL;
    }
    DeleteCriticalSection(&q->lock);
}

/* =========================================================================
 * WinUSB + UVC 1.5 Helpers
 * ========================================================================= */
static BOOL OpenT1CameraWinUsb(HANDLE *outFile, WINUSB_INTERFACE_HANDLE *outMi00, WINUSB_INTERFACE_HANDLE *outMi01) {
    HDEVINFO devs = SetupDiGetClassDevsW(&GUID_DEVINTERFACE_T1_CAMERA, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    if (devs == INVALID_HANDLE_VALUE) {
        CamLog("OpenT1CameraWinUsb: SetupDiGetClassDevsW failed err=%lu", GetLastError());
        return FALSE;
    }

    SP_DEVICE_INTERFACE_DATA ifData;
    ZeroMemory(&ifData, sizeof(ifData));
    ifData.cbSize = sizeof(ifData);
    if (!SetupDiEnumDeviceInterfaces(devs, NULL, &GUID_DEVINTERFACE_T1_CAMERA, 0, &ifData)) {
        CamLog("OpenT1CameraWinUsb: SetupDiEnumDeviceInterfaces failed err=%lu", GetLastError());
        SetupDiDestroyDeviceInfoList(devs);
        return FALSE;
    }

    DWORD reqLen = 0;
    SetupDiGetDeviceInterfaceDetailW(devs, &ifData, NULL, 0, &reqLen, NULL);
    SP_DEVICE_INTERFACE_DETAIL_DATA_W *detail = (SP_DEVICE_INTERFACE_DETAIL_DATA_W *)malloc(reqLen);
    if (!detail) {
        SetupDiDestroyDeviceInfoList(devs);
        return FALSE;
    }
    detail->cbSize = sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W);
    if (!SetupDiGetDeviceInterfaceDetailW(devs, &ifData, detail, reqLen, NULL, NULL)) {
        CamLog("OpenT1CameraWinUsb: SetupDiGetDeviceInterfaceDetailW failed err=%lu", GetLastError());
        free(detail);
        SetupDiDestroyDeviceInfoList(devs);
        return FALSE;
    }

    HANDLE hf = CreateFileW(detail->DevicePath, GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                            FILE_FLAG_OVERLAPPED, NULL);
    free(detail);
    SetupDiDestroyDeviceInfoList(devs);
    if (hf == INVALID_HANDLE_VALUE) {
        CamLog("OpenT1CameraWinUsb: CreateFileW failed err=%lu", GetLastError());
        return FALSE;
    }

    WINUSB_INTERFACE_HANDLE h0 = NULL, h1 = NULL;
    if (!WinUsb_Initialize(hf, &h0)) {
        CamLog("OpenT1CameraWinUsb: WinUsb_Initialize failed err=%lu", GetLastError());
        CloseHandle(hf);
        return FALSE;
    }
    if (!WinUsb_GetAssociatedInterface(h0, 0, &h1)) {
        CamLog("OpenT1CameraWinUsb: WinUsb_GetAssociatedInterface failed err=%lu", GetLastError());
        WinUsb_Free(h0);
        CloseHandle(hf);
        return FALSE;
    }

    *outFile = hf;
    *outMi00 = h0;
    *outMi01 = h1;
    CamLog("OpenT1CameraWinUsb: opened MI_00 + MI_01 successfully");
    return TRUE;
}

static BOOL UvcCtrlXfer(WINUSB_INTERFACE_HANDLE hMi01, uint8_t reqType, uint8_t req, uint16_t val, void *buf, uint16_t len) {
    WINUSB_SETUP_PACKET pkt;
    pkt.RequestType = reqType;
    pkt.Request     = req;
    pkt.Value       = val;
    pkt.Index       = 0x0001;
    pkt.Length      = len;
    ULONG xfer = 0;
    return WinUsb_ControlTransfer(hMi01, pkt, (PUCHAR)buf, len, &xfer, NULL);
}

static BOOL SelectMftNv12Output(IMFTransform *mft) {
    for (DWORD i = 0; i < 16; i++) {
        IMFMediaType *mt = NULL;
        if (FAILED(IMFTransform_GetOutputAvailableType(mft, 0, i, &mt))) break;
        GUID sub = {0};
        IMFMediaType_GetGUID(mt, &MF_MT_SUBTYPE, &sub);
        if (IsEqualGUID(&sub, &MFVideoFormat_NV12)) {
            HRESULT hr = IMFTransform_SetOutputType(mft, 0, mt, 0);
            IMFMediaType_Release(mt);
            return SUCCEEDED(hr);
        }
        IMFMediaType_Release(mt);
    }
    return FALSE;
}

static HRESULT CreateNv12MediaType(int w, int h, IMFMediaType **ppMt) {
    IMFMediaType *mt = NULL;
    HRESULT hr = MFCreateMediaType(&mt);
    if (FAILED(hr)) return hr;

    UINT32 frameSize = (UINT32)(w * h * 3 / 2);
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);
    IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)(UINT32)w << 32) | (UINT64)(UINT32)h);
    IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_RATE, (30ULL << 32) | 1ULL);
    IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_RATE_RANGE_MIN, (30ULL << 32) | 1ULL);
    IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_RATE_RANGE_MAX, (30ULL << 32) | 1ULL);
    IMFMediaType_SetUINT64(mt, &MF_MT_PIXEL_ASPECT_RATIO, (1ULL << 32) | 1ULL);
    IMFMediaType_SetUINT32(mt, &MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    IMFMediaType_SetUINT32(mt, &MF_MT_ALL_SAMPLES_INDEPENDENT, TRUE);
    IMFMediaType_SetUINT32(mt, &MF_MT_FIXED_SIZE_SAMPLES, TRUE);
    IMFMediaType_SetUINT32(mt, &MF_MT_SAMPLE_SIZE, frameSize);
    IMFMediaType_SetUINT32(mt, &MF_MT_DEFAULT_STRIDE, (UINT32)w);
    IMFMediaType_SetUINT32(mt, &MF_MT_VIDEO_PRIMARIES, MFVideoPrimaries_BT709);
    IMFMediaType_SetUINT32(mt, &MF_MT_TRANSFER_FUNCTION, MFVideoTransFunc_709);
    IMFMediaType_SetUINT32(mt, &MF_MT_YUV_MATRIX, MFVideoTransferMatrix_BT709);

    *ppMt = mt;
    return S_OK;
}

/* =========================================================================
 * Stream Token Queue & Sample Delivery
 * ========================================================================= */
static void Stream_FlushTokens(T1MFStream *s) {
    EnterCriticalSection(&s->lock);
    while (s->tokCount > 0) {
        IUnknown *tok = s->tokens[s->tokHead];
        s->tokens[s->tokHead] = NULL;
        s->tokHead = (s->tokHead + 1) % TOKEN_QUEUE_CAP;
        s->tokCount--;
        if (tok) IUnknown_Release(tok);
    }
    s->tokHead = 0;
    s->tokTail = 0;
    LeaveCriticalSection(&s->lock);
}

static BOOL Stream_PopToken(T1MFStream *s, IUnknown **outTok) {
    BOOL got = FALSE;
    *outTok = NULL;
    EnterCriticalSection(&s->lock);
    if (!s->isShutdown && s->state == MF_STREAM_STATE_RUNNING && s->tokCount > 0) {
        *outTok = s->tokens[s->tokHead];
        s->tokens[s->tokHead] = NULL;
        s->tokHead = (s->tokHead + 1) % TOKEN_QUEUE_CAP;
        s->tokCount--;
        got = TRUE;
    }
    LeaveCriticalSection(&s->lock);
    return got;
}

static void DeliverDecodedNv12Sample(T1MFSource *src, IMFSample *decoded, int w, int h, int srcStride, LONGLONG frameNum, int burstDropped, const T1AuQueue *q) {
    IUnknown *tok = NULL;
    if (!Stream_PopToken(src->stream, &tok)) {
        return;
    }

    IMFMediaBuffer *inBuf = NULL;
    if (FAILED(IMFSample_ConvertToContiguousBuffer(decoded, &inBuf)) || !inBuf) {
        if (tok) IUnknown_Release(tok);
        return;
    }

    BYTE *srcPtr = NULL;
    DWORD srcLen = 0;
    if (FAILED(IMFMediaBuffer_Lock(inBuf, &srcPtr, NULL, &srcLen)) || !srcPtr) {
        IMFMediaBuffer_Release(inBuf);
        if (tok) IUnknown_Release(tok);
        return;
    }

    DWORD neededSrc = (DWORD)((size_t)srcStride * (size_t)h * 3 / 2);
    if (srcLen >= neededSrc) {
        DWORD tightBytes = (DWORD)(w * h * 3 / 2);
        IMFMediaBuffer *outBuf = NULL;
        IMFSample *outSample = NULL;
        if (SUCCEEDED(MFCreateMemoryBuffer(tightBytes, &outBuf)) && outBuf) {
            BYTE *dstPtr = NULL;
            if (SUCCEEDED(IMFMediaBuffer_Lock(outBuf, &dstPtr, NULL, NULL)) && dstPtr) {
                if (srcStride == w) {
                    memcpy(dstPtr, srcPtr, tightBytes);
                } else {
                    for (int y = 0; y < h; y++) {
                        memcpy(dstPtr + (size_t)y * (size_t)w,
                               srcPtr + (size_t)y * (size_t)srcStride,
                               (size_t)w);
                    }
                    const BYTE *srcUv = srcPtr + (size_t)srcStride * (size_t)h;
                    BYTE *dstUv = dstPtr + (size_t)w * (size_t)h;
                    for (int y = 0; y < (h / 2); y++) {
                        memcpy(dstUv + (size_t)y * (size_t)w,
                               srcUv + (size_t)y * (size_t)srcStride,
                               (size_t)w);
                    }
                }
                IMFMediaBuffer_Unlock(outBuf);
                IMFMediaBuffer_SetCurrentLength(outBuf, tightBytes);

                if (SUCCEEDED(MFCreateSample(&outSample)) && outSample) {
                    LONGLONG nowTs = MFGetSystemTime();
                    LONGLONG capTs = nowTs;
                    if (FAILED(IMFSample_GetSampleTime(decoded, &capTs)) || capTs <= 0 || capTs > nowTs) {
                        capTs = nowTs;
                    }
                    LONGLONG decodeMs = (nowTs - capTs) / 10000LL;

                    IMFSample_AddBuffer(outSample, outBuf);
                    IMFSample_SetSampleTime(outSample, capTs);
                    IMFSample_SetSampleDuration(outSample, 333333LL);
                    IMFSample_SetUINT32(outSample, &MFSampleExtension_CleanPoint, 1);
                    if (tok) {
                        IMFSample_SetUnknown(outSample, &MFSampleExtension_Token, tok);
                    }
                    IMFMediaEventQueue_QueueEventParamUnk(
                        src->stream->eventQueue, MEMediaSample, &GUID_NULL, S_OK, (IUnknown *)outSample);
                    if (frameNum <= 5 || (frameNum % 90) == 0) {
                        CamLog("Delivered NV12 frame #%lld (%dx%d, decode_ms=%lld, burst_drop=%d, usb_err=%ld, trunc=%ld, ring=%ld, resync=%ld)",
                               frameNum, w, h, decodeMs, burstDropped,
                               q->errDrops, q->truncDrops, q->ringDrops, q->idrResyncs);
                    }
                    IMFSample_Release(outSample);
                }
            }
            IMFMediaBuffer_Release(outBuf);
        }
    }

    IMFMediaBuffer_Unlock(inBuf);
    IMFMediaBuffer_Release(inBuf);
    if (tok) IUnknown_Release(tok);
}

/* =========================================================================
 * H.264 NAL Inspection & SPS VUI Zero-Reorder Patcher
 * ========================================================================= */
static BOOL AuStartsWithStartCode(const uint8_t *au, size_t len) {
    if (len < 4) return FALSE;
    if (au[0] == 0 && au[1] == 0 && au[2] == 1) return TRUE;
    if (len >= 5 && au[0] == 0 && au[1] == 0 && au[2] == 0 && au[3] == 1) return TRUE;
    return FALSE;
}

static BOOL AuContainsIdr(const uint8_t *au, size_t len) {
    size_t i = 0;
    while (i + 3 < len) {
        if (au[i] == 0 && au[i + 1] == 0) {
            size_t scLen = 0;
            if (au[i + 2] == 1) {
                scLen = 3;
            } else if (au[i + 2] == 0 && i + 4 < len && au[i + 3] == 1) {
                scLen = 4;
            }
            if (scLen > 0) {
                uint8_t nalType = au[i + scLen] & 0x1Fu;
                if (nalType == 5) return TRUE;
                i += scLen + 1;
                continue;
            }
        }
        i++;
    }
    return FALSE;
}

static size_t RewriteHighProfileSpsZeroReorder(const uint8_t *sps, size_t spsLen, uint8_t *out, size_t outCap) {
    if (spsLen < 12 || spsLen > 64 || sps[1] != 0x64 || outCap < spsLen + 16) {
        return 0;
    }
    int stopBitPos = -1;
    for (int byteIdx = (int)spsLen - 1; byteIdx >= 4 && stopBitPos < 0; byteIdx--) {
        if (sps[byteIdx] != 0) {
            for (int b = 0; b < 8; b++) {
                if ((sps[byteIdx] & (1u << b)) != 0) {
                    stopBitPos = byteIdx * 8 + (7 - b);
                    break;
                }
            }
        }
    }
    if (stopBitPos <= 32) return 0;

    int flagPos = stopBitPos - 1;
    uint8_t flagBit = (uint8_t)((sps[flagPos / 8] >> (7 - (flagPos % 8))) & 1u);
    if (flagBit != 0) return 0;

    uint8_t raw[80];
    ZeroMemory(raw, sizeof(raw));
    int bitLen = flagPos;
    int fullBytes = bitLen / 8;
    int remBits = bitLen % 8;
    memcpy(raw, sps, (size_t)fullBytes);
    if (remBits > 0) {
        uint8_t mask = (uint8_t)(0xFFu << (8 - remBits));
        raw[fullBytes] = (uint8_t)(sps[fullBytes] & mask);
    }

    /* Append VUI bitstream_restriction_flag=1, mv_over_pic_boundaries=1,
     * max_bytes_per_pic_denom=0, max_bits_per_mb_denom=0,
     * log2_max_mv_length_h/v=16, max_num_reorder_frames=0,
     * max_dec_frame_buffering=1, rbsp_stop_one_bit=1 */
    static const uint8_t kVuiRestrBits[27] = {
        1, 1, 1, 1,
        0, 0, 0, 0, 1, 0, 0, 0, 1,
        0, 0, 0, 0, 1, 0, 0, 0, 1,
        1, 0, 1, 0, 1
    };
    for (size_t i = 0; i < sizeof(kVuiRestrBits); i++) {
        if (kVuiRestrBits[i]) {
            raw[bitLen / 8] |= (uint8_t)(1u << (7 - (bitLen % 8)));
        }
        bitLen++;
    }
    size_t rawBytes = (size_t)((bitLen + 7) / 8);

    size_t outPos = 0;
    int zeroRun = 0;
    for (size_t i = 0; i < (size_t)fullBytes; i++) {
        if (outPos >= outCap) return 0;
        out[outPos++] = raw[i];
        zeroRun = (raw[i] == 0) ? (zeroRun + 1) : 0;
    }
    for (size_t i = (size_t)fullBytes; i < rawBytes; i++) {
        if (zeroRun >= 2 && raw[i] <= 3) {
            if (outPos >= outCap) return 0;
            out[outPos++] = 0x03;
            zeroRun = 0;
        }
        if (outPos >= outCap) return 0;
        out[outPos++] = raw[i];
        zeroRun = (raw[i] == 0) ? (zeroRun + 1) : 0;
    }
    return outPos;
}

static size_t PatchAuSpsZeroReorder(const uint8_t *au, size_t auLen, uint8_t **pTxBuf, size_t *pTxCap, BOOL *loggedOnce) {
    size_t needCap = auLen + 64;
    if (*pTxCap < needCap) {
        size_t newCap = needCap * 2;
        uint8_t *nb = (uint8_t *)realloc(*pTxBuf, newCap);
        if (!nb) return 0;
        *pTxBuf = nb;
        *pTxCap = newCap;
    }
    uint8_t *dst = *pTxBuf;
    size_t outPos = 0;
    size_t i = 0;

    while (i < auLen) {
        size_t scLen = 0;
        if (i + 3 < auLen && au[i] == 0 && au[i + 1] == 0 && au[i + 2] == 0 && au[i + 3] == 1) {
            scLen = 4;
        } else if (i + 2 < auLen && au[i] == 0 && au[i + 1] == 0 && au[i + 2] == 1) {
            scLen = 3;
        }
        if (scLen > 0) {
            size_t nalStart = i + scLen;
            size_t nalEnd = nalStart;
            while (nalEnd < auLen) {
                if (nalEnd + 3 < auLen && au[nalEnd] == 0 && au[nalEnd + 1] == 0 && au[nalEnd + 2] == 0 && au[nalEnd + 3] == 1) break;
                if (nalEnd + 2 < auLen && au[nalEnd] == 0 && au[nalEnd + 1] == 0 && au[nalEnd + 2] == 1) break;
                nalEnd++;
            }
            size_t nalLen = nalEnd - nalStart;
            if (outPos + scLen + nalLen + 64 > *pTxCap) {
                size_t newCap = (outPos + scLen + nalLen + 64) * 2;
                uint8_t *nb = (uint8_t *)realloc(*pTxBuf, newCap);
                if (!nb) return 0;
                *pTxBuf = nb;
                *pTxCap = newCap;
                dst = nb;
            }
            memcpy(dst + outPos, au + i, scLen);
            outPos += scLen;

            uint8_t patchedSps[96];
            size_t patchedLen = 0;
            if (nalLen >= 12 && (au[nalStart] & 0x1Fu) == 7) {
                patchedLen = RewriteHighProfileSpsZeroReorder(au + nalStart, nalLen, patchedSps, sizeof(patchedSps));
            }
            if (patchedLen > 0) {
                memcpy(dst + outPos, patchedSps, patchedLen);
                outPos += patchedLen;
                if (loggedOnce && !(*loggedOnce)) {
                    *loggedOnce = TRUE;
                    char hex[200];
                    int hpos = 0;
                    hex[0] = '\0';
                    for (size_t k = 0; k < patchedLen && hpos < (int)sizeof(hex) - 3; k++) {
                        int n = snprintf(hex + hpos, sizeof(hex) - (size_t)hpos, "%02X", patchedSps[k]);
                        if (n > 0) hpos += n;
                    }
                    CamLog("H264 SPS patched (%zu -> %zuB): %s", nalLen, patchedLen, hex);
                }
            } else if (nalLen > 0) {
                memcpy(dst + outPos, au + nalStart, nalLen);
                outPos += nalLen;
            }
            i = nalEnd;
        } else {
            dst[outPos++] = au[i++];
        }
    }
    return outPos;
}

/* =========================================================================
 * Dedicated High-Priority USB Bulk IN Reader Thread
 * ========================================================================= */
typedef struct _T1UsbReaderContext {
    WINUSB_INTERFACE_HANDLE hMi01;
    HANDLE                  stopEvents[2];
    DWORD                   usbBufCap;
    T1AuQueue              *queue;
} T1UsbReaderContext;

static DWORD WINAPI CameraUsbReaderProc(LPVOID param) {
    T1UsbReaderContext *ctx = (T1UsbReaderContext *)param;
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);

    uint8_t *usbBuf = (uint8_t *)malloc(ctx->usbBufCap);
    size_t auCap = 524288;
    uint8_t *auBuf = (uint8_t *)malloc(auCap);
    size_t auLen = 0;
    if (!usbBuf || !auBuf) {
        free(usbBuf);
        free(auBuf);
        return 1;
    }

    int curFid = -1;
    BOOL curCorrupt = FALSE;
    BOOL needIdr = TRUE;
    BOOL hadDrop = FALSE;

    while (WaitForMultipleObjects(2, ctx->stopEvents, FALSE, 0) == WAIT_TIMEOUT) {
        ULONG rx = 0;
        if (!WinUsb_ReadPipe(ctx->hMi01, EP_VIDEO_IN, usbBuf, ctx->usbBufCap, &rx, NULL)) {
            DWORD err = GetLastError();
            if (err == ERROR_SEM_TIMEOUT) continue;
            CamLog("CameraUsbReaderProc: WinUsb_ReadPipe ended err=%lu", err);
            break;
        }
        if (rx < 2) continue;

        uint8_t hlen  = usbBuf[0];
        uint8_t hinfo = usbBuf[1];
        if (hlen < 2 || hlen > rx) {
            curCorrupt = TRUE;
            auLen = 0;
            needIdr = TRUE;
            hadDrop = TRUE;
            InterlockedIncrement(&ctx->queue->errDrops);
            continue;
        }

        int fid    = hinfo & 0x01;
        int eof    = (hinfo >> 1) & 0x01;
        int errBit = (hinfo >> 6) & 0x01;

        /* FID toggled while previous AU had no EOF -> discard truncated previous AU and resync on IDR */
        if (curFid != -1 && fid != curFid) {
            if (auLen > 0) {
                InterlockedIncrement(&ctx->queue->truncDrops);
                auLen = 0;
                needIdr = TRUE;
                hadDrop = TRUE;
            }
            curCorrupt = FALSE;
        }
        curFid = fid;

        if (errBit) {
            curCorrupt = TRUE;
            auLen = 0;
            needIdr = TRUE;
            hadDrop = TRUE;
            InterlockedIncrement(&ctx->queue->errDrops);
            if (eof) {
                curFid = -1;
                curCorrupt = FALSE;
            }
            continue;
        }

        size_t payLen = rx - hlen;
        if (!curCorrupt && payLen > 0) {
            if (auLen + payLen > auCap) {
                size_t newCap = (auLen + payLen) * 2;
                uint8_t *nb = (uint8_t *)realloc(auBuf, newCap);
                if (!nb) {
                    curCorrupt = TRUE;
                    auLen = 0;
                    needIdr = TRUE;
                    hadDrop = TRUE;
                } else {
                    auBuf = nb;
                    auCap = newCap;
                }
            }
            if (!curCorrupt) {
                memcpy(auBuf + auLen, usbBuf + hlen, payLen);
                auLen += payLen;
            }
        }

        if (eof) {
            if (!curCorrupt && AuStartsWithStartCode(auBuf, auLen)) {
                BOOL isIdr = AuContainsIdr(auBuf, auLen);
                if (needIdr) {
                    if (isIdr) {
                        needIdr = FALSE;
                        if (hadDrop) {
                            InterlockedIncrement(&ctx->queue->idrResyncs);
                        }
                    }
                }
                if (!needIdr) {
                    BOOL disc = hadDrop;
                    if (AuQueue_Push(ctx->queue, auBuf, auLen, MFGetSystemTime(), disc)) {
                        hadDrop = FALSE;
                    } else {
                        needIdr = TRUE;
                        hadDrop = TRUE;
                    }
                }
            } else if (!curCorrupt && auLen > 0) {
                InterlockedIncrement(&ctx->queue->errDrops);
                needIdr = TRUE;
                hadDrop = TRUE;
            }
            auLen = 0;
            curFid = -1;
            curCorrupt = FALSE;
        }
    }

    free(usbBuf);
    free(auBuf);
    return 0;
}

/* =========================================================================
 * Background H.264 -> NV12 Decode & Delivery Worker Thread
 * ========================================================================= */
static DWORD WINAPI CameraMfWorkerProc(LPVOID param) {
    T1MFSource *src = (T1MFSource *)param;
    int targetW = src->width;
    int targetH = src->height;
    uint8_t frameIndex = (targetW == 1280 && targetH == 720) ? 1 : 2;
    int srcStride = targetW;

    CamLog("CameraMfWorkerProc starting (%dx%d, frameIndex=%u)", targetW, targetH, frameIndex);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    HANDLE hFile = INVALID_HANDLE_VALUE;
    WINUSB_INTERFACE_HANDLE hMi00 = NULL, hMi01 = NULL;
    IMFTransform *mft = NULL;
    HANDLE localStop = NULL;
    HANDLE readerThread = NULL;
    T1AuQueue auQueue;
    ZeroMemory(&auQueue, sizeof(auQueue));
    BOOL auQueueInit = FALSE;
    T1UsbReaderContext readerCtx;
    ZeroMemory(&readerCtx, sizeof(readerCtx));

    size_t txCap = 524288;
    uint8_t *txBuf = (uint8_t *)malloc(txCap);
    BOOL spsPatchedLogged = FALSE;

    if (!txBuf) goto cleanup;
    if (!AuQueue_Init(&auQueue)) goto cleanup;
    auQueueInit = TRUE;

    localStop = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!localStop) goto cleanup;

    if (!OpenT1CameraWinUsb(&hFile, &hMi00, &hMi01)) goto cleanup;

    UVC_STREAM_CTRL_15 ctrl;
    ZeroMemory(&ctrl, sizeof(ctrl));
    if (!UvcCtrlXfer(hMi01, 0xA1, UVC_GET_CUR, VS_PROBE_CONTROL, &ctrl, sizeof(ctrl))) {
        CamLog("UVC GET_CUR(PROBE) failed err=%lu", GetLastError());
        goto cleanup;
    }

    ctrl.bmHint          = 0x0001;
    ctrl.bFormatIndex    = 1;
    ctrl.bFrameIndex     = frameIndex;
    ctrl.dwFrameInterval = 333333;

    if (!UvcCtrlXfer(hMi01, 0x21, UVC_SET_CUR, VS_PROBE_CONTROL, &ctrl, sizeof(ctrl))) goto cleanup;
    if (!UvcCtrlXfer(hMi01, 0xA1, UVC_GET_CUR, VS_PROBE_CONTROL, &ctrl, sizeof(ctrl))) goto cleanup;
    if (!UvcCtrlXfer(hMi01, 0x21, UVC_SET_CUR, VS_COMMIT_CONTROL, &ctrl, sizeof(ctrl))) goto cleanup;

    ULONG pipeTimeout = 250;
    UCHAR autoClear = 1;
    WinUsb_SetPipePolicy(hMi01, EP_VIDEO_IN, PIPE_TRANSFER_TIMEOUT, sizeof(pipeTimeout), &pipeTimeout);
    WinUsb_SetPipePolicy(hMi01, EP_VIDEO_IN, AUTO_CLEAR_STALL, sizeof(autoClear), &autoClear);

    DWORD usbBufCap = 524288u;
    if (ctrl.dwMaxPayloadTransferSize > usbBufCap) {
        usbBufCap = (ctrl.dwMaxPayloadTransferSize + 511u) & ~511u;
    }
    CamLog("UVC committed (%dx%d): maxFrame=%luB maxPayload=%luB usbBuf=%luB",
           targetW, targetH,
           (unsigned long)ctrl.dwMaxVideoFrameSize,
           (unsigned long)ctrl.dwMaxPayloadTransferSize,
           (unsigned long)usbBufCap);

    HRESULT hr = CoCreateInstance(&CLSID_T1_CMSH264DecoderMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
    if (FAILED(hr) || !mft) {
        CamLog("CoCreateInstance(CMSH264DecoderMFT) failed hr=0x%08lX", hr);
        goto cleanup;
    }
    {
        IMFAttributes *mftAttrs = NULL;
        if (SUCCEEDED(IMFTransform_GetAttributes(mft, &mftAttrs)) && mftAttrs) {
            IMFAttributes_SetUINT32(mftAttrs, &T1_MF_LOW_LATENCY, 1);
            IMFAttributes_SetUINT32(mftAttrs, &T1_CODECAPI_AVDecNumWorkerThreads, 1);
            IMFAttributes_Release(mftAttrs);
        }
        ICodecAPI *codecApi = NULL;
        if (SUCCEEDED(IMFTransform_QueryInterface(mft, &T1_IID_ICodecAPI, (void **)&codecApi)) && codecApi) {
            VARIANT vLow;
            VariantInit(&vLow);
            vLow.vt = VT_UI4;
            vLow.ulVal = 1;
            ICodecAPI_SetValue(codecApi, &T1_MF_LOW_LATENCY, &vLow);
            ICodecAPI_Release(codecApi);
        }
    }

    IMFMediaType *inType = NULL;
    MFCreateMediaType(&inType);
    IMFMediaType_SetGUID(inType, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(inType, &MF_MT_SUBTYPE, &MFVideoFormat_H264);
    IMFMediaType_SetUINT64(inType, &MF_MT_FRAME_SIZE, ((UINT64)(UINT32)targetW << 32) | (UINT64)(UINT32)targetH);
    IMFMediaType_SetUINT64(inType, &MF_MT_FRAME_RATE, (30ULL << 32) | 1ULL);
    IMFMediaType_SetUINT32(inType, &MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    hr = IMFTransform_SetInputType(mft, 0, inType, 0);
    IMFMediaType_Release(inType);
    if (FAILED(hr) || !SelectMftNv12Output(mft)) {
        CamLog("MFT input/output setup failed hr=0x%08lX", hr);
        goto cleanup;
    }

    {
        IMFMediaType *curOut = NULL;
        if (SUCCEEDED(IMFTransform_GetOutputCurrentType(mft, 0, &curOut)) && curOut) {
            UINT32 st = 0;
            if (SUCCEEDED(IMFMediaType_GetUINT32(curOut, &MF_MT_DEFAULT_STRIDE, &st)) && (int)st >= targetW) {
                srcStride = (int)st;
            }
            IMFMediaType_Release(curOut);
        }
    }

    IMFTransform_ProcessMessage(mft, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
    IMFTransform_ProcessMessage(mft, MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);

    readerCtx.hMi01         = hMi01;
    readerCtx.stopEvents[0] = src->stopEvent;
    readerCtx.stopEvents[1] = localStop;
    readerCtx.usbBufCap     = usbBufCap;
    readerCtx.queue         = &auQueue;

    readerThread = CreateThread(NULL, 0, CameraUsbReaderProc, &readerCtx, 0, NULL);
    if (!readerThread) {
        CamLog("CreateThread(CameraUsbReaderProc) failed err=%lu", GetLastError());
        goto cleanup;
    }

    CamLog("Streaming loop active (%dx%d, srcStride=%d, dual-thread USB reader)", targetW, targetH, srcStride);

    HANDLE waitHandles[2] = { src->stopEvent, auQueue.semReady };
    LONGLONG frameNum = 0;

    while (WaitForSingleObject(src->stopEvent, 0) == WAIT_TIMEOUT) {
        DWORD wres = WaitForMultipleObjects(2, waitHandles, FALSE, 250);
        if (wres == WAIT_OBJECT_0) break;
        if (wres != WAIT_OBJECT_0 + 1) continue;

        T1AuPacket pkt;
        if (!AuQueue_Pop(&auQueue, &pkt)) continue;

        if (pkt.discontinuity) {
            IMFTransform_ProcessMessage(mft, MFT_MESSAGE_COMMAND_FLUSH, 0);
        }

        const uint8_t *feedPtr = pkt.data;
        size_t feedLen = pkt.len;
        size_t patchedLen = PatchAuSpsZeroReorder(pkt.data, pkt.len, &txBuf, &txCap, &spsPatchedLogged);
        if (patchedLen > 0) {
            feedPtr = txBuf;
            feedLen = patchedLen;
        }

        IMFMediaBuffer *inBuf = NULL;
        IMFSample *inSample = NULL;
        if (SUCCEEDED(MFCreateMemoryBuffer((DWORD)feedLen, &inBuf))) {
            BYTE *pDst = NULL;
            if (SUCCEEDED(IMFMediaBuffer_Lock(inBuf, &pDst, NULL, NULL))) {
                memcpy(pDst, feedPtr, feedLen);
                IMFMediaBuffer_Unlock(inBuf);
                IMFMediaBuffer_SetCurrentLength(inBuf, (DWORD)feedLen);
                if (SUCCEEDED(MFCreateSample(&inSample))) {
                    IMFSample_AddBuffer(inSample, inBuf);
                    IMFSample_SetSampleTime(inSample, pkt.captureTs);
                    IMFSample_SetSampleDuration(inSample, 333333LL);
                    if (pkt.discontinuity) {
                        IMFSample_SetUINT32(inSample, &MFSampleExtension_Discontinuity, 1);
                    }
                    IMFTransform_ProcessInput(mft, 0, inSample, 0);
                    IMFSample_Release(inSample);
                }
            }
            IMFMediaBuffer_Release(inBuf);
        }
        free(pkt.data);

        IMFSample *latestDecoded = NULL;
        int burstDropped = 0;
        for (;;) {
            MFT_OUTPUT_STREAM_INFO osi;
            ZeroMemory(&osi, sizeof(osi));
            IMFTransform_GetOutputStreamInfo(mft, 0, &osi);
            BOOL mftAlloc = (osi.dwFlags & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES) != 0;

            IMFSample *outSample = NULL;
            IMFMediaBuffer *outBuf = NULL;
            if (!mftAlloc) {
                DWORD sz = osi.cbSize > (DWORD)(targetW * targetH * 2) ? osi.cbSize : (DWORD)(targetW * targetH * 2);
                MFCreateMemoryBuffer(sz, &outBuf);
                MFCreateSample(&outSample);
                IMFSample_AddBuffer(outSample, outBuf);
            }

            MFT_OUTPUT_DATA_BUFFER odb;
            ZeroMemory(&odb, sizeof(odb));
            odb.pSample = outSample;
            DWORD status = 0;
            hr = IMFTransform_ProcessOutput(mft, 0, 1, &odb, &status);

            if (hr == MF_E_TRANSFORM_STREAM_CHANGE) {
                if (outSample) IMFSample_Release(outSample);
                if (outBuf) IMFMediaBuffer_Release(outBuf);
                SelectMftNv12Output(mft);
                IMFMediaType *curOut = NULL;
                if (SUCCEEDED(IMFTransform_GetOutputCurrentType(mft, 0, &curOut)) && curOut) {
                    UINT32 st = 0;
                    if (SUCCEEDED(IMFMediaType_GetUINT32(curOut, &MF_MT_DEFAULT_STRIDE, &st)) && (int)st >= targetW) {
                        srcStride = (int)st;
                    }
                    IMFMediaType_Release(curOut);
                }
                continue;
            }
            if (FAILED(hr)) {
                if (outSample) IMFSample_Release(outSample);
                if (outBuf) IMFMediaBuffer_Release(outBuf);
                break;
            }

            IMFSample *decoded = odb.pSample ? odb.pSample : outSample;
            if (decoded) {
                if (latestDecoded) {
                    IMFSample_Release(latestDecoded);
                    burstDropped++;
                }
                latestDecoded = decoded;
            }
            if (outBuf) IMFMediaBuffer_Release(outBuf);
        }

        if (latestDecoded) {
            frameNum++;
            DeliverDecodedNv12Sample(src, latestDecoded, targetW, targetH, srcStride, frameNum, burstDropped, &auQueue);
            IMFSample_Release(latestDecoded);
        }
    }

cleanup:
    if (localStop) SetEvent(localStop);
    if (auQueueInit) AuQueue_Stop(&auQueue);
    if (readerThread) {
        WaitForSingleObject(readerThread, 2000);
        CloseHandle(readerThread);
    }
    if (auQueueInit) {
        CamLog("CameraMfWorkerProc stopping (usb_err=%ld, trunc=%ld, ring=%ld, resync=%ld)",
               auQueue.errDrops, auQueue.truncDrops, auQueue.ringDrops, auQueue.idrResyncs);
        AuQueue_Destroy(&auQueue);
    } else {
        CamLog("CameraMfWorkerProc stopping and releasing MI_00");
    }
    if (localStop) CloseHandle(localStop);
    if (mft) {
        IMFTransform_ProcessMessage(mft, MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
        IMFTransform_ProcessMessage(mft, MFT_MESSAGE_NOTIFY_END_STREAMING, 0);
        IMFTransform_Release(mft);
    }
    if (hMi01) WinUsb_Free(hMi01);
    if (hMi00) WinUsb_Free(hMi00);
    if (hFile != INVALID_HANDLE_VALUE) CloseHandle(hFile);
    free(txBuf);
    CoUninitialize();
    return 0;
}

static void StopWorkerLocked(T1MFSource *self) {
    HANDLE th = self->workerThread;
    self->workerThread = NULL;
    if (th) {
        SetEvent(self->stopEvent);
        LeaveCriticalSection(&self->lock);
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
        EnterCriticalSection(&self->lock);
        ResetEvent(self->stopEvent);
    }
}

/* =========================================================================
 * IMFMediaStream2 + Secondary Interfaces on T1MFStream
 * ========================================================================= */
static HRESULT STDMETHODCALLTYPE Stream_QueryInterface(IMFMediaStream2 *iface, REFIID riid, void **ppv) {
    T1MFStream *self = (T1MFStream *)iface;
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) ||
        IsEqualIID(riid, &IID_IMFMediaEventGenerator) ||
        IsEqualIID(riid, &IID_IMFMediaStream) ||
        IsEqualIID(riid, &IID_IMFMediaStream2)) {
        *ppv = &self->lpVtbl;
        Stream_AddRef(iface);
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IMFAttributes)) {
        *ppv = &self->lpStreamAttrsVtbl;
        Stream_AddRef(iface);
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IMFGetService)) {
        *ppv = &self->lpStreamGetServiceVtbl;
        Stream_AddRef(iface);
        return S_OK;
    }
    if (IsEqualIID(riid, &T1_IID_IKsControl)) {
        *ppv = &self->lpStreamKsControlVtbl;
        Stream_AddRef(iface);
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IMarshal) && self->ftm) {
        return IUnknown_QueryInterface(self->ftm, riid, ppv);
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE Stream_AddRef(IMFMediaStream2 *iface) {
    T1MFStream *self = (T1MFStream *)iface;
    return (ULONG)InterlockedIncrement(&self->refCount);
}

static ULONG STDMETHODCALLTYPE Stream_Release(IMFMediaStream2 *iface) {
    T1MFStream *self = (T1MFStream *)iface;
    ULONG ref = (ULONG)InterlockedDecrement(&self->refCount);
    if (ref == 0) {
        Stream_FlushTokens(self);
        if (self->eventQueue) IMFMediaEventQueue_Release(self->eventQueue);
        if (self->sd) IMFStreamDescriptor_Release(self->sd);
        if (self->attrs) IMFAttributes_Release(self->attrs);
        if (self->ftm) IUnknown_Release(self->ftm);
        DeleteCriticalSection(&self->lock);
        free(self);
    }
    return ref;
}

static HRESULT STDMETHODCALLTYPE Stream_GetEvent(IMFMediaStream2 *iface, DWORD dwFlags, IMFMediaEvent **ppEvent) {
    T1MFStream *self = (T1MFStream *)iface;
    return IMFMediaEventQueue_GetEvent(self->eventQueue, dwFlags, ppEvent);
}

static HRESULT STDMETHODCALLTYPE Stream_BeginGetEvent(IMFMediaStream2 *iface, IMFAsyncCallback *pCallback, IUnknown *punkState) {
    T1MFStream *self = (T1MFStream *)iface;
    return IMFMediaEventQueue_BeginGetEvent(self->eventQueue, pCallback, punkState);
}

static HRESULT STDMETHODCALLTYPE Stream_EndGetEvent(IMFMediaStream2 *iface, IMFAsyncResult *pResult, IMFMediaEvent **ppEvent) {
    T1MFStream *self = (T1MFStream *)iface;
    return IMFMediaEventQueue_EndGetEvent(self->eventQueue, pResult, ppEvent);
}

static HRESULT STDMETHODCALLTYPE Stream_QueueEvent(IMFMediaStream2 *iface, MediaEventType met, REFGUID guidExtendedType, HRESULT hrStatus, const PROPVARIANT *pvValue) {
    T1MFStream *self = (T1MFStream *)iface;
    return IMFMediaEventQueue_QueueEventParamVar(self->eventQueue, met, guidExtendedType, hrStatus, pvValue);
}

static HRESULT STDMETHODCALLTYPE Stream_GetMediaSource(IMFMediaStream2 *iface, IMFMediaSource **ppMediaSource) {
    T1MFStream *self = (T1MFStream *)iface;
    if (!ppMediaSource) return E_POINTER;
    EnterCriticalSection(&self->lock);
    if (self->isShutdown || !self->parent) {
        LeaveCriticalSection(&self->lock);
        return MF_E_SHUTDOWN;
    }
    *ppMediaSource = (IMFMediaSource *)&self->parent->lpVtbl;
    IMFMediaSource_AddRef(*ppMediaSource);
    LeaveCriticalSection(&self->lock);
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE Stream_GetStreamDescriptor(IMFMediaStream2 *iface, IMFStreamDescriptor **ppStreamDescriptor) {
    T1MFStream *self = (T1MFStream *)iface;
    if (!ppStreamDescriptor) return E_POINTER;
    EnterCriticalSection(&self->lock);
    if (self->isShutdown) {
        LeaveCriticalSection(&self->lock);
        return MF_E_SHUTDOWN;
    }
    *ppStreamDescriptor = self->sd;
    IMFStreamDescriptor_AddRef(self->sd);
    LeaveCriticalSection(&self->lock);
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE Stream_RequestSample(IMFMediaStream2 *iface, IUnknown *pToken) {
    T1MFStream *self = (T1MFStream *)iface;
    EnterCriticalSection(&self->lock);
    if (self->isShutdown) {
        LeaveCriticalSection(&self->lock);
        return MF_E_SHUTDOWN;
    }
    if (self->state != MF_STREAM_STATE_RUNNING) {
        LeaveCriticalSection(&self->lock);
        return MF_E_INVALIDREQUEST;
    }
    if (self->tokCount >= TOKEN_QUEUE_CAP) {
        LeaveCriticalSection(&self->lock);
        return MF_E_NOTACCEPTING;
    }
    if (pToken) IUnknown_AddRef(pToken);
    self->tokens[self->tokTail] = pToken;
    self->tokTail = (self->tokTail + 1) % TOKEN_QUEUE_CAP;
    self->tokCount++;
    LeaveCriticalSection(&self->lock);
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE Stream_SetStreamState(IMFMediaStream2 *iface, MF_STREAM_STATE value) {
    T1MFStream *self = (T1MFStream *)iface;
    EnterCriticalSection(&self->lock);
    if (self->isShutdown) {
        LeaveCriticalSection(&self->lock);
        return MF_E_SHUTDOWN;
    }
    if (value == MF_STREAM_STATE_PAUSED) {
        LeaveCriticalSection(&self->lock);
        return MF_E_INVALID_STATE_TRANSITION;
    }
    self->state = value;
    LeaveCriticalSection(&self->lock);
    if (value == MF_STREAM_STATE_STOPPED) {
        Stream_FlushTokens(self);
    }
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE Stream_GetStreamState(IMFMediaStream2 *iface, MF_STREAM_STATE *value) {
    T1MFStream *self = (T1MFStream *)iface;
    if (!value) return E_POINTER;
    EnterCriticalSection(&self->lock);
    if (self->isShutdown) {
        LeaveCriticalSection(&self->lock);
        return MF_E_SHUTDOWN;
    }
    *value = self->state;
    LeaveCriticalSection(&self->lock);
    return S_OK;
}

static const IMFMediaStream2Vtbl g_streamVtbl = {
    Stream_QueryInterface, Stream_AddRef, Stream_Release,
    Stream_GetEvent, Stream_BeginGetEvent, Stream_EndGetEvent, Stream_QueueEvent,
    Stream_GetMediaSource, Stream_GetStreamDescriptor, Stream_RequestSample,
    Stream_SetStreamState, Stream_GetStreamState
};

/* Stream IMFAttributes, IMFGetService, IKsControl shims */
static inline T1MFStream *StreamFromAttrs(IMFAttributes *p) {
    return (T1MFStream *)((uint8_t *)p - offsetof(T1MFStream, lpStreamAttrsVtbl));
}
static inline T1MFStream *StreamFromGetService(IMFGetService *p) {
    return (T1MFStream *)((uint8_t *)p - offsetof(T1MFStream, lpStreamGetServiceVtbl));
}
static inline T1MFStream *StreamFromKsControl(IKsControl *p) {
    return (T1MFStream *)((uint8_t *)p - offsetof(T1MFStream, lpStreamKsControlVtbl));
}

static HRESULT STDMETHODCALLTYPE StmAttr_QueryInterface(IMFAttributes *p, REFIID r, void **ppv) { return Stream_QueryInterface((IMFMediaStream2 *)StreamFromAttrs(p), r, ppv); }
static ULONG   STDMETHODCALLTYPE StmAttr_AddRef(IMFAttributes *p) { return Stream_AddRef((IMFMediaStream2 *)StreamFromAttrs(p)); }
static ULONG   STDMETHODCALLTYPE StmAttr_Release(IMFAttributes *p) { return Stream_Release((IMFMediaStream2 *)StreamFromAttrs(p)); }
static HRESULT STDMETHODCALLTYPE StmAttr_GetItem(IMFAttributes *p, REFGUID k, PROPVARIANT *v) { return IMFAttributes_GetItem(StreamFromAttrs(p)->attrs, k, v); }
static HRESULT STDMETHODCALLTYPE StmAttr_GetItemType(IMFAttributes *p, REFGUID k, MF_ATTRIBUTE_TYPE *t) { return IMFAttributes_GetItemType(StreamFromAttrs(p)->attrs, k, t); }
static HRESULT STDMETHODCALLTYPE StmAttr_CompareItem(IMFAttributes *p, REFGUID k, REFPROPVARIANT v, BOOL *r) { return IMFAttributes_CompareItem(StreamFromAttrs(p)->attrs, k, v, r); }
static HRESULT STDMETHODCALLTYPE StmAttr_Compare(IMFAttributes *p, IMFAttributes *t, MF_ATTRIBUTES_MATCH_TYPE m, BOOL *r) { return IMFAttributes_Compare(StreamFromAttrs(p)->attrs, t, m, r); }
static HRESULT STDMETHODCALLTYPE StmAttr_GetUINT32(IMFAttributes *p, REFGUID k, UINT32 *v) { return IMFAttributes_GetUINT32(StreamFromAttrs(p)->attrs, k, v); }
static HRESULT STDMETHODCALLTYPE StmAttr_GetUINT64(IMFAttributes *p, REFGUID k, UINT64 *v) { return IMFAttributes_GetUINT64(StreamFromAttrs(p)->attrs, k, v); }
static HRESULT STDMETHODCALLTYPE StmAttr_GetDouble(IMFAttributes *p, REFGUID k, double *v) { return IMFAttributes_GetDouble(StreamFromAttrs(p)->attrs, k, v); }
static HRESULT STDMETHODCALLTYPE StmAttr_GetGUID(IMFAttributes *p, REFGUID k, GUID *v) { return IMFAttributes_GetGUID(StreamFromAttrs(p)->attrs, k, v); }
static HRESULT STDMETHODCALLTYPE StmAttr_GetStringLength(IMFAttributes *p, REFGUID k, UINT32 *l) { return IMFAttributes_GetStringLength(StreamFromAttrs(p)->attrs, k, l); }
static HRESULT STDMETHODCALLTYPE StmAttr_GetString(IMFAttributes *p, REFGUID k, LPWSTR w, UINT32 c, UINT32 *l) { return IMFAttributes_GetString(StreamFromAttrs(p)->attrs, k, w, c, l); }
static HRESULT STDMETHODCALLTYPE StmAttr_GetAllocatedString(IMFAttributes *p, REFGUID k, LPWSTR *w, UINT32 *l) { return IMFAttributes_GetAllocatedString(StreamFromAttrs(p)->attrs, k, w, l); }
static HRESULT STDMETHODCALLTYPE StmAttr_GetBlobSize(IMFAttributes *p, REFGUID k, UINT32 *s) { return IMFAttributes_GetBlobSize(StreamFromAttrs(p)->attrs, k, s); }
static HRESULT STDMETHODCALLTYPE StmAttr_GetBlob(IMFAttributes *p, REFGUID k, UINT8 *b, UINT32 c, UINT32 *s) { return IMFAttributes_GetBlob(StreamFromAttrs(p)->attrs, k, b, c, s); }
static HRESULT STDMETHODCALLTYPE StmAttr_GetAllocatedBlob(IMFAttributes *p, REFGUID k, UINT8 **b, UINT32 *s) { return IMFAttributes_GetAllocatedBlob(StreamFromAttrs(p)->attrs, k, b, s); }
static HRESULT STDMETHODCALLTYPE StmAttr_GetUnknown(IMFAttributes *p, REFGUID k, REFIID r, LPVOID *v) { return IMFAttributes_GetUnknown(StreamFromAttrs(p)->attrs, k, r, v); }
static HRESULT STDMETHODCALLTYPE StmAttr_SetItem(IMFAttributes *p, REFGUID k, REFPROPVARIANT v) { return IMFAttributes_SetItem(StreamFromAttrs(p)->attrs, k, v); }
static HRESULT STDMETHODCALLTYPE StmAttr_DeleteItem(IMFAttributes *p, REFGUID k) { return IMFAttributes_DeleteItem(StreamFromAttrs(p)->attrs, k); }
static HRESULT STDMETHODCALLTYPE StmAttr_DeleteAllItems(IMFAttributes *p) { return IMFAttributes_DeleteAllItems(StreamFromAttrs(p)->attrs); }
static HRESULT STDMETHODCALLTYPE StmAttr_SetUINT32(IMFAttributes *p, REFGUID k, UINT32 v) { return IMFAttributes_SetUINT32(StreamFromAttrs(p)->attrs, k, v); }
static HRESULT STDMETHODCALLTYPE StmAttr_SetUINT64(IMFAttributes *p, REFGUID k, UINT64 v) { return IMFAttributes_SetUINT64(StreamFromAttrs(p)->attrs, k, v); }
static HRESULT STDMETHODCALLTYPE StmAttr_SetDouble(IMFAttributes *p, REFGUID k, double v) { return IMFAttributes_SetDouble(StreamFromAttrs(p)->attrs, k, v); }
static HRESULT STDMETHODCALLTYPE StmAttr_SetGUID(IMFAttributes *p, REFGUID k, REFGUID v) { return IMFAttributes_SetGUID(StreamFromAttrs(p)->attrs, k, v); }
static HRESULT STDMETHODCALLTYPE StmAttr_SetString(IMFAttributes *p, REFGUID k, LPCWSTR v) { return IMFAttributes_SetString(StreamFromAttrs(p)->attrs, k, v); }
static HRESULT STDMETHODCALLTYPE StmAttr_SetBlob(IMFAttributes *p, REFGUID k, const UINT8 *b, UINT32 c) { return IMFAttributes_SetBlob(StreamFromAttrs(p)->attrs, k, b, c); }
static HRESULT STDMETHODCALLTYPE StmAttr_SetUnknown(IMFAttributes *p, REFGUID k, IUnknown *u) { return IMFAttributes_SetUnknown(StreamFromAttrs(p)->attrs, k, u); }
static HRESULT STDMETHODCALLTYPE StmAttr_LockStore(IMFAttributes *p) { return IMFAttributes_LockStore(StreamFromAttrs(p)->attrs); }
static HRESULT STDMETHODCALLTYPE StmAttr_UnlockStore(IMFAttributes *p) { return IMFAttributes_UnlockStore(StreamFromAttrs(p)->attrs); }
static HRESULT STDMETHODCALLTYPE StmAttr_GetCount(IMFAttributes *p, UINT32 *c) { return IMFAttributes_GetCount(StreamFromAttrs(p)->attrs, c); }
static HRESULT STDMETHODCALLTYPE StmAttr_GetItemByIndex(IMFAttributes *p, UINT32 i, GUID *k, PROPVARIANT *v) { return IMFAttributes_GetItemByIndex(StreamFromAttrs(p)->attrs, i, k, v); }
static HRESULT STDMETHODCALLTYPE StmAttr_CopyAllItems(IMFAttributes *p, IMFAttributes *d) { return IMFAttributes_CopyAllItems(StreamFromAttrs(p)->attrs, d); }

static const IMFAttributesVtbl g_streamAttrsVtbl = {
    StmAttr_QueryInterface, StmAttr_AddRef, StmAttr_Release,
    StmAttr_GetItem, StmAttr_GetItemType, StmAttr_CompareItem, StmAttr_Compare,
    StmAttr_GetUINT32, StmAttr_GetUINT64, StmAttr_GetDouble, StmAttr_GetGUID,
    StmAttr_GetStringLength, StmAttr_GetString, StmAttr_GetAllocatedString,
    StmAttr_GetBlobSize, StmAttr_GetBlob, StmAttr_GetAllocatedBlob, StmAttr_GetUnknown,
    StmAttr_SetItem, StmAttr_DeleteItem, StmAttr_DeleteAllItems,
    StmAttr_SetUINT32, StmAttr_SetUINT64, StmAttr_SetDouble, StmAttr_SetGUID,
    StmAttr_SetString, StmAttr_SetBlob, StmAttr_SetUnknown,
    StmAttr_LockStore, StmAttr_UnlockStore, StmAttr_GetCount, StmAttr_GetItemByIndex, StmAttr_CopyAllItems
};

static HRESULT STDMETHODCALLTYPE StmGS_QueryInterface(IMFGetService *p, REFIID r, void **ppv) { return Stream_QueryInterface((IMFMediaStream2 *)StreamFromGetService(p), r, ppv); }
static ULONG   STDMETHODCALLTYPE StmGS_AddRef(IMFGetService *p) { return Stream_AddRef((IMFMediaStream2 *)StreamFromGetService(p)); }
static ULONG   STDMETHODCALLTYPE StmGS_Release(IMFGetService *p) { return Stream_Release((IMFMediaStream2 *)StreamFromGetService(p)); }
static HRESULT STDMETHODCALLTYPE StmGS_GetService(IMFGetService *p, REFGUID guidService, REFIID riid, LPVOID *ppvObject) {
    (void)p; (void)guidService; (void)riid;
    if (!ppvObject) return E_POINTER;
    *ppvObject = NULL;
    return MF_E_UNSUPPORTED_SERVICE;
}
static const IMFGetServiceVtbl g_streamGetServiceVtbl = {
    StmGS_QueryInterface, StmGS_AddRef, StmGS_Release, StmGS_GetService
};

static HRESULT STDMETHODCALLTYPE StmKS_QueryInterface(IKsControl *p, REFIID r, void **ppv) { return Stream_QueryInterface((IMFMediaStream2 *)StreamFromKsControl(p), r, ppv); }
static ULONG   STDMETHODCALLTYPE StmKS_AddRef(IKsControl *p) { return Stream_AddRef((IMFMediaStream2 *)StreamFromKsControl(p)); }
static ULONG   STDMETHODCALLTYPE StmKS_Release(IKsControl *p) { return Stream_Release((IMFMediaStream2 *)StreamFromKsControl(p)); }
static HRESULT STDMETHODCALLTYPE StmKS_KsProperty(IKsControl *p, PKSPROPERTY Property, ULONG PropertyLength, LPVOID PropertyData, ULONG DataLength, ULONG *BytesReturned) {
    (void)p; (void)Property; (void)PropertyLength; (void)PropertyData; (void)DataLength;
    if (BytesReturned) *BytesReturned = 0;
    return HRESULT_FROM_WIN32(ERROR_SET_NOT_FOUND);
}
static HRESULT STDMETHODCALLTYPE StmKS_KsMethod(IKsControl *p, PKSMETHOD Method, ULONG MethodLength, LPVOID MethodData, ULONG DataLength, ULONG *BytesReturned) {
    (void)p; (void)Method; (void)MethodLength; (void)MethodData; (void)DataLength;
    if (BytesReturned) *BytesReturned = 0;
    return HRESULT_FROM_WIN32(ERROR_SET_NOT_FOUND);
}
static HRESULT STDMETHODCALLTYPE StmKS_KsEvent(IKsControl *p, PKSEVENT Event, ULONG EventLength, LPVOID EventData, ULONG DataLength, ULONG *BytesReturned) {
    (void)p; (void)Event; (void)EventLength; (void)EventData; (void)DataLength;
    if (BytesReturned) *BytesReturned = 0;
    return HRESULT_FROM_WIN32(ERROR_SET_NOT_FOUND);
}
static const T1IKsControlVtbl g_streamKsControlVtbl = {
    StmKS_QueryInterface, StmKS_AddRef, StmKS_Release, StmKS_KsProperty, StmKS_KsMethod, StmKS_KsEvent
};

/* =========================================================================
 * IMFMediaSourceEx Implementation
 * ========================================================================= */
static HRESULT STDMETHODCALLTYPE Source_QueryInterface(IMFMediaSourceEx *iface, REFIID riid, void **ppv) {
    T1MFSource *self = (T1MFSource *)iface;
    if (!ppv) return E_POINTER;

    if (IsEqualIID(riid, &IID_IUnknown) ||
        IsEqualIID(riid, &IID_IMFMediaEventGenerator) ||
        IsEqualIID(riid, &IID_IMFMediaSource) ||
        IsEqualIID(riid, &IID_IMFMediaSourceEx)) {
        *ppv = &self->lpVtbl;
        InterlockedIncrement(&self->refCount);
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IMFGetService)) {
        *ppv = &self->lpGetServiceVtbl;
        InterlockedIncrement(&self->refCount);
        return S_OK;
    }
    if (IsEqualIID(riid, &T1_IID_IKsControl)) {
        *ppv = &self->lpKsControlVtbl;
        InterlockedIncrement(&self->refCount);
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IMFActivate) ||
        IsEqualIID(riid, &IID_IMFAttributes)) {
        *ppv = &self->lpActivateVtbl;
        InterlockedIncrement(&self->refCount);
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IMFShutdown)) {
        *ppv = &self->lpShutdownVtbl;
        InterlockedIncrement(&self->refCount);
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IMarshal) && self->ftm) {
        return IUnknown_QueryInterface(self->ftm, riid, ppv);
    }

    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE Source_AddRef(IMFMediaSourceEx *iface) {
    T1MFSource *self = (T1MFSource *)iface;
    return (ULONG)InterlockedIncrement(&self->refCount);
}

static ULONG STDMETHODCALLTYPE Source_Release(IMFMediaSourceEx *iface) {
    T1MFSource *self = (T1MFSource *)iface;
    ULONG ref = (ULONG)InterlockedDecrement(&self->refCount);
    if (ref == 0) {
        EnterCriticalSection(&self->lock);
        StopWorkerLocked(self);
        LeaveCriticalSection(&self->lock);
        if (self->stream) {
            self->stream->parent = NULL;
            IMFMediaStream2_Release((IMFMediaStream2 *)self->stream);
        }
        if (self->pd) IMFPresentationDescriptor_Release(self->pd);
        if (self->eventQueue) IMFMediaEventQueue_Release(self->eventQueue);
        if (self->attrs) IMFAttributes_Release(self->attrs);
        if (self->stopEvent) CloseHandle(self->stopEvent);
        if (self->ftm) IUnknown_Release(self->ftm);
        DeleteCriticalSection(&self->lock);
        free(self);
        InterlockedDecrement(&g_dllRef);
    }
    return ref;
}

static HRESULT STDMETHODCALLTYPE Source_GetEvent(IMFMediaSourceEx *iface, DWORD dwFlags, IMFMediaEvent **ppEvent) {
    T1MFSource *self = (T1MFSource *)iface;
    return IMFMediaEventQueue_GetEvent(self->eventQueue, dwFlags, ppEvent);
}

static HRESULT STDMETHODCALLTYPE Source_BeginGetEvent(IMFMediaSourceEx *iface, IMFAsyncCallback *pCallback, IUnknown *punkState) {
    T1MFSource *self = (T1MFSource *)iface;
    return IMFMediaEventQueue_BeginGetEvent(self->eventQueue, pCallback, punkState);
}

static HRESULT STDMETHODCALLTYPE Source_EndGetEvent(IMFMediaSourceEx *iface, IMFAsyncResult *pResult, IMFMediaEvent **ppEvent) {
    T1MFSource *self = (T1MFSource *)iface;
    return IMFMediaEventQueue_EndGetEvent(self->eventQueue, pResult, ppEvent);
}

static HRESULT STDMETHODCALLTYPE Source_QueueEvent(IMFMediaSourceEx *iface, MediaEventType met, REFGUID guidExtendedType, HRESULT hrStatus, const PROPVARIANT *pvValue) {
    T1MFSource *self = (T1MFSource *)iface;
    return IMFMediaEventQueue_QueueEventParamVar(self->eventQueue, met, guidExtendedType, hrStatus, pvValue);
}

static HRESULT STDMETHODCALLTYPE Source_GetCharacteristics(IMFMediaSourceEx *iface, DWORD *pdwCharacteristics) {
    T1MFSource *self = (T1MFSource *)iface;
    if (!pdwCharacteristics) return E_POINTER;
    if (self->isShutdown) return MF_E_SHUTDOWN;
    *pdwCharacteristics = MFMEDIASOURCE_IS_LIVE;
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE Source_CreatePresentationDescriptor(IMFMediaSourceEx *iface, IMFPresentationDescriptor **ppPresentationDescriptor) {
    T1MFSource *self = (T1MFSource *)iface;
    if (!ppPresentationDescriptor) return E_POINTER;
    EnterCriticalSection(&self->lock);
    if (self->isShutdown) {
        LeaveCriticalSection(&self->lock);
        return MF_E_SHUTDOWN;
    }
    HRESULT hr = IMFPresentationDescriptor_Clone(self->pd, ppPresentationDescriptor);
    LeaveCriticalSection(&self->lock);
    return hr;
}

static HRESULT STDMETHODCALLTYPE Source_Start(IMFMediaSourceEx *iface, IMFPresentationDescriptor *pPresentationDescriptor, const GUID *pguidTimeFormat, const PROPVARIANT *pvarStartPosition) {
    T1MFSource *self = (T1MFSource *)iface;
    if (pguidTimeFormat && !IsEqualGUID(pguidTimeFormat, &GUID_NULL)) {
        return MF_E_UNSUPPORTED_TIME_FORMAT;
    }

    EnterCriticalSection(&self->lock);
    if (self->isShutdown) {
        LeaveCriticalSection(&self->lock);
        return MF_E_SHUTDOWN;
    }

    IMFPresentationDescriptor *pdUse = pPresentationDescriptor ? pPresentationDescriptor : self->pd;
    DWORD sdCount = 0;
    if (SUCCEEDED(IMFPresentationDescriptor_GetStreamDescriptorCount(pdUse, &sdCount)) && sdCount > 0) {
        BOOL selected = FALSE;
        IMFStreamDescriptor *sd = NULL;
        if (SUCCEEDED(IMFPresentationDescriptor_GetStreamDescriptorByIndex(pdUse, 0, &selected, &sd)) && sd) {
            IMFMediaTypeHandler *mth = NULL;
            if (SUCCEEDED(IMFStreamDescriptor_GetMediaTypeHandler(sd, &mth)) && mth) {
                IMFMediaType *curMt = NULL;
                if (SUCCEEDED(IMFMediaTypeHandler_GetCurrentMediaType(mth, &curMt)) && curMt) {
                    UINT64 fsize = 0;
                    if (SUCCEEDED(IMFMediaType_GetUINT64(curMt, &MF_MT_FRAME_SIZE, &fsize))) {
                        int w = (int)(fsize >> 32);
                        int h = (int)(fsize & 0xFFFFFFFFULL);
                        if ((w == 1280 && h == 720) || (w == 640 && h == 480)) {
                            self->width  = w;
                            self->height = h;
                        }
                    }
                    IMFMediaTypeHandler *ownMth = NULL;
                    if (SUCCEEDED(IMFStreamDescriptor_GetMediaTypeHandler(self->stream->sd, &ownMth)) && ownMth) {
                        IMFMediaTypeHandler_SetCurrentMediaType(ownMth, curMt);
                        IMFMediaTypeHandler_Release(ownMth);
                    }
                    IMFMediaType_Release(curMt);
                }
                IMFMediaTypeHandler_Release(mth);
            }
            IMFStreamDescriptor_Release(sd);
        }
    }

    StopWorkerLocked(self);
    Stream_FlushTokens(self->stream);

    EnterCriticalSection(&self->stream->lock);
    self->stream->state = MF_STREAM_STATE_RUNNING;
    LeaveCriticalSection(&self->stream->lock);

    BOOL wasEverStarted = self->everStarted;
    self->isStarted   = TRUE;
    self->everStarted = TRUE;

    PROPVARIANT varEmpty;
    PropVariantInit(&varEmpty);
    const PROPVARIANT *pPos = pvarStartPosition ? pvarStartPosition : &varEmpty;

    IMFMediaEventQueue_QueueEventParamVar(self->eventQueue, MESourceStarted, &GUID_NULL, S_OK, pPos);
    IMFMediaEventQueue_QueueEventParamUnk(
        self->eventQueue,
        wasEverStarted ? MEUpdatedStream : MENewStream,
        &GUID_NULL, S_OK, (IUnknown *)&self->stream->lpVtbl);
    IMFMediaEventQueue_QueueEventParamVar(self->stream->eventQueue, MEStreamStarted, &GUID_NULL, S_OK, pPos);

    self->workerThread = CreateThread(NULL, 0, CameraMfWorkerProc, self, 0, NULL);
    LeaveCriticalSection(&self->lock);
    CamLog("Source_Start completed (%dx%d)", self->width, self->height);
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE Source_Stop(IMFMediaSourceEx *iface) {
    T1MFSource *self = (T1MFSource *)iface;
    EnterCriticalSection(&self->lock);
    if (self->isShutdown) {
        LeaveCriticalSection(&self->lock);
        return MF_E_SHUTDOWN;
    }

    StopWorkerLocked(self);
    Stream_FlushTokens(self->stream);

    EnterCriticalSection(&self->stream->lock);
    self->stream->state = MF_STREAM_STATE_STOPPED;
    LeaveCriticalSection(&self->stream->lock);
    self->isStarted = FALSE;

    PROPVARIANT varEmpty;
    PropVariantInit(&varEmpty);
    IMFMediaEventQueue_QueueEventParamVar(self->stream->eventQueue, MEStreamStopped, &GUID_NULL, S_OK, &varEmpty);
    IMFMediaEventQueue_QueueEventParamVar(self->eventQueue, MESourceStopped, &GUID_NULL, S_OK, &varEmpty);

    LeaveCriticalSection(&self->lock);
    CamLog("Source_Stop completed");
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE Source_Pause(IMFMediaSourceEx *iface) {
    (void)iface;
    return MF_E_INVALID_STATE_TRANSITION;
}

static HRESULT STDMETHODCALLTYPE Source_Shutdown(IMFMediaSourceEx *iface) {
    T1MFSource *self = (T1MFSource *)iface;
    EnterCriticalSection(&self->lock);
    if (!self->isShutdown) {
        self->isShutdown = TRUE;
        self->isStarted  = FALSE;
        StopWorkerLocked(self);
        if (self->stream) {
            EnterCriticalSection(&self->stream->lock);
            self->stream->isShutdown = TRUE;
            self->stream->state = MF_STREAM_STATE_STOPPED;
            LeaveCriticalSection(&self->stream->lock);
            Stream_FlushTokens(self->stream);
            if (self->stream->eventQueue) IMFMediaEventQueue_Shutdown(self->stream->eventQueue);
        }
        if (self->eventQueue) IMFMediaEventQueue_Shutdown(self->eventQueue);
    }
    LeaveCriticalSection(&self->lock);
    CamLog("Source_Shutdown completed");
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE Source_GetSourceAttributes(IMFMediaSourceEx *iface, IMFAttributes **ppAttributes) {
    T1MFSource *self = (T1MFSource *)iface;
    if (!ppAttributes) return E_POINTER;
    if (self->isShutdown) return MF_E_SHUTDOWN;
    *ppAttributes = self->attrs;
    IMFAttributes_AddRef(self->attrs);
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE Source_GetStreamAttributes(IMFMediaSourceEx *iface, DWORD dwStreamIdentifier, IMFAttributes **ppAttributes) {
    T1MFSource *self = (T1MFSource *)iface;
    if (!ppAttributes) return E_POINTER;
    if (self->isShutdown) return MF_E_SHUTDOWN;
    if (dwStreamIdentifier != 0 || !self->stream) return MF_E_INVALIDSTREAMNUMBER;
    *ppAttributes = self->stream->attrs;
    IMFAttributes_AddRef(self->stream->attrs);
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE Source_SetD3DManager(IMFMediaSourceEx *iface, IUnknown *pManager) {
    (void)iface;
    (void)pManager;
    return S_OK;
}

static const IMFMediaSourceExVtbl g_sourceVtbl = {
    Source_QueryInterface, Source_AddRef, Source_Release,
    Source_GetEvent, Source_BeginGetEvent, Source_EndGetEvent, Source_QueueEvent,
    Source_GetCharacteristics, Source_CreatePresentationDescriptor,
    Source_Start, Source_Stop, Source_Pause, Source_Shutdown,
    Source_GetSourceAttributes, Source_GetStreamAttributes, Source_SetD3DManager
};

/* =========================================================================
 * Secondary Interfaces on T1MFSource (IMFGetService, IKsControl, IMFActivate, IMFShutdown)
 * ========================================================================= */
static inline T1MFSource *SourceFromGetService(IMFGetService *p) {
    return (T1MFSource *)((uint8_t *)p - offsetof(T1MFSource, lpGetServiceVtbl));
}
static inline T1MFSource *SourceFromKsControl(IKsControl *p) {
    return (T1MFSource *)((uint8_t *)p - offsetof(T1MFSource, lpKsControlVtbl));
}
static inline T1MFSource *SourceFromActivate(IMFActivate *p) {
    return (T1MFSource *)((uint8_t *)p - offsetof(T1MFSource, lpActivateVtbl));
}
static inline T1MFSource *SourceFromShutdown(IMFShutdown *p) {
    return (T1MFSource *)((uint8_t *)p - offsetof(T1MFSource, lpShutdownVtbl));
}

static HRESULT STDMETHODCALLTYPE GS_QueryInterface(IMFGetService *p, REFIID r, void **ppv) { return Source_QueryInterface((IMFMediaSourceEx *)SourceFromGetService(p), r, ppv); }
static ULONG   STDMETHODCALLTYPE GS_AddRef(IMFGetService *p) { return Source_AddRef((IMFMediaSourceEx *)SourceFromGetService(p)); }
static ULONG   STDMETHODCALLTYPE GS_Release(IMFGetService *p) { return Source_Release((IMFMediaSourceEx *)SourceFromGetService(p)); }
static HRESULT STDMETHODCALLTYPE GS_GetService(IMFGetService *p, REFGUID guidService, REFIID riid, LPVOID *ppvObject) {
    (void)p; (void)guidService; (void)riid;
    if (!ppvObject) return E_POINTER;
    *ppvObject = NULL;
    return MF_E_UNSUPPORTED_SERVICE;
}
static const IMFGetServiceVtbl g_getServiceVtbl = {
    GS_QueryInterface, GS_AddRef, GS_Release, GS_GetService
};

static HRESULT STDMETHODCALLTYPE KS_QueryInterface(IKsControl *p, REFIID r, void **ppv) { return Source_QueryInterface((IMFMediaSourceEx *)SourceFromKsControl(p), r, ppv); }
static ULONG   STDMETHODCALLTYPE KS_AddRef(IKsControl *p) { return Source_AddRef((IMFMediaSourceEx *)SourceFromKsControl(p)); }
static ULONG   STDMETHODCALLTYPE KS_Release(IKsControl *p) { return Source_Release((IMFMediaSourceEx *)SourceFromKsControl(p)); }
static HRESULT STDMETHODCALLTYPE KS_KsProperty(IKsControl *p, PKSPROPERTY Property, ULONG PropertyLength, LPVOID PropertyData, ULONG DataLength, ULONG *BytesReturned) {
    (void)p; (void)Property; (void)PropertyLength; (void)PropertyData; (void)DataLength;
    if (BytesReturned) *BytesReturned = 0;
    return HRESULT_FROM_WIN32(ERROR_SET_NOT_FOUND);
}
static HRESULT STDMETHODCALLTYPE KS_KsMethod(IKsControl *p, PKSMETHOD Method, ULONG MethodLength, LPVOID MethodData, ULONG DataLength, ULONG *BytesReturned) {
    (void)p; (void)Method; (void)MethodLength; (void)MethodData; (void)DataLength;
    if (BytesReturned) *BytesReturned = 0;
    return HRESULT_FROM_WIN32(ERROR_SET_NOT_FOUND);
}
static HRESULT STDMETHODCALLTYPE KS_KsEvent(IKsControl *p, PKSEVENT Event, ULONG EventLength, LPVOID EventData, ULONG DataLength, ULONG *BytesReturned) {
    (void)p; (void)Event; (void)EventLength; (void)EventData; (void)DataLength;
    if (BytesReturned) *BytesReturned = 0;
    return HRESULT_FROM_WIN32(ERROR_SET_NOT_FOUND);
}
static const T1IKsControlVtbl g_ksControlVtbl = {
    KS_QueryInterface, KS_AddRef, KS_Release, KS_KsProperty, KS_KsMethod, KS_KsEvent
};

static HRESULT STDMETHODCALLTYPE SD_QueryInterface(IMFShutdown *p, REFIID r, void **ppv) { return Source_QueryInterface((IMFMediaSourceEx *)SourceFromShutdown(p), r, ppv); }
static ULONG   STDMETHODCALLTYPE SD_AddRef(IMFShutdown *p) { return Source_AddRef((IMFMediaSourceEx *)SourceFromShutdown(p)); }
static ULONG   STDMETHODCALLTYPE SD_Release(IMFShutdown *p) { return Source_Release((IMFMediaSourceEx *)SourceFromShutdown(p)); }
static HRESULT STDMETHODCALLTYPE SD_Shutdown(IMFShutdown *p) { return Source_Shutdown((IMFMediaSourceEx *)SourceFromShutdown(p)); }
static HRESULT STDMETHODCALLTYPE SD_GetShutdownStatus(IMFShutdown *p, MFSHUTDOWN_STATUS *pStatus) {
    T1MFSource *self = SourceFromShutdown(p);
    if (!pStatus) return E_POINTER;
    if (!self->isShutdown) return MF_E_INVALIDREQUEST;
    *pStatus = MFSHUTDOWN_COMPLETED;
    return S_OK;
}
static const IMFShutdownVtbl g_shutdownVtbl = {
    SD_QueryInterface, SD_AddRef, SD_Release, SD_Shutdown, SD_GetShutdownStatus
};

static HRESULT STDMETHODCALLTYPE Act_QueryInterface(IMFActivate *p, REFIID r, void **ppv) { return Source_QueryInterface((IMFMediaSourceEx *)SourceFromActivate(p), r, ppv); }
static ULONG   STDMETHODCALLTYPE Act_AddRef(IMFActivate *p) { return Source_AddRef((IMFMediaSourceEx *)SourceFromActivate(p)); }
static ULONG   STDMETHODCALLTYPE Act_Release(IMFActivate *p) { return Source_Release((IMFMediaSourceEx *)SourceFromActivate(p)); }
static HRESULT STDMETHODCALLTYPE Act_GetItem(IMFActivate *p, REFGUID k, PROPVARIANT *v) { return IMFAttributes_GetItem(SourceFromActivate(p)->attrs, k, v); }
static HRESULT STDMETHODCALLTYPE Act_GetItemType(IMFActivate *p, REFGUID k, MF_ATTRIBUTE_TYPE *t) { return IMFAttributes_GetItemType(SourceFromActivate(p)->attrs, k, t); }
static HRESULT STDMETHODCALLTYPE Act_CompareItem(IMFActivate *p, REFGUID k, REFPROPVARIANT v, BOOL *r) { return IMFAttributes_CompareItem(SourceFromActivate(p)->attrs, k, v, r); }
static HRESULT STDMETHODCALLTYPE Act_Compare(IMFActivate *p, IMFAttributes *t, MF_ATTRIBUTES_MATCH_TYPE m, BOOL *r) { return IMFAttributes_Compare(SourceFromActivate(p)->attrs, t, m, r); }
static HRESULT STDMETHODCALLTYPE Act_GetUINT32(IMFActivate *p, REFGUID k, UINT32 *v) { return IMFAttributes_GetUINT32(SourceFromActivate(p)->attrs, k, v); }
static HRESULT STDMETHODCALLTYPE Act_GetUINT64(IMFActivate *p, REFGUID k, UINT64 *v) { return IMFAttributes_GetUINT64(SourceFromActivate(p)->attrs, k, v); }
static HRESULT STDMETHODCALLTYPE Act_GetDouble(IMFActivate *p, REFGUID k, double *v) { return IMFAttributes_GetDouble(SourceFromActivate(p)->attrs, k, v); }
static HRESULT STDMETHODCALLTYPE Act_GetGUID(IMFActivate *p, REFGUID k, GUID *v) { return IMFAttributes_GetGUID(SourceFromActivate(p)->attrs, k, v); }
static HRESULT STDMETHODCALLTYPE Act_GetStringLength(IMFActivate *p, REFGUID k, UINT32 *l) { return IMFAttributes_GetStringLength(SourceFromActivate(p)->attrs, k, l); }
static HRESULT STDMETHODCALLTYPE Act_GetString(IMFActivate *p, REFGUID k, LPWSTR w, UINT32 c, UINT32 *l) { return IMFAttributes_GetString(SourceFromActivate(p)->attrs, k, w, c, l); }
static HRESULT STDMETHODCALLTYPE Act_GetAllocatedString(IMFActivate *p, REFGUID k, LPWSTR *w, UINT32 *l) { return IMFAttributes_GetAllocatedString(SourceFromActivate(p)->attrs, k, w, l); }
static HRESULT STDMETHODCALLTYPE Act_GetBlobSize(IMFActivate *p, REFGUID k, UINT32 *s) { return IMFAttributes_GetBlobSize(SourceFromActivate(p)->attrs, k, s); }
static HRESULT STDMETHODCALLTYPE Act_GetBlob(IMFActivate *p, REFGUID k, UINT8 *b, UINT32 c, UINT32 *s) { return IMFAttributes_GetBlob(SourceFromActivate(p)->attrs, k, b, c, s); }
static HRESULT STDMETHODCALLTYPE Act_GetAllocatedBlob(IMFActivate *p, REFGUID k, UINT8 **b, UINT32 *s) { return IMFAttributes_GetAllocatedBlob(SourceFromActivate(p)->attrs, k, b, s); }
static HRESULT STDMETHODCALLTYPE Act_GetUnknown(IMFActivate *p, REFGUID k, REFIID r, LPVOID *v) { return IMFAttributes_GetUnknown(SourceFromActivate(p)->attrs, k, r, v); }
static HRESULT STDMETHODCALLTYPE Act_SetItem(IMFActivate *p, REFGUID k, REFPROPVARIANT v) { return IMFAttributes_SetItem(SourceFromActivate(p)->attrs, k, v); }
static HRESULT STDMETHODCALLTYPE Act_DeleteItem(IMFActivate *p, REFGUID k) { return IMFAttributes_DeleteItem(SourceFromActivate(p)->attrs, k); }
static HRESULT STDMETHODCALLTYPE Act_DeleteAllItems(IMFActivate *p) { return IMFAttributes_DeleteAllItems(SourceFromActivate(p)->attrs); }
static HRESULT STDMETHODCALLTYPE Act_SetUINT32(IMFActivate *p, REFGUID k, UINT32 v) { return IMFAttributes_SetUINT32(SourceFromActivate(p)->attrs, k, v); }
static HRESULT STDMETHODCALLTYPE Act_SetUINT64(IMFActivate *p, REFGUID k, UINT64 v) { return IMFAttributes_SetUINT64(SourceFromActivate(p)->attrs, k, v); }
static HRESULT STDMETHODCALLTYPE Act_SetDouble(IMFActivate *p, REFGUID k, double v) { return IMFAttributes_SetDouble(SourceFromActivate(p)->attrs, k, v); }
static HRESULT STDMETHODCALLTYPE Act_SetGUID(IMFActivate *p, REFGUID k, REFGUID v) { return IMFAttributes_SetGUID(SourceFromActivate(p)->attrs, k, v); }
static HRESULT STDMETHODCALLTYPE Act_SetString(IMFActivate *p, REFGUID k, LPCWSTR v) { return IMFAttributes_SetString(SourceFromActivate(p)->attrs, k, v); }
static HRESULT STDMETHODCALLTYPE Act_SetBlob(IMFActivate *p, REFGUID k, const UINT8 *b, UINT32 c) { return IMFAttributes_SetBlob(SourceFromActivate(p)->attrs, k, b, c); }
static HRESULT STDMETHODCALLTYPE Act_SetUnknown(IMFActivate *p, REFGUID k, IUnknown *u) { return IMFAttributes_SetUnknown(SourceFromActivate(p)->attrs, k, u); }
static HRESULT STDMETHODCALLTYPE Act_LockStore(IMFActivate *p) { return IMFAttributes_LockStore(SourceFromActivate(p)->attrs); }
static HRESULT STDMETHODCALLTYPE Act_UnlockStore(IMFActivate *p) { return IMFAttributes_UnlockStore(SourceFromActivate(p)->attrs); }
static HRESULT STDMETHODCALLTYPE Act_GetCount(IMFActivate *p, UINT32 *c) { return IMFAttributes_GetCount(SourceFromActivate(p)->attrs, c); }
static HRESULT STDMETHODCALLTYPE Act_GetItemByIndex(IMFActivate *p, UINT32 i, GUID *k, PROPVARIANT *v) { return IMFAttributes_GetItemByIndex(SourceFromActivate(p)->attrs, i, k, v); }
static HRESULT STDMETHODCALLTYPE Act_CopyAllItems(IMFActivate *p, IMFAttributes *d) { return IMFAttributes_CopyAllItems(SourceFromActivate(p)->attrs, d); }
static HRESULT STDMETHODCALLTYPE Act_ActivateObject(IMFActivate *p, REFIID riid, void **ppv) {
    return Source_QueryInterface((IMFMediaSourceEx *)SourceFromActivate(p), riid, ppv);
}
static HRESULT STDMETHODCALLTYPE Act_ShutdownObject(IMFActivate *p) {
    return Source_Shutdown((IMFMediaSourceEx *)SourceFromActivate(p));
}
static HRESULT STDMETHODCALLTYPE Act_DetachObject(IMFActivate *p) {
    (void)p;
    return S_OK;
}

static const IMFActivateVtbl g_activateVtbl = {
    Act_QueryInterface, Act_AddRef, Act_Release,
    Act_GetItem, Act_GetItemType, Act_CompareItem, Act_Compare,
    Act_GetUINT32, Act_GetUINT64, Act_GetDouble, Act_GetGUID,
    Act_GetStringLength, Act_GetString, Act_GetAllocatedString,
    Act_GetBlobSize, Act_GetBlob, Act_GetAllocatedBlob, Act_GetUnknown,
    Act_SetItem, Act_DeleteItem, Act_DeleteAllItems,
    Act_SetUINT32, Act_SetUINT64, Act_SetDouble, Act_SetGUID,
    Act_SetString, Act_SetBlob, Act_SetUnknown,
    Act_LockStore, Act_UnlockStore, Act_GetCount, Act_GetItemByIndex, Act_CopyAllItems,
    Act_ActivateObject, Act_ShutdownObject, Act_DetachObject
};

/* =========================================================================
 * Object Construction
 * ========================================================================= */
static HRESULT CreateT1MFSource(REFIID riid, void **ppv) {
    if (!ppv) return E_POINTER;
    *ppv = NULL;

    HRESULT hr = MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET);
    if (FAILED(hr)) return hr;

    T1MFSource *src = (T1MFSource *)calloc(1, sizeof(T1MFSource));
    T1MFStream *stm = (T1MFStream *)calloc(1, sizeof(T1MFStream));
    if (!src || !stm) {
        free(src);
        free(stm);
        return E_OUTOFMEMORY;
    }

    src->lpVtbl           = &g_sourceVtbl;
    src->lpGetServiceVtbl = &g_getServiceVtbl;
    src->lpKsControlVtbl  = &g_ksControlVtbl;
    src->lpActivateVtbl   = &g_activateVtbl;
    src->lpShutdownVtbl   = &g_shutdownVtbl;
    src->refCount         = 1;
    src->width            = 1280;
    src->height           = 720;
    InitializeCriticalSection(&src->lock);

    stm->lpVtbl                 = &g_streamVtbl;
    stm->lpStreamAttrsVtbl      = &g_streamAttrsVtbl;
    stm->lpStreamGetServiceVtbl = &g_streamGetServiceVtbl;
    stm->lpStreamKsControlVtbl  = &g_streamKsControlVtbl;
    stm->refCount               = 1;
    stm->parent                 = src;
    stm->state                  = MF_STREAM_STATE_STOPPED;
    InitializeCriticalSection(&stm->lock);
    src->stream = stm;

    InterlockedIncrement(&g_dllRef);

    CoCreateFreeThreadedMarshaler((IUnknown *)&src->lpVtbl, &src->ftm);
    CoCreateFreeThreadedMarshaler((IUnknown *)&stm->lpVtbl, &stm->ftm);

    src->stopEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!src->stopEvent) goto fail;

    if (FAILED(MFCreateAttributes(&src->attrs, 16))) goto fail;
    IMFAttributes_SetGUID(src->attrs, &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE, &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_GUID);
    IMFAttributes_SetGUID(src->attrs, &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_CATEGORY, &T1_KSCATEGORY_VIDEO_CAMERA);
    IMFAttributes_SetString(src->attrs, &MF_DEVSOURCE_ATTRIBUTE_FRIENDLY_NAME, L"Apple T1 FaceTime HD Camera");

    if (FAILED(MFCreateAttributes(&stm->attrs, 16))) goto fail;
    IMFAttributes_SetUINT32(stm->attrs, &T1_MF_DEVICESTREAM_STREAM_ID, 0);
    IMFAttributes_SetGUID(stm->attrs, &T1_MF_DEVICESTREAM_STREAM_CATEGORY, &T1_PINNAME_VIDEO_CAPTURE);
    IMFAttributes_SetUINT32(stm->attrs, &T1_MF_DEVICESTREAM_FRAMESERVER_SHARED, 1);
    IMFAttributes_SetUINT32(stm->attrs, &T1_MF_DEVICESTREAM_ATTRIBUTE_FRAMESOURCE_TYPES, 1);

    if (FAILED(MFCreateEventQueue(&src->eventQueue))) goto fail;
    if (FAILED(MFCreateEventQueue(&stm->eventQueue))) goto fail;

    IMFMediaType *types[2] = { NULL, NULL };
    if (FAILED(CreateNv12MediaType(1280, 720, &types[0]))) goto fail;
    if (FAILED(CreateNv12MediaType(640, 480, &types[1]))) {
        IMFMediaType_Release(types[0]);
        goto fail;
    }

    hr = MFCreateStreamDescriptor(0, 2, types, &stm->sd);
    if (SUCCEEDED(hr) && stm->sd) {
        IMFStreamDescriptor_SetUINT32(stm->sd, &T1_MF_DEVICESTREAM_STREAM_ID, 0);
        IMFStreamDescriptor_SetGUID(stm->sd, &T1_MF_DEVICESTREAM_STREAM_CATEGORY, &T1_PINNAME_VIDEO_CAPTURE);
        IMFStreamDescriptor_SetUINT32(stm->sd, &T1_MF_DEVICESTREAM_FRAMESERVER_SHARED, 1);
        IMFStreamDescriptor_SetUINT32(stm->sd, &T1_MF_DEVICESTREAM_ATTRIBUTE_FRAMESOURCE_TYPES, 1);

        IMFMediaTypeHandler *mth = NULL;
        if (SUCCEEDED(IMFStreamDescriptor_GetMediaTypeHandler(stm->sd, &mth)) && mth) {
            IMFMediaTypeHandler_SetCurrentMediaType(mth, types[0]);
            IMFMediaTypeHandler_Release(mth);
        }
    }
    IMFMediaType_Release(types[0]);
    IMFMediaType_Release(types[1]);
    if (FAILED(hr) || !stm->sd) goto fail;

    if (FAILED(MFCreatePresentationDescriptor(1, &stm->sd, &src->pd))) goto fail;
    IMFPresentationDescriptor_SelectStream(src->pd, 0);

    CamLog("CreateT1MFSource instantiated cleanly");
    hr = Source_QueryInterface((IMFMediaSourceEx *)src, riid, ppv);
    Source_Release((IMFMediaSourceEx *)src);
    return hr;

fail:
    Source_Release((IMFMediaSourceEx *)src);
    return E_FAIL;
}

/* =========================================================================
 * COM Class Factory & Registration Exports
 * ========================================================================= */
typedef struct _T1MFClassFactory {
    const IClassFactoryVtbl *lpVtbl;
} T1MFClassFactory;

static HRESULT STDMETHODCALLTYPE CF_QueryInterface(IClassFactory *iface, REFIID riid, void **ppv) {
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) {
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE CF_AddRef(IClassFactory *iface)  { (void)iface; return 2; }
static ULONG STDMETHODCALLTYPE CF_Release(IClassFactory *iface) { (void)iface; return 1; }
static HRESULT STDMETHODCALLTYPE CF_CreateInstance(IClassFactory *iface, IUnknown *pOuter, REFIID riid, void **ppv) {
    (void)iface;
    if (pOuter) return CLASS_E_NOAGGREGATION;
    return CreateT1MFSource(riid, ppv);
}
static HRESULT STDMETHODCALLTYPE CF_LockServer(IClassFactory *iface, BOOL fLock) {
    (void)iface;
    if (fLock) InterlockedIncrement(&g_dllRef);
    else       InterlockedDecrement(&g_dllRef);
    return S_OK;
}

static const IClassFactoryVtbl g_cfVtbl = {
    CF_QueryInterface, CF_AddRef, CF_Release, CF_CreateInstance, CF_LockServer
};
static T1MFClassFactory g_cf = { &g_cfVtbl };

STDAPI DllGetClassObject(REFCLSID rclsid, REFIID riid, LPVOID *ppv) {
    if (!IsEqualCLSID(rclsid, &CLSID_T1CameraMFSource)) {
        if (ppv) *ppv = NULL;
        return CLASS_E_CLASSNOTAVAILABLE;
    }
    return CF_QueryInterface((IClassFactory *)&g_cf, riid, ppv);
}

STDAPI DllCanUnloadNow(void) {
    return (g_dllRef == 0) ? S_OK : S_FALSE;
}

STDAPI DllRegisterServer(void) {
    wchar_t dllPath[MAX_PATH];
    if (!GetModuleFileNameW(g_hModule, dllPath, MAX_PATH)) return E_FAIL;

    HKEY hKey = NULL;
    const wchar_t *desc = L"Apple T1 FaceTime HD Camera (MF FrameServer Source)";
    if (RegCreateKeyExW(HKEY_CLASSES_ROOT, L"CLSID\\" T1_MF_CLSID_STR, 0, NULL, 0, KEY_WRITE, NULL, &hKey, NULL) != ERROR_SUCCESS) {
        return E_ACCESSDENIED;
    }
    RegSetValueExW(hKey, NULL, 0, REG_SZ, (const BYTE *)desc, (DWORD)((wcslen(desc) + 1) * sizeof(wchar_t)));

    HKEY hInproc = NULL;
    if (RegCreateKeyExW(hKey, L"InprocServer32", 0, NULL, 0, KEY_WRITE, NULL, &hInproc, NULL) == ERROR_SUCCESS) {
        RegSetValueExW(hInproc, NULL, 0, REG_SZ, (const BYTE *)dllPath, (DWORD)((wcslen(dllPath) + 1) * sizeof(wchar_t)));
        const wchar_t *tm = L"Both";
        RegSetValueExW(hInproc, L"ThreadingModel", 0, REG_SZ, (const BYTE *)tm, (DWORD)((wcslen(tm) + 1) * sizeof(wchar_t)));
        RegCloseKey(hInproc);
    }
    RegCloseKey(hKey);
    return S_OK;
}

STDAPI DllUnregisterServer(void) {
    RegDeleteTreeW(HKEY_CLASSES_ROOT, L"CLSID\\" T1_MF_CLSID_STR);
    return S_OK;
}

BOOL WINAPI DllMain(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_hModule = hInst;
        DisableThreadLibraryCalls(hInst);
    }
    return TRUE;
}

