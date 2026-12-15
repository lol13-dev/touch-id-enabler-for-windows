#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <dshow.h>
#include <dvdmedia.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mftransform.h>
#include <mferror.h>
#include <setupapi.h>
#include <winusb.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Camera WinUSB Device Interface GUID from t1_camera_winusb.inf */
DEFINE_GUID(GUID_DEVINTERFACE_T1_CAMERA,
    0x91A274E1, 0x05AC, 0x8600, 0x00, 0x01, 0x54, 0x31, 0x43, 0x41, 0x4D, 0x01);

/* DirectShow Filter CLSID: {91A274E1-05AC-8600-0002-543143414D02} */
DEFINE_GUID(CLSID_T1FaceTimeCamera,
    0x91A274E1, 0x05AC, 0x8600, 0x00, 0x02, 0x54, 0x31, 0x43, 0x41, 0x4D, 0x02);

/* Inbox Windows Media Foundation H.264 Decoder MFT */
DEFINE_GUID(CLSID_T1_CMSH264DecoderMFT,
    0x62CE7E72, 0x4C71, 0x4D20, 0xB1, 0x5D, 0x45, 0x28, 0x31, 0xA8, 0x7D, 0x9D);
DEFINE_GUID(T1_MF_LOW_LATENCY,
    0x9C27891A, 0xED7A, 0x40E1, 0x88, 0xE8, 0xB2, 0x27, 0x27, 0xA0, 0x24, 0xEE);

#define T1_CAM_FRIENDLY_NAME L"Apple T1 FaceTime HD Camera"
#define T1_CAM_CLSID_STR     L"{91A274E1-05AC-8600-0002-543143414D02}"

#define UVC_SET_CUR        0x01
#define UVC_GET_CUR        0x81
#define VS_PROBE_CONTROL   0x0100
#define VS_COMMIT_CONTROL  0x0200
#define EP_VIDEO_IN        0x81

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
    uint8_t  bmLayoutPerStream[8];
} UVC_STREAM_CTRL_15;
#pragma pack(pop)

static HMODULE g_hModule = NULL;
static volatile LONG g_dllRefs = 0;

static void DllAddRef(void) { InterlockedIncrement(&g_dllRefs); }
static void DllRelease(void) { InterlockedDecrement(&g_dllRefs); }

typedef struct _T1CamFilter T1CamFilter;

typedef struct _T1CamPin {
    IPinVtbl            *lpVtbl;
    IAMStreamConfigVtbl *lpStreamConfigVtbl;
    IKsPropertySetVtbl  *lpKsPropVtbl;
    T1CamFilter         *filter;
    IPin                *connectedPin;
    IMemInputPin        *memInputPin;
    IMemAllocator       *allocator;
    AM_MEDIA_TYPE        currentMt;
    BOOL                 hasCurrentMt;
    int                  width;
    int                  height;
} T1CamPin;

struct _T1CamFilter {
    IBaseFilterVtbl        *lpVtbl;
    IAMFilterMiscFlagsVtbl *lpMiscFlagsVtbl;
    volatile LONG           refCount;
    CRITICAL_SECTION        lock;
    FILTER_STATE            state;
    IFilterGraph           *graph;
    IReferenceClock        *clock;
    T1CamPin                pin;
    HANDLE                  stopEvent;
    HANDLE                  workerThread;
};

static inline T1CamPin *PinFromStreamConfig(IAMStreamConfig *p) {
    return (T1CamPin *)((uint8_t *)p - offsetof(T1CamPin, lpStreamConfigVtbl));
}
static inline T1CamPin *PinFromKsProp(IKsPropertySet *p) {
    return (T1CamPin *)((uint8_t *)p - offsetof(T1CamPin, lpKsPropVtbl));
}
static inline T1CamFilter *FilterFromMiscFlags(IAMFilterMiscFlags *p) {
    return (T1CamFilter *)((uint8_t *)p - offsetof(T1CamFilter, lpMiscFlagsVtbl));
}

static void FillRgb24MediaType(AM_MEDIA_TYPE *pmt, int w, int h) {
    ZeroMemory(pmt, sizeof(*pmt));
    VIDEOINFOHEADER *vih = (VIDEOINFOHEADER *)CoTaskMemAlloc(sizeof(VIDEOINFOHEADER));
    if (!vih) return;
    ZeroMemory(vih, sizeof(*vih));
    int stride = (w * 3 + 3) & ~3;
    vih->AvgTimePerFrame = 333333;
    vih->dwBitRate = (DWORD)(stride * h * 8 * 30);
    vih->bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    vih->bmiHeader.biWidth = w;
    vih->bmiHeader.biHeight = h;
    vih->bmiHeader.biPlanes = 1;
    vih->bmiHeader.biBitCount = 24;
    vih->bmiHeader.biCompression = BI_RGB;
    vih->bmiHeader.biSizeImage = (DWORD)(stride * h);

    pmt->majortype = MEDIATYPE_Video;
    pmt->subtype = MEDIASUBTYPE_RGB24;
    pmt->bFixedSizeSamples = TRUE;
    pmt->bTemporalCompression = FALSE;
    pmt->lSampleSize = (ULONG)(stride * h);
    pmt->formattype = FORMAT_VideoInfo;
    pmt->cbFormat = sizeof(VIDEOINFOHEADER);
    pmt->pbFormat = (BYTE *)vih;
}

static void FreeMediaTypeFields(AM_MEDIA_TYPE *pmt) {
    if (pmt->cbFormat && pmt->pbFormat) {
        CoTaskMemFree(pmt->pbFormat);
        pmt->pbFormat = NULL;
        pmt->cbFormat = 0;
    }
    if (pmt->pUnk) {
        IUnknown_Release(pmt->pUnk);
        pmt->pUnk = NULL;
    }
}

static HRESULT CopyMediaTypeFields(AM_MEDIA_TYPE *dst, const AM_MEDIA_TYPE *src) {
    *dst = *src;
    dst->pbFormat = NULL;
    dst->pUnk = NULL;
    if (src->cbFormat && src->pbFormat) {
        dst->pbFormat = (BYTE *)CoTaskMemAlloc(src->cbFormat);
        if (!dst->pbFormat) return E_OUTOFMEMORY;
        memcpy(dst->pbFormat, src->pbFormat, src->cbFormat);
    }
    if (src->pUnk) {
        dst->pUnk = src->pUnk;
        IUnknown_AddRef(dst->pUnk);
    }
    return S_OK;
}

/* ---------------- IEnumMediaTypes ---------------- */
typedef struct _T1EnumMediaTypes {
    IEnumMediaTypesVtbl *lpVtbl;
    volatile LONG        refCount;
    ULONG                index;
} T1EnumMediaTypes;

static HRESULT STDMETHODCALLTYPE EnumMt_QueryInterface(IEnumMediaTypes *self, REFIID riid, void **ppv) {
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IEnumMediaTypes)) {
        *ppv = self;
        IEnumMediaTypes_AddRef(self);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE EnumMt_AddRef(IEnumMediaTypes *self) {
    T1EnumMediaTypes *e = (T1EnumMediaTypes *)self;
    return (ULONG)InterlockedIncrement(&e->refCount);
}
static ULONG STDMETHODCALLTYPE EnumMt_Release(IEnumMediaTypes *self) {
    T1EnumMediaTypes *e = (T1EnumMediaTypes *)self;
    LONG r = InterlockedDecrement(&e->refCount);
    if (r == 0) { free(e); DllRelease(); }
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE EnumMt_Next(IEnumMediaTypes *self, ULONG cMediaTypes, AM_MEDIA_TYPE **ppMediaTypes, ULONG *pcFetched) {
    T1EnumMediaTypes *e = (T1EnumMediaTypes *)self;
    if (!ppMediaTypes) return E_POINTER;
    ULONG fetched = 0;
    while (fetched < cMediaTypes && e->index < 2) {
        AM_MEDIA_TYPE *pmt = (AM_MEDIA_TYPE *)CoTaskMemAlloc(sizeof(AM_MEDIA_TYPE));
        if (!pmt) break;
        if (e->index == 0) FillRgb24MediaType(pmt, 1280, 720);
        else               FillRgb24MediaType(pmt, 640, 480);
        ppMediaTypes[fetched++] = pmt;
        e->index++;
    }
    if (pcFetched) *pcFetched = fetched;
    return (fetched == cMediaTypes) ? S_OK : S_FALSE;
}
static HRESULT STDMETHODCALLTYPE EnumMt_Skip(IEnumMediaTypes *self, ULONG c) {
    T1EnumMediaTypes *e = (T1EnumMediaTypes *)self;
    e->index += c;
    return (e->index <= 2) ? S_OK : S_FALSE;
}
static HRESULT STDMETHODCALLTYPE EnumMt_Reset(IEnumMediaTypes *self) {
    ((T1EnumMediaTypes *)self)->index = 0;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE EnumMt_Clone(IEnumMediaTypes *self, IEnumMediaTypes **ppEnum) {
    if (!ppEnum) return E_POINTER;
    T1EnumMediaTypes *c = (T1EnumMediaTypes *)calloc(1, sizeof(T1EnumMediaTypes));
    if (!c) return E_OUTOFMEMORY;
    c->lpVtbl = self->lpVtbl;
    c->refCount = 1;
    c->index = ((T1EnumMediaTypes *)self)->index;
    DllAddRef();
    *ppEnum = (IEnumMediaTypes *)c;
    return S_OK;
}
static IEnumMediaTypesVtbl g_EnumMtVtbl = {
    EnumMt_QueryInterface, EnumMt_AddRef, EnumMt_Release,
    EnumMt_Next, EnumMt_Skip, EnumMt_Reset, EnumMt_Clone
};

/* ---------------- IEnumPins ---------------- */
typedef struct _T1EnumPins {
    IEnumPinsVtbl *lpVtbl;
    volatile LONG  refCount;
    T1CamFilter   *filter;
    ULONG          index;
} T1EnumPins;

static HRESULT STDMETHODCALLTYPE EnumPins_QueryInterface(IEnumPins *self, REFIID riid, void **ppv) {
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IEnumPins)) {
        *ppv = self;
        IEnumPins_AddRef(self);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE EnumPins_AddRef(IEnumPins *self) {
    return (ULONG)InterlockedIncrement(&((T1EnumPins *)self)->refCount);
}
static ULONG STDMETHODCALLTYPE EnumPins_Release(IEnumPins *self) {
    T1EnumPins *e = (T1EnumPins *)self;
    LONG r = InterlockedDecrement(&e->refCount);
    if (r == 0) {
        IBaseFilter_Release((IBaseFilter *)e->filter);
        free(e);
        DllRelease();
    }
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE EnumPins_Next(IEnumPins *self, ULONG cPins, IPin **ppPins, ULONG *pcFetched) {
    T1EnumPins *e = (T1EnumPins *)self;
    if (!ppPins) return E_POINTER;
    ULONG fetched = 0;
    if (cPins > 0 && e->index == 0) {
        ppPins[0] = (IPin *)&e->filter->pin;
        IPin_AddRef(ppPins[0]);
        e->index = 1;
        fetched = 1;
    }
    if (pcFetched) *pcFetched = fetched;
    return (fetched == cPins) ? S_OK : S_FALSE;
}
static HRESULT STDMETHODCALLTYPE EnumPins_Skip(IEnumPins *self, ULONG c) {
    T1EnumPins *e = (T1EnumPins *)self;
    e->index += c;
    return (e->index <= 1) ? S_OK : S_FALSE;
}
static HRESULT STDMETHODCALLTYPE EnumPins_Reset(IEnumPins *self) {
    ((T1EnumPins *)self)->index = 0;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE EnumPins_Clone(IEnumPins *self, IEnumPins **ppEnum) {
    if (!ppEnum) return E_POINTER;
    T1EnumPins *e = (T1EnumPins *)self;
    T1EnumPins *c = (T1EnumPins *)calloc(1, sizeof(T1EnumPins));
    if (!c) return E_OUTOFMEMORY;
    c->lpVtbl = self->lpVtbl;
    c->refCount = 1;
    c->filter = e->filter;
    c->index = e->index;
    IBaseFilter_AddRef((IBaseFilter *)c->filter);
    DllAddRef();
    *ppEnum = (IEnumPins *)c;
    return S_OK;
}
static IEnumPinsVtbl g_EnumPinsVtbl = {
    EnumPins_QueryInterface, EnumPins_AddRef, EnumPins_Release,
    EnumPins_Next, EnumPins_Skip, EnumPins_Reset, EnumPins_Clone
};

/* ---------------- WinUSB + Media Foundation Worker ---------------- */
static BOOL OpenT1CameraWinUsb(HANDLE *outFile, WINUSB_INTERFACE_HANDLE *outMi00, WINUSB_INTERFACE_HANDLE *outMi01) {
    HDEVINFO devs = SetupDiGetClassDevsW(&GUID_DEVINTERFACE_T1_CAMERA, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    if (devs == INVALID_HANDLE_VALUE) return FALSE;

    SP_DEVICE_INTERFACE_DATA ifData;
    ifData.cbSize = sizeof(ifData);
    if (!SetupDiEnumDeviceInterfaces(devs, NULL, &GUID_DEVINTERFACE_T1_CAMERA, 0, &ifData)) {
        SetupDiDestroyDeviceInfoList(devs);
        return FALSE;
    }

    DWORD req = 0;
    SetupDiGetDeviceInterfaceDetailW(devs, &ifData, NULL, 0, &req, NULL);
    PSP_DEVICE_INTERFACE_DETAIL_DATA_W detail = (PSP_DEVICE_INTERFACE_DETAIL_DATA_W)malloc(req);
    if (!detail) {
        SetupDiDestroyDeviceInfoList(devs);
        return FALSE;
    }
    detail->cbSize = sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W);
    if (!SetupDiGetDeviceInterfaceDetailW(devs, &ifData, detail, req, NULL, NULL)) {
        free(detail);
        SetupDiDestroyDeviceInfoList(devs);
        return FALSE;
    }

    HANDLE hf = CreateFileW(detail->DevicePath, GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
    free(detail);
    SetupDiDestroyDeviceInfoList(devs);
    if (hf == INVALID_HANDLE_VALUE) return FALSE;

    WINUSB_INTERFACE_HANDLE h0 = NULL, h1 = NULL;
    if (!WinUsb_Initialize(hf, &h0)) {
        CloseHandle(hf);
        return FALSE;
    }
    if (!WinUsb_GetAssociatedInterface(h0, 0, &h1)) {
        WinUsb_Free(h0);
        CloseHandle(hf);
        return FALSE;
    }
    *outFile = hf;
    *outMi00 = h0;
    *outMi01 = h1;
    return TRUE;
}

static BOOL UvcCtrlXfer(WINUSB_INTERFACE_HANDLE hMi01, uint8_t reqType, uint8_t req, uint16_t val, void *buf, uint16_t len) {
    WINUSB_SETUP_PACKET pkt;
    pkt.RequestType = reqType;
    pkt.Request = req;
    pkt.Value = val;
    pkt.Index = 0x0001;
    pkt.Length = len;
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

static inline uint8_t ClampU8(int v) {
    return (uint8_t)(v < 0 ? 0 : (v > 255 ? 255 : v));
}

static void Nv12ToBottomUpBgr24(const uint8_t *nv12, int srcStride, int w, int h, uint8_t *bgr, int dstStride) {
    const uint8_t *uvBase = nv12 + (size_t)srcStride * (size_t)h;
    for (int y = 0; y < h; y++) {
        const uint8_t *yRow = nv12 + (size_t)y * (size_t)srcStride;
        const uint8_t *uvRow = uvBase + (size_t)(y >> 1) * (size_t)srcStride;
        uint8_t *dst = bgr + (size_t)(h - 1 - y) * (size_t)dstStride;
        for (int x = 0; x < w; x++) {
            int Y = (int)yRow[x] - 16;
            int U = (int)uvRow[x & ~1] - 128;
            int V = (int)uvRow[(x & ~1) + 1] - 128;
            int c = Y < 0 ? 0 : Y;
            int r = (298 * c + 459 * V + 128) >> 8;
            int g = (298 * c - 55 * U - 136 * V + 128) >> 8;
            int b = (298 * c + 541 * U + 128) >> 8;
            dst[x * 3 + 0] = ClampU8(b);
            dst[x * 3 + 1] = ClampU8(g);
            dst[x * 3 + 2] = ClampU8(r);
        }
    }
}

static DWORD WINAPI CameraWorkerProc(LPVOID param) {
    T1CamFilter *f = (T1CamFilter *)param;
    int targetW = f->pin.width;
    int targetH = f->pin.height;
    uint8_t frameIndex = (targetW == 1280 && targetH == 720) ? 1 : 2;

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET);

    HANDLE hFile = INVALID_HANDLE_VALUE;
    WINUSB_INTERFACE_HANDLE hMi00 = NULL, hMi01 = NULL;
    IMFTransform *mft = NULL;
    uint8_t *usbBuf = (uint8_t *)malloc(131072);
    uint8_t *auBuf = (uint8_t *)malloc(524288);
    size_t auLen = 0, auCap = 524288;

    if (!usbBuf || !auBuf) goto cleanup;
    if (!OpenT1CameraWinUsb(&hFile, &hMi00, &hMi01)) goto cleanup;

    UVC_STREAM_CTRL_15 ctrl;
    ZeroMemory(&ctrl, sizeof(ctrl));
    if (!UvcCtrlXfer(hMi01, 0xA1, UVC_GET_CUR, VS_PROBE_CONTROL, &ctrl, sizeof(ctrl))) goto cleanup;

    ctrl.bmHint = 0x0001;
    ctrl.bFormatIndex = 1;
    ctrl.bFrameIndex = frameIndex;
    ctrl.dwFrameInterval = 333333;

    if (!UvcCtrlXfer(hMi01, 0x21, UVC_SET_CUR, VS_PROBE_CONTROL, &ctrl, sizeof(ctrl))) goto cleanup;
    if (!UvcCtrlXfer(hMi01, 0xA1, UVC_GET_CUR, VS_PROBE_CONTROL, &ctrl, sizeof(ctrl))) goto cleanup;
    if (!UvcCtrlXfer(hMi01, 0x21, UVC_SET_CUR, VS_COMMIT_CONTROL, &ctrl, sizeof(ctrl))) goto cleanup;

    ULONG pipeTimeout = 500;
    WinUsb_SetPipePolicy(hMi01, EP_VIDEO_IN, PIPE_TRANSFER_TIMEOUT, sizeof(pipeTimeout), &pipeTimeout);

    if (FAILED(CoCreateInstance(&CLSID_T1_CMSH264DecoderMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft))) {
        goto cleanup;
    }
    {
        IMFAttributes *mftAttrs = NULL;
        if (SUCCEEDED(IMFTransform_GetAttributes(mft, &mftAttrs)) && mftAttrs) {
            IMFAttributes_SetUINT32(mftAttrs, &T1_MF_LOW_LATENCY, 1);
            IMFAttributes_Release(mftAttrs);
        }
    }

    IMFMediaType *inType = NULL;
    MFCreateMediaType(&inType);
    IMFMediaType_SetGUID(inType, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(inType, &MF_MT_SUBTYPE, &MFVideoFormat_H264);
    IMFMediaType_SetUINT64(inType, &MF_MT_FRAME_SIZE, ((UINT64)(UINT32)targetW << 32) | (UINT64)(UINT32)targetH);
    IMFMediaType_SetUINT64(inType, &MF_MT_FRAME_RATE, (30ULL << 32) | 1ULL);
    IMFMediaType_SetUINT32(inType, &MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    HRESULT hr = IMFTransform_SetInputType(mft, 0, inType, 0);
    IMFMediaType_Release(inType);
    if (FAILED(hr) || !SelectMftNv12Output(mft)) goto cleanup;

    IMFTransform_ProcessMessage(mft, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
    IMFTransform_ProcessMessage(mft, MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);

    int lastFid = -1;
    LONGLONG frameNum = 0;

    while (WaitForSingleObject(f->stopEvent, 0) == WAIT_TIMEOUT) {
        ULONG rx = 0;
        if (!WinUsb_ReadPipe(hMi01, EP_VIDEO_IN, usbBuf, 131072, &rx, NULL)) {
            if (GetLastError() == ERROR_SEM_TIMEOUT) continue;
            break;
        }
        if (rx < 2) continue;
        uint8_t hlen = usbBuf[0];
        uint8_t hinfo = usbBuf[1];
        if (hlen < 2 || hlen > rx) continue;

        int fid = hinfo & 0x01;
        int eof = (hinfo >> 1) & 0x01;

        if (lastFid != -1 && fid != lastFid && auLen > 0) {
            goto feed_au;
        }
append_payload:
        lastFid = fid;
        size_t payLen = rx - hlen;
        if (auLen + payLen > auCap) {
            size_t newCap = (auLen + payLen) * 2;
            uint8_t *nb = (uint8_t *)realloc(auBuf, newCap);
            if (!nb) break;
            auBuf = nb;
            auCap = newCap;
        }
        memcpy(auBuf + auLen, usbBuf + hlen, payLen);
        auLen += payLen;

        if (!eof) continue;

feed_au:
        if (auLen > 0) {
            IMFMediaBuffer *inBuf = NULL;
            IMFSample *inSample = NULL;
            if (SUCCEEDED(MFCreateMemoryBuffer((DWORD)auLen, &inBuf))) {
                BYTE *pDst = NULL;
                if (SUCCEEDED(IMFMediaBuffer_Lock(inBuf, &pDst, NULL, NULL))) {
                    memcpy(pDst, auBuf, auLen);
                    IMFMediaBuffer_Unlock(inBuf);
                    IMFMediaBuffer_SetCurrentLength(inBuf, (DWORD)auLen);
                    if (SUCCEEDED(MFCreateSample(&inSample))) {
                        IMFSample_AddBuffer(inSample, inBuf);
                        IMFSample_SetSampleTime(inSample, frameNum * 333333LL);
                        IMFSample_SetSampleDuration(inSample, 333333LL);
                        IMFTransform_ProcessInput(mft, 0, inSample, 0);
                        IMFSample_Release(inSample);
                    }
                }
                IMFMediaBuffer_Release(inBuf);
            }
            auLen = 0;
            if (eof) {
                lastFid = -1;
            } else {
                eof = 0;
                goto append_payload;
            }
        }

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
                continue;
            }
            if (FAILED(hr)) {
                if (outSample) IMFSample_Release(outSample);
                if (outBuf) IMFMediaBuffer_Release(outBuf);
                break;
            }

            if (odb.pSample && f->pin.allocator && f->pin.memInputPin) {
                IMFMediaType *curOut = NULL;
                UINT32 outW = (UINT32)targetW, outH = (UINT32)targetH, strideU = (UINT32)targetW;
                if (SUCCEEDED(IMFTransform_GetOutputCurrentType(mft, 0, &curOut))) {
                    UINT64 frameSize = 0;
                    if (SUCCEEDED(IMFMediaType_GetUINT64(curOut, &MF_MT_FRAME_SIZE, &frameSize))) {
                        outW = (UINT32)(frameSize >> 32);
                        outH = (UINT32)(frameSize & 0xFFFFFFFFU);
                    }
                    if (FAILED(IMFMediaType_GetUINT32(curOut, &MF_MT_DEFAULT_STRIDE, &strideU))) {
                        strideU = outW;
                    }
                    IMFMediaType_Release(curOut);
                }

                IMFMediaBuffer *cBuf = NULL;
                if (SUCCEEDED(IMFSample_ConvertToContiguousBuffer(odb.pSample, &cBuf))) {
                    BYTE *nv12Ptr = NULL;
                    DWORD curLen = 0;
                    if (SUCCEEDED(IMFMediaBuffer_Lock(cBuf, &nv12Ptr, NULL, &curLen))) {
                        IMediaSample *dsSample = NULL;
                        if (SUCCEEDED(IMemAllocator_GetBuffer(f->pin.allocator, &dsSample, NULL, NULL, 0))) {
                            BYTE *dsPtr = NULL;
                            if (SUCCEEDED(IMediaSample_GetPointer(dsSample, &dsPtr))) {
                                int dstStride = (targetW * 3 + 3) & ~3;
                                int copyW = (int)outW < targetW ? (int)outW : targetW;
                                int copyH = (int)outH < targetH ? (int)outH : targetH;
                                Nv12ToBottomUpBgr24(nv12Ptr, (int)strideU, copyW, copyH, dsPtr, dstStride);
                                IMediaSample_SetActualDataLength(dsSample, dstStride * targetH);
                                REFERENCE_TIME rtStart = frameNum * 333333LL;
                                REFERENCE_TIME rtEnd = rtStart + 333333LL;
                                IMediaSample_SetTime(dsSample, &rtStart, &rtEnd);
                                IMediaSample_SetSyncPoint(dsSample, TRUE);
                                IMemInputPin_Receive(f->pin.memInputPin, dsSample);
                            }
                            IMediaSample_Release(dsSample);
                        }
                        IMFMediaBuffer_Unlock(cBuf);
                    }
                    IMFMediaBuffer_Release(cBuf);
                }
                frameNum++;
            }

            if (odb.pSample) IMFSample_Release(odb.pSample);
            if (outBuf) IMFMediaBuffer_Release(outBuf);
        }
    }

cleanup:
    if (mft) {
        IMFTransform_ProcessMessage(mft, MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
        IMFTransform_Release(mft);
    }
    if (hMi01) WinUsb_Free(hMi01);
    if (hMi00) WinUsb_Free(hMi00);
    if (hFile != INVALID_HANDLE_VALUE) CloseHandle(hFile);
    free(auBuf);
    free(usbBuf);
    MFShutdown();
    CoUninitialize();
    return 0;
}

/* ---------------- Pin Interfaces (IPin, IAMStreamConfig, IKsPropertySet) ---------------- */
static HRESULT STDMETHODCALLTYPE Pin_QueryInterface(IPin *self, REFIID riid, void **ppv) {
    if (!ppv) return E_POINTER;
    T1CamPin *pin = (T1CamPin *)self;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPin)) {
        *ppv = &pin->lpVtbl;
    } else if (IsEqualIID(riid, &IID_IAMStreamConfig)) {
        *ppv = &pin->lpStreamConfigVtbl;
    } else if (IsEqualIID(riid, &IID_IKsPropertySet)) {
        *ppv = &pin->lpKsPropVtbl;
    } else {
        *ppv = NULL;
        return E_NOINTERFACE;
    }
    IBaseFilter_AddRef((IBaseFilter *)pin->filter);
    return S_OK;
}
static ULONG STDMETHODCALLTYPE Pin_AddRef(IPin *self) {
    return IBaseFilter_AddRef((IBaseFilter *)((T1CamPin *)self)->filter);
}
static ULONG STDMETHODCALLTYPE Pin_Release(IPin *self) {
    return IBaseFilter_Release((IBaseFilter *)((T1CamPin *)self)->filter);
}

static HRESULT STDMETHODCALLTYPE Pin_Connect(IPin *self, IPin *pReceivePin, const AM_MEDIA_TYPE *pmt) {
    T1CamPin *pin = (T1CamPin *)self;
    if (!pReceivePin) return E_POINTER;
    EnterCriticalSection(&pin->filter->lock);
    if (pin->connectedPin) {
        LeaveCriticalSection(&pin->filter->lock);
        return VFW_E_ALREADY_CONNECTED;
    }

    AM_MEDIA_TYPE tryMt;
    ZeroMemory(&tryMt, sizeof(tryMt));
    if (pmt && IsEqualGUID(&pmt->majortype, &MEDIATYPE_Video) && IsEqualGUID(&pmt->subtype, &MEDIASUBTYPE_RGB24)) {
        CopyMediaTypeFields(&tryMt, pmt);
    } else if (pin->hasCurrentMt) {
        CopyMediaTypeFields(&tryMt, &pin->currentMt);
    } else {
        FillRgb24MediaType(&tryMt, pin->width, pin->height);
    }

    HRESULT hr = IPin_ReceiveConnection(pReceivePin, self, &tryMt);
    if (FAILED(hr) && !pmt && pin->width == 1280) {
        FreeMediaTypeFields(&tryMt);
        FillRgb24MediaType(&tryMt, 640, 480);
        hr = IPin_ReceiveConnection(pReceivePin, self, &tryMt);
    }
    if (FAILED(hr)) {
        FreeMediaTypeFields(&tryMt);
        LeaveCriticalSection(&pin->filter->lock);
        return hr;
    }

    IMemInputPin *mip = NULL;
    hr = IPin_QueryInterface(pReceivePin, &IID_IMemInputPin, (void **)&mip);
    if (FAILED(hr)) {
        IPin_Disconnect(pReceivePin);
        FreeMediaTypeFields(&tryMt);
        LeaveCriticalSection(&pin->filter->lock);
        return hr;
    }

    IMemAllocator *alloc = NULL;
    if (FAILED(IMemInputPin_GetAllocator(mip, &alloc)) || !alloc) {
        CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&alloc);
    }
    if (alloc) {
        ALLOCATOR_PROPERTIES req, actual;
        ZeroMemory(&req, sizeof(req));
        req.cBuffers = 4;
        req.cbBuffer = (long)tryMt.lSampleSize;
        req.cbAlign = 1;
        IMemAllocator_SetProperties(alloc, &req, &actual);
        IMemInputPin_NotifyAllocator(mip, alloc, FALSE);
    }

    if (tryMt.cbFormat >= sizeof(VIDEOINFOHEADER) && tryMt.pbFormat) {
        VIDEOINFOHEADER *vih = (VIDEOINFOHEADER *)tryMt.pbFormat;
        pin->width = vih->bmiHeader.biWidth;
        pin->height = abs(vih->bmiHeader.biHeight);
    }
    if (pin->hasCurrentMt) FreeMediaTypeFields(&pin->currentMt);
    pin->currentMt = tryMt;
    pin->hasCurrentMt = TRUE;
    pin->connectedPin = pReceivePin;
    IPin_AddRef(pReceivePin);
    pin->memInputPin = mip;
    pin->allocator = alloc;

    LeaveCriticalSection(&pin->filter->lock);
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE Pin_ReceiveConnection(IPin *self, IPin *pConnector, const AM_MEDIA_TYPE *pmt) {
    (void)self; (void)pConnector; (void)pmt;
    return E_UNEXPECTED;
}
static HRESULT STDMETHODCALLTYPE Pin_Disconnect(IPin *self) {
    T1CamPin *pin = (T1CamPin *)self;
    EnterCriticalSection(&pin->filter->lock);
    if (!pin->connectedPin) {
        LeaveCriticalSection(&pin->filter->lock);
        return S_FALSE;
    }
    if (pin->allocator) { IMemAllocator_Release(pin->allocator); pin->allocator = NULL; }
    if (pin->memInputPin) { IMemInputPin_Release(pin->memInputPin); pin->memInputPin = NULL; }
    IPin_Release(pin->connectedPin);
    pin->connectedPin = NULL;
    LeaveCriticalSection(&pin->filter->lock);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE Pin_ConnectedTo(IPin *self, IPin **ppPin) {
    if (!ppPin) return E_POINTER;
    T1CamPin *pin = (T1CamPin *)self;
    EnterCriticalSection(&pin->filter->lock);
    *ppPin = pin->connectedPin;
    if (*ppPin) IPin_AddRef(*ppPin);
    LeaveCriticalSection(&pin->filter->lock);
    return *ppPin ? S_OK : VFW_E_NOT_CONNECTED;
}
static HRESULT STDMETHODCALLTYPE Pin_ConnectionMediaType(IPin *self, AM_MEDIA_TYPE *pmt) {
    if (!pmt) return E_POINTER;
    T1CamPin *pin = (T1CamPin *)self;
    EnterCriticalSection(&pin->filter->lock);
    if (!pin->connectedPin || !pin->hasCurrentMt) {
        LeaveCriticalSection(&pin->filter->lock);
        return VFW_E_NOT_CONNECTED;
    }
    HRESULT hr = CopyMediaTypeFields(pmt, &pin->currentMt);
    LeaveCriticalSection(&pin->filter->lock);
    return hr;
}
static HRESULT STDMETHODCALLTYPE Pin_QueryPinInfo(IPin *self, PIN_INFO *pInfo) {
    if (!pInfo) return E_POINTER;
    T1CamPin *pin = (T1CamPin *)self;
    pInfo->pFilter = (IBaseFilter *)pin->filter;
    IBaseFilter_AddRef(pInfo->pFilter);
    pInfo->dir = PINDIR_OUTPUT;
    wcscpy_s(pInfo->achName, MAX_PIN_NAME, L"Capture");
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE Pin_QueryDirection(IPin *self, PIN_DIRECTION *pPinDir) {
    (void)self;
    if (!pPinDir) return E_POINTER;
    *pPinDir = PINDIR_OUTPUT;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE Pin_QueryId(IPin *self, LPWSTR *Id) {
    (void)self;
    if (!Id) return E_POINTER;
    *Id = (LPWSTR)CoTaskMemAlloc(16 * sizeof(WCHAR));
    if (!*Id) return E_OUTOFMEMORY;
    wcscpy_s(*Id, 16, L"Capture");
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE Pin_QueryAccept(IPin *self, const AM_MEDIA_TYPE *pmt) {
    (void)self;
    if (!pmt) return E_POINTER;
    if (!IsEqualGUID(&pmt->majortype, &MEDIATYPE_Video) ||
        !IsEqualGUID(&pmt->subtype, &MEDIASUBTYPE_RGB24) ||
        !IsEqualGUID(&pmt->formattype, &FORMAT_VideoInfo) ||
        pmt->cbFormat < sizeof(VIDEOINFOHEADER) || !pmt->pbFormat) {
        return S_FALSE;
    }
    const VIDEOINFOHEADER *vih = (const VIDEOINFOHEADER *)pmt->pbFormat;
    int w = vih->bmiHeader.biWidth;
    int h = abs(vih->bmiHeader.biHeight);
    return ((w == 1280 && h == 720) || (w == 640 && h == 480)) ? S_OK : S_FALSE;
}
static HRESULT STDMETHODCALLTYPE Pin_EnumMediaTypes(IPin *self, IEnumMediaTypes **ppEnum) {
    (void)self;
    if (!ppEnum) return E_POINTER;
    T1EnumMediaTypes *e = (T1EnumMediaTypes *)calloc(1, sizeof(T1EnumMediaTypes));
    if (!e) return E_OUTOFMEMORY;
    e->lpVtbl = &g_EnumMtVtbl;
    e->refCount = 1;
    DllAddRef();
    *ppEnum = (IEnumMediaTypes *)e;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE Pin_QueryInternalConnections(IPin *self, IPin **apPin, ULONG *nPin) {
    (void)self; (void)apPin; (void)nPin;
    return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE Pin_EndOfStream(IPin *self) { (void)self; return E_UNEXPECTED; }
static HRESULT STDMETHODCALLTYPE Pin_BeginFlush(IPin *self) { (void)self; return E_UNEXPECTED; }
static HRESULT STDMETHODCALLTYPE Pin_EndFlush(IPin *self) { (void)self; return E_UNEXPECTED; }
static HRESULT STDMETHODCALLTYPE Pin_NewSegment(IPin *self, REFERENCE_TIME tStart, REFERENCE_TIME tStop, double dRate) {
    (void)self; (void)tStart; (void)tStop; (void)dRate;
    return S_OK;
}
static IPinVtbl g_PinVtbl = {
    Pin_QueryInterface, Pin_AddRef, Pin_Release,
    Pin_Connect, Pin_ReceiveConnection, Pin_Disconnect, Pin_ConnectedTo,
    Pin_ConnectionMediaType, Pin_QueryPinInfo, Pin_QueryDirection, Pin_QueryId,
    Pin_QueryAccept, Pin_EnumMediaTypes, Pin_QueryInternalConnections,
    Pin_EndOfStream, Pin_BeginFlush, Pin_EndFlush, Pin_NewSegment
};

/* IAMStreamConfig */
static HRESULT STDMETHODCALLTYPE SC_QueryInterface(IAMStreamConfig *self, REFIID riid, void **ppv) {
    return Pin_QueryInterface((IPin *)PinFromStreamConfig(self), riid, ppv);
}
static ULONG STDMETHODCALLTYPE SC_AddRef(IAMStreamConfig *self) {
    return Pin_AddRef((IPin *)PinFromStreamConfig(self));
}
static ULONG STDMETHODCALLTYPE SC_Release(IAMStreamConfig *self) {
    return Pin_Release((IPin *)PinFromStreamConfig(self));
}
static HRESULT STDMETHODCALLTYPE SC_SetFormat(IAMStreamConfig *self, AM_MEDIA_TYPE *pmt) {
    if (!pmt) return E_POINTER;
    T1CamPin *pin = PinFromStreamConfig(self);
    if (!IsEqualGUID(&pmt->majortype, &MEDIATYPE_Video) || !IsEqualGUID(&pmt->subtype, &MEDIASUBTYPE_RGB24)) {
        return VFW_E_INVALIDMEDIATYPE;
    }
    if (pmt->cbFormat < sizeof(VIDEOINFOHEADER) || !pmt->pbFormat) return VFW_E_INVALIDMEDIATYPE;
    VIDEOINFOHEADER *vih = (VIDEOINFOHEADER *)pmt->pbFormat;
    int w = vih->bmiHeader.biWidth;
    int h = abs(vih->bmiHeader.biHeight);
    if (!((w == 1280 && h == 720) || (w == 640 && h == 480))) return VFW_E_INVALIDMEDIATYPE;

    EnterCriticalSection(&pin->filter->lock);
    if (pin->connectedPin) {
        LeaveCriticalSection(&pin->filter->lock);
        return VFW_E_ALREADY_CONNECTED;
    }
    if (pin->hasCurrentMt) FreeMediaTypeFields(&pin->currentMt);
    CopyMediaTypeFields(&pin->currentMt, pmt);
    pin->hasCurrentMt = TRUE;
    pin->width = w;
    pin->height = h;
    LeaveCriticalSection(&pin->filter->lock);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE SC_GetFormat(IAMStreamConfig *self, AM_MEDIA_TYPE **ppmt) {
    if (!ppmt) return E_POINTER;
    T1CamPin *pin = PinFromStreamConfig(self);
    *ppmt = (AM_MEDIA_TYPE *)CoTaskMemAlloc(sizeof(AM_MEDIA_TYPE));
    if (!*ppmt) return E_OUTOFMEMORY;
    EnterCriticalSection(&pin->filter->lock);
    if (pin->hasCurrentMt) CopyMediaTypeFields(*ppmt, &pin->currentMt);
    else FillRgb24MediaType(*ppmt, pin->width, pin->height);
    LeaveCriticalSection(&pin->filter->lock);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE SC_GetNumberOfCapabilities(IAMStreamConfig *self, int *piCount, int *piSize) {
    (void)self;
    if (!piCount || !piSize) return E_POINTER;
    *piCount = 2;
    *piSize = sizeof(VIDEO_STREAM_CONFIG_CAPS);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE SC_GetStreamCaps(IAMStreamConfig *self, int iIndex, AM_MEDIA_TYPE **ppmt, BYTE *pSCC) {
    (void)self;
    if (!ppmt || !pSCC) return E_POINTER;
    if (iIndex < 0 || iIndex >= 2) return S_FALSE;
    int w = (iIndex == 0) ? 1280 : 640;
    int h = (iIndex == 0) ? 720 : 480;
    *ppmt = (AM_MEDIA_TYPE *)CoTaskMemAlloc(sizeof(AM_MEDIA_TYPE));
    if (!*ppmt) return E_OUTOFMEMORY;
    FillRgb24MediaType(*ppmt, w, h);

    VIDEO_STREAM_CONFIG_CAPS *scc = (VIDEO_STREAM_CONFIG_CAPS *)pSCC;
    ZeroMemory(scc, sizeof(*scc));
    scc->guid = FORMAT_VideoInfo;
    scc->VideoStandard = AnalogVideo_None;
    scc->InputSize.cx = w; scc->InputSize.cy = h;
    scc->MinCroppingSize.cx = w; scc->MinCroppingSize.cy = h;
    scc->MaxCroppingSize.cx = w; scc->MaxCroppingSize.cy = h;
    scc->CropGranularityX = 1; scc->CropGranularityY = 1;
    scc->MinOutputSize.cx = w; scc->MinOutputSize.cy = h;
    scc->MaxOutputSize.cx = w; scc->MaxOutputSize.cy = h;
    scc->OutputGranularityX = 1; scc->OutputGranularityY = 1;
    scc->MinFrameInterval = 333333;
    scc->MaxFrameInterval = 10000000;
    scc->MinBitsPerSecond = w * h * 24;
    scc->MaxBitsPerSecond = w * h * 24 * 30;
    return S_OK;
}
static IAMStreamConfigVtbl g_StreamConfigVtbl = {
    SC_QueryInterface, SC_AddRef, SC_Release,
    SC_SetFormat, SC_GetFormat, SC_GetNumberOfCapabilities, SC_GetStreamCaps
};

/* IKsPropertySet (reports PIN_CATEGORY_CAPTURE for Chrome/WebRTC/OBS) */
static HRESULT STDMETHODCALLTYPE Ks_QueryInterface(IKsPropertySet *self, REFIID riid, void **ppv) {
    return Pin_QueryInterface((IPin *)PinFromKsProp(self), riid, ppv);
}
static ULONG STDMETHODCALLTYPE Ks_AddRef(IKsPropertySet *self) {
    return Pin_AddRef((IPin *)PinFromKsProp(self));
}
static ULONG STDMETHODCALLTYPE Ks_Release(IKsPropertySet *self) {
    return Pin_Release((IPin *)PinFromKsProp(self));
}
static HRESULT STDMETHODCALLTYPE Ks_Set(IKsPropertySet *self, REFGUID guidPropSet, DWORD dwPropID, LPVOID pInst, DWORD cbInst, LPVOID pData, DWORD cbData) {
    (void)self; (void)guidPropSet; (void)dwPropID; (void)pInst; (void)cbInst; (void)pData; (void)cbData;
    return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE Ks_Get(IKsPropertySet *self, REFGUID guidPropSet, DWORD dwPropID, LPVOID pInst, DWORD cbInst, LPVOID pData, DWORD cbData, DWORD *pcbReturned) {
    (void)self; (void)pInst; (void)cbInst;
    if (!IsEqualGUID(guidPropSet, &AMPROPSETID_Pin) || dwPropID != AMPROPERTY_PIN_CATEGORY) return E_PROP_ID_UNSUPPORTED;
    if (pcbReturned) *pcbReturned = sizeof(GUID);
    if (!pData || cbData < sizeof(GUID)) return E_UNEXPECTED;
    *(GUID *)pData = PIN_CATEGORY_CAPTURE;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE Ks_QuerySupported(IKsPropertySet *self, REFGUID guidPropSet, DWORD dwPropID, DWORD *pTypeSupport) {
    (void)self;
    if (!IsEqualGUID(guidPropSet, &AMPROPSETID_Pin) || dwPropID != AMPROPERTY_PIN_CATEGORY) return E_PROP_ID_UNSUPPORTED;
    if (pTypeSupport) *pTypeSupport = KSPROPERTY_SUPPORT_GET;
    return S_OK;
}
static IKsPropertySetVtbl g_KsPropVtbl = {
    Ks_QueryInterface, Ks_AddRef, Ks_Release, Ks_Set, Ks_Get, Ks_QuerySupported
};

/* ---------------- IBaseFilter + IAMFilterMiscFlags ---------------- */
static HRESULT STDMETHODCALLTYPE Filter_QueryInterface(IBaseFilter *self, REFIID riid, void **ppv) {
    if (!ppv) return E_POINTER;
    T1CamFilter *f = (T1CamFilter *)self;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPersist) ||
        IsEqualIID(riid, &IID_IMediaFilter) || IsEqualIID(riid, &IID_IBaseFilter)) {
        *ppv = &f->lpVtbl;
    } else if (IsEqualIID(riid, &IID_IAMFilterMiscFlags)) {
        *ppv = &f->lpMiscFlagsVtbl;
    } else {
        *ppv = NULL;
        return E_NOINTERFACE;
    }
    IBaseFilter_AddRef(self);
    return S_OK;
}
static ULONG STDMETHODCALLTYPE Filter_AddRef(IBaseFilter *self) {
    return (ULONG)InterlockedIncrement(&((T1CamFilter *)self)->refCount);
}
static ULONG STDMETHODCALLTYPE Filter_Release(IBaseFilter *self) {
    T1CamFilter *f = (T1CamFilter *)self;
    LONG r = InterlockedDecrement(&f->refCount);
    if (r == 0) {
        if (f->workerThread) {
            SetEvent(f->stopEvent);
            WaitForSingleObject(f->workerThread, 3000);
            CloseHandle(f->workerThread);
        }
        if (f->stopEvent) CloseHandle(f->stopEvent);
        if (f->pin.hasCurrentMt) FreeMediaTypeFields(&f->pin.currentMt);
        if (f->clock) IReferenceClock_Release(f->clock);
        DeleteCriticalSection(&f->lock);
        free(f);
        DllRelease();
    }
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE Filter_GetClassID(IBaseFilter *self, CLSID *pClassID) {
    (void)self;
    if (!pClassID) return E_POINTER;
    *pClassID = CLSID_T1FaceTimeCamera;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE Filter_Stop(IBaseFilter *self) {
    T1CamFilter *f = (T1CamFilter *)self;
    EnterCriticalSection(&f->lock);
    if (f->workerThread) {
        SetEvent(f->stopEvent);
        LeaveCriticalSection(&f->lock);
        WaitForSingleObject(f->workerThread, 3000);
        EnterCriticalSection(&f->lock);
        CloseHandle(f->workerThread);
        f->workerThread = NULL;
    }
    if (f->pin.allocator) IMemAllocator_Decommit(f->pin.allocator);
    f->state = State_Stopped;
    LeaveCriticalSection(&f->lock);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE Filter_Pause(IBaseFilter *self) {
    T1CamFilter *f = (T1CamFilter *)self;
    EnterCriticalSection(&f->lock);
    if (f->state == State_Stopped && f->pin.allocator) {
        IMemAllocator_Commit(f->pin.allocator);
    }
    f->state = State_Paused;
    LeaveCriticalSection(&f->lock);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE Filter_Run(IBaseFilter *self, REFERENCE_TIME tStart) {
    (void)tStart;
    T1CamFilter *f = (T1CamFilter *)self;
    EnterCriticalSection(&f->lock);
    if (f->pin.allocator) IMemAllocator_Commit(f->pin.allocator);
    if (!f->workerThread && f->pin.connectedPin) {
        ResetEvent(f->stopEvent);
        f->workerThread = CreateThread(NULL, 0, CameraWorkerProc, f, 0, NULL);
    }
    f->state = State_Running;
    LeaveCriticalSection(&f->lock);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE Filter_GetState(IBaseFilter *self, DWORD dwMilliSecsTimeout, FILTER_STATE *State) {
    (void)dwMilliSecsTimeout;
    if (!State) return E_POINTER;
    *State = ((T1CamFilter *)self)->state;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE Filter_SetSyncSource(IBaseFilter *self, IReferenceClock *pClock) {
    T1CamFilter *f = (T1CamFilter *)self;
    EnterCriticalSection(&f->lock);
    if (f->clock) IReferenceClock_Release(f->clock);
    f->clock = pClock;
    if (f->clock) IReferenceClock_AddRef(f->clock);
    LeaveCriticalSection(&f->lock);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE Filter_GetSyncSource(IBaseFilter *self, IReferenceClock **pClock) {
    if (!pClock) return E_POINTER;
    T1CamFilter *f = (T1CamFilter *)self;
    EnterCriticalSection(&f->lock);
    *pClock = f->clock;
    if (*pClock) IReferenceClock_AddRef(*pClock);
    LeaveCriticalSection(&f->lock);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE Filter_EnumPins(IBaseFilter *self, IEnumPins **ppEnum) {
    if (!ppEnum) return E_POINTER;
    T1EnumPins *e = (T1EnumPins *)calloc(1, sizeof(T1EnumPins));
    if (!e) return E_OUTOFMEMORY;
    e->lpVtbl = &g_EnumPinsVtbl;
    e->refCount = 1;
    e->filter = (T1CamFilter *)self;
    IBaseFilter_AddRef(self);
    DllAddRef();
    *ppEnum = (IEnumPins *)e;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE Filter_FindPin(IBaseFilter *self, LPCWSTR Id, IPin **ppPin) {
    if (!ppPin) return E_POINTER;
    T1CamFilter *f = (T1CamFilter *)self;
    if (Id && wcscmp(Id, L"Capture") == 0) {
        *ppPin = (IPin *)&f->pin;
        IPin_AddRef(*ppPin);
        return S_OK;
    }
    *ppPin = NULL;
    return VFW_E_NOT_FOUND;
}
static HRESULT STDMETHODCALLTYPE Filter_QueryFilterInfo(IBaseFilter *self, FILTER_INFO *pInfo) {
    if (!pInfo) return E_POINTER;
    T1CamFilter *f = (T1CamFilter *)self;
    wcscpy_s(pInfo->achName, MAX_FILTER_NAME, T1_CAM_FRIENDLY_NAME);
    pInfo->pGraph = f->graph;
    if (pInfo->pGraph) IFilterGraph_AddRef(pInfo->pGraph);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE Filter_JoinFilterGraph(IBaseFilter *self, IFilterGraph *pGraph, LPCWSTR pName) {
    (void)pName;
    ((T1CamFilter *)self)->graph = pGraph;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE Filter_QueryVendorInfo(IBaseFilter *self, LPWSTR *pVendorInfo) {
    (void)self;
    if (!pVendorInfo) return E_POINTER;
    *pVendorInfo = (LPWSTR)CoTaskMemAlloc(32 * sizeof(WCHAR));
    if (!*pVendorInfo) return E_OUTOFMEMORY;
    wcscpy_s(*pVendorInfo, 32, L"Apple T1 UVC Bridge");
    return S_OK;
}
static IBaseFilterVtbl g_FilterVtbl = {
    Filter_QueryInterface, Filter_AddRef, Filter_Release, Filter_GetClassID,
    Filter_Stop, Filter_Pause, Filter_Run, Filter_GetState,
    Filter_SetSyncSource, Filter_GetSyncSource,
    Filter_EnumPins, Filter_FindPin, Filter_QueryFilterInfo,
    Filter_JoinFilterGraph, Filter_QueryVendorInfo
};

static HRESULT STDMETHODCALLTYPE Misc_QueryInterface(IAMFilterMiscFlags *self, REFIID riid, void **ppv) {
    return Filter_QueryInterface((IBaseFilter *)FilterFromMiscFlags(self), riid, ppv);
}
static ULONG STDMETHODCALLTYPE Misc_AddRef(IAMFilterMiscFlags *self) {
    return Filter_AddRef((IBaseFilter *)FilterFromMiscFlags(self));
}
static ULONG STDMETHODCALLTYPE Misc_Release(IAMFilterMiscFlags *self) {
    return Filter_Release((IBaseFilter *)FilterFromMiscFlags(self));
}
static ULONG STDMETHODCALLTYPE Misc_GetMiscFlags(IAMFilterMiscFlags *self) {
    (void)self;
    return AM_FILTER_MISC_FLAGS_IS_SOURCE;
}
static IAMFilterMiscFlagsVtbl g_MiscFlagsVtbl = {
    Misc_QueryInterface, Misc_AddRef, Misc_Release, Misc_GetMiscFlags
};

static HRESULT CreateT1CamFilter(REFIID riid, void **ppv) {
    T1CamFilter *f = (T1CamFilter *)calloc(1, sizeof(T1CamFilter));
    if (!f) return E_OUTOFMEMORY;
    f->lpVtbl = &g_FilterVtbl;
    f->lpMiscFlagsVtbl = &g_MiscFlagsVtbl;
    f->refCount = 1;
    f->state = State_Stopped;
    InitializeCriticalSection(&f->lock);
    f->stopEvent = CreateEventW(NULL, TRUE, FALSE, NULL);

    f->pin.lpVtbl = &g_PinVtbl;
    f->pin.lpStreamConfigVtbl = &g_StreamConfigVtbl;
    f->pin.lpKsPropVtbl = &g_KsPropVtbl;
    f->pin.filter = f;
    f->pin.width = 640;
    f->pin.height = 480;

    DllAddRef();
    HRESULT hr = Filter_QueryInterface((IBaseFilter *)f, riid, ppv);
    Filter_Release((IBaseFilter *)f);
    return hr;
}

/* ---------------- IClassFactory & DLL Exports ---------------- */
static HRESULT STDMETHODCALLTYPE CF_QueryInterface(IClassFactory *self, REFIID riid, void **ppv) {
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) {
        *ppv = self;
        DllAddRef();
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE CF_AddRef(IClassFactory *self) { (void)self; DllAddRef(); return 2; }
static ULONG STDMETHODCALLTYPE CF_Release(IClassFactory *self) { (void)self; DllRelease(); return 1; }
static HRESULT STDMETHODCALLTYPE CF_CreateInstance(IClassFactory *self, IUnknown *pOuter, REFIID riid, void **ppv) {
    (void)self;
    if (pOuter) return CLASS_E_NOAGGREGATION;
    return CreateT1CamFilter(riid, ppv);
}
static HRESULT STDMETHODCALLTYPE CF_LockServer(IClassFactory *self, BOOL fLock) {
    (void)self;
    if (fLock) DllAddRef(); else DllRelease();
    return S_OK;
}
static IClassFactoryVtbl g_CFVtbl = { CF_QueryInterface, CF_AddRef, CF_Release, CF_CreateInstance, CF_LockServer };
static IClassFactory g_ClassFactory = { &g_CFVtbl };

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_hModule = hinst;
        DisableThreadLibraryCalls(hinst);
    }
    return TRUE;
}

HRESULT STDAPICALLTYPE DllGetClassObject(REFCLSID rclsid, REFIID riid, LPVOID *ppv) {
    if (!ppv) return E_POINTER;
    if (!IsEqualCLSID(rclsid, &CLSID_T1FaceTimeCamera)) {
        *ppv = NULL;
        return CLASS_E_CLASSNOTAVAILABLE;
    }
    return CF_QueryInterface(&g_ClassFactory, riid, ppv);
}

HRESULT STDAPICALLTYPE DllCanUnloadNow(void) {
    return (g_dllRefs == 0) ? S_OK : S_FALSE;
}

HRESULT STDAPICALLTYPE DllRegisterServer(void) {
    WCHAR dllPath[MAX_PATH];
    if (!GetModuleFileNameW(g_hModule, dllPath, MAX_PATH)) return E_FAIL;

    HKEY hkClsid = NULL, hkInproc = NULL;
    if (RegCreateKeyExW(HKEY_CLASSES_ROOT, L"CLSID\\" T1_CAM_CLSID_STR, 0, NULL, 0, KEY_WRITE, NULL, &hkClsid, NULL) != ERROR_SUCCESS) {
        return E_ACCESSDENIED;
    }
    RegSetValueExW(hkClsid, NULL, 0, REG_SZ, (const BYTE *)T1_CAM_FRIENDLY_NAME, sizeof(T1_CAM_FRIENDLY_NAME));
    if (RegCreateKeyExW(hkClsid, L"InprocServer32", 0, NULL, 0, KEY_WRITE, NULL, &hkInproc, NULL) == ERROR_SUCCESS) {
        RegSetValueExW(hkInproc, NULL, 0, REG_SZ, (const BYTE *)dllPath, (DWORD)((wcslen(dllPath) + 1) * sizeof(WCHAR)));
        const WCHAR both[] = L"Both";
        RegSetValueExW(hkInproc, L"ThreadingModel", 0, REG_SZ, (const BYTE *)both, sizeof(both));
        RegCloseKey(hkInproc);
    }
    RegCloseKey(hkClsid);

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IFilterMapper2 *fm = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FilterMapper2, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterMapper2, (void **)&fm);
    if (SUCCEEDED(hr)) {
        REGPINTYPES pinTypes = { &MEDIATYPE_Video, &MEDIASUBTYPE_RGB24 };
        REGFILTERPINS2 pin = { REG_PINFLAG_B_OUTPUT, 1, 1, &pinTypes, 0, NULL, &PIN_CATEGORY_CAPTURE };
        REGFILTER2 rf2;
        rf2.dwVersion = 2;
        rf2.dwMerit = MERIT_DO_NOT_USE;
        rf2.cPins2 = 1;
        rf2.rgPins2 = &pin;

        IMoniker *moniker = NULL;
        hr = IFilterMapper2_RegisterFilter(fm, &CLSID_T1FaceTimeCamera, T1_CAM_FRIENDLY_NAME,
                                           &moniker, &CLSID_VideoInputDeviceCategory, T1_CAM_FRIENDLY_NAME, &rf2);
        if (moniker) IMoniker_Release(moniker);
        IFilterMapper2_Release(fm);
    }
    CoUninitialize();
    return hr;
}

HRESULT STDAPICALLTYPE DllUnregisterServer(void) {
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IFilterMapper2 *fm = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_FilterMapper2, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterMapper2, (void **)&fm))) {
        IFilterMapper2_UnregisterFilter(fm, &CLSID_VideoInputDeviceCategory, T1_CAM_FRIENDLY_NAME, &CLSID_T1FaceTimeCamera);
        IFilterMapper2_Release(fm);
    }
    CoUninitialize();
    RegDeleteTreeW(HKEY_CLASSES_ROOT, L"CLSID\\" T1_CAM_CLSID_STR);
    return S_OK;
}

