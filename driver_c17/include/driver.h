/*
 * Touch ID Enabler for Windows Boot Camp (t1-touchid-bootcamp-bridge)
 * Phase 4: Master WBDI User-Mode Driver Header (driver_c17/include/driver.h)
 *
 * Compiler Standard : ISO/IEC 9899:2017 (/std:c17 /W4 /WX)
 * Target Platform   : Windows 10/11 x64 (WbioSrvc / WBDI Adapter DLL)
 *
 * Explicit x64 ABI Memory Layouts (Zero Implicit Padding):
 *   T1_DRIVER_CONFIG    :  32 bytes (0x20), 8-byte aligned
 *   T1_DRIVER_STATS     :  48 bytes (0x30), 8-byte aligned
 *   T1_PIPELINE_CONTEXT : 160 bytes (0xA0), 8-byte aligned
 */

#ifndef T1_WBDI_DRIVER_H
#define T1_WBDI_DRIVER_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <winioctl.h>
#include <winbio.h>
#include <winbio_ioctl.h>

/* Windows SDK 10.0.26100.0 winbio_adapter.h uses ARGUMENT_PRESENT() without defining it in user mode */
#ifndef ARGUMENT_PRESENT
#define ARGUMENT_PRESENT(ArgumentPointer) ((const void *)(ArgumentPointer) != NULL)
#endif

#include <winbio_adapter.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "rust_bridge.h"

/* --------------------------------------------------------------------------
 * Driver Identity, Magic Signatures & Default Bridge Parameters
 * -------------------------------------------------------------------------- */

#define T1_DRIVER_NAME_W               L"T1TouchIDBridgeWBDI"
#define T1_DRIVER_DEFAULT_PIPE_W       L"\\\\.\\pipe\\TouchIDBridge"
#define T1_DRIVER_VERSION_MAJOR        1u
#define T1_DRIVER_VERSION_MINOR        0u

/* Context magic signature "T1CX" in little-endian (0x54, 0x31, 0x43, 0x58) */
#define T1_PIPELINE_CONTEXT_MAGIC      0x58433154u

/* Default IPC timeouts (milliseconds) */
#define T1_DEFAULT_CONNECT_TIMEOUT_MS  2500u
#define T1_DEFAULT_IO_TIMEOUT_MS       5000u

/* Simulated sensor states aligned with WBDI sensor adapter lifecycle */
#define T1_SENSOR_STATE_UNINITIALIZED  0u
#define T1_SENSOR_STATE_READY          1u
#define T1_SENSOR_STATE_CAPTURING      2u
#define T1_SENSOR_STATE_ERROR          3u

/* Forward declaration of Named Pipe transport handle defined in pipe_transport.h */
typedef struct T1_PIPE_TRANSPORT T1_PIPE_TRANSPORT;

/* --------------------------------------------------------------------------
 * Driver Configuration Structure (32 bytes / 0x20, 8-byte aligned)
 *
 * Offset  Size  Field
 * ------  ----  ------------------------------------------------------------
 * 0x00    4     struct_size (sizeof(T1_DRIVER_CONFIG) == 32)
 * 0x04    4     connect_timeout_ms
 * 0x08    4     io_timeout_ms
 * 0x0C    4     default_sim_mode (T1_SIM_MODE_*)
 * 0x10    8     pipe_name (NUL-terminated wide string)
 * 0x18    4     enforce_enrolled_digest (1 = enforce Finger #1 digest, 0 = MAC only)
 * 0x1C    4     reserved (must be 0)
 * -------------------------------------------------------------------------- */
typedef struct T1_DRIVER_CONFIG {
    uint32_t       struct_size;
    uint32_t       connect_timeout_ms;
    uint32_t       io_timeout_ms;
    uint32_t       default_sim_mode;
    const wchar_t *pipe_name;
    uint32_t       enforce_enrolled_digest;
    uint32_t       reserved;
} T1_DRIVER_CONFIG;

_Static_assert(sizeof(T1_DRIVER_CONFIG) == 32u, "T1_DRIVER_CONFIG must be 32 bytes");
_Static_assert(offsetof(T1_DRIVER_CONFIG, pipe_name) == 0x10u, "pipe_name offset must be 0x10");

/* --------------------------------------------------------------------------
 * Atomic Driver Telemetry Counters (48 bytes / 0x30, 8-byte aligned)
 *
 * Offset  Size  Field
 * ------  ----  ------------------------------------------------------------
 * 0x00    8     total_requests
 * 0x08    8     total_captures
 * 0x10    8     successful_matches
 * 0x18    8     rejected_captures
 * 0x20    8     protocol_errors
 * 0x28    4     last_hresult
 * 0x2C    4     reserved
 * -------------------------------------------------------------------------- */
typedef struct T1_DRIVER_STATS {
    volatile LONG64 total_requests;
    volatile LONG64 total_captures;
    volatile LONG64 successful_matches;
    volatile LONG64 rejected_captures;
    volatile LONG64 protocol_errors;
    volatile LONG   last_hresult;
    uint32_t        reserved;
} T1_DRIVER_STATS;

_Static_assert(sizeof(T1_DRIVER_STATS) == 48u, "T1_DRIVER_STATS must be 48 bytes");
_Static_assert(offsetof(T1_DRIVER_STATS, last_hresult) == 0x28u, "last_hresult offset must be 0x28");

/* --------------------------------------------------------------------------
 * Per-Pipeline WBDI Adapter Context (160 bytes / 0xA0, 8-byte aligned)
 *
 * Shared across Sensor, Engine, and Storage adapters attached to a single
 * Windows Biometric Framework (WBF) pipeline instance.
 *
 * Offset  Size  Field
 * ------  ----  ------------------------------------------------------------
 * 0x00    4     magic (T1_PIPELINE_CONTEXT_MAGIC == 0x58433154)
 * 0x04    4     struct_size (sizeof(T1_PIPELINE_CONTEXT) == 160)
 * 0x08    8     transport (pointer to T1_PIPE_TRANSPORT)
 * 0x10    4     seq_counter (InterlockedIncrement sequence generator)
 * 0x14    4     sensor_state (T1_SENSOR_STATE_*)
 * 0x18    4     default_sim_mode (T1_SIM_MODE_*)
 * 0x1C    4     has_valid_capture (1 if last_capture holds verified sample)
 * 0x20    4     last_capture_seq_id (sequence ID bound to last_capture MAC)
 * 0x24    4     enrolled_slot_active (1 if virtual storage slot is populated)
 * 0x28    80    last_capture (T1CaptureResponse, zeroized on clear/destroy)
 * 0x78    32    enrolled_digest (SHA-256 reference template digest)
 * 0x98    4     enrolled_finger_id (1 = right index finger)
 * 0x9C    4     reserved
 * -------------------------------------------------------------------------- */
typedef struct T1_PIPELINE_CONTEXT {
    uint32_t           magic;
    uint32_t           struct_size;
    T1_PIPE_TRANSPORT *transport;
    volatile LONG      seq_counter;
    uint32_t           sensor_state;
    uint32_t           default_sim_mode;
    uint32_t           has_valid_capture;
    uint32_t           last_capture_seq_id;
    uint32_t           enrolled_slot_active;
    T1CaptureResponse  last_capture;
    uint8_t            enrolled_digest[T1_CRYPTO_BYTES];
    uint32_t           enrolled_finger_id;
    uint32_t           reserved;
    OVERLAPPED         capture_overlapped;
} T1_PIPELINE_CONTEXT;

_Static_assert(sizeof(T1_PIPELINE_CONTEXT) == 192u, "T1_PIPELINE_CONTEXT must be 192 bytes");
_Static_assert(offsetof(T1_PIPELINE_CONTEXT, transport) == 0x08u, "transport offset must be 0x08");
_Static_assert(offsetof(T1_PIPELINE_CONTEXT, last_capture) == 0x28u, "last_capture offset must be 0x28");
_Static_assert(offsetof(T1_PIPELINE_CONTEXT, enrolled_digest) == 0x78u, "enrolled_digest offset must be 0x78");
_Static_assert(offsetof(T1_PIPELINE_CONTEXT, capture_overlapped) == 0xA0u, "capture_overlapped offset must be 0xA0");

/* --------------------------------------------------------------------------
 * Driver Lifecycle & Context Management API (Implemented in driver.c)
 * -------------------------------------------------------------------------- */

HRESULT   T1DriverInitialize(HINSTANCE hInstance);
VOID      T1DriverShutdown(VOID);
BOOL      T1DriverIsInitialized(VOID);
HINSTANCE T1DriverGetModuleInstance(VOID);

VOID      T1DriverGetDefaultConfig(T1_DRIVER_CONFIG *pOutConfig);
HRESULT   T1DriverCreatePipelineContext(T1_PIPELINE_CONTEXT **ppContext);
VOID      T1DriverDestroyPipelineContext(T1_PIPELINE_CONTEXT *pContext);
BOOL      T1DriverValidatePipelineContext(const T1_PIPELINE_CONTEXT *pContext);

uint32_t  T1DriverNextSequenceId(T1_PIPELINE_CONTEXT *pContext);
VOID      T1DriverClearCaptureState(T1_PIPELINE_CONTEXT *pContext);

VOID      T1DriverRecordRequest(VOID);
VOID      T1DriverRecordCaptureOutcome(HRESULT hrResult, BOOL matched);
VOID      T1DriverRecordProtocolError(HRESULT hrError);
VOID      T1DriverGetStatsSnapshot(T1_DRIVER_STATS *pOutStats);

HRESULT   T1MapBridgeStatusToHresult(uint32_t bridgeStatus);
VOID      T1DriverTrace(const char *tag, HRESULT hr);

#endif /* T1_WBDI_DRIVER_H */