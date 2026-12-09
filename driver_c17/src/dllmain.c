/*
 * Touch ID Enabler for Windows Boot Camp (t1-touchid-bootcamp-bridge)
 * Phase 4: WBDI User-Mode DLL Entry Point (driver_c17/src/dllmain.c)
 *
 * Compiler Standard : ISO/IEC 9899:2017 (/std:c17 /W4 /WX)
 * Target Platform   : Windows 10/11 x64 (Loaded by WbioSrvc.exe)
 *
 * OS Loader-Lock Safety Rules:
 *   1. Never open Named Pipes, spawn threads, or call LoadLibrary inside DllMain.
 *   2. DisableThreadLibraryCalls() suppresses DLL_THREAD_ATTACH/DETACH overhead
 *      when WbioSrvc dispatches biometric thread-pool workers.
 *   3. T1DriverInitialize() performs only lightweight in-process state setup;
 *      pipe connections occur lazily inside pipeline adapter attach/transact calls.
 */

#include "driver.h"

/* System import libraries required by Rust x86_64-pc-windows-msvc staticlib */
#pragma comment(lib, "kernel32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "userenv.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "synchronization.lib")

BOOL WINAPI DllMain(
    HINSTANCE hinstDLL,
    DWORD     fdwReason,
    LPVOID    lpvReserved)
{
    switch (fdwReason) {
    case DLL_PROCESS_ATTACH:
        if (hinstDLL == NULL) {
            return FALSE;
        }

        /* Suppress per-thread notifications to avoid unnecessary loader-lock serialization */
        (VOID)DisableThreadLibraryCalls(hinstDLL);

        if (FAILED(T1DriverInitialize(hinstDLL))) {
            return FALSE;
        }
        break;

    case DLL_PROCESS_DETACH:
        /*
         * Only tear down global synchronization state when unloaded dynamically
         * via FreeLibrary (lpvReserved == NULL). During process termination
         * (lpvReserved != NULL), the OS reclaims process memory automatically.
         */
        if (lpvReserved == NULL) {
            T1DriverShutdown();
        }
        break;

    case DLL_THREAD_ATTACH:
    case DLL_THREAD_DETACH:
    default:
        break;
    }

    return TRUE;
}