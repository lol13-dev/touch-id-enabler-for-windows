#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#ifndef SERVICE_ACCEPT_POWEREVENT
#define SERVICE_ACCEPT_POWEREVENT 0x00000040
#endif
#ifndef SERVICE_CONTROL_POWEREVENT
#define SERVICE_CONTROL_POWEREVENT 0x0000000D
#endif
#ifndef PBT_APMSUSPEND
#define PBT_APMSUSPEND 0x0004
#endif
#ifndef PBT_APMRESUMESUSPEND
#define PBT_APMRESUMESUSPEND 0x0007
#endif
#ifndef PBT_APMRESUMEAUTOMATIC
#define PBT_APMRESUMEAUTOMATIC 0x0012
#endif

#define T1_SVC_NAME       L"T1TouchIDBridge"
#define T1_READY_EVENT    L"Global\\T1TouchIDBridgeReady"
#define T1_SUSPEND_EVENT  L"Global\\T1TouchIDBridgeSuspend"
#define T1_RESUME_EVENT   L"Global\\T1TouchIDBridgeResume"
#define T1_WORK_DIR       L"C:\\ProgramData\\T1TouchIDBridge"
#define T1_LOG_PATH       L"C:\\ProgramData\\T1TouchIDBridge\\t1_bridge_service.log"
#define T1_CMD_LINE       L"\"C:\\ProgramData\\T1TouchIDBridge\\python\\python.exe\" -u \"C:\\ProgramData\\T1TouchIDBridge\\sim_python\\t1_live_bridge.py\" --mode live-t1 --verbose"

static SERVICE_STATUS_HANDLE g_StatusHandle  = NULL;
static SERVICE_STATUS        g_Status        = {0};
static HANDLE                g_StopEvent     = NULL;
static HANDLE                g_SuspendEvent  = NULL;
static HANDLE                g_ResumeEvent   = NULL;
static HANDLE                g_ChildProc     = NULL;
static HANDLE                g_JobHandle     = NULL;

static void ReportSvcStatus(DWORD state, DWORD win32ExitCode, DWORD waitHintMs) {
    static DWORD checkPoint = 1;
    g_Status.dwServiceType             = SERVICE_WIN32_OWN_PROCESS;
    g_Status.dwCurrentState            = state;
    g_Status.dwWin32ExitCode           = win32ExitCode;
    g_Status.dwServiceSpecificExitCode = 0;
    g_Status.dwWaitHint                = waitHintMs;
    g_Status.dwControlsAccepted        = (state == SERVICE_RUNNING)
        ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_POWEREVENT)
        : 0;
    g_Status.dwCheckPoint = (state == SERVICE_RUNNING || state == SERVICE_STOPPED)
        ? 0
        : checkPoint++;
    if (g_StatusHandle != NULL) {
        SetServiceStatus(g_StatusHandle, &g_Status);
    }
}

static DWORD WINAPI SvcCtrlHandlerEx(DWORD control, DWORD eventType, LPVOID eventData, LPVOID context) {
    (void)eventData;
    (void)context;
    switch (control) {
        case SERVICE_CONTROL_STOP:
        case SERVICE_CONTROL_SHUTDOWN:
            ReportSvcStatus(SERVICE_STOP_PENDING, NO_ERROR, 5000);
            if (g_StopEvent != NULL) {
                SetEvent(g_StopEvent);
            }
            return NO_ERROR;
        case SERVICE_CONTROL_POWEREVENT:
            if (eventType == PBT_APMSUSPEND) {
                if (g_SuspendEvent != NULL) {
                    SetEvent(g_SuspendEvent);
                }
            } else if (eventType == PBT_APMRESUMEAUTOMATIC || eventType == PBT_APMRESUMESUSPEND) {
                if (g_ResumeEvent != NULL) {
                    SetEvent(g_ResumeEvent);
                }
            }
            return NO_ERROR;
        case SERVICE_CONTROL_INTERROGATE:
            return NO_ERROR;
        default:
            return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

static BOOL LaunchPythonBridge(HANDLE hReadyEvent) {
    SECURITY_ATTRIBUTES sa = {0};
    sa.nLength        = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE hLog = CreateFileW(
        T1_LOG_PATH,
        GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        &sa,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );

    g_JobHandle = CreateJobObjectW(NULL, NULL);
    if (g_JobHandle != NULL) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli = {0};
        jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(g_JobHandle, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli));
    }

    STARTUPINFOW si = {0};
    si.cb = sizeof(si);
    if (hLog != INVALID_HANDLE_VALUE) {
        si.dwFlags    = STARTF_USESTDHANDLES;
        si.hStdInput  = INVALID_HANDLE_VALUE;
        si.hStdOutput = hLog;
        si.hStdError  = hLog;
    }

    wchar_t cmdBuf[512];
    lstrcpynW(cmdBuf, T1_CMD_LINE, (int)(sizeof(cmdBuf) / sizeof(cmdBuf[0])));

    PROCESS_INFORMATION pi = {0};
    BOOL ok = CreateProcessW(
        NULL,
        cmdBuf,
        NULL,
        NULL,
        (hLog != INVALID_HANDLE_VALUE) ? TRUE : FALSE,
        CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
        NULL,
        T1_WORK_DIR,
        &si,
        &pi
    );

    if (hLog != INVALID_HANDLE_VALUE) {
        CloseHandle(hLog);
    }
    if (!ok) {
        return FALSE;
    }

    if (g_JobHandle != NULL) {
        AssignProcessToJobObject(g_JobHandle, pi.hProcess);
    }
    CloseHandle(pi.hThread);
    g_ChildProc = pi.hProcess;

    HANDLE waitHandles[3] = { hReadyEvent, g_StopEvent, g_ChildProc };
    for (int i = 0; i < 25; ++i) {
        DWORD w = WaitForMultipleObjects(3, waitHandles, FALSE, 1000);
        if (w == WAIT_OBJECT_0) {
            return TRUE;
        }
        if (w == WAIT_OBJECT_0 + 1 || w == WAIT_OBJECT_0 + 2) {
            return FALSE;
        }
        ReportSvcStatus(SERVICE_START_PENDING, NO_ERROR, 5000);
    }
    return TRUE;
}

static void CleanupGlobals(HANDLE hReady) {
    if (g_ChildProc != NULL) {
        CloseHandle(g_ChildProc);
        g_ChildProc = NULL;
    }
    if (g_JobHandle != NULL) {
        CloseHandle(g_JobHandle);
        g_JobHandle = NULL;
    }
    if (hReady != NULL) {
        CloseHandle(hReady);
    }
    if (g_ResumeEvent != NULL) {
        CloseHandle(g_ResumeEvent);
        g_ResumeEvent = NULL;
    }
    if (g_SuspendEvent != NULL) {
        CloseHandle(g_SuspendEvent);
        g_SuspendEvent = NULL;
    }
    if (g_StopEvent != NULL) {
        CloseHandle(g_StopEvent);
        g_StopEvent = NULL;
    }
}

static void WINAPI SvcMain(DWORD argc, LPWSTR *argv) {
    (void)argc;
    (void)argv;

    g_StatusHandle = RegisterServiceCtrlHandlerExW(T1_SVC_NAME, SvcCtrlHandlerEx, NULL);
    if (g_StatusHandle == NULL) {
        return;
    }

    ReportSvcStatus(SERVICE_START_PENDING, NO_ERROR, 15000);

    g_StopEvent    = CreateEventW(NULL, TRUE,  FALSE, NULL);
    g_SuspendEvent = CreateEventW(NULL, FALSE, FALSE, T1_SUSPEND_EVENT);
    g_ResumeEvent  = CreateEventW(NULL, FALSE, FALSE, T1_RESUME_EVENT);
    HANDLE hReady  = CreateEventW(NULL, TRUE,  FALSE, T1_READY_EVENT);

    if (g_StopEvent == NULL || g_SuspendEvent == NULL || g_ResumeEvent == NULL || hReady == NULL) {
        DWORD err = GetLastError();
        CleanupGlobals(hReady);
        ReportSvcStatus(SERVICE_STOPPED, err, 0);
        return;
    }
    ResetEvent(hReady);

    if (!LaunchPythonBridge(hReady)) {
        DWORD err = GetLastError();
        if (g_ChildProc != NULL) {
            TerminateProcess(g_ChildProc, 1);
        }
        CleanupGlobals(hReady);
        ReportSvcStatus(SERVICE_STOPPED, (err != 0) ? err : ERROR_SERVICE_SPECIFIC_ERROR, 0);
        return;
    }

    ReportSvcStatus(SERVICE_RUNNING, NO_ERROR, 0);

    HANDLE runHandles[2] = { g_StopEvent, g_ChildProc };
    DWORD waitRes = WaitForMultipleObjects(2, runHandles, FALSE, INFINITE);

    DWORD exitCode = NO_ERROR;
    if (waitRes == WAIT_OBJECT_0) {
        GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, GetProcessId(g_ChildProc));
        if (WaitForSingleObject(g_ChildProc, 3000) != WAIT_OBJECT_0) {
            TerminateProcess(g_ChildProc, 0);
        }
    } else {
        exitCode = ERROR_PROCESS_ABORTED;
    }

    CleanupGlobals(hReady);
    ReportSvcStatus(SERVICE_STOPPED, exitCode, 0);
}

int wmain(void) {
    SERVICE_TABLE_ENTRYW dispatchTable[] = {
        { T1_SVC_NAME, (LPSERVICE_MAIN_FUNCTIONW)SvcMain },
        { NULL, NULL }
    };
    if (!StartServiceCtrlDispatcherW(dispatchTable)) {
        return (int)GetLastError();
    }
    return 0;
}