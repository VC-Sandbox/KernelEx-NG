/* svcrun.c - KernelEx-NG probe (build 205): an NT service that really runs. "svcrun" = install, start, query, stop,
 * delete itself as service "KexTestSvc"; the service side reports RUNNING and stops on SERVICE_CONTROL_STOP.
 * Output: C:\SVCRUN.TXT */
#include <windows.h>
#include <stdio.h>
static SERVICE_STATUS_HANDLE g_h; static SERVICE_STATUS g_st; static HANDLE g_stop;
static void lg(const char *f, DWORD a, DWORD b) { FILE *o = fopen("C:\\SVCRUN.TXT", "a"); if (o) { fprintf(o, f, a, b); fputc('\n', o); fclose(o); } }
static DWORD WINAPI handler(DWORD c, DWORD t, LPVOID d, LPVOID x)
{
    lg("service: control %lu", c, 0);
    if (c == SERVICE_CONTROL_STOP) { g_st.dwCurrentState = SERVICE_STOP_PENDING; SetServiceStatus(g_h, &g_st); SetEvent(g_stop); }
    return NO_ERROR;
}
static void WINAPI svcmain(DWORD argc, LPWSTR *argv)
{
    char n[64]; WideCharToMultiByte(CP_ACP, 0, argv[0], -1, n, 64, NULL, NULL);
    g_h = RegisterServiceCtrlHandlerExW(argv[0], handler, NULL);
    lg("service: ServiceMain, handle %08lx, name ok %lu", (DWORD)(ULONG_PTR)g_h, !lstrcmpiA(n, "KexTestSvc"));
    g_stop = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_st.dwServiceType = SERVICE_WIN32_OWN_PROCESS; g_st.dwCurrentState = SERVICE_RUNNING; g_st.dwControlsAccepted = SERVICE_ACCEPT_STOP;
    SetServiceStatus(g_h, &g_st);
    WaitForSingleObject(g_stop, 60000);
    g_st.dwCurrentState = SERVICE_STOPPED; g_st.dwWin32ExitCode = 0; SetServiceStatus(g_h, &g_st);
    lg("service: stopped", 0, 0);
}
int main(int argc, char **argv)
{
    char self[MAX_PATH], path[MAX_PATH + 8]; SC_HANDLE m, s; SERVICE_STATUS st; SERVICE_STATUS_PROCESS sp; DWORD need, i; BOOL r;
    if (argc > 1 && !lstrcmpiA(argv[1], "svc")) {
        SERVICE_TABLE_ENTRYW t[] = { { L"KexTestSvc", svcmain }, { NULL, NULL } };
        r = StartServiceCtrlDispatcherW(t); lg("service: dispatcher returned %lu err %lu", r, r ? 0 : GetLastError()); return 0;
    }
    DeleteFileA("C:\\SVCRUN.TXT");
    r = StartServiceCtrlDispatcherW((SERVICE_TABLE_ENTRYW[]){ { L"X", svcmain }, { NULL, NULL } });
    lg("dispatcher outside a service: %lu err %lu", r, GetLastError());
    GetModuleFileNameA(NULL, self, MAX_PATH); wsprintfA(path, "%s svc", self);
    m = OpenSCManagerA(NULL, NULL, SC_MANAGER_ALL_ACCESS); lg("OpenSCManager %08lx", (DWORD)(ULONG_PTR)m, 0);
    s = OpenServiceA(m, "KexTestSvc", SERVICE_ALL_ACCESS); if (s) { DeleteService(s); CloseServiceHandle(s); }
    s = CreateServiceA(m, "KexTestSvc", "KexNG test service", SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, path, NULL, NULL, NULL, NULL, NULL);
    lg("CreateService %08lx err %lu", (DWORD)(ULONG_PTR)s, GetLastError());
    QueryServiceStatus(s, &st); lg("before start: state %lu", st.dwCurrentState, 0);
    r = StartServiceA(s, 0, NULL); lg("StartService %lu err %lu", r, r ? 0 : GetLastError());
    for (i = 0; i < 100; i++) { QueryServiceStatus(s, &st); if (st.dwCurrentState == SERVICE_RUNNING) break; Sleep(100); }
    QueryServiceStatusEx(s, SC_STATUS_PROCESS_INFO, (BYTE *)&sp, sizeof sp, &need);
    lg("running: state %lu, pid nonzero %lu", st.dwCurrentState, sp.dwProcessId != 0);
    r = StartServiceA(s, 0, NULL); lg("second StartService %lu err %lu (1056 expected)", r, r ? 0 : GetLastError());
    r = ControlService(s, SERVICE_CONTROL_STOP, &st); lg("ControlService(stop) %lu state %lu", r, st.dwCurrentState);
    for (i = 0; i < 100; i++) { QueryServiceStatus(s, &st); if (st.dwCurrentState == SERVICE_STOPPED) break; Sleep(100); }
    lg("after stop: state %lu", st.dwCurrentState, 0);
    r = ControlService(s, SERVICE_CONTROL_STOP, &st); lg("stop when stopped %lu err %lu (1062 expected)", r, r ? 0 : GetLastError());
    r = DeleteService(s); lg("DeleteService %lu", r, 0); CloseServiceHandle(s); CloseServiceHandle(m);
    return 0;
}
