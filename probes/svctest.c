/* svctest.c - SVCTEST.EXE: the NT service calls an installer makes (create, describe, query, start, enumerate, names,
 * delete), printed with their results. Build as an NT 5.1 program (kexnt). */
#include <windows.h>
#include <stdio.h>
int main(void)
{
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS), s, s2; SERVICE_DESCRIPTIONW d; BYTE buf[2048]; DWORD n = 0, cnt = 0, res = 0;
    SERVICE_STATUS st; WCHAR nm[256]; DWORD cch = 256;
    printf("OpenSCManager %p\n", (void *)m);
    s = CreateServiceW(m, L"KexTestSvc", L"KernelEx test service", SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
                       SERVICE_ERROR_NORMAL, L"\"C:\\KEXTEST\\SVC.EXE\" -service", NULL, NULL, L"RpcSs\0\0", NULL, NULL);
    printf("CreateService %p error %lu\n", (void *)s, s ? 0 : GetLastError());
    printf("CreateService again: %p error %lu (expect 1073)\n", (void *)CreateServiceW(m, L"KexTestSvc", L"x", 0, 0x10, 3, 1, L"x.exe", NULL, NULL, NULL, NULL, NULL), GetLastError());
    d.lpDescription = L"Recorded by KernelEx-NG"; printf("ChangeServiceConfig2 %d\n", ChangeServiceConfig2W(s, SERVICE_CONFIG_DESCRIPTION, &d));
    printf("QueryServiceConfig2 %d", QueryServiceConfig2W(s, SERVICE_CONFIG_DESCRIPTION, buf, sizeof buf, &n)); wprintf(L" '%ls'\n", ((SERVICE_DESCRIPTIONW *)buf)->lpDescription);
    if (QueryServiceConfigW(s, (QUERY_SERVICE_CONFIGW *)buf, sizeof buf, &n)) { QUERY_SERVICE_CONFIGW *c = (QUERY_SERVICE_CONFIGW *)buf;
        wprintf(L"QueryServiceConfig type %lx start %lu path '%ls' deps '%ls' user '%ls' display '%ls'\n", c->dwServiceType, c->dwStartType, c->lpBinaryPathName, c->lpDependencies, c->lpServiceStartName, c->lpDisplayName); }
    else printf("QueryServiceConfig failed %lu\n", GetLastError());
    printf("QueryServiceStatus %d state %lu\n", QueryServiceStatus(s, &st), st.dwCurrentState);
    printf("StartService %d (expect 1)\n", StartServiceW(s, 0, NULL));
    printf("ChangeServiceConfig %d\n", ChangeServiceConfigW(s, SERVICE_NO_CHANGE, SERVICE_DEMAND_START, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, NULL));
    printf("CloseServiceHandle %d\n", CloseServiceHandle(s));
    s2 = OpenServiceW(m, L"kextestsvc", SERVICE_ALL_ACCESS); printf("OpenService %p\n", (void *)s2);
    printf("GetServiceKeyName %d", GetServiceKeyNameW(m, L"KernelEx test service", nm, &cch)); wprintf(L" '%ls'\n", nm);
    printf("EnumServicesStatus %d", EnumServicesStatusW(m, SERVICE_WIN32, SERVICE_STATE_ALL, (ENUM_SERVICE_STATUSW *)buf, sizeof buf, &n, &cnt, &res));
    printf(" count %lu", cnt); if (cnt) wprintf(L" first '%ls'", ((ENUM_SERVICE_STATUSW *)buf)->lpServiceName); printf("\n");
    printf("DeleteService %d\n", DeleteService(s2)); CloseServiceHandle(s2);
    printf("OpenService after delete %p error %lu (expect 1060)\n", (void *)OpenServiceW(m, L"KexTestSvc", 0), GetLastError());
    printf("CloseServiceHandle(SCM) %d\n", CloseServiceHandle(m));
    return 0;
}
