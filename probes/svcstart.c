/* svcstart.c - SVCSTART.EXE name [ms] > out: StartService(name) through kexnt's service emulation, then
 * QueryServiceStatus every 10 ms for `ms` (default 3000) - prints each state change with its tick relative to the
 * StartService call (Office 2010's OSPPSVC: when does RUNNING come, and does StartService return before ServiceMain,
 * as on NT). Built for NT 6.0 (runs with kexnt). */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv)
{
    const char *name = argc > 1 ? argv[1] : "osppsvc"; DWORD ms = argc > 2 ? strtoul(argv[2], NULL, 0) : 3000;
    SC_HANDLE m = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT), s; SERVICE_STATUS st; DWORD t0, last = 0xFFFFFFFF; BOOL ok;
    if (!m) { printf("OpenSCManager %lu\n", GetLastError()); return 1; }
    s = OpenServiceA(m, name, SERVICE_START | SERVICE_QUERY_STATUS);
    if (!s) { printf("OpenService %lu\n", GetLastError()); return 1; }
    t0 = GetTickCount(); ok = StartServiceA(s, 0, NULL);
    printf("StartService %d error %lu after %lu ms (tick %lu)\n", ok, ok ? 0 : GetLastError(), GetTickCount() - t0, t0);
    while (GetTickCount() - t0 < ms) {
        if (QueryServiceStatus(s, &st) && st.dwCurrentState != last) {
            printf("  +%5lu ms state %lu accept %lx\n", GetTickCount() - t0, st.dwCurrentState, st.dwControlsAccepted); last = st.dwCurrentState;
        }
        Sleep(10);
    }
    return 0;
}
