/* deskleak.c - DESKLEAK.EXE out rounds: programs that make a window station and a desktop, start a child on it (as Chromium's sandbox does) and
 * are ended without closing anything. CreateDesktop must go on working. */
#include <windows.h>
#include <stdio.h>
int main(int c, char **v)
{
    char cmd[300], n[64]; STARTUPINFOA si; PROCESS_INFORMATION pi; int i, k = atoi(v[2]); DWORD x; FILE *o;
    if (v[1][0] == '-') {
        HWINSTA old = GetProcessWindowStation(), w = CreateWindowStationA(NULL, 0, GENERIC_READ | WINSTA_CREATEDESKTOP, NULL); HDESK d;
        sprintf(n, "leak_desktop_%lx", GetTickCount() ^ GetCurrentProcessId()); d = CreateDesktopA(n, NULL, NULL, 0, DESKTOP_CREATEWINDOW | DESKTOP_READOBJECTS | READ_CONTROL | WRITE_DAC | WRITE_OWNER, NULL); (void)old; (void)w;
        if (!d) return 100 + (GetLastError() & 63);
        memset(&si, 0, sizeof si); si.cb = sizeof si; si.lpDesktop = n; sprintf(cmd, "%s = x", v[0]); if (CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { Sleep(100); TerminateProcess(pi.hProcess, 0); }
        TerminateProcess(GetCurrentProcess(), 0);
    }
    if (v[1][0] == '=') { Sleep(5000); return 0; }
    o = fopen(v[1], "w");
    for (i = 1; i <= k; i++) {
        memset(&si, 0, sizeof si); si.cb = sizeof si; sprintf(cmd, "%s - x", v[0]); if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 2;
        WaitForSingleObject(pi.hProcess, 15000); GetExitCodeProcess(pi.hProcess, &x); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
        if (x) { fprintf(o, "FAIL round %d: no desktop any more (exit code %lu)\n", i, x); fclose(o); return 1; }
    }
    fprintf(o, "PASS %d rounds\n", k); fclose(o); return 0;
}
