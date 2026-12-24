/* conkill.c: a console program starts N console children in its own window and ends every second one by force (mode kill), or none (mode wait),
 * ask / askp: asks about each with VirtualQueryEx until it has ended by itself;
 * or all while they are still starting (mode early). Does the window close when the program ends? Plain Windows 98 calls only. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int c, char **v)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 40]; int i, n = c > 2 ? atoi(v[2]) : 20;
    if (c > 2 && !strcmp(v[1], "idle")) { Sleep(atoi(v[2])); return 0; }
    if (c > 2 && !strcmp(v[1], "shut")) { DWORD h; for (h = 4; h < 0x400; h += 4) CloseHandle((HANDLE)(ULONG_PTR)h); Sleep(atoi(v[2])); return 0; }   /* closes every handle it has */
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    for (i = 0; i < n; i++) {
        STARTUPINFOA si; PROCESS_INFORMATION pi; ZeroMemory(&si, sizeof si); si.cb = sizeof si;
        sprintf(cmd, "\"%s\" %s %d", exe, strcmp(v[1], "closeall") ? "idle" : "shut", 300 + i * 7);
        if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { printf("create %lu\n", GetLastError()); return 1; }
        if (!strcmp(v[1], "early")) { Sleep(i * 3); TerminateProcess(pi.hProcess, 7); }
        else if (!strncmp(v[1], "ask", 3)) { MEMORY_BASIC_INFORMATION m; DWORD t = GetTickCount(), q = 0; Sleep(30 + i * 5);   /* ask: without a pause until it has ended by itself; askp: 5 ms apart */
            while (VirtualQueryEx(pi.hProcess, (LPCVOID)0x400000, &m, sizeof m) && WaitForSingleObject(pi.hProcess, 0) && GetTickCount() - t < 20000) { q++; if (v[1][3]) Sleep(5); } printf("(%lu) ", q); }
        else { Sleep(130 + i * 5); if (!strcmp(v[1], "kill") && (i & 1)) TerminateProcess(pi.hProcess, 7); }
        WaitForSingleObject(pi.hProcess, 10000); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); printf("%d ", i);
    }
    return 0;
}
