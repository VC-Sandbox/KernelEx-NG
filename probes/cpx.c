/* cpx.c - CPX.EXE out exe [cmdlen]: CreateProcessA(exe, "\"exe\" " + cmdlen x 'a') as a Windows 98 program, as
 * Windows Installer 2.0 starts an EXE custom action (extracted to %TEMP%\MSIxxxx.TMP, long command line); reports
 * the result and error, then ends the child. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv)
{
    static char cmd[40000]; STARTUPINFOA si; PROCESS_INFORMATION pi; BOOL r; FILE *o; int n = argc > 3 ? atoi(argv[3]) : 0, k;
    if (argc < 3 || !(o = fopen(argv[1], "a"))) return 1;
    k = sprintf(cmd, "\"%s\" ", argv[2]); if (n > 39000) n = 39000; memset(cmd + k, 'a', n); cmd[k + n] = 0;
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    r = CreateProcessA(argv[2], cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
    fprintf(o, "%s cmdlen %d: CreateProcess %d error %lu\n", argv[2], (int)strlen(cmd), r, r ? 0 : GetLastError());
    if (r) { TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
    fclose(o); return 0;
}
