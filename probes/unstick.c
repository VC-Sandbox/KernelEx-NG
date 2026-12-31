/* unstick.c - UNSTICK.EXE out: 1 a process whose last thread waits in its own ExitProcess (atexit, an event that is set after 9 s) is left alone by kexnt's look
 * for leftovers: the event may not be set early; 2 ended with TerminateProcess it is gone within 3 s. The real case (a thread that Windows marked, but did not wake) cannot be made on purpose. */
#define _WIN32_WINNT 0x0600
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
__declspec(dllexport) int KexNG_ModernProcess = 1;
static HANDLE ev; static DWORD WINAPI t(LPVOID p) { Sleep(INFINITE); return 0; }
static void bye(void) { DWORD t0 = GetTickCount(), r = WaitForSingleObject(ev, 9000); FILE *o = fopen("C:\\US2.TXT", "w"); fprintf(o, "%s %lu ms\n", r == WAIT_TIMEOUT ? "ok   waited its time," : "FAIL woken early after", GetTickCount() - t0); fclose(o); }
int main(int c, char **v)
{
    STARTUPINFOA si; PROCESS_INFORMATION pi; char cmd[300], l[100] = "nothing\n"; FILE *o, *q; int k; DWORD t0, i;
    if (c > 2) { ev = CreateEventA(0, 0, 0, 0); CreateThread(0, 0, t, 0, 0, &i); if (v[2][0] == 'x') { atexit(bye); exit(0); } WaitForSingleObject(ev, INFINITE); }
    o = fopen(v[1], "w"); DeleteFileA("C:\\US2.TXT");
    for (k = 0; k < 2; k++) {
        memset(&si, 0, sizeof si); si.cb = sizeof si; sprintf(cmd, "%s - %s", v[0], k ? "t" : "x"); if (!CreateProcessA(0, cmd, 0, 0, 0, 0, 0, 0, &si, &pi)) { fprintf(o, "FAIL no start\n"); break; }
        if (!k) { Sleep(1500); { STARTUPINFOA s2; PROCESS_INFORMATION p2; char c2[] = "C:\\SBXGAP.EXE C:\\SG.TXT"; memset(&s2, 0, sizeof s2); s2.cb = sizeof s2; CreateProcessA(0, c2, 0, 0, 0, 0, 0, 0, &s2, &p2); }   /* another modern program starts and looks for leftovers */
            WaitForSingleObject(pi.hProcess, 15000); if ((q = fopen("C:\\US2.TXT", "r"))) { fgets(l, 99, q); fclose(q); } fprintf(o, "%s", l); }
        else { Sleep(800); t0 = GetTickCount(); TerminateProcess(pi.hProcess, 3); i = WaitForSingleObject(pi.hProcess, 3000); fprintf(o, "%s ended from outside, %lu ms\n", i ? "FAIL not gone," : "ok  ", GetTickCount() - t0); }
    }
    fclose(o); return 0;
}
