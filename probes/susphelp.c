/* susphelp.c - SUSPHELP.EXE out: a browser's crash handler is ended while it has another process suspended (ntproc_ext.c susp_note).
 *   1: the handler's parent ends: kexnt's watch ends the handler, the suspended process must run again
 *   2: the handler is ended from outside: the next modern program must set the process free
 *   3: a program that is no helper (no --type=) suspends a process and exits: it stays suspended, as on NT. Build: subsystem 6. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
typedef LONG (WINAPI *T_NT)(HANDLE); static char me[260];
static HANDLE run(const char *a, DWORD *pid) { STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; char c[400]; wsprintfA(c, "\"%s\" %s", me, a); if (!CreateProcessA(me, c, 0, 0, 0, 0, 0, 0, &si, &pi)) return 0; CloseHandle(pi.hThread); if (pid) *pid = pi.dwProcessId; return pi.hProcess; }
static BOOL runs(HANDLE ping, int ms) { ResetEvent(ping); return WaitForSingleObject(ping, ms) == WAIT_OBJECT_0; }
int main(int c, char **v)
{
    HANDLE ping = CreateEventA(0, 0, 0, "susphelp_ping"), done = CreateEventA(0, 1, 0, "susphelp_done"); DWORD pid; char a[200]; int k, bad = 0; FILE *o; HANDLE t, h, x; GetModuleFileNameA(0, me, 260);
    if (c > 1 && !strcmp(v[1], "target")) for (;;) { SetEvent(ping); Sleep(50); }
    if (c > 2 && strstr(GetCommandLineA(), "handler")) { HANDLE p; pid = strtoul(v[c - 1], 0, 16); p = OpenProcess(PROCESS_ALL_ACCESS, 0, pid); ((T_NT)GetProcAddress(GetModuleHandleA("NTDLL.DLL"), "NtSuspendProcess"))(p); SetEvent(done); if (!strstr(GetCommandLineA(), "--type=")) return 0; Sleep(60000); return 0; }
    if (c > 2 && !strcmp(v[1], "parent")) { wsprintfA(a, "--type=handler %s", v[2]); run(a, 0); WaitForSingleObject(done, 10000); return 0; }
    if (c > 1 && !strcmp(v[1], "next")) { Sleep(9000); return 0; }
    o = fopen(v[1], "w");
    for (k = 1; k <= 3; k++) {
        BOOL s, r; ResetEvent(done); t = run("target", &pid); if (!runs(ping, 5000)) fprintf(o, "target does not run\n");
        wsprintfA(a, k == 1 ? "parent %lx" : k == 2 ? "--type=handler %lx" : "handler %lx", pid); h = run(a, 0); WaitForSingleObject(done, 10000); Sleep(200); s = !runs(ping, 800);
        if (k == 2) { TerminateProcess(h, 1); WaitForSingleObject(h, 5000); }
        if (k > 1) { x = run("next", 0); WaitForSingleObject(x, 15000); CloseHandle(x); } else Sleep(6000);
        r = runs(ping, 2000); if (!s || r != (k < 3)) bad++;
        fprintf(o, "%s case %d: suspended %s, afterwards %s\n", s && r == (k < 3) ? "ok  " : "FAIL", k, s ? "yes" : "NO", r ? "runs" : "suspended"); fflush(o);
        if (!r) { ((T_NT)GetProcAddress(GetModuleHandleA("NTDLL.DLL"), "NtResumeProcess"))(t); } TerminateProcess(t, 0); CloseHandle(t); CloseHandle(h);
    }
    fprintf(o, "%d failed\n", bad); fclose(o); return bad;
}
