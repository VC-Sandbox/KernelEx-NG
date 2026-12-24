/* susplock.c - SUSPLOCK.EXE out rounds: a process is suspended (NtSuspendProcess, as Crashpad's handler does to write a
 * dump) while its threads use tokens and named pipes; the suspender then uses the same things before it resumes it. If a
 * suspended thread owns one of kexnt's machine-wide locks, the suspender waits for ever, and with it every modern program.
 * A watchdog resumes the child after 3 s and counts that as a hang. Sandbox support (SBXON.REG) on. Windows 6.0 program. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static volatile LONG g_busy, g_hangs, g_stop; static HANDLE g_ph;
typedef LONG (WINAPI *T_SP)(HANDLE); static T_SP g_susp, g_res;
static void use(void)
{
    HANDLE t, p; BYTE b[512]; DWORD n; char nm[64];
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &t)) { GetTokenInformation(t, TokenUser, b, sizeof(b), &n); GetTokenInformation(t, TokenGroups, b, sizeof(b), &n); CloseHandle(t); }
    wsprintfA(nm, "\\\\.\\pipe\\susplock_%lx", GetCurrentThreadId());
    p = CreateNamedPipeA(nm, PIPE_ACCESS_DUPLEX, 0, 1, 512, 512, 0, NULL); if (p != INVALID_HANDLE_VALUE) CloseHandle(p);
}
static DWORD WINAPI hammer(void *x) { (void)x; while (!g_stop) use(); return 0; }
static DWORD WINAPI dog(void *x)
{
    (void)x;
    while (!g_stop) { LONG b = g_busy; int i; if (!b) { Sleep(5); continue; }
        for (i = 0; i < 300 && g_busy == b; i++) Sleep(10);
        if (g_busy == b) { InterlockedIncrement(&g_hangs); g_res(g_ph); while (g_busy == b) Sleep(5); } }
    return 0;
}
int main(int argc, char **argv)
{
    STARTUPINFOA si = { sizeof(si) }; PROCESS_INFORMATION pi; FILE *o; int n, i, fail = 0; char me[MAX_PATH], c[MAX_PATH + 20]; DWORD t0, worst = 0, id;
    if (argc == 2 && !strcmp(argv[1], "child")) { for (i = 0; i < 5; i++) CreateThread(NULL, 0, hammer, NULL, 0, &id); hammer(NULL); return 0; }
    if (argc < 3 || !(o = fopen(argv[1], "w"))) return 1;
    n = atoi(argv[2]); GetModuleFileNameA(NULL, me, MAX_PATH); wsprintfA(c, "\"%s\" child", me);
    g_susp = (T_SP)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSuspendProcess"); g_res = (T_SP)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtResumeProcess");
    if (!g_susp || !g_res || !CreateProcessA(NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { fprintf(o, "setup failed %lu\n", GetLastError()); return 2; }
    g_ph = pi.hProcess; Sleep(1500); CreateThread(NULL, 0, dog, NULL, 0, &id); t0 = GetTickCount();
    for (i = 1; i <= n && g_hangs < 10; i++) {
        DWORD t = GetTickCount(); LONG r;
        InterlockedExchange(&g_busy, i); r = g_susp(g_ph); if (r) fail++;
        t = GetTickCount() - t; if (t > worst) worst = t;
        use(); g_res(g_ph); InterlockedExchange(&g_busy, 0); Sleep(i % 7);
    }
    fprintf(o, "rounds %d, hangs %ld, NtSuspendProcess refused %d, slowest suspend %lu ms, %lu ms in all\n", i - 1, g_hangs, fail, worst, GetTickCount() - t0);
    fclose(o); g_stop = 1; TerminateProcess(g_ph, 0); return 0;
}
