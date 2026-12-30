/* termlock.c - TERMLOCK.EXE out rounds: a child whose threads use tokens and pipes, start and end threads (loader lock) is
 * terminated at a random moment; then this process uses tokens and pipes itself. Windows 98 lets a terminated thread wait for the
 * loader lock before its mutexes are given up: if it owned one of kexnt's machine-wide locks and the loader lock's owner wants that
 * lock, both wait for ever, and with them every modern program. Sandbox support (SBXON.REG) on. Windows 6.0 program. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static void use(void)
{
    HANDLE t, p; BYTE b[512]; DWORD n; char nm[64];
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &t)) { GetTokenInformation(t, TokenUser, b, sizeof(b), &n); GetTokenInformation(t, TokenGroups, b, sizeof(b), &n); CloseHandle(t); }
    wsprintfA(nm, "\\\\.\\pipe\\termlock_%lx", GetCurrentThreadId());
    p = CreateNamedPipeA(nm, PIPE_ACCESS_DUPLEX, 0, 1, 512, 512, 0, NULL); if (p != INVALID_HANDLE_VALUE) CloseHandle(p);
}
static DWORD WINAPI hammer(void *x) { (void)x; for (;;) use(); return 0; }
static DWORD WINAPI brief(void *x) { (void)x; use(); return 0; }
static DWORD WINAPI spawn(void *x) { DWORD id; HANDLE h; (void)x; for (;;) { h = CreateThread(NULL, 0, brief, NULL, 0, &id); if (h) { WaitForSingleObject(h, 200); CloseHandle(h); } } return 0; }
static volatile LONG g_done;
static DWORD WINAPI check(void *x) { (void)x; use(); InterlockedIncrement(&g_done); return 0; }
int main(int argc, char **argv)
{
    STARTUPINFOA si = { sizeof(si) }; PROCESS_INFORMATION pi; FILE *o; int n, i, late = 0, stuck = 0; char me[MAX_PATH], c[MAX_PATH + 20]; DWORD id, worst = 0;
    if (argc == 2 && !strcmp(argv[1], "child")) { for (i = 0; i < 3; i++) { CreateThread(NULL, 0, hammer, NULL, 0, &id); CreateThread(NULL, 0, spawn, NULL, 0, &id); } hammer(NULL); return 0; }
    if (argc < 3 || !(o = fopen(argv[1], "w"))) return 1;
    n = atoi(argv[2]); GetModuleFileNameA(NULL, me, MAX_PATH); wsprintfA(c, "\"%s\" child", me); srand(GetTickCount());
    for (i = 1; i <= n; i++) {
        LONG d = g_done; DWORD t; HANDLE h;
        if (!CreateProcessA(NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { fprintf(o, "round %d: start failed %lu\n", i, GetLastError()); break; }
        Sleep(500 + rand() % 300); TerminateProcess(pi.hProcess, 0xFFFF7001);
        t = GetTickCount(); h = CreateThread(NULL, 0, check, NULL, 0, &id); if (h) WaitForSingleObject(h, 10000);
        t = GetTickCount() - t; if (t > worst) worst = t;
        if (g_done == d) { fprintf(o, "round %d: STUCK, no lock after 10 s (child ended: %s)\n", i, WaitForSingleObject(pi.hProcess, 0) == WAIT_OBJECT_0 ? "yes" : "no"); fflush(o); stuck++; break; }
        if (WaitForSingleObject(pi.hProcess, 5000) != WAIT_OBJECT_0) late++;
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread); if (h) CloseHandle(h);
        if (!(i % 20)) { fprintf(o, "round %d ok\n", i); fflush(o); }
    }
    fprintf(o, "rounds %d, stuck %d, children still there after 5 s %d, slowest check %lu ms\n", i - (stuck ? 0 : 1), stuck, late, worst); fclose(o); ExitProcess(0);
}
