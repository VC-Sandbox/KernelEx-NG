/* suspfirst.c - SUSPFIRST.EXE out rounds: the FIRST NtSuspendProcess of a process, made while that process starts threads all the
 * time. A starting thread holds the loader lock and kexnt's thread-attach code wants the token mutex; a suspender that owns the
 * mutex and only then looks a function up (loader lock) waits for ever. Each round is a new process, at most 5 s.
 * Sandbox support (SBXON.REG) on. Windows 6.0 program. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
typedef LONG (WINAPI *T_SP)(HANDLE); static volatile LONG g_stop;
static DWORD WINAPI nop(void *x) { (void)x; return 0; }
static DWORD WINAPI storm(void *x) { DWORD id; (void)x; while (!g_stop) { HANDLE t = CreateThread(NULL, 0, nop, NULL, 0, &id); if (t) { WaitForSingleObject(t, INFINITE); CloseHandle(t); } } return 0; }
/* the child: competes for kexnt's mutexes, so that the suspender has to wait in the middle of taking them */
static DWORD WINAPI hammer(void *x)
{
    HANDLE t, p; char nm[64]; (void)x; wsprintfA(nm, "\\\\.\\pipe\\suspfirst_%lx", GetCurrentThreadId());
    for (;;) {
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t)) CloseHandle(t);
        p = CreateNamedPipeA(nm, PIPE_ACCESS_DUPLEX, 0, 1, 512, 512, 0, NULL); if (p != INVALID_HANDLE_VALUE) CloseHandle(p);
    }
}
static int once(DWORD pid)
{
    HANDLE t, p = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid), h[3]; DWORD id; int i; HMODULE n = GetModuleHandleA("ntdll.dll"); LONG r;
    T_SP s = (T_SP)GetProcAddress(n, "NtSuspendProcess"), c = (T_SP)GetProcAddress(n, "NtResumeProcess");
    if (!p || !s || !c) return 10;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t)) CloseHandle(t);          /* the token table is there from now on */
    for (i = 0; i < 3; i++) h[i] = CreateThread(NULL, 0, storm, NULL, 0, &id);
    Sleep(20 + GetTickCount() % 7);
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_LOWEST);   /* the starting threads overtake it while it owns the locks */
    r = s(p); SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_NORMAL); c(p); g_stop = 1; WaitForMultipleObjects(3, h, TRUE, 2000);
    return r ? 11 : 0;
}
static BOOL run(const char *c, PROCESS_INFORMATION *pi) { STARTUPINFOA si = { sizeof(si) }; char b[MAX_PATH + 40]; lstrcpyA(b, c); return CreateProcessA(NULL, b, NULL, NULL, FALSE, 0, NULL, NULL, &si, pi); }
int main(int argc, char **argv)
{
    PROCESS_INFORMATION ch, pi; char me[MAX_PATH], c[MAX_PATH + 40]; int n, i, stuck = 0, bad = 0; DWORD t0, code; FILE *o;
    if (argc == 2 && !strcmp(argv[1], "child")) { DWORD id; for (i = 0; i < 5; i++) CreateThread(NULL, 0, hammer, NULL, 0, &id); hammer(NULL); }
    if (argc == 3 && !strcmp(argv[1], "once")) return once(strtoul(argv[2], NULL, 10));
    if (argc < 3 || !(o = fopen(argv[1], "w"))) return 1;
    n = atoi(argv[2]); GetModuleFileNameA(NULL, me, MAX_PATH);
    wsprintfA(c, "\"%s\" child", me); if (!run(c, &ch)) return 2;
    Sleep(500); t0 = GetTickCount();
    for (i = 0; i < n && stuck < 5; i++) {
        wsprintfA(c, "\"%s\" once %lu", me, ch.dwProcessId); if (!run(c, &pi)) { bad++; continue; }
        if (WaitForSingleObject(pi.hProcess, 5000) != WAIT_OBJECT_0) { stuck++; TerminateProcess(pi.hProcess, 99); WaitForSingleObject(pi.hProcess, 3000); }
        else if (GetExitCodeProcess(pi.hProcess, &code) && code) bad++;
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
    fprintf(o, "rounds %d, stuck %d, failed %d, %lu ms in all\n", i, stuck, bad, GetTickCount() - t0);
    fclose(o); TerminateProcess(ch.hProcess, 0); return 0;
}
