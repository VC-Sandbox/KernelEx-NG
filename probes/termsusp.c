/* termsusp.c - TERMSUSP.EXE out [seconds] [l]: a thread that stops another one for a moment (SuspendThread, ResumeThread) is ended by TerminateThread of just that
 * other thread. Can it be ended between the two, so that the thread that ended it stays stopped? A third thread watches and resumes it.
 * l: both sides take a lock, as kexnt's sampler and kex_exit_end_others do (kex_susp_in). A program for Windows 98: no KernelEx-NG in between. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static HANDLE g_main; static volatile LONG g_beat, g_stuck, g_lock; static int g_use;
static void in(void) { if (g_use) while (InterlockedExchange((LONG *)&g_lock, 1)) Sleep(1); }
static void out(void) { if (g_use) InterlockedExchange((LONG *)&g_lock, 0); }
static DWORD WINAPI looker(LPVOID p) { CONTEXT c; for (;;) { in(); if (SuspendThread(g_main) != 0xFFFFFFFF) { c.ContextFlags = CONTEXT_CONTROL; GetThreadContext(g_main, &c); ResumeThread(g_main); } out(); Sleep(1); } return 0; }
static DWORD WINAPI watch(LPVOID p) { LONG o = -1; int same = 0; for (;;) { Sleep(100); if (g_beat == o) { if (++same >= 10) { g_stuck++; ResumeThread(g_main); same = 0; } } else same = 0; o = g_beat; } return 0; }
int main(int c, char **v)
{
    FILE *o = fopen(v[1], "w"); DWORD x, t0 = GetTickCount(), s = (c > 2 ? atoi(v[2]) : 30) * 1000; LARGE_INTEGER f, t, u; long n = 0;
    g_use = c > 3 && v[3][0] == 'l';
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &g_main, 0, FALSE, DUPLICATE_SAME_ACCESS);
    { HANDLE w = CreateThread(NULL, 0, watch, NULL, 0, &x); SetThreadPriority(w, THREAD_PRIORITY_TIME_CRITICAL); }
    QueryPerformanceFrequency(&f);
    while (GetTickCount() - t0 < s) {
        HANDLE h = CreateThread(NULL, 0, looker, NULL, 0, &x); SetThreadPriority(h, THREAD_PRIORITY_TIME_CRITICAL);
        Sleep(1); QueryPerformanceCounter(&t); x = rand() % 12000; do QueryPerformanceCounter(&u); while ((double)(u.QuadPart - t.QuadPart) * 1e6 / f.QuadPart < x);
        in(); TerminateThread(h, 0); WaitForSingleObject(h, 2000); out(); CloseHandle(h); n++; g_beat++;
    }
    fprintf(o, "%ld threads ended, stayed stopped %ld times, lock %s\n%d failed\nend\n", n, g_stuck, g_use ? "yes" : "no", g_stuck != 0); fclose(o); ExitProcess(0); return 0;
}
