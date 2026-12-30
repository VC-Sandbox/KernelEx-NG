/*
 * synctst.c - SYNCTST.EXE: Windows 9x thread block/wake stress without USER/GDI (test tool for the Zen 2 crash
 * hunt: does plain Win32 synchronization alone break Windows 98 on some CPUs?).
 *
 *   SYNCTST secs mode [threads]
 *     ev   threads in a ring, each waits for its auto-reset event and sets the next one's (constant block/wake)
 *     cs   threads contend for one CRITICAL_SECTION around a tiny critical region
 *     mx   threads contend for one mutex (WaitForSingleObject / ReleaseMutex)
 *     re   one thread SetEvent/ResetEvent/PulseEvent on a manual-reset event that the others wait on
 *     yl   threads yield with Sleep(0) and SwitchToThread-like Sleep(1) in a loop
 * Every thread keeps marker values in EBX/ESI/EDI/EBP across each blocking call and counts calls that come back
 * with them changed. Results: C:\SYNCTST.LOG.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

static volatile LONG g_stop, g_ops, g_bad;
static char g_mode;
static int g_n = 4;
static HANDLE g_ev[16], g_mx, g_mev;
static CRITICAL_SECTION g_cs, g_logcs;
static volatile LONG g_shared;
static FILE *g_log;

static void logf_(const char *f, ...)
{
    char b[512]; va_list a; va_start(a, f); _vsnprintf(b, sizeof(b) - 1, f, a); va_end(a); b[sizeof(b) - 1] = 0;
    EnterCriticalSection(&g_logcs); fputs(b, stdout); if (g_log) { fputs(b, g_log); fflush(g_log); } LeaveCriticalSection(&g_logcs);
}

/* DWORD guarded(fn, a1, a2): calls fn(a1, a2) (stdcall, 2 args) with marker values in EBX/ESI/EDI and EBP = frame;
 * returns 1 if any of them came back changed. */
DWORD guarded(void *fn, DWORD a1, DWORD a2);
__asm__(".text\n.globl _guarded\n_guarded:\n"
        "  pushl %ebp\n  movl %esp, %ebp\n  pushl %ebx\n  pushl %esi\n  pushl %edi\n"
        "  pushl 16(%ebp)\n  pushl 12(%ebp)\n"
        "  movl $0x5EB05EB0, %ebx\n  movl $0x51515151, %esi\n  movl $0xED1ED1ED, %edi\n"
        "  call *8(%ebp)\n"
        "  xorl %eax, %eax\n"
        "  cmpl $0x5EB05EB0, %ebx\n  jne 1f\n  cmpl $0x51515151, %esi\n  jne 1f\n  cmpl $0xED1ED1ED, %edi\n  jne 1f\n"
        "  leal -12(%ebp), %ecx\n  cmpl %ecx, %esp\n  jne 1f\n"
        "  jmp 2f\n"
        "1: movl $1, %eax\n"
        "2: leal -12(%ebp), %esp\n  popl %edi\n  popl %esi\n  popl %ebx\n  popl %ebp\n  ret\n");

static void WINAPI cs_enter_leave(DWORD a, DWORD b) { (void)a; (void)b; EnterCriticalSection(&g_cs); g_shared++; LeaveCriticalSection(&g_cs); }
static void WINAPI mx_wait_release(DWORD a, DWORD b) { (void)a; (void)b; WaitForSingleObject(g_mx, INFINITE); g_shared++; ReleaseMutex(g_mx); }
static void WINAPI yield(DWORD a, DWORD b) { (void)b; Sleep(a & 7 ? 0 : 1); }

static void check(DWORD bad, int k)
{
    InterlockedIncrement(&g_ops);
    if (bad && InterlockedIncrement(&g_bad) <= 20) logf_("  BAD registers after a blocking call, thread %d\n", k);
}

static DWORD WINAPI worker(LPVOID p)
{
    int k = (int)(INT_PTR)p; char mode = g_mode;
    DWORD i = 0;
    while (!g_stop) {
        switch (mode) {
        case 'e': check(guarded((void *)WaitForSingleObject, (DWORD)(ULONG_PTR)g_ev[k], 200), k);
                  SetEvent(g_ev[(k + 1) % g_n]); break;
        case 'c': check(guarded((void *)cs_enter_leave, 0, 0), k); break;
        case 'm': check(guarded((void *)mx_wait_release, 0, 0), k); break;
        case 'r': if (k == 0) { SetEvent(g_mev); ResetEvent(g_mev); PulseEvent(g_mev); InterlockedIncrement(&g_ops); }
                  else check(guarded((void *)WaitForSingleObject, (DWORD)(ULONG_PTR)g_mev, 5), k); break;
        case 'y': check(guarded((void *)yield, i++, 0), k); break;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    int secs = argc > 1 ? atoi(argv[1]) : 60, i; HANDLE h[16]; DWORD t0, tid; SYSTEMTIME t;
    const char *m = argc > 2 ? argv[2] : "ev";
    g_n = argc > 3 ? atoi(argv[3]) : 4; if (g_n < 1) g_n = 1; if (g_n > 16) g_n = 16;
    g_mode = m[0];
    InitializeCriticalSection(&g_cs); InitializeCriticalSection(&g_logcs);
    g_log = fopen("C:\\SYNCTST.LOG", "a"); GetLocalTime(&t);
    logf_("\n##### SYNCTST %04d-%02d-%02d %02d:%02d:%02d mode %s, %d threads, %d s\n", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond, m, g_n, secs);
    for (i = 0; i < g_n; i++) g_ev[i] = CreateEventA(NULL, FALSE, i == 0, NULL);
    g_mx = CreateMutexA(NULL, FALSE, NULL); g_mev = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (i = 0; i < g_n; i++) h[i] = CreateThread(NULL, 0, worker, (LPVOID)(INT_PTR)i, 0, &tid);   /* 9x: lpThreadId required */
    t0 = GetTickCount();
    while (GetTickCount() - t0 < (DWORD)secs * 1000) {
        Sleep(5000);
        logf_("  %3lu s: %ld ops, %ld bad\n", (GetTickCount() - t0) / 1000, g_ops, g_bad);
    }
    g_stop = 1; for (i = 0; i < g_n; i++) SetEvent(g_ev[i]);
    WaitForMultipleObjects(g_n, h, TRUE, 5000);
    logf_("result: %ld ops, %ld bad\n", g_ops, g_bad);
    if (g_log) fclose(g_log);
    return 0;
}
