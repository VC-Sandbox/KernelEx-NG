/*
 * threadterm_ext.c - a thread being created while its process is ended (2026-12-14).
 *
 * Windows 98's TerminateProcess / ExitProcess end the threads they find in the process's thread list. A thread that
 * another thread of the process is creating at that moment is not ended: it stays with its initial client state
 * (never ran a ring-3 instruction), the process keeps "1 thread" in Toolhelp forever, TerminateProcess on it
 * returns TRUE and changes nothing, and VxDs never see its DESTROY_PROCESS. Measured in VM 98d with sandboxed
 * Chromium 159 (GPU process after TerminateProcess(self), renderers ended by the browser): PDB +2Ch 1 thread / 1 not
 * terminated / 1 ring-0 thread; the thread's TDB exception list still -1, its VMM client registers the initial ones,
 * the top of its stack KERNEL32+168ec with CHROME.DLL+7142aa0 = Chromium's thread entry still waiting to run.
 * NT ends such a thread with the process.
 *
 * kexnt's CreateThread (yield_ext.c) already refuses a thread once the process is flagged as exiting (PDB+20h), but
 * a CreateThread that started before the flag is set races with it. Here thread creation and process ending are
 * serialised with one named mutex per process ("KXCT_<Windows 98 process id>"): kex_CreateThread holds it while the
 * thread is created (and resumed); TerminateProcess(self) / ExitProcess take it and mark the process as ending, so a
 * later CreateThread is refused (ERROR_ACCESS_DENIED, as NT's STATUS_PROCESS_IS_TERMINATING); TerminateProcess of
 * another process (and a kill-on-close job) holds the target's mutex across TerminateProcess and its first wait.
 * Waits are bounded (3 s) so a stuck holder cannot hang an exit. KexNG\ThreadTermGuard=0: as before (A/B).
 */
#include <windows.h>
#include "kexnt_common.h"

DWORD kex_pid_of(HANDLE ph);
DWORD kex_pid_real(DWORD id);

static volatile LONG g_on = -1, g_ending; static volatile DWORD g_end_tid;   /* thread that ends the process */
static HANDLE g_mtx; static volatile LONG g_init;

static int on(void)
{
    if (g_on < 0) {
        HKEY hk; DWORD v = 1, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "ThreadTermGuard", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 1;
            RegCloseKey(hk);
        }
        InterlockedExchange(&g_on, v != 0);
    }
    return (int)g_on;
}
static void name_of(char *b, DWORD real_pid)
{
    static const char hx[] = "0123456789ABCDEF"; int i;
    lstrcpyA(b, "KXCT_");
    for (i = 0; i < 8; i++) b[5 + i] = hx[(real_pid >> (28 - 4 * i)) & 15];
    b[13] = 0;
}
static HANDLE own_mutex(void)
{
    if (g_init == 2) return g_mtx;
    if (InterlockedCompareExchange(&g_init, 1, 0) == 0) {
        char n[16]; name_of(n, GetCurrentProcessId());   /* KERNEL32's own: Windows 98's id */
        g_mtx = CreateMutexA(NULL, FALSE, n);
        InterlockedExchange(&g_init, 2);
    } else while (g_init == 1) Sleep(0);
    return g_mtx;
}

/* yield_ext.c, around the real CreateThread (+ resume). 0 = go on (call kex_ct_leave after), -1 = refuse */
int kex_ct_enter(void)
{
    HANDLE m;
    if (!on() || !(m = own_mutex())) return 0;
    if (g_ending) return -1;
    WaitForSingleObject(m, 3000);                       /* WAIT_TIMEOUT: go on unguarded rather than hang */
    if (g_ending) { ReleaseMutex(m); return -1; }
    return 0;
}
void kex_ct_leave(void)
{
    if (g_on == 1 && g_init == 2 && g_mtx) ReleaseMutex(g_mtx);
}

/* crashlog_ext.c: TerminateProcess(self) / ExitProcess, right before Windows ends the threads. Never released: the
 * process ends (an external waiter then gets WAIT_ABANDONED). */
void kex_ct_ending(void)
{
    HANDLE m;
    g_end_tid = GetCurrentThreadId();
    if (!on()) return;
    InterlockedExchange(&g_ending, 1);
    if ((m = own_mutex())) WaitForSingleObject(m, 3000);
}

void kex_ct_exit_begins(void) { g_end_tid = GetCurrentThreadId(); }
/* veh_ext.c: another thread of this process is in ExitProcess (NT would have ended this one by now). Not a question of Windows' own mark
 * (kex_proc_ending): ExitProcess waits for the loader lock first, which this thread may hold */
/* crashlog_ext.c: the calling thread itself is in ExitProcess */
BOOL kex_ct_exiting(void) { return g_end_tid && g_end_tid == GetCurrentThreadId(); }
BOOL kex_ct_leftover(void) { return g_end_tid && g_end_tid != GetCurrentThreadId(); }

/* TerminateProcess has been called for that process already (Windows' own mark in its process database, as kex_proc_ending) */
BYTE *kex_k32_object(HANDLE h, int type);          /* chrome_ext.c */
BOOL kex_target_ending(HANDLE h)
{
    BYTE *pdb = kex_k32_object(h, 6);
    return pdb && (*(volatile DWORD *)(pdb + 0x20) & 0x10000000UL) != 0;
}

/* TerminateProcess of another process (crashlog_ext.c, job_ext.c): its creation lock held across the call.
 * `ms`: the most time spent on waiting (NT's TerminateProcess does not wait at all). A process that is ending already keeps its lock until
 * Windows has taken it apart, and that lasts as long as one of its threads is inside a driver (Windows 98's DHCP driver: a minute and more), so
 * nobody waits for that one: the lock is only against new threads, and it makes none any more. */
BOOL kex_term_other_ms(HANDLE h, UINT code, DWORD ms)
{
    HANDLE m = NULL; BOOL r, gone = FALSE; DWORD le, w = WAIT_TIMEOUT, t0 = GetTickCount(), d;
    if (on() && !(gone = kex_target_ending(h))) {
        char n[16]; DWORD pid = kex_pid_real(kex_pid_of(h)); void kex_gl_ask(HANDLE proc, DWORD real_pid, DWORD ms);   /* loader_ext.c */
        if (pid) { kex_gl_ask(h, pid, ms < 1500 ? ms : 1500); d = GetTickCount() - t0; if (d >= ms) t0 += d - ms / 2; }   /* leave some for the lock */
        if (pid) { name_of(n, pid); m = OpenMutexA(MUTEX_ALL_ACCESS, FALSE, n); }
        while (m && (w = WaitForSingleObject(m, 20)) == WAIT_TIMEOUT && !(gone = kex_target_ending(h)) && GetTickCount() - t0 < ms) ;
    }
    r = TerminateProcess(h, code); le = GetLastError();
    if (m) {
        d = GetTickCount() - t0;
        if (r && !gone) WaitForSingleObject(h, d < ms ? ms - d : 0);      /* its threads are being ended - no new one meanwhile */
        if (w == WAIT_OBJECT_0 || w == WAIT_ABANDONED) ReleaseMutex(m);
        CloseHandle(m);
    }
    SetLastError(le);
    return r;
}
BOOL kex_term_other(HANDLE h, UINT code) { return kex_term_other_ms(h, code, 2000); }
