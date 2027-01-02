/*
 * ntproc_ext.c - KernelEx-NG: NTDLL process functions Crashpad's handler needs to write a crash dump.
 *
 * Build 168 (W1): with the TransactNamedPipe fix (pipe_ext.c) Crashpad's handler starts for the first time, and the
 * first browser crash made the HANDLER crash: CHROME.EXE+16f715 called address 0 (EIP 7 after running the DOS
 * memory at 0..6) - crashpad util/win/nt_internals.cc resolves these with GET_FUNCTION_REQUIRED and calls the
 * result, and kexnt's NTDLL had no NtSuspendProcess. The browser then hung waiting for a dump that never came.
 * Crashpad also requires NtResumeProcess and RtlGetUnloadEventTraceEx (snapshot/win/process_snapshot_win.cc).
 *
 * NtSuspendProcess / NtResumeProcess: every thread of the process gets SuspendThread / ResumeThread (what NT does
 * per thread), found with Toolhelp and opened with KernelEx's OpenThread; the calling thread is never suspended.
 * Build 216: on NT a thread is never suspended while it owns a lock of the system; kexnt's machine-wide locks are ordinary
 * mutexes that a suspended thread can own. Measured 2026-12-23: Crashpad's handler suspended a Chromium process, one of whose
 * threads owned KXTOKEN_LOCK (sandbox support on), needed that lock itself before the resume, and from then on every modern
 * program that started hung (probes/susplock.c: 10 hangs in 10 rounds). So the suspender holds all of them while it suspends.
 * That is not enough by itself: Windows 98 hands a released mutex to the first WAITING thread, also a suspended one. So nobody
 * else waits for these mutexes any more: kex_xlock tries, and gives up its time slice when the lock is taken. (Suspending first and
 * checking the locks afterwards was tried: with a few busy threads there is always one in the queue.)
 * RtlGetUnloadEventTraceEx: Windows 98 keeps no unloaded-module trace. The three pointers point at kexnt.dll data;
 * kexnt.dll has the same address in every process (fixed image base), as ntdll.dll has on NT, so the reader of
 * another process finds the same "no trace" (array pointer 0) there.
 */
#include "kexnt_common.h"
#include <tlhelp32.h>

FARPROC kex_prev_impl(const char *dll, const char *name);   /* gdiguard_ext.c */
DWORD kex_pid_of(HANDLE ph);                                /* proctime_ext.c: Windows 98 process id of a handle */
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);

#define ST_OK                     ((NTSTATUS)0x00000000L)
#define ST_INVALID_HANDLE         ((NTSTATUS)0xC0000008L)
#define ST_PROCESS_IS_TERMINATING ((NTSTATUS)0xC000010AL)
#define ST_UNSUCCESSFUL           ((NTSTATUS)0xC0000001L)

typedef HANDLE (WINAPI *T_OT)(DWORD, BOOL, DWORD);
static T_OT g_ot;
/* Everything each_thread needs that may want the loader lock the first time (looking OpenThread up; the first snapshot and the
 * first handle too, to be sure). Never under kexnt's mutexes: a starting thread holds the loader lock while kexnt's
 * thread-attach code waits for KXTOKEN_LOCK (measured 2026-12-23: susplock stuck for ever in its first round, 1 start in some 30). */
static void each_thread_prepare(void)
{
    T_OT f; HANDLE h; THREADENTRY32 te;
    if (g_ot) return;
    if (!(f = (T_OT)(void *)kex_prev_impl("KERNEL32.DLL", "OpenThread"))) return;
    if ((h = f(THREAD_SUSPEND_RESUME, FALSE, GetCurrentThreadId())) != NULL) CloseHandle(h);
    te.dwSize = sizeof(te);
    if ((h = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)) != INVALID_HANDLE_VALUE) { Thread32First(h, &te); Thread32Next(h, &te); CloseHandle(h); }
    g_ot = f;
}

static NTSTATUS each_thread(HANDLE process, BOOL resume)        /* each_thread_prepare first */
{
    T_OT ot = g_ot;
    DWORD pid, code = 0, me = GetCurrentThreadId(); HANDLE s; THREADENTRY32 te; int n = 0, bad = 0;
    if (process == GetCurrentProcess()) pid = GetCurrentProcessId();
    else if (!(pid = kex_pid_of(process))) return ST_INVALID_HANDLE;
    if (GetExitCodeProcess(process, &code) && code != STILL_ACTIVE) return ST_PROCESS_IS_TERMINATING;
    if (!ot || (s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)) == INVALID_HANDLE_VALUE) return ST_UNSUCCESSFUL;
    te.dwSize = sizeof(te);
    if (Thread32First(s, &te)) do {
        HANDLE t;
        if (te.th32OwnerProcessID != pid || te.th32ThreadID == me) continue;
        if (!(t = ot(THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID))) { bad++; continue; }
        if ((resume ? ResumeThread(t) : SuspendThread(t)) == 0xFFFFFFFFUL) bad++; else n++;
        CloseHandle(t);
    } while (Thread32Next(s, &te));
    CloseHandle(s);
    {   static LONG k; if (InterlockedIncrement(&k) <= 20)
            kex_crashnote(resume ? "NtResumeProcess (process, threads resumed, failed, -)" : "NtSuspendProcess (process, threads suspended, failed, -)",
                          pid, (DWORD)n, (DWORD)bad, 0); }
    return n || !bad ? ST_OK : ST_UNSUCCESSFUL;
}

/* build 217, kex_ExitProcess (crashlog_ext.c). NT's ExitProcess ends all other threads, then the calling thread runs the DLLs' process detach.
 * Windows 98 marks every thread for its end, the calling one too, and the detach runs on whichever dies last. Mostly the caller, which KernelEx
 * gives idle priority for that; but a thread that is just waking or holds a lock can take longer. OLEAUT32's helper thread was the last one in
 * 19 of 41 runs of Excel 2010 as a chart server: OLEAUT32's detach waits for the end of that very thread, the process stayed, and Windows did
 * not shut down any more. So the others are ended first, and waited for (all together at most 2 s: one in a DllMain may not end).
 * TRUE: nobody else is left. KexNG\\ExitEndThreads=0: as before (A/B). */
void kex_exit_prepare(void) { each_thread_prepare(); }           /* before any lock */
BOOL kex_susp_in(DWORD ms); void kex_susp_out(void);                /* threadterm_ext.c: kexnt's sampler must not be ended while it has us stopped */
static BOOL exit_end_others(void)
{
    HANDLE s, t[64]; THREADENTRY32 te; DWORD pid = GetCurrentProcessId(), me = GetCurrentThreadId(), t0 = GetTickCount(), v = 1, n = sizeof(v), w; HKEY hk; int pass, k, i; BOOL all = TRUE;
    if (!g_ot || GetVersion() < 0x80000000UL) return FALSE;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
        if (RegQueryValueExA(hk, "ExitEndThreads", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 1;
        RegCloseKey(hk);
        if (!v) return FALSE;
    }
    for (pass = 0; pass < 8; pass++) {                       /* 64 at a time, and those that were just being made */
        if ((s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)) == INVALID_HANDLE_VALUE) return FALSE;
        te.dwSize = sizeof(te); k = 0;
        if (Thread32First(s, &te)) do {
            if (te.th32OwnerProcessID != pid || te.th32ThreadID == me) continue;
            if ((t[k] = g_ot(THREAD_TERMINATE | SYNCHRONIZE, FALSE, te.th32ThreadID)) != NULL) k++;
        } while (k < 64 && Thread32Next(s, &te));
        CloseHandle(s);
        if (!k) return all;
        {   BOOL kex_user_mutex(BOOL take), um = kex_user_mutex(TRUE);      /* threadterm_ext.c: none of them may have it */
            for (i = 0; i < k; i++) TerminateThread(t[i], 0);
            if (um) kex_user_mutex(FALSE); }
        for (all = TRUE, i = 0; i < k; i++) {
            w = GetTickCount() - t0;
            if (WaitForSingleObject(t[i], w < 2000 ? 2000 - w : 0) != WAIT_OBJECT_0) all = FALSE;
            CloseHandle(t[i]);
        }
        if (!all) return FALSE;
    }
    return FALSE;
}
BOOL kex_exit_end_others(void)
{
    BOOL l = kex_susp_in(1000), r = exit_end_others();
    if (l) kex_susp_out();
    return r;
}

/* Windows 98's own protection of its locks: while a thread's "must complete" count is above zero, suspending or terminating it
 * waits until the count is zero again. KERNEL32 raises it in _EnterSysLevel and lowers it in _LeaveSysLevel (ordinals 97, 98), for
 * whatever lock record they get; the functions for the count alone are not exported. So: a record of our own on the stack that
 * nobody else ever sees, free for the first (type 4, count 1), owned once for the second. Without it (measured 2026-12-23,
 * probes/termlock.c: stuck after some 20 rounds): a terminated thread that owns KXTOKEN_LOCK waits for the loader lock before
 * Windows gives its mutexes up, the loader lock's owner wants KXTOKEN_LOCK, and every modern program waits with them. */
FARPROC kex_k32_ordinal(DWORD ord);                       /* fade_ext.c */
typedef void (WINAPI *T_SYSLEVEL)(void *);
static T_SYSLEVEL g_mc_in, g_mc_out;
static volatile LONG g_mc;                                /* 0 not looked yet, 1 works, 2 not here */
static BOOL mc_ready(void)
{
    DWORD a[8] = { 4, 0, 0, 0, 1, 0, 0, 0 }; T_SYSLEVEL in, out;
    if (g_mc) return g_mc == 1;
    if (GetVersion() < 0x80000000UL) { g_mc = 2; return FALSE; }
    in = (T_SYSLEVEL)(void *)kex_k32_ordinal(97); out = (T_SYSLEVEL)(void *)kex_k32_ordinal(98);
    if (!in || !out) { g_mc = 2; return FALSE; }
    in(a);
    if (a[1] != 1 || !a[2] || a[4] != 0) { if (a[1] == 1) out(a); g_mc = 2; return FALSE; }   /* another layout: leave it alone */
    out(a);
    if (a[1] != 0 || a[2] || a[4] != 1) { g_mc = 2; return FALSE; }
    g_mc_in = in; g_mc_out = out; g_mc = 1;
    return TRUE;
}
/* What each thread holds at the moment: its "must complete" count and the locks taken inside it. A thread that faults there can neither
 * go on nor be ended, and the lock was never given back: a freed OVERLAPPED in Firefox's crashhelper.exe, every modern program then
 * waited for KXNP_LOCK until Windows was switched off (2026-12-29). The unhandled exception filter calls kex_locks_abandon. */
typedef struct { volatile LONG who; int depth, n; struct { void *p; int cs; } held[8]; } MCHOLD;
static MCHOLD g_hold[64];
static MCHOLD *hold_of(BOOL make)
{
    LONG me = kex_spin_me(); int i;
    for (i = 0; i < 64; i++) if (g_hold[i].who == me) return &g_hold[i];
    if (make) for (i = 0; i < 64; i++) if (!g_hold[i].who && !InterlockedCompareExchange((LONG *)&g_hold[i].who, me, 0)) { g_hold[i].depth = g_hold[i].n = 0; return &g_hold[i]; }
    return NULL;                                          /* more than 64 at once: not recorded, works as before */
}
static void mc_out(void) { DWORD a[8] = { 4, 1, 0, 0, 0, 0, 0, 0 }; g_mc_out(a); }
void kex_mc_enter(void)
{
    DWORD a[8] = { 4, 0, 0, 0, 1, 0, 0, 0 }; MCHOLD *h;
    if (!mc_ready()) return;
    g_mc_in(a);
    if ((h = hold_of(TRUE)) != NULL) h->depth++;
}
void kex_mc_leave(void)
{
    MCHOLD *h;
    if (!mc_ready()) return;
    if ((h = hold_of(FALSE)) != NULL && --h->depth <= 0) InterlockedExchange((LONG *)&h->who, 0);
    mc_out();
}
static void hold_add(void *p, int cs) { MCHOLD *h = hold_of(FALSE); if (h && h->n < 8) { h->held[h->n].p = p; h->held[h->n++].cs = cs; } }
static void hold_del(void *p)
{
    MCHOLD *h = hold_of(FALSE); int i;
    if (h) for (i = h->n; i-- > 0; ) if (h->held[i].p == p) { for (h->n--; i < h->n; i++) h->held[i] = h->held[i + 1]; return; }
}
/* a critical section taken inside a machine-wide lock: its holder must not be ended either, or that lock is never given back */
void kex_cs_in(CRITICAL_SECTION *c) { kex_mc_enter(); EnterCriticalSection(c); hold_add(c, 1); }
void kex_cs_out(CRITICAL_SECTION *c) { hold_del(c); LeaveCriticalSection(c); kex_mc_leave(); }
/* this thread has faulted and will not come back to give its locks back */
int kex_locks_abandon(void)
{
    MCHOLD *h = hold_of(FALSE); int n, d;
    if (!h) return 0;
    for (n = h->n; h->n > 0; ) { h->n--; if (h->held[h->n].cs) LeaveCriticalSection((CRITICAL_SECTION *)h->held[h->n].p); else ReleaseMutex((HANDLE)h->held[h->n].p); }
    d = h->depth; h->depth = 0; InterlockedExchange((LONG *)&h->who, 0);
    while (d-- > 0) mc_out();
    return n;
}

/* TRUE: TerminateProcess has been called for this process. A thread created at that moment is missed by Windows 98: it goes on alone
 * and the process never disappears (memory snapshot 2026-12-24: an Edge tab process with one thread, kexnt's pipe worker, waiting
 * for work; process database +20h 10800200h, 200h in all living processes). kexnt's own helper threads look here. */
BOOL kex_proc_ending(void)
{
    DWORD p; __asm__ volatile("movl %%fs:0x30, %0" : "=r"(p));
    return GetVersion() >= 0x80000000UL && p >= 0x80000000UL && p < 0xC0000000UL && (*(DWORD *)(p + 0x20) & 0x10000000UL) != 0;
}
/* the holder of a spin lock (kexnt_common.h) will not give it back: its thread is gone, or is being ended. Windows 98 marks a thread
 * that TerminateProcess / TerminateThread ends in its database (+44h: 10000800h; memory snapshot 2026-12-24: 2 of 477 threads,
 * exactly those of processes that had been ended). Not all of them: 15 of 16 ended threads of one process had B0000008h, and a Chrome tab
 * process waited for the lock of such a thread for ever, with KXNP_LOCK in its hands (memory image 2027-01-02). Windows sets 80000000h
 * when it starts to take a thread apart, after the thread's own code has run for the last time: 26 of 26 ended threads, 0 of 218 living ones. */
static BOOL holder_dead(DWORD t, BOOL mine)
{
    DWORD f, p;
    if (t < 0x80000000UL || t >= 0xC0000000UL) return FALSE;                 /* not a thread database: a lock taken in another way */
    if (IsBadReadPtr((void *)t, 0x48) || *(BYTE *)t != 7) return TRUE;        /* its memory is something else now */
    __asm__ volatile("movl %%fs:0x30, %0" : "=r"(p));
    if (mine && p >= 0x80000000UL && p < 0xC0000000UL && *(DWORD *)(t + 0x38) != p) return TRUE;   /* a lock of this process alone: the memory belongs to another process's thread now */
    f = *(DWORD *)(t + 0x44);
    return (f & 0x80000000UL) || (f & 0x10000800UL) == 0x10000800UL;
}
BOOL kex_spin_slow(volatile LONG *l, DWORD ms)
{
    LONG me = kex_spin_me(), h, last = 0; DWORD t0 = GetTickCount(), since = t0, now; int n;
    for (n = 0; ; n++) {
        if (!(h = InterlockedCompareExchange((LONG *)l, me, 0))) return TRUE;
        now = GetTickCount();
        if (h != last) { last = h; since = now; }
        else if (h != me && now - since > 300 && holder_dead((DWORD)h, (DWORD)(ULONG_PTR)l < 0x80000000UL)) {      /* 0.3 s: a protected holder finishes long before */
            if (InterlockedCompareExchange((LONG *)l, me, h) == h) return TRUE;
            last = 0;
        }
        if (ms != INFINITE && now - t0 >= ms) return FALSE;
        Sleep(n < 100 ? 0 : 1);
    }
}

/* take one of kexnt's machine-wide mutexes without ever standing in its queue; the thread cannot be suspended or ended until
 * kex_xunlock */
DWORD kex_xlock(HANDLE m, DWORD ms)
{
    DWORD w, t0 = 0; int n;
    for (n = 0; ; n++) {
        kex_mc_enter();
        w = WaitForSingleObject(m, 0);
        if (w == WAIT_OBJECT_0 || w == WAIT_ABANDONED) { void kex_filter_ready(void); hold_add(m, 0); kex_filter_ready(); return w; }
        kex_mc_leave();
        if (w != WAIT_TIMEOUT) break;
        if (!n) t0 = GetTickCount();
        else if (ms != INFINITE && GetTickCount() - t0 >= ms) break;
        Sleep(n < 4 ? 0 : 1);                             /* 0: threads of the same priority; 1: also an owner of a lower one */
    }
    return w;
}
void kex_xunlock(HANDLE m) { hold_del(m); if (ReleaseMutex(m)) kex_mc_leave(); }   /* FALSE: kex_xlock had given up, nothing is held */

static void susp_note(HANDLE process, BOOL suspend);
NTSTATUS KEXAPI kex_NtSuspendProcess(HANDLE process)
{
    static const char *const lk[] = { "KXNP_LOCK", "KXTOKEN_LOCK", "KXJOB_LOCK", "KXNT_LOCKTAB_MX", "KXLAA_LOCK", "KXNT_FOREIGN_PEB_LOCK",
                                      "KexNG_TebOleScan", "KexNgVehInstall" };
    int kex_link_trylock(void); void kex_link_unlock(void);   /* link_ext.c: the table of junctions has a spin lock */
    enum { NL = sizeof(lk) / sizeof(lk[0]) }; HANDLE m[NL]; int i, t, got = 0, link = 0; DWORD w; NTSTATUS r; BOOL note = FALSE;
    each_thread_prepare();                                /* before any lock */
    if (process == GetCurrentProcess() || kex_pid_of(process) == GetCurrentProcessId()) return each_thread(process, FALSE);
    for (i = 0; i < NL; i++) m[i] = OpenMutexA(MUTEX_ALL_ACCESS, FALSE, lk[i]);   /* NULL: nobody uses it */
    kex_mc_enter();
    for (t = 0; t < 100; t++) {                           /* all or none: their owners may take them in any order */
        /* a real wait: only a suspender stands in these queues, so it is handed the lock at its next release */
        for (got = 0; got < NL; got++) if (m[got] && (w = WaitForSingleObject(m[got], 100)) != WAIT_OBJECT_0 && w != WAIT_ABANDONED) break;
        if (got == NL && (link = kex_link_trylock()) != 0) break;
        while (got > 0) if (m[--got]) ReleaseMutex(m[got]);
        Sleep(t < 8 ? 0 : 1);
    }
    if (!link) kex_crashnote("NtSuspendProcess: a lock of kexnt's stayed taken, suspended without them (-, -, -, -)", 0, 0, 0, 0);
    r = each_thread(process, FALSE);
    if (r == ST_OK) note = TRUE;
    if (link) { if (link == 1) kex_link_unlock(); while (got > 0) if (m[--got]) ReleaseMutex(m[got]); }
    kex_mc_leave();
    for (i = 0; i < NL; i++) if (m[i]) CloseHandle(m[i]);
    if (note) susp_note(process, TRUE);
    return r;
}
/* A browser's crash handler suspends the process it writes a report about, and resumes it. kexnt ends helpers whose browser is gone (hang_ext.c orphan_watch), the
 * crash handler too, at any moment: a Chromium renderer stayed for ever, all 16 threads suspended, its own watch as well (memory image 2027-01-01). So what a helper
 * (--type= in its command line) has suspended is written down in a small section named after the target, which the target keeps open as well:
 * the watch resumes it before it ends the helper, and the next modern program does if the helper went some other way (threadterm_ext.c). Any other
 * program may suspend a process and leave it so, as on NT. */
typedef struct { volatile DWORD by; volatile LONG n; } SUSP;
DWORD kex_pid_real(DWORD pid); HANDLE g_susp_proc[8];
static void susp_name(char *n, DWORD pid) { static const char hx[] = "0123456789ABCDEF"; int i; lstrcpyA(n, "KXSUSP_"); for (i = 0; i < 8; i++) n[7 + i] = hx[(pid >> (28 - 4 * i)) & 15]; n[15] = 0; }
static BOOL is_helper(void)
{
    const char *c = GetCommandLineA();
    for (; c && *c; c++) if (c[0] == '-' && c[1] == '-' && c[2] == 't' && c[3] == 'y' && c[4] == 'p' && c[5] == 'e' && c[6] == '=') return TRUE;
    return FALSE;
}
static void susp_note(HANDLE process, BOOL suspend)
{
    char n[20]; HANDLE m, d; SUSP *s; int i; DWORD pid = kex_pid_real(kex_pid_of(process));
    if (!pid || !is_helper()) return;
    susp_name(n, pid);
    if (!(m = suspend ? CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(SUSP), n) : OpenFileMappingA(FILE_MAP_WRITE, FALSE, n))) return;
    if ((s = (SUSP *)MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0)) != NULL) {
        if (suspend) {
            if (InterlockedIncrement((LONG *)&s->n) == 1) DuplicateHandle(GetCurrentProcess(), m, process, &d, 0, FALSE, DUPLICATE_SAME_ACCESS);   /* stays as long as the target */
            s->by = kex_pid_real(GetCurrentProcessId());
            for (i = 0; i < 8; i++) if (!g_susp_proc[i]) { DuplicateHandle(GetCurrentProcess(), process, GetCurrentProcess(), &g_susp_proc[i], 0, FALSE, DUPLICATE_SAME_ACCESS); break; }
        } else {
            if (s->n > 0) InterlockedDecrement((LONG *)&s->n);
            for (i = 0; i < 8; i++) if (g_susp_proc[i] && kex_pid_of(g_susp_proc[i]) == kex_pid_of(process)) { CloseHandle(g_susp_proc[i]); g_susp_proc[i] = NULL; break; }
        }
        UnmapViewOfFile(s);
    }
    CloseHandle(m);
}
NTSTATUS KEXAPI kex_NtResumeProcess(HANDLE process) { NTSTATUS r; each_thread_prepare(); r = each_thread(process, TRUE); susp_note(process, FALSE); return r; }
/* hang_ext.c orphan_watch: what this helper still has suspended */
void kex_susp_undo(void)
{
    int i;
    for (i = 0; i < 8; i++) if (g_susp_proc[i]) { kex_crashnote("helper ends with a process still suspended: resumed (process)", kex_pid_of(g_susp_proc[i]), 0, 0, 0); kex_NtResumeProcess(g_susp_proc[i]); }
}
/* threadterm_ext.c: suspended by a helper that is gone? resume: do it. */
BOOL kex_susp_orphan(HANDLE process, BOOL resume)
{
    char n[20]; HANDLE m, h = NULL; SUSP *s; BOOL r = FALSE, alive; DWORD pid = kex_pid_real(kex_pid_of(process)), by;
    if (!pid) return FALSE;
    susp_name(n, pid);
    if (!(m = OpenFileMappingA(FILE_MAP_WRITE, FALSE, n))) return FALSE;
    if ((s = (SUSP *)MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0)) != NULL) {
        if (s->n > 0 && (by = s->by) != 0) {
            alive = (h = OpenProcess(SYNCHRONIZE, FALSE, by)) != NULL && WaitForSingleObject(h, 0) == WAIT_TIMEOUT;
            if (h) CloseHandle(h);
            r = !alive;
            if (r && resume) { LONG k = InterlockedExchange((LONG *)&s->n, 0); each_thread_prepare(); while (k-- > 0) each_thread(process, TRUE); kex_crashnote("a helper that is gone had left this process suspended: resumed (process)", kex_pid_of(process), 0, 0, 0); }
        }
        UnmapViewOfFile(s);
    }
    CloseHandle(m);
    return r;
}

/* RTL_UNLOAD_EVENT_TRACE (32-bit): BaseAddress, SizeOfImage, Sequence, TimeDateStamp, CheckSum, ImageName[32],
 * Version[2] = 92 bytes; NT keeps 64 of them. Pointer 0 = no trace. */
static ULONG g_ue_size = 92, g_ue_count = 64;
static void *g_ue_array;
VOID KEXAPI kex_RtlGetUnloadEventTraceEx(PULONG *element_size, PULONG *element_count, PVOID *event_trace)
{
    if (element_size) *element_size = &g_ue_size;
    if (element_count) *element_count = &g_ue_count;
    if (event_trace) *event_trace = (PVOID)&g_ue_array;
}
PVOID KEXAPI kex_RtlGetUnloadEventTrace(void) { return NULL; }
