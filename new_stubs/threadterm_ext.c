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
#include <tlhelp32.h>

DWORD kex_pid_of(HANDLE ph);
DWORD kex_pid_real(DWORD id);
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);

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

/* Windows 98's USER32 takes a machine-wide mutex, "User32WindowHandleMutex", for a moment whenever a window goes away. A thread that is ended while it has the
 * mutex first needs its process's loader lock; when the owner of that lock is being ended too and Windows is destroying ITS left-over window, it waits for the
 * mutex. Neither goes, the mutex is never given back, and every program that closes a window waits for ever: Edge, Chrome and Chromium all at once (memory
 * image 2027-01-01, an Edge helper that had called TerminateProcess(self); probes/winkill.c: lost within 8 to 90 rounds, build 226 as well).
 * So threads are only marked for their end while THIS thread has the mutex: then none of them can have it, and one that waits for it leaves the wait without
 * it. It is given back at once, before any wait. 1 s at most; once it has been lost nobody waits for it again. KexNG\\UserMutexGuard=0: as before. */
void kex_mc_enter(void); void kex_mc_leave(void);      /* ntproc_ext.c */
static HANDLE g_um; static DWORD *g_umo;                  /* the mutex and its object: 3 (type), waiting threads, free count, name, owner */
static BOOL um_waiting(void) { return g_umo && ((volatile DWORD *)g_umo)[1] != 0; }
static BOOL um_open(void)
{
    static volatile LONG st = -1; HANDLE h; DWORD *ht, *o, i; BYTE *pdb;
    if (st < 0) {
        HKEY hk; DWORD v = 1, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "UserMutexGuard", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 1;
            RegCloseKey(hk);
        }
        st = v != 0 && GetVersion() >= 0x80000000UL;
    }
    if (st != 1) return FALSE;
    if (g_um) return TRUE;
    if (!(h = OpenMutexA(MUTEX_ALL_ACCESS, FALSE, "User32WindowHandleMutex"))) return FALSE;   /* not there before the first program with windows */
    __asm__ volatile("movl %%fs:0x30, %0" : "=r"(pdb)); i = (DWORD)(ULONG_PTR)h / 4;
    if ((DWORD)(ULONG_PTR)pdb >= 0x80000000UL && !IsBadReadPtr(ht = *(DWORD *volatile *)(pdb + 0x44), 4) && i < ht[0] && !IsBadReadPtr(ht + 2 + 2 * i, 4) &&
        (DWORD)(ULONG_PTR)(o = (DWORD *)(ULONG_PTR)ht[2 + 2 * i]) >= 0xC0000000UL && !IsBadReadPtr(o, 24) && (WORD)o[0] == 3) g_umo = o;
    if (InterlockedCompareExchange((LONG *)&g_um, (LONG)(ULONG_PTR)h, 0) != 0) CloseHandle(h);
    return TRUE;
}
/* TRUE: this thread has the mutex, nobody waits for it (200 ms are spent on that), and it runs before all others until kex_user_mutex_end */
static int g_um_prio;
BOOL kex_user_mutex(BOOL take)
{
    static volatile LONG lost; DWORD w, le = GetLastError(), t0 = GetTickCount();
    if (!take) {
        /* A marked thread that waits for the mutex would still get it, and die with it, if it came back now (probes/winkill.c: lost in the first round). It leaves
         * the queue when it runs next: so wait, 60 ms at most, until nobody waits. */
        SetThreadPriority(GetCurrentThread(), g_um_prio);
        while (um_waiting() && GetTickCount() - t0 < 60) Sleep(1);
        ReleaseMutex(g_um); kex_mc_leave(); SetLastError(le); return TRUE;
    }
    if (lost || !um_open()) { SetLastError(le); return FALSE; }
    kex_mc_enter();
    for (;;) {
        int pr = GetThreadPriority(GetCurrentThread());
        w = WaitForSingleObject(g_um, 1000);
        if (w != WAIT_OBJECT_0 && w != WAIT_ABANDONED) break;
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
        if (!um_waiting() || GetTickCount() - t0 > 200) { g_um_prio = pr == THREAD_PRIORITY_ERROR_RETURN ? THREAD_PRIORITY_NORMAL : pr; SetLastError(le); return TRUE; }
        SetThreadPriority(GetCurrentThread(), pr); ReleaseMutex(g_um); Sleep(1);          /* let them have it first */
    }
    kex_mc_leave();
    lost = 1; kex_crashnote("USER32's window mutex is not given back by another program: not waited for any more", w, 0, 0, 0);
    SetLastError(le);
    return FALSE;
}
/* kexnt's own threads that look at the program (sampler, hang dump, breakpoints) stop another thread for a moment: SuspendThread, GetThreadContext,
 * ResumeThread. Ended between the two, by the program's own exit, they leave that thread stopped for ever - the one that ends the program, mostly.
 * Firefox's setup.exe stayed like that (memory image, 2027-01-02: main thread in kex_exit_end_others, suspend count 1). So both sides take this lock:
 * nobody is stopped while others are being ended. FALSE: not got in ms, and then the thread is not stopped. */
static volatile LONG g_susp_owner; static LONG g_susp_deep;
BOOL kex_susp_in(DWORD ms)
{
    LONG me = (LONG)GetCurrentThreadId(); DWORD t0 = GetTickCount(), le = GetLastError();
    if (g_susp_owner == me) { g_susp_deep++; return TRUE; }
    while (InterlockedCompareExchange((LONG *)&g_susp_owner, me, 0) != 0) {
        if (GetTickCount() - t0 >= ms) { SetLastError(le); return FALSE; }
        Sleep(1);
    }
    g_susp_deep = 1; SetLastError(le);
    return TRUE;
}
void kex_susp_out(void) { if (g_susp_owner == (LONG)GetCurrentThreadId() && !--g_susp_deep) InterlockedExchange((LONG *)&g_susp_owner, 0); }
/* before TerminateProcess(self), which does not come back: mark all other threads under the mutex */
void kex_end_others_marked(void)
{
    typedef HANDLE (WINAPI *T_OT)(DWORD, BOOL, DWORD); FARPROC kex_prev_impl(const char *dll, const char *name);
    static T_OT ot; static HANDLE t[256]; static volatile LONG busy; HANDLE s; THREADENTRY32 e; DWORD pid = GetCurrentProcessId(), me = GetCurrentThreadId(); int n = 0, i;
    if (GetVersion() < 0x80000000UL || !GetModuleHandleA("USER32.DLL") || InterlockedExchange(&busy, 1)) return;
    if (!ot && !(ot = (T_OT)(void *)kex_prev_impl("KERNEL32.DLL", "OpenThread"))) return;
    if ((s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)) == INVALID_HANDLE_VALUE) return;
    e.dwSize = sizeof(e);
    if (Thread32First(s, &e)) do {
        if (e.th32OwnerProcessID == pid && e.th32ThreadID != me && (t[n] = ot(THREAD_TERMINATE, FALSE, e.th32ThreadID)) != NULL) n++;
    } while (n < 256 && Thread32Next(s, &e));
    CloseHandle(s);
    {   BOOL sl = kex_susp_in(1000);                          /* never given back: this process is over */
        if (kex_user_mutex(TRUE)) { for (i = 0; i < n; i++) TerminateThread(t[i], 0); kex_user_mutex(FALSE); }
        (void)sl; }
}

/* TerminateProcess has been called for that process already (Windows' own mark in its process database, as kex_proc_ending) */
BYTE *kex_k32_object(HANDLE h, int type);          /* chrome_ext.c */
BOOL kex_target_ending(HANDLE h)
{
    BYTE *pdb = kex_k32_object(h, 6);
    return pdb && (*(volatile DWORD *)(pdb + 0x20) & 0x10000000UL) != 0;
}

/* Windows 98 marks the threads of a process that is ended and wakes those that wait. One that is just going to sleep is missed: it is marked, but waits on,
 * for an event that nobody will set any more; the process stays, no call ends it (TerminateProcess and TerminateThread say TRUE, SuspendThread fails), and
 * Windows cannot restart without "End Task" (a Firefox tab process, 2026-12-30: WaitOnAddress, thread mark 10000808h). It goes as soon as its event is set:
 * a thread that wakes with the mark ends before it returns to the program. Only events and semaphores with one handle, which is that process's, and
 * one waiting thread (object: use count << 16 | type, then the waiting threads): nobody else can know them. Returns how many were set. */
static BOOL all_marked(HANDLE h);
static int end_missed(HANDLE h);
int kex_term_unstick(HANDLE h)
{
    BYTE *pdb = kex_k32_object(h, 6); DWORD *t, *o, i, n; int k = 0; HANDLE d; LONG prev;
    if (GetVersion() < 0x80000000UL || !pdb || !(*(volatile DWORD *)(pdb + 0x20) & 0x10000000UL)) return 0;
    if (!all_marked(h)) {                                 /* still in its own ExitProcess, say: its threads wait for a reason */
        if (!(k = end_missed(h))) return 0;
        Sleep(20); if (WaitForSingleObject(h, 0) == WAIT_OBJECT_0 || !all_marked(h)) return k;
    }
    t = *(DWORD *volatile *)(pdb + 0x44);
    if (IsBadReadPtr(t, 4) || (n = t[0]) > 0x4000 || IsBadReadPtr(t, 4 + 8 * n)) return 0;
    for (i = 0; i < n; i++) {
        o = (DWORD *)t[2 + 2 * i];
        if ((DWORD)o < 0xC0000000UL || ((DWORD)o & 3) || IsBadReadPtr(o, 8) || (o[0] != 0x20002 && o[0] != 0x20001) || !o[1]) continue;
        if (!DuplicateHandle(h, (HANDLE)(ULONG_PTR)(i * 4), GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS)) continue;
        if ((o[0] & 0xFFFF) == 2 ? SetEvent(d) : ReleaseSemaphore(d, 1, &prev)) k++;
        CloseHandle(d);
    }
    if (k) kex_crashnote("process ended, but a thread of it slept on: woken (process, events set)", kex_pid_of(h), (DWORD)k, 0, 0);
    return k;
}
/* after the end of another process: gone, or helped along. ms: how long Windows gets first */
BOOL kex_term_gone(HANDLE h, DWORD ms)
{
    int i;
    if (WaitForSingleObject(h, ms) == WAIT_OBJECT_0) return TRUE;
    for (i = 0; i < 3 && kex_term_unstick(h); i++) if (WaitForSingleObject(h, 150) == WAIT_OBJECT_0) return TRUE;
    return FALSE;
}
/* Leftovers that nobody looks after: a process that ended itself, or whose parent is gone too. kexnt.c, at the start of a modern program: those that are
 * marked as ending now and still are 4 s later. */
/* looked up at the start of each modern program: later callers may hold the job lock, and looking it up may want the loader lock */
typedef HANDLE (WINAPI *T_TOT)(DWORD, BOOL, DWORD);
static T_TOT open_thread(void)
{
    static T_TOT ot; FARPROC kex_prev_impl(const char *dll, const char *name);
    if (!ot) ot = (T_TOT)(void *)kex_prev_impl("KERNEL32.DLL", "OpenThread");
    return ot;
}
static BOOL all_marked(HANDLE h)
{
    T_TOT ot = open_thread(); HANDLE s, t; THREADENTRY32 e; DWORD pid = kex_pid_of(h); int n = 0; BOOL ok = TRUE; BYTE *tdb;
    if (!ot) return FALSE;
    if (!pid || (s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)) == INVALID_HANDLE_VALUE) return FALSE;
    e.dwSize = sizeof(e);
    if (Thread32First(s, &e)) do {
        if (e.th32OwnerProcessID != pid && kex_pid_real(e.th32OwnerProcessID) != kex_pid_real(pid)) continue;
        n++; ok = FALSE;
        if ((t = ot(THREAD_QUERY_INFORMATION, FALSE, e.th32ThreadID)) != NULL) {
            tdb = kex_k32_object(t, 7); ok = tdb && (*(volatile DWORD *)(tdb + 0x44) & 0x10000800UL) == 0x10000800UL; CloseHandle(t);
        }
    } while (ok && Thread32Next(s, &e));
    CloseHandle(s);
    return n && ok;
}
/* Threads that TerminateProcess has missed: made at that moment, by a Windows DLL say (SHLWAPI's thread pool calls Windows' CreateThread itself, past the lock
 * above). They have no mark at all and stay for ever, waiting for the loader lock a dead thread had or for work (a crash helper of Chrome's setup,
 * 2026-12-31; probes/thrkill.c mode s: 1 process in 60). Only when the process was ended by force: Windows sets 10800000h in the process database then, and
 * 00200000h as well when the process is in its own ExitProcess, where one thread still has work to do. Returns how many threads were ended. */
DWORD KEXAPI kex_GetProcessIdOfThread(HANDLE thread);                 /* chrome_ext.c */
static int end_missed(HANDLE h)
{
    T_TOT ot = open_thread(); HANDLE s, t; THREADENTRY32 e; DWORD pid = kex_pid_of(h); int k = 0; BOOL um; BYTE *pdb = kex_k32_object(h, 6), *tdb;
    if (!pdb || (*(volatile DWORD *)(pdb + 0x20) & 0x10A00000UL) != 0x10800000UL || !pid || kex_pid_real(pid) == kex_pid_real(GetCurrentProcessId())) return 0;
    if (!ot) return 0;
    if ((s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)) == INVALID_HANDLE_VALUE) return 0;
    e.dwSize = sizeof(e);
    um = kex_user_mutex(TRUE);
    if (Thread32First(s, &e)) do {
        if (e.th32OwnerProcessID != pid && kex_pid_real(e.th32OwnerProcessID) != kex_pid_real(pid)) continue;
        if ((t = ot(THREAD_ALL_ACCESS, FALSE, e.th32ThreadID)) == NULL) continue;
        tdb = kex_k32_object(t, 7);
        /* the list is from before the wait for the mutex: the number may belong to another process's new thread by now */
        if (kex_pid_real(kex_GetProcessIdOfThread(t)) != kex_pid_real(pid)) { CloseHandle(t); continue; }
        if (tdb && !(*(volatile DWORD *)(tdb + 0x44) & 0xF0000000UL) && TerminateThread(t, 0)) k++;
        CloseHandle(t);
    } while (Thread32Next(s, &e));
    if (um) kex_user_mutex(FALSE);
    CloseHandle(s);
    if (k) kex_crashnote("process ended by force, but Windows missed threads of it: ended (process, threads)", pid, (DWORD)k, 0, 0);
    return k;
}
static HANDLE g_late[16];
BOOL kex_susp_orphan(HANDLE process, BOOL resume);                    /* ntproc_ext.c */
static DWORD WINAPI late_look(LPVOID unused)
{
    int i; Sleep(4000);
    for (i = 0; i < 16; i++) if (g_late[i] && WaitForSingleObject(g_late[i], 0) != WAIT_OBJECT_0) {      /* in its own ExitProcess: a DLL may wait in its */
        BYTE *pdb = kex_k32_object(g_late[i], 6); if (pdb && (*(volatile DWORD *)(pdb + 0x20) & 0x00200000UL)) { Sleep(16000); break; }   /* detach for a reason */
    }
    for (i = 0; i < 16; i++) if (g_late[i]) { if (!kex_susp_orphan(g_late[i], TRUE)) kex_term_gone(g_late[i], 0); CloseHandle(g_late[i]); g_late[i] = NULL; }
    return 0;
}
void kex_term_leftovers(void)
{
    HANDLE s, p; PROCESSENTRY32 e; DWORD tid, me = GetCurrentProcessId(); int n = 0;
    open_thread();
    if (GetVersion() < 0x80000000UL || !on() || (s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)) == INVALID_HANDLE_VALUE) return;
    e.dwSize = sizeof(e);
    if (Process32First(s, &e)) do {
        HANDLE q; char nm[16];
        if (e.th32ProcessID == me || !(p = OpenProcess(PROCESS_ALL_ACCESS, FALSE, e.th32ProcessID))) continue;
        name_of(nm, e.th32ProcessID);                          /* only programs kexnt is in have this lock: programs for Windows 98 end as they always did */
        if ((q = OpenMutexA(MUTEX_ALL_ACCESS, FALSE, nm)) != NULL) CloseHandle(q);
        if (n < 16 && ((q && kex_target_ending(p) && WaitForSingleObject(p, 0) != WAIT_OBJECT_0) || kex_susp_orphan(p, FALSE))) g_late[n++] = p; else CloseHandle(p);
    } while (Process32Next(s, &e));
    CloseHandle(s);
    if (n && (s = kex_service_thread(0x4000, late_look, NULL, 0, &tid))) CloseHandle(s);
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
    {   BOOL um = kex_user_mutex(TRUE); r = TerminateProcess(h, code); le = GetLastError(); if (um) kex_user_mutex(FALSE); }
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
