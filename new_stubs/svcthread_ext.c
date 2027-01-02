/*
 * svcthread_ext.c - KernelEx-NG build 217: kexnt's own threads must not keep a program alive.
 *
 * A process ends when its last thread ends (Windows 98 and NT), with that thread's exit code. Threads kexnt starts for its own work
 * (the LAA sweeper, the hang and crash watchers, the asynchronous RPC and pipe workers ...) stand for things that are no threads of the process on NT,
 * but Windows 98 counts them: a program that ended its last thread with ExitThread went on running for ever (every
 * large-address-aware program, builds up to 215) or ended late and with the exit code of our thread (measured, asynchronous RPC: code 0 after 8 s).
 *
 * kex_service_thread() starts such a thread and keeps its id in a table. When a thread of the program has left, seen in kexnt's
 * DLL_THREAD_DETACH - ExitThread, FreeLibraryAndExitThread and a thread function that returns all come through there; TerminateThread, which does
 * not, is routed here - and a count says that it may have been the last one, a short-lived thread waits until it is really gone (every DLL
 * has had its DLL_THREAD_DETACH by then), asks Toolhelp for the threads of the process, and when all that are left are in the table it ends
 * the process with the exit code of the thread that left last. Threads of Windows' own DLLs (Winsock, OLE, RPC) and kexnt's pools that run
 * program callbacks are not in the table: they keep a process alive as before.
 * Work of the program that a service thread has in hand keeps the process alive too: kex_svc_hold() counts it (an asynchronous RPC call from its
 * start until its notification is done), kex_svc_busy() marks a service thread while it runs a routine of the program (that thread may even
 * call ExitThread there: then it was the program's last thread and its code counts). When such work ends, the question is asked again.
 * All doubtful orders err towards "still alive": a thread enters the table after it exists and leaves it in its own DLL_THREAD_DETACH; g_gen
 * changes whenever work or a routine begins, and an answer only counts when it did not change meanwhile.
 * Cost per thread end: a look into the table and one DuplicateHandle; Toolhelp only when the count is down to our own threads. The count may be
 * too low (TerminateThread of a thread that had ended, or of another process): that only costs a Toolhelp question more.
 * Test: kextest office2010net ("ExitThread"), probes/ndrasync.c, probes/lastthr.c.
 */
#include "kexnt_common.h"
#include <tlhelp32.h>

int kex_ct_enter(void); void kex_ct_leave(void);   /* threadterm_ext.c */
BOOL kex_proc_ending(void);                        /* ntproc_ext.c */
VOID KEXAPI kex_ExitProcess(UINT code);            /* crashlog_ext.c */
FARPROC kex_prev_impl(const char *dll, const char *name);   /* gdiguard_ext.c */

#define NSVC 400
static volatile DWORD g_svc[NSVC];          /* thread ids; 0 free */
static volatile BYTE g_busy[NSVC];          /* routines of the program it runs just now: counts as the program's */
static volatile BYTE g_seen[NSVC];          /* has had its DLL_THREAD_ATTACH */
static volatile LONG g_nsvc, g_nthr = 1;    /* threads in the table / threads seen by kexnt's DllMain (1: the one that loaded it) */
static volatile LONG g_reaping;
static HANDLE volatile g_last;              /* the program's thread that left last */
static volatile DWORD g_last_tick;
static volatile LONG g_hold, g_gen, g_kick;  /* pieces of the program's work in our hands; changes when one or a routine begins; asked to look again */

static int slot_of(DWORD tid)
{
    int i;
    if (g_nsvc) for (i = 0; i < NSVC; i++) if (g_svc[i] == tid) return i;
    return -1;
}
HANDLE kex_service_thread(SIZE_T stack, LPTHREAD_START_ROUTINE fn, LPVOID arg, DWORD flags, DWORD *ptid)
{
    DWORD tid = 0; int i; HANDLE h;
    if (kex_ct_enter() < 0) return NULL;        /* the process is being ended: Windows 98 would leave the new thread running through the exit */
    if (kex_proc_ending()) { kex_ct_leave(); return NULL; }
    /* TerminateProcess misses a thread made at that moment. It must run then, to find out and leave (kex_proc_ending): this thread is not
     * ended between making it and letting it go, or it would stay suspended and the process with it. */
    kex_mc_enter();
    if (!(h = CreateThread(NULL, stack, fn, arg, CREATE_SUSPENDED, &tid))) { DWORD e = GetLastError(); kex_mc_leave(); kex_ct_leave(); SetLastError(e); return NULL; }
    for (i = 0; i < NSVC; i++) if (!InterlockedCompareExchange((LONG *)&g_svc[i], (LONG)tid, 0)) { g_busy[i] = g_seen[i] = 0; InterlockedIncrement((LONG *)&g_nsvc); break; }
    if (ptid) *ptid = tid;
    if (!(flags & CREATE_SUSPENDED)) ResumeThread(h);
    kex_mc_leave(); kex_ct_leave();
    return h;
}

/* is anything of the program left: a thread, a piece of work, a routine? */
static BOOL program_lives(void)
{
    HANDLE s; THREADENTRY32 t; DWORD me = GetCurrentProcessId(); int own = 0, i; LONG gen = g_gen; BOOL r = FALSE;
    if (g_hold) return TRUE;                                    /* read before g_busy: a worker sets that first, then gives up its hold */
    for (i = 0; i < NSVC; i++) if (g_svc[i] && g_busy[i]) return TRUE;
    if ((s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)) == INVALID_HANDLE_VALUE) return TRUE;
    t.dwSize = sizeof(t);
    if (Thread32First(s, &t)) do if (t.th32OwnerProcessID == me) { own++; if (slot_of(t.th32ThreadID) < 0) r = TRUE; } while (!r && Thread32Next(s, &t));
    CloseHandle(s);
    return r || !own || g_hold || g_gen != gen;
}
static DWORD WINAPI reaper(LPVOID p)
{
    HANDLE h, last = NULL; DWORD code = 0, wait = 0; LONG kick;
    (void)p;
    for (;;) {
        kick = g_kick;
        if ((h = (HANDLE)InterlockedExchangePointer((PVOID *)&g_last, NULL)) != NULL) { if (last) CloseHandle(last); last = h; wait = 0; }
        if (last && WaitForSingleObject(last, 200) == WAIT_OBJECT_0 && !g_last && !program_lives() && !g_last) {
            if (!GetExitCodeThread(last, &code)) code = 0;
            kex_ExitProcess(code);
        }
        if (GetTickCount() - g_last_tick > 5000 || g_hold) {    /* somebody stays: whatever ends next asks again (look) */
            if (last && !InterlockedCompareExchangePointer((PVOID *)&g_last, last, NULL)) last = NULL;     /* its code may still be the one */
            InterlockedExchange((LONG *)&g_reaping, 0);
            if (g_kick == kick || InterlockedExchange((LONG *)&g_reaping, 1)) break;
        }
        Sleep(wait); if (wait < 200) wait += 10;
    }
    if (last) CloseHandle(last);
    return 0;
}
static void look(void)
{
    HANDLE t;
    InterlockedIncrement((LONG *)&g_kick);
    if (g_hold || !g_nsvc || g_nthr > g_nsvc || InterlockedExchange((LONG *)&g_reaping, 1)) return;
    if ((t = kex_service_thread(0x10000, reaper, NULL, 0, NULL)) != NULL) CloseHandle(t); else g_reaping = 0;
}
static void left(HANDLE h)                  /* this thread of the program is going or gone; takes the handle */
{
    g_last_tick = GetTickCount();
    h = (HANDLE)InterlockedExchangePointer((PVOID *)&g_last, h);
    if (h) CloseHandle(h);
    look();
}

/* DllMain. Attach runs on the new thread, detach on the leaving one, both under Windows' loader lock. */
void kex_svc_thread_attach(void)
{
    int i = slot_of(GetCurrentThreadId());
    if (i >= 0 && g_seen[i]) { InterlockedExchange((LONG *)&g_svc[i], 0); InterlockedDecrement((LONG *)&g_nsvc); }   /* the id of one that was terminated */
    else if (i >= 0) g_seen[i] = 1;
    InterlockedIncrement((LONG *)&g_nthr);
}
void kex_svc_thread_detach(void)
{
    int i = slot_of(GetCurrentThreadId()); HANDLE h; BOOL ours = i >= 0 && !g_busy[i];
    InterlockedDecrement((LONG *)&g_nthr);
    if (i >= 0) { InterlockedExchange((LONG *)&g_svc[i], 0); g_busy[i] = 0; InterlockedDecrement((LONG *)&g_nsvc); }
    if (ours || !g_nsvc) return;
    if (DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &h, 0, FALSE, DUPLICATE_SAME_ACCESS)) left(h);
}
/* a service thread calls a routine of the program (TRUE before, FALSE after): the process stays while it runs */
void kex_svc_busy(BOOL on)
{
    int i = slot_of(GetCurrentThreadId());
    if (i < 0) return;
    if (on) InterlockedIncrement((LONG *)&g_gen);
    g_busy[i] += on ? 1 : -1;                                   /* a routine may finish another call, whose routine runs inside it */
    InterlockedIncrement((LONG *)&g_kick);                    /* before g_last is read: a reaper that is about to give up sees one or the other */
    if (!on && g_last) { g_last_tick = GetTickCount(); look(); }
}
/* work of the program is in our hands (TRUE) or done (FALSE) */
void kex_svc_hold(BOOL on)
{
    if (on) { InterlockedIncrement((LONG *)&g_hold); InterlockedIncrement((LONG *)&g_gen); }
    else if (!InterlockedDecrement((LONG *)&g_hold) && (InterlockedIncrement((LONG *)&g_kick), g_last)) { g_last_tick = GetTickCount(); look(); }
}
/* no DLL_THREAD_DETACH for a terminated thread */
BOOL KEXAPI kex_TerminateThread(HANDLE t, DWORD code)
{
    typedef BOOL (WINAPI *T)(HANDLE, DWORD); static T f; HANDLE h; BOOL r;
    if (!f && !(f = (T)(void *)kex_prev_impl("KERNEL32.DLL", "TerminateThread"))) f = (T)(void *)kex_sysproc("KERNEL32.DLL", "TerminateThread");
    if (!DuplicateHandle(GetCurrentProcess(), t, GetCurrentProcess(), &h, 0, FALSE, DUPLICATE_SAME_ACCESS)) h = NULL;
    if (t == GetCurrentThread() && h) {                         /* itself: does not come back */
        InterlockedDecrement((LONG *)&g_nthr); if (g_nsvc) left(h); else CloseHandle(h);
        if (!(r = f(t, code))) InterlockedIncrement((LONG *)&g_nthr);
        return r;
    }
    {   BOOL kex_user_mutex(BOOL take), um = kex_user_mutex(TRUE); DWORD e; r = f(t, code); e = GetLastError(); if (um) kex_user_mutex(FALSE); SetLastError(e); }   /* threadterm_ext.c */
    if (r) InterlockedDecrement((LONG *)&g_nthr);
    if (r && h && g_nsvc) { DWORD e = GetLastError(); left(h); SetLastError(e); }
    else if (h) CloseHandle(h);
    return r;
}
