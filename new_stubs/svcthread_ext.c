/*
 * svcthread_ext.c - KernelEx-NG build NEXT: kexnt's own threads must not keep a program alive.
 *
 * A process ends when its last thread ends (Windows 98 and NT), with that thread's exit code. Threads kexnt starts for its own work
 * (the LAA sweeper, the hang and crash watchers, the asynchronous RPC and pipe workers ...) stand for things that are no threads of the process on NT,
 * but Windows 98 counts them: a program that ended its last thread with ExitThread went on running for ever (every
 * large-address-aware program, builds up to 215) or ended late and with the exit code of our thread (measured, asynchronous RPC: code 0 after 8 s).
 *
 * kex_service_thread() starts such a thread and keeps its id in a table. When a thread of the program has left, seen in kexnt's
 * DLL_THREAD_DETACH - ExitThread, FreeLibraryAndExitThread and a thread function that returns all come through there - and a count says that it may
 * have been the last one, a short-lived thread waits until it is really gone (every DLL has had its DLL_THREAD_DETACH by then), asks
 * Toolhelp for the threads of the process, and when all that are left are in the table it ends the process with the exit code of
 * the thread that left last. Threads of Windows' own DLLs (Winsock, OLE, RPC) and kexnt's pools that run program callbacks are not in
 * the table: they keep a process alive as before.
 * All doubtful orders err towards "still alive": a thread enters the table after it exists and leaves it in its own DLL_THREAD_DETACH.
 * Cost per thread end: a look into the table and one DuplicateHandle; Toolhelp only when the count is down to our own threads. A program that
 * ends its last thread but one with TerminateThread is not noticed (no DLL_THREAD_DETACH) and stays, as before.
 * Test: kextest office2010net ("ExitThread"), probes/ndrasync.c.
 */
#include "kexnt_common.h"
#include <tlhelp32.h>

int kex_ct_enter(void); void kex_ct_leave(void);   /* threadterm_ext.c */
VOID KEXAPI kex_ExitProcess(UINT code);            /* crashlog_ext.c */

#define NSVC 160
static volatile DWORD g_svc[NSVC];          /* thread ids; 0 free */
static volatile BYTE g_busy[NSVC];          /* runs a routine of the program just now: counts as the program's */
static volatile BYTE g_seen[NSVC];          /* has had its DLL_THREAD_ATTACH */
static volatile LONG g_nsvc, g_nthr = 1;    /* threads in the table / threads seen by kexnt's DllMain (1: the one that loaded it) */
static volatile LONG g_reaping;
static HANDLE volatile g_last;              /* the program's thread that left last */
static volatile DWORD g_last_tick;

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
    if (!(h = CreateThread(NULL, stack, fn, arg, CREATE_SUSPENDED, &tid))) { kex_ct_leave(); return NULL; }
    for (i = 0; i < NSVC; i++) if (!InterlockedCompareExchange((LONG *)&g_svc[i], (LONG)tid, 0)) { g_busy[i] = g_seen[i] = 0; InterlockedIncrement((LONG *)&g_nsvc); break; }
    if (ptid) *ptid = tid;
    if (!(flags & CREATE_SUSPENDED)) ResumeThread(h);
    kex_ct_leave();
    return h;
}

/* threads of this process that are not ours; -1: not known */
static int program_threads(void)
{
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0); THREADENTRY32 t; DWORD me = GetCurrentProcessId(); int n = 0, own = 0, i;
    if (s == INVALID_HANDLE_VALUE) return -1;
    t.dwSize = sizeof(t);
    if (Thread32First(s, &t)) do if (t.th32OwnerProcessID == me) { own++; if ((i = slot_of(t.th32ThreadID)) < 0 || g_busy[i]) n++; } while (Thread32Next(s, &t));
    CloseHandle(s);
    return own ? n : -1;
}
static DWORD WINAPI reaper(LPVOID p)
{
    HANDLE h, last = NULL; DWORD code = 0, wait = 0;
    (void)p;
    for (;;) {
        if ((h = (HANDLE)InterlockedExchangePointer((PVOID *)&g_last, NULL)) != NULL) { if (last) CloseHandle(last); last = h; wait = 0; }
        if (last && WaitForSingleObject(last, 200) == WAIT_OBJECT_0 && !g_last && !program_threads() && !g_last) {
            if (!GetExitCodeThread(last, &code)) code = 0;
            kex_ExitProcess(code);
        }
        if (GetTickCount() - g_last_tick > 5000) {              /* somebody stays: the next thread that leaves looks again */
            InterlockedExchange((LONG *)&g_reaping, 0);
            if (!g_last || InterlockedExchange((LONG *)&g_reaping, 1)) break;
        }
        Sleep(wait); if (wait < 200) wait += 10;
    }
    if (last) CloseHandle(last);
    return 0;
}
static void look(void)
{
    HANDLE t;
    if (!g_nsvc || g_nthr > g_nsvc || InterlockedExchange((LONG *)&g_reaping, 1)) return;
    if ((t = kex_service_thread(0x10000, reaper, NULL, 0, NULL)) != NULL) CloseHandle(t); else g_reaping = 0;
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
    int i = slot_of(GetCurrentThreadId()); HANDLE h;
    InterlockedDecrement((LONG *)&g_nthr);
    if (i >= 0) { g_busy[i] = 0; InterlockedExchange((LONG *)&g_svc[i], 0); InterlockedDecrement((LONG *)&g_nsvc); return; }
    if (!g_nsvc) return;
    if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &h, 0, FALSE, DUPLICATE_SAME_ACCESS)) return;
    g_last_tick = GetTickCount();
    h = (HANDLE)InterlockedExchangePointer((PVOID *)&g_last, h);
    if (h) CloseHandle(h);
    look();
}
/* a service thread calls a routine of the program (TRUE before, FALSE after): the process stays while it runs */
void kex_svc_busy(BOOL on)
{
    int i = slot_of(GetCurrentThreadId());
    if (i < 0) return;
    g_busy[i] = (BYTE)on;
    if (!on && g_last) { g_last_tick = GetTickCount(); look(); }
}
