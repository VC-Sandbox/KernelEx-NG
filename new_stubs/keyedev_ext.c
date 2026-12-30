/*
 * keyedev_ext.c - NT keyed events and RTL_RESOURCE locks for modern programs (build 208), and OLEAUT32 SetOaNoCache.
 *
 * Mypal 78 (mozglue.dll and xul.dll) imports ntdll!NtWaitForKeyedEvent and NtReleaseKeyedEvent statically; Windows 98
 * has neither, so mozglue.dll did not load and mypal.exe failed with CreateProcess error 31 (KEXIMP in Mypal's
 * WINXP mode, on a real Windows 98 SE PC). Mypal uses them in its XP fallback for InitOnceExecuteOnce
 * (mozglue/misc/InitOnceExecOnceXP.h, Wine's algorithm): a waiter blocks with NtWaitForKeyedEvent(NULL, &key) until the
 * initialising thread calls NtReleaseKeyedEvent(NULL, &key) for it.
 *
 * Keyed event semantics (NT 5.1+): NtWaitForKeyedEvent(h, key) blocks until a release with the same key;
 * NtReleaseKeyedEvent(h, key) wakes one waiter with that key, and if there is none yet, blocks until one arrives
 * (a rendezvous: every release is consumed by exactly one wait). Vista+ accept a NULL handle for the process's
 * default keyed event. Here keyed events are per process: one queue per handle value (NULL and handles from
 * NtCreateKeyedEvent / NtOpenKeyedEvent), keys are compared as pointers. Waiting and releasing threads park on a
 * private auto-reset event. Not supported: sharing one keyed event between processes.
 */
#include "kexnt_common.h"

typedef struct KWAIT {
    struct KWAIT *next;
    HANDLE h;              /* keyed event handle (namespace) */
    PVOID key;
    BOOL releaser;         /* TRUE: a release waiting for its waiter; FALSE: a waiter */
    HANDLE ev;             /* signalled when matched */
    volatile LONG matched;
} KWAIT;

static CRITICAL_SECTION g_cs;
static volatile LONG g_init;
static KWAIT *g_head;

static void ke_init(void)
{
    if (g_init == 2) return;
    if (InterlockedCompareExchange(&g_init, 1, 0) == 0) { InitializeCriticalSection(&g_cs); InterlockedExchange(&g_init, 2); }
    else while (g_init != 2) Sleep(0);
}

/* NT timeout (100 ns; negative = relative, positive = absolute system time, NULL = infinite) -> ms */
static DWORD ke_ms(PLARGE_INTEGER t)
{
    LONGLONG v, now; FILETIME ft;
    if (!t) return INFINITE;
    v = t->QuadPart;
    if (v < 0) { v = -v; return (DWORD)((v + 9999) / 10000 > (LONGLONG)0xFFFFFFFE ? 0xFFFFFFFE : (v + 9999) / 10000); }
    GetSystemTimeAsFileTime(&ft);
    now = ((LONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    if (v <= now) return 0;
    v -= now;
    return (DWORD)((v + 9999) / 10000 > (LONGLONG)0xFFFFFFFE ? 0xFFFFFFFE : (v + 9999) / 10000);
}

#define ST_TIMEOUT        0x00000102L
#define ST_USER_APC       0x000000C0L
#define ST_NO_MEMORY      ((NTSTATUS)0xC0000017L)
#define ST_INVALID_PARAM  ((NTSTATUS)0xC000000DL)

static void unlink_node(KWAIT *n)
{
    KWAIT **pp;
    for (pp = &g_head; *pp; pp = &(*pp)->next) if (*pp == n) { *pp = n->next; return; }
}

/* one side of the rendezvous: match a waiting partner of the other kind, or queue and park */
static NTSTATUS rendezvous(HANDLE h, PVOID key, BOOL releaser, BOOLEAN alertable, PLARGE_INTEGER t)
{
    KWAIT me, **pp; DWORD w;
    ke_init();
    EnterCriticalSection(&g_cs);
    for (pp = &g_head; *pp; pp = &(*pp)->next) {
        KWAIT *p = *pp;
        if (p->h == h && p->key == key && p->releaser != releaser && !p->matched) {
            *pp = p->next;
            InterlockedExchange(&p->matched, 1);
            SetEvent(p->ev);
            LeaveCriticalSection(&g_cs);
            return 0;
        }
    }
    me.h = h; me.key = key; me.releaser = releaser; me.matched = 0;
    if (!(me.ev = CreateEventA(NULL, FALSE, FALSE, NULL))) { LeaveCriticalSection(&g_cs); return ST_NO_MEMORY; }
    me.next = NULL;
    for (pp = &g_head; *pp; pp = &(*pp)->next) ;              /* FIFO: append */
    *pp = &me;
    LeaveCriticalSection(&g_cs);

    w = WaitForSingleObjectEx(me.ev, ke_ms(t), alertable);
    if (w != WAIT_OBJECT_0) {
        EnterCriticalSection(&g_cs);
        if (me.matched) w = WAIT_OBJECT_0;                     /* matched just as the wait ended: it counts */
        else unlink_node(&me);
        LeaveCriticalSection(&g_cs);
    }
    CloseHandle(me.ev);
    if (w == WAIT_OBJECT_0) return 0;
    if (w == WAIT_IO_COMPLETION) return ST_USER_APC;
    if (w == WAIT_TIMEOUT) return ST_TIMEOUT;
    return ST_INVALID_PARAM;
}

NTSTATUS KEXAPI kex_NtWaitForKeyedEvent(HANDLE h, PVOID key, BOOLEAN alertable, PLARGE_INTEGER t)
{
    if ((ULONG_PTR)key & 1) return ST_INVALID_PARAM;            /* NT: keys must be even */
    return rendezvous(h, key, FALSE, alertable, t);
}
NTSTATUS KEXAPI kex_NtReleaseKeyedEvent(HANDLE h, PVOID key, BOOLEAN alertable, PLARGE_INTEGER t)
{
    if ((ULONG_PTR)key & 1) return ST_INVALID_PARAM;
    return rendezvous(h, key, TRUE, alertable, t);
}
/* a handle of its own so CloseHandle works; its value names the keyed event within this process */
NTSTATUS KEXAPI kex_NtCreateKeyedEvent(PHANDLE h, ACCESS_MASK acc, PVOID oa, ULONG flags)
{
    HANDLE r; (void)acc; (void)oa; (void)flags;
    if (!h) return ST_INVALID_PARAM;
    if (!(r = CreateEventA(NULL, TRUE, FALSE, NULL))) return ST_NO_MEMORY;
    *h = r;
    return 0;
}
NTSTATUS KEXAPI kex_NtOpenKeyedEvent(PHANDLE h, ACCESS_MASK acc, PVOID oa)
{
    /* XP programs open \KernelObjects\CritSecOutOfMemoryEvent: the process default (NULL) keyed event */
    (void)acc; (void)oa;
    if (!h) return ST_INVALID_PARAM;
    *h = NULL;
    return 0;
}

/* OLEAUT32 SetOaNoCache (ordinal 327 on NT): switches off the BSTR cache. Windows 98's OLEAUT32 has no such export;
 * Mypal 78's xul.dll imports it by ordinal. Nothing to switch off here: a no-op, as for a cache that is already off. */
VOID KEXAPI kex_SetOaNoCache(void) { }

/* ---- RTL_RESOURCE (build 208)
 * Mypal 78's mozilla::RWLock (xpcom/threads/RWLock.cpp, XP path) takes RtlInitializeResource, RtlDeleteResource,
 * RtlAcquireResourceExclusive/Shared and RtlReleaseResource from NTDLL with GetProcAddress and MOZ_RELEASE_ASSERTs on
 * them; Windows 98 has none, so Mypal stopped at start (int3 in xul.dll, Servo::FFILock). The caller owns the
 * structure, NT's 56-byte layout: a 24-byte critical section, then the counters and semaphores below. Exclusive is
 * recursive for its owner; a shared request by the exclusive owner counts as one more exclusive level (as on NT).
 * Writers are preferred: new readers wait while a writer waits. A woken thread checks the state again. */
typedef struct {
    CRITICAL_SECTION Lock;          /* 24 bytes on Windows 98 and NT */
    HANDLE SharedSemaphore;
    ULONG SharedWaiters;
    HANDLE ExclusiveSemaphore;
    ULONG ExclusiveWaiters;
    LONG NumberActive;              /* > 0: shared holders; < 0: exclusive recursion depth */
    HANDLE OwningThread;            /* thread id of the exclusive owner */
    ULONG TimeoutBoost;
    PVOID DebugInfo;
} K_RESOURCE;
typedef char k_resource_size_check[sizeof(K_RESOURCE) == 56 ? 1 : -1];

VOID KEXAPI kex_RtlInitializeResource(K_RESOURCE *r)
{
    if (!r) return;
    InitializeCriticalSection(&r->Lock);
    r->SharedSemaphore = CreateSemaphoreA(NULL, 0, 0x7FFFFFFF, NULL);
    r->ExclusiveSemaphore = CreateSemaphoreA(NULL, 0, 0x7FFFFFFF, NULL);
    r->SharedWaiters = r->ExclusiveWaiters = 0;
    r->NumberActive = 0; r->OwningThread = NULL; r->TimeoutBoost = 0; r->DebugInfo = NULL;
}
VOID KEXAPI kex_RtlDeleteResource(K_RESOURCE *r)
{
    if (!r) return;
    DeleteCriticalSection(&r->Lock);
    if (r->SharedSemaphore) CloseHandle(r->SharedSemaphore);
    if (r->ExclusiveSemaphore) CloseHandle(r->ExclusiveSemaphore);
    r->SharedSemaphore = r->ExclusiveSemaphore = NULL;
    r->NumberActive = 0; r->OwningThread = NULL;
}
static HANDLE me_id(void) { return (HANDLE)(ULONG_PTR)GetCurrentThreadId(); }
BOOLEAN KEXAPI kex_RtlAcquireResourceExclusive(K_RESOURCE *r, BOOLEAN wait)
{
    for (;;) {
        EnterCriticalSection(&r->Lock);
        if (r->NumberActive == 0) { r->NumberActive = -1; r->OwningThread = me_id(); LeaveCriticalSection(&r->Lock); return TRUE; }
        if (r->NumberActive < 0 && r->OwningThread == me_id()) { r->NumberActive--; LeaveCriticalSection(&r->Lock); return TRUE; }
        if (!wait) { LeaveCriticalSection(&r->Lock); return FALSE; }
        r->ExclusiveWaiters++;
        LeaveCriticalSection(&r->Lock);
        WaitForSingleObject(r->ExclusiveSemaphore, INFINITE);
    }
}
BOOLEAN KEXAPI kex_RtlAcquireResourceShared(K_RESOURCE *r, BOOLEAN wait)
{
    for (;;) {
        EnterCriticalSection(&r->Lock);
        if (r->NumberActive < 0 && r->OwningThread == me_id()) { r->NumberActive--; LeaveCriticalSection(&r->Lock); return TRUE; }
        if (r->NumberActive >= 0 && r->ExclusiveWaiters == 0) { r->NumberActive++; LeaveCriticalSection(&r->Lock); return TRUE; }
        if (!wait) { LeaveCriticalSection(&r->Lock); return FALSE; }
        r->SharedWaiters++;
        LeaveCriticalSection(&r->Lock);
        WaitForSingleObject(r->SharedSemaphore, INFINITE);
    }
}
/* lock held: wake whoever may run now */
static void res_wake(K_RESOURCE *r)
{
    if (r->NumberActive != 0) return;
    if (r->ExclusiveWaiters) { r->ExclusiveWaiters--; ReleaseSemaphore(r->ExclusiveSemaphore, 1, NULL); }
    else if (r->SharedWaiters) { LONG n = (LONG)r->SharedWaiters; r->SharedWaiters = 0; ReleaseSemaphore(r->SharedSemaphore, n, NULL); }
}
VOID KEXAPI kex_RtlReleaseResource(K_RESOURCE *r)
{
    EnterCriticalSection(&r->Lock);
    if (r->NumberActive > 0) r->NumberActive--;
    else if (r->NumberActive < 0) { if (++r->NumberActive == 0) r->OwningThread = NULL; }
    res_wake(r);
    LeaveCriticalSection(&r->Lock);
}
VOID KEXAPI kex_RtlConvertSharedToExclusive(K_RESOURCE *r)
{
    EnterCriticalSection(&r->Lock);
    if (r->NumberActive == 1) { r->NumberActive = -1; r->OwningThread = me_id(); LeaveCriticalSection(&r->Lock); return; }
    if (r->NumberActive > 0) r->NumberActive--;              /* give up the shared hold, then queue as a writer */
    res_wake(r);
    LeaveCriticalSection(&r->Lock);
    kex_RtlAcquireResourceExclusive(r, TRUE);
}
VOID KEXAPI kex_RtlConvertExclusiveToShared(K_RESOURCE *r)
{
    EnterCriticalSection(&r->Lock);
    if (r->NumberActive == -1) {
        r->NumberActive = 1; r->OwningThread = NULL;
        if (r->SharedWaiters && !r->ExclusiveWaiters) {         /* waiting readers may join now; they count themselves */
            LONG n = (LONG)r->SharedWaiters; r->SharedWaiters = 0; ReleaseSemaphore(r->SharedSemaphore, n, NULL);
        }
    }
    LeaveCriticalSection(&r->Lock);
}
