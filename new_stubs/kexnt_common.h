/* kexnt_common.h - shared definitions for KernelEx-NG Phase 1 stubs (MinGW i686, Win98 SE target). */
#ifndef KEXNT_COMMON_H
#define KEXNT_COMMON_H
#define WIN32_LEAN_AND_MEAN
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00   /* we export NT10 prototypes; we never call them on the host */

#endif
#include <windows.h>

typedef LONG NTSTATUS;
#define STATUS_SUCCESS               ((NTSTATUS)0x00000000L)
#define STATUS_NOT_IMPLEMENTED       ((NTSTATUS)0xC0000002L)
#define STATUS_INVALID_INFO_CLASS    ((NTSTATUS)0xC0000003L)
#define STATUS_INFO_LENGTH_MISMATCH  ((NTSTATUS)0xC0000004L)
#define STATUS_ACCESS_VIOLATION_K    ((NTSTATUS)0xC0000005L)
#define STATUS_INVALID_HANDLE_K      ((NTSTATUS)0xC0000008L)
#undef  STATUS_INVALID_PARAMETER   /* winnt.h defines it as DWORD; we want signed NTSTATUS */
#define STATUS_INVALID_PARAMETER     ((NTSTATUS)0xC000000DL)
#define STATUS_NO_MEMORY_K           ((NTSTATUS)0xC0000017L)
#define STATUS_BUFFER_TOO_SMALL      ((NTSTATUS)0xC0000023L)
#define STATUS_NOT_SUPPORTED         ((NTSTATUS)0xC00000BBL)
#define NT_SUCCESS(s) ((NTSTATUS)(s) >= 0)

#define KEXAPI WINAPI
#define KEX_EXPORT __declspec(dllexport)

/* Running on the Win9x kernel? NOT GetVersion(): KernelEx version profiles (kexver) make it report NT,
 * which silently disabled every 9x code path in Windows-10-profile processes (GetThreadId returned 0).
 * Win9x maps KERNEL32 in the shared arena (0xBFF70000 on 98 SE); NT never loads it at or above 2 GB. */
static __inline BOOL kex_is_win9x(void) { return (ULONG_PTR)GetModuleHandleA("KERNEL32.DLL") >= 0x80000000UL; }

/* Resolve an export from the REAL system DLL (bypassing our own overrides). The DLL stays loaded from then on: nearly every
 * caller keeps the address (sysdll_ext.c, build 217). */
FARPROC kex_sysproc(const char *dll, const char *name);

/* Spin lock acquire for Win9x (2026-11-10 build 21). Win98 runs one CPU, and Sleep(0) only yields to threads of
 * the same or higher priority: a high-priority thread spinning with Sleep(0) on a lock held by a preempted
 * lower-priority thread never lets it run (priority inversion -> the process crawls or hangs). After a few
 * Sleep(0) rounds (200), Sleep(1) lets every ready thread run. */
/* ntproc_ext.c: the machine-wide mutexes (KXNP_LOCK, KXTOKEN_LOCK, ...) are only ever taken with this, see NtSuspendProcess */
DWORD kex_xlock(HANDLE m, DWORD ms); void kex_xunlock(HANDLE m);
void kex_mc_enter(void); void kex_mc_leave(void);      /* no suspension or termination of this thread in between */
void kex_cs_in(CRITICAL_SECTION *c); void kex_cs_out(CRITICAL_SECTION *c);   /* a critical section taken inside one of them */
int kex_locks_abandon(void);                           /* after a fault nobody handled: gives back all of this thread's */
/* build 216: the lock's value is its holder: the thread database's address (the same in every process), 0 = free. A process may be
 * ended while one of its threads holds such a lock and another, protected by kex_mc_enter because it holds a machine-wide lock of
 * kexnt, waits for it: that one took the machine-wide lock with it into an endless wait (pipekill.c). So a long wait looks at the
 * holder and takes the lock over when that thread is being ended or gone (kex_spin_slow, ntproc_ext.c). */
static __inline LONG kex_spin_me(void) { DWORD t; __asm__ volatile("movl %%fs:0x18, %0" : "=r"(t)); return (LONG)(t - 8); }
BOOL kex_spin_slow(volatile LONG *l, DWORD ms);            /* ms INFINITE: always TRUE */
static __inline void kex_spin_acquire(volatile LONG *l)
{
    if (InterlockedCompareExchange((LONG *)l, kex_spin_me(), 0)) kex_spin_slow(l, INFINITE);
}
static __inline BOOL kex_spin_try(volatile LONG *l, DWORD ms)
{
    return !InterlockedCompareExchange((LONG *)l, kex_spin_me(), 0) || kex_spin_slow(l, ms);
}
/* svcthread_ext.c: a thread of kexnt's own work, which does not keep the program alive */
HANDLE kex_service_thread(SIZE_T stack, LPTHREAD_START_ROUTINE fn, LPVOID arg, DWORD flags, DWORD *tid);
/* time_ext.c: Windows 98's own time functions call DOS under KERNEL32's lock and can hang a shutdown; kexnt itself uses its clock too */
VOID KEXAPI kex_GetSystemTimeAsFileTime(LPFILETIME f);
VOID KEXAPI kex_GetSystemTime(LPSYSTEMTIME s);
VOID KEXAPI kex_GetLocalTime(LPSYSTEMTIME s);
#ifndef KEX_TIME_EXT
#define GetSystemTimeAsFileTime kex_GetSystemTimeAsFileTime
#define GetSystemTime kex_GetSystemTime
#define GetLocalTime kex_GetLocalTime
#endif
#endif
