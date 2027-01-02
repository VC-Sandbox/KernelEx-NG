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
/* NT's fixed value for "this process" is -1, Windows 98's is 7FFFFFFFh. Programs that write -1 themselves instead of calling
 * GetCurrentProcess() (Go's runtime: DuplicateHandle, error 6): put at the top of functions that take a process. */
#define KEX_SELF(h) do { if ((h) == (HANDLE)(LONG_PTR)-1) (h) = GetCurrentProcess(); } while (0)
#define KEX_EXPORT __declspec(dllexport)

/* cpu_ext.c (build 153): 486-safe use of CPUID / RDTSC / CMPXCHG8B (Windows 98 SE runs on a 486DX). */
#define KEX_CPU_TSC  (1UL << 4)
#define KEX_CPU_CX8  (1UL << 8)
int kex_cpu_has_cpuid(void);                          /* EFLAGS ID bit */
DWORD kex_cpu_features(void);                         /* CPUID.1:EDX, 0 without CPUID */
int kex_cpuid(DWORD leaf, DWORD sub, DWORD r[4]);     /* 0 (and r zeroed) without CPUID */
unsigned long long kex_rdtsc(void);                   /* TSC, or the QueryPerformanceCounter count without one */
LONGLONG kex_cas64(volatile LONGLONG *p, LONGLONG xchg, LONGLONG cmp);   /* returns the old value */
int kex_patch8(void *site, ULONGLONG oldv, ULONGLONG newv);            /* 8-byte code patch; 0 = bytes changed */
#define kex_cas64_bool(p, o, n) (kex_cas64((volatile LONGLONG *)(p), (LONGLONG)(n), (LONGLONG)(o)) == (LONGLONG)(o))
#define kex_read64(p) ((ULONGLONG)kex_cas64((volatile LONGLONG *)(p), 0, 0))     /* atomic 64-bit read */
/* Hot paths keep build 152's i686 code on CPUs that have CMOV + CMPXCHG8B + RDTSC (every P6 and later): the body is an
 * always-inline function taking a constant 'p6'; KEX_P6_CLONE compiles it once with target("arch=i686") (name contains
 * cpu486_guarded - check_cpu486.py allows it) and once for the 486; g_kex_cpu_p6 (set from CPUID in kex_cpu_features,
 * called at DLL attach) picks one. The 486 clone is always correct (it initialises g_kex_cpu_p6 on first use). */
extern volatile LONG g_kex_cpu_p6;
#define KEX_BODY static __inline __attribute__((always_inline))
#define KEX_CAS64_F(p6, p, x, c) ((p6) ? (LONGLONG)__sync_val_compare_and_swap((volatile LONGLONG *)(p), (LONGLONG)(c), (LONGLONG)(x)) \
                                       : kex_cas64((volatile LONGLONG *)(p), (LONGLONG)(x), (LONGLONG)(c)))
#define KEX_CAS64B_F(p6, p, o, n) (KEX_CAS64_F(p6, p, n, o) == (LONGLONG)(o))
#define KEX_RDTSC_F(p6) ((p6) ? __builtin_ia32_rdtsc() : kex_rdtsc())
/* KEX_P6_CLONE(ret, name, (params), , arg1, arg2...): ret name##_cpu486_guarded_p6(params) + ret name##_i486(params),
 * both calling name##_body(p6, arg1, arg2...) */
#define KEX_P6_CLONE(ret, name, params, ...) \
    static __attribute__((noinline, target("arch=i686"))) ret name##_cpu486_guarded_p6 params { return name##_body(1 __VA_ARGS__); } \
    static __attribute__((noinline)) ret name##_i486 params { return name##_body(0 __VA_ARGS__); }
#define KEX_P6_CALL(name, args) (g_kex_cpu_p6 > 0 ? name##_cpu486_guarded_p6 args : name##_i486 args)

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
