/*
 * cpu_ext.c - KernelEx-NG build 153: run on every CPU Windows 98 SE runs on (486DX and later).
 *
 * Everything we ship is compiled with -march=i486 (check_cpu486.py fails the build on CMOV, FCOMI, long NOP, CPUID,
 * RDTSC, CMPXCHG8B, MMX/SSE outside the functions named *cpu486_guarded*). The newer instructions are used only here,
 * after a run-time check:
 *   CPUID      only when the EFLAGS ID bit (21) can be toggled (no CPUID on 486s before the late models, Cyrix 486/5x86
 *              with CPUID disabled)
 *   RDTSC      only when CPUID.1:EDX.TSC (bit 4); otherwise kex_rdtsc() returns the QueryPerformanceCounter count
 *   CMPXCHG8B  only when CPUID.1:EDX.CX8 (bit 8); otherwise
 *              - kex_cas64 (kexnt's own 64-bit words, SList headers, InterlockedCompareExchange64): one process-wide
 *                spin lock (Windows 98 runs one CPU; the word is atomic for every caller that goes through kex_cas64)
 *              - kex_patch8 (8-byte code patches): "jmp $" (EB FE) is put over the first 2 bytes with one locked
 *                16-bit cmpxchg, bytes 2..7 are written, then the first 2 bytes - a thread reaching the site meanwhile
 *                waits in the 2-byte loop until the patch is complete (single CPU: it cannot see a half-written
 *                jump). Same guarantee as cmpxchg8b for threads suspended inside the old 8 bytes (none in practice:
 *                the patched sites are function entries / our own thunks).
 * Windows 98's own requirement is a 486DX (with FPU), so x87 code needs no guard.
 */
#include "kexnt_common.h"

/* Can the EFLAGS ID bit be changed? Then CPUID exists. */
int kex_cpu_has_cpuid(void)
{
    DWORD a, b;
    __asm__ __volatile__("pushfl; pushfl; popl %0; movl %0,%1; xorl $0x200000,%0;"
                         "pushl %0; popfl; pushfl; popl %0; popfl"
                         : "=&r"(a), "=&r"(b) :: "cc");
    return ((a ^ b) & 0x200000) != 0;
}

/* Only called after kex_cpu_has_cpuid() */
__attribute__((noinline)) void kex_cpu486_guarded_cpuid(DWORD leaf, DWORD sub, DWORD r[4])
{
    __asm__ __volatile__("cpuid" : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3]) : "a"(leaf), "c"(sub));
}

/* Only called when CPUID.1:EDX.TSC is set */
__attribute__((noinline)) unsigned long long kex_cpu486_guarded_rdtsc(void)
{
    DWORD lo, hi;
    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    return ((unsigned long long)hi << 32) | lo;
}

/* Only called when CPUID.1:EDX.CX8 is set. Returns the old value (like InterlockedCompareExchange64). */
__attribute__((noinline)) LONGLONG kex_cpu486_guarded_cmpxchg8b(volatile LONGLONG *p, LONGLONG xchg, LONGLONG cmp)
{
    __asm__ __volatile__("lock; cmpxchg8b %1"
                         : "+A"(cmp), "+m"(*p)
                         : "b"((DWORD)xchg), "c"((DWORD)((unsigned long long)xchg >> 32))
                         : "cc", "memory");
    return cmp;
}

static volatile DWORD g_cpu_feat;
volatile LONG g_kex_cpu_p6;              /* 1: CMOV + CX8 + TSC (P6 and later), -1: older CPU, 0: not asked yet */        /* CPUID.1:EDX | KEX_CPU_KNOWN */
#define KEX_CPU_KNOWN 0x80000000UL       /* bit 31 of CPUID.1:EDX is PBE (P4+); we never test it */

DWORD kex_cpu_features(void)
{
    DWORD f = g_cpu_feat;
    if (!(f & KEX_CPU_KNOWN)) {
        DWORD r[4] = { 0, 0, 0, 0 };
        if (kex_cpu_has_cpuid()) {
            kex_cpu486_guarded_cpuid(0, 0, r);
            if (r[0] >= 1) kex_cpu486_guarded_cpuid(1, 0, r); else r[3] = 0;
        }
        f = (r[3] & ~KEX_CPU_KNOWN) | KEX_CPU_KNOWN;
        g_cpu_feat = f;
        g_kex_cpu_p6 = (f & (KEX_CPU_TSC | KEX_CPU_CX8 | (1UL << 15))) == (KEX_CPU_TSC | KEX_CPU_CX8 | (1UL << 15)) ? 1 : -1;                  /* same result in every thread: no lock needed */
    }
    return f & ~KEX_CPU_KNOWN;
}

int kex_cpuid(DWORD leaf, DWORD sub, DWORD r[4])
{
    if (!kex_cpu_has_cpuid()) { r[0] = r[1] = r[2] = r[3] = 0; return 0; }
    kex_cpu486_guarded_cpuid(leaf, sub, r);
    return 1;
}

unsigned long long kex_rdtsc(void)
{
    LARGE_INTEGER q;
    if (kex_cpu_features() & KEX_CPU_TSC) return kex_cpu486_guarded_rdtsc();
    if (QueryPerformanceCounter(&q)) return (unsigned long long)q.QuadPart;
    return GetTickCount();
}

static volatile LONG g_cas_lock;

LONGLONG kex_cas64(volatile LONGLONG *p, LONGLONG xchg, LONGLONG cmp)
{
    LONGLONG old;
    if (kex_cpu_features() & KEX_CPU_CX8) return kex_cpu486_guarded_cmpxchg8b(p, xchg, cmp);
    kex_spin_acquire(&g_cas_lock);
    old = *p;
    if (old == cmp) *p = xchg;
    __asm__ __volatile__("" ::: "memory");
    InterlockedExchange((LONG *)&g_cas_lock, 0);
    return old;
}

int kex_patch8(void *site, ULONGLONG oldv, ULONGLONG newv)
{
    volatile BYTE *p = (volatile BYTE *)site;
    const BYTE *o = (const BYTE *)&oldv, *n = (const BYTE *)&newv;
    int i;
    if (kex_cpu_features() & KEX_CPU_CX8)
        return kex_cpu486_guarded_cmpxchg8b((volatile LONGLONG *)site, (LONGLONG)newv, (LONGLONG)oldv) == (LONGLONG)oldv;
    if (!__sync_bool_compare_and_swap((volatile WORD *)site, *(const WORD *)o, (WORD)0xFEEB)) return 0;   /* jmp $ */
    for (i = 2; i < 8; i++)
        if (p[i] != o[i]) { __sync_lock_test_and_set((volatile WORD *)site, *(const WORD *)o); return 0; }
    for (i = 2; i < 8; i++) p[i] = n[i];
    __asm__ __volatile__("" ::: "memory");
    __sync_lock_test_and_set((volatile WORD *)site, *(const WORD *)n);   /* one xchg: the jump appears whole */
    return 1;
}
