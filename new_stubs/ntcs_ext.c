/*
 * ntcs_ext.c - critical sections with the NT layout for .NET programs (build 132).
 *
 * The .NET 4 runtime does not only call EnterCriticalSection: before trying a lock it reads the structure itself.
 * clr.dll CrstBase::Enter (symbols: public clr.pdb, OMAP-mapped):
 *     cmp dword [ebx+4], -1      ; RTL_CRITICAL_SECTION.LockCount - NT: -1 = free
 *     jne spin                   ; held -> spin with pause, __SwitchToThread(0,0), 10 rounds, then block
 *     call UnsafeEETryEnterCriticalSection   (TryEnterCriticalSection)
 * A Windows 98 critical section keeps a pointer to its kernel object at offset 4 - never -1 - so every lock
 * acquisition in the runtime spun its whole budget before blocking: .NET programs ran, but took minutes to start
 * (measured: MIN.EXE about 2 minutes; KEXHANG thread dumps: main thread always in CrstBase::Enter ->
 * __SwitchToThread, the other runtime threads idle).
 *
 * In a .NET process (gate_ext.c) InitializeCriticalSection(*) here builds an NT-layout critical section with the
 * documented Windows XP algorithm: DebugInfo, LockCount (-1 free; +1 per owner/waiter), RecursionCount,
 * OwningThread, LockSemaphore (auto-reset event, created at the first contention - build 148), SpinCount. Leave hands the lock to one
 * waiter (SetEvent) as XP does. Such sections carry a marker in DebugInfo; Enter/TryEnter/Leave/Delete use the NT
 * path only for sections with that marker, and pass every other one (Windows 98 layout: made by a system DLL or
 * outside a .NET process) to the previous implementation unchanged. Other programs never get the NT layout.
 */
#include "kexnt_common.h"

FARPROC kex_prev_impl(const char *dll, const char *name);   /* gdiguard_ext.c */
int kex_gate_is_clr(void);                                    /* gate_ext.c */

typedef struct {
    PVOID DebugInfo; volatile LONG LockCount; LONG RecursionCount; DWORD OwningThread; HANDLE LockSemaphore; ULONG_PTR SpinCount;
} NTCS;
static BYTE g_ntcs_marker[32];                                /* DebugInfo of every NT-layout section */
#define IS_NT(c) ((c) && ((NTCS *)(c))->DebugInfo == (PVOID)g_ntcs_marker)

typedef void (WINAPI *T_CS)(LPCRITICAL_SECTION);
typedef BOOL (WINAPI *T_TCS)(LPCRITICAL_SECTION);
/* build 149: the previous implementation is looked up ONCE per function. Until now every Enter/Leave of an ordinary
 * (Windows 98 layout) section in any modern process searched KernelEx's API tables by name (kex_prev_impl: string
 * compares over kexbasen/kexbases) - since build 132. Mypal: KEXPROF showed KERNEL32 heap/lstrcmpA + KERNELEX.DLL
 * + kex_prev_impl as the hot code; a page building 3000 text rows took 3 s, canvas text 2.2 s. */
static T_CS g_prev_cs[4];      /* Initialize, Enter, Leave, Delete */
static void prev_void(int i, const char *name, LPCRITICAL_SECTION cs)
{
    T_CS f = g_prev_cs[i];
    if (!f) { f = (T_CS)(void *)kex_prev_impl("KERNEL32.DLL", name); if (!f) return; g_prev_cs[i] = f; }
    f(cs);
}

/* build 140: the NT layout only for sections the .NET runtime itself makes. Other code in a .NET process can be built
 * for Windows 9x and read its sections the Windows 98 way: SoftGPU's Direct3D driver (MESA3D.DLL, loaded into WPF
 * programs through d3d9.dll) takes the pointer at offset 4 - NT's LockCount, -1 - and crashed reading 0000000F (probes
 * dotnet/d3dnet.cs and d3dp.c: Direct3DCreate9 works in a Windows 98 program and crashed in a .NET one). The caller's
 * module decides, once per module. */
static const char *const g_nt_mods[] = { "MSCORWKS.DLL", "MSCORSVR.DLL", "MSCORJIT.DLL", "CLR.DLL", "CLRJIT.DLL", "MSCOREE.DLL", NULL };
static struct { ULONG_PTR base; BYTE nt; } g_modc[64];
static volatile LONG g_nmodc;
static BOOL nt_caller(const void *ret)
{
    MEMORY_BASIC_INFORMATION m; char path[MAX_PATH], *b, *p; int i, k; BOOL nt = FALSE; LONG n = g_nmodc;
    if (!ret || !VirtualQuery(ret, &m, sizeof(m)) || !m.AllocationBase) return FALSE;
    for (i = 0; i < n && i < 64; i++) if (g_modc[i].base == (ULONG_PTR)m.AllocationBase) return g_modc[i].nt;
    if (GetModuleFileNameA((HMODULE)m.AllocationBase, path, sizeof(path))) {
        for (b = p = path; *p; p++) if (*p == '\\' || *p == '/') b = p + 1;
        for (k = 0; g_nt_mods[k] && !nt; k++) if (!lstrcmpiA(b, g_nt_mods[k])) nt = TRUE;
    }
    i = InterlockedIncrement((LONG *)&g_nmodc) - 1;
    if (i < 64) { g_modc[i].nt = (BYTE)nt; g_modc[i].base = (ULONG_PTR)m.AllocationBase; }
    return nt;
}
void kex_cs_init(LPCRITICAL_SECTION cs, const void *caller)
{
    NTCS *c = (NTCS *)cs;
    if (!kex_gate_is_clr() || !nt_caller(caller)) { prev_void(0, "InitializeCriticalSection", cs); return; }
    c->LockCount = -1; c->RecursionCount = 0; c->OwningThread = 0; c->SpinCount = 0;
    c->LockSemaphore = NULL;                                  /* build 148: made at the first contention (lock_event) */
    c->DebugInfo = (PVOID)g_ntcs_marker;
}
/* build 148: the wait event of an NT-layout section is created at the first contention, as Windows XP does - not at
 * initialization. Since build 146 the native .NET hosts (ngen, mscorsvw) get NT-layout sections too, and the runtime
 * creates them by the hundred thousand while compiling large assemblies: one event each exhausted a Windows 98 ring-0
 * object table - the VM froze in VMM's slot scan (C0034B8E: repne scasd over 0FEh pages of 200h slots, rescanning from
 * its hint forever once every page is full; 9 freezes during the .NET 4.8 setup's ngen step, also on build 146). */
static HANDLE lock_event(NTCS *c)
{
    HANDLE h = c->LockSemaphore;
    while (!h) {
        HANDLE n = CreateEventA(NULL, FALSE, FALSE, NULL);
        if (n) {
            if (InterlockedCompareExchange((LONG volatile *)&c->LockSemaphore, (LONG)(ULONG_PTR)n, 0) != 0) CloseHandle(n);
        } else Sleep(1);                                      /* no event to be had right now: try again */
        h = c->LockSemaphore;
    }
    return h;
}
VOID KEXAPI kex_InitializeCriticalSection(LPCRITICAL_SECTION cs) { kex_cs_init(cs, __builtin_return_address(0)); }

/* build 179: a critical section that was never initialized but holds NT's static initializer - DebugInfo -1 (or 0),
 * LockCount -1, RecursionCount, OwningThread and LockSemaphore 0 - is a free lock on NT (its event is made on first
 * contention). KernelEx's EnterCriticalSection checks for Windows 98's type byte (4) and raises an access violation
 * for anything else (KEXBASES+1c70). Measured: Basilisk on x.com, "invalid page fault in module KEXBASES.DLL at
 * 0167:bfa41cbe" - XUL.DLL+16684e0 enters a static section in xul's data (file bytes FF FF FF FF FF FF FF FF 00..) and
 * then checks a one-time-init flag. Such a section is made a Windows 98 one on its first use, once, under a lock. */
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
static volatile LONG g_adopt_lk;
static BOOL nt_static(const DWORD *d) { return (d[0] == 0xFFFFFFFFUL || d[0] == 0) && d[1] == 0xFFFFFFFFUL && !d[2] && !d[3] && !d[4]; }
static void adopt_static(LPCRITICAL_SECTION cs)
{
    const DWORD *d = (const DWORD *)cs;
    if (!cs || *(const BYTE *)cs == 4 || IsBadReadPtr(cs, 24) || !nt_static(d)) return;
    kex_spin_acquire(&g_adopt_lk);
    if (*(volatile BYTE *)cs != 4 && nt_static(d)) {
        static LONG n;
        prev_void(0, "InitializeCriticalSection", cs);
        if (InterlockedIncrement(&n) <= 10) kex_crashnote("critical section with NT's static initializer made a Windows 98 one at its first use (address, caller, -, -)",
                                                          (DWORD)(ULONG_PTR)cs, (DWORD)(ULONG_PTR)__builtin_return_address(0), 0, 0);
    }
    InterlockedExchange(&g_adopt_lk, 0);
}

VOID KEXAPI kex_EnterCriticalSection(LPCRITICAL_SECTION cs)
{
    NTCS *c = (NTCS *)cs; DWORD tid;
    if (!IS_NT(c)) { adopt_static(cs); prev_void(1, "EnterCriticalSection", cs); return; }
    tid = GetCurrentThreadId();
    if (InterlockedIncrement(&c->LockCount) == 0) { c->OwningThread = tid; c->RecursionCount = 1; return; }
    if (c->OwningThread == tid) { c->RecursionCount++; return; }
    WaitForSingleObject(lock_event(c), INFINITE);             /* Leave handed the lock to us */
    c->OwningThread = tid; c->RecursionCount = 1;
}

BOOL KEXAPI kex_TryEnterCriticalSection(LPCRITICAL_SECTION cs)
{
    NTCS *c = (NTCS *)cs; DWORD tid;
    if (!IS_NT(c)) { static T_TCS f; adopt_static(cs); if (!f) f = (T_TCS)(void *)kex_prev_impl("KERNEL32.DLL", "TryEnterCriticalSection"); return f ? f(cs) : FALSE; }
    tid = GetCurrentThreadId();
    if (InterlockedCompareExchange(&c->LockCount, 0, -1) == -1) { c->OwningThread = tid; c->RecursionCount = 1; return TRUE; }
    if (c->OwningThread == tid) { InterlockedIncrement(&c->LockCount); c->RecursionCount++; return TRUE; }
    return FALSE;
}

VOID KEXAPI kex_LeaveCriticalSection(LPCRITICAL_SECTION cs)
{
    NTCS *c = (NTCS *)cs;
    if (!IS_NT(c)) { prev_void(2, "LeaveCriticalSection", cs); return; }
    if (--c->RecursionCount > 0) { InterlockedDecrement(&c->LockCount); return; }
    c->OwningThread = 0;
    if (InterlockedDecrement(&c->LockCount) >= 0) SetEvent(lock_event(c));   /* a waiter: hand over (auto-reset event: set before
                                                                                the waiter waits = it passes at once) */
}

VOID KEXAPI kex_DeleteCriticalSection(LPCRITICAL_SECTION cs)
{
    NTCS *c = (NTCS *)cs;
    if (!IS_NT(c)) { prev_void(3, "DeleteCriticalSection", cs); return; }
    if (c->LockSemaphore) CloseHandle(c->LockSemaphore);
    c->LockSemaphore = NULL; c->DebugInfo = NULL; c->LockCount = -1;
}
