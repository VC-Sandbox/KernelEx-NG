/*
 * bigheap_ext.c - very large blocks from the process heap (build 144).
 *
 * The .NET Framework 4.8 offline installer's self-extractor (boxstub.exe, built with the Universal CRT, whose malloc uses
 * GetProcessHeap()) decodes an LZMA stream with a 2^29-byte dictionary and stopped with "Failed to extract all files out
 * of box container #0" (dd_NDP48_decompression_log.txt). Probe bigalloc.c (an NT 5.1 program, Windows 98 SE + KernelEx):
 * HeapAlloc(GetProcessHeap()) and LocalAlloc fail with ERROR_NOT_ENOUGH_MEMORY for 256, 384 and 512 MB while 64 MB
 * works, and a heap from HeapCreate(0, 0, 0) gives 512 MB, as does VirtualAlloc. (.NET 4.0's extractor, built with the
 * VS2010 CRT, used a dictionary of 2^26 and its own CRT heap.)
 *
 * For programs kexnt runs as modern: HeapAlloc / HeapReAlloc go to the previous implementation first; only when it refuses
 * a block of BIG_MIN or more on the PROCESS heap is the block taken from VirtualAlloc (a heap from Windows 98's own
 * HeapCreate has the same limit - measured; the probe's 512 MB from HeapCreate was KernelEx's jemalloc heap), and
 * remembered in a small table. HeapFree / HeapSize / HeapReAlloc on the process heap look a pointer up in that table first (only when the
 * table is not empty). Nothing changes for any other heap or size.
 */
#include "kexnt_common.h"

#define BIG_MIN  (128UL << 20)
#define BIG_N    64
typedef struct { void *p; SIZE_T n; } BIGBLK;   /* a block of its own: VirtualAlloc, n bytes asked for */
static BIGBLK g_big[BIG_N];
static volatile LONG g_nbig, g_biglk;

/* A program's heap calls go on to the previous implementation: KernelEx's kexbasen serves heaps made by HeapCreate from
 * its own allocator (jemalloc handles, kexbasen allocator.c) and passes the process heap to Windows. Calling Windows'
 * HeapAlloc directly broke every program's C runtime heap (R6027 at start-up). The private big-block heaps below are
 * Windows' own (kexnt's imports), so they are used with kexnt's imports too. */
typedef LPVOID (WINAPI *T_HA)(HANDLE, DWORD, SIZE_T);
typedef LPVOID (WINAPI *T_HRA)(HANDLE, DWORD, LPVOID, SIZE_T);
typedef BOOL (WINAPI *T_HF)(HANDLE, DWORD, LPVOID);
typedef SIZE_T (WINAPI *T_HS)(HANDLE, DWORD, LPCVOID);
FARPROC kex_prev_impl(const char *dll, const char *name);   /* gdiguard_ext.c */
static T_HA p_alloc; static T_HRA p_realloc; static T_HF p_free; static T_HS p_size;
static void natives(void)
{
    if (p_size) return;
    p_alloc = (T_HA)(void *)kex_prev_impl("KERNEL32.DLL", "HeapAlloc");
    p_realloc = (T_HRA)(void *)kex_prev_impl("KERNEL32.DLL", "HeapReAlloc");
    p_free = (T_HF)(void *)kex_prev_impl("KERNEL32.DLL", "HeapFree");
    p_size = (T_HS)(void *)kex_prev_impl("KERNEL32.DLL", "HeapSize");
    if (!p_alloc) p_alloc = HeapAlloc;
    if (!p_realloc) p_realloc = HeapReAlloc;
    if (!p_free) p_free = HeapFree;
    if (!p_size) p_size = HeapSize;
}

/* index of p in the table, -1 if not one of ours (caller holds no lock; entries are only added/removed under g_biglk) */
static int big_find(LPCVOID p)
{
    int i;
    if (!g_nbig || !p) return -1;
    kex_spin_acquire(&g_biglk);
    for (i = 0; i < BIG_N; i++) if (g_big[i].p == p) break;
    InterlockedExchange((LONG *)&g_biglk, 0);
    return i < BIG_N ? i : -1;
}

static LPVOID big_alloc(DWORD flags, SIZE_T n)
{
    LPVOID p; int i;
    void kex_trace(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
    (void)flags;   /* VirtualAlloc memory is zero-filled: HEAP_ZERO_MEMORY holds */
    p = VirtualAlloc(NULL, n, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) return NULL;
    kex_spin_acquire(&g_biglk);
    for (i = 0; i < BIG_N && g_big[i].p; i++) ;
    if (i < BIG_N) { g_big[i].p = p; g_big[i].n = n; InterlockedIncrement(&g_nbig); }
    InterlockedExchange((LONG *)&g_biglk, 0);
    if (i == BIG_N) { VirtualFree(p, 0, MEM_RELEASE); return NULL; }
    kex_trace("bigheap: process-heap block from VirtualAlloc (bytes)", (DWORD)n, 0, 0, 0);
    return p;
}

static void big_take(int i)   /* removes entry i and releases its memory */
{
    LPVOID p;
    kex_spin_acquire(&g_biglk);
    p = g_big[i].p; g_big[i].p = NULL; g_big[i].n = 0; InterlockedDecrement(&g_nbig);
    InterlockedExchange((LONG *)&g_biglk, 0);
    VirtualFree(p, 0, MEM_RELEASE);
}

LPVOID KEXAPI kex_HeapAlloc(HANDLE heap, DWORD flags, SIZE_T n)
{
    LPVOID p;
    natives();
    p = p_alloc(heap, flags, n);
    if (!p && n >= BIG_MIN && heap == GetProcessHeap()) {
        DWORD le = GetLastError();
        p = big_alloc(flags, n);
        if (!p) { SetLastError(le); if (flags & HEAP_GENERATE_EXCEPTIONS) RaiseException(STATUS_NO_MEMORY, 0, 0, NULL); }
    }
    return p;
}

BOOL KEXAPI kex_HeapFree(HANDLE heap, DWORD flags, LPVOID p)
{
    int i;
    natives();
    if (g_nbig && heap == GetProcessHeap() && (i = big_find(p)) >= 0) { big_take(i); return TRUE; }
    return p_free(heap, flags, p);
}

SIZE_T KEXAPI kex_HeapSize(HANDLE heap, DWORD flags, LPCVOID p)
{
    int i;
    natives();
    if (g_nbig && heap == GetProcessHeap() && (i = big_find(p)) >= 0) return g_big[i].n;
    return p_size(heap, flags, p);
}

LPVOID KEXAPI kex_HeapReAlloc(HANDLE heap, DWORD flags, LPVOID p, SIZE_T n)
{
    int i; LPVOID q;
    natives();
    if (g_nbig && heap == GetProcessHeap() && (i = big_find(p)) >= 0) {
        SIZE_T old = g_big[i].n;
        if (n <= old) { kex_spin_acquire(&g_biglk); g_big[i].n = n; InterlockedExchange((LONG *)&g_biglk, 0); return p; }
        if (flags & HEAP_REALLOC_IN_PLACE_ONLY) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
        if (!(q = big_alloc(flags, n))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
        memcpy(q, p, old); big_take(i);
        return q;
    }
    q = p_realloc(heap, flags, p, n);
    if (!q && p && n >= BIG_MIN && heap == GetProcessHeap() && !(flags & HEAP_REALLOC_IN_PLACE_ONLY)) {
        SIZE_T old = p_size(heap, 0, p);
        if (old != (SIZE_T)-1 && (q = big_alloc(flags, n))) { memcpy(q, p, old < n ? old : n); p_free(heap, 0, p); }
    }
    return q;
}
