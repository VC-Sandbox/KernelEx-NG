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

static LPVOID big_HeapAlloc(HANDLE heap, DWORD flags, SIZE_T n)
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

static BOOL big_HeapFree(HANDLE heap, DWORD flags, LPVOID p)
{
    int i;
    natives();
    if (g_nbig && heap == GetProcessHeap() && (i = big_find(p)) >= 0) { big_take(i); return TRUE; }
    return p_free(heap, flags, p);
}

static SIZE_T big_HeapSize(HANDLE heap, DWORD flags, LPCVOID p)
{
    int i;
    natives();
    if (g_nbig && heap == GetProcessHeap() && (i = big_find(p)) >= 0) return g_big[i].n;
    return p_size(heap, flags, p);
}

static LPVOID big_HeapReAlloc(HANDLE heap, DWORD flags, LPVOID p, SIZE_T n)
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

/* build 168: 8-byte aligned blocks from the process heap, as NT guarantees (MEMORY_ALLOCATION_ALIGNMENT). Windows 98's
 * process heap aligns to 4 bytes only (probe heapalign.c: 194 of 256 blocks at 4 mod 8; heaps from HeapCreate - KernelEx's
 * allocator - are aligned). Measured: Java 21 (BellSoft Liberica 21.0.13, 32-bit) wrote past the end of the heap's committed
 * memory from its compiler arena (KEXCRASH: block at 04842000 in a 4 MB heap segment committed to 04842000, the arena's
 * objects at 4 mod 8) and its error reporter then hung the process.
 * A block of the process heap asked for by a modern program gets 8 bytes more; the program sees the first 8-aligned
 * address after 4 bytes, and the 4 bytes below it hold a tag with the distance to the real block (4 or 8). A Windows 98
 * heap block header there always has its top bit set (in use: A0xxxxxx), the tag never does, so blocks from anywhere
 * else (handed in by other code) are recognised and passed on unchanged. */
#define AL_TAG     0x4B584100UL                     /* "KXA" + distance */
#define AL_TAG_MASK 0xFFFFFF00UL
static int al_dist(LPCVOID q)
{
    DWORD t;
    if (!q || ((ULONG_PTR)q & 7)) return 0;
    t = ((const DWORD *)q)[-1];
    if ((t & AL_TAG_MASK) != AL_TAG || ((t & 0xFF) != 4 && (t & 0xFF) != 8)) return 0;
    return (int)(t & 0xFF);
}
static LPVOID al_place(LPVOID p)                    /* p: real block (4-aligned) -> the program's pointer */
{
    BYTE *q;
    if (!p) return NULL;
    q = (BYTE *)(((ULONG_PTR)p + 8) & ~(ULONG_PTR)7);   /* p+8 when p is 8-aligned, p+4 when it is 4 mod 8 */
    ((DWORD *)q)[-1] = AL_TAG | (DWORD)(q - (BYTE *)p);
    return q;
}
/* build 184: a heap the program made (HeapCreate = KernelEx's jemalloc heap) put blocks of 0-3 bytes in its 2- and 4-byte
 * classes, so most of them sat at 4 mod 8 (probe heapalign2.c: 48/32/32 of 64 for 1/2/3 bytes; 4+ bytes always aligned,
 * KernelEx's size footer moves them to the 8-byte class). NT returns 8-aligned blocks (MEMORY_ALLOCATION_ALIGNMENT);
 * programs keep tag bits in the low bits of such pointers. They are asked for as 4 bytes now; HeapSize then says 4. */
#define TINY_UP(heap, n) ((heap) != GetProcessHeap() && (n) < 4 ? 4 : (n))
LPVOID KEXAPI kex_HeapAlloc(HANDLE heap, DWORD flags, SIZE_T n)
{
    if (heap != GetProcessHeap() || n > 0x7FFFFFF0UL) return big_HeapAlloc(heap, flags, TINY_UP(heap, n));
    return al_place(big_HeapAlloc(heap, flags, n + 8));
}
BOOL KEXAPI kex_HeapFree(HANDLE heap, DWORD flags, LPVOID q)
{
    int d;
    if (heap == GetProcessHeap() && (d = al_dist(q)) != 0) { ((DWORD *)q)[-1] = 0; return big_HeapFree(heap, flags, (BYTE *)q - d); }
    return big_HeapFree(heap, flags, q);
}
SIZE_T KEXAPI kex_HeapSize(HANDLE heap, DWORD flags, LPCVOID q)
{
    int d; SIZE_T s;
    if (heap == GetProcessHeap() && (d = al_dist(q)) != 0) {
        s = big_HeapSize(heap, flags, (const BYTE *)q - d);
        return s == (SIZE_T)-1 || s < 8 ? s : s - 8;           /* what the program asked for (rounded as Windows rounds) */
    }
    return big_HeapSize(heap, flags, q);
}
LPVOID KEXAPI kex_HeapReAlloc(HANDLE heap, DWORD flags, LPVOID q, SIZE_T n)
{
    int d; BYTE *p, *p2, *q2; SIZE_T old;
    if (heap != GetProcessHeap() || !(d = al_dist(q)) || n > 0x7FFFFFF0UL) return big_HeapReAlloc(heap, flags, q, TINY_UP(heap, n));
    p = (BYTE *)q - d;
    old = big_HeapSize(heap, 0, p);
    if (!(p2 = (BYTE *)big_HeapReAlloc(heap, flags, p, n + 8))) return NULL;
    q2 = (BYTE *)(((ULONG_PTR)p2 + 8) & ~(ULONG_PTR)7);
    if (q2 - p2 != d) {                                        /* moved to a block of the other alignment: shift the data */
        SIZE_T keep = old == (SIZE_T)-1 || old < 8 ? n : old - 8; if (keep > n) keep = n;
        memmove(q2, p2 + d, keep);
    }
    ((DWORD *)q2)[-1] = AL_TAG | (DWORD)(q2 - p2);
    return q2;
}
