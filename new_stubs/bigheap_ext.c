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
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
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

static BOOL hold_is(const void *p);                         /* a freed task block that is held back: see kex_CoTaskMemFree */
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
/* After build 218: blocks up to 64 KB from the process heap come cleared. NT promises that only with HEAP_ZERO_MEMORY, but programs read fields they
 * never set and get away with it there. Measured: Geometry Dash 2.204 passes two such fields of its audio object (4DCh bytes, +18Ch and +19Ch)
 * to FMOD before it starts FMOD; 0 is refused politely, the piece of an old path that was there on Windows 98 crashed in fmod.dll. Larger blocks are
 * left alone: clearing them costs time and makes Windows commit pages the program may never touch. probes/heapzero.c (also the speed). */
#define CLEAR_MAX 0x10000UL
LPVOID KEXAPI kex_HeapAlloc(HANDLE heap, DWORD flags, SIZE_T n)
{
    if (heap != GetProcessHeap() || n > 0x7FFFFFF0UL) return big_HeapAlloc(heap, flags, TINY_UP(heap, n));
    return al_place(big_HeapAlloc(heap, n <= CLEAR_MAX ? flags | HEAP_ZERO_MEMORY : flags, n + 8));
}
BOOL KEXAPI kex_HeapFree(HANDLE heap, DWORD flags, LPVOID q)
{
    int d;
    if (hold_is(q) && heap == GetProcessHeap()) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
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
    if (hold_is(q) && heap == GetProcessHeap()) { SetLastError(ERROR_INVALID_PARAMETER); return NULL; }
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

/* LocalAlloc's fixed blocks get the same 8-byte alignment (NT: MEMORY_ALLOCATION_ALIGNMENT). Windows 98 takes them from
 * the process heap, 4-aligned. Measured: Office 2010 setup failed with "Error 25004" / 0x8007000D (ERROR_INVALID_DATA) in
 * CAInstallLicenses, at a random license (or none) per run: the licensing client OSPPC.DLL allocates the RPC reply buffer of
 * its service with LocalAlloc(LPTR) (MIDL_user_allocate) and its reader refuses a buffer whose address is not a multiple
 * of 8 (it reads it in place) - replies at 026d08cc / 026cbcfc failed, every reply at 0048a930 installed. A moveable
 * block (a handle) is left to Windows; a pointer without the tag (Windows' own fixed blocks, handles) goes on unchanged. */
typedef HLOCAL (WINAPI *T_LA)(UINT, SIZE_T);
typedef HLOCAL (WINAPI *T_LF)(HLOCAL);
typedef HLOCAL (WINAPI *T_LRA)(HLOCAL, SIZE_T, UINT);
typedef SIZE_T (WINAPI *T_LS)(HLOCAL);
typedef UINT (WINAPI *T_LFL)(HLOCAL);
typedef BOOL (WINAPI *T_LU)(HLOCAL);
static T_LA l_alloc; static T_LF l_free; static T_LRA l_realloc; static T_LS l_size; static T_LFL l_flags; static T_LU l_unlock;
static void lnatives(void)
{
    if (l_unlock) return;
    if (!(l_alloc = (T_LA)(void *)kex_prev_impl("KERNEL32.DLL", "LocalAlloc"))) l_alloc = LocalAlloc;
    if (!(l_free = (T_LF)(void *)kex_prev_impl("KERNEL32.DLL", "LocalFree"))) l_free = LocalFree;
    if (!(l_realloc = (T_LRA)(void *)kex_prev_impl("KERNEL32.DLL", "LocalReAlloc"))) l_realloc = LocalReAlloc;
    if (!(l_size = (T_LS)(void *)kex_prev_impl("KERNEL32.DLL", "LocalSize"))) l_size = LocalSize;
    if (!(l_flags = (T_LFL)(void *)kex_prev_impl("KERNEL32.DLL", "LocalFlags"))) l_flags = LocalFlags;
    {   T_LU u = (T_LU)(void *)kex_prev_impl("KERNEL32.DLL", "LocalUnlock"); InterlockedExchange((LONG *)&l_unlock, (LONG)(u ? u : LocalUnlock)); }
}
static int ll_dist(HLOCAL h)                       /* a tagged fixed block of ours: distance to the real block, else 0 */
{
    if (!h || ((ULONG_PTR)h & 7) || IsBadReadPtr((const BYTE *)h - 4, 4)) return 0;
    return al_dist(h);
}
HLOCAL KEXAPI kex_LocalAlloc(UINT flags, SIZE_T n)
{
    lnatives();
    if ((flags & LMEM_MOVEABLE) || n > 0x7FFFFFF0UL) return l_alloc(flags, n);
    return (HLOCAL)al_place(l_alloc(flags, n + 8));
}
HLOCAL KEXAPI kex_LocalFree(HLOCAL h)
{
    int d; lnatives();
    if ((d = ll_dist(h)) != 0) {
        BYTE *p = (BYTE *)h - d;
        ((DWORD *)h)[-1] = 0;
        if (l_free((HLOCAL)p)) { ((DWORD *)h)[-1] = AL_TAG | (DWORD)d; return h; }   /* refused: the block stays as it was */
        return NULL;
    }
    if (hold_is(h)) { SetLastError(ERROR_INVALID_HANDLE); return h; }
    return l_free(h);
}
SIZE_T KEXAPI kex_LocalSize(HLOCAL h)
{
    int d; SIZE_T s; lnatives();
    if ((d = ll_dist(h)) == 0) return l_size(h);
    s = l_size((HLOCAL)((BYTE *)h - d));
    return s < 8 ? 0 : s - 8;
}
UINT KEXAPI kex_LocalFlags(HLOCAL h)
{
    int d; lnatives();
    return l_flags((d = ll_dist(h)) != 0 ? (HLOCAL)((BYTE *)h - d) : h);
}
HLOCAL KEXAPI kex_LocalHandle(LPCVOID p)            /* a fixed block is its own handle */
{
    typedef HLOCAL (WINAPI *T)(LPCVOID); static T prev;
    if (ll_dist((HLOCAL)p)) return (HLOCAL)p;
    if (!prev && !(prev = (T)(void *)kex_prev_impl("KERNEL32.DLL", "LocalHandle"))) prev = LocalHandle;
    return prev(p);
}
LPVOID KEXAPI kex_LocalLock(HLOCAL h)               /* a fixed block: its address */
{
    typedef LPVOID (WINAPI *T)(HLOCAL); static T prev;
    if (ll_dist(h)) return (LPVOID)h;
    if (!prev && !(prev = (T)(void *)kex_prev_impl("KERNEL32.DLL", "LocalLock"))) prev = LocalLock;
    return prev(h);
}
BOOL KEXAPI kex_LocalUnlock(HLOCAL h)
{
    int d; lnatives();
    return l_unlock((d = ll_dist(h)) != 0 ? (HLOCAL)((BYTE *)h - d) : h);
}
HLOCAL KEXAPI kex_LocalReAlloc(HLOCAL h, SIZE_T n, UINT flags)
{
    int d; BYTE *p, *p2, *q2; SIZE_T old;
    lnatives();
    if (!(d = ll_dist(h)) || n > 0x7FFFFFF0UL) return l_realloc(h, n, flags);
    p = (BYTE *)h - d;
    if (flags & LMEM_MODIFY) return l_realloc((HLOCAL)p, n, flags) ? h : NULL;
    old = l_size((HLOCAL)p);
    if (!(p2 = (BYTE *)l_realloc((HLOCAL)p, n + 8, flags))) return NULL;
    q2 = (BYTE *)(((ULONG_PTR)p2 + 8) & ~(ULONG_PTR)7);
    if (q2 - p2 != d) {                                        /* moved to a block of the other alignment: shift the data */
        SIZE_T keep = old < 8 ? 0 : old - 8; if (keep > n) keep = n;
        memmove(q2, p2 + d, keep);
    }
    ((DWORD *)q2)[-1] = AL_TAG | (DWORD)(q2 - p2);
    return (HLOCAL)q2;
}

/* Win32 lets a program free or size a LocalAlloc block with the Global functions (one heap since Windows 95 and NT 3.1),
 * so those recognise the tagged blocks too. GlobalAlloc's blocks keep Windows' own addresses (Windows 98's OLE32, the
 * clipboard and DDE take them as they are).
 * Office 2010 (2026-12-20): GlobalSize says the size asked for, as on NT. Windows 98 rounds it up (to a multiple of 4,
 * at least 8 or 12 - probes/sizes.c). Word takes a mail text into a stream on GlobalAlloc(GMEM_FIXED, n) with
 * CreateStreamOnHGlobal, seeks to the stream's end and writes a terminator there: the stream's size is GlobalSize, so
 * 1-3 bytes the program never wrote became part of the text - Outlook's reading pane showed "POP3.@" (probes/wordstream.c:
 * junk in 12 of 20 sizes). kexnt notes the size asked for when Windows' differs; GlobalSize answers it while Windows'
 * size is still the one noted (a freed and reused handle is not mistaken), and kex_CreateStreamOnHGlobal sets a new
 * stream on such a block to it. */
#define G_PREV(T, name, def) static T prev; if (!prev && !(prev = (T)(void *)kex_prev_impl("KERNEL32.DLL", name))) prev = def
typedef SIZE_T (WINAPI *T_GS)(HGLOBAL);
static T_GS g_gsize;
static SIZE_T gs_native(HGLOBAL h)
{
    if (!g_gsize && !(g_gsize = (T_GS)(void *)kex_prev_impl("KERNEL32.DLL", "GlobalSize"))) g_gsize = GlobalSize;
    return g_gsize(h);
}
#define NGX 1024
typedef struct { HGLOBAL h; SIZE_T n, native; } GXREC;
static GXREC g_gx[NGX];
static volatile LONG g_gx_lock;
static unsigned gx_slot(HGLOBAL h) { ULONG_PTR v = (ULONG_PTR)h; return (unsigned)((v >> 3) ^ (v >> 13)) & (NGX - 1); }
static void gx_forget(HGLOBAL h)
{
    unsigned i = gx_slot(h);
    if (!h) return;
    kex_spin_acquire(&g_gx_lock);
    if (g_gx[i].h == h) g_gx[i].h = NULL;
    InterlockedExchange(&g_gx_lock, 0);
}
static void gx_note(HGLOBAL h, SIZE_T n)            /* a new block of n bytes asked for */
{
    SIZE_T nat; unsigned i;
    if (!h || n > 0x7FFFFFF0UL) return;
    nat = gs_native(h); i = gx_slot(h);
    kex_spin_acquire(&g_gx_lock);
    if (nat != n && nat > n) { g_gx[i].h = h; g_gx[i].n = n; g_gx[i].native = nat; }   /* one per slot: a newer one wins */
    else if (g_gx[i].h == h) g_gx[i].h = NULL;
    InterlockedExchange(&g_gx_lock, 0);
}
static int gx_exact(HGLOBAL h, SIZE_T nat, SIZE_T *n)   /* the size asked for, if noted and Windows' size is unchanged */
{
    unsigned i = gx_slot(h); int r = 0;
    if (!h) return 0;
    kex_spin_acquire(&g_gx_lock);
    if (g_gx[i].h == h && g_gx[i].native == nat) { *n = g_gx[i].n; r = 1; }
    InterlockedExchange(&g_gx_lock, 0);
    return r;
}
HGLOBAL KEXAPI kex_GlobalAlloc(UINT flags, SIZE_T n)
{
    typedef HGLOBAL (WINAPI *T)(UINT, SIZE_T); G_PREV(T, "GlobalAlloc", GlobalAlloc);
    {   HGLOBAL h = prev(flags, n); gx_note(h, n); return h; }
}
HGLOBAL KEXAPI kex_GlobalFree(HGLOBAL h)
{
    typedef HGLOBAL (WINAPI *T)(HGLOBAL); G_PREV(T, "GlobalFree", GlobalFree);
    if (ll_dist(h)) return (HGLOBAL)kex_LocalFree(h);
    gx_forget(h);
    return prev(h);
}
SIZE_T KEXAPI kex_GlobalSize(HGLOBAL h)
{
    SIZE_T nat, n;
    if (ll_dist(h)) return kex_LocalSize(h);
    nat = gs_native(h);
    return nat && gx_exact(h, nat, &n) ? n : nat;
}
/* OLE32's CreateStreamOnHGlobal (Office 2010's Word): a stream on a block whose size kexnt noted gets that size */
HRESULT KEXAPI kex_CreateStreamOnHGlobal(HGLOBAL h, BOOL del, void **out)
{
    typedef HRESULT (WINAPI *T)(HGLOBAL, BOOL, void **); static T prev; HRESULT r; SIZE_T n, nat;
    typedef HRESULT (WINAPI *T_SS)(void *, ULARGE_INTEGER);
    if (!prev && !(prev = (T)(void *)kex_prev_impl("OLE32.DLL", "CreateStreamOnHGlobal"))) return E_NOTIMPL;
    r = prev(h, del, out);
    if (SUCCEEDED(r) && h && out && *out && !ll_dist(h) && (nat = gs_native(h)) != 0 && gx_exact(h, nat, &n)) {
        ULARGE_INTEGER u; HRESULT r2; u.QuadPart = n;
        r2 = ((T_SS)(*(void ***)*out)[6])(*out, u);          /* IStream::SetSize */
        {   static LONG notes; if (InterlockedIncrement(&notes) <= 5)
                kex_crashnote("CreateStreamOnHGlobal: stream set to the size the block was asked for, as on NT (size, Windows' size, result, -)",
                              (DWORD)n, (DWORD)nat, (DWORD)r2, 0); }
    }
    return r;
}
UINT KEXAPI kex_GlobalFlags(HGLOBAL h)
{
    typedef UINT (WINAPI *T)(HGLOBAL); G_PREV(T, "GlobalFlags", GlobalFlags);
    return ll_dist(h) ? kex_LocalFlags(h) : prev(h);
}
HGLOBAL KEXAPI kex_GlobalHandle(LPCVOID p)
{
    typedef HGLOBAL (WINAPI *T)(LPCVOID); G_PREV(T, "GlobalHandle", GlobalHandle);
    return ll_dist((HLOCAL)p) ? (HGLOBAL)p : prev(p);
}
LPVOID KEXAPI kex_GlobalLock(HGLOBAL h)
{
    typedef LPVOID (WINAPI *T)(HGLOBAL); G_PREV(T, "GlobalLock", GlobalLock);
    return ll_dist(h) ? (LPVOID)h : prev(h);
}
BOOL KEXAPI kex_GlobalUnlock(HGLOBAL h)
{
    typedef BOOL (WINAPI *T)(HGLOBAL); G_PREV(T, "GlobalUnlock", GlobalUnlock);
    return ll_dist(h) ? kex_LocalUnlock(h) : prev(h);
}
HGLOBAL KEXAPI kex_GlobalReAlloc(HGLOBAL h, SIZE_T n, UINT flags)
{
    typedef HGLOBAL (WINAPI *T)(HGLOBAL, SIZE_T, UINT); G_PREV(T, "GlobalReAlloc", GlobalReAlloc);
    HGLOBAL r;
    if (ll_dist(h)) return (HGLOBAL)kex_LocalReAlloc(h, n, flags);   /* GMEM_ and LMEM_ flags agree */
    if (flags & GMEM_MODIFY) return prev(h, n, flags);
    gx_forget(h);
    if ((r = prev(h, n, flags)) != NULL) gx_note(r, n);
    return r;
}

/* ---- CoTaskMemFree in a DLL that is being unloaded (build 217) ----
 * Windows 98 writes both links of its free list into a block the moment it is freed, at +0 and +4. NT keeps small freed blocks in
 * front of the heap with one link at +0. The ink analyser of Office 2010 (IACOM2.DLL) destroys each of its global smart pointers
 * twice when it is unloaded (once by its own atexit entry, once by a routine that runs all of them again), so 24-byte objects are
 * released after they were freed: the reference count at +4 goes from 0 to -1, which NT never notices. On Windows 98 that made a
 * "previous" link one too low, and OneNote ended with an access violation in HeapFree when it was closed after drawing ink
 * (probes/latefree.c).
 * So a block of up to 128 bytes that a DLL frees while Windows runs that DLL's own DLL_PROCESS_DETACH is held until the detach is over.
 * Everything else is freed at once, as Windows 98 does: holding every small block of the process (a ring of the last 1024, an earlier
 * form of this) made a second free of the same pointer, which Windows 98 refuses when it comes right after the first, give away
 * a block that belonged to somebody else by then.
 * A held block still counts as allocated, so kexnt's CoTaskMemFree, CoTaskMemRealloc, HeapFree, HeapReAlloc and LocalFree refuse it as
 * Windows 98 refuses a freed one. Windows' own IMalloc::Free and system DLLs cannot be asked; for those the block is only given
 * back when the heap still knows it with its size and its contents (but the dword at +4) are as they were. Else it is left alone. */
#define HOLD_MAX 128                                        /* bytes */
typedef struct { void *p; DWORD size, sum; } HOLD;
static HOLD *g_hold; static DWORD g_hold_cap, g_hold_tid, g_hold_base, *g_hold_at;   /* open addressing; whose detach it is (KERNEL32's exception frame) */
static volatile LONG g_hold_n, g_hold_lk;
#define HOLD_SLOT(p, cap) (((ULONG_PTR)(p) >> 2 ^ (ULONG_PTR)(p) >> 11) & ((cap) - 1))
static DWORD hold_sum(const void *p, DWORD n)
{
    const DWORD *d = (const DWORD *)p; DWORD i, s = n;
    for (i = 0; i < n / 4; i++) if (i != 1) s = ((s << 5) | (s >> 27)) ^ d[i];
    return s;
}
static HOLD *hold_find(const void *p)                       /* under the lock */
{
    DWORD i;
    if (!g_hold) return NULL;
    for (i = HOLD_SLOT(p, g_hold_cap); g_hold[i].p; i = (i + 1) & (g_hold_cap - 1)) if (g_hold[i].p == p) return &g_hold[i];
    return NULL;
}
static BOOL hold_is(const void *p)                          /* freed already, only held back */
{
    BOOL r;
    if (!g_hold_n || !p) return FALSE;
    kex_spin_acquire(&g_hold_lk); r = hold_find(p) != NULL; InterlockedExchange((LONG *)&g_hold_lk, 0);
    return r;
}
/* Is Windows running DLL_PROCESS_DETACH of the module that contains `code` on this thread? KERNEL32's call of the entry point is then on
 * the stack - return address in KERNEL32, module, 0 - a little below an exception frame of KERNEL32's own (measured on Windows 98 SE:
 * 109 dwords, for FreeLibrary and at process exit). Only that place is looked at, so an ordinary call costs a walk over the
 * thread's few exception frames. Not found means Windows 98's behaviour. */
static DWORD *detach_frame(DWORD code, DWORD *base)          /* KERNEL32's exception frame of that detach, or NULL */
{
    static DWORD k_lo, k_hi; DWORD *r, *top, *x, *next, *lo; int k; MEMORY_BASIC_INFORMATION m;
    if (!k_hi) {
        BYTE *k32 = (BYTE *)GetModuleHandleA("KERNEL32.DLL");
        k_lo = (DWORD)(ULONG_PTR)k32; InterlockedExchange((LONG *)&k_hi, k_lo + ((IMAGE_NT_HEADERS32 *)(k32 + ((IMAGE_DOS_HEADER *)k32)->e_lfanew))->OptionalHeader.SizeOfImage);
    }
    __asm__ volatile("movl %%fs:0, %0" : "=r"(r)); __asm__ volatile("movl %%fs:4, %0" : "=r"(top)); __asm__ volatile("movl %%esp, %0" : "=r"(lo));
    for (k = 0; k < 256 && r >= lo && r + 2 <= top && !((ULONG_PTR)r & 3); k++, lo = r, r = next) {
        if (r[1] > k_lo && r[1] < k_hi)
            for (x = r - lo > 128 ? r - 128 : lo; x + 3 <= r; x++)
                if ((!x[2] || (r == g_hold_at && x[1] == g_hold_base)) && x[1] && !(x[1] & 0xFFFF) && x[1] <= code && x[0] > k_lo && x[0] < k_hi &&
                    VirtualQuery((void *)(ULONG_PTR)code, &m, sizeof(m)) && (DWORD)(ULONG_PTR)m.AllocationBase == x[1]) { *base = x[1]; return r; }
        next = (DWORD *)(ULONG_PTR)r[0];
        if (next <= r) break;
    }
    return NULL;
}
typedef void (WINAPI *T_CTF)(void *);
static void hold_flush(T_CTF give)                          /* the detach is over: nobody releases them again */
{
    HOLD *h; DWORD cap, i, left = 0;
    kex_spin_acquire(&g_hold_lk);
    h = g_hold; cap = g_hold_cap; g_hold = NULL; g_hold_cap = 0; g_hold_at = NULL; InterlockedExchange((LONG *)&g_hold_n, 0);
    InterlockedExchange((LONG *)&g_hold_lk, 0);
    if (!h) return;
    for (i = 0; i < cap; i++) if (h[i].p) {
        if (HeapSize(GetProcessHeap(), 0, h[i].p) == h[i].size && !IsBadReadPtr(h[i].p, h[i].size) && hold_sum(h[i].p, h[i].size) == h[i].sum) give(h[i].p);
        else left++;
    }
    HeapFree(GetProcessHeap(), 0, h);
    if (left) kex_crashnote("CoTaskMemFree: blocks of an unloaded DLL not given back, changed since (count, -, -, -)", left, 0, 0, 0);
}
static BOOL hold_add(void *p, DWORD n, DWORD *at, DWORD base)
{
    BOOL ok = FALSE; DWORD i, k;
    kex_spin_acquire(&g_hold_lk);
    if ((DWORD)g_hold_n * 2 >= g_hold_cap) {                /* at most half full */
        DWORD cap = g_hold_cap ? g_hold_cap * 2 : 256; HOLD *h = (HOLD *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cap * sizeof(HOLD));
        if (!h) goto out;
        for (i = 0; i < g_hold_cap; i++) if (g_hold[i].p) { for (k = HOLD_SLOT(g_hold[i].p, cap); h[k].p; k = (k + 1) & (cap - 1)) ; h[k] = g_hold[i]; }
        if (g_hold) HeapFree(GetProcessHeap(), 0, g_hold);
        g_hold = h; g_hold_cap = cap;
    }
    if (!g_hold_at || at > g_hold_at) { g_hold_at = at; g_hold_base = base; g_hold_tid = GetCurrentThreadId(); }   /* the outermost of nested unloads */
    if (!hold_find(p)) {
        for (i = HOLD_SLOT(p, g_hold_cap); g_hold[i].p; i = (i + 1) & (g_hold_cap - 1)) ;
        g_hold[i].p = p; g_hold[i].size = n; g_hold[i].sum = hold_sum(p, n); InterlockedIncrement((LONG *)&g_hold_n);
    }
    ok = TRUE;
out:
    InterlockedExchange((LONG *)&g_hold_lk, 0);
    return ok;
}
/* the detach that held the blocks is over; `at`: the detach running now, NULL if none. Windows runs one detach at a time in a process, so
 * a detach on another thread ends the earlier one; without one, only the thread itself knows: KERNEL32's exception frame is linked for as
 * long as the entry point runs. (Not the entry point's arguments: those are the DLL's own to write over.) */
static BOOL hold_over(const DWORD *at, DWORD base)
{
    const DWORD *w, *f; BOOL r; int k;
    kex_spin_acquire(&g_hold_lk);
    w = g_hold_at;
    if (!w) r = FALSE;
    else if (g_hold_tid != GetCurrentThreadId()) r = at != NULL;
    else if (at == w && base != g_hold_base) r = TRUE;      /* the next detach, called from the same place */
    else {
        __asm__ volatile("movl %%fs:0, %0" : "=r"(f));
        for (k = 0; k < 256 && f && f < w; k++) f = (const DWORD *)(ULONG_PTR)f[0];   /* the frames are in the order of their addresses; the end is ~0 */
        r = f != w;
    }
    InterlockedExchange((LONG *)&g_hold_lk, 0);
    return r;
}
static T_CTF g_ctf;                                         /* Windows' own CoTaskMemFree */
void kex_hold_end(void)                                     /* FreeLibrary returned (ntfacade_ext.c): the next DLL may be unloaded from the same place */
{
    if (g_hold_n && g_ctf && hold_over(NULL, 0)) hold_flush(g_ctf);
}
void KEXAPI kex_CoTaskMemFree(void *p)
{
    T_CTF prev = g_ctf; SIZE_T n; DWORD *at, base = 0;
    if (!prev && !(g_ctf = prev = (T_CTF)(void *)kex_prev_impl("OLE32.DLL", "CoTaskMemFree"))) return;
    if (!p) return;
    at = detach_frame((DWORD)(ULONG_PTR)__builtin_return_address(0), &base);
    if (g_hold_n) {
        if (hold_over(at, base)) hold_flush(prev);
        else if (hold_is(p)) return;
    }
    if (at) {
        n = HeapSize(GetProcessHeap(), 0, p);                /* (SIZE_T)-1: not one of Windows' own task blocks */
        if (n && n <= HOLD_MAX && hold_add(p, (DWORD)n, at, base)) return;
    }
    prev(p);
}
void *KEXAPI kex_CoTaskMemRealloc(void *p, SIZE_T n)
{
    typedef void *(WINAPI *T)(void *, SIZE_T); static T prev;
    if (!prev && !(prev = (T)(void *)kex_prev_impl("OLE32.DLL", "CoTaskMemRealloc"))) return NULL;
    return hold_is(p) ? NULL : prev(p, n);
}
