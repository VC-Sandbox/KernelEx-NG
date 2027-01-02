/*
 * mem_ext.c - KernelEx-NG: Windows 98's memory and process-access calls with NT's limits, and traced.
 *
 * 2026-11-01: Chromium blue-screened Windows 98 ("fatal exception 0D at 0028:BFF713DB" = KERNEL32's VxDCall gate)
 * right after chrome.dll started. Windows 98's KERNEL32 checks protection and allocation flags itself, but it
 * accepts addresses up to 0xBFFFFFFF (VirtualAlloc/VirtualProtect: `cmp esi,0BFFFFFFFh`) - i.e. the shared
 * arena, where KERNEL32/USER/GDI and every process's shared memory live - and leaves queries/reads of the
 * system arena (0xC0000000+, VMM and VxDs) to the VMM. NT refuses all of this for user mode. Here:
 *   VirtualQuery(Ex) at >= 0xC0000000            -> 0, ERROR_INVALID_PARAMETER (NT: past user space)
 *        (crashpad and Chromium's memory tools walk the whole address space until VirtualQuery says 0)
 *   ReadProcessMemory at >= 0xC0000000            -> FALSE, ERROR_PARTIAL_COPY
 *   WriteProcessMemory at >= 0x80000000           -> FALSE, ERROR_NOACCESS
 *   VirtualAlloc/VirtualFree with an explicit address in 0x80000000+ -> ERROR_INVALID_ADDRESS
 *   VirtualProtect on a Windows DLL in the shared arena -> ERROR_INVALID_ADDRESS (views stay allowed: Win98
 *        maps file views there and Chromium sizes/protects its shared memory)
 *   protection flags NT has and 98 rejects: PAGE_TARGETS_* / PAGE_REVERT_TO_FILE_MAP (CFG) and PAGE_GUARD are
 *        dropped, PAGE_WRITECOPY/PAGE_EXECUTE_WRITECOPY become READWRITE/EXECUTE_READWRITE
 *   MEM_RESET / MEM_RESET_UNDO ("contents no longer needed" hints, NT only) -> success, nothing changes
 * The address limits apply only in NT 6+ programs (kex_peb_active): Win9x programs keep Windows 98's rules
 * (VA_SHARED memory lives in the shared arena). The flag translations apply to everyone - Windows 98 would
 * only have rejected those calls. Everything else goes to Windows unchanged. In NT 6+ processes (crash log armed) every call is written to
 * KEXTRACE.LOG (budget 8000 lines per process) so a blue screen leaves the last call on disk.
 */
#include "kexnt_common.h"

void kex_trace(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
BOOL kex_bigsec_owns(LPCVOID a, SIZE_T n);                          /* veh_ext.c */
BOOL kex_laa_owns(LPCVOID a, SIZE_T n);
BOOL kex_shm_in_view(LPCVOID a, SIZE_T n);                         /* shm_ext.c (build 138) */            /* laa_ext.c (build 123): blocks above 2 GB of this process */
BOOL kex_laa_is_base(LPCVOID a);
LPVOID kex_laa_lend(SIZE_T n, DWORD type, DWORD prot);
LPVOID kex_laa_lend_at(LPVOID a, SIZE_T n, DWORD type, DWORD prot);
BOOL kex_laa_release(LPVOID a);
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
void kex_laa_seen_reserve(void);
BOOL kex_bigsec_protect(LPVOID a, SIZE_T n, DWORD prot, PDWORD old);
BOOL kex_peb_active(void);           /* peb_ext.c: TRUE in NT 6+ programs (the address limits apply only there:
                                        Win9x programs may use VA_SHARED memory in the shared arena) */

#define SYS_ARENA     0xC0000000UL
#define SHARED_ARENA  0x80000000UL
#define K_MEM_RESET       0x00080000
#define K_MEM_RESET_UNDO  0x01000000
#define K_MEM_LARGE_PAGES 0x20000000

static DWORD fix_protect(DWORD p)
{
    p &= ~(0x40000000UL | 0x80000000UL | PAGE_GUARD | 0x400 /* PAGE_WRITECOMBINE */);
    if ((p & 0xFF) == PAGE_WRITECOPY) p = (p & ~0xFFUL) | PAGE_READWRITE;
    if ((p & 0xFF) == PAGE_EXECUTE_WRITECOPY) p = (p & ~0xFFUL) | PAGE_EXECUTE_READWRITE;
    return p;
}

/* a Windows (or any) DLL image in the shared arena: allocation base carries an MZ header */
static BOOL shared_image(LPCVOID a)
{
    MEMORY_BASIC_INFORMATION m;
    if ((ULONG_PTR)a < SHARED_ARENA || (ULONG_PTR)a >= SYS_ARENA) return FALSE;
    if (!VirtualQuery(a, &m, sizeof(m)) || !m.AllocationBase) return FALSE;
    return !IsBadReadPtr(m.AllocationBase, 2) && *(WORD *)m.AllocationBase == IMAGE_DOS_SIGNATURE;
}

/* routine memory calls: only the first ones are traced (16000 VirtualProtect lines filled Mypal's log, 2026-11-02);
 * refusals and failures are always traced */
static LONG g_mem_traces;
#define MEM_TRACE(w, a, b, c, d) do { if (InterlockedIncrement(&g_mem_traces) <= 2000) kex_trace(w, a, b, c, d); } while (0)

SIZE_T KEXAPI kex_VirtualQuery(LPCVOID a, PMEMORY_BASIC_INFORMATION m, SIZE_T n);
/* Windows 98 answers only for exactly 28 bytes, else 0 and no error; NT takes any larger buffer (Go 1.27: "VirtualQuery for stack
 * base failed") and gives ERROR_BAD_LENGTH for a smaller one (probes/vqsize.c) */
#define VQ_SIZE(n) do { if ((n) < sizeof(MEMORY_BASIC_INFORMATION)) { SetLastError(ERROR_BAD_LENGTH); return 0; } (n) = sizeof(MEMORY_BASIC_INFORMATION); } while (0)

/* build 121: who holds the address space. Discord's renderer (build 120) ended with 1117 MB reserved but not
 * committed - 496 regions of 2 MB holding 149 MB - and 250 MB free; its frames stopped when it ran out. Every
 * reservation of 1 MB or more made by an NT 6+ program is kept with the two callers above Chromium's
 * VirtualAlloc wrapper, and the first time an allocation fails the live ones are summed by caller. */
typedef struct { DWORD base, size, c1, c2; } KRES;
#define NRES 4096
static KRES g_res[NRES];
static volatile LONG g_res_lock;
static LONG g_res_made, g_res_released, g_res_full;
static void res_callers(DWORD ebp, DWORD *c1, DWORD *c2)
{
    DWORD f1;
    *c1 = *c2 = 0;
    if (ebp < 0x10000 || IsBadReadPtr((void *)ebp, 8)) return;
    f1 = ((DWORD *)ebp)[0];                                 /* frame of whoever called kex_VirtualAlloc */
    if (f1 <= ebp || IsBadReadPtr((void *)f1, 8)) return;
    *c1 = ((DWORD *)f1)[1];
    {   DWORD f2 = ((DWORD *)f1)[0];
        if (f2 > f1 && !IsBadReadPtr((void *)f2, 8)) *c2 = ((DWORD *)f2)[1]; }
}
static void res_add(DWORD base, DWORD size, DWORD ebp)
{
    int i; DWORD c1, c2;
    res_callers(ebp, &c1, &c2);
    kex_spin_acquire(&g_res_lock);
    for (i = 0; i < NRES; i++) if (!g_res[i].base) { g_res[i].base = base; g_res[i].size = size; g_res[i].c1 = c1; g_res[i].c2 = c2; break; }
    if (i == NRES) g_res_full++;
    g_res_made++;
    InterlockedExchange(&g_res_lock, 0);
}
static void res_del(DWORD base)
{
    int i;
    kex_spin_acquire(&g_res_lock);
    for (i = 0; i < NRES; i++) if (g_res[i].base == base) { g_res[i].base = 0; g_res_released++; break; }
    InterlockedExchange(&g_res_lock, 0);
}
static void res_where(DWORD a, char *out, DWORD *off)
{
    MEMORY_BASIC_INFORMATION mi; char f[MAX_PATH]; int k, sl = -1;
    lstrcpyA(out, "?"); *off = a;
    if (a && VirtualQuery((LPCVOID)(ULONG_PTR)a, &mi, sizeof(mi)) && mi.AllocationBase &&
        GetModuleFileNameA((HMODULE)mi.AllocationBase, f, MAX_PATH)) {
        for (k = 0; f[k]; k++) if (f[k] == '\\') sl = k;
        lstrcpynA(out, f + sl + 1, 24); *off = a - (DWORD)(ULONG_PTR)mi.AllocationBase;
    }
}
static void res_report(void)
{
    typedef struct { DWORD c1, c2, n, bytes, committed; } AGG;
    static AGG agg[48]; int na = 0, i, j, shown; DWORD total = 0, totc = 0;
    void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
    kex_spin_acquire(&g_res_lock);
    for (i = 0; i < NRES; i++) {
        DWORD c = 0, at; MEMORY_BASIC_INFORMATION m;
        if (!g_res[i].base) continue;
        for (at = g_res[i].base; at < g_res[i].base + g_res[i].size; ) {      /* committed part of it */
            if (!VirtualQuery((LPCVOID)(ULONG_PTR)at, &m, sizeof(m)) || !m.RegionSize) break;
            if (m.State == MEM_COMMIT) c += (DWORD)m.RegionSize;
            at = (DWORD)(ULONG_PTR)m.BaseAddress + (DWORD)m.RegionSize;
        }
        total += g_res[i].size; totc += c;
        for (j = 0; j < na; j++) if (agg[j].c1 == g_res[i].c1 && agg[j].c2 == g_res[i].c2) break;
        if (j == na) { if (na == 48) j = 47; else { na++; agg[j].c1 = g_res[i].c1; agg[j].c2 = g_res[i].c2; agg[j].n = agg[j].bytes = agg[j].committed = 0; } }
        agg[j].n++; agg[j].bytes += g_res[i].size; agg[j].committed += c;
    }
    InterlockedExchange(&g_res_lock, 0);
    kex_crashnote("  RESERVATIONS of 1 MB+ live now (count made, released, KB reserved, KB committed in them)",
                  (DWORD)g_res_made, (DWORD)g_res_released, total >> 10, totc >> 10);
    for (shown = 0; shown < 12; shown++) {                                  /* biggest callers first */
        int best = -1; char t[200], m1[32], m2[32]; DWORD o1, o2;
        for (j = 0; j < na; j++) if (agg[j].n && (best < 0 || agg[j].bytes > agg[best].bytes)) best = j;
        if (best < 0) break;
        res_where(agg[best].c1, m1, &o1); res_where(agg[best].c2, m2, &o2);
        lstrcpyA(t, "    by "); lstrcatA(t, m1); lstrcatA(t, " / "); lstrcatA(t, m2);
        lstrcatA(t, " (count, KB reserved, KB committed, caller offset)");
        kex_crashnote(t, agg[best].n, agg[best].bytes >> 10, agg[best].committed >> 10, o1);
        kex_crashnote("      caller's caller offset", o2, 0, 0, 0);
        agg[best].n = 0;
    }
    if (g_res_full) kex_crashnote("    (reservations not kept: table full)", (DWORD)g_res_full, 0, 0, 0);
}

/* build 122: MEM_RESET / DiscardVirtualMemory really give the pages back. NT drops "contents no longer needed" pages
 * without writing them to the page file; build 121 and earlier only answered success, so Windows 98 kept every such
 * page and, under pressure, WROTE it to the swap file (Discord run, build 121: 2300 page-outs and 11000 page-ins a
 * second, 1 GB machine, frames every 5 s). For the program's own private memory (below 2 GB, not an image, not a
 * view) the whole pages inside the range are decommitted and committed again at once: same address, same
 * protection, still committed, contents zero - which NT allows ("contents undefined"). Partial pages at the ends
 * are left alone. Shared-arena views keep the old answer (no change). Returns the bytes given back. */
static volatile LONG g_disc_mb, g_disc_fail;
DWORD kex_discard_private(LPVOID addr, SIZE_T n)
{
    DWORD a = ((DWORD)(ULONG_PTR)addr + 0xFFF) & ~0xFFFUL, end = ((DWORD)(ULONG_PTR)addr + (DWORD)n) & ~0xFFFUL, done = 0;
    static volatile LONG bytes_acc;
    if (!addr || end <= a || !kex_peb_active()) return 0;
    if (end > SHARED_ARENA && !kex_laa_owns((LPCVOID)(ULONG_PTR)a, end - a)) return 0;   /* build 123: own blocks above 2 GB too */
    while (a < end) {
        MEMORY_BASIC_INFORMATION m; DWORD rend, len, prot;
        if (!VirtualQuery((LPCVOID)(ULONG_PTR)a, &m, sizeof(m)) || !m.RegionSize) break;
        rend = (DWORD)(ULONG_PTR)m.BaseAddress + (DWORD)m.RegionSize; if (rend > end) rend = end;
        len = rend - a; prot = m.Protect;
        if (m.State == MEM_COMMIT && (m.Type == MEM_PRIVATE || a >= SHARED_ARENA) && !(prot & (PAGE_GUARD | PAGE_NOACCESS)) && (prot & 0xFF) &&
            !kex_bigsec_owns((LPCVOID)(ULONG_PTR)a, len)) {
            if (VirtualFree((LPVOID)(ULONG_PTR)a, len, MEM_DECOMMIT)) {
                int k;
                for (k = 0; k < 50 && !VirtualAlloc((LPVOID)(ULONG_PTR)a, len, MEM_COMMIT, prot); k++) Sleep(10);
                if (k == 50) {      /* could not take the commit back: say so loudly (the range is now reserved only) */
                    void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
                    if (InterlockedIncrement(&g_disc_fail) <= 10)
                        kex_crashnote("DISCARD: pages decommitted but could not be committed again (address, bytes, protection, error)", a, len, prot, GetLastError());
                } else done += len;
            }
        }
        a = rend;
    }
    if (done) {
        LONG t = InterlockedExchangeAdd(&bytes_acc, (LONG)done) + (LONG)done;
        while (t >= (1L << 20)) {                 /* whole MB counted, notes at 64, 256, 1024, 4096 MB */
            LONG mb;
            if (InterlockedCompareExchange(&bytes_acc, t - (1L << 20), t) != t) { t = bytes_acc; continue; }
            mb = InterlockedIncrement(&g_disc_mb);
            if (mb == 64 || mb == 256 || mb == 1024 || mb == 4096) {
                void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
                kex_crashnote("DISCARD: memory the program no longer needed given back instead of swapped (MB so far)", (DWORD)mb, 0, 0, 0);
            }
            t -= (1L << 20);
        }
    }
    return done;
}
DWORD kex_discard_mb(void) { return (DWORD)g_disc_mb; }

/* build 169 (W3): KexNG\CommitLimitError (default on) and the VMM's committed bytes (System Monitor counter) */
static BOOL commit_limit_on(void)
{
    static LONG on = -1;
    if (on < 0) {
        HKEY hk; DWORD v = 1, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "CommitLimitError", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 1;
            RegCloseKey(hk);
        }
        on = v != 0;
    }
    return on != 0;
}
static DWORD vmm_commit_mb(void)
{
    HKEY k; DWORD v = 0, t, n = sizeof(v);
    if (RegOpenKeyExA(HKEY_DYN_DATA, "PerfStats\\StatData", 0, KEY_READ, &k) == ERROR_SUCCESS) {
        RegQueryValueExA(k, "VMM\\cpgCommit", NULL, &t, (BYTE *)&v, &n); RegCloseKey(k);
    }
    return v >> 20;
}

static LPVOID va_impl(LPVOID a, SIZE_T n, DWORD type, DWORD prot)
{
    LPVOID r; DWORD p = fix_protect(prot);
    MEM_TRACE("VirtualAlloc", (DWORD)(ULONG_PTR)a, (DWORD)n, type, prot);
    {   int kex_mitig_acg_alloc(DWORD); if (kex_mitig_acg_alloc(prot)) return NULL; }   /* M5 S6: ACG (mitig_ext.c) */
    /* MEM_RESET / MEM_RESET_UNDO are hints that change nothing, so they are answered before the arena rule:
     * Chromium resets pages of shared-memory views, which live in the 9x shared arena
     * (discardable_shared_memory.cc:468 CHECKs the result, build 19). kex_VirtualQuery knows KEXALIAS views. */
    if (type & (K_MEM_RESET | K_MEM_RESET_UNDO)) {
        MEMORY_BASIC_INFORMATION m;
        if (!a || !kex_VirtualQuery(a, &m, sizeof(m)) || m.State != MEM_COMMIT) {
            kex_trace("  MEM_RESET refused: not committed", (DWORD)(ULONG_PTR)a, (DWORD)n, 0, 0);
            SetLastError(ERROR_INVALID_ADDRESS); return NULL;
        }
        if ((((ULONG_PTR)a < SHARED_ARENA && m.Type == MEM_PRIVATE) || kex_laa_owns(a, n)) && kex_peb_active()) {   /* build 122/123 */
            if (type & K_MEM_RESET_UNDO) {          /* NT: failure = "some of it was replaced by zeros" */
                SetLastError(ERROR_INVALID_ADDRESS); return NULL;
            }
            kex_discard_private(a, n);
        }
        return a;
    }
    if (kex_peb_active() && a && !(type & 0x08000000) && ((ULONG_PTR)a >= SHARED_ARENA || (ULONG_PTR)a + n > SHARED_ARENA) &&
        !kex_laa_owns(a, n) &&
        /* build 138: committing pages of the program's own file-mapping view stays allowed. On NT that view is ordinary
         * user memory; Windows 98 maps every pagefile view into the shared arena. WPF's font cache creates a
         * SEC_RESERVE section and commits it page by page; the refusal made FileMapping.Commit throw
         * OutOfMemoryException (probe dotnet/fmap.cs, crash notes "VirtualAlloc refused in the shared arena") */
        !((type & MEM_COMMIT) && !(type & MEM_RESERVE) && kex_shm_in_view(a, n))) {                      /* build 123: inside its own blocks above 2 GB it may commit etc. */
        if (type & MEM_RESERVE) {                   /* build 123: allocator retrying at an aligned address up there */
            LPVOID r2 = kex_laa_lend_at(a, n, type & ~(DWORD)K_MEM_LARGE_PAGES, p);
            if (r2) return r2;
        }
        kex_trace("  refused: shared/system arena", 0, 0, 0, 0);
        {   static LONG nr; void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
            if (InterlockedIncrement(&nr) <= 40) kex_crashnote("VirtualAlloc refused in the shared arena (address, size, type, in own view)",
                                                              (DWORD)(ULONG_PTR)a, (DWORD)n, type, kex_shm_in_view(a, n)); }
        SetLastError(ERROR_INVALID_ADDRESS); return NULL;
    }
    type &= ~(DWORD)K_MEM_LARGE_PAGES;
    r = VirtualAlloc(a, n, type, p);
    if (r && (type & MEM_RESERVE) && n >= 0x100000 && kex_peb_active()) {   /* build 121 */
        res_add((DWORD)(ULONG_PTR)r, (DWORD)n, (DWORD)(ULONG_PTR)__builtin_frame_address(0));
        kex_laa_seen_reserve();                     /* build 123: one sweep + the sweeper thread, once per process */
    }
    if (r) MEM_TRACE("  ->", (DWORD)(ULONG_PTR)r, 0, p, 0);
    else {
        DWORD le = GetLastError(); MEMORY_BASIC_INFORMATION q;
        kex_trace("VirtualAlloc failed", (DWORD)(ULONG_PTR)a, (DWORD)n, le, p);
        /* build 132: committing (part of) the calling thread's own stack. The .NET 4 runtime commits a thread's whole
         * stack up front, as NT allows (measured: CLR.DLL+c96fe VirtualAlloc(01391000, 106000h, MEM_COMMIT) -> error 8,
         * HELLO.EXE then exited with 0x800703E9 = ERROR_STACK_OVERFLOW). Windows 98 refuses MEM_COMMIT on a thread-stack
         * region and commits stack pages itself as the stack grows (guard page). The range is reported committed:
         * the program's guarantee becomes Windows 98's on-demand growth. Only the caller's own stack reservation. */
        if (a && (type & MEM_COMMIT) && !(type & MEM_RESERVE) && le == ERROR_NOT_ENOUGH_MEMORY) {
            MEMORY_BASIC_INFORMATION s1, s2; LPCVOID me = __builtin_frame_address(0);
            if (VirtualQuery(a, &s1, sizeof(s1)) && VirtualQuery(me, &s2, sizeof(s2)) && s1.AllocationBase && s1.AllocationBase == s2.AllocationBase &&
                (BYTE *)a + n <= (BYTE *)s2.AllocationBase + 0x4000000) {
                static LONG ns; void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
                if (InterlockedIncrement(&ns) <= 10) kex_crashnote("VirtualAlloc MEM_COMMIT of the thread's own stack: left to Windows 98's on-demand stack growth (address, size, stack base, -)",
                                                                  (DWORD)(ULONG_PTR)a, (DWORD)n, (DWORD)(ULONG_PTR)s2.AllocationBase, 0);
                SetLastError(ERROR_SUCCESS);
                return a;
            }
        }
        if ((type & MEM_COMMIT) && !(type & MEM_RESERVE)) {   /* build 138: every refused commit, with the page state */
            static LONG nl; void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
            MEMORY_BASIC_INFORMATION m0; ZeroMemory(&m0, sizeof(m0)); if (a) VirtualQuery(a, &m0, sizeof(m0));
            if (InterlockedIncrement(&nl) <= 20) kex_crashnote("VirtualAlloc MEM_COMMIT refused (address, size, error, state|type>>8)",
                                                              (DWORD)(ULONG_PTR)a, (DWORD)n, le, m0.State | (m0.Type >> 8));
        }
        /* build 61: a reservation at an address that is already taken - NT says ERROR_INVALID_ADDRESS (487),
         * Windows 98 says ERROR_NOT_ENOUGH_MEMORY (8), which reads like a real out-of-memory. PartitionAlloc
         * tries a hinted address first for every 2 MB super page (build 60: 30 such notes, all harmless). */
        if (a && (type & MEM_RESERVE) && le == ERROR_NOT_ENOUGH_MEMORY &&
            (!VirtualQuery(a, &q, sizeof(q)) || q.State != MEM_FREE || q.RegionSize < n)) {
            SetLastError(ERROR_INVALID_ADDRESS);
            return NULL;
        }
        if (!a && (type & MEM_RESERVE) && le == ERROR_NOT_ENOUGH_MEMORY && kex_peb_active()) {
            /* build 123: a large address aware program's 2 GB are full - above 2 GB, as 64-bit Windows would give it */
            LPVOID r2 = kex_laa_lend(n, type, p);
            if (r2) { SetLastError(0); return r2; }
            SetLastError(le);
        }
        {   /* build 60: "Array buffer allocation failed" in Chrome - address space or memory? the crash log says */
            static LONG nf; void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
            static LONG nf2;   /* a separate budget for blocks under 32 MB (the 1 GB tries used up the first one) */
            if (kex_peb_active() && (n >= (32u << 20) ? InterlockedIncrement(&nf) <= 30 : InterlockedIncrement(&nf2) <= 60)) {
                DWORD free_total = 0, free_max = 0, at = 0x10000; MEMORY_BASIC_INFORMATION m;
                while (at < SHARED_ARENA && VirtualQuery((LPCVOID)(ULONG_PTR)at, &m, sizeof(m)) >= sizeof(m) && m.RegionSize) {
                    if (m.State == MEM_FREE) { free_total += (DWORD)m.RegionSize; if (m.RegionSize > free_max) free_max = (DWORD)m.RegionSize; }
                    at = (DWORD)(ULONG_PTR)m.BaseAddress + (DWORD)m.RegionSize;
                }
                kex_crashnote("VirtualAlloc FAILED (size, type, error, address asked)", (DWORD)n, type, le, (DWORD)(ULONG_PTR)a);
                {   /* build 117: who asked (Discord renderer: 16 x 1 GB, then 11 x 772 MB - which code?) */
                    DWORD ra = (DWORD)(ULONG_PTR)__builtin_return_address(0); char f[MAX_PATH], t[128]; int k, sl = -1;
                    MEMORY_BASIC_INFORMATION mi; t[0] = 0;
                    if (VirtualQuery((LPCVOID)(ULONG_PTR)ra, &mi, sizeof(mi)) && mi.AllocationBase &&
                        GetModuleFileNameA((HMODULE)mi.AllocationBase, f, MAX_PATH)) {
                        for (k = 0; f[k]; k++) if (f[k] == '\\') sl = k;
                        lstrcpyA(t, "  asked by (module offset, return address): "); lstrcpynA(t + lstrlenA(t), f + sl + 1, 60);
                        kex_crashnote(t, ra - (DWORD)(ULONG_PTR)mi.AllocationBase, ra, 0, 0);
                    } else kex_crashnote("  asked by (return address, not in a module)", ra, 0, 0, 0);
                }
                kex_crashnote("  address space below 2 GB: free KB total, largest free block KB", free_total >> 10, free_max >> 10, 0, 0);
                if (!a && (free_max < (64u << 20) || n >= (64u << 20))) {   /* build 121: a real shortage, not a taken hint */
                    static LONG once; if (!InterlockedExchange(&once, 1)) res_report(); }
                {   /* build 62: windows93 asks for 1 GB in one piece (largest hole was 512 MB) - who splits the
                     * 2 GB? Once per process, for a failed request of 64 MB or more: every allocation of 4 MB or
                     * more and every hole of 16 MB or more below 2 GB, in address order. */
                    static LONG mapped;
                    if (n >= (64u << 20) && !InterlockedExchange(&mapped, 1)) {
                        DWORD at2 = 0x10000, base = 0, bsize = 0, btype = 0;
                        kex_crashnote("  ADDRESS MAP below 2 GB (start, size KB, kind 0 free / 1 image / 2 mapped / 3 private)", 0, 0, 0, 0);
                        for (;;) {
                            BOOL more = at2 < SHARED_ARENA && VirtualQuery((LPCVOID)(ULONG_PTR)at2, &m, sizeof(m)) >= sizeof(m) && m.RegionSize;
                            DWORD rb = more ? (m.State == MEM_FREE ? (DWORD)(ULONG_PTR)m.BaseAddress : (DWORD)(ULONG_PTR)m.AllocationBase) : 0;
                            if (!more || rb != base) {      /* flush the previous allocation / hole */
                                if (base && ((btype == 0 && bsize >= (16u << 20)) || (btype && bsize >= (4u << 20)))) {
                                    char nm[96]; nm[0] = 0;
                                    if (btype == 1) {
                                        char f[MAX_PATH]; int k, sl = -1;
                                        if (GetModuleFileNameA((HMODULE)(ULONG_PTR)base, f, MAX_PATH)) {
                                            for (k = 0; f[k]; k++) if (f[k] == '\\') sl = k;
                                            lstrcpyA(nm, "    image "); lstrcpynA(nm + 10, f + sl + 1, 80);
                                        } else lstrcpyA(nm, "    image");
                                    } else lstrcpyA(nm, btype == 0 ? "    free" : btype == 2 ? "    mapped" : "    private");
                                    kex_crashnote(nm, base, bsize >> 10, btype, 0);
                                }
                                if (!more) break;
                                base = rb; bsize = 0;
                                btype = m.State == MEM_FREE ? 0 : m.Type == MEM_IMAGE ? 1 : m.Type == MEM_MAPPED ? 2 : 3;
                            }
                            bsize += (DWORD)m.RegionSize;
                            at2 = (DWORD)(ULONG_PTR)m.BaseAddress + (DWORD)m.RegionSize;
                        }
                    }
                }
            }
        }
        /* build 169 (W3): Windows 98 answers a commit refused for lack of RAM + swap file with ERROR_NOT_ENOUGH_MEMORY (8),
         * the same code as a full address space (probes/commitx.c: three processes holding 2 GB each, the second failed
         * at 4090 MB system commit with 8; a single process at its 2 GB address limit also gets 8). NT says
         * ERROR_COMMITMENT_LIMIT (1455) for the first - and 32-bit Chromium's PartitionAlloc recovers only from that one
         * (page_allocator_internals_win.h: retry, then end a background renderer); any other code is a crash. So when a
         * modern program's MEM_COMMIT fails with 8 although the address space is there - committing inside its own
         * reservation, or a reservation of the same size succeeds right now - the answer is 1455.
         * KexNG\CommitLimitError=0 restores Windows 98's code (A/B). */
        if (kex_peb_active() && (type & MEM_COMMIT) && le == ERROR_NOT_ENOUGH_MEMORY && commit_limit_on()) {
            BOOL space = FALSE; MEMORY_BASIC_INFORMATION m1, m2;
            if (a && !(type & MEM_RESERVE))
                space = VirtualQuery(a, &m1, sizeof(m1)) && VirtualQuery((BYTE *)a + n - 1, &m2, sizeof(m2)) &&
                        m1.State != MEM_FREE && m2.State != MEM_FREE && m1.AllocationBase && m1.AllocationBase == m2.AllocationBase;
            else {
                LPVOID t = VirtualAlloc(a, n, MEM_RESERVE, PAGE_NOACCESS);
                if (t) { VirtualFree(t, 0, MEM_RELEASE); space = TRUE; }
            }
            if (space) {
                static LONG nc; void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
                if (InterlockedIncrement(&nc) <= 20) kex_crashnote("VirtualAlloc: commit limit reached (RAM + swap file) - ERROR_COMMITMENT_LIMIT as on NT (address, size, type, VMM commit MB)",
                                                                  (DWORD)(ULONG_PTR)a, (DWORD)n, type, vmm_commit_mb());
                SetLastError(1455 /* ERROR_COMMITMENT_LIMIT */); return NULL;
            }
        }
        SetLastError(le);
    }
    return r;
}
/* M5 S6: Windows 98 keeps no execute bit, so mitig_ext.c remembers which blocks were made executable (for ACG) */
void kex_mitig_exec_note(LPVOID a, SIZE_T n, DWORD prot); void kex_mitig_exec_forget(LPVOID a);
LPVOID KEXAPI kex_VirtualAlloc(LPVOID a, SIZE_T n, DWORD type, DWORD prot)
{
    LPVOID r = va_impl(a, n, type, prot);
    if (r && (prot & 0xF0) && (type & MEM_COMMIT)) { DWORD le = GetLastError(); kex_mitig_exec_note(r, n, prot); SetLastError(le); }
    return r;
}

static BOOL vf_impl(LPVOID a, SIZE_T n, DWORD type)
{
    BOOL r;
    MEM_TRACE("VirtualFree", (DWORD)(ULONG_PTR)a, (DWORD)n, type, 0);
    if (kex_peb_active() && (ULONG_PTR)a >= SHARED_ARENA) {
        /* build 123: its own blocks above 2 GB - releasing one goes through the system-wide table */
        if ((type & MEM_RELEASE) && kex_laa_is_base(a)) return kex_laa_release(a);
        if (!(type & MEM_RELEASE) && kex_laa_owns(a, n)) return VirtualFree(a, n, type);
        kex_trace("  refused: shared/system arena", 0, 0, 0, 0);
        if (type & MEM_RELEASE) {   /* build 128: a refused release above 2 GB is a Chrome CHECK - say so */
            static LONG k; if (InterlockedIncrement(&k) <= 20)
                kex_crashnote("VirtualFree(MEM_RELEASE) above 2 GB refused: not one of this process's blocks (address, size, type, -)", (DWORD)(ULONG_PTR)a, (DWORD)n, type, 0);
        }
        SetLastError(ERROR_INVALID_ADDRESS); return FALSE;
    }
    r = VirtualFree(a, n, type);
    if (r && (type & MEM_RELEASE)) res_del((DWORD)(ULONG_PTR)a);          /* build 121 */
    if (!r && (type & MEM_DECOMMIT) && a && n) {
        /* build 168: decommitting pages of the calling thread's own stack (the counterpart of kex_VirtualAlloc and
         * kex_VirtualProtect there): Windows 98 owns its stack pages and refuses; NT decommits. HotSpot 17 decommits
         * its 16 KB guard zone when a thread ends ("Attempt to deallocate stack guard pages failed" at every thread
         * exit). The pages stay as they are. */
        DWORD le = GetLastError(); MEMORY_BASIC_INFORMATION s1, s2; LPCVOID me = __builtin_frame_address(0); NT_TIB *tib;
        __asm__ __volatile__("movl %%fs:0x18, %0" : "=r"(tib));
        if (VirtualQuery(a, &s1, sizeof(s1)) && VirtualQuery(me, &s2, sizeof(s2)) && s1.AllocationBase &&
            s1.AllocationBase == s2.AllocationBase && (BYTE *)a + n <= (BYTE *)tib->StackBase) {
            static LONG ns;
            if (InterlockedIncrement(&ns) <= 10) kex_crashnote("VirtualFree MEM_DECOMMIT of the thread's own stack: acknowledged, Windows 98 keeps its stack pages (address, size, state, stack base)",
                                                              (DWORD)(ULONG_PTR)a, (DWORD)n, s1.State, (DWORD)(ULONG_PTR)s2.AllocationBase);
            SetLastError(ERROR_SUCCESS);
            return TRUE;
        }
        SetLastError(le);
    }
    if (!r) kex_trace("  -> FALSE", GetLastError(), 0, 0, 0);
    return r;
}
BOOL KEXAPI kex_VirtualFree(LPVOID a, SIZE_T n, DWORD type)
{
    BOOL r = vf_impl(a, n, type);
    if (r && (type & MEM_RELEASE)) { DWORD le = GetLastError(); kex_mitig_exec_forget(a); SetLastError(le); }
    return r;
}

/* build 147: an address inside a view this process mapped itself (its allocation base is one of the process's views;
 * VirtualQuery's region of a large view can be shorter than the view, so the base is what counts) */
static BOOL own_view(LPCVOID a)
{
    MEMORY_BASIC_INFORMATION m;
    if (kex_shm_in_view(a, 1)) return TRUE;
    return VirtualQuery(a, &m, sizeof(m)) && m.AllocationBase && kex_shm_in_view(m.AllocationBase, 1);
}

static BOOL vp_impl(LPVOID a, SIZE_T n, DWORD prot, PDWORD old)
{
    BOOL r; DWORD p = fix_protect(prot), dummy;
    MEM_TRACE("VirtualProtect", (DWORD)(ULONG_PTR)a, (DWORD)n, prot, 0);
    {   int kex_mitig_acg_protect(LPVOID, SIZE_T, DWORD); if (kex_mitig_acg_protect(a, n, prot)) return FALSE; }   /* M5 S6: ACG */
    /* build 147: the program's own view of a PE file is no shared Windows DLL even though it starts with MZ. Measured
     * (KEXTRACE_mscorsvw, ngen): MapViewOfFile of the new native image -> 84ED0000, VirtualProtect on it refused here
     * with ERROR_INVALID_ADDRESS -> "Failed to install image to native image cache" (0x800701E7), no native images. */
    if (kex_peb_active() && ((ULONG_PTR)a >= SYS_ARENA || (shared_image(a) && !kex_laa_owns(a, n) && !own_view(a)))) {
        static LONG nr;
        kex_trace("  refused: system arena / shared DLL", (DWORD)(ULONG_PTR)a, (DWORD)n, prot, (DWORD)(ULONG_PTR)__builtin_return_address(0));
        if (InterlockedIncrement(&nr) <= 10) { MEMORY_BASIC_INFORMATION mq; ZeroMemory(&mq, sizeof(mq)); VirtualQuery(a, &mq, sizeof(mq));
            kex_crashnote("VirtualProtect refused: system arena / shared DLL (address, size, allocation base, caller)",
                          (DWORD)(ULONG_PTR)a, (DWORD)n, (DWORD)(ULONG_PTR)mq.AllocationBase, (DWORD)(ULONG_PTR)__builtin_return_address(0)); }
        SetLastError(ERROR_INVALID_ADDRESS); return FALSE;
    }
    if (kex_peb_active() && (ULONG_PTR)a >= SHARED_ARENA && (ULONG_PTR)a < SYS_ARENA && own_view(a)) {
        /* build 148: the program's own file view in the shared arena (the .NET runtime protects 200h bytes of a new
         * native image): acknowledged without changing Windows 98's shared pages - such views are shared by every
         * process that maps the file, and VMM livelocks (ring 0, C0034xxx) followed every run where these were passed
         * through. The pages keep their protection; old protection reported as read/write. */
        if (old) *old = PAGE_READWRITE;
        kex_trace("  VirtualProtect on own shared-arena view: acknowledged", (DWORD)(ULONG_PTR)a, (DWORD)n, prot, 0);
        return TRUE;
    }
    if (kex_bigsec_owns(a, n)) return kex_bigsec_protect(a, n, p, old ? old : &dummy);   /* see veh_ext.c */
    r = VirtualProtect(a, n, p, old ? old : &dummy);
    if (!r) {
        /* build 168: pages of the calling thread's own stack that Windows 98 has not committed yet. kex_VirtualAlloc
         * reports MEM_COMMIT there as done (Windows 98 commits stack pages itself as the stack grows), so protecting
         * them must not fail either. Measured: HotSpot 17 commits the lowest 16 KB of a new thread's stack and makes
         * it its guard zone (PAGE_READWRITE | PAGE_GUARD); the refusal ended every JVM with "memory to guard stack
         * pages" (stackOverflow.cpp:106). The pages stay Windows 98's growing stack: no guard page there. */
        DWORD le = GetLastError(); MEMORY_BASIC_INFORMATION s1, s2; LPCVOID me = __builtin_frame_address(0);
        if (a && n && VirtualQuery(a, &s1, sizeof(s1)) && s1.State == MEM_RESERVE && VirtualQuery(me, &s2, sizeof(s2)) &&
            s1.AllocationBase && s1.AllocationBase == s2.AllocationBase && (BYTE *)a + n <= (BYTE *)s1.BaseAddress + s1.RegionSize) {
            static LONG ns;
            if (InterlockedIncrement(&ns) <= 10) kex_crashnote("VirtualProtect of the thread's own uncommitted stack: acknowledged, Windows 98 grows the stack there (address, size, protection, stack base)",
                                                              (DWORD)(ULONG_PTR)a, (DWORD)n, prot, (DWORD)(ULONG_PTR)s2.AllocationBase);
            if (old) *old = PAGE_READWRITE;
            SetLastError(ERROR_SUCCESS);
            return TRUE;
        }
        kex_trace("  -> FALSE", le, 0, 0, 0);
        SetLastError(le);
    }
    return r;
}
BOOL KEXAPI kex_VirtualProtect(LPVOID a, SIZE_T n, DWORD prot, PDWORD old)
{
    BOOL r = vp_impl(a, n, prot, old);
    if (r) { DWORD le = GetLastError(); kex_mitig_exec_note(a, n, prot); SetLastError(le); }
    return r;
}

DWORD kex_bigsec_reported_protect(LPCVOID a);   /* veh_ext.c */

/* build 131: Windows 98's VirtualQuery reports every region as MEM_PRIVATE, also the pages of a loaded module.
 * The Visual C++ runtime's _except_handler3 (VCRUNTIME140 _ValidateEH3RN) accepts a __try scope table only when
 * VirtualQuery says MEM_IMAGE - otherwise it marks the frame invalid and searches on, so EVERY __try/__except
 * built with _except_handler3 is skipped on 98 and the exception becomes unhandled (Pale Moon 35: SetThreadName's
 * RaiseException(406D1388) inside __try in MOZJS.DLL -> "illegal operation"). On Windows 98 a module is one
 * allocation at its base; report MEM_IMAGE when that base holds an MZ/PE header whose SizeOfImage covers the
 * whole allocation as laid out in memory (a plain file view of a PE file is file-sized, not image-sized). */
static BOOL image_alloc(PVOID base, LPCVOID a)
{
    const BYTE *b = (const BYTE *)base; const IMAGE_NT_HEADERS *nt; MEMORY_BASIC_INFORMATION e; DWORD lf, sz;
    if (!b || IsBadReadPtr(b, 0x40) || *(const WORD *)b != IMAGE_DOS_SIGNATURE) return FALSE;
    lf = *(const DWORD *)(b + 0x3c);
    if (lf < 0x40 || lf > 0x1000 || IsBadReadPtr(b + lf, sizeof(IMAGE_NT_HEADERS))) return FALSE;
    nt = (const IMAGE_NT_HEADERS *)(b + lf);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) return FALSE;
    sz = nt->OptionalHeader.SizeOfImage;
    if (sz < 0x1000 || (ULONG_PTR)a - (ULONG_PTR)b >= sz) return FALSE;
    if (!VirtualQuery(b + sz - 1, &e, sizeof(e)) || e.AllocationBase != base || e.State == MEM_FREE) return FALSE;
    return TRUE;
}
int kex_gate_is_clr(void);
static void fix_type(LPCVOID a, PMEMORY_BASIC_INFORMATION m, SIZE_T r)
{
    if (r >= sizeof(*m) && m->State != MEM_FREE && m->Type != MEM_IMAGE && image_alloc(m->AllocationBase, a))
        m->Type = MEM_IMAGE;
    /* build 140: a file view as NT describes it. Windows 98 reports the program's view of a pagefile section as MEM_PRIVATE
     * and, for a reserve-only (SEC_RESERVE) view, AllocationProtect PAGE_NOACCESS; NT says MEM_MAPPED and the protection the
     * view was mapped with. WPF's font cache (ElementCacher) checks its view and ended the process with "Unrecoverable
     * system error" (probes dotnet/fcache.cs, wpfstep.cs). Measured: either value alone still failed, both together make
     * new FontFamily work. .NET processes, the program's own views only. */
    else if (r >= sizeof(*m) && m->State != MEM_FREE && m->Type == MEM_PRIVATE && kex_gate_is_clr() && kex_shm_in_view(a, 1)) {
        m->Type = 0x40000;                                                   /* MEM_MAPPED */
        if (m->AllocationProtect == PAGE_NOACCESS) m->AllocationProtect = PAGE_READWRITE;
    }
}

/* build 132: the stack guard page of a .NET thread, as NT reports it. NT keeps a PAGE_GUARD page just below the committed
 * part of a thread's stack; Windows 98 grows a stack without one (the next page below is reserved and committed on
 * touch), so VirtualQuery never shows PAGE_GUARD. Measured: the .NET 2.0 runtime, after every caught exception
 * (ResumeAtJitEH -> Thread::RestoreGuardPage), scans its stack downward for a page with PAGE_GUARD
 * (Thread::MarkPageAsGuard = VirtualQuery + test 0x100); finding none it raised a fatal "stack overflow" (0x800703E9) and
 * waited for a debugger - every try/catch hung the program. In .NET processes, a query of the calling thread's own
 * stack reports the reserved page directly below the committed part - the one Windows 98 commits next - as committed
 * PAGE_READWRITE | PAGE_GUARD, and the rest of that reserved range as before. */
int kex_gate_is_clr(void);
static void stack_guard(LPCVOID a, PMEMORY_BASIC_INFORMATION m)
{
    MEMORY_BASIC_INFORMATION me, up; BYTE *top, *g;
    if (m->State != MEM_RESERVE || !VirtualQuery(&me, &me, sizeof(me)) || me.AllocationBase != m->AllocationBase || !kex_gate_is_clr()) return;
    top = (BYTE *)m->BaseAddress + m->RegionSize;
    if (!VirtualQuery(top, &up, sizeof(up)) || up.State != MEM_COMMIT || up.AllocationBase != m->AllocationBase || m->RegionSize < 0x1000) return;
    g = top - 0x1000;
    if ((const BYTE *)a >= g) {
        m->BaseAddress = g; m->RegionSize = 0x1000; m->State = MEM_COMMIT; m->Protect = PAGE_READWRITE | PAGE_GUARD; m->Type = MEM_PRIVATE;
    } else m->RegionSize -= 0x1000;
}

/* build 149: the usable part of a thread stack. Windows 98 ends every thread's stack 72 KB (0x12000) above the
 * region's AllocationBase (probes/stackp.c: main thread and CreateThread stacks, the last good ESP is exactly
 * base + 0x12000; below it the thread dies with a "stack fault"). On NT nearly the whole region is usable. Mozilla
 * (GetWindowsStackSize: TIB StackBase - VirtualQuery(stack).AllocationBase - 40 KB) set its JS recursion limit 32 KB
 * past the real end: Pale Moon 35 "caused a stack fault in module MOZJS.DLL" on a deep script (user, Google search).
 * Queries about the calling thread's own stack report the region from the usable start. */
#define KEX_STACK_DEAD 0x12000
DWORD kex_stack_usable_base(DWORD alloc)
{
    NT_TIB *tib; DWORD here = (DWORD)(ULONG_PTR)&tib; MEMORY_BASIC_INFORMATION me;
    __asm__ __volatile__("movl %%fs:0x18, %0" : "=r"(tib));
    if (here < alloc || here >= (DWORD)(ULONG_PTR)tib->StackBase || (DWORD)(ULONG_PTR)tib->StackBase - alloc <= KEX_STACK_DEAD * 2) return alloc;
    /* the region must BE this thread's stack (the EXE image below the stack also passes the range test) */
    if (!VirtualQuery(&me, &me, sizeof(me)) || (DWORD)(ULONG_PTR)me.AllocationBase != alloc) return alloc;
    /* build 154: never less than 1 MB when the region holds 1 MB. Mozilla's GetWindowsStackSize also checks
     * MOZ_RELEASE_ASSERT(stackSize >= 1 MB) - NT's smallest default stack. Mypal 29 reserves exactly 1 MB; Windows 98
     * makes that region 0x110000, and the usable start left 0xFE000: Mypal stopped at start ("Couldn't load XPCOM",
     * then "exception 03H in module XUL.DLL" - the assert at XUL+4bdff3, the text MOZ_RELEASE_ASSERT(stackSize >= ...)
     * at ECX; measured 2026-12-06, builds 150-153). Reported from StackBase - 1 MB, Mozilla's JS limit (base + 40 KB)
     * still ends 0x8000 above the last usable byte; a larger stack (Pale Moon 35) keeps the full correction. */
    {   DWORD top = (DWORD)(ULONG_PTR)tib->StackBase, ub = alloc + KEX_STACK_DEAD;
        if (top - ub < 0x100000UL && top - alloc >= 0x100000UL) ub = top - 0x100000UL;
        return ub;
    }
}
static void stack_usable(LPCVOID a, PMEMORY_BASIC_INFORMATION m)
{
    DWORD alloc = (DWORD)(ULONG_PTR)m->AllocationBase, ub;
    if (!alloc || (ub = kex_stack_usable_base(alloc)) == alloc || (DWORD)(ULONG_PTR)a < ub) return;
    m->AllocationBase = (PVOID)(ULONG_PTR)ub;
    if ((DWORD)(ULONG_PTR)m->BaseAddress < ub) {
        DWORD end = (DWORD)(ULONG_PTR)m->BaseAddress + m->RegionSize;
        m->BaseAddress = (PVOID)(ULONG_PTR)ub; m->RegionSize = end - ub;
    }
}

SIZE_T KEXAPI kex_VirtualQuery(LPCVOID a, PMEMORY_BASIC_INFORMATION m, SIZE_T n)
{
    SIZE_T r; DWORD bp;
    kex_trace("VirtualQuery", (DWORD)(ULONG_PTR)a, (DWORD)n, 0, 0);
    VQ_SIZE(n);
    if (kex_peb_active() && (ULONG_PTR)a >= SYS_ARENA) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    { BOOL kex_alias_query(LPCVOID a, PMEMORY_BASIC_INFORMATION m);   /* shm_ext.c: KEXALIAS views */
      if (m && n >= sizeof(*m) && kex_alias_query(a, m)) return sizeof(*m); }
    r = VirtualQuery(a, m, n);
    if (r >= 0x18 && m && m->State == MEM_COMMIT && (bp = kex_bigsec_reported_protect(a)) != 0) {
        m->Protect = bp;                       /* a big-file section page: the section's protection */
        kex_trace("  bigsec reported protect", bp, 0, 0, 0);
    }
    if (m) fix_type(a, m, r);
    if (m && r >= sizeof(*m)) { stack_guard(a, m); stack_usable(a, m); }
    return r;
}

/* ---- build 217: functions that look into another process, when that process has ended.
 * Windows 98's VirtualQueryEx and VirtualProtectEx take KERNEL32's lock, fetch the first thread of the process and read through it without
 * asking whether there is one. A process that has ended has none: page fault in the caller at KERNEL32+152e5 with the lock held, and
 * Windows stood still when the caller's crash handler then waited for the Win16 lock (Chromium's crash handler looking at a child that had
 * just ended; probes/deadproc.c tries all such functions, only these two fault). The question is asked under the same lock, which is
 * kept until the call is over: the process cannot lose its last thread in between. NT fails with ERROR_ACCESS_DENIED.
 * A process that is just ending by itself: ExitProcess marks it, then waits for this lock, while the call waits for its thread. Windows' own
 * function hangs there (probes/conkill.c ask); a marked one is refused here, which leaves the moment between our look and the call. */
typedef void (WINAPI *SYSLEVEL)(void *);
static SYSLEVEL g_k32_enter, g_k32_leave; static BYTE *g_k32_lock;
BYTE *kex_k32_object(HANDLE h, int type); int kex_process_alive(HANDLE ph);           /* chrome_ext.c */
FARPROC kex_k32_ordinal(DWORD ord);                                                    /* fade_ext.c */
static BOOL k32_lock_found(void)
{
    static volatile LONG st;                             /* 0 not yet, 1 there, 2 not there */
    if (!st) {
        const BYTE *q = (const BYTE *)kex_sysproc("KERNEL32.DLL", "VirtualQueryEx"); BYTE *l = NULL; SYSLEVEL a, b; LONG ok = 2;
        /* push ebp / mov eax,[lock] / mov ebp,esp: the lock VirtualQueryEx itself takes */
        if (kex_is_win9x() && q && !IsBadReadPtr(q, 16) && q[0] == 0x55 && q[1] == 0xA1 && q[6] == 0x8B && q[7] == 0xEC && !IsBadReadPtr(*(void *const *)(q + 2), 4)) l = **(BYTE **const *)(q + 2);
        a = (SYSLEVEL)kex_k32_ordinal(97); b = (SYSLEVEL)kex_k32_ordinal(98);           /* _EnterSysLevel, _LeaveSysLevel */
        if (l && a && b && !IsBadReadPtr(l, 24) && l[0] == 4) { g_k32_lock = l; g_k32_enter = a; g_k32_leave = b; ok = 1; }
        InterlockedExchange((LONG *)&st, ok);
    }
    return st == 1;
}
/* 1 = may be called (KERNEL32's lock is held if *locked: give it back with target_leave), 0 = the process has ended */
static int target_enter(HANDLE h, BOOL *locked)
{
    BYTE *p, *th; DWORD *list; int ok = 1;
    *locked = FALSE;
    if (h == GetCurrentProcess()) return 1;
    if (!k32_lock_found()) return kex_process_alive(h) != 0;
    g_k32_enter(g_k32_lock); *locked = TRUE;
    if ((p = kex_k32_object(h, 6)) != NULL && !IsBadReadPtr(p, 0x54)) {                   /* not a process handle: Windows' answer */
        list = *(DWORD **)(p + 0x50);                                                     /* its threads: first node, thread record at +8 */
        th = list && !IsBadReadPtr(list, 12) && list[0] && !IsBadReadPtr((void *)(ULONG_PTR)list[0], 12) ? *(BYTE **)(ULONG_PTR)(list[0] + 8) : NULL;
        ok = th && !IsBadReadPtr(th, 0x58) && *(DWORD *)(th + 0x54);                      /* its ring-0 thread */
    }
    /* ExitProcess has begun there (it sets this bit, then waits for the lock we hold): the ring-0 half of the call waits for that thread to
     * run, for ever, and all of Windows with it. Our own process is allowed: this thread is running. */
    { BYTE *me; __asm__ volatile("movl %%fs:0x30, %0" : "=r"(me)); if (ok && p && p != me && !IsBadReadPtr(p, 0x54) && (p[0x22] & 0x80)) ok = 0; }
    if (!ok) { g_k32_leave(g_k32_lock); *locked = FALSE; }
    return ok;
}
static void target_leave(BOOL locked) { if (locked) { DWORD e = GetLastError(); g_k32_leave(g_k32_lock); SetLastError(e); } }
static SIZE_T query_ex(HANDLE h, LPCVOID a, PMEMORY_BASIC_INFORMATION m, SIZE_T n)
{
    BOOL l; SIZE_T r;
    if (!target_enter(h, &l)) { SetLastError(ERROR_ACCESS_DENIED); return 0; }
    r = VirtualQueryEx(h, a, m, n); target_leave(l);
    return r;
}
static BOOL protect_ex(HANDLE h, LPVOID a, SIZE_T n, DWORD prot, PDWORD old)
{
    BOOL l, r; DWORD was = 0;
    if (!target_enter(h, &l)) { SetLastError(ERROR_ACCESS_DENIED); return FALSE; }
    /* not the caller's pointer: Windows writes through it after giving back the lock once, and an exception for a bad one would leave us with ours held */
    r = VirtualProtectEx(h, a, n, prot, &was); target_leave(l);
    if (r) *old = was;
    return r;
}
static BOOL has_ended(HANDLE h) { BOOL l; if (!target_enter(h, &l)) { SetLastError(ERROR_ACCESS_DENIED); return TRUE; } target_leave(l); return FALSE; }

SIZE_T KEXAPI kex_VirtualQueryEx(HANDLE h, LPCVOID a, PMEMORY_BASIC_INFORMATION m, SIZE_T n)
{
    KEX_SELF(h);
    kex_trace("VirtualQueryEx", (DWORD)(ULONG_PTR)h, (DWORD)(ULONG_PTR)a, (DWORD)n, 0);
    VQ_SIZE(n);
    if (kex_peb_active() && (ULONG_PTR)a >= SYS_ARENA) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    { SIZE_T r = query_ex(h, a, m, n);
      if (m && h == GetCurrentProcess()) fix_type(a, m, r);
      return r; }
}

BOOL KEXAPI kex_ReadProcessMemory(HANDLE h, LPCVOID a, LPVOID buf, SIZE_T n, SIZE_T *done)
{
    KEX_SELF(h);
    kex_trace("ReadProcessMemory", (DWORD)(ULONG_PTR)h, (DWORD)(ULONG_PTR)a, (DWORD)n, 0);
    /* build 168: also NT's never-mapped first 64 KB - on Windows 98 it is the DOS memory every process can read, so
     * Crashpad read a NULL ProcessParameters pointer of another process as "valid" garbage instead of failing */
    if (kex_peb_active() && ((ULONG_PTR)a >= SYS_ARENA || (ULONG_PTR)a + n > SYS_ARENA || (ULONG_PTR)a + n < (ULONG_PTR)a ||
                             ((ULONG_PTR)a < 0x10000 && n))) {
        if (done) *done = 0;
        SetLastError(ERROR_PARTIAL_COPY); return FALSE;
    }
    return ReadProcessMemory(h, a, buf, n, done);
}

/* ---- build 131: VirtualAllocEx / VirtualFreeEx / VirtualProtectEx for ANOTHER process.
 * Windows 98 cannot allocate in or re-protect another process's private memory (KernelEx's VirtualAllocEx starts a
 * thread in the target; for a child still suspended it came back with shared-arena memory anyway, kextest [suspended
 * child]). Chromium's sandbox (Firefox 115 content processes) reserves 64 KB in the child it has just created, commits
 * its interception thunks there, writes them, and re-protects the child's code before patching it. Memory "of another
 * process" is therefore taken from the shared arena (visible to that process; reserve/commit/protect/release work there,
 * probes/lprobe.c, laa_ext.c), recorded with the target's id, and freed once the target has ended (Windows keeps
 * shared-arena memory after its process is gone). WriteProcessMemory may write into such blocks only; VirtualProtectEx of
 * other memory of another process changes nothing on 98 (its WriteProcessMemory ignores page protection) and reports
 * the current protection. */
#define XB_MAX 128
static struct { DWORD base, size, pid; } g_xb[XB_MAX];
static volatile LONG g_xb_lock;
DWORD kex_process_id(HANDLE process);                                    /* chrome_ext.c */
static BOOL pid_ended(DWORD pid)
{
    HANDLE p = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid); DWORD code = STILL_ACTIVE;
    if (!p) return TRUE;
    if (!GetExitCodeProcess(p, &code)) code = 0;
    CloseHandle(p);
    return code != STILL_ACTIVE;
}
static void xb_sweep(void)               /* blocks of processes that have ended (called with no lock held) */
{
    int i;
    for (i = 0; i < XB_MAX; i++) {
        DWORD b, pid;
        kex_spin_acquire(&g_xb_lock); b = g_xb[i].base; pid = g_xb[i].pid; InterlockedExchange(&g_xb_lock, 0);
        if (b && pid_ended(pid)) {
            kex_spin_acquire(&g_xb_lock);
            if (g_xb[i].base == b) { g_xb[i].base = g_xb[i].size = g_xb[i].pid = 0; InterlockedExchange(&g_xb_lock, 0); VirtualFree((LPVOID)(ULONG_PTR)b, 0, MEM_RELEASE); }
            else InterlockedExchange(&g_xb_lock, 0);
        }
    }
}
static BOOL xb_add(DWORD base, DWORD size, DWORD pid)
{
    int i; BOOL ok = FALSE;
    kex_spin_acquire(&g_xb_lock);
    for (i = 0; i < XB_MAX; i++) if (!g_xb[i].base) { g_xb[i].base = base; g_xb[i].size = size; g_xb[i].pid = pid; ok = TRUE; break; }
    InterlockedExchange(&g_xb_lock, 0);
    return ok;
}
static int xb_find(DWORD a, DWORD n, DWORD pid)   /* index of the recorded block of pid holding [a, a+n), or -1 */
{
    int i, r = -1;
    kex_spin_acquire(&g_xb_lock);
    for (i = 0; i < XB_MAX; i++)
        if (g_xb[i].base && g_xb[i].pid == pid && a >= g_xb[i].base && a - g_xb[i].base < g_xb[i].size && n <= g_xb[i].size - (a - g_xb[i].base)) { r = i; break; }
    InterlockedExchange(&g_xb_lock, 0);
    return r;
}
LPVOID KEXAPI kex_VirtualAlloc(LPVOID a, SIZE_T n, DWORD type, DWORD prot);
LPVOID KEXAPI kex_VirtualAllocEx(HANDLE hp, LPVOID a, SIZE_T n, DWORD type, DWORD prot)
{
    DWORD pid = kex_process_id(hp); LPVOID r;
    if (!pid) { SetLastError(ERROR_INVALID_HANDLE); return NULL; }
    if (pid == GetCurrentProcessId()) return kex_VirtualAlloc(a, n, type, prot);
    if (has_ended(hp)) return NULL;                               /* build 217: a block for a process that is gone */
    if (a) {                                                     /* inside a block this process gave the target */
        if (xb_find((DWORD)(ULONG_PTR)a, (DWORD)n, pid) < 0) { SetLastError(ERROR_INVALID_ADDRESS); return NULL; }
        return VirtualAlloc(a, n, type & (MEM_COMMIT | MEM_RESERVE), fix_protect(prot));
    }
    xb_sweep();
    r = VirtualAlloc(NULL, n, (type & (MEM_COMMIT | MEM_RESERVE)) | 0x08000000 /* VA_SHARED */, fix_protect(prot));
    if (!r) return NULL;
    if (!xb_add((DWORD)(ULONG_PTR)r, (DWORD)((n + 0xFFFF) & ~0xFFFFUL), pid)) { VirtualFree(r, 0, MEM_RELEASE); SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    kex_trace("VirtualAllocEx: another process's block in the shared arena (address, size, its process)", (DWORD)(ULONG_PTR)r, (DWORD)n, pid, 0);
    return r;
}
BOOL KEXAPI kex_VirtualFree(LPVOID a, SIZE_T n, DWORD type);
BOOL KEXAPI kex_VirtualFreeEx(HANDLE hp, LPVOID a, SIZE_T n, DWORD type)
{
    DWORD pid = kex_process_id(hp); int i;
    if (!pid) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    if (pid == GetCurrentProcessId()) return kex_VirtualFree(a, n, type);
    if ((i = xb_find((DWORD)(ULONG_PTR)a, (type & MEM_RELEASE) ? 1 : (DWORD)n, pid)) < 0) { SetLastError(ERROR_INVALID_ADDRESS); return FALSE; }
    if (type & MEM_RELEASE) {
        if (g_xb[i].base != (DWORD)(ULONG_PTR)a) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
        kex_spin_acquire(&g_xb_lock); g_xb[i].base = g_xb[i].size = g_xb[i].pid = 0; InterlockedExchange(&g_xb_lock, 0);
        return VirtualFree(a, 0, MEM_RELEASE);
    }
    return VirtualFree(a, n, type);
}
BOOL KEXAPI kex_VirtualProtectEx(HANDLE hp, LPVOID a, SIZE_T n, DWORD prot, PDWORD old)
{
    DWORD pid = kex_process_id(hp); MEMORY_BASIC_INFORMATION m; DWORD tmp;
    if (!pid) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    if (!old) old = &tmp;
    if (pid == GetCurrentProcessId()) return kex_VirtualProtect(a, n, prot, old);
    if (xb_find((DWORD)(ULONG_PTR)a, (DWORD)n, pid) >= 0) return VirtualProtect(a, n, fix_protect(prot), old);
    if (protect_ex(hp, a, n, fix_protect(prot), old)) return TRUE;
    if (has_ended(hp)) return FALSE;
    if (!query_ex(hp, a, &m, sizeof(m)) || m.State != MEM_COMMIT) { SetLastError(ERROR_INVALID_ADDRESS); return FALSE; }
    *old = m.Protect;                                               /* unchanged: see above */
    return TRUE;
}

BOOL KEXAPI kex_WriteProcessMemory(HANDLE h, LPVOID a, LPCVOID buf, SIZE_T n, SIZE_T *done)
{
    KEX_SELF(h);
    kex_trace("WriteProcessMemory", (DWORD)(ULONG_PTR)h, (DWORD)(ULONG_PTR)a, (DWORD)n, 0);
    if (kex_peb_active() && ((ULONG_PTR)a >= SHARED_ARENA || (ULONG_PTR)a + n > SHARED_ARENA) &&
        !((ULONG_PTR)a < SYS_ARENA && xb_find((DWORD)(ULONG_PTR)a, (DWORD)n, kex_process_id(h)) >= 0)) {   /* build 131 */
        BOOL kex_fpeb_write(DWORD pid, LPVOID a, LPCVOID buf, SIZE_T n);   /* chrome_ext.c: the PEB record of that process */
        if (kex_fpeb_write(kex_process_id(h), a, buf, n)) { if (done) *done = n; SetLastError(ERROR_SUCCESS); return TRUE; }
        {   static LONG nr; if (InterlockedIncrement(&nr) <= 10)
                kex_crashnote("WriteProcessMemory refused: shared arena (process, address, size, caller)", kex_process_id(h), (DWORD)(ULONG_PTR)a, (DWORD)n, (DWORD)(ULONG_PTR)__builtin_return_address(0)); }
        if (done) *done = 0;
        SetLastError(ERROR_NOACCESS); return FALSE;
    }
    {   /* M5 S2: what a broker writes into another process (Chromium's sandbox patches ntdll functions this way) */
        static LONG nw; DWORD pid = kex_process_id(h);
        if (pid && pid != GetCurrentProcessId() && kex_peb_active() && InterlockedIncrement(&nw) <= 60) {
            MEMORY_BASIC_INFORMATION m; char f[MAX_PATH], t[160]; int k, sl = -1; DWORD w0 = 0;
            t[0] = 0;
            if (n >= 4 && !IsBadReadPtr(buf, 4)) w0 = *(const DWORD *)buf;
            if (VirtualQuery(a, &m, sizeof(m)) && m.AllocationBase && m.Type == MEM_IMAGE && GetModuleFileNameA((HMODULE)m.AllocationBase, f, MAX_PATH)) {
                for (k = 0; f[k]; k++) if (f[k] == '\\') sl = k;
                lstrcpyA(t, "WriteProcessMemory into a module of another process (process, offset, size, first DWORD): "); lstrcpynA(t + lstrlenA(t), f + sl + 1, 40);
                kex_crashnote(t, pid, (DWORD)((ULONG_PTR)a - (ULONG_PTR)m.AllocationBase), (DWORD)n, w0);
            } else kex_crashnote("WriteProcessMemory into another process (process, address, size, first DWORD)", pid, (DWORD)(ULONG_PTR)a, (DWORD)n, w0);
        }
    }
    return WriteProcessMemory(h, a, buf, n, done);
}

/* trace only */
BOOL KEXAPI kex_GetThreadContext(HANDLE t, LPCONTEXT c) { kex_trace("GetThreadContext", (DWORD)(ULONG_PTR)t, c ? c->ContextFlags : 0, 0, 0); return GetThreadContext(t, c); }
BOOL KEXAPI kex_SetThreadContext(HANDLE t, const CONTEXT *c) { kex_trace("SetThreadContext", (DWORD)(ULONG_PTR)t, c ? c->ContextFlags : 0, 0, 0); return SetThreadContext(t, c); }
DWORD KEXAPI kex_SuspendThread(HANDLE t) { kex_trace("SuspendThread", (DWORD)(ULONG_PTR)t, 0, 0, 0); return SuspendThread(t); }
DWORD KEXAPI kex_ResumeThread(HANDLE t) { kex_trace("ResumeThread", (DWORD)(ULONG_PTR)t, 0, 0, 0); return ResumeThread(t); }
DWORD kex_pid_real(DWORD id);   /* pid_ext.c */
BOOL kex_tok_check_process(DWORD real_pid, DWORD desired);   /* token_ext.c (M5 S1) */
int kex_ntroute_open_pt(int thread, DWORD access, BOOL inh, DWORD id, HANDLE *out);   /* ntroute_ext.c (M5 S2) */
HANDLE KEXAPI kex_OpenProcess(DWORD acc, BOOL inh, DWORD pid) { HANDLE r; kex_trace("OpenProcess", acc, pid, 0, 0); if (kex_ntroute_open_pt(0, acc, inh, pid, &r)) return r; if (!kex_tok_check_process(kex_pid_real(pid), acc)) return NULL; r = OpenProcess(acc, inh, kex_pid_real(pid)); kex_trace("  ->", (DWORD)(ULONG_PTR)r, r ? 0 : GetLastError(), 0, 0); return r; }
BOOL KEXAPI kex_DeviceIoControl_0(HANDLE h, DWORD code, LPVOID in, DWORD nin, LPVOID out, DWORD nout, LPDWORD ret, LPOVERLAPPED ov)
{
    BOOL ok; int kex_link_ioctl(HANDLE h, DWORD code, LPVOID in, DWORD nin, LPVOID out, DWORD nout, LPDWORD ret, BOOL *ok);
    kex_trace("DeviceIoControl", (DWORD)(ULONG_PTR)h, code, nin, nout);
    if (kex_link_ioctl(h, code, in, nin, out, nout, ret, &ok)) return ok;     /* build 149: reparse points (link_ext.c) */
    return DeviceIoControl(h, code, in, nin, out, nout, ret, ov);
}
BOOL KEXAPI kex_FlushInstructionCache(HANDLE h, LPCVOID a, SIZE_T n) { kex_trace("FlushInstructionCache", (DWORD)(ULONG_PTR)h, (DWORD)(ULONG_PTR)a, (DWORD)n, 0); return FlushInstructionCache(h, a, n); }
DWORD_PTR KEXAPI kex_SetThreadAffinityMask(HANDLE t, DWORD_PTR m) { kex_trace("SetThreadAffinityMask", (DWORD)(ULONG_PTR)t, (DWORD)m, 0, 0); return SetThreadAffinityMask(t, m); }
BOOL KEXAPI kex_VirtualLock(LPVOID a, SIZE_T n) { kex_trace("VirtualLock", (DWORD)(ULONG_PTR)a, (DWORD)n, 0, 0); return VirtualLock(a, n); }
BOOL KEXAPI kex_VirtualUnlock(LPVOID a, SIZE_T n) { kex_trace("VirtualUnlock", (DWORD)(ULONG_PTR)a, (DWORD)n, 0, 0); return VirtualUnlock(a, n); }
LONG kex_view_release(LPCVOID a);   /* shm_ext.c */
BOOL kex_alias_release(LPCVOID a, void **view);   /* shm_ext.c */
BOOL KEXAPI kex_UnmapViewOfFile(LPCVOID a)
{
    LONG left; void *v; BOOL via_alias = FALSE;
    LONG kex_view_release2(LPCVOID a, BOOL via_alias);
    { BOOL kex_fview_unmap(LPCVOID a); if (kex_fview_unmap(a)) return TRUE; }   /* fview_ext.c: a private file view */
    { BOOL kex_imgsec_unmap(LPCVOID a); if (kex_imgsec_unmap(a)) return TRUE; } /* imgsec_ext.c: an image-layout view */
    if (kex_alias_release(a, &v)) {     /* a second view made by KEXALIAS.VXD: gone; now release the real one */
        kex_trace("UnmapViewOfFile (alias)", (DWORD)(ULONG_PTR)a, (DWORD)(ULONG_PTR)v, 0, 0);
        a = v; via_alias = TRUE;
    } else {
        LPCVOID kex_view_from_aligned(LPCVOID a);
        a = kex_view_from_aligned(a);   /* Chromium unmaps AlignDown(view, 64 KB) */
        {   /* build 149: an address INSIDE one of this process's views means that view (NT) - resolved before the
             * bookkeeping, which is kept per base: Windows 98's RSABASE.DLL maps a view and unmaps base+1 while it
             * loads; the record of the base stayed, the next section Windows 98 mapped at that address looked like
             * "the same section mapped twice" and got a KEXALIAS second view - whose writes FlushViewOfFile did not
             * write (Java: MappedByteBuffer.force() after SecureRandom had loaded RSABASE; probes/mapcoh.c) */
            MEMORY_BASIC_INFORMATION m;
            if (VirtualQuery(a, &m, sizeof(m)) && m.AllocationBase && m.AllocationBase != a && m.State == MEM_COMMIT &&
                kex_shm_in_view(m.AllocationBase, 1)) {
                kex_trace("UnmapViewOfFile: address inside a view - its base (address, base, caller, -)",
                          (DWORD)(ULONG_PTR)a, (DWORD)(ULONG_PTR)m.AllocationBase, (DWORD)(ULONG_PTR)__builtin_return_address(0), 0);
                a = m.AllocationBase;
            }
        }
    }
    left = kex_view_release2(a, via_alias);
    kex_trace("UnmapViewOfFile", (DWORD)(ULONG_PTR)a, (DWORD)left, 0, 0);
    if (left > 0) {                     /* another view of this address is still in use (shm_ext.c) */
        int kex_shm_refcounted(void);   /* build 37: Windows 98 counts real maps - give this one back */
        if (kex_shm_refcounted()) { BOOL kex_real_unmap(LPCVOID a); BOOL ok = kex_real_unmap(a); void kex_shm_note_unmap(BOOL ok); kex_shm_note_unmap(ok); }
        return TRUE;
    }
    {
        void kex_shm_note_unmap(BOOL ok);
        BOOL kex_real_unmap(LPCVOID a); BOOL ok = kex_real_unmap(a);
        /* build 147: NT unmaps the view that contains the address (MmUnmapViewOfSection takes any address inside it);
         * Windows 98 wants the exact base and says ERROR_INVALID_ADDRESS. Measured (KEXTRACE_mscorsvw, ngen install):
         * MapViewOfFile -> 84D9E000, then UnmapViewOfFile(84D9E001) failed with 487 - the view of the new native image
         * stayed mapped, so Windows 98 could not delete or move the file ("Failed to install image to native image
         * cache. Cannot delete file ...\Temp\...\mscorlib.dll", 0x800701E7) and no native image was ever stored.
         * Retried with the base of the view that contains the address (only when that base differs). */
        if (!ok && GetLastError() == ERROR_INVALID_ADDRESS) {
            MEMORY_BASIC_INFORMATION m;
            if (VirtualQuery(a, &m, sizeof(m)) && m.AllocationBase && m.AllocationBase != a && m.State == MEM_COMMIT &&
                kex_shm_in_view(m.AllocationBase, 1)) {   /* only a view this process mapped through kexnt */
                LPCVOID b = m.AllocationBase;
                kex_trace("UnmapViewOfFile: address inside a view - unmapping its base (address, base, caller, -)",
                          (DWORD)(ULONG_PTR)a, (DWORD)(ULONG_PTR)b, (DWORD)(ULONG_PTR)__builtin_return_address(0), 0);
                ok = kex_real_unmap(b);
                if (ok) { static LONG nn; if (InterlockedIncrement(&nn) <= 5)
                    kex_crashnote("UnmapViewOfFile with an address inside the view: its base unmapped as NT does (address, base, caller, -)",
                                  (DWORD)(ULONG_PTR)a, (DWORD)(ULONG_PTR)b, (DWORD)(ULONG_PTR)__builtin_return_address(0), 0); }
            }
        }
        kex_shm_note_unmap(ok);
        if (!ok) kex_trace("UnmapViewOfFile FAILED (view leaks)", (DWORD)(ULONG_PTR)a, GetLastError(), (DWORD)(ULONG_PTR)__builtin_return_address(0), 0);
        return ok;
    }
}
/* GetProcessTimes: proctime_ext.c */
