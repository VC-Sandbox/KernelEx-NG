/* arenawr.c: M5 / S4 spike - does Windows 98's KERNEL32 write the shared arena (80000000h-BFFFFFFFh) for an ordinary
 * Win32 call of a program? S4's design (shared arena read-only for a sandboxed context, writes by KERNEL32 accepted
 * by a fault handler) costs one fault per such write; this measures how many of the calls a program makes all the
 * time write there, and how many bytes.
 * For each call: snapshot of the calling thread's KERNEL32 objects (the page(s) holding the TIB at fs:[18h], i.e. the
 * thread database, and the page holding the process database) before and after, 10 repetitions; a call "writes" when
 * a byte there changed that a no-op call does not change. Also: the time of a guarded-page fault round trip in this
 * process (PAGE_GUARD on a private page, caught by a vectored handler), the cost a fault per write would add.
 * Build: i686-w64-mingw32-gcc -O1 -o ARENAWR.EXE arenawr.c -Wl,--major-subsystem-version,6
 *        -Wl,--minor-subsystem-version,0     usage: ARENAWR <log> */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static FILE *lg;
static BYTE *tib_page, *pdb_page;
static BYTE s1[3][4096], s2[3][4096];
static BYTE *pages[3]; static int npages;

static void snap(BYTE s[3][4096]) { int i; for (i = 0; i < npages; i++) memcpy(s[i], pages[i], 4096); }
static int diff(void) { int i, k, n = 0; for (i = 0; i < npages; i++) for (k = 0; k < 4096; k++) if (s1[i][k] != s2[i][k]) n++; return n; }

static HANDLE g_ev; static CRITICAL_SECTION g_cs; static DWORD g_tls; static HANDLE g_heap;
static void c_noop(void) { }
static void c_getlasterror(void) { (void)GetLastError(); }
static DWORD g_v; static void c_setlasterror(void) { SetLastError(0x1000 + (++g_v)); }
static void c_setlasterror0(void) { SetLastError(0); }
static void c_tickcount(void) { (void)GetTickCount(); }
static void c_tlsget(void) { (void)TlsGetValue(g_tls); }
static void c_tlsset(void) { TlsSetValue(g_tls, (LPVOID)GetTickCount()); }
static void c_cs(void) { EnterCriticalSection(&g_cs); LeaveCriticalSection(&g_cs); }
static void c_heap(void) { void *p = HeapAlloc(g_heap, 0, 64); HeapFree(g_heap, 0, p); }
static void c_setevent(void) { SetEvent(g_ev); ResetEvent(g_ev); }
static void c_wait0(void) { SetLastError(77); WaitForSingleObject((HANDLE)0x12345678, 0); }   /* fails: sets the last error */
static void c_valloc(void) { void *p = VirtualAlloc(NULL, 65536, MEM_COMMIT, PAGE_READWRITE); VirtualFree(p, 0, MEM_RELEASE); }
static void c_createclose(void) { HANDLE h = CreateEventA(NULL, FALSE, FALSE, NULL); CloseHandle(h); }
static void c_openfail(void) { HANDLE h; SetLastError(0); h = CreateFileA("C:\\NO\\SUCH\\FILE.TXT", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL); if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
static void c_sleep0(void) { Sleep(0); }
static void c_qpc(void) { LARGE_INTEGER t; QueryPerformanceCounter(&t); }
static void c_interlocked(void) { static volatile LONG v; InterlockedIncrement(&v); }
static void c_gmh(void) { (void)GetModuleHandleA("KERNEL32.DLL"); }

static volatile LONG g_faults; static BYTE *g_fp;
static LONG CALLBACK veh(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && g_fp && (BYTE *)e->ExceptionRecord->ExceptionInformation[1] == g_fp) {
        DWORD o; g_faults++; VirtualProtect(g_fp, 4096, PAGE_READWRITE, &o); return EXCEPTION_CONTINUE_EXECUTION; }
    return EXCEPTION_CONTINUE_SEARCH;
}

int main(int argc, char **argv)
{
    static const struct { const char *n; void (*f)(void); } c[] = {
        { "(no call)", c_noop }, { "GetLastError", c_getlasterror }, { "SetLastError(changing value)", c_setlasterror }, { "SetLastError(0)", c_setlasterror0 },
        { "GetTickCount", c_tickcount }, { "TlsGetValue", c_tlsget }, { "TlsSetValue", c_tlsset }, { "Enter+LeaveCriticalSection", c_cs },
        { "HeapAlloc+HeapFree", c_heap }, { "SetEvent+ResetEvent", c_setevent }, { "WaitForSingleObject(bad handle)", c_wait0 },
        { "VirtualAlloc+VirtualFree", c_valloc }, { "CreateEvent+CloseHandle", c_createclose }, { "CreateFile (fails)", c_openfail },
        { "Sleep(0)", c_sleep0 }, { "QueryPerformanceCounter", c_qpc }, { "InterlockedIncrement", c_interlocked }, { "GetModuleHandleA", c_gmh },
    };
    DWORD tib, pdbp = 0, i, k, writes = 0, calls = 0; int base;
    if (!(lg = fopen(argc > 1 ? argv[1] : "ARENAWR.TXT", "w"))) return 1;
    __asm__ volatile ("mov %%fs:0x18, %0" : "=r"(tib));
    tib_page = (BYTE *)(tib & ~0xFFFUL);
    {   /* Windows 98: the TIB's process field (fs:[30h]) points at the process database */
        DWORD p; __asm__ volatile ("mov %%fs:0x30, %0" : "=r"(p)); pdbp = p; pdb_page = (BYTE *)(p & ~0xFFFUL); }
    pages[npages++] = tib_page; pages[npages++] = tib_page + 4096;
    if (pdb_page != tib_page && pdb_page != tib_page + 4096) pages[npages++] = pdb_page;
    fprintf(lg, "TIB (fs:18h) %08lx -> thread database pages %08lx,+1000h; process database (fs:30h) %08lx\n", tib, (DWORD)tib_page, pdbp);
    fprintf(lg, "  in the shared arena (80000000h-BFFFFFFFh): TIB %s, process database %s\n",
            tib >= 0x80000000UL && tib < 0xC0000000UL ? "YES" : "no", pdbp >= 0x80000000UL && pdbp < 0xC0000000UL ? "YES" : "no");
    g_ev = CreateEventA(NULL, TRUE, FALSE, NULL); InitializeCriticalSection(&g_cs); g_tls = TlsAlloc(); g_heap = GetProcessHeap();
    for (i = 0; i < sizeof(c) / sizeof(c[0]); i++) c[i].f();          /* warm up (first calls allocate) */
    for (i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        int maxd = 0, nw = 0;
        for (k = 0; k < 10; k++) {
            int d0, d;
            snap(s1); c_noop(); snap(s2); d0 = diff();
            snap(s1); c[i].f(); snap(s2); d = diff();
            if (d > d0) { nw++; if (d - d0 > maxd) maxd = d - d0; }
        }
        fprintf(lg, "  %-28s writes KERNEL32 thread/process objects in %2d of 10 calls (up to %d bytes)\n", c[i].n, nw, maxd);
        if (i) { calls++; if (nw >= 5) writes++; }
    }
    fprintf(lg, "calls that write the shared arena: %lu of %lu kinds\n", writes, calls);
    {   /* fault round trip: a write to a read-only private page, a vectored handler makes it writable and continues -
         * the least a write fault that S4's handler accepts costs (it would also have to judge the address) */
        typedef PVOID (WINAPI *T_AVEH)(ULONG, PVECTORED_EXCEPTION_HANDLER);
        T_AVEH av = (T_AVEH)(void *)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), "AddVectoredExceptionHandler");
        BYTE *p = VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_READWRITE); DWORD old, t0, t1, u0, u1, n = 20000;
        if (av && p) {
            av(1, veh); g_fp = p;
            t0 = GetTickCount();
            for (k = 0; k < n; k++) { VirtualProtect(p, 4096, PAGE_READONLY, &old); ((volatile BYTE *)p)[0] = (BYTE)k; }
            t1 = GetTickCount();
            u0 = GetTickCount(); for (k = 0; k < n; k++) { VirtualProtect(p, 4096, PAGE_READONLY, &old); VirtualProtect(p, 4096, PAGE_READWRITE, &old); } u1 = GetTickCount();
            fprintf(lg, "write fault round trip (read-only page + vectored handler, %lu faults): %lu ms; the same VirtualProtect calls without a fault %lu ms -> %.2f us per fault\n",
                    (DWORD)g_faults, t1 - t0, u1 - u0, g_faults ? 1000.0 * (double)((long)(t1 - t0) - (long)(u1 - u0)) / g_faults : 0.0);
        } else fprintf(lg, "no vectored handlers here\n");
    }
    (void)base;
    fclose(lg);
    return 0;
}
