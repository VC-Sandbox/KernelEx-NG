/*
 * tebole_ext.c - Chromium's COM apartment check on Windows 98 (2026-12-12; approved by the project owner; no program
 * code is changed; KexNG\TebOleRedirect=0 turns it off).
 *
 * base::win::GetComApartmentTypeForThread() (base/win/com_init_util.cc) does not ask COM. It reads NT's
 * TEB->ReservedForOle directly and then the apartment flags 0Ch further on:
 *     55 89 E5 64 A1 18 00 00 00 8B 80 80 0F 00 00 85 C0 74 xx 8B 48 0C ...
 *     push ebp / mov ebp,esp / mov eax,fs:[18h] / mov eax,[eax+0F80h] / test eax,eax / jz / mov ecx,[eax+0Ch]
 * Windows 98's thread block is far smaller: TIB+0F80h is other kernel-heap memory (probes/teb0f80.c: zeros, stray
 * pointers, small numbers, uncommitted pages; never changed by COM). Chromium's component updater then fails
 * CHECK_EQ(GetComApartmentTypeForThread(), MTA) (delivery_optimization_downloader_win.cc:489, ~80 s after start) or
 * faults reading [small value + 0Ch] (the user's VM, CHROME.DLL+ad55be3 reading 00000010) - the whole browser dies.
 * No API call is involved and the memory is not kexnt's, so calls of the function are answered by kexnt instead -
 * without writing any program code (chrome.dll's code pages cannot be made writable on Windows 98: its VirtualProtect
 * blue-screens on this image, and VMM page bits do not stick on module pages). An execute breakpoint in DR3 of every
 * thread of the process stops each call at the function's first byte; the vectored handler answers with
 * kex_com_apartment - NT's answer from COM: 1 STA, 2 MTA, 0 none (Chromium's ComApartmentType; a thread without COM in
 * a process with an MTA is "none" there, as OleTlsData is NULL on NT) - and returns to the caller. Threads that exist
 * when the site is known are armed once (suspend, set DR3/DR7, resume); new threads are armed by kex_CreateThread
 * (yield_ext.c) before they run.
 *
 * Finding it costs nothing at load time: the function's RVA is kept in HKLM\Software\KernelEx\KexNG\TebOle under
 * "<TimeDateStamp>_<SizeOfImage>" of the module. The first time a module (32 MB or bigger, loaded through kexnt's
 * LoadLibrary) is seen, a below-normal-priority thread reads its FILE (not the mapped image: chrome.dll's code is 246 MB and
 * touching it would page all of it in) and stores the RVAs found (0 = none); that process is armed as soon as the
 * scan ends, later processes when the module loads. The bytes at the RVA are compared before a site is used.
 */
#include "kexnt_common.h"

void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);   /* crashlog_ext.c */
HRESULT KEXAPI kex_CoGetApartmentType(int *type, int *qual);              /* sysdll_ext.c */

#define TO_KEY "Software\\KernelEx\\KexNG\\TebOle"
#define TO_MAXSITES 4
#define TO_MINIMAGE 0x02000000UL

static const BYTE g_pat[] = { 0x55, 0x89, 0xE5, 0x64, 0xA1, 0x18, 0x00, 0x00, 0x00, 0x8B, 0x80, 0x80, 0x0F, 0x00, 0x00,
                              0x85, 0xC0, 0x74, 0x00 /* any */, 0x8B, 0x48, 0x0C };
#define PAT_ANY 18
static BOOL pat_at(const BYTE *p)
{
    int i;
    for (i = 0; i < (int)sizeof(g_pat); i++) if (i != PAT_ANY && p[i] != g_pat[i]) return FALSE;
    return TRUE;
}

/* The replacement: Chromium's ComApartmentType for the calling thread. cdecl, no arguments, like the original. */
static int __cdecl kex_com_apartment(void)
{
    int type, qual, r = 0; DWORD le = GetLastError();
    if (GetModuleHandleA("OLE32.DLL") && kex_CoGetApartmentType(&type, &qual) == S_OK) {
        if (type == 0 || type == 3) r = 1;                 /* APTTYPE_STA / APTTYPE_MAINSTA */
        else if (type == 1 && qual == 0) r = 2;            /* APTTYPE_MTA, joined explicitly */
    }                                                      /* implicit MTA / no COM: NONE, as NT's NULL OleTlsData */
    SetLastError(le);
    return r;
}

static int switch_on(void)
{
    static LONG on = -1;
    if (on < 0) {
        HKEY hk; DWORD v = 1, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "TebOleRedirect", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 1;
            RegCloseKey(hk);
        }
        on = v != 0;
    }
    return (int)on;
}

static void value_name(IMAGE_NT_HEADERS32 *nt, char *out)
{
    static const char hx[] = "0123456789abcdef"; DWORD a = nt->FileHeader.TimeDateStamp, b = nt->OptionalHeader.SizeOfImage; int i;
    for (i = 0; i < 8; i++) { out[i] = hx[(a >> (28 - 4 * i)) & 15]; out[9 + i] = hx[(b >> (28 - 4 * i)) & 15]; }
    out[8] = '_'; out[17] = 0;
}

/* ---- the breakpoint ---- */
#include <tlhelp32.h>
PVOID KEXAPI kex_AddVectoredExceptionHandler(ULONG first, PVECTORED_EXCEPTION_HANDLER fn);   /* veh_ext.c */
FARPROC kex_prev_impl(const char *dll, const char *name);                                    /* gdiguard_ext.c */
static volatile DWORD g_site;                      /* address of the function in this process, 0 = none */
static volatile LONG g_hits;

static LONG CALLBACK tebole_veh(PEXCEPTION_POINTERS ep)
{
    PCONTEXT c = ep->ContextRecord;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP || !g_site || c->Eip != g_site) return EXCEPTION_CONTINUE_SEARCH;
    c->Eax = (DWORD)kex_com_apartment();
    c->Eip = *(DWORD *)c->Esp;                     /* return to the caller (cdecl, no arguments) */
    c->Esp += 4;
    c->Dr6 = 0;
    if (InterlockedIncrement(&g_hits) <= 3)
        kex_crashnote("Chromium's COM apartment check answered by kexnt (answer, caller, thread, hit)", c->Eax, c->Eip, GetCurrentThreadId(), (DWORD)g_hits);
    return EXCEPTION_CONTINUE_EXECUTION;
}

static BOOL arm(HANDLE h)
{
    CONTEXT c; DWORD site = g_site;
    if (!site) return FALSE;
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(h, &c)) return FALSE;
    c.Dr3 = site;
    c.Dr7 = (c.Dr7 & ~(0xFUL << 28)) | (1UL << 6);  /* L3 on; R/W3 = 00 (execute), LEN3 = 00 */
    c.Dr6 = 0;
    return SetThreadContext(h, &c);
}

/* yield_ext.c kex_CreateThread: the thread was created suspended; arm it before it runs. */
BOOL kex_tebole_active(void) { return g_site != 0; }
void kex_tebole_new_thread(HANDLE h)
{
    static LONG n, bad;
    if (!arm(h)) { if (InterlockedIncrement(&bad) <= 5) kex_crashnote("Chromium's COM apartment check: a new thread could not be armed (error, site, -, -)", GetLastError(), g_site, 0, 0); }
    else if (InterlockedIncrement(&n) == 1 || n == 20 || n == 100) kex_crashnote("Chromium's COM apartment check: new threads armed so far (count, site, -, -)", (DWORD)n, g_site, 0, 0);
}

typedef HANDLE (WINAPI *T_OT)(DWORD, BOOL, DWORD);
static DWORD WINAPI arm_existing(LPVOID p)
{
    static T_OT ot; HANDLE s; THREADENTRY32 te; DWORD me = GetCurrentThreadId(), pid = GetCurrentProcessId(); int n = 0, ok = 0;
    (void)p;
    if (!ot) ot = (T_OT)(void *)kex_prev_impl("KERNEL32.DLL", "OpenThread");
    if (!ot || (s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)) == INVALID_HANDLE_VALUE) return 0;
    te.dwSize = sizeof(te);
    if (Thread32First(s, &te)) do {
        HANDLE h;
        if (te.th32OwnerProcessID != pid || te.th32ThreadID == me) continue;
        if (!(h = ot(THREAD_ALL_ACCESS, FALSE, te.th32ThreadID))) continue;
        n++;
        if (SuspendThread(h) != (DWORD)-1) { ok += arm(h) ? 1 : 0; ResumeThread(h); }
        CloseHandle(h);
    } while (Thread32Next(s, &te));
    CloseHandle(s);
    kex_crashnote("Chromium's COM apartment check: threads armed (site, threads, armed, -)", g_site, (DWORD)n, (DWORD)ok, 0);
    return 0;
}

static void use_sites(BYTE *base, const DWORD *rva, int n, int cached)
{
    static LONG veh_added; int i; DWORD tid; HANDLE t;
    for (i = 0; i < n; i++) {
        BYTE *f = base + rva[i];
        if (!rva[i] || IsBadReadPtr(f, sizeof(g_pat)) || !pat_at(f)) {
            kex_crashnote("Chromium's COM apartment check: bytes at the cached place differ - not used (address, rva, from cache, -)",
                          (DWORD)(ULONG_PTR)f, rva[i], (DWORD)cached, 0);
            continue;
        }
        if (InterlockedExchange(&veh_added, 1) == 0) kex_AddVectoredExceptionHandler(1, tebole_veh);
        g_site = (DWORD)(ULONG_PTR)f;               /* one site (Chromium has one); DR3 */
        kex_crashnote("Chromium's COM apartment check will be answered by kexnt (address, rva, from cache, -)", g_site, rva[i], (DWORD)cached, 0);
        /* the current thread cannot set its own debug registers: a helper arms every thread, this one included */
        t = CreateThread(NULL, 0, arm_existing, NULL, 0, &tid);
        if (t) CloseHandle(t);
        return;
    }
}

/* ---- the one-time file scan ---- */
typedef struct { BYTE *base; char path[MAX_PATH]; char name[24]; } SCANJOB;

static DWORD off_to_rva(IMAGE_NT_HEADERS32 *nt, DWORD off)
{
    IMAGE_SECTION_HEADER *s = IMAGE_FIRST_SECTION(nt); int i;
    for (i = 0; i < nt->FileHeader.NumberOfSections; i++)
        if (off >= s[i].PointerToRawData && off < s[i].PointerToRawData + s[i].SizeOfRawData &&
            (s[i].Characteristics & IMAGE_SCN_MEM_EXECUTE))
            return s[i].VirtualAddress + (off - s[i].PointerToRawData);
    return 0;
}

static DWORD WINAPI scan_thread(LPVOID p)
{
    SCANJOB *j = (SCANJOB *)p; HANDLE f, mx; DWORD rva[TO_MAXSITES], got, pos = 0, t0 = GetTickCount(); int n = 0, k;
    IMAGE_NT_HEADERS32 *nt = (IMAGE_NT_HEADERS32 *)(j->base + ((IMAGE_DOS_HEADER *)j->base)->e_lfanew);
    enum { CH = 1 << 20, OV = sizeof(g_pat) - 1 };
    BYTE *buf;
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);   /* idle never ran while Chrome was busy */
    kex_crashnote("TebOle scan started (image base, image size)", (DWORD)(ULONG_PTR)j->base, nt->OptionalHeader.SizeOfImage, 0, 0);
    mx = CreateMutexA(NULL, FALSE, "KexNG_TebOleScan");                   /* one scan at a time, machine-wide */
    if (mx) WaitForSingleObject(mx, INFINITE);
    {   HKEY hk; DWORD tp, sz = sizeof(rva);                                /* another process finished it meanwhile? */
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, TO_KEY, 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
            LONG r = RegQueryValueExA(hk, j->name, NULL, &tp, (BYTE *)rva, &sz);
            RegCloseKey(hk);
            if (r == ERROR_SUCCESS && tp == REG_BINARY && sz >= 4) { use_sites(j->base, rva, (int)(sz / 4), 1); goto done; }
        }
    }
    buf = (BYTE *)VirtualAlloc(NULL, CH + OV, MEM_COMMIT, PAGE_READWRITE);
    f = CreateFileA(j->path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (!buf || f == INVALID_HANDLE_VALUE) {
        kex_crashnote("TebOle scan: cannot read the module file (error)", GetLastError(), 0, 0, 0);
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
        if (buf) VirtualFree(buf, 0, MEM_RELEASE);
        goto done;
    }
    {   DWORD keep = 0;
        while (ReadFile(f, buf + keep, CH, &got, NULL) && got) {
            DWORD avail = keep + got, i;
            for (i = 0; i + sizeof(g_pat) <= avail; i++) {
                if (buf[i] != 0x55 || buf[i + 3] != 0x64 || !pat_at(buf + i)) continue;
                if (n < TO_MAXSITES) { DWORD r = off_to_rva(nt, pos - keep + i); if (r) rva[n++] = r; }
            }
            keep = avail < OV ? avail : OV;
            memmove(buf, buf + avail - keep, keep);
            pos += got;
        }
    }
    CloseHandle(f); VirtualFree(buf, 0, MEM_RELEASE);
    if (!n) rva[n++] = 0;                                                    /* scanned, nothing: remember that too */
    {   HKEY hk; DWORD disp;
        if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, TO_KEY, 0, NULL, 0, KEY_SET_VALUE, NULL, &hk, &disp) == ERROR_SUCCESS) {
            RegSetValueExA(hk, j->name, 0, REG_BINARY, (const BYTE *)rva, (DWORD)(n * 4));
            RegCloseKey(hk);
        }
    }
    kex_crashnote("TebOle scan done (module bytes read, sites, first rva, ms)", pos, (DWORD)(rva[0] ? n : 0), rva[0], GetTickCount() - t0);
    for (k = 0; k < n; k++) if (rva[k]) { use_sites(j->base, rva, n, 0); break; }
done:
    if (mx) { ReleaseMutex(mx); CloseHandle(mx); }
    HeapFree(GetProcessHeap(), 0, j);
    return 0;
}

/* ---- build 216: the same check built into other functions ----
 * Microsoft Edge 159's msedge.dll has nine copies inside larger functions (msedge.dll+75568f5 read 0000100c on a pool
 * thread and the browser ended), all of the form
 *     mov eax,fs:[18h] / mov eax,[eax+0F80h] / test eax,eax / jz none / <read of [eax+0Ch]>
 * More places than there are debug registers, so the read is answered where it faults: EAX is pointed at a block that has
 * at +0Ch the flags NT's COM keeps for this apartment, and the instruction runs again. Only that exact sequence, in a
 * module of TO_MINIMAGE or more, is answered. Limit: when TIB+0F80h happens to hold a readable address nothing faults
 * and the program sees those flags. */
static volatile BYTE *g_big[4]; static DWORD g_bigsize[4]; static volatile LONG g_nbig;
static LONG CALLBACK teboleread_veh(PEXCEPTION_POINTERS ep)
{
    static DWORD blk[3][8] = { { 0 }, { 0, 0, 0, 0x80 }, { 0, 0, 0, 0x140 } };   /* none, STA, MTA */
    static const BYTE load[] = { 0x8B, 0x80, 0x80, 0x0F, 0x00, 0x00, 0x85, 0xC0 };
    static LONG hits;
    PCONTEXT c = ep->ContextRecord; const BYTE *ip = (const BYTE *)c->Eip, *q; int i, k, back, type;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || ep->ExceptionRecord->NumberParameters < 2 ||
        ep->ExceptionRecord->ExceptionInformation[0] != 0 || ep->ExceptionRecord->ExceptionInformation[1] != c->Eax + 0x0C) return EXCEPTION_CONTINUE_SEARCH;
    for (i = 0; i < g_nbig && i < 4; i++)
        if (g_big[i] && (DWORD)(ip - (const BYTE *)g_big[i]) - 0x1000 < g_bigsize[i] - 0x2000) break;
    if (i >= g_nbig || i >= 4) return EXCEPTION_CONTINUE_SEARCH;
    if ((ip[1] & 0xC7) != 0x40 || ip[2] != 0x0C) return EXCEPTION_CONTINUE_SEARCH;       /* modrm [eax+disp8], disp 0Ch */
    for (back = 10; back <= 24; back++) {                                                 /* jz short or near, then up to 8 bytes */
        q = ip - back;
        for (k = 0; k < (int)sizeof(load) && q[k] == load[k]; k++) ;
        if (k == (int)sizeof(load) && (q[8] == 0x74 || (q[8] == 0x0F && q[9] == 0x84))) break;
    }
    if (back > 24) return EXCEPTION_CONTINUE_SEARCH;
    type = kex_com_apartment();
    if (InterlockedIncrement(&hits) <= 5)
        kex_crashnote("COM apartment read from the NT thread block answered by kexnt (0 none 1 STA 2 MTA, address, value there, thread)", (DWORD)type, c->Eip, c->Eax, GetCurrentThreadId());
    c->Eax = (DWORD)(ULONG_PTR)blk[type];
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void watch_reads(BYTE *base, DWORD size)
{
    static LONG added; int i; LONG n;
    for (i = 0; i < g_nbig && i < 4; i++) if (g_big[i] == base) return;
    if (g_nbig >= 4) return;
    n = g_nbig; g_bigsize[n] = size; g_big[n] = base; g_nbig = n + 1;       /* called under the loader's lock */
    if (InterlockedExchange(&added, 1) == 0) kex_AddVectoredExceptionHandler(1, teboleread_veh);
}

/* veh_ext.c, DLL-entry hook: before Windows runs the module's DllMain(PROCESS_ATTACH). */
void kex_tebole_module(BYTE *base, IMAGE_NT_HEADERS32 *nt, const char *path)
{
    char name[24]; DWORD rva[TO_MAXSITES], tp, sz = sizeof(rva); HKEY hk; LONG r = ERROR_FILE_NOT_FOUND;
    if (!base || !nt || nt->OptionalHeader.SizeOfImage < TO_MINIMAGE || !path) return;
    if (!switch_on()) return;
    watch_reads(base, nt->OptionalHeader.SizeOfImage);
    value_name(nt, name);
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, TO_KEY, 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
        r = RegQueryValueExA(hk, name, NULL, &tp, (BYTE *)rva, &sz);
        RegCloseKey(hk);
    }
    if (r == ERROR_SUCCESS && tp == REG_BINARY && sz >= 4) {
        if (rva[0]) use_sites(base, rva, (int)(sz / 4), 1);
        return;
    }
    {   SCANJOB *j = (SCANJOB *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(SCANJOB)); HANDLE t; DWORD tid;
        if (!j) return;
        j->base = base; lstrcpynA(j->path, path, MAX_PATH); lstrcpyA(j->name, name);
        t = CreateThread(NULL, 0, scan_thread, j, 0, &tid);               /* Windows 98 refuses a NULL thread id (87) */
        if (t) CloseHandle(t);
        else { kex_crashnote("TebOle scan thread not started (error)", GetLastError(), 0, 0, 0); HeapFree(GetProcessHeap(), 0, j); }
    }
}
