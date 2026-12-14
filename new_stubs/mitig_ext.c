/*
 * mitig_ext.c - M5 / S6: process mitigation policies that kexnt really enforces (KexNG\SandboxEnforce=1).
 *
 * SetProcessMitigationPolicy used to refuse everything with ERROR_NOT_SUPPORTED - the truth on Windows 98, but
 * Chromium's browser CHECKs some of these calls (sandbox/win/src/process_mitigations.cc:88) once its sandbox is on.
 * A policy is accepted here only when kexnt enforces it; everything else keeps the honest refusal, and
 * GetProcessMitigationPolicy reports exactly what is in force.
 *   ProcessStrictHandleCheckPolicy (3): using an invalid handle raises STATUS_INVALID_HANDLE (0xC0000008), as NT does
 *     with RaiseExceptionOnInvalidHandleReference. Enforced where programs pass handles through kexnt: CloseHandle and
 *     DuplicateHandle (source handle in this process). HandleExceptionsPermanentlyEnabled cannot be undone.
 *   ProcessDynamicCodePolicy (2, Arbitrary Code Guard), flag ProhibitDynamicCode (AllowRemoteDowngrade accepted, as
 *     only another process could use it): enforced at the API level only, switch KexNG\SandboxACG (default 1; 0 =
 *     refused as before). With it on, kexnt refuses with ERROR_DYNAMIC_CODE_BLOCKED (1655), as NT does:
 *       - VirtualAlloc(Ex)/NtAllocateVirtualMemory with an executable protection in this process;
 *       - VirtualProtect(Ex)/NtProtectVirtualMemory that makes a page executable that is not executable now, makes it
 *         writable and executable, or makes executable code (an executable section of a loaded image, or a page
 *         that holds an executable protection) writable;
 *       - MapViewOfFile(Ex) with FILE_MAP_EXECUTE / NtMapViewOfSection with an executable protection of a section
 *         that is not an image.
 *     THE GAP: Windows 98 paging has no NX bit, so every readable page can be executed. Code that writes bytes into
 *     ordinary memory and jumps there still runs; ACG here closes the API routes only. Nothing reports otherwise:
 *     sbxprobe keeps that attack marked "not blocked". AllowThreadOptOut and AuditProhibitDynamicCode are refused.
 *   ProcessSignaturePolicy (8), flag MicrosoftSignedOnly: switch KexNG\SandboxSigPolicy (default 1; 0 = refused as
 *     before). Windows 98 cannot verify Authenticode (no SHA-256), so kexnt does NOT check signatures. It enforces a
 *     location rule instead: from then on a new image (LoadLibrary*, LdrLoadDll, CreateFileMapping(SEC_IMAGE), and
 *     the static imports of a DLL being loaded) may come only from the Windows folder, the SYSTEM folder or the
 *     KernelEx folder (InstallDir), each without subfolders; anything else fails with ERROR_INVALID_IMAGE_HASH (577) /
 *     STATUS_INVALID_IMAGE_HASH (0xC0000428), as NT does for an unsigned image. Images already loaded stay usable, and
 *     data-file loads are not images. What this stops is the policy's purpose: a sandboxed process loading a DLL from
 *     anywhere it (or an attacker) can write - the sandbox token denies writes to those three folders. What it does
 *     not do: a file in those folders is trusted whoever signed it. GetProcessMitigationPolicy reports flag 1.
 *     StoreSignedOnly and the audit modes are refused.
 * Not enforced (refused): DEP (no NX bit on Windows 98 paging), CFG, CET shadow stacks and the rest until their phase
 * of M5 implements them.
 * With SandboxEnforce=0 the previous answers stay (every policy refused, every policy reported off).
 */
#include "kexnt_common.h"

int kex_tok_on(void);
DWORD KEXAPI kex_GetThreadId(HANDLE thread);   /* chrome_ext.c (not in Windows 98 KERNEL32) */
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);

static volatile LONG g_strict;            /* bit 0 raise on invalid handle, bit 1 permanent */
static volatile LONG g_acg;               /* ProcessDynamicCodePolicy flags in force (bit 0 ProhibitDynamicCode, bit 1 AllowThreadOptOut) */
/* ThreadDynamicCodePolicy: a thread's opt-out (SetThreadInformation class 2 = 1), honoured only while the process policy
 * has AllowThreadOptOut - as on NT. Chromium's browser process asks for ACG with thread opt-out (feature
 * BrowserDynamicCodeDisabled) and CHECKs the result: refusing it ended the browser before its first window. */
static int acg_switch(void); static void note(const char *what, DWORD a, DWORD b, DWORD c);
static DWORD g_optout_tls = TLS_OUT_OF_INDEXES; static volatile LONG g_optout_init;
static int thread_opted_out(void)
{
    if (!(g_acg & 2) || g_optout_tls == TLS_OUT_OF_INDEXES) return 0;
    return TlsGetValue(g_optout_tls) != NULL;
}
/* sysinfo_ext.c: SetThreadInformation(ThreadDynamicCodePolicy) for the calling thread; 0 = not handled here */
int kex_mitig_thread_optout(HANDLE h, LPVOID info, DWORD size, BOOL *ok)
{
    if (!acg_switch() || !kex_tok_on()) return 0;
    if (size != sizeof(DWORD) || (*(DWORD *)info & ~1UL)) { SetLastError(ERROR_INVALID_PARAMETER); *ok = FALSE; return 1; }
    if (h != GetCurrentThread() && kex_GetThreadId(h) != GetCurrentThreadId()) { SetLastError(ERROR_NOT_SUPPORTED); *ok = FALSE; return 1; }
    if (InterlockedCompareExchange(&g_optout_init, 1, 0) == 0) { g_optout_tls = TlsAlloc(); InterlockedExchange(&g_optout_init, 2); }
    else while (g_optout_init == 1) Sleep(0);
    if (g_optout_tls == TLS_OUT_OF_INDEXES) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); *ok = FALSE; return 1; }
    TlsSetValue(g_optout_tls, (LPVOID)(ULONG_PTR)(*(DWORD *)info & 1));
    note("--- ACG: thread dynamic-code opt-out set (value, process flags, thread)", *(DWORD *)info, (DWORD)g_acg, GetCurrentThreadId());
    *ok = TRUE; return 1;
}
int kex_mitig_thread_optout_get(void) { return g_optout_tls != TLS_OUT_OF_INDEXES && TlsGetValue(g_optout_tls) != NULL; }
static volatile LONG g_sig;               /* ProcessSignaturePolicy flags in force (bit 0 MicrosoftSignedOnly) */
#define K_ERROR_INVALID_IMAGE_HASH 577
#define K_ERROR_DYNAMIC_CODE_BLOCKED 1655
#define K_FILE_MAP_EXECUTE 0x20

static int acg_switch(void)               /* KexNG\SandboxACG, default on */
{
    static LONG v = -1;
    if (v < 0) {
        HKEY k; DWORD d = 1, n = sizeof(d);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
            if (RegQueryValueExA(k, "SandboxACG", NULL, NULL, (BYTE *)&d, &n) != ERROR_SUCCESS) d = 1;
            RegCloseKey(k);
        }
        v = d != 0;
    }
    return (int)v;
}

static int sig_switch(void)               /* KexNG\SandboxSigPolicy, default on */
{
    static LONG v = -1;
    if (v < 0) {
        HKEY k; DWORD d = 1, n = sizeof(d);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
            if (RegQueryValueExA(k, "SandboxSigPolicy", NULL, NULL, (BYTE *)&d, &n) != ERROR_SUCCESS) d = 1;
            RegCloseKey(k);
        }
        v = d != 0;
    }
    return (int)v;
}

static void note(const char *what, DWORD a, DWORD b, DWORD c)
{
    static LONG n;
    if (InterlockedIncrement(&n) <= 30) kex_crashnote(what, a, b, c, 0);
}

/* sysinfo_ext.c: SetProcessMitigationPolicy with the switch on */
BOOL kex_mitig_set(int policy, PVOID buf, SIZE_T len)
{
    if (!buf || IsBadReadPtr(buf, len)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    switch (policy) {
    case 3: {                             /* ProcessStrictHandleCheckPolicy */
        DWORD f;
        if (len != sizeof(DWORD)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
        f = *(DWORD *)buf;
        if (f & ~3UL) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
        if ((g_strict & 2) && !(f & 1)) { SetLastError(ERROR_ACCESS_DENIED); return FALSE; }   /* permanent: cannot be turned off */
        InterlockedExchange(&g_strict, (LONG)(f | (g_strict & 2)));
        note("--- mitigation applied: strict handle checks (flags, -, -)", f, 0, 0);
        return TRUE;
    }
    case 2: {                             /* ProcessDynamicCodePolicy (ACG), API level only - see the header */
        DWORD f;
        if (len != sizeof(DWORD)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
        f = *(DWORD *)buf;
        if (!acg_switch() || (f & ~7UL)) break;              /* audit mode: not modelled -> refused */
        if ((g_acg & 1) && !(f & 1)) { SetLastError(ERROR_ACCESS_DENIED); return FALSE; }   /* cannot be turned off */
        InterlockedExchange(&g_acg, (LONG)f);
        note("--- mitigation applied: dynamic code (ACG) prohibited at API level, no NX on Windows 98 (flags, -, -)", f, 0, 0);
        return TRUE;
    }
    case 8: {                             /* ProcessSignaturePolicy: location rule, not a signature check - see the header */
        DWORD f;
        if (len != sizeof(DWORD)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
        f = *(DWORD *)buf;
        if (!sig_switch() || (f & ~1UL)) break;              /* StoreSignedOnly / opt-in / audit modes: refused */
        if ((g_sig & 1) && !(f & 1)) { SetLastError(ERROR_ACCESS_DENIED); return FALSE; }   /* cannot be turned off */
        InterlockedExchange(&g_sig, (LONG)f);
        note("--- mitigation applied: Microsoft-signed only, enforced as Windows/SYSTEM/KernelEx folders only - no signature check on Windows 98 (flags, -, -)", f, 0, 0);
        return TRUE;
    }
    }
    note("--- mitigation refused: not enforced on Windows 98 (policy, length, first DWORD)", (DWORD)policy, (DWORD)len, len >= 4 ? *(DWORD *)buf : 0);
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}
BOOL kex_mitig_get(int policy, PVOID buf, SIZE_T len)
{
    if (!buf || !len) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    memset(buf, 0, len);
    if (policy == 3 && len >= sizeof(DWORD)) *(DWORD *)buf = (DWORD)g_strict;
    if (policy == 2 && len >= sizeof(DWORD)) *(DWORD *)buf = (DWORD)g_acg;
    if (policy == 8 && len >= sizeof(DWORD)) *(DWORD *)buf = (DWORD)g_sig;
    return TRUE;
}

/* sec_ext.c / shm_ext.c: an invalid handle was used. Raises when the process asked for strict handle checks. */
void kex_mitig_invalid_handle(HANDLE h)
{
    if (!(g_strict & 1)) return;
    note("--- strict handle checks: invalid handle used, raising STATUS_INVALID_HANDLE (handle, -, -)", (DWORD)(ULONG_PTR)h, 0, 0);
    RaiseException(0xC0000008UL, 0, 0, NULL);
}
int kex_mitig_strict(void) { return (g_strict & 1) != 0; }

/* ---- ACG checks (mem_ext.c, shm_ext.c, ntldr_ext.c). Each returns 1 when the call must fail; the error is set. */
#define PX(p) (((p) & 0xF0) != 0)                         /* PAGE_EXECUTE* */
#define PW(p) (((p) & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0)

static int blocked(const char *what, DWORD a, DWORD b, DWORD c)
{
    note(what, a, b, c);
    SetLastError(K_ERROR_DYNAMIC_CODE_BLOCKED);
    return 1;
}
int kex_mitig_acg(void) { return (g_acg & 1) != 0; }

int kex_mitig_acg_alloc(DWORD prot)
{
    if (!(g_acg & 1) || !PX(prot) || thread_opted_out()) return 0;
    return blocked("--- ACG: executable allocation refused (protection, -, caller)", prot, 0, (DWORD)(ULONG_PTR)__builtin_return_address(0));
}

/* does [a, a+n) touch an executable section of a loaded PE image? (Windows 98 reports no execute bit for image code) */
static int image_exec(const BYTE *a, SIZE_T n)
{
    MEMORY_BASIC_INFORMATION m; const BYTE *b; const IMAGE_NT_HEADERS *nt; const IMAGE_SECTION_HEADER *sh; int i;
    if (!VirtualQuery(a, &m, sizeof(m)) || !(b = (const BYTE *)m.AllocationBase)) return 0;
    if (IsBadReadPtr(b, 0x40) || *(const WORD *)b != IMAGE_DOS_SIGNATURE) return 0;
    nt = (const IMAGE_NT_HEADERS *)(b + *(const LONG *)(b + 0x3C));
    if (IsBadReadPtr(nt, sizeof(*nt)) || nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    if (a >= b + nt->OptionalHeader.SizeOfImage) return 0;
    sh = IMAGE_FIRST_SECTION(nt);
    if (IsBadReadPtr(sh, nt->FileHeader.NumberOfSections * sizeof(*sh))) return 0;
    for (i = 0; i < nt->FileHeader.NumberOfSections; i++, sh++) {
        const BYTE *s = b + sh->VirtualAddress, *e = s + (sh->Misc.VirtualSize ? sh->Misc.VirtualSize : sh->SizeOfRawData);
        if ((sh->Characteristics & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE)) && a < e && a + (n ? n : 1) > s) return 1;
    }
    return 0;
}
/* Blocks this process made executable with VirtualAlloc / VirtualProtect: Windows 98 drops the execute bit (VirtualQuery
 * reports PAGE_READWRITE for a PAGE_EXECUTE_READWRITE block - measured, probes/acgcheck.c), and ACG must still refuse to
 * make such code writable. Kept only with SandboxEnforce=1; a page range, not page-exact: a block counts as executable
 * while any part of it was last given an executable protection. When the table is full, every private block counts. */
#define XMAX 512
static struct { DWORD a, e; } g_x[XMAX];
static volatile LONG g_xlock, g_xfull, g_xn;   /* g_xn: entries in use */
static void xl(void) { while (InterlockedExchange(&g_xlock, 1)) Sleep(0); }
static void xu(void) { InterlockedExchange(&g_xlock, 0); }
void kex_mitig_exec_note(LPVOID p, SIZE_T n, DWORD prot)
{
    DWORD a = (DWORD)(ULONG_PTR)p & ~0xFFFUL, e = ((DWORD)(ULONG_PTR)p + (DWORD)(n ? n : 1) + 0xFFF) & ~0xFFFUL; int i, fr = -1;
    if (!kex_tok_on() || (!PX(prot) && !g_xn)) return;
    xl();
    for (i = 0; i < XMAX; i++) {
        if (!g_x[i].e) { if (fr < 0) fr = i; continue; }
        if (!PX(prot) && g_x[i].a >= a && g_x[i].e <= e) { g_x[i].e = 0; g_xn--; }   /* wholly made non-executable */
        else if (PX(prot) && g_x[i].a == a && g_x[i].e == e) { xu(); return; }
    }
    if (PX(prot)) { if (fr >= 0) { g_x[fr].a = a; g_x[fr].e = e; g_xn++; } else if (!g_xfull) { g_xfull = 1; note("--- ACG: executable-block table full, every private block now counts as code (-, -, -)", 0, 0, 0); } }
    xu();
}
void kex_mitig_exec_forget(LPVOID p)            /* a block was released: drop entries whose pages are free now */
{
    MEMORY_BASIC_INFORMATION q; int i;
    (void)p;
    if (!g_xn) return;
    xl();
    for (i = 0; i < XMAX; i++)
        if (g_x[i].e && (!VirtualQuery((LPCVOID)(ULONG_PTR)g_x[i].a, &q, sizeof(q)) || q.State == MEM_FREE)) { g_x[i].e = 0; g_xn--; }
    xu();
}
static int exec_noted(const BYTE *p, SIZE_T n)
{
    DWORD a = (DWORD)(ULONG_PTR)p, e = a + (DWORD)(n ? n : 1); int i, r = 0;
    MEMORY_BASIC_INFORMATION m;
    if (g_xfull && VirtualQuery(p, &m, sizeof(m)) && m.Type == MEM_PRIVATE) return 1;
    if (!g_xn) return 0;
    xl();
    for (i = 0; i < XMAX && !r; i++) if (g_x[i].e && a < g_x[i].e && e > g_x[i].a) r = 1;
    xu();
    return r;
}

int kex_mitig_acg_protect(LPVOID a, SIZE_T n, DWORD prot)
{
    MEMORY_BASIC_INFORMATION m; int now_x;
    if (!(g_acg & 1) || thread_opted_out()) return 0;
    now_x = image_exec((const BYTE *)a, n) || exec_noted((const BYTE *)a, n) || (VirtualQuery(a, &m, sizeof(m)) && PX(m.Protect));
    if (PX(prot) && PW(prot)) return blocked("--- ACG: writable+executable protection refused (address, protection, -)", (DWORD)(ULONG_PTR)a, prot, 0);
    if (PX(prot) && !now_x)   return blocked("--- ACG: making memory executable refused (address, protection, -)", (DWORD)(ULONG_PTR)a, prot, 0);
    if (now_x && PW(prot))    return blocked("--- ACG: making code writable refused (address, protection, -)", (DWORD)(ULONG_PTR)a, prot, 0);
    return 0;
}
int kex_mitig_acg_map(DWORD access)
{
    if (!(g_acg & 1) || !(access & K_FILE_MAP_EXECUTE) || thread_opted_out()) return 0;
    return blocked("--- ACG: executable view of a data section refused (access, -, -)", access, 0, 0);
}

/* ---- ProcessSignaturePolicy as a location rule (loader_ext.c, shm_ext.c). Each check returns 1 when the image must
 * not load; the error (ERROR_INVALID_IMAGE_HASH) is set. */
int kex_mitig_sig(void) { return (g_sig & 1) != 0; }

static int same_dir(const char *full, int dirlen, const char *dir)
{
    int n = lstrlenA(dir);
    while (n > 0 && dir[n - 1] == '\\') n--;
    return n > 0 && n == dirlen && CompareStringA(0x409, NORM_IGNORECASE, full, n, dir, n) == CSTR_EQUAL;
}
/* full: an absolute path. Allowed: directly in the Windows, SYSTEM or KernelEx folder. */
static int path_allowed(const char *full)
{
    char d[MAX_PATH]; int i, last = -1; HKEY k;
    for (i = 0; full[i]; i++) if (full[i] == '\\' || full[i] == '/') last = i;
    if (last <= 0) return 0;
    if (GetSystemDirectoryA(d, MAX_PATH) && same_dir(full, last, d)) return 1;
    if (GetWindowsDirectoryA(d, MAX_PATH) && same_dir(full, last, d)) return 1;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx", 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
        DWORD t, n = MAX_PATH - 1; LONG r = RegQueryValueExA(k, "InstallDir", NULL, &t, (BYTE *)d, &n);
        RegCloseKey(k);
        if (r == ERROR_SUCCESS && t == REG_SZ) { d[n < MAX_PATH ? n : MAX_PATH - 1] = 0; if (same_dir(full, last, d)) return 1; }
    }
    return 0;
}
static int sig_refuse(const char *path, DWORD why)
{
    static LONG n;
    if (InterlockedIncrement(&n) <= 20) {
        void kex_crashlog_text(const char *s); char t[MAX_PATH + 16];
        kex_crashnote("--- signed-only policy: image outside the Windows/SYSTEM/KernelEx folders refused (why: 1 load, 2 import, 3 section, 4 after load; caller)", why, (DWORD)(ULONG_PTR)__builtin_return_address(0), 0, 0);
        lstrcpyA(t, "    image: "); lstrcpynA(t + 11, path ? path : "(path unknown)", MAX_PATH); kex_crashlog_text(t);
    }
    SetLastError(K_ERROR_INVALID_IMAGE_HASH);
    return 1;
}
/* name as LoadLibrary takes it -> the file the Windows 98 loader will open (0 = not found) */
static int resolve(const char *name, const char *firstdir, char *out)
{
    char *fp; const char *p; int haspath = 0;
    for (p = name; *p; p++) if (*p == '\\' || *p == '/' || *p == ':') haspath = 1;
    if (haspath) { DWORD n = GetFullPathNameA(name, MAX_PATH, out, &fp); return n && n < MAX_PATH && GetFileAttributesA(out) != INVALID_FILE_ATTRIBUTES; }
    if (firstdir && SearchPathA(firstdir, name, ".dll", MAX_PATH, out, &fp)) return 1;
    return SearchPathA(NULL, name, ".dll", MAX_PATH, out, &fp) != 0;
}
/* the static imports of the PE file at path that are not loaded yet must pass too (the 98 loader resolves them
 * without kexnt). depth/budget bound the walk. */
static int imports_ok(const char *path, int depth, int *budget)
{
    HANDLE f, m; const BYTE *b; int ok = 1;
    if (depth > 6 || --*budget < 0) return 1;            /* bounded; the after-load check is the backstop */
    f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return 1;
    m = CreateFileMappingA(f, NULL, PAGE_READONLY, 0, 0, NULL);
    CloseHandle(f);
    if (!m) return 1;
    b = (const BYTE *)MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0);
    CloseHandle(m);
    if (!b) return 1;
    {
        DWORD sz = 0, lfa, rva, i, ns; const IMAGE_NT_HEADERS32 *nt; const IMAGE_SECTION_HEADER *sh;
        MEMORY_BASIC_INFORMATION mi; const IMAGE_IMPORT_DESCRIPTOR *d; char dir[MAX_PATH]; int k, last = -1;
        if (VirtualQuery(b, &mi, sizeof(mi))) sz = (DWORD)mi.RegionSize;
#define INB(o, n) ((DWORD)(o) < sz && (DWORD)(n) <= sz - (DWORD)(o))
        if (!INB(0, 0x40) || *(const WORD *)b != IMAGE_DOS_SIGNATURE) goto done;
        lfa = *(const DWORD *)(b + 0x3C);
        if (!INB(lfa, sizeof(IMAGE_NT_HEADERS32))) goto done;
        nt = (const IMAGE_NT_HEADERS32 *)(b + lfa);
        if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) goto done;
        if (nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_IMPORT) goto done;
        rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        if (!rva) goto done;
        sh = IMAGE_FIRST_SECTION(nt); ns = nt->FileHeader.NumberOfSections;
        if (!INB((const BYTE *)sh - b, ns * sizeof(*sh))) goto done;
#define R2O(r, o) do { o = 0; for (i = 0; i < ns; i++) if ((r) >= sh[i].VirtualAddress && (r) < sh[i].VirtualAddress + (sh[i].Misc.VirtualSize ? sh[i].Misc.VirtualSize : sh[i].SizeOfRawData)) { o = (r) - sh[i].VirtualAddress + sh[i].PointerToRawData; break; } } while (0)
        {   DWORD o; R2O(rva, o); if (!o) goto done; d = (const IMAGE_IMPORT_DESCRIPTOR *)(b + o); if (!INB(o, sizeof(*d))) goto done; }
        lstrcpynA(dir, path, MAX_PATH);
        for (k = 0; dir[k]; k++) if (dir[k] == '\\') last = k;
        if (last > 0) dir[last] = 0; else dir[0] = 0;
        for (; INB((const BYTE *)d - b, sizeof(*d)) && d->Name; d++) {
            DWORD o; const char *nm; char full[MAX_PATH], one[MAX_PATH];
            R2O(d->Name, o);
            if (!o || !INB(o, 1)) continue;
            nm = (const char *)(b + o);
            for (k = 0; k < MAX_PATH - 1 && INB(o + k, 1) && nm[k]; k++) one[k] = nm[k];
            one[k] = 0;
            if (!one[0] || GetModuleHandleA(one)) continue;          /* loaded already: the loader takes that one */
            if (!resolve(one, NULL, full)) continue;                 /* not found: the load fails on its own (or KernelEx maps the name) */
            if (!path_allowed(full)) { sig_refuse(full, 2); ok = 0; break; }
            if (!imports_ok(full, depth + 1, budget)) { ok = 0; break; }
        }
#undef R2O
#undef INB
    }
done:
    UnmapViewOfFile(b);
    return ok;
}
/* before LoadLibrary(Ex): 1 = refuse */
int kex_mitig_sig_load(const char *name, DWORD flags, HMODULE *already)
{
    char full[MAX_PATH]; int budget = 48;
    *already = NULL;
    if (!(g_sig & 1) || !name || (flags & 0x62)) return 0;       /* data-file / resource loads map no image */
    if ((*already = GetModuleHandleA(name))) return 0;           /* loaded already: no new image */
    if (!resolve(name, NULL, full)) return 0;                    /* the after-load check decides */
    {   /* the same file loaded under its full path (Windows 98's GetModuleHandle matches module names) */
        const char *b = full, *q; char lp[MAX_PATH]; HMODULE m;
        for (q = full; *q; q++) if (*q == '\\') b = q + 1;
        if ((m = GetModuleHandleA(b)) && GetModuleFileNameA(m, lp, MAX_PATH) && !lstrcmpiA(lp, full)) { *already = m; return 0; }
    }
    if (!path_allowed(full)) return sig_refuse(full, 1);
    if (!imports_ok(full, 0, &budget)) { SetLastError(K_ERROR_INVALID_IMAGE_HASH); return 1; }
    return 0;
}
/* after the load, for a module that was not loaded before: 1 = refuse (the caller unloads it) */
int kex_mitig_sig_after(HMODULE h, HMODULE already, DWORD flags)
{
    char p[MAX_PATH];
    if (!(g_sig & 1) || !h || already || (flags & 0x62)) return 0;
    if (!GetModuleFileNameA(h, p, MAX_PATH)) return sig_refuse(NULL, 4);
    return path_allowed(p) ? 0 : sig_refuse(p, 4);
}
/* CreateFileMapping(SEC_IMAGE) of a file: 1 = refuse */
int kex_mitig_sig_section(HANDLE file)
{
    BOOL kex_fpath_get(HANDLE h, char *buf, DWORD cb); char p[MAX_PATH];
    if (!(g_sig & 1)) return 0;
    if (!file || file == INVALID_HANDLE_VALUE || !kex_fpath_get(file, p, MAX_PATH)) return sig_refuse(NULL, 3);
    return path_allowed(p) ? 0 : sig_refuse(p, 3);
}
