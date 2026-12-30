/*
 * loader_ext.c - KernelEx-NG: LoadLibrary* for NT6+/Windows 10 callers on Windows 98 SE.
 *
 *  1. Windows 7+ flags. Win98's LoadLibraryExA knows DONT_RESOLVE_DLL_REFERENCES (1), AS_DATAFILE (2) and
 *     WITH_ALTERED_SEARCH_PATH (8). Newer flags are mapped:
 *        LOAD_LIBRARY_AS_IMAGE_RESOURCE (0x20), AS_DATAFILE_EXCLUSIVE (0x40)  -> AS_DATAFILE
 *        LOAD_LIBRARY_SEARCH_SYSTEM32 (0x800) with a bare name               -> <system dir>\name first
 *        LOAD_LIBRARY_SEARCH_APPLICATION_DIR (0x200) with a bare name        -> <exe dir>\name first
 *        other LOAD_LIBRARY_SEARCH_* / REQUIRE_SIGNED / SAFE_CURRENT_DIRS    -> dropped (normal search)
 *  2. Modules mapped later by LoadLibrary get the NT PEB patch and appear in PEB->Ldr (peb_ext.c) -
 *     only in processes where the PEB emulation is active (an api-ms shell started it), so ordinary
 *     Win9x programs see a plain pass-through.
 *  3. Static TLS of DLLs loaded here is set up like Vista+ does (tls_ext.c); Windows 98 skips it.
 *  5. (build 132) A program's own api-ms-win-*.dll are NOT redirected to ours: the reasons Windows 98 could not use them
 *     are fixed in the loader (veh_ext.c kex_KexLoaderFix, fwdload_pic.c).
 *  4. DLLs with section data past 256 MB in the file: the KERNEL32 section-mapping hook is activated for this
 *     process first (veh_ext.c, kex_bigsec_prepare).
 * W variants convert like KernelEx's LoadLibraryExW_new (file API code page) and use the native A loader.
 */
#include "kexnt_common.h"

BOOL kex_peb_active(void);
VOID WINAPI kex_KexPatchNtModules(void);

#define LL_SEARCH_APPDIR   0x00000200
#define LL_SEARCH_SYSTEM32 0x00000800
#define LL_NATIVE_MASK     0x0000000B   /* 1 | 2 | 8 */

static BOOL bare_name(LPCSTR n)
{
    for (; *n; n++) if (*n == '\\' || *n == '/' || *n == ':') return FALSE;
    return TRUE;
}

/* path = directory + name; like the loader, a name without extension means ".dll" */
static HMODULE try_dir(char *path, HANDLE f, DWORD flags)
{
    const char *p = path + lstrlenA(path);
    while (p > path && p[-1] != '\\' && p[-1] != '.') p--;
    if (p == path || p[-1] != '.') { if (lstrlenA(path) + 4 >= MAX_PATH) return NULL; lstrcatA(path, ".dll"); }
    return GetFileAttributesA(path) == 0xFFFFFFFF ? NULL : LoadLibraryExA(path, f, flags);
}

/* build 216: a data file (LOAD_LIBRARY_AS_DATAFILE / _AS_IMAGE_RESOURCE) that Windows 98 has no room for. It maps such files into
 * the arena all programs share (1 GB, largest free block 180 MB on the test machine) and answers ERROR_NOT_ENOUGH_MEMORY; NT
 * maps them into the program's own 2 GB. Measured: Google Chrome's setup.exe loads its 443 MB update package this way
 * ("unpack_archive.cc: Failed to load ... (0x8)"), so Chrome could not update itself (probes/bigdata.c). The file is read
 * into memory of the program instead; the handle is that address + 1, as Windows 98's are, and res_ext.c reads its
 * resources. Only after Windows itself failed with that error. */
static LPVOID volatile g_bigdata[16];
static HMODULE bigdata_load(LPCSTR name)
{
    void kex_crashnote(const char *w, DWORD a, DWORD b, DWORD c, DWORD d); void kex_crashnote_text(const char *t);
    HANDLE f = CreateFileA(name, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    DWORD hi = 0, size, at = 0, n, old; BYTE *m = NULL; int i; BOOL ok = FALSE;
    if (f == INVALID_HANDLE_VALUE) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    size = GetFileSize(f, &hi);
    if (!hi && size > 0x1000 && size < 0x7F000000UL) m = (BYTE *)VirtualAlloc(NULL, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (m) {
        for (; at < size; at += n) {
            DWORD want = size - at > 0x100000 ? 0x100000 : size - at;
            if (!ReadFile(f, m + at, want, &n, NULL) || !n) break;
            if (at == 0 && (n < 2 || m[0] != 'M' || m[1] != 'Z')) break;
        }
        ok = at == size;
    }
    CloseHandle(f);
    if (ok) {
        VirtualProtect(m, size, PAGE_READONLY, &old);
        for (i = 0; i < 16; i++) if (!InterlockedCompareExchange((LONG *)&g_bigdata[i], (LONG)(ULONG_PTR)m, 0)) break;
        if (i < 16) {
            kex_crashnote("LoadLibrary: data file too big for Windows 98's shared area, read into the program's own memory (handle, size, -, -)", (DWORD)(ULONG_PTR)m | 1, size, 0, 0);
            kex_crashnote_text(name);
            return (HMODULE)((ULONG_PTR)m | 1);
        }
    }
    if (m) VirtualFree(m, 0, MEM_RELEASE);
    SetLastError(ERROR_NOT_ENOUGH_MEMORY);
    return NULL;
}
/* FreeLibrary (ntfacade_ext.c): TRUE when h was one of those */
BOOL kex_bigdata_free(HMODULE h)
{
    LONG m = (LONG)((ULONG_PTR)h & ~(ULONG_PTR)3); int i;
    if (((ULONG_PTR)h & 3) != 1) return FALSE;
    for (i = 0; i < 16; i++)
        if (g_bigdata[i] == (LPVOID)(ULONG_PTR)m && InterlockedCompareExchange((LONG *)&g_bigdata[i], 0, m) == m) {
            void kex_res_forget(LPVOID base); kex_res_forget((LPVOID)(ULONG_PTR)m);   /* res_ext.c */
            VirtualFree((LPVOID)(ULONG_PTR)m, 0, MEM_RELEASE); return TRUE; }
    return FALSE;
}

/* out (MAX_PATH + 1) = <Windows folder>\KERNELEX\name; FALSE when that file does not exist */
static BOOL kex_dir_file(char *out, LPCSTR name)
{
    int n = (int)GetWindowsDirectoryA(out, MAX_PATH);
    if (n <= 0 || n + 11 + lstrlenA(name) >= MAX_PATH) return FALSE;
    lstrcatA(out, out[n - 1] == '\\' ? "KERNELEX\\" : "\\KERNELEX\\"); lstrcatA(out, name);
    return GetFileAttributesA(out) != INVALID_FILE_ATTRIBUTES;
}
static HMODULE load_ex_a(LPCSTR name, HANDLE file, DWORD flags)
{
    DWORD native = flags & LL_NATIVE_MASK;
    HMODULE h = NULL;
    if (!name) { SetLastError(ERROR_INVALID_PARAMETER); return NULL; }
    if (flags & 0x60) native |= LOAD_LIBRARY_AS_DATAFILE;
    {   /* build 189: "<Windows folder>\system32\name" (or C:\Windows\system32\name) written into an NT program, where
         * Windows 98 keeps its system DLLs in <Windows folder>\SYSTEM. Google Chrome's installer (mini_installer
         * decompress.cc) loads %WINDIR%\system32\cabinet.dll, then C:\Windows\system32\cabinet.dll, and stopped with
         * exit code 115 (UNABLE_TO_EXTRACT_SETUP_EXE; KEXCRASH: LoadLibrary failed ... error 1157). Only when that
         * file does not exist; the program's own DLLs are never involved. KexNG\NoSystem32Map=1: as before (A/B). */
        static LONG off = -1;
        char win[MAX_PATH], sys[MAX_PATH]; int wl, nl = lstrlenA(name);
        if (off < 0) {
            HKEY hk; DWORD v = 0, n = sizeof(v);
            if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
                if (RegQueryValueExA(hk, "NoSystem32Map", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 0;
                RegCloseKey(hk);
            }
            off = v != 0;
        }
        if (!off && nl > 12 && nl < MAX_PATH && (wl = (int)GetWindowsDirectoryA(win, MAX_PATH)) > 0 && wl < MAX_PATH - 12) {
            const char *rest = NULL;
            if (win[wl - 1] == '\\') win[--wl] = 0;
            lstrcatA(win, "\\system32\\");
            if (CompareStringA(LOCALE_SYSTEM_DEFAULT, NORM_IGNORECASE, name, wl + 10, win, wl + 10) == CSTR_EQUAL) rest = name + wl + 10;
            else if (CompareStringA(LOCALE_SYSTEM_DEFAULT, NORM_IGNORECASE, name, 20, "C:\\Windows\\system32\\", 20) == CSTR_EQUAL) rest = name + 20;
            if (rest && *rest && bare_name(rest) && GetFileAttributesA(name) == 0xFFFFFFFF) {
                int sl = (int)GetSystemDirectoryA(sys, MAX_PATH);
                if (sl > 0 && sl + 1 + lstrlenA(rest) < MAX_PATH) {
                    lstrcatA(sys, "\\"); lstrcatA(sys, rest);
                    if (GetFileAttributesA(sys) != 0xFFFFFFFF || kex_dir_file(sys, rest)) {
                        void kex_crashnote(const char *w, DWORD a, DWORD b, DWORD c, DWORD d); void kex_crashnote_text(const char *t);
                        kex_crashnote("LoadLibrary: \"system32\" path loaded from the Windows 98 system folder or KernelEx's (flags, -, -, -)", flags, 0, 0, 0);
                        kex_crashnote_text(sys);
                        return load_ex_a(sys, file, flags);
                    }
                }
            }
        }
    }
    /* build 216: AddDllDirectory's folders (edge_ext.c), when the call or SetDefaultDllDirectories allows them:
     * LOAD_LIBRARY_SEARCH_USER_DIRS (0x400) or _DEFAULT_DIRS (0x1000) */
    if (bare_name(name)) {
        DWORD kex_GetDefaultDllDirectories(void); BOOL kex_user_dll_dir(int i, char *out);
        char path[MAX_PATH + 1]; int i; DWORD how = (flags & 0x1F00) ? flags : kex_GetDefaultDllDirectories();
        if ((how & 0x1400) && !GetModuleHandleA(name))
            for (i = 0; kex_user_dll_dir(i, path); i++) {
                if (lstrlenA(path) + 1 + lstrlenA(name) >= MAX_PATH) continue;
                lstrcatA(path, "\\"); lstrcatA(path, name);
                if ((h = try_dir(path, file, native)) != NULL) return h;
            }
    }
    if ((flags & (LL_SEARCH_SYSTEM32 | LL_SEARCH_APPDIR)) && bare_name(name)) {
        char path[MAX_PATH + 1];
        int n = 0;
        /* build 132: a bare name that is already loaded resolves to that module whatever the LOAD_LIBRARY_SEARCH_* flags
         * ask (NT's search order: the loaded-module list comes before any directory). Measured: Supermium's DWrite.dll
         * (DWriteCore relinked against its pwrp_k32.dll) calls LoadLibraryExW("pwrp_k32.dll", SEARCH_SYSTEM32) for a
         * module it already imports; we searched SYSTEM only -> 126 -> DWRITE_E_UNEXPECTED (0x88985001). */
        if (!(native & LOAD_LIBRARY_AS_DATAFILE)) {
            HMODULE h0 = GetModuleHandleA(name);
            if (h0 && GetModuleFileNameA(h0, path, MAX_PATH)) { h = LoadLibraryExA(path, file, native); if (h) return h; }
        }
        if (flags & LL_SEARCH_APPDIR) {
            char *bs;
            GetModuleFileNameA(NULL, path, MAX_PATH);
            if ((bs = strrchr(path, '\\'))) { bs[1] = 0; n = lstrlenA(path); }
            if (n && n + lstrlenA(name) < MAX_PATH) { lstrcatA(path, name); h = try_dir(path, file, native); }
        }
        if (!h && (flags & LL_SEARCH_SYSTEM32)) {
            n = (int)GetSystemDirectoryA(path, MAX_PATH);
            if (n && n + 1 + lstrlenA(name) < MAX_PATH) {
                lstrcatA(path, "\\"); lstrcatA(path, name);
                h = try_dir(path, file, native);
            }
            /* build 220: system DLLs Windows 98 does not have (UXTHEME, PSAPI, USERENV, WTSAPI32) are in KernelEx's folder. .NET 4.8's
             * WPF asks for uxtheme.dll this way: DllNotFoundException, no WPF window */
            if (!h && kex_dir_file(path, name)) h = try_dir(path, file, native);
        }
        if (h) return h;
        /* Only SYSTEM32 and/or APPLICATION_DIR were allowed (no DEFAULT_DIRS 0x1000, DLL_LOAD_DIR 0x100,
         * USER_DIRS 0x400): NT would not search further, so neither do we. */
        if (!(flags & 0x1500)) { SetLastError(ERROR_MOD_NOT_FOUND); return NULL; }
    }
    h = LoadLibraryExA(name, file, native);
    if (!h && (native & LOAD_LIBRARY_AS_DATAFILE) && !bare_name(name) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY) return bigdata_load(name);
    if (!h && !bare_name(name) && !(native & (LOAD_WITH_ALTERED_SEARCH_PATH | LOAD_LIBRARY_AS_DATAFILE))) {
        /* build 131: a DLL loaded by its full path whose own DLLs lie next to it. Windows XP+ finds them through the
         * DLL's manifest (private side-by-side assembly: LAV Filters' "LAVFilters.Dependencies" = avcodec-lav etc.);
         * Windows 98 has no side-by-side loader -> error 1157 (registering K-Lite's LAV filters). Searching the DLL's
         * own folder first (LOAD_WITH_ALTERED_SEARCH_PATH, which Windows 98 has) gives the same result. */
        DWORD e = GetLastError();
        if (e == ERROR_DLL_NOT_FOUND || e == ERROR_MOD_NOT_FOUND) {
            h = LoadLibraryExA(name, file, native | LOAD_WITH_ALTERED_SEARCH_PATH);
            if (!h) SetLastError(e);
            else { void kex_crashnote(const char *w, DWORD a, DWORD b, DWORD c, DWORD d);
                   kex_crashnote("LoadLibrary: loaded only with the DLL's own folder searched first (module, -, -, -)", (DWORD)(ULONG_PTR)h, 0, 0, 0); }
        }
    }
    return h;
}

void kex_crashlog_loadfail(LPCSTR name, DWORD flags, DWORD err);   /* crashlog_ext.c */
void kex_tls_before_load(void);                                     /* tls_ext.c */
void kex_tls_after_load(HMODULE h);
void kex_bigsec_prepare(LPCSTR name);                               /* veh_ext.c */
void kex_tls_enter(void);
void kex_trace(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
void kex_k32_clear_load_message(void);
void kex_tls_leave(void);

/* Chrome hunt (2026-11-01): Windows blue-screens right after chrome.dll (277 MB, sections past 256 MB mapped by
 * our big-file hook) is loaded, before any traced call. Once per process, for an image larger than 256 MB: list
 * its memory regions (VirtualQuery) and read one byte of every page, with a trace line per section and every
 * 16 MB, so a page Windows cannot bring in shows up as the last line before a blue screen. */
void kex_probe_big_image(HMODULE h)
{
    static LONG done;
    BYTE *b = (BYTE *)h; IMAGE_NT_HEADERS *nt; IMAGE_SECTION_HEADER *sec; DWORD i, size, bad = 0;
    MEMORY_BASIC_INFORMATION m; BYTE *p; int n;
    if (IsBadReadPtr(b, 0x400) || ((IMAGE_DOS_HEADER *)b)->e_magic != IMAGE_DOS_SIGNATURE) return;
    nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    size = nt->OptionalHeader.SizeOfImage;
    if (size <= 0x0FFFF000UL || InterlockedExchange(&done, 1)) return;
    kex_trace("probe image", (DWORD)(ULONG_PTR)b, size, nt->FileHeader.NumberOfSections, 0);
    for (p = b, n = 0; p < b + size && n < 64 && VirtualQuery(p, &m, sizeof(m)); p = (BYTE *)m.BaseAddress + m.RegionSize, n++)
        kex_trace("probe region", (DWORD)(ULONG_PTR)m.BaseAddress, (DWORD)m.RegionSize, m.State, m.Protect);
    sec = IMAGE_FIRST_SECTION(nt);
    for (i = 0; i < nt->FileHeader.NumberOfSections; i++, sec++) {
        DWORD vs = sec->Misc.VirtualSize ? sec->Misc.VirtualSize : sec->SizeOfRawData, off;
        kex_trace("probe section", (DWORD)(ULONG_PTR)(b + sec->VirtualAddress), vs, sec->SizeOfRawData, sec->Characteristics);
        for (off = 0; off < vs; off += 0x1000) {
            volatile BYTE *q = b + sec->VirtualAddress + off;
            if (off && !(off & 0xFFFFFF)) kex_trace("probe at", (DWORD)(ULONG_PTR)q, bad, 0, 0);
            if (IsBadReadPtr((const void *)q, 1)) { if (!bad++) kex_trace("probe unreadable", (DWORD)(ULONG_PTR)q, 0, 0, 0); continue; }
            (void)*q;
        }
    }
    kex_trace("probe done", bad, 0, 0, 0);
}

static HMODULE after_load(HMODULE h, DWORD flags, LPCSTR name)
{
    if (h && !(flags & 0x63) && name) { void kex_guard_imports_if_gl(HMODULE, const char *); DWORD e = GetLastError(); kex_guard_imports_if_gl(h, name); SetLastError(e); }   /* build 55 */
    if (h && !(flags & 0x63)) { DWORD e = GetLastError(); kex_tls_after_load(h); SetLastError(e); kex_trace("  after load: TLS done", (DWORD)(ULONG_PTR)h, 0, 0, 0); }
    if (h && !(flags & 0x62) && kex_peb_active()) kex_KexPatchNtModules();
    if (h) kex_trace("  after load: done", (DWORD)(ULONG_PTR)h, 0, 0, 0);
    if (!h) { DWORD e = GetLastError(); kex_crashlog_loadfail(name, flags, e); SetLastError(e); }
    return h;
}

static LPSTR w_to_a(LPCWSTR w, char *buf, int cb)
{
    UINT cp = AreFileApisANSI() ? CP_ACP : CP_OEMCP;
    if (!w) return NULL;
    if (!WideCharToMultiByte(cp, 0, w, -1, buf, cb, NULL, NULL)) return NULL;
    return buf;
}


/* build 125-131 loaded a moved temp copy of a DLL without relocations here (load_unrelocatable). Removed in build 132:
 * Windows 98's refusal to move such a DLL is fixed in KERNEL32 itself (veh_ext.c, kex_KexLoaderFix). */

HMODULE kex_climg_load(const char *name, DWORD flags);     /* climg_ext.c (build 132) */
/* build 145: a native host loading the .NET runtime becomes a .NET process (gate_ext.c kex_gate_note_load) */
static void note_runtime_load(const char *name, DWORD flags)
{
    int kex_gate_note_load(const char *name); void kex_crashlog_arm(void); void kex_veh_ensure(void);
    void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
    if ((flags & 0x62) || !kex_gate_note_load(name)) return;
    kex_crashlog_arm(); kex_veh_ensure();
    kex_crashnote("CLR: runtime loaded by a native host - handled as a .NET process from now on (flags, -, -, -)", flags, 0, 0, 0);
}
/* build 153: Microsoft's GDI+ when one is installed. KEXSETUP puts a GDI+ of ours (build 189: Wine's, third_party/wine-gdiplus;
 * before: stubs/gdiplus.c, PNG/BMP only, for
 * WiX Burn's setup UI) into SYSTEM where Windows 98 has none. The .NET 2.0 part of the .NET 3.5 SP1 setup installs
 * Microsoft's own GDI+ only into its Framework folder (v2.0.50727\gdiplus.dll) and .NET 2.0 loads it from there, but
 * .NET 4.x's System.Drawing loads "gdiplus.dll" from the system path - our small one: WinForms on 4.0/4.8 failed
 * (measured 2026-12-06: WINFORMS 2/2 fail on 4.x, 2/2 pass on 3.5 with the same machine's files). A load of
 * gdiplus.dll by name (or from SYSTEM) by a modern program now gets that Microsoft GDI+ when SYSTEM\gdiplus.dll is
 * our stub. Static imports keep our stub (the 98 loader resolves them), as does every program without such a file. */
static BOOL file_has_marker(const char *path, const char *mark)
{
    char buf[4096]; DWORD got = 0, i, n = lstrlenA(mark);
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    ReadFile(f, buf, sizeof(buf), &got, NULL); CloseHandle(f);
    for (i = 0; i + n <= got; i++) { DWORD k; for (k = 0; k < n && buf[i + k] == mark[k]; k++) ; if (k == n) return TRUE; }
    return FALSE;
}
/* build 215: the module at ra delay-loads functions of GDI+ 1.1 (Vista; Office 2010's MSO.DLL brings its own OGL.DLL for it on XP). The
 * .NET 2.0 folder has GDI+ 1.0: with .NET 3.5 installed, Excel ("Not enough memory to run Microsoft Excel"), PowerPoint, OneNote and
 * Publisher 2010 did not start. */
static int wants_gdiplus11(const void *ra)
{
    MEMORY_BASIC_INFORMATION m; const BYTE *b; const IMAGE_NT_HEADERS32 *nt; const DWORD *d; DWORD rva, size; int i, k;
    if (!ra || !VirtualQuery(ra, &m, sizeof(m)) || !(b = (const BYTE *)m.AllocationBase) || IsBadReadPtr(b, 0x400) || *(const WORD *)b != IMAGE_DOS_SIGNATURE) return 0;
    nt = (const IMAGE_NT_HEADERS32 *)(b + ((const IMAGE_DOS_HEADER *)b)->e_lfanew);
    if (IsBadReadPtr(nt, sizeof(*nt)) || nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    size = nt->OptionalHeader.SizeOfImage;
    rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].VirtualAddress;
    if (!rva || rva >= size) return 0;
    for (i = 0, d = (const DWORD *)(b + rva); i < 64 && !IsBadReadPtr(d, 32) && d[1]; i++, d += 8) {
        DWORD fix = (d[0] & 1) ? 0 : (DWORD)(ULONG_PTR)b, names = d[4] - fix; const DWORD *t;   /* old descriptors hold (relocated) addresses */
        if (names >= size) continue;
        for (k = 0, t = (const DWORD *)(b + names); k < 2000 && !IsBadReadPtr(t, 4) && *t; k++, t++) {
            const char *n;
            if (*t & 0x80000000UL) break;
            if (*t - fix >= size) break;
            n = (const char *)b + (*t - fix) + 2;
            if (IsBadReadPtr(n, 17)) break;
            if (n[0] != 'G' || n[1] != 'd' || n[2] != 'i') break;           /* another DLL's list */
            if (!lstrcmpA(n, "GdipCreateEffect")) return 1;
        }
    }
    return 0;
}
static LPCSTR gdiplus_pick(LPCSTR name, char *out, const void *ra)
{
    char sys[MAX_PATH], stub[MAX_PATH], dir[MAX_PATH]; const char *b = name, *p; int n;
    if (!name) return name;
    for (p = name; *p; p++) if (*p == '\\' || *p == '/') b = p + 1;
    if (lstrcmpiA(b, "gdiplus.dll") && lstrcmpiA(b, "gdiplus")) return name;
    n = (int)GetSystemDirectoryA(sys, MAX_PATH);
    if (n <= 0 || n >= MAX_PATH - 16) return name;
    if (b != name && (b - name - 1 != n || CompareStringA(0x409, NORM_IGNORECASE, name, n, sys, n) != CSTR_EQUAL)) return name;   /* another folder: the program's own */
    lstrcpyA(stub, sys); lstrcatA(stub, "\\gdiplus.dll");
    if (!file_has_marker(stub, ".buildid")) return name;          /* not our stub (Microsoft's GDI+ or none) */
    n = (int)GetWindowsDirectoryA(dir, MAX_PATH);
    if (n <= 0 || n >= MAX_PATH - 48) return name;
    lstrcpyA(out, dir); lstrcatA(out, "\\Microsoft.NET\\Framework\\v2.0.50727\\gdiplus.dll");
    if (GetFileAttributesA(out) == INVALID_FILE_ATTRIBUTES || file_has_marker(out, ".buildid")) return name;
    if (wants_gdiplus11(ra)) return name;
    {   static LONG once; void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
        if (!InterlockedExchange(&once, 1)) kex_crashnote("gdiplus.dll: Microsoft's GDI+ from the .NET 2.0 folder instead of KernelEx-NG's own (-, -, -, -)", 0, 0, 0, 0); }
    return out;
}

/* build 208: an OpenGL layer (GfxEx, then called GL-Ex, a separate project) in place of Windows 98's OPENGL32 - opt-in.
 * Windows 98's OpenGL drivers stop at GL 1.x; a layer DLL can offer what modern programs require on top of them
 * (Gecko's OpenGL compositor needs GL 2.0 shaders and framebuffer objects; a Radeon 9000's driver has GL 1.3 with
 * ATI_fragment_shader). When HKLM\Software\KernelEx\KexNG has "OpenGLLayer" = the full path of such a DLL (written by
 * that layer's own setup; KernelEx-NG ships none), a modern program's LoadLibrary of opengl32.dll by name or from
 * SYSTEM gets that DLL. The layer must have a module name of its own (Windows 98 keeps one module per name) and loads
 * SYSTEM\OPENGL32.DLL itself by full path, which is not redirected. Not redirected either: a program that ships its own
 * opengl32.dll next to its EXE (it loads that one, as on NT), static imports (the 98 loader resolves them), Windows 98
 * programs (gate), and every load while the value is absent or names a missing file. */
/* build 214: the same opt-in for Direct3D 9 - "D3D9Layer" = the full path of a d3d9.dll layer (GfxEx's Direct3D 9
 * layer: Mypal 78's Direct3D 9 compositor needs vertex/pixel shader 2.0, a Radeon 9000's DirectX 9 driver has 1.1/1.4).
 * The layer loads SYSTEM\D3D9.DLL itself by full path. Same rules as OpenGLLayer. */
static LPCSTR layer_pick(LPCSTR name, char *out, const char *dll, const char *base, const char *value, const char *note, void *ra)
{
    char sys[MAX_PATH], own[MAX_PATH]; const char *b = name, *p; int n; HKEY k; DWORD t = 0, cb = MAX_PATH; LONG r;
    if (!name) return name;
    for (p = name; *p; p++) if (*p == '\\' || *p == '/') b = p + 1;
    if (lstrcmpiA(b, dll) && lstrcmpiA(b, base)) return name;
    n = (int)GetSystemDirectoryA(sys, MAX_PATH);
    if (n <= 0 || n >= MAX_PATH - 16) return name;
    if (b != name && (b - name - 1 != n || CompareStringA(0x409, NORM_IGNORECASE, name, n, sys, n) != CSTR_EQUAL)) return name;   /* another folder */
    if (b == name && GetModuleFileNameA(NULL, own, MAX_PATH - 16)) {      /* by name: the program's folder comes first */
        char *s = NULL; for (p = own; *p; p++) if (*p == '\\') s = (char *)p;
        if (s) { lstrcpyA(s + 1, dll); if (GetFileAttributesA(own) != INVALID_FILE_ATTRIBUTES) return name; }
    }
    /* one program only: the environment variable KEXNG_OPENGLLAYER / KEXNG_D3D9LAYER, set by whoever starts it, goes before the registry */
    n = (int)GetEnvironmentVariableA(dll[0] == 'd' ? "KEXNG_D3D9LAYER" : "KEXNG_OPENGLLAYER", out, MAX_PATH);
    if (n <= 0 || n >= MAX_PATH) {
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &k) != ERROR_SUCCESS) return name;
        r = RegQueryValueExA(k, value, NULL, &t, (LPBYTE)out, &cb);
        RegCloseKey(k);
        if (r != ERROR_SUCCESS || t != REG_SZ || cb < 2 || !out[0]) return name;
    }
    out[MAX_PATH - 1] = 0;
    if (GetFileAttributesA(out) == INVALID_FILE_ATTRIBUTES) return name;
    {   /* the layer itself loads SYSTEM\<dll> by full path: that load must reach Windows 98's DLL, not the layer again */
        MEMORY_BASIC_INFORMATION m;
        char s1[MAX_PATH], s2[MAX_PATH];     /* the value may be an 8.3 path; Windows 98 reports the module's long name */
        if (ra && VirtualQuery(ra, &m, sizeof(m)) && m.AllocationBase && GetModuleFileNameA((HMODULE)m.AllocationBase, own, MAX_PATH) &&
            (!lstrcmpiA(own, out) || (GetShortPathNameA(own, s1, MAX_PATH) && GetShortPathNameA(out, s2, MAX_PATH) && !lstrcmpiA(s1, s2))))
            return name;
    }
    {   static LONG once[2]; void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d); void kex_crashlog_text(const char *s);
        if (!InterlockedExchange(&once[dll[0] == 'd'], 1)) { kex_crashnote(note, 0, 0, 0, 0); kex_crashlog_text(out); } }
    return out;
}
/* The process ends itself with TerminateProcess: Windows 98 runs no DllMain then, and an OpenGL driver that gives its video memory back only
 * there (ATI's for the Radeon 9000) keeps it until Windows is restarted. NT's driver side frees it. A layer that knows how exports
 * GfxExEnding (void, no arguments); it is called once, on the thread that ends the process, right before TerminateProcess. */
static char g_gl_layer[MAX_PATH];
void kex_gl_ending(void)
{
    static LONG once; HMODULE m; void (WINAPI *f)(void);
    if (!g_gl_layer[0] || InterlockedExchange(&once, 1)) return;
    if ((m = GetModuleHandleA(g_gl_layer)) && (f = (void (WINAPI *)(void))(void *)GetProcAddress(m, "GfxExEnding"))) f();
}
/* Around every SwapBuffers of the program (gdiguard_ext.c): ANGLE shows its windows through GDI, past the layer. GfxExShowing(HDC) before anything else;
 * GfxExShow(HDC) instead of SwapBuffers: TRUE = the layer has put the picture on the screen itself (menus and bubbles, which ATI's driver cannot cope with). */
static void (WINAPI *g_gl_showing)(HDC); static BOOL (WINAPI *g_gl_show)(HDC);
void kex_gl_showing(HDC dc)
{
    static LONG st; HMODULE m;
    if (!g_gl_layer[0]) return;
    if (!st && (m = GetModuleHandleA(g_gl_layer))) {
        g_gl_show = (BOOL (WINAPI *)(HDC))(void *)GetProcAddress(m, "GfxExShow");
        if (g_gl_show) g_gl_showing = (void (WINAPI *)(HDC))(void *)GetProcAddress(m, "GfxExShowing");
        st = 1;
    }
    if (g_gl_showing) g_gl_showing(dc);
}
BOOL kex_gl_show(HDC dc) { return g_gl_showing && g_gl_show && g_gl_show(dc); }
/* The same when another process ends this one (Chromium's crash handler ends the crashed browser): that one asks first. A process that has the
 * layer waits for the event KXGL_<Windows 98 process id>, lets the layer release, answers with KXGD_<id>; kex_gl_ask is the other side
 * (threadterm_ext.c, right before TerminateProcess) and waits `ms` at most, or until the process is gone. */
static HANDLE g_glq[2];
static void glq_name(char *b, char c, DWORD pid) { int i; lstrcpyA(b, "KXG?_"); b[3] = c; for (i = 0; i < 8; i++) b[5 + i] = "0123456789ABCDEF"[(pid >> (28 - 4 * i)) & 15]; b[13] = 0; }
static DWORD WINAPI glq_watch(LPVOID p) { (void)p; if (WaitForSingleObject(g_glq[0], INFINITE) == WAIT_OBJECT_0) { kex_gl_ending(); SetEvent(g_glq[1]); Sleep(INFINITE); } return 0; }     /* no thread ends any more after that: Windows would call the driver again */
static void glq_start(void)
{
    static LONG once; char n[16]; DWORD id; HANDLE t;
    if (InterlockedExchange(&once, 1)) return;
    glq_name(n, 'L', GetCurrentProcessId()); g_glq[0] = CreateEventA(NULL, TRUE, FALSE, n);
    glq_name(n, 'D', GetCurrentProcessId()); g_glq[1] = CreateEventA(NULL, TRUE, FALSE, n);
    if (g_glq[0] && g_glq[1] && (t = CreateThread(NULL, 0x10000, glq_watch, NULL, 0, &id))) CloseHandle(t);
}
void kex_gl_ask(HANDLE proc, DWORD real_pid, DWORD ms)
{
    char n[16]; HANDLE q, w[2]; DWORD t0 = GetTickCount(), r;
    glq_name(n, 'L', real_pid); if (!(q = OpenEventA(EVENT_MODIFY_STATE, FALSE, n))) return;
    glq_name(n, 'D', real_pid); w[0] = OpenEventA(SYNCHRONIZE, FALSE, n); w[1] = proc;
    if (w[0]) {
        void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
        SetEvent(q); r = WaitForMultipleObjects(2, w, FALSE, ms);
        kex_crashnote("TerminateProcess of another process: its OpenGL layer was asked to release first (process, answer 0 = done, ms, -)", real_pid, r, GetTickCount() - t0, 0);
        CloseHandle(w[0]);
    }
    CloseHandle(q);
}
static LPCSTR opengl_pick(LPCSTR name, char *out, void *ra)
{
    LPCSTR r = layer_pick(name, out, "opengl32.dll", "opengl32", "OpenGLLayer", "opengl32.dll: the OpenGL layer from KexNG\\OpenGLLayer instead of Windows 98's (-, -, -, -)", ra);
    if (r != name) { lstrcpynA(g_gl_layer, r, MAX_PATH); SetEnvironmentVariableA("KEXNG_GLSHOW", "1"); glq_start(); return r; }     /* the layer may show windows itself (kex_gl_show): it wants to know before its first one */
    return layer_pick(name, out, "d3d9.dll", "d3d9", "D3D9Layer", "d3d9.dll: the Direct3D 9 layer from KexNG\\D3D9Layer instead of Windows 98's (-, -, -, -)", ra);
}

/* Build 220: ANGLE (libGLESv2.dll of Chromium programs) does not get Windows 98's Direct3D 9. It never could draw into a window
 * with it (see kex_IsWindow), so every Chromium program changed to software drawing after its first window - and Steam could hang when
 * that happened while a window came up. With IsWindow corrected and Mesa's driver, Steam's main window stayed black in most places.
 * Without Direct3D 9 these programs draw by software from the start. KexNG\AngleD3D9=1 allows it (a card with a good DirectX 9
 * driver); a Direct3D 9 layer (D3D9Layer) is always used. */
static BOOL angle_refused(LPCSTR name, void *ra)
{
    MEMORY_BASIC_INFORMATION m; char own[MAX_PATH]; const char *b, *p; HKEY k; DWORD v = 0, cb = sizeof(v);
    if (!name) return FALSE;
    for (b = p = name; *p; p++) if (*p == '\\' || *p == '/') b = p + 1;
    if (lstrcmpiA(b, "d3d9.dll") && lstrcmpiA(b, "d3d9")) return FALSE;
    if (!ra || !VirtualQuery(ra, &m, sizeof(m)) || !m.AllocationBase || !GetModuleFileNameA((HMODULE)m.AllocationBase, own, MAX_PATH)) return FALSE;
    for (b = p = own; *p; p++) if (*p == '\\') b = p + 1;
    if (lstrcmpiA(b, "libGLESv2.dll")) return FALSE;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
        if (RegQueryValueExA(k, "AngleD3D9", NULL, NULL, (LPBYTE)&v, &cb) != ERROR_SUCCESS) v = 0;
        RegCloseKey(k);
    }
    if (v) return FALSE;
    {   static LONG once; void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
        if (!InterlockedExchange(&once, 1)) kex_crashnote("ANGLE does not get Direct3D 9: software drawing (KexNG\\AngleD3D9=1 allows it) (-, -, -, -)", 0, 0, 0, 0); }
    SetLastError(ERROR_MOD_NOT_FOUND); return TRUE;
}

/* M5 S6: ProcessSignaturePolicy as a location rule (mitig_ext.c) */
int kex_mitig_sig_load(const char *name, DWORD flags, HMODULE *already);
int kex_mitig_sig_after(HMODULE h, HMODULE already, DWORD flags);
static HMODULE sig_after(HMODULE h, HMODULE already, DWORD flags)
{
    if (kex_mitig_sig_after(h, already, flags)) { DWORD e = GetLastError(); FreeLibrary(h); SetLastError(e); return NULL; }
    return h;
}

static HMODULE load_ex_a_from(LPCSTR name, HANDLE file, DWORD flags, void *ra)
{
    HMODULE h, pre; char lk[MAX_PATH], gp[MAX_PATH], og[MAX_PATH];
    {   LPCSTR kex_link_path_if_dir(LPCSTR in, char *buf); name = kex_link_path_if_dir(name, lk); }   /* build 149: link_ext.c */
    name = gdiplus_pick(name, gp, ra);                                /* build 153 */
    if (!(flags & 0x62)) { LPCSTR n0 = name; name = opengl_pick(name, og, ra); if (name == n0 && angle_refused(name, ra)) return NULL; }   /* build 208 (not for data/image-resource loads) */
    kex_trace(name ? name : "LoadLibraryExA(null)", flags, 0, 0, 0);
    if (kex_mitig_sig_load(name, flags, &pre)) return NULL;
    {   DWORD e0 = GetLastError();
        SetLastError(0);
        if ((h = kex_climg_load(name, flags))) return h;      /* .NET assembly, DONT_RESOLVE_DLL_REFERENCES: no entry point */
        if (GetLastError() == ERROR_NOT_ENOUGH_MEMORY) return NULL;   /* build 215: ours, but no memory */
        SetLastError(e0); }
    {   HMODULE kex_dataload(const char *, DWORD); if ((h = kex_dataload(name, flags))) return h; }   /* build 217: dataload_ext.c */
    note_runtime_load(name, flags);
    kex_tls_before_load();
    if (!(flags & 0x62)) kex_bigsec_prepare(name);
    kex_k32_clear_load_message();
    kex_tls_enter();
    {   void kex_noentry_load(const char *); BOOL ne = (flags & DONT_RESOLVE_DLL_REFERENCES) && !(flags & 0x62) && name;   /* veh_ext.c */
        if (ne) kex_noentry_load(name);
        h = load_ex_a(name, file, flags);
        if (ne) { DWORD e = GetLastError(); kex_noentry_load(NULL); SetLastError(e); } }
    kex_tls_leave();
    { BOOL kex_tls_in_load(void); void kex_tebstat_wait(void); if (!kex_tls_in_load()) kex_tebstat_wait(); }   /* tebole_ext.c */
    kex_trace(h ? "  -> loaded" : "  -> failed", (DWORD)(ULONG_PTR)h, GetLastError(), 0, 0);
    return after_load(sig_after(h, pre, flags), flags, name);
}
HMODULE KEXAPI kex_LoadLibraryExA(LPCSTR name, HANDLE file, DWORD flags)
{
    return load_ex_a_from(name, file, flags, __builtin_return_address(0));
}

HMODULE KEXAPI kex_LoadLibraryA(LPCSTR name)
{
    HMODULE h, pre; char gp[MAX_PATH], og[MAX_PATH];
    name = gdiplus_pick(name, gp, __builtin_return_address(0));                                /* build 153 */
    {   LPCSTR n0 = name; name = opengl_pick(name, og, __builtin_return_address(0));    /* build 208 */
        if (name == n0 && angle_refused(name, __builtin_return_address(0))) return NULL; }
    kex_trace(name ? name : "LoadLibraryA(null)", 0, 0, 0, 0);
    if (kex_mitig_sig_load(name, 0, &pre)) return NULL;
    note_runtime_load(name, 0);
    kex_tls_before_load();
    kex_bigsec_prepare(name);
    kex_k32_clear_load_message();
    kex_tls_enter();
    h = LoadLibraryA(name);
    kex_tls_leave();
    { BOOL kex_tls_in_load(void); void kex_tebstat_wait(void); if (!kex_tls_in_load()) kex_tebstat_wait(); }   /* tebole_ext.c */
    kex_trace(h ? "  -> loaded" : "  -> failed", (DWORD)(ULONG_PTR)h, GetLastError(), 0, 0);
    return after_load(sig_after(h, pre, 0), 0, name);
}

static HMODULE load_ex_w_from(LPCWSTR name, HANDLE file, DWORD flags, void *ra)
{
    char a[MAX_PATH * 2];
    if (!name) { SetLastError(ERROR_INVALID_PARAMETER); return NULL; }
    if (!w_to_a(name, a, sizeof(a))) { SetLastError(ERROR_FILENAME_EXCED_RANGE); return NULL; }
    return load_ex_a_from(a, file, flags, ra);
}
HMODULE KEXAPI kex_LoadLibraryExW(LPCWSTR name, HANDLE file, DWORD flags)
{
    return load_ex_w_from(name, file, flags, __builtin_return_address(0));
}

HMODULE KEXAPI kex_LoadLibraryW(LPCWSTR name)
{
    return load_ex_w_from(name, NULL, 0, __builtin_return_address(0));
}
