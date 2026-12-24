/* filever_ext.c - file version of the core system DLLs follows the KernelEx profile (2026-11-02).
 *
 * Programs that want the "real" Windows version read the version resource of kernel32.dll (or kernelbase.dll /
 * ntdll.dll) instead of asking GetVersionEx - Chromium's base::win::OSInfo::Kernel32Version() does, and its
 * user-agent code stops (NOTREACHED, components/embedder_support/user_agent_utils.cc:104) on anything older
 * than Windows 10 when the reported OS is Windows 10. On Windows 98 that file says 4.10.2222.
 * When the process runs under an NT version profile (the api-ms shells pass it, peb_ext.c), GetFileVersionInfo
 * of those three files reports the profile's version in VS_FIXEDFILEINFO (file and product version, x.y.build.0),
 * the same way Windows' compatibility layers keep these consistent. Other files and programs in plain
 * Windows 98 mode are untouched. VERSION.DLL routes: GetFileVersionInfoA/W, GetFileVersionInfoExA/W. */
#include <windows.h>

#define KEXAPI WINAPI
FARPROC kex_prev_impl(const char *dll, const char *name);                  /* gdiguard_ext.c */
BOOL kex_profile_nt_version(PDWORD major, PDWORD minor, PDWORD build);      /* peb_ext.c */

static int is_core(const void *path, int wide)
{
    static const char *const names[] = { "kernel32", "kernelbase", "ntdll" };
    char base[32]; int i, n = 0, start = 0, k;
    if (!path) return 0;
    for (i = 0; ; i++) {                                     /* start of the last path component */
        unsigned c = wide ? ((const WCHAR *)path)[i] : ((const unsigned char *)path)[i];
        if (!c) break;
        if (c == '\\' || c == '/' || c == ':') start = i + 1;
        if (i > 4096) return 0;
    }
    for (i = start; n < (int)sizeof(base) - 1; i++) {
        unsigned c = wide ? ((const WCHAR *)path)[i] : ((const unsigned char *)path)[i];
        if (!c || c == '.') break;
        if (c >= 'A' && c <= 'Z') c += 32;
        if (c > 127) return 0;
        base[n++] = (char)c;
    }
    base[n] = 0;
    for (k = 0; k < 3; k++) if (!lstrcmpA(base, names[k])) return 1;
    if (!lstrcmpA(base, "msi")) {                           /* build 132: only the system copy (a bare name finds it too) */
        char sys[MAX_PATH], a[MAX_PATH]; int sl;
        if (!start) return 2;
        if (!GetSystemDirectoryA(sys, MAX_PATH)) return 0;
        if (wide) { if (!WideCharToMultiByte(CP_ACP, 0, (const WCHAR *)path, -1, a, MAX_PATH, NULL, NULL)) return 0; }
        else lstrcpynA(a, (const char *)path, MAX_PATH);
        sl = lstrlenA(sys);
        if (start - 1 == sl && CompareStringA(LOCALE_SYSTEM_DEFAULT, NORM_IGNORECASE, a, sl, sys, sl) == CSTR_EQUAL) return 2;
    }
    return 0;
}

/* build 132: Windows Installer. Setups check the version of SYSTEM\msi.dll before they use MSI 3 (measured: the .NET
 * Framework 3.5 SP1 setup, dd_depcheck log: "FileVersionCheck ... C:\WINDOWS\SYSTEM\msi.dll. Version on user's
 * machine: 2.0.2600.2. Version to be installed: 3.1.4000.2435" -> blocking component "Microsoft Windows Installer 3.1").
 * Windows 98 has MSI 2.0; for modern programs kexnt's msicompat_ext.c / installer_ext.c supply what MSI 3.x adds
 * (version-4 packages, the MSI 3 functions and ordinals). Such programs see the version Windows XP SP3 ships,
 * 3.1.4001.5512, in VS_FIXEDFILEINFO; Windows 98 programs still see 2.0. */
static void patch_msi(void *data, DWORD len)
{
    DWORD i, *d = (DWORD *)data;
    if (!data || len < 64) return;
    for (i = 0; i + 13 <= len / 4; i++)
        if (d[i] == 0xFEEF04BDUL) { d[i + 2] = d[i + 4] = 0x00030001UL; d[i + 3] = d[i + 5] = (4001UL << 16) | 5512UL; return; }
}

static void patch(void *data, DWORD len)
{
    DWORD maj, min, build, i, *d = (DWORD *)data;
    if (!data || len < 64) return;
    if (!kex_profile_nt_version(&maj, &min, &build)) {
        /* build 216: no api-ms shell in the process has passed the profile (measured, probes/k32ver.c: GetVersionEx 10.0.19044,
         * kernel32.dll 4.10). Microsoft Edge's msedge.exe imports none: its crash handler's pipe was not made inheritable
         * ("Vista+" only) and msedge.dll stopped at a CHECK for Windows 10. Ask what GetVersionEx tells this program. */
        LONG WINAPI kex_RtlGetVersion(OSVERSIONINFOW *v); OSVERSIONINFOW v;
        ZeroMemory(&v, sizeof(v)); v.dwOSVersionInfoSize = sizeof(v);
        if (kex_RtlGetVersion(&v) || v.dwPlatformId != VER_PLATFORM_WIN32_NT) return;
        maj = v.dwMajorVersion; min = v.dwMinorVersion; build = v.dwBuildNumber & 0xFFFF;
    }
    for (i = 0; i + 13 <= len / 4; i++)
        if (d[i] == 0xFEEF04BDUL) {                          /* VS_FIXEDFILEINFO.dwSignature */
            d[i + 2] = d[i + 4] = (maj << 16) | (min & 0xFFFF);   /* dwFileVersionMS, dwProductVersionMS */
            d[i + 3] = d[i + 5] = build << 16;                     /* dwFileVersionLS, dwProductVersionLS */
            return;
        }
}

/* build 216: large files. Windows 98's VERSION.DLL maps the whole file into the memory all programs share (0x80000000-0xBFFFFFFF);
 * with a few hundred MB of it in use (another setup's window still open) it fails with ERROR_NOT_ENOUGH_MEMORY (probes/verbig.c).
 * Measured: Microsoft Edge's updater reads the version of its 240 MB browser package after checking its signature, got none and
 * stopped ("Microsoft installer verification failed", 0xa0430233). Then the version resource is read here with plain file reads
 * and Windows' functions get a small file (a DLL with that resource only, in the TEMP folder, deleted at once): the answer has
 * the layout they always give. */
static BOOL rd(HANDLE f, DWORD at, void *p, DWORD n) { DWORD g; return SetFilePointer(f, (LONG)at, NULL, FILE_BEGIN) == at && ReadFile(f, p, n, &g, NULL) && g == n; }
static BOOL small_copy(const void *name, int wide, char *tmp)
{
    enum { HD = 0x200, DATA = 0x60 };
    char a[MAX_PATH], dir[MAX_PATH]; BYTE h[1024], *b = NULL; DWORD pe, no, so, i, va, rsva, raw = 0, vs = 0, at, len, lang = 0, wr, e; int lv; HANDLE f, o; BOOL ok = FALSE; WORD ns;
    if (wide) { if (!WideCharToMultiByte(CP_ACP, 0, (LPCWSTR)name, -1, a, MAX_PATH, NULL, NULL)) return FALSE; }
    else lstrcpynA(a, (LPCSTR)name, MAX_PATH);
    f = CreateFileA(a, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    if (!rd(f, 0, h, 64) || h[0] != 'M' || h[1] != 'Z') goto out;
    pe = *(DWORD *)(h + 60);
    if (!rd(f, pe, h, 24 + 240) || *(DWORD *)h != 0x4550) goto out;
    ns = *(WORD *)(h + 6); so = *(WORD *)(h + 20); no = *(WORD *)(h + 24) == 0x20B ? 112 : 96;
    rsva = *(DWORD *)(h + 24 + no + 16);                            /* directory 2: resources */
    if (!rsva || ns > 96) goto out;
    for (i = 0; i < ns; i++) {
        BYTE sh[40];
        if (!rd(f, pe + 24 + so + 40 * i, sh, 40)) goto out;
        va = *(DWORD *)(sh + 12); vs = *(DWORD *)(sh + 16);
        if (rsva >= va && rsva - va < vs) { raw = *(DWORD *)(sh + 20) + (rsva - va); vs -= rsva - va; break; }
    }
    if (!raw) goto out;
    for (at = 0, lv = 0; lv < 3; lv++) {                            /* type 16 (RT_VERSION), its first name, its first language */
        DWORD d[4], en[2], n, k;
        if (at > vs || !rd(f, raw + at, d, 16)) goto out;
        n = (d[3] & 0xFFFF) + (d[3] >> 16);
        for (k = 0; k < n && k < 4096; k++) {
            if (!rd(f, raw + at + 16 + 8 * k, en, 8)) goto out;
            if (lv || en[0] == 16) break;
        }
        if (k == n || k == 4096 || !(en[1] >> 31) != (lv == 2)) goto out;
        if (lv == 2) lang = en[0];
        at = en[1] & 0x7FFFFFFF;
    }
    {   DWORD d[4];
        if (at > vs || !rd(f, raw + at, d, 16)) goto out;
        len = d[1];
        if (len < 64 || len > 0x40000 || d[0] < rsva || d[0] - rsva > vs || len > vs - (d[0] - rsva)) goto out;
        at = raw + (d[0] - rsva); }
    wr = HD + ((DATA + len + 511) & ~511UL);
    if (!(b = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, wr)) || !rd(f, at, b + HD + DATA, len)) goto out;
    b[0] = 'M'; b[1] = 'Z'; b[2] = 0x90; b[4] = 3; b[8] = 4; b[0x18] = 0x40 /* e_lfarlc: a new-style executable */; *(DWORD *)(b + 60) = 64;
    {   IMAGE_NT_HEADERS32 *nt = (IMAGE_NT_HEADERS32 *)(b + 64); IMAGE_SECTION_HEADER *sc = (IMAGE_SECTION_HEADER *)(nt + 1); DWORD *r = (DWORD *)(b + HD);
        nt->Signature = IMAGE_NT_SIGNATURE; nt->FileHeader.Machine = 0x14C; nt->FileHeader.NumberOfSections = 1; nt->FileHeader.SizeOfOptionalHeader = sizeof(nt->OptionalHeader); nt->FileHeader.Characteristics = 0x2102;
        nt->OptionalHeader.Magic = 0x10B; nt->OptionalHeader.ImageBase = 0x10000000; nt->OptionalHeader.SectionAlignment = 0x1000; nt->OptionalHeader.FileAlignment = 0x200;
        nt->OptionalHeader.MajorOperatingSystemVersion = nt->OptionalHeader.MajorSubsystemVersion = 4; nt->OptionalHeader.Subsystem = 2;
        nt->OptionalHeader.SizeOfImage = 0x1000 + ((wr - HD + 0xFFF) & ~0xFFFUL); nt->OptionalHeader.SizeOfHeaders = HD; nt->OptionalHeader.NumberOfRvaAndSizes = 16;
        nt->OptionalHeader.DataDirectory[2].VirtualAddress = 0x1000; nt->OptionalHeader.DataDirectory[2].Size = DATA + len;
        lstrcpynA((char *)sc->Name, ".rsrc", 8); sc->Misc.VirtualSize = DATA + len; sc->VirtualAddress = 0x1000; sc->SizeOfRawData = wr - HD; sc->PointerToRawData = HD; sc->Characteristics = 0x40000040;
        r[3] = 0x10000; r[4] = 16; r[5] = 0x80000018;               /* type -> name -> language -> data */
        r[9] = 0x10000; r[10] = 1; r[11] = 0x80000030;
        r[15] = 0x10000; r[16] = lang; r[17] = 0x48;
        r[18] = 0x1000 + DATA; r[19] = len; }
    if (!GetTempPathA(MAX_PATH - 14, dir) || !GetTempFileNameA(dir, "KXV", 0, tmp)) goto out;
    o = CreateFileA(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (o != INVALID_HANDLE_VALUE) { ok = WriteFile(o, b, wr, &e, NULL) && e == wr; CloseHandle(o); }
    if (!ok) DeleteFileA(tmp);
out:
    if (b) HeapFree(GetProcessHeap(), 0, b);
    CloseHandle(f);
    return ok;
}
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
static DWORD vsize(const char *fn, FARPROC *cache, const void *name, LPDWORD h, int wide)
{
    typedef DWORD (WINAPI *T)(const void *, LPDWORD); DWORD r, e; char t[MAX_PATH]; WCHAR w[MAX_PATH];
    if (!*cache) *cache = kex_prev_impl("VERSION.DLL", fn);
    if (!*cache) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return 0; }
    r = ((T)(void *)*cache)(name, h);
    if (r || (e = GetLastError()) != ERROR_NOT_ENOUGH_MEMORY || !name || !small_copy(name, wide, t)) return r;
    if (wide) MultiByteToWideChar(CP_ACP, 0, t, -1, w, MAX_PATH);
    r = ((T)(void *)*cache)(wide ? (const void *)w : (const void *)t, h);
    kex_crashnote("--- version information of a large file read by kexnt, Windows had no memory for it (size, error)", r, r ? 0 : GetLastError(), 0, 0);
    DeleteFileA(t);
    SetLastError(r ? 0 : e);
    return r;
}
static FARPROC c_sa, c_sw;
DWORD KEXAPI kex_GetFileVersionInfoSizeA(LPCSTR name, LPDWORD h) { return vsize("GetFileVersionInfoSizeA", &c_sa, name, h, 0); }
DWORD KEXAPI kex_GetFileVersionInfoSizeW(LPCWSTR name, LPDWORD h) { return vsize("GetFileVersionInfoSizeW", &c_sw, name, h, 1); }

typedef BOOL (WINAPI *T_GFVI)(const void *, DWORD, DWORD, LPVOID);
typedef BOOL (WINAPI *T_GFVIX)(DWORD, const void *, DWORD, DWORD, LPVOID);
static BOOL gfvi(const char *fn, T_GFVI *cache, const void *name, DWORD h, DWORD len, LPVOID data, int wide)
{
    BOOL r;
    if (!*cache) *cache = (T_GFVI)(void *)kex_prev_impl("VERSION.DLL", fn);
    if (!*cache) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    r = (*cache)(name, h, len, data);
    if (!r && GetLastError() == ERROR_NOT_ENOUGH_MEMORY && name) {
        char t[MAX_PATH]; WCHAR w[MAX_PATH];
        if (small_copy(name, wide, t)) {
            if (wide) MultiByteToWideChar(CP_ACP, 0, t, -1, w, MAX_PATH);
            r = (*cache)(wide ? (const void *)w : (const void *)t, h, len, data); DeleteFileA(t); SetLastError(r ? 0 : ERROR_NOT_ENOUGH_MEMORY); }
    }
    if (r) { int c = is_core(name, wide); if (c == 1) patch(data, len); else if (c == 2) patch_msi(data, len); }
    return r;
}
static T_GFVI c_a, c_w;
BOOL KEXAPI kex_GetFileVersionInfoA(LPCSTR name, DWORD h, DWORD len, LPVOID data)
{ return gfvi("GetFileVersionInfoA", &c_a, name, h, len, data, 0); }
BOOL KEXAPI kex_GetFileVersionInfoW(LPCWSTR name, DWORD h, DWORD len, LPVOID data)
{ return gfvi("GetFileVersionInfoW", &c_w, name, h, len, data, 1); }

/* Ex (Vista+): the flags only choose MUI/neutral resources; Windows 98 has neither. */
static BOOL gfvix(const char *fn, const char *plain, T_GFVIX *cx, T_GFVI *cp, DWORD fl, const void *name,
                  DWORD h, DWORD len, LPVOID data, int wide)
{
    BOOL r;
    if (!*cx) *cx = (T_GFVIX)(void *)kex_prev_impl("VERSION.DLL", fn);
    if (!*cx) return gfvi(plain, cp, name, h, len, data, wide);
    r = (*cx)(fl, name, h, len, data);
    if (r) { int c = is_core(name, wide); if (c == 1) patch(data, len); else if (c == 2) patch_msi(data, len); }
    return r;
}
static T_GFVIX cx_a, cx_w;
BOOL KEXAPI kex_GetFileVersionInfoExA(DWORD fl, LPCSTR name, DWORD h, DWORD len, LPVOID data)
{ return gfvix("GetFileVersionInfoExA", "GetFileVersionInfoA", &cx_a, &c_a, fl, name, h, len, data, 0); }
BOOL KEXAPI kex_GetFileVersionInfoExW(DWORD fl, LPCWSTR name, DWORD h, DWORD len, LPVOID data)
{ return gfvix("GetFileVersionInfoExW", "GetFileVersionInfoW", &cx_w, &c_w, fl, name, h, len, data, 1); }

/* build 216: GetFileVersionInfoSizeExA/W (Vista+): the flags only choose MUI / neutral resources, which Windows 98 has
 * not; the size is the plain function's. Microsoft Edge's msedgeupdate.dll imports the W form statically (KEXIMP). */
DWORD KEXAPI kex_GetFileVersionInfoSizeExW(DWORD fl, LPCWSTR name, LPDWORD h)
{
    (void)fl; return kex_GetFileVersionInfoSizeW(name, h);
}
DWORD KEXAPI kex_GetFileVersionInfoSizeExA(DWORD fl, LPCSTR name, LPDWORD h)
{
    (void)fl; return kex_GetFileVersionInfoSizeA(name, h);
}

/* Build 152: VerQueryValueA on a raw 32-bit (UTF-16) version resource. Windows NT's VerQueryValueA reads such a block
 * (as LoadResource returns it) and hands back strings converted to ANSI in the upper part of the caller's buffer,
 * which callers size at 1.5 times the resource for that. Windows 98's VerQueryValueA reads only the ANSI blocks of its
 * own GetFileVersionInfoA. The Windows XP hotfix engine (update.exe 6.3) reads hal.dll's InternalName exactly that
 * way (MapViewOfFileEx, FindResourceA(view|1, 1, RT_VERSION), copy to len*1.5, VerQueryValueA): Translation was found,
 * "\StringFileInfo\040904b0\InternalName" was not, and the WIC install stopped ("GetInternalHalFileName ... Failed:
 * 0xf00b"; probes/halver.c, 2026-12-06). Windows 98's function runs first; only when it fails on a UTF-16 block is the
 * value looked up here: strings are converted to ANSI at block + wLength + (offset of the UTF-16 value) / 2, the place
 * NT uses, and *len is the value length in characters; other values are returned in place. */
typedef BOOL (WINAPI *T_VQVA)(LPCVOID, LPCSTR, LPVOID *, PUINT);
static int vw_is_unicode(const BYTE *b)
{
    static const char k[] = "VS_VERSION_INFO";
    int i;
    for (i = 0; k[i]; i++) if (((const WCHAR *)(b + 6))[i] != (WCHAR)k[i]) return 0;
    return 1;
}
static const BYTE *vw_align(const BYTE *base, const BYTE *p) { return base + (((p - base) + 3) & ~3); }
/* child of node whose key matches comp[0..n) (ASCII, case-insensitive) */
static const BYTE *vw_child(const BYTE *base, const BYTE *node, const char *comp, int n)
{
    const BYTE *end = node + *(const WORD *)node, *p;
    const WCHAR *key = (const WCHAR *)(node + 6);
    WORD vl = *(const WORD *)(node + 2), type = *(const WORD *)(node + 4);
    while (*key) key++;
    p = vw_align(base, (const BYTE *)(key + 1));
    p = vw_align(base, p + (type == 1 ? vl * 2 : vl));
    while (p + 6 < end) {
        WORD cl = *(const WORD *)p;
        const WCHAR *ck = (const WCHAR *)(p + 6);
        int i;
        if (cl < 6 || p + cl > end) return NULL;
        for (i = 0; i < n && ck[i]; i++) {
            WCHAR a = ck[i], c = (WCHAR)(unsigned char)comp[i];
            if (a >= 'A' && a <= 'Z') a += 32;
            if (c >= 'A' && c <= 'Z') c += 32;
            if (a != c) break;
        }
        if (i == n && !ck[n]) return p;
        p = vw_align(base, p + cl);
    }
    return NULL;
}
static BOOL vw_query(BYTE *base, LPCSTR sub, LPVOID *out, PUINT len)
{
    const BYTE *node = base, *val;
    const WCHAR *key;
    WORD vl, type;
    while (*sub) {
        int n = 0;
        while (*sub == '\\') sub++;
        if (!*sub) break;
        while (sub[n] && sub[n] != '\\') n++;
        if (!(node = vw_child(base, node, sub, n))) return FALSE;
        sub += n;
    }
    key = (const WCHAR *)(node + 6);
    while (*key) key++;
    val = vw_align(base, (const BYTE *)(key + 1));
    vl = *(const WORD *)(node + 2); type = *(const WORD *)(node + 4);
    if (!vl) return FALSE;
    if (type == 1 && node != base) {
        char *a = (char *)base + *(const WORD *)base + (val - base) / 2;
        int c = WideCharToMultiByte(CP_ACP, 0, (LPCWSTR)val, vl, a, vl * 2, NULL, NULL);
        if (c <= 0) return FALSE;
        if (a[c - 1]) a[c] = 0;
        *out = a; if (len) *len = vl;
        return TRUE;
    }
    *out = (LPVOID)val; if (len) *len = vl;
    return TRUE;
}
BOOL KEXAPI kex_VerQueryValueA(LPCVOID blk, LPCSTR sub, LPVOID *out, PUINT len)
{
    static T_VQVA prev;
    BOOL r;
    if (!prev) prev = (T_VQVA)(void *)kex_prev_impl("VERSION.DLL", "VerQueryValueA");
    r = prev ? prev(blk, sub, out, len) : FALSE;
    if (r || !blk || !sub || !out || IsBadReadPtr(blk, 6 + 32) || !vw_is_unicode((const BYTE *)blk)) return r;
    if (IsBadReadPtr(blk, *(const WORD *)blk)) return FALSE;
    return vw_query((BYTE *)blk, sub, out, len);
}
