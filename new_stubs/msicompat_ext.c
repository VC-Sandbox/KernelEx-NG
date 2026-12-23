/* msicompat_ext.c - Windows Installer packages made for Windows Installer 3+ on Windows Installer 2.0 (build 125).
 *
 * Measured in the test VM (build 124): the Visual C++ 2013 runtime packages (vc_runtimeMinimum_x86.msi,
 * vc_runtimeAdditional_x86.msi, WiX 3.7) fail in Windows 98's MSI 2.0 before anything is read:
 *   msiexec /i: "Note: 1: 2203 2: <package> 3: -2147286779" = STG_E_OLDDLL, MainEngineThread returns 1620.
 * Cause 1: they are compound files of version 4 (4096-byte sectors, header major version 4) - Windows 98's OLE32
 *          only opens version 3 (512-byte sectors).
 * Cause 2: their summary information asks for Windows Installer 3.01 (PID_PAGECOUNT 301; MSI 2.0 refuses > 200).
 * Their tables use nothing MSI 2.0 lacks (File/Component/Registry/standard actions; checked with msidb.py).
 *
 * What kexnt does: the program's Windows Installer calls (below) get, for a READ-ONLY use of a Windows Installer
 * package/patch/transform that is a version-4 compound file, or a
 * package or patch whose summary asks for a Windows Installer newer than 2.0, is served from a converted copy in %TEMP%
 * (KXMxxxx.TMP): every storage and stream copied unchanged into a version-3 compound file made by Windows 98's
 * own OLE32 (StgCreateDocfile), the root CLSID and state bits kept, and only the summary's "minimum installer
 * version" lowered to Windows Installer 2.0 (database: page count 200; patch: word count 3). The original file is never written. Anything else - other files, write access, other
 * CLSIDs - goes to OLE32 unchanged. Each conversion is noted in KEXCRASH and in %WINDIR%\KEXMSI.LOG.
 * The compound file format: [MS-CFB] (public specification). */
#include "kexnt_common.h"
#include <objbase.h>

void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);

static const GUID CLSID_MsiDb    = {0x000C1084,0,0,{0xC0,0,0,0,0,0,0,0x46}};
static const GUID CLSID_MsiPatch = {0x000C1086,0,0,{0xC0,0,0,0,0,0,0,0x46}};
static const GUID CLSID_MsiXform = {0x000C1082,0,0,{0xC0,0,0,0,0,0,0,0x46}};

/* ---------------- compound file reader (version 3 and 4) ---------------- */
typedef struct {
    HANDLE f; DWORD fsize; DWORD ss, mss, cutoff;          /* sector size, mini sector size, mini stream cutoff */
    DWORD *fat; DWORD nfat; DWORD *minifat; DWORD nminifat;
    BYTE *dir; DWORD ndir;                                 /* directory entries, 128 bytes each */
    BYTE *ministream; DWORD ministream_len;
} CFB;
#define ENDOFCHAIN 0xFFFFFFFEUL
#define FREESECT   0xFFFFFFFFUL
static void *xalloc(DWORD n) { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n ? n : 1); }
static void xfree(void *p) { if (p) HeapFree(GetProcessHeap(), 0, p); }
static BOOL rd_at(CFB *c, DWORD off, void *b, DWORD n)
{
    DWORD got = 0;
    if (off > c->fsize || n > c->fsize - off) return FALSE;
    if (SetFilePointer(c->f, (LONG)off, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER) return FALSE;
    return ReadFile(c->f, b, n, &got, NULL) && got == n;
}
static BOOL rd_sec(CFB *c, DWORD s, void *b) { return rd_at(c, (s + 1) * c->ss, b, c->ss); }
/* whole chain from a FAT start sector into a new buffer (len = bytes wanted; 0 = whole chain) */
static BYTE *rd_chain(CFB *c, DWORD start, DWORD len, DWORD *outlen)
{
    DWORD n = 0, s = start, cap; BYTE *b;
    for (s = start; s < c->nfat && n < c->nfat; s = c->fat[s]) n++;      /* chain length (bounded) */
    if (s != ENDOFCHAIN && n) { /* tolerate */ }
    cap = n * c->ss; if (len && len < cap) cap = len;
    b = (BYTE *)xalloc(cap + c->ss);
    if (!b) return NULL;
    { DWORD pos = 0, k = 0; BYTE *tmp = (BYTE *)xalloc(c->ss);
      for (s = start; s < c->nfat && k < n && pos < cap; s = c->fat[s], k++) {
          if (!rd_sec(c, s, tmp)) { xfree(tmp); xfree(b); return NULL; }
          { DWORD m = cap - pos < c->ss ? cap - pos : c->ss; CopyMemory(b + pos, tmp, m); pos += m; }
      }
      xfree(tmp);
      if (outlen) *outlen = pos; }
    return b;
}
static void cfb_close(CFB *c)
{
    xfree(c->fat); xfree(c->minifat); xfree(c->dir); xfree(c->ministream);
    if (c->f != INVALID_HANDLE_VALUE) CloseHandle(c->f);
    ZeroMemory(c, sizeof(*c)); c->f = INVALID_HANDLE_VALUE;
}
static BOOL cfb_open(CFB *c, const char *path)
{
    BYTE h[512]; DWORD nfatsec, dirstart, ministart, nmini, difstart, ndif, i, k, *difat = NULL, ndifat;
    ZeroMemory(c, sizeof(*c));
    c->f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (c->f == INVALID_HANDLE_VALUE) return FALSE;
    c->fsize = GetFileSize(c->f, NULL);
    if (!rd_at(c, 0, h, 512) || *(DWORD *)h != 0xE011CFD0UL || *(DWORD *)(h + 4) != 0xE11AB1A1UL) goto bad;
    c->ss = 1u << *(WORD *)(h + 30); c->mss = 1u << *(WORD *)(h + 32);
    if (c->ss != 512 && c->ss != 4096) goto bad;
    nfatsec = *(DWORD *)(h + 44); dirstart = *(DWORD *)(h + 48); c->cutoff = *(DWORD *)(h + 56);
    ministart = *(DWORD *)(h + 60); nmini = *(DWORD *)(h + 64); difstart = *(DWORD *)(h + 68); ndif = *(DWORD *)(h + 72);
    if (nfatsec > (c->fsize / c->ss) + 1 || ndif > 4096) goto bad;
    ndifat = 109 + ndif * (c->ss / 4 - 1);
    if (!(difat = (DWORD *)xalloc(ndifat * 4))) goto bad;
    CopyMemory(difat, h + 76, 109 * 4);
    { DWORD s = difstart, pos = 109, *sec = (DWORD *)xalloc(c->ss);
      for (k = 0; k < ndif && s < 0xFFFFFFFAUL && sec; k++) {
          if (!rd_sec(c, s, sec)) break;
          CopyMemory(difat + pos, sec, c->ss - 4); pos += c->ss / 4 - 1; s = sec[c->ss / 4 - 1];
      }
      xfree(sec); }
    c->nfat = nfatsec * (c->ss / 4);
    if (!(c->fat = (DWORD *)xalloc(c->nfat * 4))) goto bad;
    for (i = 0; i < nfatsec; i++) if (!rd_sec(c, difat[i], (BYTE *)c->fat + i * c->ss)) goto bad;
    { DWORD dl; c->dir = rd_chain(c, dirstart, 0, &dl); if (!c->dir) goto bad; c->ndir = dl / 128; }
    if (nmini && ministart < c->nfat) {
        DWORD ml; BYTE *m = rd_chain(c, ministart, 0, &ml);
        if (!m) goto bad;
        c->minifat = (DWORD *)m; c->nminifat = ml / 4;
    }
    {   /* root entry (0): the mini stream */
        DWORD rs = *(DWORD *)(c->dir + 116), rl = *(DWORD *)(c->dir + 120);
        if (rl && rs < c->nfat) c->ministream = rd_chain(c, rs, rl, &c->ministream_len);
    }
    xfree(difat);
    return TRUE;
bad:
    xfree(difat); cfb_close(c);
    return FALSE;
}
static BYTE *cfb_stream(CFB *c, DWORD e, DWORD *len)
{
    BYTE *d = c->dir + e * 128; DWORD start = *(DWORD *)(d + 116), size = *(DWORD *)(d + 120);
    if (c->ss == 512) size &= 0xFFFFFFFFUL;                /* v3: high DWORD of the size is ignored */
    *len = 0;
    if (size < c->cutoff) {                                /* in the mini stream */
        BYTE *b = (BYTE *)xalloc(size + 1); DWORD pos = 0, s = start, k = 0;
        if (!b) return NULL;
        while (pos < size && s < c->nminifat && k++ < c->nminifat) {
            DWORD off = s * c->mss, m = size - pos < c->mss ? size - pos : c->mss;
            if (!c->ministream || off + m > c->ministream_len) break;
            CopyMemory(b + pos, c->ministream + off, m); pos += m; s = c->minifat[s];
        }
        *len = pos; return b;
    }
    return rd_chain(c, start, size, len);
}

/* ---------------- copy into a new version-3 file through OLE32 ---------------- */
typedef HRESULT (WINAPI *T_SCD)(const WCHAR *, DWORD, DWORD, IStorage **);
typedef HRESULT (WINAPI *T_SOS)(const WCHAR *, IStorage *, DWORD, SNB, DWORD, IStorage **);
static int g_fixed;                                        /* summary changes made in the current conversion */
/* Windows 98's lstrcmpW is a stub (always 0) - own comparison */
static int wsame(const WCHAR *a, const WCHAR *b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }
/* MSI summary information - the "minimum installer" fields:
 *   database: PID_PAGECOUNT (14), 200 = Windows Installer 2.0 (lowered from 300/301/500)
 *   patch:    PID_WORDCOUNT (15), 3 = Windows Installer 2.0, 4 = 3.0, 5 = 3.1 (documented "Word Count Summary")
 * kind: 1 database, 2 patch, 0 other (nothing changed) */
static void fix_summary(BYTE *s, DWORD n, int kind)
{
    DWORD so, cnt, i, want_pid = kind == 1 ? 14 : 15; LONG limit = kind == 1 ? 200 : 3;
    if (!kind || n < 48) return;
    so = *(DWORD *)(s + 44);
    if (so + 8 > n) return;
    cnt = *(DWORD *)(s + so + 4);
    for (i = 0; i < cnt && so + 8 + 8 * i + 8 <= n; i++) {
        DWORD pid = *(DWORD *)(s + so + 8 + 8 * i), po = *(DWORD *)(s + so + 12 + 8 * i);
        if (pid == want_pid && so + po + 8 <= n && *(DWORD *)(s + so + po) == 3 /* VT_I4 */) {
            LONG *v = (LONG *)(s + so + po + 4);
            if (*v > limit) { *v = limit; g_fixed++; }
        }
    }
}
static int copy_tree(CFB *c, DWORD e, IStorage *dst, int is_db, int depth)
{
    /* entries of one storage form a red-black tree: walk left, self, right */
    BYTE *d; DWORD left, right, child, type, nl; WCHAR name[33]; int err = 0;
    if (e >= c->ndir || depth > 64) return 0;
    d = c->dir + e * 128;
    left = *(DWORD *)(d + 68); right = *(DWORD *)(d + 72); child = *(DWORD *)(d + 76); type = d[66];
    nl = *(WORD *)(d + 64);
    if (left != FREESECT) err |= copy_tree(c, left, dst, is_db, depth + 1);
    if (nl >= 2 && nl <= 64) {
        CopyMemory(name, d, nl); name[nl / 2 - 1] = 0;
        if (type == 2) {                                   /* stream */
            DWORD len; BYTE *data = cfb_stream(c, e, &len); IStream *st = NULL; ULONG w;
            if (!data) err = 1;
            else {
                if (wsame(name, L"\x05SummaryInformation")) fix_summary(data, len, is_db);
                if (FAILED(dst->lpVtbl->CreateStream(dst, name, STGM_CREATE | STGM_WRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &st))) err = 1;
                else { if (len && (FAILED(st->lpVtbl->Write(st, data, len, &w)) || w != len)) err = 1; st->lpVtbl->Release(st); }
                xfree(data);
            }
        } else if (type == 1) {                            /* storage */
            IStorage *sub = NULL;
            if (FAILED(dst->lpVtbl->CreateStorage(dst, name, STGM_CREATE | STGM_WRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &sub))) err = 1;
            else {
                sub->lpVtbl->SetClass(sub, (REFCLSID)(d + 80));
                if (*(DWORD *)(d + 96)) sub->lpVtbl->SetStateBits(sub, *(DWORD *)(d + 96), 0xFFFFFFFFUL);
                if (child != FREESECT) err |= copy_tree(c, child, sub, 0, depth + 1);
                sub->lpVtbl->Commit(sub, STGC_DEFAULT); sub->lpVtbl->Release(sub);
            }
        }
    }
    if (right != FREESECT) err |= copy_tree(c, right, dst, is_db, depth + 1);
    return err;
}

static void hex8(char *o, DWORD v) { int i; for (i = 0; i < 8; i++) o[i] = "0123456789abcdef"[(v >> (28 - 4 * i)) & 15]; o[8] = 0; }
static void msilog(const char *a, const char *b, DWORD v)
{
    char p[MAX_PATH], h[12]; HANDLE f; DWORD w; SYSTEMTIME t; char ts[24]; int k = 0;
    if (!GetWindowsDirectoryA(p, MAX_PATH - 16)) return;
    lstrcatA(p, "\\KEXMSI.LOG");
    GetLocalTime(&t);
    { WORD v4[6] = { t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond }; int i;
      for (i = 0; i < 6; i++) { WORD x = v4[i]; if (i == 0) { ts[k++] = (char)('0' + x / 1000); ts[k++] = (char)('0' + x / 100 % 10); }
                                ts[k++] = (char)('0' + x / 10 % 10); ts[k++] = (char)('0' + x % 10); ts[k++] = i < 2 ? '-' : i == 2 ? ' ' : i < 5 ? ':' : ' '; }
      ts[k] = 0; }
    hex8(h, v);
    f = CreateFileA(p, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_ALWAYS, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    SetFilePointer(f, 0, NULL, FILE_END);
    WriteFile(f, ts, (DWORD)lstrlenA(ts), &w, NULL); WriteFile(f, a, (DWORD)lstrlenA(a), &w, NULL); WriteFile(f, " ", 1, &w, NULL);
    WriteFile(f, b, (DWORD)lstrlenA(b), &w, NULL); WriteFile(f, " ", 1, &w, NULL); WriteFile(f, h, 8, &w, NULL); WriteFile(f, "\r\n", 2, &w, NULL);
    CloseHandle(f);
}

/* build 214: the \x05SummaryInformation stream of the root storage itself (0 = none). A patch also has one in every transform
 * storage, and the directory's order is the order of creation: the first such entry of Office 2010 SP2's patches belongs to a
 * transform, whose word count asks for nothing - all of them were "no conversion needed" and Windows Installer 2.0 refused
 * them (word count 5: error 2754, 1637; setup's last page: "Some updates were not installed"). */
static DWORD root_summary(CFB *c, DWORD e, int depth)
{
    BYTE *d; WCHAR nm[33]; DWORD nl, r;
    if (e >= c->ndir || depth > 64) return 0;
    d = c->dir + e * 128; nl = *(WORD *)(d + 64);
    if (d[66] == 2 && nl >= 2 && nl <= 64) { CopyMemory(nm, d, nl); nm[nl / 2 - 1] = 0; if (wsame(nm, L"\x05SummaryInformation")) return e; }
    if (*(DWORD *)(d + 68) != FREESECT && (r = root_summary(c, *(DWORD *)(d + 68), depth + 1)) != 0) return r;
    return *(DWORD *)(d + 72) != FREESECT ? root_summary(c, *(DWORD *)(d + 72), depth + 1) : 0;
}
/* a version-3 file whose summary alone must change: plain copy, then the stream is rewritten in place (same length) - rebuilding
 * a 631 MB patch stream by stream would need its largest stream (200 MB) in memory */
static BOOL copy_and_fix(const char *src, const char *dst, const WCHAR *wdst, int kind)
{
    T_SOS sos = (T_SOS)(void *)kex_sysproc("OLE32.DLL", "StgOpenStorage"); IStorage *st = NULL; IStream *sm = NULL; BOOL ok = FALSE; STATSTG ss; BYTE *b; ULONG n;
    LARGE_INTEGER z;
    if (!sos || !CopyFileA(src, dst, FALSE)) return FALSE;
    SetFileAttributesA(dst, FILE_ATTRIBUTE_NORMAL);                  /* from a CD: read-only */
    if (FAILED(sos(wdst, NULL, STGM_READWRITE | STGM_SHARE_EXCLUSIVE, NULL, 0, &st))) return FALSE;
    if (SUCCEEDED(st->lpVtbl->OpenStream(st, L"\x05SummaryInformation", NULL, STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &sm))) {
        if (SUCCEEDED(sm->lpVtbl->Stat(sm, &ss, STATFLAG_NONAME)) && ss.cbSize.LowPart && ss.cbSize.LowPart < 0x100000 && (b = (BYTE *)xalloc(ss.cbSize.LowPart)) != NULL) {
            if (SUCCEEDED(sm->lpVtbl->Read(sm, b, ss.cbSize.LowPart, &n)) && n == ss.cbSize.LowPart) {
                g_fixed = 0; fix_summary(b, n, kind); z.QuadPart = 0;
                ok = g_fixed && SUCCEEDED(sm->lpVtbl->Seek(sm, z, STREAM_SEEK_SET, NULL)) && SUCCEEDED(sm->lpVtbl->Write(sm, b, ss.cbSize.LowPart, &n)) && n == ss.cbSize.LowPart;
            }
            xfree(b);
        }
        sm->lpVtbl->Release(sm);
    }
    if (ok) ok = SUCCEEDED(st->lpVtbl->Commit(st, STGC_DEFAULT));
    st->lpVtbl->Release(st);
    return ok;
}

/* does this file need converting? 1 = version-4 compound file of an MSI class, 2 = MSI database asking > 2.0
 * (3, decided in convert(): "system32" folders of downlevel merge modules) */
static int needs_conversion(CFB *c, int *kind)
{
    const BYTE *root = c->dir;
    const GUID *cl = (const GUID *)(root + 80);
    *kind = IsEqualGUID(cl, &CLSID_MsiDb) ? 1 : IsEqualGUID(cl, &CLSID_MsiPatch) ? 2 : 0;
    if (!*kind && !IsEqualGUID(cl, &CLSID_MsiXform)) return 0;
    if (c->ss != 512) return 1;
    if (*kind) {    /* version-3 file: only if its summary asks for more than Windows Installer 2.0 */
        DWORD e, len; BYTE *d;
        if ((e = root_summary(c, *(DWORD *)(c->dir + 76), 0)) != 0) {
            if (!(d = cfb_stream(c, e, &len))) return 0;
            g_fixed = 0; fix_summary(d, len, *kind); xfree(d);
            return g_fixed ? 2 : 0;
        }
    }
    return 0;
}


/* ---- LaunchCondition as on Windows XP SP2 (build 125) ----
 * Measured (VC++ 2013 minimum runtime, MSIQ.EXE + verbose log): LaunchCondition "VersionNT >= 501" -> "can only be
 * installed on Windows XP SP2 and newer platforms", 1603. Windows Installer 2.0 on Windows 98 leaves VersionNT empty
 * and ignores a VersionNT=501 command-line value (tested). kexnt presents Windows XP SP2 (5.1.2600) to these programs,
 * so in the converted copy only (never the original), LaunchCondition rows are rewritten with the values Windows
 * Installer sets on XP SP2: VersionNT 501, ServicePackLevel 2, WindowsBuild 2600, Version9X empty. Component and
 * sequence conditions are left alone (they choose what Windows 98 itself can use, e.g. "VersionNT >= 601" files,
 * service actions). */
typedef UINT (WINAPI *T_MODA)(LPCSTR, LPCSTR, DWORD *);
typedef UINT (WINAPI *T_MOVA)(DWORD, LPCSTR, DWORD *);
typedef UINT (WINAPI *T_MVE)(DWORD, DWORD);
typedef UINT (WINAPI *T_MVF)(DWORD, DWORD *);
typedef UINT (WINAPI *T_MRGS)(DWORD, UINT, LPSTR, DWORD *);
typedef DWORD (WINAPI *T_MCR)(UINT);
typedef UINT (WINAPI *T_MRSS)(DWORD, UINT, LPCSTR);
typedef UINT (WINAPI *T_MCH)(DWORD);
typedef UINT (WINAPI *T_MDC)(DWORD);
static int pfx(const char *p, const char *w) { while (*w && *p == *w) { p++; w++; } return !*w; }
static int idch(char ch) { return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '.'; }
static int cond_subst(const char *in, char *out, int cap, const char *const *val);
/* build 168: the values follow the Windows version this program is configured to see (its KernelEx profile), as
 * Windows Installer sets them on that Windows: VersionNT = major*100+minor (Windows Installer 5 reports 603 and build
 * 9600 on Windows 8.1 and later), ServicePackLevel, WindowsBuild. Measured: Eclipse Temurin JDK 17 (x86 MSI) has
 * "Windows 7 or later is required" - with the fixed XP SP2 values it failed even for a program set to Windows 10.
 * A program that sees Windows 98 (or no NT profile) keeps the XP SP2 values of build 125. */
static void u2a(DWORD x, char *o) { char t[12]; int n = 0, i = 0; do t[n++] = (char)('0' + x % 10); while ((x /= 10) && n < 11); while (n) o[i++] = t[--n]; o[i] = 0; }
static void nt_values(char *vnt, char *sp, char *bld)
{
    typedef BOOL (WINAPI *T_GVXW)(OSVERSIONINFOEXW *);
    static T_GVXW gv; OSVERSIONINFOEXW v; DWORD n;
    lstrcpyA(vnt, "501"); lstrcpyA(sp, "2"); lstrcpyA(bld, "2600");
    if (!gv) {   /* as kex_RtlGetVersion (installer_ext.c): resolved with this process's configuration */
        HMODULE m = LoadLibraryA("api-ms-win-core-sysinfo-l1-1-0.dll");
        if (m) gv = (T_GVXW)(void *)GetProcAddress(m, "GetVersionExW");
    }
    ZeroMemory(&v, sizeof(v)); v.dwOSVersionInfoSize = sizeof(v);
    if (!gv || !gv(&v) || v.dwPlatformId != VER_PLATFORM_WIN32_NT || v.dwMajorVersion < 5) return;
    n = v.dwMajorVersion * 100 + v.dwMinorVersion;
    if (n > 603) { n = 603; v.dwBuildNumber = 9600; v.wServicePackMajor = 0; }
    u2a(n, vnt); u2a(v.wServicePackMajor, sp); u2a(v.dwBuildNumber & 0xFFFF, bld);
}
static int xp_cond(const char *in, char *out, int cap)
{
    static char vnt[12], sp[12], bld[12]; static const char *val[4];
    if (!val[0]) { nt_values(vnt, sp, bld); val[0] = vnt; val[1] = sp; val[2] = bld; val[3] = "\"\""; }
    return cond_subst(in, out, cap, val);
}
static int cond_subst(const char *in, char *out, int cap, const char *const *val)
{
    static const char *nm[] = { "VersionNT", "ServicePackLevel", "WindowsBuild", "Version9X" };
    int n = 0, changed = 0; const char *p = in;
    while (*p && n < cap - 8) {
        int k, hit = -1;
        if (*p == '"') { do out[n++] = *p++; while (*p && *p != '"' && n < cap - 8); if (*p) out[n++] = *p++; continue; }
        if (idch(*p) && (p == in || !idch(p[-1])))
            for (k = 0; k < 4; k++) { int l = lstrlenA(nm[k]); if (pfx(p, nm[k]) && !idch(p[l])) { hit = k; break; } }
        if (hit >= 0 && n + lstrlenA(val[hit]) < cap - 8) { lstrcpyA(out + n, val[hit]); n += lstrlenA(val[hit]); p += lstrlenA(nm[hit]); changed = 1; }
        else out[n++] = *p++;
    }
    out[n] = 0;
    return changed && !*p;
}
static void xp_launch_conditions(const char *path)
{
#define MP(t, n) t n = (t)(void *)kex_sysproc("MSI.DLL", #n)
    MP(T_MODA, MsiOpenDatabaseA); MP(T_MOVA, MsiDatabaseOpenViewA); MP(T_MVE, MsiViewExecute); MP(T_MVF, MsiViewFetch);
    MP(T_MRGS, MsiRecordGetStringA); MP(T_MCR, MsiCreateRecord); MP(T_MRSS, MsiRecordSetStringA); MP(T_MCH, MsiCloseHandle);
    MP(T_MDC, MsiDatabaseCommit);
#undef MP
    DWORD db = 0, v = 0, rec = 0; int nrow = 0, i, done = 0;
    static char cond[8][1024], desc[8][1024];
    if (!MsiOpenDatabaseA || !MsiDatabaseOpenViewA || !MsiViewExecute || !MsiViewFetch || !MsiRecordGetStringA || !MsiCreateRecord ||
        !MsiRecordSetStringA || !MsiCloseHandle || !MsiDatabaseCommit) return;
    if (MsiOpenDatabaseA(path, (LPCSTR)(ULONG_PTR)1 /* MSIDBOPEN_TRANSACT */, &db)) return;
    if (!MsiDatabaseOpenViewA(db, "SELECT `Condition`, `Description` FROM `LaunchCondition`", &v) && !MsiViewExecute(v, 0)) {
        while (nrow < 8 && !MsiViewFetch(v, &rec)) {
            DWORD a = sizeof(cond[0]), b = sizeof(desc[0]);
            if (!MsiRecordGetStringA(rec, 1, cond[nrow], &a) && !MsiRecordGetStringA(rec, 2, desc[nrow], &b)) nrow++;
            MsiCloseHandle(rec);
        }
    }
    if (v) MsiCloseHandle(v);
    for (i = 0; i < nrow; i++) {
        char nc[1024]; DWORD r, dv = 0, iv = 0;
        if (!xp_cond(cond[i], nc, sizeof(nc))) continue;
        if (!(r = MsiCreateRecord(2))) break;
        MsiRecordSetStringA(r, 1, cond[i]);
        if (!MsiDatabaseOpenViewA(db, "DELETE FROM `LaunchCondition` WHERE `Condition` = ?", &dv)) { MsiViewExecute(dv, r); MsiCloseHandle(dv); }
        MsiRecordSetStringA(r, 1, nc); MsiRecordSetStringA(r, 2, desc[i]);
        if (!MsiDatabaseOpenViewA(db, "INSERT INTO `LaunchCondition` (`Condition`, `Description`) VALUES (?, ?)", &iv)) {
            if (!MsiViewExecute(iv, r)) { done++; msilog("  launch condition", cond[i], 0); msilog("    as on the configured Windows:", nc, 0); }
            MsiCloseHandle(iv);
        }
        MsiCloseHandle(r);
    }
    if (done) MsiDatabaseCommit(db);
    MsiCloseHandle(db);
}


static int has(const char *s, const char *w);
/* build 132: does the package have a LaunchCondition that tests VersionNT/ServicePackLevel/WindowsBuild? Measured
 * (.NET Framework 3.5 SP1 setup -> netfx20a_x86.msi, a package for Windows Installer 2.0 that needed no other
 * conversion): LaunchCondition "Microsoft .NET Framework 2.0 Service Pack 2 requires Windows 2000 SP3 or later" -> 1603,
 * because Windows Installer 2.0 on Windows 98 leaves VersionNT empty. Such a package now also gets the converted copy,
 * whose LaunchCondition rows carry the values Windows XP's installer sets (xp_launch_conditions). */
static int nt_launch_conditions(const char *path)
{
#define MP(t, n) t n = (t)(void *)kex_sysproc("MSI.DLL", #n)
    MP(T_MODA, MsiOpenDatabaseA); MP(T_MOVA, MsiDatabaseOpenViewA); MP(T_MVE, MsiViewExecute); MP(T_MVF, MsiViewFetch);
    MP(T_MRGS, MsiRecordGetStringA); MP(T_MCH, MsiCloseHandle);
#undef MP
    DWORD db = 0, v = 0, rec = 0; int found = 0; char cond[1024], nc[1024];
    if (!MsiOpenDatabaseA || !MsiDatabaseOpenViewA || !MsiViewExecute || !MsiViewFetch || !MsiRecordGetStringA || !MsiCloseHandle) return 0;
    if (MsiOpenDatabaseA(path, (LPCSTR)(ULONG_PTR)0 /* MSIDBOPEN_READONLY */, &db)) return 0;
    if (!MsiDatabaseOpenViewA(db, "SELECT `Condition` FROM `LaunchCondition`", &v) && !MsiViewExecute(v, 0)) {
        while (!found && !MsiViewFetch(v, &rec)) {
            DWORD a = sizeof(cond);
            if (!MsiRecordGetStringA(rec, 1, cond, &a) && has(cond, "VersionNT") && xp_cond(cond, nc, sizeof(nc))) found = 1;
            MsiCloseHandle(rec);
        }
    }
    if (v) MsiCloseHandle(v);
    MsiCloseHandle(db);
    return found;
}

/* ---- Component conditions of NT-only packages (build 132) ----
 * Measured (.NET Framework 4.0, netfx_Core_x86.msi, verbose log): the loader shim mscoree.dll (and its MUI resources)
 * have the component condition "VersionNT < 600" - XP/2003 get the shim from the package, Vista+ have it in Windows.
 * Windows Installer 2.0 on Windows 98 leaves VersionNT empty, so the component was skipped ("Action: Null"); without
 * SYSTEM\mscoree.dll no .NET program can start (csc.exe: delay-load of mscoree.dll -> 0xC06D007E).
 * A package whose component conditions mention VersionNT and never Version9X was written for NT only; in the
 * converted copy those conditions get the values Windows Installer sets on Windows XP - the same values as the
 * LaunchCondition rows above (kexnt presents these setups as XP; kexnt's own GetVersionEx would only see Windows 98).
 * Vista+-only components ("VersionNT >= 600") stay excluded, as before. Rows that mention Version9X are never changed
 * ("NOT Version9X": .NET's perfcounter.dll stays out); a package with a row that SELECTS Version9X keeps all its
 * conditions (it chooses Windows 98 variants itself). */
static int has(const char *s, const char *w) { int l = lstrlenA(w); for (; *s; s++) if (pfx(s, w)) return 1; (void)l; return 0; }
/* Windows Installer 2.0 on Windows 98 skips the ServiceInstall/ServiceControl tables: there is no service manager.
 * The WiX ServiceConfig table configures failure actions of those services; its ExecServiceConfig action then fails on
 * OpenService (error 120) and rolls the whole install back (.NET 3.0 SP2, PresentationFontCache). The rows are
 * dropped from the converted copy of an NT-only package, so their services are skipped consistently. */
static void drop_service_config(const char *path)
{
#define MP(t, n) t n = (t)(void *)kex_sysproc("MSI.DLL", #n)
    MP(T_MODA, MsiOpenDatabaseA); MP(T_MOVA, MsiDatabaseOpenViewA); MP(T_MVE, MsiViewExecute); MP(T_MCH, MsiCloseHandle);
    MP(T_MDC, MsiDatabaseCommit);
#undef MP
    DWORD db = 0, v = 0;
    if (!MsiOpenDatabaseA || !MsiDatabaseOpenViewA || !MsiViewExecute || !MsiCloseHandle || !MsiDatabaseCommit) return;
    if (MsiOpenDatabaseA(path, (LPCSTR)(ULONG_PTR)1 /* MSIDBOPEN_TRANSACT */, &db)) return;
    if (!MsiDatabaseOpenViewA(db, "DELETE FROM `ServiceConfig`", &v)) {
        if (!MsiViewExecute(v, 0)) { MsiDatabaseCommit(db); msilog("  ServiceConfig rows dropped (no services on 9x)", path, 0); }
        MsiCloseHandle(v);
    }
    MsiCloseHandle(db);
}

static void nt_component_conditions(const char *path)
{
#define MP(t, n) t n = (t)(void *)kex_sysproc("MSI.DLL", #n)
    MP(T_MODA, MsiOpenDatabaseA); MP(T_MOVA, MsiDatabaseOpenViewA); MP(T_MVE, MsiViewExecute); MP(T_MVF, MsiViewFetch);
    MP(T_MRGS, MsiRecordGetStringA); MP(T_MCR, MsiCreateRecord); MP(T_MRSS, MsiRecordSetStringA); MP(T_MCH, MsiCloseHandle);
    MP(T_MDC, MsiDatabaseCommit);
#undef MP
    static char comp[256][80], cond[256][256]; DWORD db = 0, v = 0, rec = 0; int nrow = 0, i, done = 0, any9x = 0;
    if (!MsiOpenDatabaseA || !MsiDatabaseOpenViewA || !MsiViewExecute || !MsiViewFetch || !MsiRecordGetStringA || !MsiCreateRecord ||
        !MsiRecordSetStringA || !MsiCloseHandle || !MsiDatabaseCommit) return;
    if (MsiOpenDatabaseA(path, (LPCSTR)(ULONG_PTR)1 /* MSIDBOPEN_TRANSACT */, &db)) return;
    if (!MsiDatabaseOpenViewA(db, "SELECT `Component`, `Condition` FROM `Component`", &v) && !MsiViewExecute(v, 0)) {
        while (!MsiViewFetch(v, &rec)) {
            char c1[80], c2[256]; DWORD a = sizeof(c1), b = sizeof(c2);
            if (!MsiRecordGetStringA(rec, 1, c1, &a) && !MsiRecordGetStringA(rec, 2, c2, &b) && c2[0]) {
                if (has(c2, "Version9X")) { if (!has(c2, "NOT Version9X") && !has(c2, "not Version9X")) any9x = 1; }   /* rows that exclude 9x stay */
                else if (has(c2, "VersionNT") && nrow < 256) { lstrcpyA(comp[nrow], c1); lstrcpyA(cond[nrow], c2); nrow++; }
            }
            MsiCloseHandle(rec);
        }
    }
    if (v) MsiCloseHandle(v);
    for (i = 0; !any9x && i < nrow; i++) {
        char nc[512]; DWORD r, uv = 0;
        if (!xp_cond(cond[i], nc, sizeof(nc))) continue;
        if (!(r = MsiCreateRecord(2))) break;
        MsiRecordSetStringA(r, 1, nc); MsiRecordSetStringA(r, 2, comp[i]);
        if (!MsiDatabaseOpenViewA(db, "UPDATE `Component` SET `Condition` = ? WHERE `Component` = ?", &uv)) {
            if (!MsiViewExecute(uv, r)) { done++; if (done <= 12) { msilog("  component condition", cond[i], 0); msilog("    as on NT:", nc, 0); } }
            MsiCloseHandle(uv);
        }
        MsiCloseHandle(r);
    }
    if (done) { MsiDatabaseCommit(db); kex_crashnote("MSI: component conditions of an NT-only package evaluated as on Windows XP (rows, -, -, -)", (DWORD)done, 0, 0, 0); }
    MsiCloseHandle(db);
}

/* ---- the ink component of Office 2010 (build 214) ----
 * OneNote 2010 does not start without Windows XP's ink component (ink_ext.c). Office's package brings it as two merge modules,
 * for Windows 2000/XP only: InkObj, InkEd, tpcps, wisptis with exactly the condition INK_COND, RtsCom with one on VersionNT and
 * its own IsTabletPC properties. On Windows 98 the modules' custom actions work (IsTabletPC = 0), only VersionNT is empty
 * (Windows Installer log: "Request: Local; Action: Null"). nt_component_conditions leaves the package alone because its VC++
 * runtime rows name Version9X. So here VersionNT reads 501 in these five rows and nowhere else; a fixed value, since the
 * profile's (601 for a setup set to Windows 7) would make "VersionNT<600" false. Only packages with OneNote; Office 2007 has the
 * modules with another text ("VersionNT>=500 AND IsTabletPC=0") and is not changed: its OneNote runs without them. The components
 * are transitive (attribute 64): a repair evaluates the condition again.
 *
 * Build NEXT, also for Office 2010 packages without OneNote: component OPH_PRIV with exactly the condition OPH_COND. It registers the
 * COM proxies of the preview handler interfaces (IPreviewHandler and four more, in Office's own OPHPROXY.DLL), which Windows
 * Vista brings itself. Protected View shows the document through IPreviewHandler of a second, sandboxed process; without the
 * registration the interface cannot be passed between processes (80040155) and no file from the Internet or from a mail opens. */
#define OPH_PRIV "DocumentLifecycle_OPHProxyPrivate"
#define OPH_COND "CLICK2RUN OR (VersionNT < 600)"
#define INK_MOD ".90B92711_707E_4B8F_BC75_2D5171F9C340"
#define INK_COND "VersionNT<600 AND VersionNT>=500 AND IsTabletPC=0"
#define INK_RTS "RtsCom.99741D6B_FCC2_4B3D_83AB_413A37786D04"
static int ink_conditions(const char *path)
{
#define MP(t, n) t n = (t)(void *)kex_sysproc("MSI.DLL", #n)
    MP(T_MODA, MsiOpenDatabaseA); MP(T_MOVA, MsiDatabaseOpenViewA); MP(T_MVE, MsiViewExecute); MP(T_MVF, MsiViewFetch);
    MP(T_MRGS, MsiRecordGetStringA); MP(T_MCR, MsiCreateRecord); MP(T_MRSS, MsiRecordSetStringA); MP(T_MCH, MsiCloseHandle);
    MP(T_MDC, MsiDatabaseCommit);
#undef MP
    static const char *const val[4] = { "501", "ServicePackLevel", "WindowsBuild", "Version9X" };
    char comp[8][80], cond[8][256]; DWORD db = 0, v = 0, rec = 0; int n = 0, i, done = 0, ink = 0, onenote = 0, pass;
    if (!MsiOpenDatabaseA || !MsiDatabaseOpenViewA || !MsiViewExecute || !MsiViewFetch || !MsiRecordGetStringA || !MsiCreateRecord ||
        !MsiRecordSetStringA || !MsiCloseHandle || !MsiDatabaseCommit) return 0;
    for (pass = 0; pass < 2; pass++) {              /* read-only first: most packages have no such rows */
        if (MsiOpenDatabaseA(path, (LPCSTR)(ULONG_PTR)pass /* 0 read-only, 1 MSIDBOPEN_TRANSACT */, &db)) return 0;
        if (pass) break;
        if (!MsiDatabaseOpenViewA(db, "SELECT `Feature` FROM `Feature` WHERE `Feature` = 'OneNoteFiles'", &v) && !MsiViewExecute(v, 0) &&
            !MsiViewFetch(v, &rec)) { onenote = 1; MsiCloseHandle(rec); }
        if (v) { MsiCloseHandle(v); v = 0; }
        if (!MsiDatabaseOpenViewA(db, "SELECT `Component`, `Condition` FROM `Component` WHERE `Component` = '" OPH_PRIV "'", &v) && !MsiViewExecute(v, 0) &&
            !MsiViewFetch(v, &rec)) {
            DWORD a = sizeof(comp[0]), b = sizeof(cond[0]);
            if (!MsiRecordGetStringA(rec, 1, comp[0], &a) && !MsiRecordGetStringA(rec, 2, cond[0], &b) && !lstrcmpA(cond[0], OPH_COND)) { ink++; n = 1; }
            MsiCloseHandle(rec);
        }
        if (v) { MsiCloseHandle(v); v = 0; }
        if (onenote && !MsiDatabaseOpenViewA(db, "SELECT `Component`, `Condition` FROM `Component`", &v) && !MsiViewExecute(v, 0))
            while (n < 8 && !MsiViewFetch(v, &rec)) {
                DWORD a = sizeof(comp[0]), b = sizeof(cond[0]); int l;
                if (!MsiRecordGetStringA(rec, 1, comp[n], &a) && !MsiRecordGetStringA(rec, 2, cond[n], &b)) {
                    l = lstrlenA(comp[n]) - (int)sizeof(INK_MOD) + 1;
                    if (l > 0 && !lstrcmpA(comp[n] + l, INK_MOD) && !lstrcmpA(cond[n], INK_COND)) { ink++; n++; }
                    else if (!lstrcmpA(comp[n], INK_RTS) && has(cond[n], "VersionNT")) n++;
                }
                MsiCloseHandle(rec);
            }
        if (v) { MsiCloseHandle(v); v = 0; }
        MsiCloseHandle(db); db = 0;
        if (!ink) return 0;
    }
    for (i = 0; i < n; i++) {
        char nc[512]; DWORD r, uv = 0;
        if (!cond_subst(cond[i], nc, sizeof(nc), val) || !(r = MsiCreateRecord(2))) continue;
        MsiRecordSetStringA(r, 1, nc); MsiRecordSetStringA(r, 2, comp[i]);
        if (!MsiDatabaseOpenViewA(db, "UPDATE `Component` SET `Condition` = ? WHERE `Component` = ?", &uv)) {
            if (!MsiViewExecute(uv, r)) { done++; msilog("  Office component, as on Windows XP:", comp[i], 0); }
            MsiCloseHandle(uv);
        }
        MsiCloseHandle(r);
    }
    if (done) MsiDatabaseCommit(db);
    MsiCloseHandle(db);
    return done;
}
/* Office 2010's OGL.DLL (its own GDI+ 1.1; component OGL_Dll, "VersionNT < 600") stays uninstalled on purpose: with it OneNote's page is
 * not cleared any more and what was on the screen shows through (tried 2026-12-21: this one file added to a good installation). MSO
 * uses the system's gdiplus.dll instead. */
/* ---- the source of a product that was installed through a converted copy (build 215) ----
 * Windows Installer registers the package under the copy's name (<name>_kx98.msi). When the folder has been refreshed since (Office's setup
 * rebuilds its MSOCache), only <name>.msi is there, and a patch or repair that needs the source asked "The feature you are trying to use
 * is on a network resource that is unavailable ... 'RosebudMUI_kx98.msi'". The copy is made again before such a call. */
static BOOL convert(const char *src, char *tmp_out, int exact);
static void source_back(LPCWSTR prod)
{
    typedef UINT (WINAPI *T_GPI)(LPCSTR, LPCSTR, LPSTR, DWORD *); static T_GPI gpi; static volatile LONG inside;
    char p[64], pk[MAX_PATH], src[MAX_PATH], t[MAX_PATH], tmp[MAX_PATH], *b; DWORD n = MAX_PATH; int l;
    static const char *const from[2] = { "LastUsedSource", "InstallSource" }; int i;
    if (!prod || IsBadStringPtrW(prod, 63) || !WideCharToMultiByte(CP_ACP, 0, prod, -1, p, sizeof(p), NULL, NULL)) return;
    if (!gpi) gpi = (T_GPI)(void *)kex_sysproc("MSI.DLL", "MsiGetProductInfoA");
    if (!gpi || gpi(p, "PackageName", pk, &n) || (l = lstrlenA(pk)) < 11 || lstrcmpiA(pk + l - 9, "_kx98.msi")) return;
    if (InterlockedExchange((LONG *)&inside, 1)) return;
    for (i = 0; i < 2; i++) {
        n = MAX_PATH; if (gpi(p, from[i], src, &n) || !src[0]) continue;
        b = src; if (src[1] == ';') b += 2;                                   /* "n;1;C:\\folder\\" */
        if (b != src) { while (*b >= '0' && *b <= '9') b++; if (*b == ';') b++; }
        if (!b[0] || lstrlenA(b) + 1 + l >= MAX_PATH) continue;
        lstrcpyA(t, b); if (t[lstrlenA(t) - 1] != '\\') lstrcatA(t, "\\");
        n = lstrlenA(t); lstrcatA(t, pk);
        if (GetFileAttributesA(t) != INVALID_FILE_ATTRIBUTES) break;
        lstrcpyA(t + n + l - 9, ".msi");
        if (GetFileAttributesA(t) != INVALID_FILE_ATTRIBUTES && convert(t, tmp, 0)) { msilog("source package made again", tmp, 0); break; }
    }
    InterlockedExchange((LONG *)&inside, 0);
}
/* Office is already installed: its conditions are in the package Windows Installer keeps (LocalPackage). Repair and service
 * packs come through MsiConfigureProductEx with REINSTALL= or PATCH=; then the kept package gets the same change first. */
static void ink_cached(LPCWSTR prod, LPCWSTR cmd)
{
    typedef UINT (WINAPI *T_GPI)(LPCSTR, LPCSTR, LPSTR, DWORD *); static T_GPI gpi; char p[64], f[MAX_PATH]; DWORD n = MAX_PATH, at; const WCHAR *c; int hit = 0;
    source_back(prod);
    if (!prod || !cmd || IsBadStringPtrW(prod, 63) || IsBadStringPtrW(cmd, 32767)) return;
    for (c = cmd; *c && !hit; c++)
        hit = (c == cmd || c[-1] == L' ') && (((c[0] | 32) == 'r' && (c[1] | 32) == 'e' && (c[2] | 32) == 'i' && (c[3] | 32) == 'n' && (c[4] | 32) == 's' && (c[5] | 32) == 't') ||
                                              ((c[0] | 32) == 'p' && (c[1] | 32) == 'a' && (c[2] | 32) == 't' && (c[3] | 32) == 'c' && (c[4] | 32) == 'h' && c[5] == L'='));
    if (!hit || !WideCharToMultiByte(CP_ACP, 0, prod, -1, p, sizeof(p), NULL, NULL)) return;
    if (!gpi) gpi = (T_GPI)(void *)kex_sysproc("MSI.DLL", "MsiGetProductInfoA");
    if (!gpi || gpi(p, "LocalPackage", f, &n) || !f[0] || (at = GetFileAttributesA(f)) == INVALID_FILE_ATTRIBUTES) return;
    if (at & FILE_ATTRIBUTE_READONLY) SetFileAttributesA(f, at & ~FILE_ATTRIBUTE_READONLY);
    if (ink_conditions(f)) msilog("components for Windows XP added to the installed product's package", f, 0);
    if (at & FILE_ATTRIBUTE_READONLY) SetFileAttributesA(f, at);
}

/* ---- "system32" folders of downlevel merge modules (build 126) ----
 * Measured (Visual C++ 2008 SP1 redistributable, MSI log + MSIQ.EXE): its merge modules carry "nosxs" components
 * for systems without side-by-side assemblies, condition "(VersionNT < 501) or Version9X", installed to a folder
 * SystemFolder.<...> = [WindowsFolder] + "system32" - the Windows 2000 name. On Windows 98 that made a new folder
 * C:\WINDOWS\system32 that no program searches (Geometry Dash: MSVCR90.DLL not found; with msvcr90.dll in SYSTEM it
 * starts). In the converted copy those rows name the real system folder (SYSTEM). Only Directory rows whose key
 * starts with "SystemFolder." and whose name is exactly "system32" are changed. */
static void sysdir_name(char *out, int cap)
{
    char s[MAX_PATH]; const char *b; int i;
    out[0] = 0;
    if (!GetSystemDirectoryA(s, MAX_PATH)) return;
    b = strrchr(s, '\\'); b = b ? b + 1 : s;
    for (i = 0; b[i] && i < cap - 1; i++) out[i] = b[i];
    out[i] = 0;
}
static int sys32_rows(const char *path, int fix)
{
#define MP(t, n) t n = (t)(void *)kex_sysproc("MSI.DLL", #n)
    MP(T_MODA, MsiOpenDatabaseA); MP(T_MOVA, MsiDatabaseOpenViewA); MP(T_MVE, MsiViewExecute); MP(T_MVF, MsiViewFetch);
    MP(T_MRGS, MsiRecordGetStringA); MP(T_MCR, MsiCreateRecord); MP(T_MRSS, MsiRecordSetStringA); MP(T_MCH, MsiCloseHandle);
    MP(T_MDC, MsiDatabaseCommit);
#undef MP
    DWORD db = 0, v = 0, rec = 0; int n = 0, i; static char key[16][80]; char sys[64];
    if (!MsiOpenDatabaseA || !MsiDatabaseOpenViewA || !MsiViewExecute || !MsiViewFetch || !MsiRecordGetStringA || !MsiCreateRecord ||
        !MsiRecordSetStringA || !MsiCloseHandle || !MsiDatabaseCommit) return 0;
    sysdir_name(sys, sizeof(sys));
    if (!sys[0] || !lstrcmpiA(sys, "system32")) return 0;
    if (MsiOpenDatabaseA(path, (LPCSTR)(ULONG_PTR)(fix ? 1 : 0), &db)) return 0;
    if (!MsiDatabaseOpenViewA(db, "SELECT `Directory`, `DefaultDir` FROM `Directory`", &v) && !MsiViewExecute(v, 0)) {
        while (n < 16 && !MsiViewFetch(v, &rec)) {
            char d[80], dd[80]; DWORD a = sizeof(d), b = sizeof(dd);
            if (!MsiRecordGetStringA(rec, 1, d, &a) && !MsiRecordGetStringA(rec, 2, dd, &b) && pfx(d, "SystemFolder.") && !lstrcmpiA(dd, "system32"))
                lstrcpyA(key[n++], d);
            MsiCloseHandle(rec);
        }
    }
    if (v) MsiCloseHandle(v);
    if (fix && n) {
        int done = 0;
        for (i = 0; i < n; i++) {
            DWORD r = MsiCreateRecord(2), uv = 0;
            if (!r) break;
            MsiRecordSetStringA(r, 1, sys); MsiRecordSetStringA(r, 2, key[i]);
            if (!MsiDatabaseOpenViewA(db, "UPDATE `Directory` SET `DefaultDir` = ? WHERE `Directory` = ?", &uv)) {
                if (!MsiViewExecute(uv, r)) { done++; msilog("  folder system32 ->", sys, 0); msilog("    for", key[i], 0); }
                MsiCloseHandle(uv);
            }
            MsiCloseHandle(r);
        }
        if (done) MsiDatabaseCommit(db);
    }
    MsiCloseHandle(db);
    return n;
}

/* converted copies made in this process: original path -> temp path (deleted at process exit when possible) */
typedef struct { char src[MAX_PATH]; FILETIME wt; DWORD size; char tmp[MAX_PATH]; int in_temp, exact; } CONV;
static CONV g_conv[64]; static int g_nconv; static volatile LONG g_lock;

/* exact = 1: content-identical copy for signature checking - only version-4 files, summary untouched, always in %TEMP% */
/* exact = 2: only opened to be read (MsiOpenDatabase, MsiGetSummaryInformation ...). Windows Installer 2.0 reads a version-3 patch
 * file whatever its word count says; Office 2010's setup inspects all 70 patches of its Updates folder that way (700 MB of
 * copies). Such a patch is converted when it is applied. */
static BOOL convert(const char *src, char *tmp_out, int exact)
{
    int opening = exact == 2;
    CFB c; int is_db = 0, in_temp = 0; BOOL ok = FALSE; int why; char dir[MAX_PATH]; WCHAR wtmp[MAX_PATH]; IStorage *dst = NULL;
    T_SCD scd = (T_SCD)(void *)kex_sysproc("OLE32.DLL", "StgCreateDocfile");
    HANDLE h; FILETIME wt; DWORD size; int i;
    if (opening) exact = 0;
    h = CreateFileA(src, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    GetFileTime(h, NULL, NULL, &wt); size = GetFileSize(h, NULL); CloseHandle(h);
    kex_spin_acquire(&g_lock);
    for (i = 0; i < g_nconv; i++)
        if (!lstrcmpiA(g_conv[i].src, src) && g_conv[i].exact == exact && g_conv[i].size == size && !CompareFileTime(&g_conv[i].wt, &wt) &&
            GetFileAttributesA(g_conv[i].tmp) != INVALID_FILE_ATTRIBUTES) {
            lstrcpyA(tmp_out, g_conv[i].tmp); InterlockedExchange(&g_lock, 0); return TRUE;
        }
    InterlockedExchange(&g_lock, 0);
    if (!scd || !cfb_open(&c, src)) { if (!exact) msilog("not a compound file", src, scd ? 1 : 0); return FALSE; }
    why = needs_conversion(&c, &is_db);
    if (opening && why == 2 && is_db == 2) { cfb_close(&c); return FALSE; }
    if (exact) { if (why != 1) why = 0; is_db = 0; }
    if (!why && !exact && is_db == 1 && sys32_rows(src, 0)) why = 3;   /* downlevel "system32" folders (build 126) */
    if (!why && !exact && is_db == 1 && nt_launch_conditions(src)) why = 4;   /* NT-only launch conditions (build 132) */
    if (!why && !exact) msilog("no conversion needed", src, (DWORD)is_db | (c.ss << 8));
    if (!why) { cfb_close(&c); return FALSE; }
    /* beside the original, so external cabinets (Media table) are found and Windows Installer's cached source
     * stays valid: <name>_kx98<ext>; if that folder is not writable, %TEMP% */
    {   const char *bs = strrchr(src, '\\'), *dot = strrchr(src, '.'); int bl;
        HANDLE t;
        in_temp = 0;
        if (!dot || (bs && dot < bs)) dot = src + lstrlenA(src);
        bl = (int)(dot - src);
        if (!exact && bl + 6 + lstrlenA(dot) < MAX_PATH) {
            CopyMemory(tmp_out, src, bl); tmp_out[bl] = 0; lstrcatA(tmp_out, "_kx98"); lstrcatA(tmp_out, dot);
            t = CreateFileA(tmp_out, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
            if (t != INVALID_HANDLE_VALUE) CloseHandle(t); else tmp_out[0] = 0;
        } else tmp_out[0] = 0;
        if (!tmp_out[0]) {
            if (!GetTempPathA(MAX_PATH, dir) || !GetTempFileNameA(dir, "KXM", 0, tmp_out)) { cfb_close(&c); return FALSE; }
            in_temp = 1;
        }
    }
    MultiByteToWideChar(CP_ACP, 0, tmp_out, -1, wtmp, MAX_PATH);
    if (why == 2 && is_db == 2) ok = copy_and_fix(src, tmp_out, wtmp, is_db);
    if (!ok && SUCCEEDED(scd(wtmp, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &dst))) {
        DWORD rootchild = *(DWORD *)(c.dir + 76);
        g_fixed = 0;
        dst->lpVtbl->SetClass(dst, (REFCLSID)(c.dir + 80));
        ok = !copy_tree(&c, rootchild, dst, is_db, 0);
        if (ok && FAILED(dst->lpVtbl->Commit(dst, STGC_DEFAULT))) ok = FALSE;
        dst->lpVtbl->Release(dst);
    }
    msilog(ok ? (exact ? "converted (exact copy for the signature check)" : "converted") : "conversion FAILED", src, (DWORD)why | (c.ss << 8) | ((DWORD)g_fixed << 24));
    msilog("  ->", tmp_out, size);
    kex_crashnote(ok ? "MSI: package for Windows Installer 3+ opened through a converted copy (reason 1 = 4 KB-sector file, 2 = asks > 2.0, 3 = system32 rows, 4 = NT launch conditions; sector size; summary fixes)"
                     : "MSI: converting a package for Windows Installer 3+ FAILED (reason, sector size)",
                  (DWORD)why, c.ss, (DWORD)g_fixed, 0);
    cfb_close(&c);
    if (!ok) { DeleteFileA(tmp_out); return FALSE; }
    if (!exact && is_db == 1) { xp_launch_conditions(tmp_out); nt_component_conditions(tmp_out); ink_conditions(tmp_out); drop_service_config(tmp_out); sys32_rows(tmp_out, 1); }
    kex_spin_acquire(&g_lock);
    if (g_nconv < 64) { lstrcpynA(g_conv[g_nconv].src, src, MAX_PATH); g_conv[g_nconv].wt = wt; g_conv[g_nconv].size = size;
                        lstrcpynA(g_conv[g_nconv].tmp, tmp_out, MAX_PATH); g_conv[g_nconv].in_temp = in_temp; g_conv[g_nconv].exact = exact; g_nconv++; }
    InterlockedExchange(&g_lock, 0);
    return TRUE;
}

/* ---- the Windows Installer API, as programs call it ----
 * Measured (build 125 first try): msi.dll itself reaches OLE32 directly - KernelEx does not route the imports or
 * GetProcAddress of DLLs in the SYSTEM folder - so a StgOpenStorage wrapper never saw the packages. The program's
 * own calls into MSI.DLL ARE routed (by name and by ordinal), so the package and patch paths are swapped there:
 *   MsiInstallProduct, MsiApplyPatch, MsiOpenPackage(Ex), MsiOpenDatabase (read-only / patch file),
 *   MsiGetSummaryInformation (by path, read-only), MsiVerifyPackage: the path argument;
 *   MsiInstallProduct / MsiConfigureProductEx / MsiApplyPatch / MsiReinstall: "PATCH=a;b" in the command line.
 * Windows Installer 2.0 then caches and registers the converted copy, so repair and removal (Add/Remove Programs,
 * msiexec) later work on a package it can read. Files that need nothing are passed through untouched. */
/* build 174: does Windows 98's own Windows Installer handle this package as it is? For KEXMSI.EXE, which KEXSETUP makes
 * the program of the .msi Open verb: packages that need nothing go to the saved original command (msiexec) unchanged;
 * the others are installed from KEXMSI (a modern program), where the conversion above applies. Returns 0 = Windows
 * Installer 2.0 can install it, 1 = version-4 compound file, 2 = asks for Windows Installer > 2.0, 3 = downlevel
 * "system32" folders, 4 = a LaunchCondition that fails on Windows 98 (VersionNT empty), FFFFFFFF = not a package.
 * Case 4 is decided by Windows 98's own installer: each LaunchCondition that mentions VersionNT is evaluated in a
 * session of the package (MsiOpenPackage + MsiEvaluateCondition, no UI) - "VersionNT OR Version9X" packages that run on
 * Windows 98 stay with msiexec. */
typedef UINT (WINAPI *T_MOPA)(LPCSTR, DWORD *);
typedef int (WINAPI *T_MECA)(DWORD, LPCSTR);
typedef int (WINAPI *T_MSIUI)(int, HWND *);
static int launch_fails_on_98(const char *path)
{
#define MP(t, n) t n = (t)(void *)kex_sysproc("MSI.DLL", #n)
    MP(T_MODA, MsiOpenDatabaseA); MP(T_MOVA, MsiDatabaseOpenViewA); MP(T_MVE, MsiViewExecute); MP(T_MVF, MsiViewFetch);
    MP(T_MRGS, MsiRecordGetStringA); MP(T_MCH, MsiCloseHandle); MP(T_MOPA, MsiOpenPackageA); MP(T_MECA, MsiEvaluateConditionA);
    MP(T_MSIUI, MsiSetInternalUI);
#undef MP
    DWORD db = 0, v = 0, rec = 0, inst = 0; int n = 0, i, fails = 0; static char conds[8][512];
    if (!MsiOpenDatabaseA || !MsiDatabaseOpenViewA || !MsiViewExecute || !MsiViewFetch || !MsiRecordGetStringA || !MsiCloseHandle ||
        !MsiOpenPackageA || !MsiEvaluateConditionA || !MsiSetInternalUI) return 0;
    if (MsiOpenDatabaseA(path, (LPCSTR)(ULONG_PTR)0, &db)) return 0;
    if (!MsiDatabaseOpenViewA(db, "SELECT `Condition` FROM `LaunchCondition`", &v) && !MsiViewExecute(v, 0)) {
        while (n < 8 && !MsiViewFetch(v, &rec)) {
            DWORD a = sizeof(conds[0]);
            if (!MsiRecordGetStringA(rec, 1, conds[n], &a) && has(conds[n], "VersionNT")) n++;
            MsiCloseHandle(rec);
        }
    }
    if (v) MsiCloseHandle(v);
    MsiCloseHandle(db);
    if (!n) return 0;
    {   int old = MsiSetInternalUI(2 /* INSTALLUILEVEL_NONE */, NULL);
        if (!MsiOpenPackageA(path, &inst)) {
            for (i = 0; i < n; i++) if (MsiEvaluateConditionA(inst, conds[i]) == 0 /* MSICONDITION_FALSE */) { fails = 1; msilog("launch condition fails on Windows 98:", conds[i], 0); }
            MsiCloseHandle(inst);
        }
        MsiSetInternalUI(old, NULL);
    }
    return fails;
}
DWORD KEXAPI kex_KexNG_MsiCheck(LPCSTR path)
{
    CFB c; int is_db = 0, why;
    if (!path || !cfb_open(&c, path)) return 0xFFFFFFFFUL;
    why = needs_conversion(&c, &is_db);
    cfb_close(&c);
    if (is_db != 1) return why ? (DWORD)why : 0xFFFFFFFFUL;                   /* not a database: no package */
    if (!why && sys32_rows(path, 0)) why = 3;
    if (!why && launch_fails_on_98(path)) why = 4;
    msilog(why ? "KEXMSI: modern install for" : "KEXMSI: msiexec for", path, (DWORD)why);
    return (DWORD)why;
}

static BOOL conv_ma(LPCSTR path, char *out, int mode)
{
    char full[MAX_PATH], *fp;
    if (!path || IsBadStringPtrA(path, MAX_PATH) || !GetFullPathNameA(path, MAX_PATH, full, &fp)) return FALSE;
    if (GetFileAttributesA(full) == INVALID_FILE_ATTRIBUTES) return FALSE;
    return convert(full, out, mode);
}
static BOOL conv_a(LPCSTR path, char *out) { return conv_ma(path, out, 0); }
static BOOL conv_mw(LPCWSTR path, WCHAR *out, int mode)
{
    char a[MAX_PATH], t[MAX_PATH];
    if (!path || IsBadStringPtrW(path, MAX_PATH) || !WideCharToMultiByte(CP_ACP, 0, path, -1, a, MAX_PATH, NULL, NULL)) return FALSE;
    if (!conv_ma(a, t, mode)) return FALSE;
    return MultiByteToWideChar(CP_ACP, 0, t, -1, out, MAX_PATH) > 0;
}
static BOOL conv_w(LPCWSTR path, WCHAR *out) { return conv_mw(path, out, 0); }
/* command line: PATCH=<list> with converted patch paths; returns a new heap string or NULL (unchanged) */
static WCHAR *cmd_patch_w(LPCWSTR cmd)
{
    const WCHAR *p; WCHAR *out = NULL; int changed = 0, n, cap;
    if (!cmd || IsBadStringPtrW(cmd, 32767)) return NULL;
    for (p = cmd; *p; p++) {
        if ((p == cmd || p[-1] == L' ') && (p[0] | 32) == 'p' && (p[1] | 32) == 'a' && (p[2] | 32) == 't' && (p[3] | 32) == 'c' &&
            (p[4] | 32) == 'h' && p[5] == L'=') break;
    }
    if (!*p) return NULL;
    cap = lstrlenW(cmd) + 16 * MAX_PATH + 16;
    if (!(out = (WCHAR *)xalloc(cap * sizeof(WCHAR)))) return NULL;
    n = (int)(p - cmd + 6); CopyMemory(out, cmd, n * sizeof(WCHAR));
    p += 6;
    {   int q = *p == L'"'; WCHAR one[MAX_PATH], conv[MAX_PATH]; int k, items = 0;
        if (q) out[n++] = *p++;
        while (*p && (q ? *p != L'"' : *p != L' ') && items < 16) {
            for (k = 0; *p && *p != L';' && (q ? *p != L'"' : *p != L' ') && k < MAX_PATH - 1; ) one[k++] = *p++;
            one[k] = 0; items++;
            if (conv_w(one, conv)) { lstrcpyW(out + n, conv); n += lstrlenW(conv); changed = 1; }
            else { lstrcpyW(out + n, one); n += k; }
            if (*p == L';') out[n++] = *p++;
        }
        lstrcpyW(out + n, p);
    }
    if (!changed) { xfree(out); return NULL; }
    return out;
}
static char *cmd_patch_a(LPCSTR cmd)
{
    WCHAR *w, *r; int n; char *a;
    if (!cmd || IsBadStringPtrA(cmd, 32767)) return NULL;
    n = MultiByteToWideChar(CP_ACP, 0, cmd, -1, NULL, 0);
    if (n <= 0 || !(w = (WCHAR *)xalloc(n * sizeof(WCHAR)))) return NULL;
    MultiByteToWideChar(CP_ACP, 0, cmd, -1, w, n);
    r = cmd_patch_w(w); xfree(w);
    if (!r) return NULL;
    n = WideCharToMultiByte(CP_ACP, 0, r, -1, NULL, 0, NULL, NULL);
    a = n > 0 ? (char *)xalloc(n) : NULL;
    if (a) WideCharToMultiByte(CP_ACP, 0, r, -1, a, n, NULL, NULL);
    xfree(r);
    return a;
}
#define MSIFN(name) static FARPROC p_##name; if (!p_##name) p_##name = kex_sysproc("MSI.DLL", #name); if (!p_##name) return ERROR_CALL_NOT_IMPLEMENTED
typedef UINT (WINAPI *T_IPW)(LPCWSTR, LPCWSTR); typedef UINT (WINAPI *T_IPA)(LPCSTR, LPCSTR);
/* build 132: HKLM\Software\KernelEx\KexNG "MsiLog" = DWORD 1: every install a program starts through these wrappers
 * gets Windows Installer 2.0's verbose log in %WINDIR%\TEMP\KXMSI.LOG (appended). Setups that point MSI's log at a
 * place that never appears (the .NET 4.0 setup engine) can then be diagnosed. MsiEnableLog right before the install
 * call is the last one made, so it is the one Windows Installer uses. */
static void msi_force_log(void)
{
    typedef UINT (WINAPI *T_EL)(DWORD, LPCSTR, DWORD);
    HKEY k; DWORD v = 0, t, n = sizeof(v); char path[MAX_PATH]; T_EL el; UINT r;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_READ, &k) == ERROR_SUCCESS) {
        if (RegQueryValueExA(k, "MsiLog", NULL, &t, (BYTE *)&v, &n) != ERROR_SUCCESS || t != REG_DWORD) v = 0;
        RegCloseKey(k);
    }
    if (v != 1 || !(el = (T_EL)(void *)kex_sysproc("MSI.DLL", "MsiEnableLogA"))) return;
    n = GetWindowsDirectoryA(path, MAX_PATH - 20);
    if (!n || n >= MAX_PATH - 20) return;
    lstrcatA(path, "\\TEMP\\KXMSI.LOG");
    r = el(0x1FFF /* everything incl. VERBOSE */, path, 1 /* INSTALLLOGATTRIBUTES_APPEND */);
    kex_crashnote("MSI: verbose log forced (KexNG\\MsiLog=1) to %WINDIR%\\TEMP\\KXMSI.LOG (MsiEnableLog result)", r, 0, 0, 0);
}
BOOL kex_slip_install(LPCWSTR pkg, LPCWSTR cmd, WCHAR *newpkg, WCHAR **newcmd);   /* slip_ext.c (build 132) */
static void log_props(const char *fn, LPCWSTR cmd, DWORD v);
UINT KEXAPI kex_MsiInstallProductW(LPCWSTR pkg, LPCWSTR cmd)
{
    WCHAR c[MAX_PATH], c2[MAX_PATH], *nc, sp[MAX_PATH], *sc = NULL; LPCWSTR cpkg, ccmd; UINT r; MSIFN(MsiInstallProductW);
    msi_force_log();
    /* build 145: package and patches are converted first and merged from those copies. The .NET Framework 4.8 MSI and MSP
     * are version-4 compound files (4096-byte sectors) that Windows 98's OLE32 cannot open, so the merge used to skip the
     * patch (needs_msi3 could not read it) and Windows Installer 2.0 refused the Windows Installer 3 patch: 1642. For
     * version-3 files (.NET 3.5) the conversion changes nothing and the order makes no difference. */
    log_props("MsiInstallProduct properties:", cmd, 0);
    cpkg = conv_w(pkg, c) ? c : pkg;
    nc = cmd_patch_w(cmd); ccmd = nc ? nc : cmd;
    if (kex_slip_install(cpkg, ccmd, sp, &sc)) {   /* Windows Installer 3 patches merged into the package */
        cpkg = conv_w(sp, c2) ? c2 : sp; ccmd = sc;
        /* build 152: the merged package is a new database, and the patch's transforms can bring back rows the conversion
         * had adjusted - .NET 3.0 SP2's patch re-adds its ServiceConfig rows: ExecServiceConfig -> OpenService error 120 ->
         * 1603 on a clean Windows 98 (KXMSI.LOG of the 3.5 SP1 offline setup, clean VM, build 151). The
         * same fixes as for a converted package are applied to the merged one. */
        {   char a[MAX_PATH];
            if (WideCharToMultiByte(CP_ACP, 0, cpkg, -1, a, MAX_PATH, NULL, NULL)) {
                xp_launch_conditions(a); nt_component_conditions(a); drop_service_config(a);
            } }
    }
    r = ((T_IPW)p_MsiInstallProductW)(cpkg, ccmd);
    xfree(nc); if (sc) HeapFree(GetProcessHeap(), 0, sc); return r;
}
UINT KEXAPI kex_MsiInstallProductA(LPCSTR pkg, LPCSTR cmd)
{
    char c[MAX_PATH], *nc; UINT r; MSIFN(MsiInstallProductA);
    msi_force_log();
    nc = cmd_patch_a(cmd);
    r = ((T_IPA)p_MsiInstallProductA)(conv_a(pkg, c) ? c : pkg, nc ? nc : cmd);
    xfree(nc); return r;
}
typedef UINT (WINAPI *T_CPXW)(LPCWSTR, int, int, LPCWSTR); typedef UINT (WINAPI *T_CPXA)(LPCSTR, int, int, LPCSTR);
static WCHAR *cmd_reinstall_w(LPCWSTR cmd);
/* KEXMSI.LOG: which properties a command line sets - the names only, a value can be a product key */
static void log_props(const char *fn, LPCWSTR cmd, DWORD v)
{
    char o[400]; int n = 0, q = 0, name = 1, i;
    for (i = 0; cmd && cmd[i] && n < 390; i++) {
        if (cmd[i] == L'"') { q = !q; continue; }
        if (q) continue;
        if (cmd[i] == L' ') { if (!name) o[n++] = ' '; name = 1; continue; }
        if (cmd[i] == L'=') name = 0;
        if (name) o[n++] = (char)cmd[i];
    }
    o[n] = 0; msilog(fn, o, v);
}
/* build 214: Office 2010's setup applies its Updates folder with PATCH="a;b" on MsiConfigureProductEx. Windows Installer 2.0
 * takes one patch per transaction (lists came with 3.0) and does not choose what to reinstall (cmd_reinstall_w): patches made
 * for 3.x, which had to be converted, are applied one after the other. 0 = nothing of that kind in this command line. */
static int patch_each_w(T_CPXW f, LPCWSTR prod, int level, int state, LPCWSTR cmd, UINT *res)
{
    const WCHAR *p, *s; int q, n = 0, i, conv = 0, cap; static const WCHAR pq[] = { 'P','A','T','C','H','=','"',0 }; UINT r, keep = 0;
    WCHAR (*it)[MAX_PATH] = NULL, *c, *rc;
    if (!cmd || IsBadStringPtrW(cmd, 32767)) return 0;
    for (p = cmd; *p; p++)
        if ((p == cmd || p[-1] == L' ') && (p[0] | 32) == 'p' && (p[1] | 32) == 'a' && (p[2] | 32) == 't' && (p[3] | 32) == 'c' && (p[4] | 32) == 'h' && p[5] == L'=') break;
    if (!*p || !(it = (WCHAR (*)[MAX_PATH])xalloc(32 * sizeof(*it)))) return 0;
    s = p; p += 6; if ((q = *p == L'"') != 0) p++;
    while (*p && (q ? *p != L'"' : *p != L' ') && n < 32) {
        WCHAR one[MAX_PATH]; int k = 0;
        while (*p && *p != L';' && (q ? *p != L'"' : *p != L' ') && k < MAX_PATH - 1) one[k++] = *p++;
        one[k] = 0;
        if (k) { if (conv_w(one, it[n])) conv++; else lstrcpyW(it[n], one); n++; }
        if (*p == L';') p++; else if (k == MAX_PATH - 1) break;
    }
    if (q && *p == L'"') p++;
    if (!conv) { xfree(it); return 0; }
    cap = lstrlenW(cmd) + MAX_PATH + 16;
    for (i = 0, r = 0; i < n; i++) {
        int k = (int)(s - cmd);
        if (!(c = (WCHAR *)xalloc(cap * sizeof(WCHAR)))) { r = ERROR_NOT_ENOUGH_MEMORY; break; }
        CopyMemory(c, cmd, k * sizeof(WCHAR)); lstrcpyW(c + k, pq); lstrcpyW(c + lstrlenW(c), it[i]);
        k = lstrlenW(c); c[k++] = L'"'; lstrcpyW(c + k, p);
        rc = cmd_reinstall_w(c);
        r = f(prod, level, state, rc ? rc : c);
        {   char a[MAX_PATH]; if (!WideCharToMultiByte(CP_ACP, 0, it[i], -1, a, MAX_PATH, NULL, NULL)) a[0] = 0; msilog(rc ? "patch applied by itself, REINSTALL=ALL added:" : "patch applied by itself:", a, r); }
        xfree(rc); xfree(c);
        if (r == ERROR_SUCCESS_REBOOT_REQUIRED || r == ERROR_SUCCESS_REBOOT_INITIATED) { keep = r; r = 0; }
        if (r == 1642 /* ERROR_PATCH_TARGET_NOT_FOUND: not for this product, 3.x skips it */ && n > 1) r = 0;
        if (r) break;
    }
    xfree(it); *res = r ? r : keep; return 1;
}
UINT KEXAPI kex_MsiConfigureProductExW(LPCWSTR prod, int level, int state, LPCWSTR cmd)
{
    WCHAR *nc; UINT r; MSIFN(MsiConfigureProductExW);
    log_props("MsiConfigureProductEx properties:", cmd, (DWORD)state);
    ink_cached(prod, cmd);
    if (patch_each_w((T_CPXW)p_MsiConfigureProductExW, prod, level, state, cmd, &r)) return r;
    nc = cmd_patch_w(cmd); r = ((T_CPXW)p_MsiConfigureProductExW)(prod, level, state, nc ? nc : cmd); xfree(nc); return r;
}
UINT KEXAPI kex_MsiConfigureProductExA(LPCSTR prod, int level, int state, LPCSTR cmd)
{
    int n, m; WCHAR *w = NULL, wp[64]; UINT r; MSIFN(MsiConfigureProductExA);
    if (cmd && !IsBadStringPtrA(cmd, 32767) && prod && !IsBadStringPtrA(prod, 63) && (n = MultiByteToWideChar(CP_ACP, 0, cmd, -1, NULL, 0)) > 0 && (w = (WCHAR *)xalloc(n * 2)) != NULL) {
        MultiByteToWideChar(CP_ACP, 0, cmd, -1, w, n); m = MultiByteToWideChar(CP_ACP, 0, prod, -1, wp, 64);
        for (n = 0; w[n] && w[n] != L'='; n++) ;
        if (m > 0 && w[n]) { r = kex_MsiConfigureProductExW(wp, level, state, w); xfree(w); return r; }
        xfree(w);
    }
    return ((T_CPXA)p_MsiConfigureProductExA)(prod, level, state, cmd);
}
typedef UINT (WINAPI *T_APW)(LPCWSTR, LPCWSTR, int, LPCWSTR); typedef UINT (WINAPI *T_APA)(LPCSTR, LPCSTR, int, LPCSTR);
/* build 214: Windows Installer 3 and later choose what to reinstall by themselves when a patch is applied without REINSTALL
 * (documented: the features the patch touches, REINSTALLMODE omus); Windows Installer 2.0 needs both on the command line.
 * Measured with Office 2010 SP2's officesuiteww-x-none.msp (probe msipatch.c): without them MsiApplyPatch returned 0, the
 * patch was registered and every component said "Action: Null" - not one file changed. So for a patch that had to be
 * converted (made for 3.x) they are added when the caller gave none. Returns a new heap string, NULL = leave as it is. */
static WCHAR *cmd_reinstall_w(LPCWSTR cmd)
{
    static const char add[] = "REINSTALL=ALL REINSTALLMODE=omus"; const WCHAR *p; WCHAR *o; int n = 0, i;
    if (cmd && IsBadStringPtrW(cmd, 32767)) return NULL;
    for (p = cmd; p && *p; p++) {
        static const char k[] = "reinstall"; int q = 0;
        if (p != cmd && p[-1] != L' ') continue;
        while (k[q] && (p[q] | 32) == k[q]) q++;
        if (!k[q]) return NULL;                                    /* REINSTALL= or REINSTALLMODE= given: the caller's choice */
    }
    while (cmd && cmd[n]) n++;
    if (!(o = (WCHAR *)xalloc((n + sizeof(add) + 1) * sizeof(WCHAR)))) return NULL;
    for (i = 0; i < n; i++) o[i] = cmd[i];
    if (n) o[n++] = L' ';
    for (i = 0; add[i]; i++) o[n++] = add[i];
    o[n] = 0;
    return o;
}
UINT KEXAPI kex_MsiApplyPatchW(LPCWSTR patch, LPCWSTR pkg, int type, LPCWSTR cmd)
{
    WCHAR c1[MAX_PATH], c2[MAX_PATH], *nc, *rc = NULL; UINT r; BOOL cv; MSIFN(MsiApplyPatchW);
    nc = cmd_patch_w(cmd); cv = conv_w(patch, c1);
    if (cv && !pkg) rc = cmd_reinstall_w(nc ? nc : cmd);
    if (cv) msilog(rc ? "MsiApplyPatch: REINSTALL=ALL REINSTALLMODE=omus added" : "MsiApplyPatch: the caller's command line kept", "", 0);
    r = ((T_APW)p_MsiApplyPatchW)(cv ? c1 : patch, (pkg && conv_w(pkg, c2)) ? c2 : pkg, type, rc ? rc : nc ? nc : cmd);
    if (cv) msilog("MsiApplyPatch result", "", r);
    xfree(rc); xfree(nc); return r;
}
UINT KEXAPI kex_MsiApplyPatchA(LPCSTR patch, LPCSTR pkg, int type, LPCSTR cmd)
{
    char c1[MAX_PATH], c2[MAX_PATH], *nc, *rc = NULL; UINT r; BOOL cv; MSIFN(MsiApplyPatchA);
    nc = cmd_patch_a(cmd); cv = conv_a(patch, c1);
    if (cv && !pkg) {
        const char *c = nc ? nc : cmd; int n = c ? lstrlenA(c) + 1 : 1; WCHAR *w = (WCHAR *)xalloc(n * 2), *x;
        if (w) { if (c) MultiByteToWideChar(CP_ACP, 0, c, -1, w, n);
                 if ((x = cmd_reinstall_w(w)) != NULL) { int m = WideCharToMultiByte(CP_ACP, 0, x, -1, NULL, 0, NULL, NULL);
                     if ((rc = (char *)xalloc(m + 1)) != NULL) WideCharToMultiByte(CP_ACP, 0, x, -1, rc, m, NULL, NULL); xfree(x); }
                 xfree(w); }
    }
    if (cv) msilog(rc ? "MsiApplyPatch: REINSTALL=ALL REINSTALLMODE=omus added" : "MsiApplyPatch: the caller's command line kept", "", 0);
    r = ((T_APA)p_MsiApplyPatchA)(cv ? c1 : patch, (pkg && conv_a(pkg, c2)) ? c2 : pkg, type, rc ? rc : nc ? nc : cmd);
    if (cv) msilog("MsiApplyPatch result", "", r);
    xfree(rc); xfree(nc); return r;
}
/* WiX custom actions join CustomActionData fields with U+0080. Windows Installer 2.0 on Windows 98 keeps property
 * values as ANSI text, where U+0080 has no character and becomes '?', so the deferred action cannot split its data
 * (ExecSecureObjects of .NET 3.0 SP2: "failed to process CustomActionData", 0x80070103). It is stored as the character
 * of ANSI byte 0x80 instead (U+20AC on code page 1252) and CustomActionData gives it back as U+0080. */
static WCHAR ansi80(void)
{
    static WCHAR w;
    if (!w) {
        char b = (char)0x80, back = 0; WCHAR t = 0;
        w = (MultiByteToWideChar(CP_ACP, 0, &b, 1, &t, 1) == 1 && t != 0x80 &&
             WideCharToMultiByte(CP_ACP, 0, &t, 1, &back, 1, NULL, NULL) == 1 && back == b) ? t : 0xFFFF;
    }
    return w == 0xFFFF ? 0 : w;
}
typedef UINT (WINAPI *T_SPW)(DWORD, LPCWSTR, LPCWSTR); typedef UINT (WINAPI *T_GPW)(DWORD, LPCWSTR, LPWSTR, DWORD *);
UINT KEXAPI kex_MsiSetPropertyW(DWORD h, LPCWSTR name, LPCWSTR val)
{
    WCHAR m = ansi80(), *c = NULL; const WCHAR *s; UINT r; MSIFN(MsiSetPropertyW);
    for (s = val; m && s && *s && *s != 0x80; s++) ;
    if (m && s && *s) {
        int n = lstrlenW(val), i;
        if ((c = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (n + 1) * sizeof(WCHAR))) != NULL)
            for (i = 0; i <= n; i++) c[i] = val[i] == 0x80 ? m : val[i];
    }
    r = ((T_SPW)p_MsiSetPropertyW)(h, name, c ? c : val);
    if (c) HeapFree(GetProcessHeap(), 0, c);
    return r;
}
UINT KEXAPI kex_MsiGetPropertyW(DWORD h, LPCWSTR name, LPWSTR buf, DWORD *cch)
{
    static const WCHAR cad[] = L"CustomActionData"; WCHAR m = ansi80(); UINT r; DWORD i; MSIFN(MsiGetPropertyW);
    r = ((T_GPW)p_MsiGetPropertyW)(h, name, buf, cch);
    if (!r && m && buf && cch && name) {
        for (i = 0; cad[i] && name[i] == cad[i]; i++) ;
        if (!cad[i] && !name[i]) for (i = 0; i < *cch && buf[i]; i++) if (buf[i] == m) buf[i] = 0x80;
    }
    return r;
}
typedef UINT (WINAPI *T_OPW)(LPCWSTR, DWORD *); typedef UINT (WINAPI *T_OPA)(LPCSTR, DWORD *);
typedef UINT (WINAPI *T_OPXW)(LPCWSTR, DWORD, DWORD *); typedef UINT (WINAPI *T_OPXA)(LPCSTR, DWORD, DWORD *);
UINT KEXAPI kex_MsiOpenPackageW(LPCWSTR pkg, DWORD *h)
{ WCHAR c[MAX_PATH]; MSIFN(MsiOpenPackageW); return ((T_OPW)p_MsiOpenPackageW)((pkg && pkg[0] != L'#' && conv_w(pkg, c)) ? c : pkg, h); }
UINT KEXAPI kex_MsiOpenPackageA(LPCSTR pkg, DWORD *h)
{ char c[MAX_PATH]; MSIFN(MsiOpenPackageA); return ((T_OPA)p_MsiOpenPackageA)((pkg && pkg[0] != '#' && conv_a(pkg, c)) ? c : pkg, h); }
UINT KEXAPI kex_MsiOpenPackageExW(LPCWSTR pkg, DWORD opt, DWORD *h)
{ WCHAR c[MAX_PATH]; MSIFN(MsiOpenPackageExW); return ((T_OPXW)p_MsiOpenPackageExW)((pkg && pkg[0] != L'#' && conv_w(pkg, c)) ? c : pkg, opt, h); }
UINT KEXAPI kex_MsiOpenPackageExA(LPCSTR pkg, DWORD opt, DWORD *h)
{ char c[MAX_PATH]; MSIFN(MsiOpenPackageExA); return ((T_OPXA)p_MsiOpenPackageExA)((pkg && pkg[0] != '#' && conv_a(pkg, c)) ? c : pkg, opt, h); }
/* MsiOpenDatabase: persist 0 (read-only) or 32 (MSIDBOPEN_PATCHFILE) only - writes must reach the real file */
#define RO_PERSIST(p) ((ULONG_PTR)(p) == 0 || (ULONG_PTR)(p) == 32)
typedef UINT (WINAPI *T_ODW)(LPCWSTR, LPCWSTR, DWORD *); typedef UINT (WINAPI *T_ODA)(LPCSTR, LPCSTR, DWORD *);
UINT KEXAPI kex_MsiOpenDatabaseW(LPCWSTR path, LPCWSTR persist, DWORD *h)
{ WCHAR c[MAX_PATH]; MSIFN(MsiOpenDatabaseW); return ((T_ODW)p_MsiOpenDatabaseW)((RO_PERSIST(persist) && conv_mw(path, c, 2)) ? c : path, persist, h); }
UINT KEXAPI kex_MsiOpenDatabaseA(LPCSTR path, LPCSTR persist, DWORD *h)
{ char c[MAX_PATH]; MSIFN(MsiOpenDatabaseA); return ((T_ODA)p_MsiOpenDatabaseA)((RO_PERSIST(persist) && conv_ma(path, c, 2)) ? c : path, persist, h); }
typedef UINT (WINAPI *T_GSW)(DWORD, LPCWSTR, UINT, DWORD *); typedef UINT (WINAPI *T_GSA)(DWORD, LPCSTR, UINT, DWORD *);
UINT KEXAPI kex_MsiGetSummaryInformationW(DWORD db, LPCWSTR path, UINT upd, DWORD *h)
{ WCHAR c[MAX_PATH]; MSIFN(MsiGetSummaryInformationW); return ((T_GSW)p_MsiGetSummaryInformationW)(db, (!db && !upd && conv_mw(path, c, 2)) ? c : path, upd, h); }
UINT KEXAPI kex_MsiGetSummaryInformationA(DWORD db, LPCSTR path, UINT upd, DWORD *h)
{ char c[MAX_PATH]; MSIFN(MsiGetSummaryInformationA); return ((T_GSA)p_MsiGetSummaryInformationA)(db, (!db && !upd && conv_ma(path, c, 2)) ? c : path, upd, h); }
typedef UINT (WINAPI *T_VPW)(LPCWSTR); typedef UINT (WINAPI *T_VPA)(LPCSTR);
UINT KEXAPI kex_MsiVerifyPackageW(LPCWSTR path) { WCHAR c[MAX_PATH]; MSIFN(MsiVerifyPackageW); return ((T_VPW)p_MsiVerifyPackageW)(conv_mw(path, c, 2) ? c : path); }
UINT KEXAPI kex_MsiVerifyPackageA(LPCSTR path) { char c[MAX_PATH]; MSIFN(MsiVerifyPackageA); return ((T_VPA)p_MsiVerifyPackageA)(conv_ma(path, c, 2) ? c : path); }

/* ---- WinVerifyTrust (WINTRUST.DLL) ----
 * Measured (VC++ 2013 setup, Burn 3.7): Burn checks the Authenticode signature of each cached MSI with WinVerifyTrust
 * and stops on 0x800B0003 (TRUST_E_SUBJECT_FORM_UNKNOWN). WVT.EXE: Windows 98's MSI signature provider (msisip.dll,
 * {000C10F1-...}) verifies the version-3 VC++ 2010 packages (result 0), but does not recognise a version-4 file
 * (4 KB sectors; CryptSIPRetrieveSubjectGuid fails) -> 0x800B0003. The MSI signature covers the streams' contents,
 * not the sector size, so the file is verified through an exact version-3 copy (same streams, same classes, summary
 * untouched): a changed or unsigned package still fails exactly as before. Only WTD_CHOICE_FILE subjects that are
 * version-4 MSI compound files are touched. */
typedef struct { DWORD cb; LPCWSTR path; HANDLE hfile; GUID *known; } KWFI;
typedef struct { DWORD cb; void *pol, *sip; DWORD ui, revoke, choice; void *u; DWORD action; HANDLE state; } KWTD;
typedef LONG (WINAPI *T_WVT)(HWND, GUID *, void *);
static LONG wvt_inner(HWND hwnd, GUID *action, void *data);
/* build 145: when Windows 98's own WinVerifyTrust fails for a file (it cannot check SHA-256 signatures: 0x8009200D),
 * the standard Authenticode action (WINTRUST_ACTION_GENERIC_VERIFY_V2) gets a second, complete check of the file's
 * signature (authsha2_ext.c: digest, signer, timestamp, chain to the machine's ROOT store). Only a fully valid signature
 * changes the answer; the closing call (WTD_STATEACTION_CLOSE) is left to Windows. */
int kex_ac_verify_file(LPCWSTR path, char *why, void **chain);
void kex_ac_approve(HANDLE state, int ms, void *chain); void kex_ac_forget(HANDLE state);
LONG KEXAPI kex_WinVerifyTrust(HWND hwnd, GUID *action, void *data)
{
    static const GUID v2 = { 0x00AAC56B, 0xCD44, 0x11d0, { 0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
    KWTD *d = (KWTD *)data; KWFI *f; LONG r = wvt_inner(hwnd, action, data); char why[96]; int v; void *chain = NULL;
    if (d && !IsBadReadPtr(d, 40) && d->cb >= 40 && d->action == 2 /* CLOSE */) kex_ac_forget(d->state);
    if (r == 0 || !action || IsBadReadPtr(action, sizeof(GUID)) || memcmp(action, &v2, sizeof(GUID)) || !d || IsBadReadPtr(d, 28) ||
        d->choice != 1 /* WTD_CHOICE_FILE */ || (d->cb >= 36 && d->action == 2 /* CLOSE */) || !(f = (KWFI *)d->u) ||
        IsBadReadPtr(f, 8) || !f->path || IsBadStringPtrW(f->path, MAX_PATH))
        return r;
    if ((v = kex_ac_verify_file(f->path, why, &chain))) {
        if (d->cb >= 40 && d->action == 1 /* WTD_STATEACTION_VERIFY */) kex_ac_approve(d->state, v, chain);
        else if (chain) { void kex_ac_free_chain(void *); kex_ac_free_chain(chain); }
        void kex_crashlog_text(const char *s); char line[400], pa[MAX_PATH];
        if (!WideCharToMultiByte(CP_ACP, 0, f->path, -1, pa, MAX_PATH, NULL, NULL)) pa[0] = 0;
        lstrcpyA(line, "--- Authenticode (SHA-256) verified by kexnt, Windows said "); 
        { static const char hx[] = "0123456789abcdef"; char v[9]; int i; for (i = 0; i < 8; i++) v[i] = hx[((DWORD)r >> (28 - 4 * i)) & 15]; v[8] = 0; lstrcatA(line, v); }
        lstrcatA(line, ": "); lstrcatA(line, pa); kex_crashlog_text(line);
        return 0;
    } else {
        void kex_crashlog_text(const char *s); char line[400], pa[MAX_PATH];
        if (!WideCharToMultiByte(CP_ACP, 0, f->path, -1, pa, MAX_PATH, NULL, NULL)) pa[0] = 0;
        lstrcpyA(line, "--- Authenticode not verified by kexnt either ("); lstrcatA(line, why); lstrcatA(line, "): "); lstrcatA(line, pa);
        kex_crashlog_text(line);
    }
    return r;
}
static LONG wvt_inner(HWND hwnd, GUID *action, void *data)
{
    static T_WVT p; KWTD *d = (KWTD *)data; KWFI *f, nf; WCHAR c[MAX_PATH]; char a[MAX_PATH], t[MAX_PATH], full[MAX_PATH], *fp; LONG r;
    if (!p) p = (T_WVT)(void *)kex_sysproc("WINTRUST.DLL", "WinVerifyTrust");
    if (!p) return (LONG)0x800B0001L;  /* TRUST_E_PROVIDER_UNKNOWN */
    if (!d || IsBadReadPtr(d, 28) || d->choice != 1 /* WTD_CHOICE_FILE */ || (d->cb >= 36 && d->action == 2 /* CLOSE */) ||
        !(f = (KWFI *)d->u) || IsBadReadPtr(f, 12) || !f->path || IsBadStringPtrW(f->path, MAX_PATH) ||
        !WideCharToMultiByte(CP_ACP, 0, f->path, -1, a, MAX_PATH, NULL, NULL) || !GetFullPathNameA(a, MAX_PATH, full, &fp) ||
        GetFileAttributesA(full) == INVALID_FILE_ATTRIBUTES || !convert(full, t, 1) ||
        !MultiByteToWideChar(CP_ACP, 0, t, -1, c, MAX_PATH))
        return p(hwnd, action, data);
    nf.cb = sizeof(nf) < f->cb ? sizeof(nf) : f->cb; nf.path = c; nf.hfile = NULL; nf.known = f->cb >= 16 ? f->known : NULL;
    d->u = &nf;
    r = p(hwnd, action, data);
    d->u = f;
    msilog("WinVerifyTrust through the exact copy", full, (DWORD)r);
    return r;
}


/* ---- msiexec command lines (build 149) ----
 * Measured: the Java 8u181 JDK setup starts "msiexec.exe /i <jdk1.8.0_181.msi> /qn ... [/log file]" itself. Windows 98's
 * msiexec (Windows Installer 2.0, a Windows 98 program - none of the calls above reach it) cannot open the version-4
 * package (exit 1620) and does not know Windows Installer 3's switches ("/log": "Incorrect command line parameters").
 * When a program that runs through kexnt starts msiexec, the command line is rewritten: the package / patch after
 * /i /a /x /f... /j... /package /uninstall /p and the files in PATCH= point to the converted copy (as above), and
 * /log -> /L*, /quiet -> /qn, /passive -> /qb-!, /norestart -> REBOOT=ReallySuppress, /forcerestart -> REBOOT=Force,
 * /promptrestart -> (dropped), /package -> /i, /uninstall -> /x. Returns a new heap string, or NULL (unchanged). */
static int lc(int c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }
static int ieq(const char *a, const char *b) { while (*a && lc(*a) == lc(*b)) { a++; b++; } return !*a && !*b; }
static int is_msiexec(const char *path, int len)
{
    int i, b = 0; char n[16];
    for (i = 0; i < len; i++) if (path[i] == '\\' || path[i] == '/' || path[i] == ':') b = i + 1;
    if (len - b <= 0 || len - b >= (int)sizeof(n)) return 0;
    memcpy(n, path + b, len - b); n[len - b] = 0;
    return ieq(n, "msiexec") || ieq(n, "msiexec.exe");
}
char *kex_msiexec_cmd_a(const char *app, const char *cmd)
{
    const char *p = cmd; char *out, *o, tok[MAX_PATH + 8], conv[MAX_PATH]; int changed = 0, want_path = 0, first = 1, cap;
    if (!cmd) return NULL;
    if (app && !is_msiexec(app, lstrlenA(app))) return NULL;
    cap = lstrlenA(cmd) * 2 + 2 * MAX_PATH + 64;
    if (!(out = (char *)HeapAlloc(GetProcessHeap(), 0, cap))) return NULL;
    o = out;
    while (*p) {
        const char *st; int q = 0, n = 0, raw;
        while (*p == ' ' || *p == '\t') *o++ = *p++;
        if (!*p) break;
        st = p;
        while (*p && (q || (*p != ' ' && *p != '\t'))) { if (*p == '"') q = !q; else if (n < MAX_PATH) tok[n++] = *p; p++; }
        tok[n] = 0; raw = (int)(p - st);
        if (first) {                                          /* the program itself */
            first = 0;
            if (!app && !is_msiexec(tok, n)) { HeapFree(GetProcessHeap(), 0, out); return NULL; }
            memcpy(o, st, raw); o += raw; continue;
        }
        if (want_path) {
            want_path = 0;
            if (conv_a(tok, conv)) { *o++ = '"'; lstrcpyA(o, conv); o += lstrlenA(conv); *o++ = '"'; changed = 1; continue; }
            memcpy(o, st, raw); o += raw; continue;
        }
        if (tok[0] == '/' || tok[0] == '-') {
            const char *rep = NULL; char sw[32]; int k;
            for (k = 0; k < (int)sizeof(sw) - 1 && tok[k + 1]; k++) sw[k] = (char)lc(tok[k + 1]);
            sw[k] = 0;
            if (!lstrcmpA(sw, "log")) rep = "/L*";
            else if (!lstrcmpA(sw, "quiet")) rep = "/qn";
            else if (!lstrcmpA(sw, "passive")) rep = "/qb-!";
            else if (!lstrcmpA(sw, "norestart")) rep = "REBOOT=ReallySuppress";
            else if (!lstrcmpA(sw, "forcerestart")) rep = "REBOOT=Force";
            else if (!lstrcmpA(sw, "promptrestart")) rep = "";
            else if (!lstrcmpA(sw, "package")) { rep = "/i"; want_path = 1; }
            else if (!lstrcmpA(sw, "uninstall")) { rep = "/x"; want_path = 1; }
            else if (sw[0] == 'i' || sw[0] == 'a' || sw[0] == 'x' || sw[0] == 'f' || sw[0] == 'j' || (sw[0] == 'p' && !sw[1]))
                want_path = !(sw[0] == 'i' && sw[1]);        /* /i /a /x /f[opts] /j[um] /p - not /i... words */
            if (rep) { lstrcpyA(o, rep); o += lstrlenA(rep); changed = 1; continue; }
            memcpy(o, st, raw); o += raw; continue;
        }
        if (n > 6 && (tok[0] == 'P' || tok[0] == 'p') && !memcmp("ATCH=", tok + 1, 5) ) {
            /* PATCH=a;b: every file that needs it -> its converted copy */
            char *v = tok + 6, *e2; int any = 0;
            lstrcpyA(o, "PATCH=\""); o += 7;
            while (*v) {
                for (e2 = v; *e2 && *e2 != ';'; e2++) ;
                { char one[MAX_PATH]; int l = (int)(e2 - v); if (l >= MAX_PATH) l = MAX_PATH - 1; memcpy(one, v, l); one[l] = 0;
                  if (conv_a(one, conv)) { lstrcpyA(o, conv); o += lstrlenA(conv); any = 1; } else { lstrcpyA(o, one); o += l; } }
                if (*e2 == ';') { *o++ = ';'; e2++; }
                v = e2;
            }
            *o++ = '"';
            if (any) changed = 1;
            continue;
        }
        memcpy(o, st, raw); o += raw;
    }
    *o = 0;
    if (!changed) { HeapFree(GetProcessHeap(), 0, out); return NULL; }
    {   static LONG nl; void kex_crashlog_text(const char *s);
        if (InterlockedIncrement(&nl) <= 10) { char t[600]; lstrcpyA(t, "--- msiexec command line for Windows Installer 2.0: "); lstrcpynA(t + lstrlenA(t), out, 520); kex_crashlog_text(t); } }
    return out;
}
WCHAR *kex_msiexec_cmd_w(LPCWSTR app, LPCWSTR cmd)
{
    char *a = NULL, *c, *r; int n; WCHAR *w = NULL;
    if (!cmd) return NULL;
    n = WideCharToMultiByte(CP_ACP, 0, cmd, -1, NULL, 0, NULL, NULL);
    if (n <= 0 || !(c = (char *)HeapAlloc(GetProcessHeap(), 0, n))) return NULL;
    WideCharToMultiByte(CP_ACP, 0, cmd, -1, c, n, NULL, NULL);
    if (app) { int m = WideCharToMultiByte(CP_ACP, 0, app, -1, NULL, 0, NULL, NULL);
               if (m > 0 && (a = (char *)HeapAlloc(GetProcessHeap(), 0, m))) WideCharToMultiByte(CP_ACP, 0, app, -1, a, m, NULL, NULL); }
    r = kex_msiexec_cmd_a(app ? a : NULL, c);
    if (r) {
        n = MultiByteToWideChar(CP_ACP, 0, r, -1, NULL, 0);
        if (n > 0 && (w = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, n * sizeof(WCHAR)))) MultiByteToWideChar(CP_ACP, 0, r, -1, w, n);
        HeapFree(GetProcessHeap(), 0, r);
    }
    HeapFree(GetProcessHeap(), 0, c); if (a) HeapFree(GetProcessHeap(), 0, a);
    return w;
}

/* process end: remove the converted copies that are no longer open */
void kex_msicompat_exit(void)
{
    int i;
    for (i = 0; i < g_nconv; i++) if (g_conv[i].in_temp) DeleteFileA(g_conv[i].tmp);   /* copies beside the original stay: Windows Installer may need its source again */
}
