/*
 * fontinfo_ext.c - GDI32 questions about a font that Windows 98 cannot answer (build NEXT): GdiRealizationInfo, GetFontUnicodeRanges.
 *
 * Both are needed by Office 2010's PDF export; without the first its own Uniscribe (USP10.DLL) did not work at all.
 */
#include "kexnt_common.h"

/* build NEXT: an unofficial function of GDI32 since Windows 2000: which realised font a DC has. Newer copies of Uniscribe that programs
 * bring along (Office 2010's USP10.DLL) ask for it before anything else and give up on FALSE: every Script* call failed with
 * ERROR_PROC_NOT_FOUND, and with them KernelEx's own glyph functions, which use whatever USP10.DLL is loaded (GetGlyphIndicesW
 * answered GDI_ERROR, GetCharWidthI rubbish; probes/glyphi.c). The program needs a number that is the same only for the same font
 * at the same size: the font's description and all that scales it are remembered, numbers are never used twice. The description names
 * the font that is wanted; the one Windows took for it (another one after AddFontResource) is known by its face name and its 'head' table,
 * which holds the file's checksum. */
typedef struct { LOGFONTA lf; int tech, dpix, dpiy, mode; SIZE w, v; char face[LF_FACESIZE]; BYTE head[54]; } GRKEY;
BOOL KEXAPI kex_GdiRealizationInfo(HDC dc, DWORD *info)
{
    static struct { GRKEY k; DWORD id; } tab[64]; static DWORD n; static volatile LONG lock;
    typedef HGDIOBJ (WINAPI *T_CO)(HDC, UINT); typedef int (WINAPI *T_GO)(HGDIOBJ, int, LPVOID); typedef int (WINAPI *T_DC)(HDC, int); typedef int (WINAPI *T_MM)(HDC); typedef BOOL (WINAPI *T_EX)(HDC, LPSIZE);
    typedef BOOL (WINAPI *T_TM)(HDC, LPTEXTMETRICA); typedef int (WINAPI *T_TF)(HDC, int, LPSTR); typedef DWORD (WINAPI *T_FD)(HDC, DWORD, DWORD, LPVOID, DWORD); static T_TF tf; static T_FD fd;
    static T_CO co; static T_GO go; static T_DC cap; static T_MM mm; static T_EX we, ve; static T_TM tm; GRKEY k; HGDIOBJ f; TEXTMETRICA t; DWORD i, id = 0;
    if (!tm) {
        co = (T_CO)(void *)kex_sysproc("GDI32.DLL", "GetCurrentObject"); go = (T_GO)(void *)kex_sysproc("GDI32.DLL", "GetObjectA"); cap = (T_DC)(void *)kex_sysproc("GDI32.DLL", "GetDeviceCaps");
        mm = (T_MM)(void *)kex_sysproc("GDI32.DLL", "GetMapMode"); we = (T_EX)(void *)kex_sysproc("GDI32.DLL", "GetWindowExtEx"); ve = (T_EX)(void *)kex_sysproc("GDI32.DLL", "GetViewportExtEx");
        tf = (T_TF)(void *)kex_sysproc("GDI32.DLL", "GetTextFaceA"); fd = (T_FD)(void *)kex_sysproc("GDI32.DLL", "GetFontData");
        tm = (T_TM)(void *)kex_sysproc("GDI32.DLL", "GetTextMetricsA");
    }
    if (!tm || !co || !go || !cap || !mm || !we || !ve || !tf || !fd) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    memset(&k, 0, sizeof k);
    if (!info || !(f = co(dc, OBJ_FONT)) || !go(f, sizeof k.lf, &k.lf) || !tm(dc, &t)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    for (i = 0; i < LF_FACESIZE && k.lf.lfFaceName[i]; i++) ; for (; i < LF_FACESIZE; i++) k.lf.lfFaceName[i] = 0;
    k.tech = cap(dc, TECHNOLOGY); k.dpix = cap(dc, LOGPIXELSX); k.dpiy = cap(dc, LOGPIXELSY); k.mode = mm(dc); if (k.mode != MM_TEXT) { we(dc, &k.w); ve(dc, &k.v); }
    {   char face[256]; memset(face, 0, sizeof face); tf(dc, sizeof face, face); memcpy(k.face, face, LF_FACESIZE - 1); }
    if ((t.tmPitchAndFamily & TMPF_TRUETYPE) && fd(dc, 0x64616568 /* 'head' */, 0, k.head, sizeof k.head) == GDI_ERROR) memset(k.head, 0, sizeof k.head);
    kex_spin_acquire(&lock);
    for (i = 0; i < 64; i++) if (tab[i].id && !memcmp(&tab[i].k, &k, sizeof k)) { id = tab[i].id; break; }
    if (!id) { id = ++n; i = id & 63; tab[i].k = k; tab[i].id = id; }
    InterlockedExchange(&lock, 0);
    info[0] = (t.tmPitchAndFamily & (TMPF_TRUETYPE | TMPF_VECTOR)) ? 3 : 1; info[1] = id; info[2] = id;
    return TRUE;
}
/* The characters a font has. KernelEx answered 0 ("not implemented"); MSO.DLL of Office 2010 asks for the size, allocates 0 bytes and reads
 * the ranges from there: Word and Publisher crashed at each PDF export. The answer comes from the font's own cmap table: format 4, and
 * for a symbol font (platform 3, encoding 0) its F0xx characters, as Windows NT has it; for a bitmap font from its first and last
 * character through its code page. GLYPHSET holds 16-bit characters only. */
typedef DWORD (WINAPI *T_GFD)(HDC, DWORD, DWORD, LPVOID, DWORD);
static unsigned be16(const BYTE *p) { return (unsigned)p[0] << 8 | p[1]; }
static DWORD be32(const BYTE *p) { return (DWORD)be16(p) << 16 | be16(p + 2); }
static void put(BYTE *map, unsigned c) { map[c >> 3] |= (BYTE)(1 << (c & 7)); }
static BOOL cmap_chars(const BYTE *t, DWORD n, BYTE *map)
{
    unsigned i, k, best = 0, seg; DWORD at = 0; const BYTE *e, *end;
    if (n < 4) return FALSE;
    k = be16(t + 2);
    for (i = 0; i < k && 4 + 8 * i + 8 <= n; i++) {
        const BYTE *r = t + 4 + 8 * i; unsigned pf = be16(r), en = be16(r + 2), rank = pf == 3 && en == 1 ? 4 : pf == 3 && en == 0 ? 3 : pf == 0 ? 2 : pf == 3 ? 1 : 0; DWORD o = be32(r + 4);
        if (rank > best && o < n - 1 && n - o >= 16 && be16(t + o) == 4) { best = rank; at = o; }
    }
    if (!best) return FALSE;
    e = t + at; end = t + n; seg = be16(e + 6) / 2;                 /* format 4: end codes, pad, start codes, deltas, offsets */
    if (!seg || (DWORD)(end - e) < 16 + 8 * seg) return FALSE;
    for (i = 0; i < seg; i++) {
        unsigned hi = be16(e + 14 + 2 * i), lo = be16(e + 16 + 2 * seg + 2 * i), d = be16(e + 16 + 4 * seg + 2 * i), c; const BYTE *ro = e + 16 + 6 * seg + 2 * i; unsigned o = be16(ro);
        if (lo > hi || lo == 0xFFFF) continue;
        for (c = lo; c <= hi && c != 0xFFFF; c++) {
            unsigned g;
            if (!o) g = (c + d) & 0xFFFF;
            else { const BYTE *q = ro + o + 2 * (c - lo); if (q + 2 > end) break; g = be16(q); if (g) g = (g + d) & 0xFFFF; }
            if (g) put(map, c);
        }
    }
    return TRUE;
}
DWORD KEXAPI kex_GetFontUnicodeRanges(HDC dc, LPGLYPHSET out)
{
    static T_GFD gfd; HANDLE heap = GetProcessHeap(); BYTE *map, *t; DWORD n, c, cnt = 0, total = 0, size = 0; int on = 0;
    if (!gfd) gfd = (T_GFD)(void *)kex_sysproc("GDI32.DLL", "GetFontData");
    if (!gfd || !(map = (BYTE *)HeapAlloc(heap, HEAP_ZERO_MEMORY, 8192))) return 0;
    n = gfd(dc, 0x70616d63 /* 'cmap' */, 0, NULL, 0);
    if (n && n != GDI_ERROR && n < 0x1000000) {
        t = (BYTE *)HeapAlloc(heap, 0, n); on = t && gfd(dc, 0x70616d63, 0, t, n) == n && cmap_chars(t, n, map); if (t) HeapFree(heap, 0, t);
    }
    if (!on) {                                                       /* no such table: a bitmap or vector font */
        typedef BOOL (WINAPI *T_TM)(HDC, LPTEXTMETRICA); typedef int (WINAPI *T_CS)(HDC); typedef BOOL (WINAPI *T_TI)(DWORD *, LPCHARSETINFO, DWORD); TEXTMETRICA tm; CHARSETINFO ci; UINT cp = CP_ACP; WCHAR w;
        T_TM gm = (T_TM)(void *)kex_sysproc("GDI32.DLL", "GetTextMetricsA"); T_TI ti = (T_TI)(void *)kex_sysproc("GDI32.DLL", "TranslateCharsetInfo");
        if (gm && gm(dc, &tm)) {
            if (ti && ti((DWORD *)(ULONG_PTR)tm.tmCharSet, &ci, 1 /* TCI_SRCCHARSET */)) cp = ci.ciACP;
            for (c = tm.tmFirstChar; c <= tm.tmLastChar; c++) { char a = (char)c; if (MultiByteToWideChar(cp, MB_ERR_INVALID_CHARS, &a, 1, &w, 1) == 1 && w) { put(map, w); on = 1; } }
        }
    }
    if (on) {
        WCRANGE *r = out ? out->ranges : NULL; int in = 0;
        for (c = 0; c <= 0x10000; c++) {
            int have = c < 0x10000 && (map[c >> 3] >> (c & 7) & 1);
            if (have && !in) { if (r) { r[cnt].wcLow = (WCHAR)c; r[cnt].cGlyphs = 0; } cnt++; }
            if (have) { total++; if (r) r[cnt - 1].cGlyphs++; }
            in = have;
        }
        size = FIELD_OFFSET(GLYPHSET, ranges) + cnt * sizeof(WCRANGE);
        if (out) { out->cbThis = size; out->flAccel = 0; out->cGlyphsSupported = total; out->cRanges = cnt; }
    } else SetLastError(ERROR_INVALID_HANDLE);
    HeapFree(heap, 0, map);
    return size;
}

/* build NEXT: characters a raster font does not have. Windows 98's MS Sans Serif, System, Courier ... name 0x20-0xFF as their range, but most of
 * 0x80-0x9F (the typographic characters of code page 1252: curly quotes, dashes, ellipsis, bullet, trade mark) hold the picture of the font's
 * default character, a bar. Uniscribe's ScriptGetCMap and GetGlyphIndicesW looked at the range only and said "there", so a program that
 * would take such a character from another font (Mypal, any Gecko) drew the bar (probes/rasterglyph.c). Such a character is missing: S_FALSE,
 * and FFFF from GetGlyphIndicesW with GGI_MARK_NONEXISTING_GLYPHS, as for a character outside the font. The picture decides, so a font
 * that has the characters keeps them. */
static int ras_look(HDC dc, HGDIOBJ font, BYTE def, DWORD *miss)    /* miss: a bit for each of 80..FF */
{
    typedef HDC (WINAPI *T_CD)(HDC); typedef HBITMAP (WINAPI *T_CB)(HDC, const BITMAPINFO *, UINT, void **, HANDLE, DWORD); typedef HGDIOBJ (WINAPI *T_SO)(HDC, HGDIOBJ); typedef BOOL (WINAPI *T_TO)(HDC, int, int, LPCSTR, int);
    typedef BOOL (WINAPI *T_EX)(HDC, LPCSTR, int, LPSIZE); typedef BOOL (WINAPI *T_1)(HGDIOBJ); typedef BOOL (WINAPI *T_FL)(void);
    static T_CD cd; static T_CB cb; static T_SO so; static T_TO to; static T_EX ex; static T_1 dd, dob; static T_FL fl;
    struct { BITMAPINFOHEADER h; DWORD c[2]; } bi; BYTE *px = NULL, one[512]; HDC m; HBITMAP b; HGDIOBJ ob, of; SIZE zd, z; int c, i, ink = 0; BYTE ch; (void)dc;
    if (!fl) {
        cd = (T_CD)(void *)kex_sysproc("GDI32.DLL", "CreateCompatibleDC"); cb = (T_CB)(void *)kex_sysproc("GDI32.DLL", "CreateDIBSection"); so = (T_SO)(void *)kex_sysproc("GDI32.DLL", "SelectObject");
        to = (T_TO)(void *)kex_sysproc("GDI32.DLL", "TextOutA"); ex = (T_EX)(void *)kex_sysproc("GDI32.DLL", "GetTextExtentPoint32A"); dd = (T_1)(void *)kex_sysproc("GDI32.DLL", "DeleteDC");
        dob = (T_1)(void *)kex_sysproc("GDI32.DLL", "DeleteObject"); if (cd && cb && so && to && ex && dd && dob) fl = (T_FL)(void *)kex_sysproc("GDI32.DLL", "GdiFlush");
        if (!fl) return 0;
    }
    miss[0] = miss[1] = miss[2] = miss[3] = 0;
    memset(&bi, 0, sizeof bi); bi.h.biSize = 40; bi.h.biWidth = 64; bi.h.biHeight = -64; bi.h.biPlanes = 1; bi.h.biBitCount = 1; bi.c[1] = 0xFFFFFF;
    if (!(m = cd(NULL))) return 0;
    if (!(b = cb(m, (const BITMAPINFO *)&bi, DIB_RGB_COLORS, (void **)&px, NULL, 0)) || !px) { if (b) dob(b); dd(m); return 0; }
    ob = so(m, b); of = so(m, font);
    if (of) {
        memset(px, 0xFF, 512); to(m, 0, 0, (LPCSTR)&def, 1); fl(); memcpy(one, px, 512); ex(m, (LPCSTR)&def, 1, &zd);
        for (i = 0; i < 512 && !ink; i++) ink = one[i] != 0xFF;
        for (c = 0x80; ink && c < 0x100; c++) {
            ch = (BYTE)c; if (!ex(m, (LPCSTR)&ch, 1, &z) || z.cx != zd.cx) continue;
            memset(px, 0xFF, 512); to(m, 0, 0, (LPCSTR)&ch, 1); fl(); if (!memcmp(px, one, 512)) miss[(c - 0x80) >> 5] |= 1u << (c & 31);
        }
        so(m, of);
    }
    so(m, ob); dob(b); dd(m); return of != NULL;
}
/* the bits for the font in dc; 0: not a raster font, or none missing */
static int ras_missing(HDC dc, DWORD *miss, UINT *cp)
{
    static struct { LOGFONTA lf; DWORD miss[4]; char ok; } tab[64]; static DWORD n; static volatile LONG lock;       /* the lock is only tried: without it the font is looked at again */
    typedef HGDIOBJ (WINAPI *T_CO)(HDC, UINT); typedef int (WINAPI *T_GO)(HGDIOBJ, int, LPVOID); typedef BOOL (WINAPI *T_TM)(HDC, LPTEXTMETRICA); typedef BOOL (WINAPI *T_CI)(DWORD *, CHARSETINFO *, DWORD);
    static T_CO co; static T_GO go; static T_TM tm; static T_CI ci; TEXTMETRICA t; LOGFONTA lf; HGDIOBJ f; CHARSETINFO cs; int i, hit = 0;
    if (!tm) { co = (T_CO)(void *)kex_sysproc("GDI32.DLL", "GetCurrentObject"); go = (T_GO)(void *)kex_sysproc("GDI32.DLL", "GetObjectA"); ci = (T_CI)(void *)kex_sysproc("GDI32.DLL", "TranslateCharsetInfo");
               if (co && go && ci) tm = (T_TM)(void *)kex_sysproc("GDI32.DLL", "GetTextMetricsA"); if (!tm) return 0; }
    if (!dc || !tm(dc, &t) || (t.tmPitchAndFamily & (TMPF_TRUETYPE | TMPF_VECTOR | TMPF_DEVICE)) || !(f = co(dc, OBJ_FONT)) || !go(f, sizeof lf, &lf)) return 0;
    *cp = ci((DWORD *)(ULONG_PTR)t.tmCharSet, &cs, TCI_SRCCHARSET) ? cs.ciACP : CP_ACP;
    for (i = 0; i < LF_FACESIZE && lf.lfFaceName[i]; i++) ; for (; i < LF_FACESIZE; i++) lf.lfFaceName[i] = 0;
    if (!InterlockedCompareExchange((LONG *)&lock, kex_spin_me(), 0)) {
        for (i = 0; i < 64 && !hit; i++) if (tab[i].ok && !memcmp(&tab[i].lf, &lf, sizeof lf)) { memcpy(miss, tab[i].miss, 16); hit = 1; }
        InterlockedExchange(&lock, 0);
    }
    if (!hit) {
        if (!ras_look(dc, f, (BYTE)t.tmDefaultChar, miss)) return 0;
        if (!InterlockedCompareExchange((LONG *)&lock, kex_spin_me(), 0)) { i = n++ & 63; tab[i].lf = lf; memcpy(tab[i].miss, miss, 16); tab[i].ok = 1; InterlockedExchange(&lock, 0); }
    }
    return (miss[0] | miss[1] | miss[2] | miss[3]) != 0;
}
/* mark: glyphs of missing characters become FFFF. Returns how many of the n characters are missing though their code is in the font's range. */
int kex_raster_missing(HDC dc, const WCHAR *s, int n, WORD *g, int mark)
{
    DWORD miss[4], le = GetLastError(); UINT cp; int i, k = 0, have = -1; char a[4];
    for (i = 0; i < n; i++) {
        if (s[i] < 0x80) continue;
        if (have < 0 && !(have = ras_missing(dc, miss, &cp))) break;
        if (WideCharToMultiByte(cp, 0, s + i, 1, a, sizeof a, NULL, NULL) != 1 || (BYTE)a[0] < 0x80) continue;
        if (miss[((BYTE)a[0] - 0x80) >> 5] >> (a[0] & 31) & 1) { k++; if (mark && g) g[i] = 0xFFFF; }
    }
    SetLastError(le); return k;
}
/* A program may bring its own Uniscribe, and a script cache belongs to the copy that made it: the caller's other imports from USP10 say which
 * copy it uses; a caller without any (GetProcAddress, delay load) gets the one Windows finds by name. */
static HMODULE usp_of(DWORD caller)
{
    static DWORD last; static HMODULE lastu; MEMORY_BASIC_INFORMATION mi; const BYTE *b; const IMAGE_NT_HEADERS32 *nt; const IMAGE_IMPORT_DESCRIPTOR *d; HMODULE u = NULL; DWORD base, own;
    if (!VirtualQuery((LPCVOID)(ULONG_PTR)caller, &mi, sizeof mi)) return GetModuleHandleA("USP10.DLL");
    base = (DWORD)(ULONG_PTR)mi.AllocationBase; if (last == base && (u = lastu) != NULL && last == base) return u;
    VirtualQuery((LPCVOID)usp_of, &mi, sizeof mi); own = (DWORD)(ULONG_PTR)mi.AllocationBase; b = (const BYTE *)(ULONG_PTR)base; u = NULL;
    if (!IsBadReadPtr(b, 0x1000) && b[0] == 'M' && b[1] == 'Z' && !IsBadReadPtr(nt = (const IMAGE_NT_HEADERS32 *)(b + *(const LONG *)(b + 0x3C)), sizeof *nt) && nt->Signature == IMAGE_NT_SIGNATURE && nt->OptionalHeader.DataDirectory[1].VirtualAddress)
        for (d = (const IMAGE_IMPORT_DESCRIPTOR *)(b + nt->OptionalHeader.DataDirectory[1].VirtualAddress); !u && !IsBadReadPtr(d, sizeof *d) && d->Name && d->FirstThunk; d++) {
            const DWORD *t = (const DWORD *)(b + d->FirstThunk); const char *nm = (const char *)b + d->Name;
            if (IsBadStringPtrA(nm, 64) || (lstrcmpiA(nm, "USP10.DLL") && lstrcmpiA(nm, "USP10"))) continue;
            for (; !u && !IsBadReadPtr(t, 4) && *t; t++) if (VirtualQuery((LPCVOID)(ULONG_PTR)*t, &mi, sizeof mi) && mi.AllocationBase && (DWORD)(ULONG_PTR)mi.AllocationBase != own && GetProcAddress((HMODULE)mi.AllocationBase, "ScriptGetCMap")) u = (HMODULE)mi.AllocationBase;
        }
    if (!u) return GetModuleHandleA("USP10.DLL");
    last = 0; lastu = u; last = base; return u;
}
LONG KEXAPI kex_ScriptGetCMap(HDC dc, void *cache, const WCHAR *s, int n, DWORD flags, WORD *g)
{
    typedef LONG (WINAPI *T_CM)(HDC, void *, const WCHAR *, int, DWORD, WORD *); HMODULE u = usp_of((DWORD)(ULONG_PTR)__builtin_return_address(0)); T_CM f = u ? (T_CM)(void *)GetProcAddress(u, "ScriptGetCMap") : NULL; LONG r;
    if (!f || f == (T_CM)kex_ScriptGetCMap) return 0x80004001;                          /* E_NOTIMPL */
    r = f(dc, cache, s, n, flags, g);
    if (r == 0 && dc && s && n > 0 && kex_raster_missing(dc, s, n, NULL, 0)) r = 1;      /* S_FALSE; the glyph stays the bar's */
    return r;
}
