/*
 * font_ext.c - KernelEx-NG: AddFontMemResourceEx / RemoveFontMemResourceEx for Windows 98.
 *
 * Windows 98 has no AddFontMemResourceEx (Windows 2000+). KernelEx 4.5 answers it with a fake success
 * (handle 0x10000, one font) without registering anything. Mypal (Gecko's GDI font backend) then believes
 * a web font is installed under the unique name it gave it, CreateFont falls back to another face, and the
 * text is drawn with the web font's glyph numbers in that other face: "whats my ip" came out as "ZKDWV P \L"
 * (2026-11-02, DuckDuckGo). kexnt now really registers the font: the data goes to a file in the TEMP folder
 * and AddFontResourceA adds it (TrueType outlines only - Windows 98 cannot read CFF/PostScript outlines;
 * then the call fails honestly and the browser uses one of its fallback fonts). RemoveFontMemResourceEx and
 * process exit remove the font and delete the file. kexnt imports only KERNEL32/ADVAPI32: GDI32 is reached
 * with kex_sysproc.
 */
#include "kexnt_common.h"

void kex_trace(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);

typedef int (WINAPI *T_ADDFR)(LPCSTR);
typedef BOOL (WINAPI *T_REMFR)(LPCSTR);

#define FONT_MAGIC 0x544E464BUL   /* 'KFNT' */
#define FONT_MAX 256
typedef struct { DWORD magic; char path[MAX_PATH]; } KFONT;
static KFONT *g_fonts[FONT_MAX];
static LONG g_font_seq, g_font_lock;

static void lock(void) { kex_spin_acquire((volatile LONG *)&g_font_lock); }
static void unlock(void) { InterlockedExchange(&g_font_lock, 0); }

/* build 162: web fonts registered by kexnt, recorded in HKLM\Software\KernelEx\KexNG\WebFonts (value = the file,
 * data = "<owner process id hex>|<face name>"). Windows 98 has no private fonts: AddFontResource makes the font visible
 * to every program, and it stays after a crash or kill. Measured (Mypal 29, html5test.co): after the browser was killed
 * its 4 web fonts stayed registered; the next Mypal session took them for system fonts and drew every "5" of its own
 * tab title with html5test's logo font (the icon font maps "5" to the HTML5 shield), toolbar buttons blank. Faces
 * recorded here are hidden from font enumeration (gdiguard_ext.c, kex_webfont_hidden) and fonts of processes that no
 * longer exist are removed (kex_webfont_cleanup). */
#define WF_KEY "Software\\KernelEx\\KexNG\\WebFonts"
static void face_of(const BYTE *d, DWORD size, char *out, int cap)   /* name ID 1, Windows platform, as ANSI */
{
    DWORD nt, i, off = 0; out[0] = 0;
    if (size < 12) return;
    nt = ((DWORD)d[4] << 8) | d[5];
    for (i = 0; i < nt && 12 + 16 * i + 16 <= size; i++) {
        const BYTE *e = d + 12 + 16 * i;
        if (e[0] == 'n' && e[1] == 'a' && e[2] == 'm' && e[3] == 'e') { off = ((DWORD)e[8] << 24) | ((DWORD)e[9] << 16) | ((DWORD)e[10] << 8) | e[11]; break; }
    }
    if (!off || off + 6 > size) return;
    {   DWORD cnt = ((DWORD)d[off + 2] << 8) | d[off + 3], so = off + (((DWORD)d[off + 4] << 8) | d[off + 5]), k;
        for (k = 0; k < cnt && off + 6 + 12 * k + 12 <= size; k++) {
            const BYTE *r = d + off + 6 + 12 * k;
            DWORD pid = ((DWORD)r[0] << 8) | r[1], nid = ((DWORD)r[6] << 8) | r[7], len = ((DWORD)r[8] << 8) | r[9], o = ((DWORD)r[10] << 8) | r[11], j; int n = 0;
            if (pid != 3 || nid != 1 || so + o + len > size) continue;
            for (j = 0; j + 1 < len && n < cap - 1; j += 2) { WORD c = (WORD)((d[so + o + j] << 8) | d[so + o + j + 1]); out[n++] = c < 0x80 ? (char)c : '?'; }
            out[n] = 0; return;
        }
    }
}
static void wf_record(const char *path, const char *face)
{
    HKEY k; char v[64 + 12]; char num[9]; int i;
    if (RegCreateKeyA(HKEY_LOCAL_MACHINE, WF_KEY, &k) != ERROR_SUCCESS) return;
    for (i = 0; i < 8; i++) num[i] = "0123456789ABCDEF"[(GetCurrentProcessId() >> (28 - 4 * i)) & 15]; num[8] = 0;
    lstrcpyA(v, num); lstrcatA(v, "|"); lstrcpynA(v + 9, face, 64);
    RegSetValueExA(k, path, 0, REG_SZ, (const BYTE *)v, lstrlenA(v) + 1);
    RegCloseKey(k);
}
static void wf_forget(const char *path)
{
    HKEY k;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, WF_KEY, 0, KEY_SET_VALUE, &k) != ERROR_SUCCESS) return;
    RegDeleteValueA(k, path); RegCloseKey(k);
}
/* 1 if face (ANSI) is a web font kexnt registered (any process) */
int kex_webfont_hidden(const char *face)
{
    HKEY k; DWORD i, nl, dl, t; char nm[MAX_PATH], v[80]; int hit = 0;
    if (!face || !face[0] || RegOpenKeyExA(HKEY_LOCAL_MACHINE, WF_KEY, 0, KEY_QUERY_VALUE, &k) != ERROR_SUCCESS) return 0;
    for (i = 0; !hit; i++) {
        nl = sizeof(nm); dl = sizeof(v) - 1;
        if (RegEnumValueA(k, i, nm, &nl, NULL, &t, (BYTE *)v, &dl) != ERROR_SUCCESS) break;
        v[dl < sizeof(v) ? dl : sizeof(v) - 1] = 0;
        if (t == REG_SZ && dl > 9 && v[8] == '|' && !lstrcmpiA(v + 9, face)) hit = 1;
    }
    RegCloseKey(k);
    return hit;
}
/* web fonts of processes that no longer exist: unregister, delete the file, forget them (once per process) */
void kex_webfont_cleanup(void)
{
    static LONG once; HKEY k; DWORD i, nl, dl, t; char nm[MAX_PATH], v[80]; T_REMFR rem;
    if (InterlockedExchange(&once, 1) || RegOpenKeyExA(HKEY_LOCAL_MACHINE, WF_KEY, 0, KEY_QUERY_VALUE | KEY_SET_VALUE, &k) != ERROR_SUCCESS) return;
    rem = (T_REMFR)(void *)kex_sysproc("GDI32.DLL", "RemoveFontResourceA");
    for (i = 0; ; ) {
        DWORD pid = 0; int j; HANDLE p;
        nl = sizeof(nm); dl = sizeof(v) - 1;
        if (RegEnumValueA(k, i, nm, &nl, NULL, &t, (BYTE *)v, &dl) != ERROR_SUCCESS) break;
        for (j = 0; j < 8 && dl >= 9; j++) { char c = v[j]; pid = (pid << 4) | (DWORD)(c >= 'A' ? c - 'A' + 10 : c - '0'); }
        p = pid ? OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid) : NULL;
        if (p) { DWORD ec = 0; BOOL alive = GetExitCodeProcess(p, &ec) && ec == STILL_ACTIVE; CloseHandle(p); if (alive) { i++; continue; } }
        if (rem) rem(nm);
        DeleteFileA(nm);
        RegDeleteValueA(k, nm);                              /* the index stays: the next value moved down */
        {   static LONG nn; if (InterlockedIncrement(&nn) <= 20) kex_trace("web font of an ended process removed", pid, 0, 0, 0); }
    }
    RegCloseKey(k);
}

static void hex8(char *o, DWORD v) { int i; for (i = 0; i < 8; i++) o[i] = "0123456789ABCDEF"[(v >> (28 - 4 * i)) & 15]; o[8] = 0; }

/* build 163: Windows 98 derives a TrueType font's character sets from its OS/2 ulCodePageRange bits. Web icon and subset
 * fonts often leave them all zero; Windows 2000+ cope, Windows 98 registers the font (AddFontResource returns 1) but no
 * name lookup finds it - CreateFont gets another face. Measured (probes/addfont.c, html5test.co's 13 KB icon font):
 * as served "-> GDI selects Tahoma", with only the Latin-1 bit set "-> GDI selects <its own name>". Gecko had believed
 * the font installed and drew its glyph numbers in the substituted face (html5test's score heading came out as icons).
 * kexnt's private copy of such a font gets the Latin-1 bit (OS/2 table checksum recomputed). Returns 1 if changed. */
static DWORD be32(const BYTE *p) { return ((DWORD)p[0] << 24) | ((DWORD)p[1] << 16) | ((DWORD)p[2] << 8) | p[3]; }
static void put32(BYTE *p, DWORD v) { p[0] = (BYTE)(v >> 24); p[1] = (BYTE)(v >> 16); p[2] = (BYTE)(v >> 8); p[3] = (BYTE)v; }
static int fix_codepages(BYTE *d, DWORD size)
{
    DWORD n, i;
    if (size < 12) return 0;
    n = ((DWORD)d[4] << 8) | d[5];
    for (i = 0; i < n && 12 + 16 * i + 16 <= size; i++) {
        BYTE *e = d + 12 + 16 * i; DWORD off = be32(e + 8), len = be32(e + 12), sum = 0, k;
        if (e[0] != 'O' || e[1] != 'S' || e[2] != '/' || e[3] != '2') continue;
        if (off > size || len > size - off || len < 86 || (((DWORD)d[off] << 8) | d[off + 1]) < 1) return 0;
        if (be32(d + off + 78) || be32(d + off + 82)) return 0;          /* code pages declared: leave it */
        put32(d + off + 78, 1);                                         /* ulCodePageRange1 bit 0: Latin 1 */
        for (k = 0; k + 4 <= len; k += 4) sum += be32(d + off + k);
        if (len & 3) { BYTE t[4] = { 0, 0, 0, 0 }; DWORD r; for (r = 0; r < (len & 3); r++) t[r] = d[off + (len & ~3UL) + r]; sum += be32(t); }
        put32(e + 4, sum);
        return 1;
    }
    return 0;
}
/* build 163: is the registered font really selected under its name? (Windows 98 can register a font no lookup finds) */
static int face_selectable(const char *face)
{
    typedef HDC (WINAPI *T_GDC)(HWND); typedef int (WINAPI *T_RDC)(HWND, HDC); typedef HFONT (WINAPI *T_CFI)(const LOGFONTA *);
    typedef HGDIOBJ (WINAPI *T_SO)(HDC, HGDIOBJ); typedef int (WINAPI *T_GTF)(HDC, int, LPSTR); typedef BOOL (WINAPI *T_DO)(HGDIOBJ);
    T_GDC gdc = (T_GDC)(void *)kex_sysproc("USER32.DLL", "GetDC"); T_RDC rdc = (T_RDC)(void *)kex_sysproc("USER32.DLL", "ReleaseDC");
    T_CFI cfi = (T_CFI)(void *)kex_sysproc("GDI32.DLL", "CreateFontIndirectA"); T_SO so = (T_SO)(void *)kex_sysproc("GDI32.DLL", "SelectObject");
    T_GTF gtf = (T_GTF)(void *)kex_sysproc("GDI32.DLL", "GetTextFaceA"); T_DO dobj = (T_DO)(void *)kex_sysproc("GDI32.DLL", "DeleteObject");
    LOGFONTA lf; HDC dc; HFONT f; HGDIOBJ old; char got[LF_FACESIZE + 1]; int ok = 1;
    if (!gdc || !rdc || !cfi || !so || !gtf || !dobj || !face[0]) return 1;   /* cannot check: as before */
    if (!(dc = gdc(NULL))) return 1;
    ZeroMemory(&lf, sizeof lf); lf.lfHeight = -20; lf.lfCharSet = DEFAULT_CHARSET; lstrcpynA(lf.lfFaceName, face, LF_FACESIZE);
    if ((f = cfi(&lf))) { old = so(dc, f); got[0] = 0; gtf(dc, sizeof got, got); so(dc, old); dobj(f); ok = !lstrcmpiA(got, face); }
    rdc(NULL, dc);
    return ok;
}

HANDLE KEXAPI kex_AddFontMemResourceEx(PVOID data, DWORD size, PVOID reserved, DWORD *count)
{
    T_ADDFR add = (T_ADDFR)(void *)kex_sysproc("GDI32.DLL", "AddFontResourceA");
    T_REMFR rem = (T_REMFR)(void *)kex_sysproc("GDI32.DLL", "RemoveFontResourceA");
    KFONT *f; HANDLE h; DWORD w = 0, tag; int n, i, slot = -1; char num[9];
    if (!data || !size || !count || reserved || !add) { SetLastError(ERROR_INVALID_PARAMETER); return NULL; }
    *count = 0;
    if (IsBadReadPtr(data, size) || size < 12) { SetLastError(ERROR_INVALID_PARAMETER); return NULL; }
    tag = *(DWORD *)data;
    if (tag == 0x4F54544FUL /* 'OTTO' = CFF outlines */) {
        kex_trace("font: CFF font not supported by Windows 98", size, 0, 0, 0);
        SetLastError(ERROR_NOT_SUPPORTED); return NULL;
    }
    if (!(f = (KFONT *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*f)))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    n = (int)GetTempPathA(MAX_PATH - 32, f->path);
    if (n <= 0 || n >= MAX_PATH - 32) { lstrcpyA(f->path, "C:\\"); n = 3; }
    if (f->path[n - 1] != '\\') { f->path[n++] = '\\'; f->path[n] = 0; }
    hex8(num, (GetCurrentProcessId() << 12) ^ (DWORD)InterlockedIncrement(&g_font_seq) ^ GetTickCount());
    lstrcatA(f->path, "KXF"); lstrcatA(f->path, num + 3); lstrcatA(f->path, ".TTF");
    h = CreateFileA(f->path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { HeapFree(GetProcessHeap(), 0, f); return NULL; }
    {   /* build 163: a private copy, with the code-page bits Windows 98 needs (fix_codepages) */
        BYTE *cp = (BYTE *)HeapAlloc(GetProcessHeap(), 0, size); BOOL wok;
        if (cp) { memcpy(cp, data, size); if (fix_codepages(cp, size)) kex_trace("font: Latin-1 code page added (OS/2 declared none)", size, 0, 0, 0); }
        wok = WriteFile(h, cp ? cp : data, size, &w, NULL) && w == size;
        if (cp) HeapFree(GetProcessHeap(), 0, cp);
        if (!wok) { CloseHandle(h); DeleteFileA(f->path); HeapFree(GetProcessHeap(), 0, f); return NULL; }
    }
    CloseHandle(h);
    n = add(f->path);
    kex_trace("font: AddFontResource n size", (DWORD)n, size, tag, 0);
    if (n <= 0) { DeleteFileA(f->path); HeapFree(GetProcessHeap(), 0, f); SetLastError(ERROR_INVALID_DATA); return NULL; }
    {   char face[64]; face_of((const BYTE *)data, size, face, sizeof face);
        if (face[0] && !face_selectable(face)) {               /* build 163: registered but not found by name - fail honestly */
            void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
            if (rem) rem(f->path);
            DeleteFileA(f->path); HeapFree(GetProcessHeap(), 0, f);
            {   static LONG nn; if (InterlockedIncrement(&nn) <= 20) kex_crashnote("web font registered but not selectable by its name - reported as failed (size, -, -, -)", size, 0, 0, 0); }
            SetLastError(ERROR_INVALID_DATA); return NULL;
        }
        if (face[0]) wf_record(f->path, face); }               /* build 162 */
    lock();
    for (i = 0; i < FONT_MAX; i++) if (!g_fonts[i]) { g_fonts[i] = f; slot = i; break; }
    unlock();
    if (slot < 0) { if (rem) rem(f->path); DeleteFileA(f->path); HeapFree(GetProcessHeap(), 0, f); SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    f->magic = FONT_MAGIC;
    *count = (DWORD)n;
    return (HANDLE)f;
}

static void drop(KFONT *f)
{
    T_REMFR rem = (T_REMFR)(void *)kex_sysproc("GDI32.DLL", "RemoveFontResourceA");
    if (rem) rem(f->path);
    DeleteFileA(f->path);
    wf_forget(f->path);                                       /* build 162 */
    f->magic = 0;
    HeapFree(GetProcessHeap(), 0, f);
}

BOOL KEXAPI kex_RemoveFontMemResourceEx(HANDLE h)
{
    int i; KFONT *f = NULL;
    if (!h) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    lock();
    for (i = 0; i < FONT_MAX; i++) if (g_fonts[i] == (KFONT *)h) { f = g_fonts[i]; g_fonts[i] = NULL; break; }
    unlock();
    if (!f || f->magic != FONT_MAGIC) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    drop(f);
    return TRUE;
}

/* kexnt DLL_PROCESS_DETACH: fonts the program did not remove itself */
void kex_font_detach(void)
{
    int i;
    for (i = 0; i < FONT_MAX; i++) if (g_fonts[i]) { KFONT *f = g_fonts[i]; g_fonts[i] = NULL; if (f->magic == FONT_MAGIC) drop(f); }
}
