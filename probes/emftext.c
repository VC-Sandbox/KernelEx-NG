/* emftext.c - probe: ExtTextOutW recorded into an enhanced metafile (Publisher 2010's PDF export died in the 16-bit GDI there).
 * EMFTEXT.EXE ref face x dx|nodx ansi|unicode|glyphs(A)|Glyphs(W)|textout|extent|Empty|DrawText|Tabbed|Poly|x (Cyrillic)|y (Cyrillic, western font)|z (Wingdings) [count [opts [align]]]: ref = screen | printer | mem. One case for each run: a crash in GDI.EXE leaves the
 * session damaged. Prints the records of the metafile. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int CALLBACK rec(HDC d, HANDLETABLE *t, const ENHMETARECORD *r, int n, LPARAM l)
{
    if (r->iType == EMR_EXTTEXTOUTW || r->iType == EMR_EXTTEXTOUTA) {
        const EMREXTTEXTOUTW *e = (const EMREXTTEXTOUTW *)r; const INT *dx = (const INT *)((const char *)r + e->emrtext.offDx); DWORD i, k = e->emrtext.nChars;
        printf("  record %lu size %lu mode %lu at %ld,%ld chars %lu options %lx dx %lu:", r->iType, r->nSize, e->iGraphicsMode, e->emrtext.ptlReference.x, e->emrtext.ptlReference.y, k, e->emrtext.fOptions, e->emrtext.offDx);
        for (i = 0; i < k && i < 12 && e->emrtext.offDx; i++) printf(" %d", dx[i]);
        printf("  text"); for (i = 0; i < k && i < 12; i++) printf(" %04x", ((const WCHAR *)((const char *)r + e->emrtext.offString))[i]); puts("");
    } else if (r->iType != EMR_HEADER && r->iType != EMR_EOF) printf("  record %lu size %lu\n", r->iType, r->nSize);
    (void)d; (void)t; (void)n; (void)l; return 1;
}
int main(int c, char **v)
{
    static const WCHAR w[] = L"KernelEx Publisher test b: the quick brown fox changed again and again"; char a[128], dev[128] = "", *p; INT dx[128]; int i, n, x, r; WCHAR gi[128]; RECT q = { 5, 5, 3000, 900 }; HDC ref = NULL, d; HFONT f; LOGFONTA lf; HENHMETAFILE e; UINT o;
    if (c < 6) return 1;
    setvbuf(stdout, 0, _IONBF, 0); n = c > 6 ? atoi(v[6]) : 37; o = c > 7 ? strtoul(v[7], 0, 16) : 0; x = atoi(v[3]);
    if (v[1][0] == 'p') { GetProfileStringA("windows", "device", "", dev, sizeof dev); if ((p = strchr(dev, ','))) *p = 0; ref = CreateDCA(NULL, dev, NULL, NULL); printf("printer [%s] %p\n", dev, (void *)ref); }
    if (v[1][0] == 'm') ref = CreateCompatibleDC(NULL);
    d = CreateEnhMetaFileA(ref, NULL, NULL, NULL); printf("metafile dc %p\n", (void *)d); if (!d) return 1;
    ZeroMemory(&lf, sizeof lf); lf.lfHeight = -167; lf.lfWeight = 400; lstrcpyA(lf.lfFaceName, v[2]); for (p = lf.lfFaceName; *p; p++) if (*p == '_') *p = ' '; f = CreateFontIndirectA(&lf); SelectObject(d, f);
    if (c > 8) SetTextAlign(d, strtoul(v[8], 0, 16));
    for (i = 0; i < n; i++) { dx[i] = 50 + i; gi[i] = (WCHAR)(36 + i % 50); } WideCharToMultiByte(CP_ACP, 0, w, -1, a, 128, 0, 0);
    if (v[5][0] >= 'x') { GetObjectA(f, sizeof lf, &lf); lf.lfCharSet = v[5][0] == 'x' ? RUSSIAN_CHARSET : v[5][0] == 'y' ? ANSI_CHARSET : SYMBOL_CHARSET; if (v[5][0] == 'z') lstrcpyA(lf.lfFaceName, "Wingdings"); SelectObject(d, CreateFontIndirectA(&lf)); }
    puts("drawing");
    switch (v[5][0]) {
    case 'u': r = ExtTextOutW(d, x, x, o, NULL, w, n, v[4][0] == 'd' ? dx : NULL); break;
    case 'g': r = ExtTextOutA(d, x, x, o | 0x10, NULL, (LPCSTR)gi, n, v[4][0] == 'd' ? dx : NULL); break;      /* glyph indices */
    case 'G': r = ExtTextOutW(d, x, x, o | 0x10, o & 6 ? &q : NULL, gi, n, v[4][0] == 'd' ? dx : NULL); break;
    case 'x': case 'y': { static const WCHAR ru[] = { 0x41f, 0x440, 0x438, 0x432, 0x435, 0x442, 0x20ac, 'A' }; r = ExtTextOutW(d, x, x, o, NULL, ru, 8, NULL); break; }   /* Cyrillic */
    case 'z': { static const WCHAR sy[] = { 0xf0fc, 0xf0a7 }; r = ExtTextOutW(d, x, x, o, NULL, sy, 2, NULL); break; }
    case 'D': SetRect(&q, x, x, x + 3000, x + 500); r = DrawTextW(d, w, n, &q, DT_LEFT); break;
    case 'T': r = TabbedTextOutW(d, x, x, w, n, 0, NULL, 0); break;
    case 'P': { POLYTEXTW pt = { x, x, n, w, 0, { 0, 0, 0, 0 }, dx }; r = PolyTextOutW(d, &pt, 1); break; }
    case 't': r = TextOutW(d, x, x, w, n); break;
    case 'e': { SIZE z = { 0, 0 }; r = GetTextExtentPoint32W(d, w, n, &z); printf("extent %ld x %ld\n", z.cx, z.cy); break; }
    case 'E': r = ExtTextOutW(d, x, x, ETO_OPAQUE, &q, L"", 0, NULL); break;                                  /* a rectangle only */
    default: r = ExtTextOutA(d, x, x, o, NULL, a, n, v[4][0] == 'd' ? dx : NULL);
    }
    printf("drawn %d error %lu\n", r, GetLastError()); e = CloseEnhMetaFile(d); EnumEnhMetaFile(NULL, e, (ENHMFENUMPROC)rec, NULL, NULL); DeleteEnhMetaFile(e);
    puts("done"); return 0;
}
