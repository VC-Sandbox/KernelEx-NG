/* glyphmet.c - GLYPHMET.EXE [log]: glyph metrics the way cairo's win32 font backend asks for them
 * (GetGlyphIndicesW, then GetGlyphOutlineW with GGO_METRICS | GGO_GLYPH_INDEX and a matrix), next to the plain
 * by-character answer, for Arial / Tahoma / Times New Roman at 16 px and at em size (-2048). GetGlyphIndicesW is
 * imported, so on Windows 98 this runs only through KernelEx. Compare the log with the same program under NT/Wine. */
#include <windows.h>
#include <stdio.h>
static MAT2 mat(double s) { MAT2 m; LONG f = (LONG)(s * 65536.0); memset(&m, 0, sizeof(m)); m.eM11.value = (short)(f >> 16); m.eM11.fract = (WORD)f; m.eM22 = m.eM11; return m; }
int main(int argc, char **argv)
{
    static const char *faces[] = { "Arial", "Tahoma", "Times New Roman" }; static const int hts[] = { -16, -2048 };
    static const WCHAR txt[] = L"AgyW1.";
    FILE *o = fopen(argc > 1 ? argv[1] : "C:\\GLYPHMET.TXT", "w"); HDC dc = CreateCompatibleDC(NULL); int f, h, i, k;
    if (!o) return 1;
    for (f = 0; f < 3; f++) for (h = 0; h < 2; h++) {
        LOGFONTA lf; HFONT fo, old; WORD gi[8]; TEXTMETRICA tm; DWORD r;
        memset(&lf, 0, sizeof(lf)); lf.lfHeight = hts[h]; lstrcpyA(lf.lfFaceName, faces[f]); lf.lfCharSet = DEFAULT_CHARSET;
        fo = CreateFontIndirectA(&lf); old = SelectObject(dc, fo); GetTextMetricsA(dc, &tm);
        r = GetGlyphIndicesW(dc, txt, 6, gi, 0);
        fprintf(o, "%s %d: ascent %ld descent %ld, GetGlyphIndicesW %lu\n", faces[f], hts[h], tm.tmAscent, tm.tmDescent, r);
        for (i = 0; i < 6; i++) {
            fprintf(o, "  '%c' gi %3u", (char)txt[i], gi[i]);
            for (k = 0; k < 3; k++) {
                GLYPHMETRICS gm; MAT2 m = mat(k == 0 ? 1.0 : k == 1 ? 2.0 : 1.0 / 64.0); DWORD q; memset(&gm, 0x55, sizeof(gm));
                q = GetGlyphOutlineW(dc, gi[i], GGO_METRICS | GGO_GLYPH_INDEX, &gm, 0, NULL, &m);
                fprintf(o, " | gi x%-5s r=%ld box %u x %u org %ld,%ld inc %d", k == 0 ? "1" : k == 1 ? "2" : "1/64", (long)q, gm.gmBlackBoxX, gm.gmBlackBoxY, gm.gmptGlyphOrigin.x, gm.gmptGlyphOrigin.y, gm.gmCellIncX);
            }
            { GLYPHMETRICS gm; MAT2 m = mat(1.0); DWORD q; memset(&gm, 0x55, sizeof(gm));
              q = GetGlyphOutlineW(dc, txt[i], GGO_METRICS, &gm, 0, NULL, &m);
              fprintf(o, " | char r=%ld box %u x %u org %ld,%ld inc %d", (long)q, gm.gmBlackBoxX, gm.gmBlackBoxY, gm.gmptGlyphOrigin.x, gm.gmptGlyphOrigin.y, gm.gmCellIncX); }
            fprintf(o, "\n");
        }
        SelectObject(dc, old); DeleteObject(fo);
    }
    fclose(o); return 0;
}
