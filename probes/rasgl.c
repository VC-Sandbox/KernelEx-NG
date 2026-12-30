/* rasgl.c - RASGL <log> <n>: ExtTextOutW with ETO_GLYPH_INDEX on Windows 98 while a raster (n 0-3) or TrueType (4) font is selected, glyph numbers rising; the log says
 * how far it came. Beyond a font's characters GDI.EXE reads past its width table and faults: a box, and Windows takes no input. */
#include <windows.h>
#include <stdio.h>
#include <io.h>
int main(int c, char **v)
{
    static const char *const F[] = { "System", "MS Sans Serif", "Terminal", "Courier", "Arial" }; static const WORD G[] = { 3, 36, 0x80, 0xF0, 0x102, 0x400, 0x1000, 0x316e, 0x7000, 0xFFFF }; int n = atoi(v[2]), i, dx[2] = { 14, 14 }, k; FILE *f = fopen(v[1], "a"); HDC s = GetDC(0), d = CreateCompatibleDC(s); HBITMAP b = CreateCompatibleBitmap(s, 200, 60); int meta = c > 3; HDC keep = d; SelectObject(d, b);
    HFONT h = n ? CreateFontA(n == 4 ? -20 : 0, 0, 0, 0, 400, 0, 0, 0, n == 2 ? OEM_CHARSET : 0, 0, 0, 0, 0, F[n]) : GetStockObject(SYSTEM_FONT); TEXTMETRICA t; if (meta) { HDC ref = 0; if (v[3][0] == 'p') { char dv[99]; GetProfileStringA("windows", "device", "", dv, 99); *strchr(dv, ',') = 0; ref = CreateDCA(0, dv, 0, 0); } d = CreateEnhMetaFileA(ref, 0, 0, 0); fprintf(f, "metafile DC %s\n", v[3]); } SelectObject(d, h); GetTextMetricsA(keep, &t); fprintf(f, "== %s: chars %d-%d default %d pitch %x\n", F[n], t.tmFirstChar, t.tmLastChar, t.tmDefaultChar, t.tmPitchAndFamily);
    for (k = 0; k < 2; k++) for (i = 0; i < 10; i++) { WORD g[2] = { 36, G[i] }; int r, x, y, ink = 0; PatBlt(d, 0, 0, 200, 60, WHITENESS); fprintf(f, "glyphs 24 %04x %s: ", G[i], k ? "with dx" : "no dx"); fflush(f); _commit(_fileno(f)); SetLastError(0); r = ExtTextOutW(d, 2, 2, ETO_GLYPH_INDEX, 0, (WCHAR *)g, 2, k ? dx : 0); GdiFlush(); for (y = 0; y < 60; y++) for (x = 0; x < 200; x++) if (!GetPixel(d, x, y)) ink++; fprintf(f, "%d err %lu ink %d\n", r, GetLastError(), ink); fflush(f); _commit(_fileno(f)); }
    fclose(f); return 0;
}
