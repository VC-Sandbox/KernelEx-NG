/* escape.c - does Windows 98 draw glyph-index text rotated with lfEscapement (TrueType), with per-glyph advances?
 * Draws "Arrow>" at 0/900/1800/2700 tenths of a degree into a 32bpp DIB section, TA_BASELINE, writes ESCAPE.BMP. */
#include <windows.h>
#include <stdio.h>
int main(void)
{
    BITMAPINFO bi = {{sizeof(BITMAPINFOHEADER), 320, -240, 1, 32, BI_RGB}}; void *bits; HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0); RECT r = {0, 0, 320, 240}; int e, i;
    static const WCHAR txt[] = L"Arrow>"; WORD gi[6]; INT dx[6]; FILE *o; BITMAPFILEHEADER fh = {0x4D42};
    SelectObject(dc, bm); FillRect(dc, &r, (HBRUSH)GetStockObject(WHITE_BRUSH));
    SetBkMode(dc, TRANSPARENT); SetTextAlign(dc, TA_BASELINE | TA_LEFT);
    for (e = 0; e < 4; e++) {
        HFONT f = CreateFontA(-20, 0, e * 900, e * 900, 400, 0, 0, 0, ANSI_CHARSET, OUT_TT_ONLY_PRECIS, 0, ANTIALIASED_QUALITY, 0, "Arial"), of = SelectObject(dc, f);
        GetGlyphIndicesW(dc, txt, 6, gi, 0);
        for (i = 0; i < 6; i++) dx[i] = 14;
        SetTextColor(dc, RGB(e * 60, 0, 200 - e * 50));
        ExtTextOutW(dc, 160, 120, ETO_GLYPH_INDEX, NULL, (LPCWSTR)gi, 6, dx);
        SelectObject(dc, of); DeleteObject(f);
    }
    GdiFlush();
    fh.bfOffBits = sizeof(fh) + sizeof(BITMAPINFOHEADER); fh.bfSize = fh.bfOffBits + 320 * 240 * 4;
    if ((o = fopen("C:\\ESCAPE.BMP", "wb"))) { fwrite(&fh, sizeof(fh), 1, o); fwrite(&bi.bmiHeader, sizeof(BITMAPINFOHEADER), 1, o); fwrite(bits, 320 * 240 * 4, 1, o); fclose(o); }
    return 0;
}
