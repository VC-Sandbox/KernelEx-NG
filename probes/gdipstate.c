/* gdipstate.c - KernelEx-NG probe: GDI state between two GetDC sections of a metafile, and the SaveDC levels of the DC it is drawn into.
 *   GDIPSTATE.EXE gdiplus.dll [log]
 * A metafile is recorded with two GetDC sections: the first selects a big font, red text and a red brush, the second writes text and
 * fills without selecting anything. Played back, the second section must be red and in the big font, as with Microsoft's GDI+.
 * The DC has one SaveDC level with a green text colour in it before the drawing; both must still be there afterwards.
 * build: i686-w64-mingw32-gcc -O1 -w -s -o GDIPSTATE.EXE gdipstate.c -lgdi32 */
#include <windows.h>
#include <stdio.h>
typedef struct { UINT32 ver; void *cb; BOOL a, b; } GSI; typedef struct { float x, y, w, h; } RF;
static HMODULE g;
#define G(n) ((int (WINAPI *)())GetProcAddress(g,#n))
int main(int c, char **v)
{
    GSI si = {1}; ULONG_PTR tok; FILE *o = fopen(c > 2 ? v[2] : "C:\\GFIX.TXT", "w"); int type; RF fr = {0, 0, 300, 200};
    BITMAPINFO bi = {{40, 300, -200, 1, 32}}; DWORD *px; HDC scr = GetDC(0), dc = CreateCompatibleDC(scr);
    HBITMAP bm = CreateDIBSection(dc, &bi, 0, (void **)&px, 0, 0); SelectObject(dc, bm);
    if (!(g = LoadLibraryA(v[1]))) return 1;
    G(GdiplusStartup)(&tok, &si, 0);
    for (type = 3; type <= 5; type++) {      /* EMF only, EMF+ only, EMF+ with EMF */
        void *mf = 0, *gr = 0; HDC h = 0; HFONT f, of; HBRUSH b; int e, i, red = 0, top = 200, bottom = -1, level, was; DWORD col;
        e = G(GdipRecordMetafile)(scr, type, &fr, 2, 0, &mf); fprintf(o, "type %d: record %d", type, e); if (e) { fprintf(o, "\n"); continue; }
        G(GdipGetImageGraphicsContext)(mf, &gr);
        G(GdipGetDC)(gr, &h); f = CreateFontA(-48, 0, 0, 0, 700, 0, 0, 0, 0, 0, 0, 0, 0, "Arial"); of = SelectObject(h, f); b = CreateSolidBrush(255);
        SelectObject(h, b); SetTextColor(h, 255); SetBkMode(h, TRANSPARENT); G(GdipReleaseDC)(gr, h);
        G(GdipGetDC)(gr, &h); TextOutA(h, 10, 10, "HHH", 3); PatBlt(h, 10, 120, 50, 50, PATCOPY); G(GdipReleaseDC)(gr, h);
        G(GdipDeleteGraphics)(gr); DeleteObject(b);
        memset(px, 255, 300 * 200 * 4); SetTextColor(dc, 0x00ff00); was = SaveDC(dc); SetTextColor(dc, 0xff0000);
        G(GdipCreateFromHDC)(dc, &gr); e = G(GdipDrawImageRectI)(gr, mf, 0, 0, 300, 200); G(GdipDeleteGraphics)(gr); GdiFlush();
        for (i = 0; i < 300 * 200; i++) if ((px[i] & 0xffffff) == 0xff0000) { red++; if (i / 300 < 110) { if (i / 300 < top) top = i / 300; bottom = i / 300; } }
        col = GetTextColor(dc); level = SaveDC(dc); RestoreDC(dc, -1); i = RestoreDC(dc, was);
        fprintf(o, " draw %d: red %d, text height %d; the DC: colour %06lx (ff0000), level %d (%d), restore %d colour %06lx (00ff00)\n",
                e, red, bottom - top + 1, col, level - 1, was, i, GetTextColor(dc));
        G(GdipDisposeImage)(mf);
    }
    fclose(o); return 0;
}
