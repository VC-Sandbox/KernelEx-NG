/* wmfdraw.c - WMFDRAW <gdiplus.dll> <out.raw> <log> files..: each picture drawn by GDI+ to 400 x 300 pixels; box of the drawing in the log, pixels in <out.raw> */
#include <windows.h>
#include <stdio.h>
int main(int c, char **v)
{
    HMODULE m = LoadLibraryA(v[1]); FILE *o = fopen(v[2], "wb"), *l = fopen(v[3], "a"); struct { UINT32 a; void *b; BOOL c, d; } s = { 1 }; ULONG_PTR t; int i, x, y; HDC d = CreateCompatibleDC(0); BITMAPINFO bi = {{ 40, 440, -340, 1, 32 }}; DWORD *px; SelectObject(d, CreateDIBSection(d, &bi, 0, (void **)&px, 0, 0));
#define G(n, a) int (WINAPI *n) a = (void *)GetProcAddress(m, #n)
    G(GdiplusStartup, (ULONG_PTR *, void *, void *)); G(GdipLoadImageFromFile, (WCHAR *, void **)); G(GdipCreateFromHDC, (HDC, void **)); G(GdipDrawImageRectI, (void *, void *, int, int, int, int)); G(GdipDeleteGraphics, (void *)); G(GdipDisposeImage, (void *)); G(GdipGetImageBounds, (void *, float *, int *)); GdiplusStartup(&t, &s, 0);
    for (i = 4; i < c; i++) { WCHAR w[200]; void *im = 0, *g = 0; float b[4] = { 0 }; int u, r1, r2, x0 = 999, y0 = 999, x1 = -1, y1 = -1, n = 0; MultiByteToWideChar(0, 0, v[i], -1, w, 200); r1 = GdipLoadImageFromFile(w, &im); GdipGetImageBounds(im, b, &u); PatBlt(d, 0, 0, 440, 340, WHITENESS); GdipCreateFromHDC(d, &g); r2 = GdipDrawImageRectI(g, im, 20, 20, 400, 300); GdipDeleteGraphics(g); GdipDisposeImage(im); GdiFlush();
        for (y = 0; y < 340; y++) for (x = 0; x < 440; x++) if ((px[y * 440 + x] & 0xFFFFFF) != 0xFFFFFF) { n++; if (x < x0) x0 = x; if (x > x1) x1 = x; if (y < y0) y0 = y; if (y > y1) y1 = y; } fwrite(px, 4, 440 * 340, o); fprintf(l, "%s %s: %d %d bounds %ld,%ld %ldx%ld; %d pixels %d,%d-%d,%d\n", v[1], v[i], r1, r2, (long)b[0], (long)b[1], (long)b[2], (long)b[3], n, x0, y0, x1, y1); }
    fclose(o); fclose(l); return 0;
}
