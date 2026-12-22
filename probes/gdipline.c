/* gdipline.c - GDIPLINE <gdiplus.dll path> <out>: which pixels GDI+ sets for thin (one pixel) non-antialiased lines at
 * fractional positions, for each PixelOffsetMode. Run it on Microsoft's GDI+ and on KernelEx-NG's and compare the two
 * files. PowerPoint 2010 draws selection frames this way with PixelOffsetModeHalf and invalidates exactly the pixels
 * Microsoft's GDI+ sets. */
#include <windows.h>
#include <stdio.h>
typedef struct { UINT32 ver; void *cb; BOOL noThread, noCodecs; } GSI;
typedef int (WINAPI *F)();
static HMODULE g; static FARPROC P(const char *n) { return GetProcAddress(g, n); }
static FILE *o; static void *bmp, *gr;
#define SZ 40
static DWORD px[SZ][SZ];
static HDC mdc;   /* != 0: draw into this memory DC instead of the GDI+ bitmap */
static void grab(void)
{
    int x, y;
    if (mdc) { GdiFlush(); for (y = 0; y < SZ; y++) for (x = 0; x < SZ; x++) px[y][x] = GetPixel(mdc, x, y); return; }
    for (y = 0; y < SZ; y++) for (x = 0; x < SZ; x++) { px[y][x] = 0; ((int (WINAPI *)(void *, int, int, DWORD *))P("GdipBitmapGetPixel"))(bmp, x, y, &px[y][x]); }
}
static int set(int x, int y) { return (px[y][x] & 0xFFFFFF) != 0xFFFFFF; }
static void bbox(const char *what)
{
    int x, y, l = 99, t = 99, r = -1, b = -1, n = 0; unsigned h = 0;
    grab();
    for (y = 0; y < SZ; y++) for (x = 0; x < SZ; x++) if (set(x, y)) { n++; h = h * 31 + y * SZ + x; if (x < l) l = x; if (x > r) r = x; if (y < t) t = y; if (y > b) b = y; }
    fprintf(o, "%-46s l %2d t %2d r %2d b %2d n %3d h %08x\n", what, l, t, r, b, n, h); fflush(o);
}

static void clear(void) { if (mdc) { PatBlt(mdc, 0, 0, SZ, SZ, WHITENESS); return; } ((int (WINAPI *)(void *, DWORD))P("GdipGraphicsClear"))(gr, 0xFFFFFFFF); }
static void rows(const char *what)
{
    int x, y; grab(); fprintf(o, "%s\n", what);
    for (y = 0; y < SZ; y++) { int any = 0; for (x = 0; x < SZ; x++) any |= set(x, y); if (any) { fprintf(o, "  %2d ", y); for (x = 0; x < SZ; x++) fputc(set(x, y) ? '#' : '.', o); fputc('\n', o); } }
}
int main(int argc, char **argv)
{
    static const float w[] = { 1.0f, 0.0f, 0.75f }; static const int off[] = { 0, 1, 2, 3, 4 };
    GSI si = { 1, NULL, FALSE, FALSE }; ULONG_PTR tok = 0; void *pen, *path; int i, m, k, d, st; char t[120]; char fn[MAX_PATH] = "";
    if (argc < 3) return 2;
    o = fopen(argv[2], "w"); g = LoadLibraryA(argv[1]); if (!o || !g) { if (o) fprintf(o, "no dll %lu\n", GetLastError()); return 1; }
    GetModuleFileNameA(g, fn, MAX_PATH); fprintf(o, "%s\n", fn);
    st = ((int (WINAPI *)(ULONG_PTR *, GSI *, void *))P("GdiplusStartup"))(&tok, &si, NULL);
    ((int (WINAPI *)(int, int, int, int, void *, void **))P("GdipCreateBitmapFromScan0"))(SZ, SZ, 0, 0x26200A, NULL, &bmp);
    st |= ((int (WINAPI *)(void *, void **))P("GdipGetImageGraphicsContext"))(bmp, &gr); fprintf(o, "start %d\n", st); if (st) return 1;
    ((int (WINAPI *)(void *, int))P("GdipSetPageUnit"))(gr, 2);
    ((int (WINAPI *)(void *, int))P("GdipSetSmoothingMode"))(gr, 3);
    for (k = 0; k < 3; k++) {
        ((int (WINAPI *)(DWORD, float, int, void **))P("GdipCreatePen1"))(0xFF000000, w[k], 2, &pen);
        for (m = 0; m < 5; m++) {
            ((int (WINAPI *)(void *, int))P("GdipSetPixelOffsetMode"))(gr, off[m]);
            for (i = 0; i <= 16; i++) {
                float a = 5 + i / 16.0f, b = 30 + i / 16.0f;
                ((int (WINAPI *)(int, void **))P("GdipCreatePath"))(0, &path);
                ((int (WINAPI *)(void *, float, float, float, float))P("GdipAddPathRectangle"))(path, a, a, b - a, b - a);
                clear(); ((int (WINAPI *)(void *, void *, void *))P("GdipDrawPath"))(gr, pen, path);
                sprintf(t, "pen %.2f offset %d rect %.4f..%.4f", w[k], off[m], a, b); bbox(t);
                ((int (WINAPI *)(void *))P("GdipDeletePath"))(path);
            }
        }
        ((int (WINAPI *)(void *))P("GdipDeletePen"))(pen);
    }
    ((int (WINAPI *)(DWORD, float, int, void **))P("GdipCreatePen1"))(0xFF000000, 1.0f, 2, &pen);
    for (m = 3; m < 5; m++) for (d = 0; d < 5; d++) {      /* dashes, a slanted line, partly outside */
        ((int (WINAPI *)(void *, int))P("GdipSetPixelOffsetMode"))(gr, m); ((int (WINAPI *)(void *, int))P("GdipSetPenDashStyle"))(pen, d);
        clear(); ((int (WINAPI *)(void *, void *, float, float, float, float))P("GdipDrawLine"))(gr, pen, 2.6f, 3.6f, 35.6f, 3.6f);
        ((int (WINAPI *)(void *, void *, float, float, float, float))P("GdipDrawLine"))(gr, pen, 35.4f, 6.4f, 2.4f, 6.4f);
        ((int (WINAPI *)(void *, void *, float, float, float, float))P("GdipDrawLine"))(gr, pen, 2.7f, 8.2f, 33.1f, 19.9f);
        ((int (WINAPI *)(void *, void *, float, float, float, float))P("GdipDrawLine"))(gr, pen, 20.6f, 36.0f, 20.6f, 45.0f);
        sprintf(t, "offset %d dash %d", m, d); rows(t);
    }
    {   void *br; ((int (WINAPI *)(DWORD, void **))P("GdipCreateSolidFill"))(0xFF000000, &br);   /* fills, for the same question */
        for (m = 3; m < 5; m++) for (i = 0; i <= 8; i++) {
            float a = 5 + i / 8.0f; ((int (WINAPI *)(void *, int))P("GdipSetPixelOffsetMode"))(gr, m); clear();
            ((int (WINAPI *)(void *, void *, float, float, float, float))P("GdipFillRectangle"))(gr, br, a, a, 20, 20); sprintf(t, "fill offset %d rect %.3f..%.3f", m, a, a + 20); bbox(t);
        }
        ((int (WINAPI *)(void *, int))P("GdipSetPenDashStyle"))(pen, 0);
        ((int (WINAPI *)(void *, int))P("GdipSetSmoothingMode"))(gr, 4);
        for (m = 3; m < 5; m++) for (i = 0; i <= 4; i++) {
            float a = 5 + i / 4.0f; ((int (WINAPI *)(void *, int))P("GdipSetPixelOffsetMode"))(gr, m); clear();
            ((int (WINAPI *)(void *, void *, float, float, float, float))P("GdipDrawRectangle"))(gr, pen, a, a, 20, 20); sprintf(t, "AA rectangle offset %d %.3f..%.3f", m, a, a + 20); bbox(t);
        }
    }
    /* the same rectangle in a memory DC (24 and 32 bits), pens 1, 2 and 3 pixels wide */
    for (d = 24; d <= 32; d += 8) {
        BITMAPINFO bi; void *bits; HBITMAP h; memset(&bi, 0, sizeof(bi)); bi.bmiHeader.biSize = 40; bi.bmiHeader.biWidth = bi.bmiHeader.biHeight = SZ;
        bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = d; mdc = CreateCompatibleDC(NULL); h = CreateDIBSection(mdc, &bi, 0, &bits, NULL, 0); SelectObject(mdc, h);
        st = ((int (WINAPI *)(HDC, void **))P("GdipCreateFromHDC"))(mdc, &gr); ((int (WINAPI *)(void *, int))P("GdipSetPageUnit"))(gr, 2);
        ((int (WINAPI *)(void *, int))P("GdipSetSmoothingMode"))(gr, 3);
        for (k = 1; k <= 3; k++) for (m = 3; m < 5; m++) for (i = 0; i <= 8; i++) {
            float a = 5 + i / 8.0f; ((int (WINAPI *)(DWORD, float, int, void **))P("GdipCreatePen1"))(0xFF000000, (float)k, 2, &pen);
            ((int (WINAPI *)(void *, int))P("GdipSetPixelOffsetMode"))(gr, m); clear();
            ((int (WINAPI *)(void *, void *, float, float, float, float))P("GdipDrawRectangle"))(gr, pen, a, a, 25, 25);
            sprintf(t, "dc%d pen %d offset %d rect %.3f..%.3f", d, k, m, a, a + 25); bbox(t); ((int (WINAPI *)(void *))P("GdipDeletePen"))(pen);
        }
        ((int (WINAPI *)(void *))P("GdipDeleteGraphics"))(gr); DeleteDC(mdc); DeleteObject(h);
    }
    fclose(o); return 0;
}
