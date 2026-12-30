/* oglclr.c DLL: does GDI+ (the given DLL, e.g. Office 2007's OGL.DLL) really fill? Clear / FillRectangle solid / gradient / clear through a
 * clip of several rectangles, on a window's DC, a compatible bitmap and a DIB section; the pixel is read back with GetPixel.
 * i686-w64-mingw32-gcc -O1 -o oglclr.exe oglclr.c -lgdi32 -luser32 */
#include <windows.h>
#include <stdio.h>
typedef int (WINAPI *F1)(); static HMODULE g; static HWND w;
static F1 fn(const char *n) { F1 f = (F1)(void *)GetProcAddress(g, n); if (!f) printf("missing %s\n", n); return f; }
typedef struct { UINT v; void *cb; BOOL a, b; } SI; typedef struct { float x, y, w, h; } RF; typedef struct { float x, y; } PF;
static void run(const char *tn, HDC dc)
{
    int k; for (k = 0; k < 16; k++) {
        void *gr = 0, *br = 0, *rg = 0; int a, b = -1, c = -1, i; COLORREF p, q, r, s; HRGN gdi = 0;
        static const char *nm[] = { "Clear", "Clear, clip rect", "Clear, clip of 3 rects", "FillRectangle", "FillRectangle, clip of 3", "gradient fill", "gradient, clip of 3", "FillRectangle, GDI clip of 3", "Clear, alpha 128", "FillRectangle SourceCopy", "FillRectangle, HRGN clip", "gradient, HRGN clip", "HRGN clip, SourceCopy", "HRGN clip, no smoothing", "HRGN clip, inches", "HRGN clip, all of OneNote" };
        PatBlt(dc, 0, 0, 200, 200, BLACKNESS); GdiFlush();
        if (k == 7) { HRGN t; gdi = CreateRectRgn(10, 10, 60, 60); t = CreateRectRgn(80, 80, 190, 190); CombineRgn(gdi, gdi, t, RGN_OR); SelectClipRgn(dc, gdi); DeleteObject(t); }
        a = fn("GdipCreateFromHDC")(dc, &gr);
        if (k >= 10) { HRGN t; gdi = CreateRectRgn(0, 0, 200, 200); t = CreateRectRgn(20, 20, 80, 80); CombineRgn(gdi, gdi, t, RGN_DIFF); DeleteObject(t); fn("GdipCreateRegionHrgn")(gdi, &rg); b = fn("GdipSetClipRegion")(gr, rg, 0); fn("GdipDeleteRegion")(rg); }
        if (k == 1) b = fn("GdipSetClipRectI")(gr, 10, 10, 180, 180, 0);
        if (k == 2 || k == 4 || k == 6) { fn("GdipSetClipRectI")(gr, 10, 10, 50, 50, 0); fn("GdipSetClipRectI")(gr, 80, 80, 110, 110, 2); b = fn("GdipSetClipRectI")(gr, 70, 10, 20, 20, 2); }
        if (k < 3 || k == 8) c = fn("GdipGraphicsClear")(gr, k == 8 ? 0x80FF0000 : 0xFFE0F0FF);
        else {
            if (k == 5 || k == 6 || k == 11) { PF p1 = { 0, 0 }, p2 = { 200, 200 }; fn("GdipCreateLineBrush")(&p1, &p2, 0xFFE0F0FF, 0xFFC0D0FF, 0, &br); }
            else fn("GdipCreateSolidFill")(0xFFE0F0FF, &br);
            if (k == 9) fn("GdipSetCompositingMode")(gr, 1);
            if (k == 12 || k == 15) fn("GdipSetCompositingMode")(gr, 1);
            if (k == 13 || k == 15) fn("GdipSetSmoothingMode")(gr, 3);
            if (k == 15) fn("GdipSetCompositingQuality")(gr, 1);
            if (k == 14 || k == 15) { void *mx = 0; int (WINAPI *fr)(void *, void *, float, float, float, float) = (void *)fn("GdipFillRectangle"); int (WINAPI *cm)(float, float, float, float, float, float, void **) = (void *)fn("GdipCreateMatrix2");
                fn("GdipSetPageUnit")(gr, 4); cm(0.5f, 0, 0, 0.5f, 0, 0, &mx); fn("GdipSetWorldTransform")(gr, mx); c = fr(gr, br, -0.04f, -0.04f, 4.3f, 4.3f); }
            else c = fn("GdipFillRectangleI")(gr, br, 0, 0, 200, 200);
        }
        i = fn("GdipFlush")(gr, 1); fn("GdipDeleteGraphics")(gr); if (br) fn("GdipDeleteBrush")(br); SelectClipRgn(dc, NULL); if (gdi) DeleteObject(gdi); 
        p = GetPixel(dc, 30, 30); q = GetPixel(dc, 150, 150); r = GetPixel(dc, 195, 5); s = GetPixel(dc, 100, 130);
        printf("%-10s %-30s create %d clip %d draw %d flush %d | 30,30 %06lx  150,150 %06lx  195,5 %06lx  100,130 %06lx\n", tn, nm[k], a, b, c, i, p, q, r, s);
    }
}
int main(int ac, char **av)
{
    ULONG_PTR tok; SI si = { 1, 0, 0, 0 }; HDC dc, m; HBITMAP bm; BITMAPINFO bi; void *bits; MSG ms; int i;
    g = LoadLibraryA(ac > 1 ? av[1] : "gdiplus.dll"); printf("%s %p error %lu\n", ac > 1 ? av[1] : "gdiplus.dll", g, g ? 0 : GetLastError()); if (!g) return 1;
    printf("Windows version %08lx\n", GetVersion()); printf("startup %d\n", fn("GdiplusStartup")(&tok, &si, 0));
    w = CreateWindowExA(WS_EX_TOPMOST, "STATIC", "", WS_POPUP | WS_VISIBLE, 60, 100, 200, 200, 0, 0, 0, 0);
    for (i = 0; i < 20; i++) { while (PeekMessageA(&ms, 0, 0, 0, 1)) DispatchMessageA(&ms); Sleep(10); }
    dc = GetDC(w); printf("%d bits per pixel\n", GetDeviceCaps(dc, BITSPIXEL)); run("window", dc);
    m = CreateCompatibleDC(dc); bm = CreateCompatibleBitmap(dc, 200, 200); SelectObject(m, bm); run("bitmap", m); DeleteDC(m);
    ZeroMemory(&bi, sizeof bi); bi.bmiHeader.biSize = 40; bi.bmiHeader.biWidth = 200; bi.bmiHeader.biHeight = -200; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    m = CreateCompatibleDC(dc); bm = CreateDIBSection(m, &bi, 0, &bits, 0, 0); SelectObject(m, bm); run("dib32", m);
    return 0;
}
