/* gdipwine.c - GDIPWINE <out>: KernelEx-NG's gdiplus.dll (Wine's GDI+, build 189) on Windows 98: every GDI+ function
 * Office 2007 setup (OSETUP.DLL) imports is there; drawing into a bitmap (fill, line, ellipse, text), a PNG from a stream
 * without WIC, HBITMAP export. Also works against Microsoft's GDI+ (the same results are expected). */
#include <windows.h>
#include <stdio.h>
static FILE *o; static int bad;
#define CHK(c, ...) do { int ok_ = (c); fprintf(o, "%s ", ok_ ? "ok " : "BAD"); fprintf(o, __VA_ARGS__); fprintf(o, "\n"); fflush(o); bad += !ok_; } while (0)
typedef struct { UINT32 ver; void *cb; BOOL noThread, noCodecs; } GSI;
typedef int (WINAPI *F)();
static HMODULE g; static FARPROC P(const char *n) { return GetProcAddress(g, n); }
/* 2x2 PNG: red, green / blue, white (RGB, 8 bit) */
static const BYTE png[] = { 0x89,0x50,0x4E,0x47,0x0D,0x0A,0x1A,0x0A,0x00,0x00,0x00,0x0D,0x49,0x48,0x44,0x52,0x00,0x00,0x00,0x02,0x00,0x00,0x00,0x02,0x08,0x02,0x00,0x00,0x00,0xFD,0xD4,0x9A,0x73,0x00,0x00,0x00,0x12,0x49,0x44,0x41,0x54,0x78,0x9C,0x63,0xF8,0xCF,0xC0,0xC0,0x00,0xC2,0x0C,0xFF,0x81,0x00,0x00,0x1F,0xEE,0x05,0xFB,0x0B,0xD9,0x68,0x8B,0x00,0x00,0x00,0x00,0x49,0x45,0x4E,0x44,0xAE,0x42,0x60,0x82 };
int main(int argc, char **argv)
{
    static const char *office[] = { "GdipCreateBitmapFromStream", "GdipCreateBitmapFromFileICM", "GdipCreateBitmapFromFile", "GdipGetImagePixelFormat", "GdipGetImageHeight", "GdipGetImageWidth", "GdipDisposeImage", "GdipDeleteGraphics", "GdipFree", "GdipAlloc", "GdiplusShutdown", "GdipDrawImageRectRect", "GdipDrawImagePointRectI", "GdipFillRectangle", "GdipDeleteRegion", "GdipSetClipRect", "GdipSetClipRegion", "GdipGetClip", "GdipIsClipEmpty", "GdipCreateRegion", "GdipSetPixelOffsetMode", "GdipCreateFromHDC", "GdipDeleteMatrix", "GdipTranslateRegionI", "GdipCreateBitmapFromStreamICM", "GdipCreateBitmapFromScan0", "GdipCreateMatrix", "GdipGetDC", "GdipReleaseDC", "GdipSetCompositingMode", "GdipCreateBitmapFromHBITMAP", "GdipBitmapLockBits", "GdipBitmapUnlockBits", "GdipGetImageGraphicsContext", "GdipGetCompositingMode", "GdipSetCompositingQuality", "GdipGetCompositingQuality", "GdipDrawImageRectRectI", "GdipCloneImage", "GdipImageRotateFlip", "GdipSetTextRenderingHint", "GdipGetTextRenderingHint", "GdipSetTextContrast", "GdipGetTextContrast", "GdipGetInterpolationMode", "GdipSetInterpolationMode", "GdipGetSmoothingMode", "GdipSetWorldTransform", "GdipGetWorldTransform", "GdipCreateMatrix2", "GdipResetWorldTransform", "GdipSaveGraphics", "GdipRestoreGraphics", "GdipBitmapGetPixel", "GdipCloneBitmapAreaI", "GdipCreateImageAttributes", "GdipDisposeImageAttributes", "GdipSetSmoothingMode", "GdipGetPixelOffsetMode", "GdipDeletePen", "GdipSetImageAttributesColorKeys",  NULL };
    GSI si = { 1, NULL, FALSE, FALSE }; ULONG_PTR tok = 0; void *bmp = NULL, *gr = NULL, *br = NULL, *pen = NULL, *img = NULL;
    int i, miss = 0, st; DWORD px = 0; UINT w = 0, h = 0; char path[MAX_PATH];
    o = argc > 1 ? fopen(argv[1], "w") : stdout;
    g = LoadLibraryA("gdiplus.dll");
    GetModuleFileNameA(g, path, MAX_PATH);
    CHK(g != NULL, "gdiplus.dll loaded: %s", g ? path : "-");
    if (!g) return 1;
    for (i = 0; office[i]; i++) if (!P(office[i])) { fprintf(o, "    missing: %s\n", office[i]); miss++; }
    CHK(!miss, "all %d GDI+ functions OSETUP.DLL imports are exported (%d missing)", i, miss);
    st = ((int (WINAPI *)(ULONG_PTR *, GSI *, void *))P("GdiplusStartup"))(&tok, &si, NULL);
    CHK(st == 0, "GdiplusStartup = %d", st);
    st = ((int (WINAPI *)(int, int, int, int, void *, void **))P("GdipCreateBitmapFromScan0"))(64, 64, 0, 0x26200A /*32bppARGB*/, NULL, &bmp);
    CHK(st == 0 && bmp, "GdipCreateBitmapFromScan0 64x64 = %d", st);
    st = ((int (WINAPI *)(void *, void **))P("GdipGetImageGraphicsContext"))(bmp, &gr);
    CHK(st == 0 && gr, "GdipGetImageGraphicsContext = %d", st);
    ((int (WINAPI *)(void *, DWORD))P("GdipGraphicsClear"))(gr, 0xFFFFFFFF);
    ((int (WINAPI *)(DWORD, void **))P("GdipCreateSolidFill"))(0xFFFF0000, &br);
    st = ((int (WINAPI *)(void *, void *, float, float, float, float))P("GdipFillRectangle"))(gr, br, 0, 0, 16, 16);
    CHK(st == 0, "GdipFillRectangle = %d", st);
    ((int (WINAPI *)(DWORD, float, int, void **))P("GdipCreatePen1"))(0xFF0000FF, 2.0f, 2 /*UnitPixel*/, &pen);
    st = ((int (WINAPI *)(void *, void *, float, float, float, float))P("GdipDrawLine"))(gr, pen, 0, 40, 63, 40);
    CHK(st == 0, "GdipDrawLine = %d", st);
    st = ((int (WINAPI *)(void *, void *, float, float, float, float))P("GdipFillEllipse"))(gr, br, 32, 0, 30, 30);
    CHK(st == 0, "GdipFillEllipse = %d", st);
    {   void *fam = NULL, *font = NULL, *tbr = NULL; float rc[4] = { 0, 44, 64, 20 };
        int s1 = ((int (WINAPI *)(const WCHAR *, void *, void **))P("GdipCreateFontFamilyFromName"))(L"Arial", NULL, &fam);
        int s2 = fam ? ((int (WINAPI *)(void *, float, int, int, void **))P("GdipCreateFont"))(fam, 12.0f, 0, 2, &font) : -1;
        ((int (WINAPI *)(DWORD, void **))P("GdipCreateSolidFill"))(0xFF000000, &tbr);
        st = font ? ((int (WINAPI *)(void *, const WCHAR *, int, void *, const float *, void *, void *))P("GdipDrawString"))(gr, L"Ab", -1, font, rc, NULL, tbr) : -1;
        CHK(s1 == 0 && s2 == 0 && st == 0, "text: family %d, font %d, GdipDrawString %d", s1, s2, st);
    }
    ((int (WINAPI *)(void *))P("GdipDeleteGraphics"))(gr);
    ((int (WINAPI *)(void *, int, int, DWORD *))P("GdipBitmapGetPixel"))(bmp, 8, 8, &px);
    CHK(px == 0xFFFF0000, "pixel (8,8) after the red fill = %08lx", px);
    ((int (WINAPI *)(void *, int, int, DWORD *))P("GdipBitmapGetPixel"))(bmp, 30, 40, &px);
    CHK((px & 0xFFFFFF) == 0x0000FF, "pixel (30,40) on the blue line = %08lx", px);
    ((int (WINAPI *)(void *, int, int, DWORD *))P("GdipBitmapGetPixel"))(bmp, 47, 15, &px);
    CHK(px == 0xFFFF0000, "pixel (47,15) in the ellipse = %08lx", px);
    {   int dark = 0, x, y;
        for (y = 44; y < 62; y++) for (x = 0; x < 30; x++) { ((int (WINAPI *)(void *, int, int, DWORD *))P("GdipBitmapGetPixel"))(bmp, x, y, &px); if ((px & 0xFF) < 0x80) dark++; }
        CHK(dark > 10, "text drew %d dark pixels", dark);
    }
    {   HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sizeof(png)); IStream *s = NULL; HRESULT (WINAPI *csohg)(HGLOBAL, BOOL, IStream **);
        memcpy(GlobalLock(hg), png, sizeof(png)); GlobalUnlock(hg);
        csohg = (void *)GetProcAddress(LoadLibraryA("ole32.dll"), "CreateStreamOnHGlobal");
        csohg(hg, TRUE, &s);
        st = ((int (WINAPI *)(IStream *, void **))P("GdipCreateBitmapFromStream"))(s, &img);
        if (img) { ((int (WINAPI *)(void *, UINT *))P("GdipGetImageWidth"))(img, &w); ((int (WINAPI *)(void *, UINT *))P("GdipGetImageHeight"))(img, &h); }
        CHK(st == 0 && w == 2 && h == 2, "PNG from a stream = %d, %ux%u", st, w, h);
        if (img) {
            DWORD a = 0, b = 0, c = 0, d = 0; HBITMAP hb = NULL;
            ((int (WINAPI *)(void *, int, int, DWORD *))P("GdipBitmapGetPixel"))(img, 0, 0, &a); ((int (WINAPI *)(void *, int, int, DWORD *))P("GdipBitmapGetPixel"))(img, 1, 0, &b);
            ((int (WINAPI *)(void *, int, int, DWORD *))P("GdipBitmapGetPixel"))(img, 0, 1, &c); ((int (WINAPI *)(void *, int, int, DWORD *))P("GdipBitmapGetPixel"))(img, 1, 1, &d);
            CHK(a == 0xFFFF0000 && b == 0xFF00FF00 && c == 0xFF0000FF && d == 0xFFFFFFFF, "PNG pixels %08lx %08lx %08lx %08lx", a, b, c, d);
            st = ((int (WINAPI *)(void *, HBITMAP *, DWORD))P("GdipCreateHBITMAPFromBitmap"))(img, &hb, 0);
            CHK(st == 0 && hb, "GdipCreateHBITMAPFromBitmap = %d", st);
            if (hb) DeleteObject(hb);
            ((int (WINAPI *)(void *))P("GdipDisposeImage"))(img);
        }
        if (s) s->lpVtbl->Release(s);
    }
    ((int (WINAPI *)(void *))P("GdipDisposeImage"))(bmp);
    ((void (WINAPI *)(ULONG_PTR))P("GdiplusShutdown"))(tok);
    fprintf(o, "RESULT %s (%d bad)\n", bad ? "FAIL" : "PASS", bad);
    return bad;
}
