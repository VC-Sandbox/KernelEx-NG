/* gdipbig.c - GDIPBIG <gdiplus.dll> <out.raw> <log>: bitmaps of 24 and 32 bits above and below 8 MB: written with LockBits, drawn into (shape, picture, through GetDC),
 * drawn to a DC at full size, scaled and in part. The target's pixels go to <out.raw>, the times to <log>; run with two versions and compare. */
#include <windows.h>
#include <stdio.h>
typedef struct { UINT32 v; void *cb; BOOL a, b; } GSI; typedef struct { UINT w, h; INT stride, fmt; BYTE *p; UINT_PTR r; } BD; typedef struct { INT x, y, w, h; } RI;
#define F(n, a) static int (WINAPI *n) a;
F(GdiplusStartup,(ULONG_PTR*,GSI*,void*)) F(GdipCreateBitmapFromScan0,(INT,INT,INT,INT,BYTE*,void**)) F(GdipBitmapLockBits,(void*,RI*,UINT,INT,BD*)) F(GdipBitmapUnlockBits,(void*,BD*)) F(GdipCreateFromHDC,(HDC,void**)) F(GdipDeleteGraphics,(void*)) F(GdipDrawImageRectI,(void*,void*,INT,INT,INT,INT))
F(GdipDrawImageRectRectI,(void*,void*,INT,INT,INT,INT,INT,INT,INT,INT,INT,void*,void*,void*)) F(GdipGetImageGraphicsContext,(void*,void**)) F(GdipCreateSolidFill,(DWORD,void**)) F(GdipFillEllipseI,(void*,void*,INT,INT,INT,INT)) F(GdipGetDC,(void*,HDC*)) F(GdipReleaseDC,(void*,HDC)) F(GdipDisposeImage,(void*)) F(GdipCreateHBITMAPFromBitmap,(void*,HBITMAP*,DWORD)) F(GdipSetInterpolationMode,(void*,INT))
int main(int c, char **v)
{
    HMODULE m = LoadLibraryA(v[1]); FILE *o = fopen(v[2], "wb"), *l = fopen(v[3], "a"); GSI s = { 1, 0, 0, 0 }; ULONG_PTR t; int k, fmt, w, h, x, y, r[12]; DWORD t0, *px; HDC d = CreateCompatibleDC(0); BITMAPINFO bi = {{ 40, 400, -300, 1, 32 }}; HBITMAP tb = CreateDIBSection(d, &bi, 0, (void **)&px, 0, 0); SelectObject(d, tb);
#define G(n) *(FARPROC *)&n = GetProcAddress(m, #n);
    G(GdiplusStartup) G(GdipCreateBitmapFromScan0) G(GdipBitmapLockBits) G(GdipBitmapUnlockBits) G(GdipCreateFromHDC) G(GdipDeleteGraphics) G(GdipDrawImageRectI) G(GdipDrawImageRectRectI) G(GdipGetImageGraphicsContext) G(GdipCreateSolidFill) G(GdipFillEllipseI) G(GdipGetDC) G(GdipReleaseDC) G(GdipDisposeImage) G(GdipCreateHBITMAPFromBitmap) G(GdipSetInterpolationMode)
    GdiplusStartup(&t, &s, 0);
    for (k = 0; k < 4; k++) {
        void *b = 0, *g = 0, *g2 = 0, *br = 0; BD q; RI a; HDC hd = 0; HBITMAP hb = 0; fmt = k & 1 ? 0x22009 : 0x21808; w = k & 2 ? 2400 : 1200; h = k & 2 ? 1600 : 800; a.x = a.y = 0; a.w = w; a.h = h; memset(r, -1, sizeof r); t0 = GetTickCount();
        r[0] = GdipCreateBitmapFromScan0(w, h, 0, fmt, NULL, &b); r[1] = GdipBitmapLockBits(b, &a, 2, fmt, &q);
        for (y = 0; y < h; y++) for (x = 0; x < w; x++) { BYTE *p = q.p + y * q.stride + x * (k & 1 ? 4 : 3); p[0] = x * 255 / w; p[1] = y * 255 / h; p[2] = (x / 100 + y / 100) & 1 ? 200 : 40; }
        GdipBitmapUnlockBits(b, &q); r[2] = GdipGetImageGraphicsContext(b, &g); GdipCreateSolidFill(0xFFFFFF00, &br); r[3] = GdipFillEllipseI(g, br, w / 4, h / 4, w / 3, h / 3); r[4] = GdipGetDC(g, &hd); if (!r[4]) { RECT rc = { w / 2, h / 2, w / 2 + w / 8, h / 2 + h / 8 }; FillRect(hd, &rc, GetStockObject(BLACK_BRUSH)); r[5] = GdipReleaseDC(g, hd); } GdipDeleteGraphics(g);
        fprintf(l, "%s %d %dx%d: made and drawn into %lu ms", v[1], k & 1 ? 32 : 24, w, h, GetTickCount() - t0); t0 = GetTickCount();
        GdipCreateFromHDC(d, &g2); PatBlt(d, 0, 0, 400, 300, WHITENESS); r[6] = GdipDrawImageRectI(g2, b, 0, 0, 400, 300); GdiFlush(); fwrite(px, 4, 120000, o); PatBlt(d, 0, 0, 400, 300, WHITENESS); r[7] = GdipDrawImageRectI(g2, b, -w / 3, -h / 3, w, h); GdiFlush(); fwrite(px, 4, 120000, o);
        PatBlt(d, 0, 0, 400, 300, WHITENESS); r[8] = GdipDrawImageRectRectI(g2, b, 20, 30, 200, 150, w / 4, h / 4, w / 3, h / 3, 2, 0, 0, 0); GdiFlush(); fwrite(px, 4, 120000, o); GdipDeleteGraphics(g2); r[9] = GdipCreateHBITMAPFromBitmap(b, &hb, 0); { BITMAP bm = { 0 }; GetObjectA(hb, sizeof bm, &bm); r[10] = bm.bmWidth; } DeleteObject(hb); r[11] = GdipDisposeImage(b);
        fprintf(l, ", drawn %lu ms; results", GetTickCount() - t0); for (x = 0; x < 12; x++) fprintf(l, " %d", r[x]); fprintf(l, "\n");
    }
    fclose(o); fclose(l); return 0;
}
