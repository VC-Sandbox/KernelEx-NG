/* prnblt.c - StretchBlt / StretchDIBits of a large DIB section to a printer: up to which size does Windows 98 do it?
 * PowerPoint 2010 prints a notes page's slide this way: 3006 x 2256, 24 bits (20 MB) in one StretchBlt.
 *   prnblt "printer name" out.prn      (writes one page per case to the file) */
#include <windows.h>
#include <stdio.h>
#include <string.h>
static void one(const char *prn, const char *out, int w, int h, int bpp, int how, int band)
{
    HDC p = CreateDCA(NULL, prn, NULL, NULL), m; BITMAPINFO bi; void *bits = NULL; HBITMAP b; HGDIOBJ o; DOCINFOA di; int r = 0, e, y, pg, s = ((w * bpp + 31) >> 5) * 4; DWORD t;
    if (!p) { printf("no DC %lu\n", GetLastError()); return; }
    ZeroMemory(&bi, sizeof(bi)); bi.bmiHeader.biSize = 40; bi.bmiHeader.biWidth = w; bi.bmiHeader.biHeight = h; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = (WORD)bpp;
    m = CreateCompatibleDC(NULL); b = CreateDIBSection(m, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (!b) { printf("%dx%dx%d no section %lu\n", w, h, bpp, GetLastError()); DeleteDC(m); DeleteDC(p); return; }
    memset(bits, 0xC0, (size_t)s * h); memset(bits, 0x20, (size_t)s * (h / 4)); o = SelectObject(m, b); GdiFlush();
    ZeroMemory(&di, sizeof(di)); di.cbSize = sizeof(di); di.lpszDocName = "prnblt"; di.lpszOutput = out;
    e = StartDocA(p, &di); StartPage(p); SetStretchBltMode(p, COLORONCOLOR); t = GetTickCount();
    if (!band) band = h;
    for (y = 0; y < h; y += band) {
        int n = h - y < band ? h - y : band;
        if (how == 0) r = StretchBlt(p, 300, 300 + y, w, n, m, 0, y, w, n, SRCCOPY);
        else { bi.bmiHeader.biHeight = n; r = StretchDIBits(p, 300, 300 + y, w, n, 0, 0, w, n, (BYTE *)bits + (size_t)s * (h - y - n), &bi, DIB_RGB_COLORS, SRCCOPY); }
        if (r <= 0) break;
    }
    t = GetTickCount() - t; pg = EndPage(p); EndDoc(p);
    printf("%s %4dx%4dx%d %5d KB band %4d: doc %d r %d (row %d) endpage %d, %lu ms\n", how ? "StretchDIBits" : "StretchBlt   ", w, h, bpp, s / 1024 * h, band, e > 0, r, y, pg, t); fflush(stdout);
    SelectObject(m, o); DeleteObject(b); DeleteDC(m); DeleteDC(p);
}
int main(int c, char **v)
{
    static const int hh[] = { 400, 800, 1200, 1700, 1800, 1900, 2256 }; int i;
    if (c < 3) return 1;
    for (i = 0; i < 7; i++) one(v[1], v[2], 3006, hh[i], 24, 0, 0);
    one(v[1], v[2], 3006, 1300, 32, 0, 0); one(v[1], v[2], 3006, 1500, 32, 0, 0); one(v[1], v[2], 3006, 2256, 8, 0, 0);
    one(v[1], v[2], 3006, 2256, 24, 1, 0); one(v[1], v[2], 3006, 2256, 24, 0, 256); one(v[1], v[2], 3006, 2256, 24, 1, 256);
    printf("done\n"); return 0;
}
