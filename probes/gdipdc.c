/* gdipdc.c LOG [GDIPLUS.DLL]: GdipGetDC of bitmaps of every GDI format, small and large (kept in plain memory from 8 MB on), and over memory of the caller with
 * rows in both directions: does the DC show the picture, does the picture have what was drawn, does the system's descriptor table stay as it is?
 * (With alpha the DC shows a filler colour and only what is drawn arrives, as in Wine.) Exit code: wrong answers.   i686-w64-mingw32-gcc -O1 -w -o gdipdc.exe gdipdc.c -lgdi32 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static FILE *f; static int bad; static HMODULE g;
typedef int (WINAPI *F)(); static F mk, gc, gdc, rdc, px, spx, del, dgr;
static DWORD ldt(void)      /* entries of the table; Windows 98 only */
{
    BYTE gd[6], *q; WORD s; if (!(GetVersion() & 0x80000000)) return 0;
    __asm__ volatile("sgdt %0" : "=m"(gd)); __asm__ volatile("sldt %0" : "=r"(s)); q = (BYTE *)(*(DWORD *)(gd + 2) + (s & ~7));
    return ((q[0] | q[1] << 8 | (q[6] & 15) << 16) + 1) / 8;
}
static void one(const char *n, int w, int h, int fmt, BYTE *mem, int stride, int rounds)
{
    void *b = NULL, *gr = NULL; HDC d, m; DWORD c, was = ldt(), t0; int i, st, no = 0; BITMAPINFO bi; DWORD *p; HBITMAP o; int tol = fmt == 0x21005 || fmt == 0x21006 ? 8 : 0;
    st = mk(w, h, stride, fmt, mem, &b); if (st) { fprintf(f, "%-34s not made (%d)\n", n, st); bad++; return; }
    st = gc(b, &gr); spx(b, 5, 7, 0xFF1040C0); spx(b, w - 2, h - 3, 0xFFC08040);
    memset(&bi, 0, sizeof bi); bi.bmiHeader.biSize = 40; bi.bmiHeader.biWidth = 16; bi.bmiHeader.biHeight = -16; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    m = CreateCompatibleDC(NULL); o = CreateDIBSection(NULL, &bi, 0, (void **)&p, NULL, 0); SelectObject(m, o);
#define NEAR_(a, x) (abs((int)((a) & 255) - (int)((x) & 255)) <= tol && abs((int)((a) >> 8 & 255) - (int)((x) >> 8 & 255)) <= tol && abs((int)((a) >> 16 & 255) - (int)((x) >> 16 & 255)) <= tol)
#define BAD(t, v) { no++; if (no < 4) fprintf(f, "    %s %08lx\n", t, (DWORD)(v)); }
    t0 = GetTickCount();
    for (i = 0; i < rounds; i++) {
        d = NULL; if ((st = gdc(gr, &d)) || !d) { BAD("GetDC", st); break; }
        BitBlt(m, 0, 0, 16, 16, d, 0, 0, SRCCOPY); GdiFlush(); if (i == 0 && !(fmt & 0x40000) && !NEAR_(p[7 * 16 + 5], 0x1040C0)) BAD("picture in the DC", p[7 * 16 + 5]);
        BitBlt(m, 0, 0, 16, 16, d, w - 16, h - 16, SRCCOPY); GdiFlush(); if (!(fmt & 0x40000) && !NEAR_(p[13 * 16 + 14], 0xC08040)) BAD("last row in the DC", p[13 * 16 + 14]);
        PatBlt(d, 20 + i, 30, 1, 1, WHITENESS); SetPixel(d, 40, 41, RGB(0x20, 0x80, 0xE0));
        if (st = rdc(gr, d)) BAD("ReleaseDC", st);
        c = 0; px(b, 20 + i, 30, &c); if (!NEAR_(c, 0xF8F8F8) && (c & 0xFFFFFF) != 0xFFFFFF) BAD("drawn point", c); c = 0; px(b, 40, 41, &c); if (!NEAR_(c, 0x2080E0)) BAD("second point", c);
        c = 0; px(b, 5, 7, &c); if (!NEAR_(c, 0x1040C0)) BAD("untouched point", c);
    }
    t0 = GetTickCount() - t0; dgr(gr); del(b); DeleteDC(m); DeleteObject(o);
    if (ldt() > was + 1024) BAD("descriptor table", ldt());
    fprintf(f, "%-34s %s  %lu.%lu ms a round, table %lu -> %lu\n", n, no ? "WRONG" : "right", t0 / rounds, t0 * 10 / rounds % 10, was, ldt()); fflush(f); bad += no;
}
int main(int c, char **v)
{
    struct { UINT ver; void *cb; BOOL a, b; } si = { 1 }; ULONG_PTR tok; BYTE *mem; f = fopen(c > 1 ? v[1] : "C:\\GDIPDC.LOG", "a"); g = LoadLibraryA(c > 2 ? v[2] : "GDIPLUS.DLL"); if (!g) return 99;
    ((F)GetProcAddress(g, "GdiplusStartup"))(&tok, &si, NULL); mk = (F)GetProcAddress(g, "GdipCreateBitmapFromScan0"); gc = (F)GetProcAddress(g, "GdipGetImageGraphicsContext"); gdc = (F)GetProcAddress(g, "GdipGetDC"); rdc = (F)GetProcAddress(g, "GdipReleaseDC");
    px = (F)GetProcAddress(g, "GdipBitmapGetPixel"); spx = (F)GetProcAddress(g, "GdipBitmapSetPixel"); del = (F)GetProcAddress(g, "GdipDisposeImage"); dgr = (F)GetProcAddress(g, "GdipDeleteGraphics"); fprintf(f, "%s\n", c > 2 ? v[2] : "GDIPLUS.DLL");
    one("32 bit, 200 x 100", 200, 100, 0x22009, NULL, 0, 60); one("24 bit, 201 x 100", 201, 100, 0x21808, NULL, 0, 60); one("16 bit 555, 201 x 100", 201, 100, 0x21005, NULL, 0, 60);
    one("32 bit, 3000 x 2000", 3000, 2000, 0x22009, NULL, 0, 60); one("24 bit, 3001 x 2000", 3001, 2000, 0x21808, NULL, 0, 60); one("16 bit 555, 3001 x 2000", 3001, 2000, 0x21005, NULL, 0, 60); one("32 bit, 1920 x 1200", 1920, 1200, 0x22009, NULL, 0, 60);
    mem = (BYTE *)calloc(1, 700 * 200); one("24 bit, memory of the caller", 201, 200, 0x21808, mem, 700, 60); one("the same, rows upwards", 201, 200, 0x21808, mem + 199 * 700, -700, 60);
    one("32 bit with alpha, 200 x 100", 200, 100, 0x26200A, NULL, 0, 1); one("the same, 3000 x 2000", 3000, 2000, 0x26200A, NULL, 0, 60);
    fprintf(f, "%d wrong\n", bad); fclose(f); return bad;
}
