/* rgnbig.c - RGNBIG.EXE [log]: clip regions with coordinates outside 16 bits, the way cairo builds them
 * (ExtCreateRegion + SelectClipRgn(NULL) + ExtSelectClipRgn RGN_AND; rects not cut to the surface), on a 300x300 memory
 * DIB: FillRect over everything, then count painted pixels against the expected intersection with the surface. */
#include <windows.h>
#include <stdio.h>
#define W 300
#define H 300
static int fill_count(HDC dc, DWORD *bits, HRGN clip, int mode)
{
    HBRUSH b = CreateSolidBrush(RGB(255, 0, 0)); int i, n = 0; RECT r = { 0, 0, W, H };
    memset(bits, 0, W * H * 4); GdiFlush();
    SelectClipRgn(dc, NULL);
    if (clip) { if (mode) ExtSelectClipRgn(dc, clip, RGN_AND); else SelectClipRgn(dc, clip); }
    FillRect(dc, &r, b);
    GdiFlush(); DeleteObject(b);
    for (i = 0; i < W * H; i++) if (bits[i]) n++;
    SelectClipRgn(dc, NULL);
    return n;
}
static int expect(const RECT *rs, int n)
{
    int x, y, k, c = 0;
    for (y = 0; y < H; y++) for (x = 0; x < W; x++) for (k = 0; k < n; k++)
        if (x >= rs[k].left && x < rs[k].right && y >= rs[k].top && y < rs[k].bottom) { c++; break; }
    return c;
}
static HRGN mkrgn(const RECT *rs, int n)
{
    char buf[sizeof(RGNDATAHEADER) + 16 * sizeof(RECT)]; RGNDATA *d = (RGNDATA *)buf; int k; RECT b = rs[0];
    for (k = 1; k < n; k++) { if (rs[k].left < b.left) b.left = rs[k].left; if (rs[k].top < b.top) b.top = rs[k].top;
                              if (rs[k].right > b.right) b.right = rs[k].right; if (rs[k].bottom > b.bottom) b.bottom = rs[k].bottom; }
    d->rdh.dwSize = sizeof(RGNDATAHEADER); d->rdh.iType = RDH_RECTANGLES; d->rdh.nCount = n; d->rdh.nRgnSize = n * sizeof(RECT); d->rdh.rcBound = b;
    memcpy(d->Buffer, rs, n * sizeof(RECT));
    return ExtCreateRegion(NULL, sizeof(RGNDATAHEADER) + n * sizeof(RECT), d);
}
int main(int argc, char **argv)
{
    static const struct { int n; RECT r[3]; const char *what; } t[] = {
        { 1, { { 10, 10, 100, 100 } }, "small" },
        { 1, { { 0, -100, 300, 150 } }, "top -100" },
        { 1, { { 0, 0, 300, 32767 } }, "bottom 32767" },
        { 1, { { 0, 0, 300, 32768 } }, "bottom 32768" },
        { 1, { { 0, 100, 300, 70000 } }, "bottom 70000" },
        { 1, { { 0, 0, 300, 65536 + 150 } }, "bottom 65686" },
        { 1, { { 0, -40000, 300, 200 } }, "top -40000" },
        { 1, { { 0, -70000, 300, 120 } }, "top -70000" },
        { 1, { { -50000, -50000, 50000, 50000 } }, "+-50000" },
        { 2, { { 0, 0, 300, 50 }, { 0, 100, 300, 70000 } }, "2 rects, 2nd to 70000" },
        { 2, { { 0, -90000, 300, -80000 }, { 0, 200, 300, 250 } }, "2 rects, 1st far above" },
        { 1, { { 40000, 0, 40100, 300 } }, "right of 32767" },
    };
    BITMAPINFO bi; DWORD *bits; HDC dc = CreateCompatibleDC(NULL); HBITMAP b; FILE *o; int i, m;
    o = fopen(argc > 1 ? argv[1] : "C:\\RGNBIG.TXT", "w"); if (!o) return 1;
    memset(&bi, 0, sizeof(bi)); bi.bmiHeader.biSize = sizeof(bi.bmiHeader); bi.bmiHeader.biWidth = W; bi.bmiHeader.biHeight = -H;
    bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    b = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0); SelectObject(dc, b);
    fprintf(o, "no clip: %d of %d\n", fill_count(dc, bits, NULL, 0), W * H);
    for (i = 0; i < (int)(sizeof(t) / sizeof(t[0])); i++) {
        HRGN r = mkrgn(t[i].r, t[i].n); RECT bx = { 0, 0, 0, 0 }; int k = r ? GetRgnBox(r, &bx) : -1, want = expect(t[i].r, t[i].n);
        fprintf(o, "%-24s rgn %s box %d,%d,%d,%d kind %d want %6d", t[i].what, r ? "ok" : "NULL", (int)bx.left, (int)bx.top, (int)bx.right, (int)bx.bottom, k, want);
        for (m = 0; m < 2; m++) { int got = r ? fill_count(dc, bits, r, m) : -1; fprintf(o, " | %s %6d%s", m ? "AND" : "SEL", got, got == want ? "" : " WRONG"); }
        { HRGN c = CreateRectRgn(t[i].r[0].left, t[i].r[0].top, t[i].r[0].right, t[i].r[0].bottom); int got = 0, w1 = expect(t[i].r, 1);
          if (c) { got = fill_count(dc, bits, c, 1); DeleteObject(c); }
          fprintf(o, " | RectRgn(1st) AND %6d%s", got, got == w1 ? "" : " WRONG"); }
        fprintf(o, "\n");
        if (r) DeleteObject(r);
    }
    fclose(o); return 0;
}
