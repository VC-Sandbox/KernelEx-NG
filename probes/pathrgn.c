/* pathrgn.c - probe: which pixels does PathToRegion give for simple paths? NT: a rectangle path l,t,r,b gives [l,r) x [t,b).
 * PowerPoint 2010 draws its shape frames as such regions. Also PolyDraw + CloseFigure, and a path under a mapping scale. */
#include <windows.h>
#include <stdio.h>
static void show(HDC d, const char *n) { HRGN r; RECT b; int k; EndPath(d); r = PathToRegion(d); if (!r) { printf("%s: no region, error %lu\n", n, GetLastError()); return; } k = GetRgnBox(r, &b); printf("%-46s box %ld,%ld - %ld,%ld kind %d\n", n, b.left, b.top, b.right, b.bottom, k); DeleteObject(r); }
static void rect(HDC d, int l, int t, int r, int b) { MoveToEx(d, l, t, NULL); LineTo(d, r, t); LineTo(d, r, b); LineTo(d, l, b); CloseFigure(d); }
int main(void)
{
    HDC s = GetDC(NULL), d = CreateCompatibleDC(s); HBITMAP bm = CreateCompatibleBitmap(s, 400, 300); int m; SelectObject(d, bm);
    for (m = 1; m <= 2; m++) {
        SetPolyFillMode(d, m); printf("fill mode %d\n", m);
        BeginPath(d); rect(d, 10, 20, 11, 60); show(d, "1 wide  10,20-11,60");
        BeginPath(d); rect(d, 10, 20, 12, 60); show(d, "2 wide  10,20-12,60");
        BeginPath(d); rect(d, 10, 20, 110, 21); show(d, "1 high  10,20-110,21");
        BeginPath(d); rect(d, 10, 20, 110, 60); show(d, "100x40  10,20-110,60");
        BeginPath(d); rect(d, 110, 60, 10, 20); show(d, "the same, other direction");
        BeginPath(d); { POINT p[5] = { {10,20},{110,20},{110,60},{10,60},{10,20} }; BYTE t[5] = { PT_MOVETO, PT_LINETO, PT_LINETO, PT_LINETO, PT_LINETO | PT_CLOSEFIGURE }; BOOL ok = PolyDraw(d, p, t, 5); printf("PolyDraw %d ", ok); } show(d, "100x40 with PolyDraw");
        BeginPath(d); rect(d, 10, 20, 110, 60); rect(d, 11, 21, 109, 59); show(d, "frame 1 px (outer + inner)");
    }
    { HRGN r; int x, y; BeginPath(d); SetPolyFillMode(d, 1); rect(d, 10, 20, 20, 26); rect(d, 11, 21, 19, 25); EndPath(d); r = PathToRegion(d); for (y = 18; y < 29; y++) { for (x = 8; x < 23; x++) putchar(r && PtInRegion(r, x, y) ? '#' : '.'); putchar('\n'); } }
    return 0;
}
