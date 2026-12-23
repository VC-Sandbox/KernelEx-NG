/* emfenum.c - probe: EnumEnhMetaFile / PlayEnhMetaFile with rectangles beyond 16 bits (Publisher 2010's PDF export: ERROR_INVALID_DATA).
 * Prints the answer, the number of callbacks and the DC's mapping seen by the callback. */
#include <windows.h>
#include <stdio.h>
static int g_n; static char g_map[200];
static int CALLBACK cb(HDC d, HANDLETABLE *t, const ENHMETARECORD *r, int n, LPARAM l)
{
    SIZE w, v; POINT o, p; XFORM x; POINT q[2] = { { 0, 0 }, { 1000, 1000 } }; (void)t; (void)n; (void)l;
    if (g_n++ == 1) { GetWindowExtEx(d, &w); GetViewportExtEx(d, &v); GetWindowOrgEx(d, &o); GetViewportOrgEx(d, &p); ZeroMemory(&x, sizeof x); GetWorldTransform(d, &x); LPtoDP(d, q, 2);
        sprintf(g_map, "mode %d window %ld,%ld %ldx%ld viewport %ld,%ld %ldx%ld world %d/1000; 0,0->%ld,%ld 1000,1000->%ld,%ld", GetMapMode(d), o.x, o.y, w.cx, w.cy, p.x, p.y, v.cx, v.cy, (int)(x.eM11 * 1000), q[0].x, q[0].y, q[1].x, q[1].y); }
    (void)r; return 1;
}
int main(void)
{
    static const int e[][4] = { { 0, 0, 1, 1 }, { 0, 0, 2000, 3000 }, { 0, 0, 25495, 32000 }, { 0, 0, 25495, 32767 }, { 0, 0, 25495, 32768 }, { 0, 0, 25495, 32995 }, { 0, 0, 60000, 60000 }, { 0, 0, 70000, 70000 }, { -20000, 0, 20000, 100 }, { 100, 100, 32767, 32767 } };
    HDC s = GetDC(NULL), d = CreateEnhMetaFileA(NULL, NULL, NULL, NULL), m = CreateCompatibleDC(NULL); HENHMETAFILE h; ENHMETAHEADER eh; int i, r; HBITMAP b = CreateCompatibleBitmap(s, 100, 100);
    setvbuf(stdout, 0, _IONBF, 0); SelectObject(m, b);
    Rectangle(d, 0, 0, 2000, 3000); MoveToEx(d, 5, 5, NULL); LineTo(d, 100, 100); h = CloseEnhMetaFile(d); GetEnhMetaFileHeader(h, sizeof eh, &eh);
    printf("bounds %ld,%ld-%ld,%ld frame %ld,%ld-%ld,%ld\n", eh.rclBounds.left, eh.rclBounds.top, eh.rclBounds.right, eh.rclBounds.bottom, eh.rclFrame.left, eh.rclFrame.top, eh.rclFrame.right, eh.rclFrame.bottom);
    for (i = 0; i < (int)(sizeof e / sizeof e[0]); i++) {
        RECT q = { e[i][0], e[i][1], e[i][2], e[i][3] }; g_n = 0; g_map[0] = 0; SetLastError(0); r = EnumEnhMetaFile(m, h, (ENHMFENUMPROC)cb, NULL, &q);
        printf("%ld,%ld-%ld,%ld: enum %d error %lu records %d  %s\n", q.left, q.top, q.right, q.bottom, r, GetLastError(), g_n, g_map);
        SetLastError(0); PatBlt(m, 0, 0, 100, 100, BLACKNESS); r = PlayEnhMetaFile(m, h, &q); printf("    play %d error %lu, pixel 50,50 %06lx\n", r, GetLastError(), GetPixel(m, 50, 50));
    }
    puts("done"); return 0;
}
