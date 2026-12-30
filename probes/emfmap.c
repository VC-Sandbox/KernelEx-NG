/* emfmap.c - probe: what LPtoDP answers inside an EnumEnhMetaFile callback, before and after the mapping records are played.
 * EMFMAP.EXE [printer or -] [flush]: with flush the callback first plays a MoveToEx to the current position. Windows NT: metafile units -> frame -> the rectangle given to EnumEnhMetaFile. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static void show(HDC d, const char *w)
{
    POINT q[3] = { { 0, 0 }, { 1000, 1000 }, { 4961, 7016 } }; SIZE a, b; GetWindowExtEx(d, &a); GetViewportExtEx(d, &b); LPtoDP(d, q, 3);
    printf("    %-14s mode %d win %ldx%ld view %ldx%ld: 0->%ld,%ld 1000->%ld,%ld page->%ld,%ld\n", w, GetMapMode(d), a.cx, a.cy, b.cx, b.cy, q[0].x, q[0].y, q[1].x, q[1].y, q[2].x, q[2].y);
}
static int g_flush;
static int CALLBACK cb(HDC d, HANDLETABLE *t, const ENHMETARECORD *r, int n, LPARAM l)
{
    char w[24]; (void)l; wsprintfA(w, "record %lu", r->iType); if (g_flush) { EMRMOVETOEX m; POINT p; GetCurrentPositionEx(d, &p); m.emr.iType = EMR_MOVETOEX; m.emr.nSize = sizeof m; m.ptl.x = p.x; m.ptl.y = p.y; PlayEnhMetaFileRecord(d, t, (const ENHMETARECORD *)&m, n); }
    if (g_flush || r->iType == EMR_HEADER) show(d, "before");
    PlayEnhMetaFileRecord(d, t, r, n); if (r->iType != EMR_EOF) show(d, w); return 1;
}
int main(int c, char **v)
{
    static const int e[][2] = { { 1000, 1414 }, { 4961, 7016 }, { 12747, 16497 }, { 21000, 29700 }, { 25495, 32700 }, { 25495, 32995 }, { 49610, 70160 } };
    HDC ref = c > 1 && v[1][0] != '-' ? CreateDCA(NULL, v[1], NULL, NULL) : NULL, d, m = CreateCompatibleDC(NULL); int i; HENHMETAFILE h; ENHMETAHEADER eh; RECT f = { 0, 0, 21000, 29700 };
    g_flush = c > 2; setvbuf(stdout, 0, _IONBF, 0); d = CreateEnhMetaFileA(ref, NULL, &f, NULL); if (!d) return printf("no metafile %lu\n", GetLastError());
    printf("dpi %d\n", GetDeviceCaps(d, LOGPIXELSX)); SetMapMode(d, MM_ANISOTROPIC); SetWindowOrgEx(d, 0, 0, NULL); SetWindowExtEx(d, 4961, 7016, NULL); SetViewportExtEx(d, 4961, 7016, NULL); MoveToEx(d, 5, 5, NULL); LineTo(d, 4900, 7000);
    h = CloseEnhMetaFile(d); GetEnhMetaFileHeader(h, sizeof eh, &eh);
    printf("frame %ld,%ld-%ld,%ld device %ldx%ld mm %ldx%ld\n", eh.rclFrame.left, eh.rclFrame.top, eh.rclFrame.right, eh.rclFrame.bottom, eh.szlDevice.cx, eh.szlDevice.cy, eh.szlMillimeters.cx, eh.szlMillimeters.cy);
    for (i = 0; i < 7; i++) { RECT q = { 0, 0, e[i][0], e[i][1] }; int r; SetLastError(0); printf("rect %dx%d\n", e[i][0], e[i][1]); r = EnumEnhMetaFile(m, h, (ENHMFENUMPROC)cb, NULL, &q); printf("  enum %d error %lu\n", r, GetLastError()); }
    { POINT q[4] = { { -4194304, -4194304 }, { 4194304, 40000 }, { 32767, -32768 }, { 70000, 5 } }; SetMapMode(m, MM_ANISOTROPIC); SetWindowExtEx(m, 1000, 1000, NULL); SetViewportExtEx(m, 1000, 1000, NULL); LPtoDP(m, q, 4);
      printf("LPtoDP -4194304,-4194304 4194304,40000 32767,-32768 70000,5 -> %ld,%ld %ld,%ld %ld,%ld %ld,%ld\n", q[0].x, q[0].y, q[1].x, q[1].y, q[2].x, q[2].y, q[3].x, q[3].y); }
    puts("done"); return 0;
}
