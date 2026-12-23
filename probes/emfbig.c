/* emfbig.c - probe: a metafile drawn with a window origin beyond 16 bits (Publisher 2010's pages lie at 70000): the coordinates in the
 * records, and what LPtoDP answers to a callback that plays them. EMFBIG.EXE [printer or -] */
#include <windows.h>
#include <stdio.h>
static int CALLBACK cb(HDC d, HANDLETABLE *t, const ENHMETARECORD *r, int n, LPARAM l)
{
    POINT q[2] = { { 70000, 70000 }, { 71000, 71000 } }, o = { 0, 0 }; DWORD i; (void)l; PlayEnhMetaFileRecord(d, t, r, n);
    if (r->iType != EMR_HEADER && r->iType != EMR_EOF) { printf("  record %lu:", r->iType); for (i = 0; i < 9 && i < (r->nSize - 8) / 4; i++) printf(" %ld", (LONG)r->dParm[i]); GetWindowOrgEx(d, &o); LPtoDP(d, q, 2); printf("   origin %ld,%ld; 70000 -> %ld,%ld 71000 -> %ld,%ld\n", o.x, o.y, q[0].x, q[0].y, q[1].x, q[1].y); }
    return 1;
}
int main(int c, char **v)
{
    HDC ref = c > 1 && v[1][0] != '-' ? CreateDCA(NULL, v[1], NULL, NULL) : NULL, d, m = CreateCompatibleDC(NULL); HENHMETAFILE h; RECT f = { 0, 0, 21000, 29700 }, q = { 0, 0, 24803, 35079 }; HGDIOBJ b; ENHMETAHEADER e;
    static const POINT p[4] = { { 70100, 70200 }, { 70300, 70400 }, { 70500, 70100 }, { 70600, 70700 } };
    setvbuf(stdout, 0, _IONBF, 0); b = CreateCompatibleBitmap(m, 10, 10); SelectObject(m, b); d = CreateEnhMetaFileA(ref, NULL, &f, NULL); if (!d) return 1;
    SetMapMode(d, MM_ANISOTROPIC); SetWindowExtEx(d, 4800, 4800, NULL); SetViewportExtEx(d, GetDeviceCaps(d, LOGPIXELSX) * 8, GetDeviceCaps(d, LOGPIXELSY) * 8, NULL);
    SetWindowOrgEx(d, 69750, 69000, NULL); MoveToEx(d, 70100, 70100, NULL); LineTo(d, 71000, 71000); Rectangle(d, 70100, 70100, 71000, 71000); PolyBezier(d, p, 4); Polygon(d, p, 3); ExtTextOutA(d, 70100, 70200, 0, NULL, "abc", 3, NULL);
    OffsetWindowOrgEx(d, 100, 100, NULL); SaveDC(d); SetWindowOrgEx(d, 0, 0, NULL); LineTo(d, 5, 5); RestoreDC(d, -1); LineTo(d, 70500, 70500); IntersectClipRect(d, 70000, 70000, 70900, 70900);
    h = CloseEnhMetaFile(d); GetEnhMetaFileHeader(h, sizeof e, &e); printf("bounds %ld,%ld-%ld,%ld\n", e.rclBounds.left, e.rclBounds.top, e.rclBounds.right, e.rclBounds.bottom); EnumEnhMetaFile(m, h, (ENHMFENUMPROC)cb, NULL, &q); puts("done"); return 0;
}
