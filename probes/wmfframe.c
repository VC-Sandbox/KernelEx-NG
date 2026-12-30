/* wmfframe.c - WMFFRAME <log>: the frame SetWinMetaFileBits gives a WMF of 400 x 300 units (96 to the inch) whose drawing fills 10,10-200,100 only: without a
 * METAFILEPICT and with one; where the rectangle lies when the EMF is played to 400 x 300 pixels (right: 10,10-199,99). */
#include <windows.h>
#include <stdio.h>
int main(int c, char **v)
{
    FILE *f = fopen(v[1], "a"); int i, org; HDC s = GetDC(0);
    for (org = 0; org < 2; org++) for (i = 0; i < 4; i++) {
        HDC d = CreateMetaFileA(0), m = CreateCompatibleDC(s); HMETAFILE w; HENHMETAFILE e; BYTE *b; UINT n; METAFILEPICT p = { 0 }; ENHMETAHEADER h; int x, y, x0 = 999, y0 = 999, x1 = -1, y1 = -1, o = org ? 50 : 0; RECT r = { 0, 0, 399, 299 };
        SetMapMode(d, MM_ANISOTROPIC); SetWindowOrgEx(d, -o, -o, 0); SetWindowExtEx(d, 400, 300, 0); SelectObject(d, GetStockObject(BLACK_BRUSH)); Rectangle(d, 10 - o, 10 - o, 200 - o, 100 - o); w = CloseMetaFile(d); n = GetMetaFileBitsEx(w, 0, 0); b = malloc(n); GetMetaFileBitsEx(w, n, b);
        p.mm = i == 1 ? MM_ANISOTROPIC : MM_ISOTROPIC; p.xExt = i == 3 ? 1058 : 10583; p.yExt = i == 3 ? 794 : 7938; if (i == 3) p.mm = MM_ANISOTROPIC; e = SetWinMetaFileBits(n, b, 0, i ? &p : 0); GetEnhMetaFileHeader(e, sizeof h, &h);
        SelectObject(m, CreateCompatibleBitmap(s, 400, 300)); PatBlt(m, 0, 0, 400, 300, WHITENESS); PlayEnhMetaFile(m, e, &r); for (y = 0; y < 300; y++) for (x = 0; x < 400; x++) if (!GetPixel(m, x, y)) { if (x < x0) x0 = x; if (x > x1) x1 = x; if (y < y0) y0 = y; if (y > y1) y1 = y; }
        fprintf(f, "origin %d %s: frame %ld,%ld-%ld,%ld bounds %ld,%ld-%ld,%ld; played at %d,%d-%d,%d\n", -o, !i ? "no METAFILEPICT" : i == 1 ? "anisotropic full" : i == 2 ? "isotropic full" : "anisotropic tenth", h.rclFrame.left, h.rclFrame.top, h.rclFrame.right, h.rclFrame.bottom, h.rclBounds.left, h.rclBounds.top, h.rclBounds.right, h.rclBounds.bottom, x0, y0, x1, y1);
    }
    fclose(f); return 0;
}
