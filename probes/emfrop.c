/* emfrop.c - EMFROP <log> <file.emf>: the metafile played into DIB sections of growing size (32 bits, black or white before): how many colours arrive; then a picture of
 * 13 x 9 x 24 stretched to that size with SRCAND, SRCINVERT, SRCPAINT and SRCCOPY by StretchDIBits. A plain Windows 98 program. */
#include <windows.h>
#include <stdio.h>
static DWORD *px; static int colours(int n) { static BYTE s[1 << 15]; int i, c = 0; memset(s, 0, sizeof s); for (i = 0; i < n; i++) { DWORD k = (px[i] >> 3 & 31) | (px[i] >> 11 & 31) << 5 | (px[i] >> 19 & 31) << 10; if (!s[k]) { s[k] = 1; c++; } } return c; }
int main(int c, char **v)
{
    static const int W[] = { 64, 200, 400, 600, 800, 1000, 1111, 1600 }; static const DWORD R[] = { SRCAND, SRCINVERT, SRCPAINT, SRCCOPY }; FILE *f = fopen(v[1], "a"); int i, k; HENHMETAFILE e = GetEnhMetaFileA(v[2]); BYTE src[9 * 40]; for (i = 0; i < 360; i++) src[i] = i * 73 + i / 7 * 31;
    for (i = 0; i < 8; i++) {
        int w = W[i], h = w * 3 / 4; BITMAPINFO bi = {{ 40, w, -h, 1, 32 }}, sb = {{ 40, 13, 9, 1, 24 }}; HDC d = CreateCompatibleDC(0); HBITMAP b = CreateDIBSection(d, &bi, 0, (void **)&px, 0, 0); RECT r = { 0, 0, w, h }; int ok; SelectObject(d, b); SetStretchBltMode(d, HALFTONE);
        memset(px, 0xFF, w * h * 4); ok = PlayEnhMetaFile(d, e, &r); GdiFlush(); fprintf(f, "%4d x %4d: played %d, %d colours;", w, h, ok, colours(w * h));
        for (k = 0; k < 8; k++) { SetStretchBltMode(d, k < 4 ? COLORONCOLOR : HALFTONE); memset(px, R[k & 3] == SRCINVERT || R[k & 3] == SRCPAINT ? 0 : 0xFF, w * h * 4); SetLastError(0); ok = StretchDIBits(d, 0, 0, w, h, 0, 0, 13, 9, src, &sb, 0, R[k & 3]); GdiFlush(); fprintf(f, "%s %d/%d", k == 0 ? " plain" : k == 4 ? "; halftone" : "", ok, colours(w * h)); }
        fprintf(f, "\n"); fflush(f); DeleteDC(d); DeleteObject(b);
    }
    fclose(f); return 0;
}
