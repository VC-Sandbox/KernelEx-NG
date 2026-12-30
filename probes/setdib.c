/* setdib.c - SETDIB <log>: which rows of a DIB section SetDIBits(start, n) writes on Windows 98, for headers with the height of the whole, of the part, of one row,
 * bottom-up and top-down, into bottom-up and top-down sections. Every source row carries its number. */
#include <windows.h>
#include <stdio.h>
#define W 40
#define H 20
int main(int c, char **v)
{
    static BYTE src[H * W * 4]; FILE *f = fopen(v[1], "a"); int neg, hk, sn, k, x, y, bpp; HDC d = CreateCompatibleDC(0); static const struct { UINT s, n; } T[] = { { 0, 20 }, { 5, 4 }, { 19, 1 }, { 18, 4 }, { 0, 1 }, { 25, 2 } };
    for (bpp = 24; bpp <= 32; bpp += 8) for (y = 0; y < H; y++) for (x = 0; x < W * bpp / 8; x++) src[y * (W * bpp / 8) + x] = y + 1;
    for (bpp = 24; bpp <= 32; bpp += 8) for (neg = 0; neg < 2; neg++) for (hk = 0; hk < 6; hk++) for (sn = 0; sn < 6; sn++) {
        BITMAPINFO b = {{ 40, W, neg ? -H : H, 1, bpp }}, s = {{ 40, W, 0, 1, bpp }}; BYTE *p; HBITMAP h = CreateDIBSection(0, &b, 0, (void **)&p, 0, 0); int r, st = W * bpp / 8; static const char *const N[] = { "+all", "-all", "+part", "-part", "+1", "-1" };
        for (y = 0; y < H; y++) for (x = 0; x < st; x++) src[y * st + x] = y + 1;
        s.bmiHeader.biHeight = (hk < 2 ? H : hk < 4 ? (int)T[sn].n : 1) * (hk & 1 ? -1 : 1); memset(p, 0, H * st); r = SetDIBits(d, h, T[sn].s, T[sn].n, src, &s, 0); GdiFlush();
        fprintf(f, "%d bit, section %s, header %-5s start %2u n %2u: %2d; rows from the bottom:", bpp, neg ? "top-down " : "bottom-up", N[hk], T[sn].s, T[sn].n, r);
        for (k = 0; k < H; k++) { y = neg ? H - 1 - k : k; if (p[y * st]) fprintf(f, " %d=%d", k, p[y * st]); } fprintf(f, "\n"); DeleteObject(h);
    }
    fclose(f); return 0;
}
