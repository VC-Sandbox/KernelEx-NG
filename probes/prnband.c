/* prnband.c - which way of cutting a large picture into strips reaches the printer whole? Windows 98's PostScript driver joins strips that
 * touch and loses the earlier ones. Each strip has its own grey, so the page shows which arrived.
 *   prnband "printer name" out-prefix      writes <prefix>0.PRN ... one file per way */
#include <windows.h>
#include <stdio.h>
#include <string.h>
int main(int c, char **v)
{
    enum { W = 3006, H = 2256, S = 9018 }; static const struct { int band, up, sep; const char *n; } w[] = {
        { 232, 0, 0, "232 down" }, { 64, 0, 0, "64 down" }, { 232, 1, 0, "232 up" }, { 232, 0, 1, "232 down, a pixel between" }, { 232, 0, 2, "232 down, other clip between" },
        { 700, 0, 0, "700 down" }, { 232, 2, 0, "232 even ones, then odd ones" }, { 1128, 0, 0, "1128 down" } };
    int i, k, y; BYTE *b = (BYTE *)VirtualAlloc(NULL, S * H, MEM_COMMIT, PAGE_READWRITE); BITMAPINFO bi; DOCINFOA di; char f[MAX_PATH];
    if (c < 3 || !b) return 1;
    for (i = 0; i < 8; i++) {
        HDC p = CreateDCA(NULL, v[1], NULL, NULL); int nb = (H + w[i].band - 1) / w[i].band, bad = 0, pg; DWORD t = GetTickCount();
        ZeroMemory(&bi, sizeof(bi)); bi.bmiHeader.biSize = 40; bi.bmiHeader.biWidth = W; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 24;
        for (y = 0; y < H; y++) memset(b + (H - 1 - y) * S, 30 + (y / w[i].band) * 73 % 200, S);
        ZeroMemory(&di, sizeof(di)); di.cbSize = sizeof(di); di.lpszDocName = "prnband"; sprintf(f, "%s%d.PRN", v[2], i); di.lpszOutput = f;
        StartDocA(p, &di); StartPage(p);
        for (k = 0; k < nb; k++) {
            int q = w[i].up == 1 ? nb - 1 - k : w[i].up == 2 ? (k * 2 < nb ? k * 2 : (k - (nb + 1) / 2) * 2 + 1) : k, n; y = q * w[i].band; n = H - y < w[i].band ? H - y : w[i].band; bi.bmiHeader.biHeight = n;
            if (StretchDIBits(p, 300, 300 + y, W, n, 0, 0, W, n, b + (H - y - n) * S, &bi, DIB_RGB_COLORS, SRCCOPY) <= 0) bad++;
            if (w[i].sep == 1) SetPixel(p, 10, 10, 0xFFFFFF);
            if (w[i].sep == 2) { HRGN r = CreateRectRgn(0, 0, 5000 - (k & 1), 7000); SelectClipRgn(p, r); DeleteObject(r); }
        }
        pg = EndPage(p); EndDoc(p); DeleteDC(p); printf("%d %-30s bad %d endpage %d %lu ms\n", i, w[i].n, bad, pg, GetTickCount() - t); fflush(stdout);
    }
    printf("done\n"); return 0;
}
