/* dibzero.c - probe: is the memory of a new DIB section cleared (as on Windows NT)? Fills and frees some, then looks at new ones. */
#include <windows.h>
#include <stdio.h>
int main(void)
{
    static const int S[] = { 32, 64, 200, 600 }; HDC dc = GetDC(NULL); BITMAPINFO bi; int i, k, r; DWORD *p, n, t; HBITMAP b[8];
    memset(&bi, 0, sizeof bi); bi.bmiHeader.biSize = 40; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    for (i = 0; i < 4; i++) {
        bi.bmiHeader.biWidth = S[i]; bi.bmiHeader.biHeight = S[i];
        for (k = 0; k < 8; k++) { b[k] = CreateDIBSection(dc, &bi, 0, (void **)&p, NULL, 0); if (p) memset(p, 0xA5, S[i] * S[i] * 4); }
        for (k = 0; k < 8; k++) DeleteObject(b[k]);
        for (r = 0, k = 0; k < 8; k++) { b[k] = CreateDIBSection(dc, &bi, 0, (void **)&p, NULL, 0); for (n = 0, t = 0; p && t < (DWORD)(S[i] * S[i]); t++) if (p[t]) n++; if (n) r++; printf("%dx%d #%d at %p: %lu of %d pixels not zero\n", S[i], S[i], k, p, n, S[i] * S[i]); }
        for (k = 0; k < 8; k++) DeleteObject(b[k]);
        printf("== %d: %d of 8 dirty\n", S[i], r);
    }
    return 0;
}
