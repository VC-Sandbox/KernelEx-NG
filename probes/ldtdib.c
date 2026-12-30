/* ldtdib.c - LDTDIB <log> <width> <height> <n> [p]: what large DIB sections do to Windows 98's descriptor table (LDT, 8192 entries for the whole
 * system). A plain Windows 98 program. Entries: in use, in the 16-bit kernel's free list (access byte 0, linked), empty (all zero).
 * Makes n sections of width x height x 32 at once, deletes them, twice; with "p" each is drawn on the default printer (file C:\LDTDIB.PRN). */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static FILE *f;
static void ldt(const char *t)
{
    BYTE gd[6], *g, *l; WORD s; DWORD base, lim, i, n, u = 0, k = 0, z = 0, run = 0, best = 0;
    __asm__ volatile("sgdt %0" : "=m"(gd)); __asm__ volatile("sldt %0" : "=r"(s)); g = (BYTE *)(ULONG_PTR)(*(DWORD *)(gd + 2) + (s & ~7));
    base = g[2] | g[3] << 8 | g[4] << 16 | (DWORD)g[7] << 24; lim = g[0] | g[1] << 8 | (g[6] & 15) << 16; n = (lim + 1) / 8;
    for (i = 0; i < n; i++) { l = (BYTE *)(ULONG_PTR)(base + i * 8); if (l[5]) { u++; run = 0; continue; } if (*(DWORD *)l | *(DWORD *)(l + 4)) k++; else z++; if (++run > best) best = run; }
    fprintf(f, "%-26s LDT %4lu: in use %4lu, kernel's free list %4lu, empty %4lu, longest free row %4lu\n", t, n, u, k, z, best); fflush(f);
}
int main(int c, char **v)
{
    int w = atoi(v[2]), h = atoi(v[3]), n = atoi(v[4]), i, r; HBITMAP b[32]; void *p; char t[64]; BITMAPINFO bi; HDC m = CreateCompatibleDC(NULL); f = fopen(v[1], "a");
    fprintf(f, "== %d x %d x %d x 32: %lu selectors each\n", n, w, h, ((DWORD)w * h * 4 + 65535) >> 16); ldt("start");
    ZeroMemory(&bi, sizeof bi); bi.bmiHeader.biSize = 40; bi.bmiHeader.biWidth = w; bi.bmiHeader.biHeight = h; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    for (r = 0; r < 2; r++) {
        for (i = 0; i < n; i++) { b[i] = CreateDIBSection(NULL, &bi, 0, &p, NULL, 0); sprintf(t, "round %d section %d %s", r, i, b[i] ? "made" : "FAILED"); ldt(t); }
        if (c > 5 && b[0]) {
            char dev[200], *q; HDC d; DOCINFOA di = { sizeof di, "ldtdib", "C:\\LDTDIB.PRN" }; HGDIOBJ o = SelectObject(m, b[0]); int x; ldt("selected"); GetProfileStringA("windows", "device", "", dev, 200); if ((q = strchr(dev, ','))) *q = 0;
            if ((d = CreateDCA(NULL, dev, NULL, NULL))) { StartDocA(d, &di); StartPage(d); x = StretchBlt(d, 0, 0, w < 2000 ? w : 2000, h < 2000 ? h : 2000, m, 0, 0, w, h, SRCCOPY); sprintf(t, "StretchBlt %d", x); ldt(t); x = EndPage(d); EndDoc(d); DeleteDC(d); sprintf(t, "printed, EndPage %d", x); ldt(t); } SelectObject(m, o);
        }
        for (i = 0; i < n; i++) if (b[i]) DeleteObject(b[i]); ldt("deleted");
    }
    fclose(f); return 0;
}
