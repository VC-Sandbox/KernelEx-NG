/* ldtpad.c - LDTPAD <log> <pad> <small> <rounds>: keeping a row of descriptors whole. Each round makes and deletes a DIB section of 3000 x 2250 x 32 (412
 * descriptors in a row), then <small> tiny ones that stay. The 16-bit kernel hands out the descriptors freed last first, so they break the
 * row. With <pad> > 0 that many tiny sections are made before the large one is deleted, and deleted after it: they are then handed out first.
 * A plain Windows 98 program. */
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
    fprintf(f, "%-14s LDT %4lu: in use %4lu, kernel's free list %4lu, empty %4lu, longest free row %4lu\n", t, n, u, k, z, best); fflush(f);
}
static HBITMAP mk(int w, int h) { BITMAPINFO bi; void *p; ZeroMemory(&bi, sizeof bi); bi.bmiHeader.biSize = 40; bi.bmiHeader.biWidth = w; bi.bmiHeader.biHeight = h; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32; return CreateDIBSection(NULL, &bi, 0, &p, NULL, 0); }
int main(int c, char **v)
{
    static HBITMAP pad[2000], s[4000]; int np = atoi(v[2]), ns = atoi(v[3]), rounds = atoi(v[4]), i, r, k = 0; HBITMAP b; char t[40]; DWORD t0, t1 = 0; f = fopen(v[1], "a"); fprintf(f, "== pad %d, %d small, %d rounds\n", np, ns, rounds); ldt("start");
    for (r = 0; r < rounds; r++) {
        b = mk(3000, 2250); sprintf(t, "round %d %s", r, b ? "" : "FAILED"); if (r < 2 || r == rounds - 1) ldt(t);
        t0 = GetTickCount(); for (i = 0; i < np; i++) pad[i] = mk(4, 4); if (b) DeleteObject(b); for (i = 0; i < np; i++) if (pad[i]) DeleteObject(pad[i]); t1 += GetTickCount() - t0;
        for (i = 0; i < ns; i++) s[k++] = mk(4, 4);
    }
    ldt("end"); while (k) DeleteObject(s[--k]); ldt("small deleted"); fprintf(f, "pads: %lu ms in all\n", t1); fclose(f); return 0;
}
