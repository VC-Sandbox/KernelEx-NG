/* memblt.c - MEMBLT.EXE [log]: overlapping copies INSIDE one memory DIB section (what a scrolled content buffer does):
 * BitBlt / StretchBlt (1:1) / AlphaBlend (opaque, SCA 255) by +-d rows and +-d columns, checked pixel by pixel against
 * the same move done in C. Build it twice: subsystem 4.0 (Windows 98's GDI alone) and 5.1 (runs through KernelEx). */
#include <windows.h>
#include <stdio.h>
#define W 256
#define H 200
static DWORD pix(int x, int y) { return ((DWORD)(x * 5 + y * 3) & 255) << 16 | ((DWORD)(y * 7) & 255) << 8 | ((DWORD)(x * 11 + y) & 255) | 0xFF000000u; }
typedef BOOL (WINAPI *T_AB)(HDC, int, int, int, int, HDC, int, int, int, int, BLENDFUNCTION);
int main(int argc, char **argv)
{
    static DWORD ref[W * H]; static const int ds[] = { 1, 3, 17, 64, 150 };
    BITMAPINFO bi; DWORD *bits; HDC dc = CreateCompatibleDC(NULL); HBITMAP b; FILE *o; int m, i, s, x, y, total = 0;
    T_AB ab = (T_AB)GetProcAddress(LoadLibraryA("MSIMG32.DLL"), "AlphaBlend");
    o = fopen(argc > 1 ? argv[1] : "C:\\MEMBLT.TXT", "w"); if (!o) return 1;
    memset(&bi, 0, sizeof(bi)); bi.bmiHeader.biSize = sizeof(bi.bmiHeader); bi.bmiHeader.biWidth = W; bi.bmiHeader.biHeight = -H;
    bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    b = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0); SelectObject(dc, b);
    for (m = 0; m < 3; m++) for (i = 0; i < 5; i++) for (s = 0; s < 4; s++) {
        int d = ds[i], dx = 0, dy = 0, sx, sy, dxp, dyp, w, h, bad = 0, first = -1; BOOL ok = FALSE;
        if (m == 2 && !ab) continue;
        if (s == 0) dy = -d; else if (s == 1) dy = d; else if (s == 2) dx = -d; else dx = d;   /* content moves by (dx,dy) */
        for (y = 0; y < H; y++) for (x = 0; x < W; x++) bits[y * W + x] = ref[y * W + x] = pix(x, y);
        w = W - (dx < 0 ? -dx : dx); h = H - (dy < 0 ? -dy : dy);
        sx = dx < 0 ? -dx : 0; sy = dy < 0 ? -dy : 0; dxp = dx > 0 ? dx : 0; dyp = dy > 0 ? dy : 0;
        { static DWORD tmp[W * H]; memcpy(tmp, ref, sizeof(tmp));
          for (y = 0; y < h; y++) for (x = 0; x < w; x++) ref[(dyp + y) * W + dxp + x] = tmp[(sy + y) * W + sx + x]; }
        GdiFlush();
        if (m == 0) ok = BitBlt(dc, dxp, dyp, w, h, dc, sx, sy, SRCCOPY);
        else if (m == 1) ok = StretchBlt(dc, dxp, dyp, w, h, dc, sx, sy, w, h, SRCCOPY);
        else { BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, 0 }; ok = ab(dc, dxp, dyp, w, h, dc, sx, sy, w, h, bf); }
        GdiFlush();
        for (y = 0; y < H; y++) for (x = 0; x < W; x++) if ((bits[y * W + x] & 0xFFFFFF) != (ref[y * W + x] & 0xFFFFFF)) { bad++; if (first < 0) first = y * 1000 + x; }
        fprintf(o, "%-10s move dx=%4d dy=%4d ok=%d bad px %6d first y*1000+x %d\n", m == 0 ? "BitBlt" : m == 1 ? "StretchBlt" : "AlphaBlend", dx, dy, ok, bad, first);
        total += bad;
    }
    fprintf(o, "TOTAL bad px %d\n", total); fclose(o); return 0;
}
