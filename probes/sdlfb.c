/* sdlfb.c - probe: the drawing surface of a window as SDL 3 makes it (public source: SDL_windowsframebuffer.c): a 1x1 compatible bitmap, GetDIBits
 * twice into one zeroed BITMAPINFO to learn the screen's format, then CreateDIBSection with that header. SDLFB.EXE > out.txt
 * i686-w64-mingw32-gcc -O2 -s -o sdlfb.exe sdlfb.c -lgdi32 -luser32 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static void dump(const char *w, const BITMAPINFOHEADER *h) { const DWORD *m = (const DWORD *)(h + 1); printf("  %s: size %lu %ldx%ld planes %u bits %u compression %lu image %lu used %lu masks %lx %lx %lx\n", w, h->biSize, h->biWidth, h->biHeight, h->biPlanes, h->biBitCount, h->biCompression, h->biSizeImage, h->biClrUsed, m[0], m[1], m[2]); }
int main(void)
{
    int k, bad = 0; HDC s = GetDC(NULL); printf("screen %dx%d, %d bits, %d planes\n", GetSystemMetrics(0), GetSystemMetrics(1), GetDeviceCaps(s, BITSPIXEL), GetDeviceCaps(s, PLANES));
    for (k = 0; k < 4; k++) {
        int w = k & 1 ? 705 : 640, h = 440; size_t sz = sizeof(BITMAPINFOHEADER) + 256 * sizeof(RGBQUAD); BITMAPINFO *i = (BITMAPINFO *)calloc(1, sz); void *bits = NULL; HBITMAP b, d; int a, c; DWORD e;
        HWND win = CreateWindowExA(k & 2 ? WS_EX_LAYERED : 0, "STATIC", "x", WS_POPUP, 0, 0, w, h, NULL, NULL, NULL, NULL); HDC dc = GetDC(win);
        i->bmiHeader.biSize = sizeof(BITMAPINFOHEADER); b = CreateCompatibleBitmap(dc, 1, 1);
        SetLastError(0); a = GetDIBits(dc, b, 0, 0, NULL, i, DIB_RGB_COLORS); printf("window %d (%d wide): first GetDIBits %d error %lu\n", k, w, a, GetLastError()); dump("after 1", &i->bmiHeader);
        SetLastError(0); c = GetDIBits(dc, b, 0, 0, NULL, i, DIB_RGB_COLORS); printf("  second %d error %lu\n", c, GetLastError()); dump("after 2", &i->bmiHeader);
        i->bmiHeader.biWidth = w; i->bmiHeader.biHeight = -h; i->bmiHeader.biSizeImage = h * ((w * i->bmiHeader.biBitCount + 31) / 32 * 4);
        SetLastError(0); d = CreateDIBSection(dc, i, DIB_RGB_COLORS, &bits, NULL, 0); e = GetLastError(); dump("asked", &i->bmiHeader); printf("  CreateDIBSection %p bits %p error %lu\n", (void *)d, bits, e); bad += !d;
        if (d) DeleteObject(d);
        DeleteObject(b); ReleaseDC(win, dc); DestroyWindow(win); free(i);
    }
    printf("sdlfb: %d failures\n", bad); return bad;
}
