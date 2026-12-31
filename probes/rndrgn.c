/* rndrgn.c: what GetRandomRgn 1..5 and GetClipRgn return for a window's DC at 60,100 with and without a clip region of two rectangles.
 * On NT: 1 clip, 2 meta, 3 both together: relative to the DC; 4 system region: screen. i686-w64-mingw32-gcc -o rndrgn.exe rndrgn.c -lgdi32 -luser32 */
#include <windows.h>
#include <stdio.h>
int main(void)
{
    HWND w = CreateWindowExA(WS_EX_TOPMOST, "STATIC", "", WS_POPUP | WS_VISIBLE, 60, 100, 200, 200, 0, 0, 0, 0); HDC dc; int i, p, r; RECT b; HRGN h = CreateRectRgn(1, 2, 3, 4), c, t; POINT o; MSG ms;
    for (i = 0; i < 20; i++) { while (PeekMessageA(&ms, 0, 0, 0, 1)) DispatchMessageA(&ms); Sleep(10); }
    printf("version %08lx\n", GetVersion());
    for (p = 0; p < 4; p++) {
        dc = p == 3 ? CreateCompatibleDC(0) : GetDC(w); if (p == 3) SelectObject(dc, CreateCompatibleBitmap(GetDC(w), 200, 200));
        if (p == 1 || p == 3) { c = CreateRectRgn(10, 10, 60, 60); t = CreateRectRgn(80, 80, 190, 190); CombineRgn(c, c, t, RGN_OR); SelectClipRgn(dc, c); }
        if (p == 2) IntersectClipRect(dc, 20, 30, 100, 110);
        GetDCOrgEx(dc, &o); printf("-- %s, origin %ld,%ld\n", p == 0 ? "window, no clip" : p == 1 ? "window, clip 10,10-190,190" : p == 2 ? "window, clip 20,30-100,110" : "bitmap, clip 10,10-190,190", o.x, o.y);
        r = GetClipRgn(dc, h); GetRgnBox(h, &b); printf("GetClipRgn       %2d: %ld,%ld %ld,%ld\n", r, b.left, b.top, b.right, b.bottom);
        for (i = 1; i < 6; i++) { SetRectRgn(h, 1, 2, 3, 4); r = GetRandomRgn(dc, h, i); GetRgnBox(h, &b); printf("GetRandomRgn %d   %2d: %ld,%ld %ld,%ld\n", i, r, b.left, b.top, b.right, b.bottom); }
    }
    return 0;
}
