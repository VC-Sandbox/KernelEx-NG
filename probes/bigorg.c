/* bigorg.c - probe: window origins beyond 16 bits (Publisher 2010 prints pictures with SetWindowOrgEx(69900, 69150)). Built with subsystem
 * 4.0 it shows Windows 98's own answers, with 5.1 those of kexnt. BIGORG.EXE > out */
#include <windows.h>
#include <stdio.h>
int main(void)
{
    static const int org[][2] = { { 0, 0 }, { 30000, -30000 }, { 40000, -40000 }, { 69900, 69150 }, { -69900, 131072 }, { 1000000, 32768 } };
    HDC d = CreateCompatibleDC(NULL), s = GetDC(NULL); HBITMAP b = CreateCompatibleBitmap(s, 200, 200); int i, k, m; POINT p, q; RECT r;
    ReleaseDC(NULL, s); SelectObject(d, b);
    for (m = 0; m < 2; m++) for (i = 0; i < 6; i++) {
        int x = org[i][0], y = org[i][1], n;
        SetMapMode(d, MM_TEXT); SetViewportOrgEx(d, 0, 0, NULL); SetWindowOrgEx(d, 0, 0, NULL); PatBlt(d, 0, 0, 200, 200, WHITENESS);
        if (m) { SetMapMode(d, MM_ANISOTROPIC); SetWindowExtEx(d, 400, 400, NULL); SetViewportExtEx(d, 200, 200, NULL); }
        q.x = q.y = -1; k = SetWindowOrgEx(d, x, y, &q); GetWindowOrgEx(d, &p); GetClipBox(d, &r);
        printf("%s org %d,%d: set %d old %ld,%ld get %ld,%ld clip %ld,%ld-%ld,%ld", m ? "1:2" : "1:1", x, y, k, q.x, q.y, p.x, p.y, r.left, r.top, r.right, r.bottom);
        p.x = x + 50; p.y = y + 60; k = LPtoDP(d, &p, 1); q.x = 50; q.y = 60; DPtoLP(d, &q, 1); printf(" LPtoDP %d %ld,%ld DPtoLP %ld,%ld", k, p.x, p.y, q.x, q.y);
        SaveDC(d); SetWindowOrgEx(d, 0, 0, NULL); RestoreDC(d, -1); GetWindowOrgEx(d, &p); printf(" restored %ld,%ld", p.x, p.y);
        PatBlt(d, x + 10, y + 10, 10, 10, BLACKNESS);
        { RECT f = { x + 30, y + 10, x + 40, y + 20 }; FillRect(d, &f, (HBRUSH)GetStockObject(BLACK_BRUSH)); }
        SelectObject(d, GetStockObject(BLACK_BRUSH)); Rectangle(d, x + 50, y + 10, x + 60, y + 20);
        { POINT t[4] = { { x + 70, y + 10 }, { x + 80, y + 10 }, { x + 80, y + 20 }, { x + 70, y + 20 } }; Polygon(d, t, 4); }
        SetBkColor(d, 0); { RECT f = { x + 90, y + 10, x + 100, y + 20 }; ExtTextOutA(d, x + 90, y + 10, ETO_OPAQUE, &f, "", 0, NULL); }
        SetPixel(d, x + 115, y + 15, 0);
        MoveToEx(d, x + 130, y + 15, NULL); LineTo(d, x + 140, y + 15);
        IntersectClipRect(d, x + 20, y + 20, x + 60, y + 60); GetClipBox(d, &r); printf(" cut %ld,%ld-%ld,%ld\n   painted:", r.left - x, r.top - y, r.right - x, r.bottom - y);
        SelectClipRgn(d, NULL); SetMapMode(d, MM_TEXT); SetWindowOrgEx(d, 0, 0, NULL); n = m ? 2 : 1;
        for (k = 0; k < 7; k++) printf(" %s=%d", k == 0 ? "PatBlt" : k == 1 ? "FillRect" : k == 2 ? "Rectangle" : k == 3 ? "Polygon" : k == 4 ? "ExtTextOut" : k == 5 ? "SetPixel" : "LineTo", GetPixel(d, (15 + 20 * k) / n, 15 / n) == 0);
        puts("");
    }
    puts("done"); return 0;
}
