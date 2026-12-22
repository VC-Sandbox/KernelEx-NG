/* wxscale.c - probe: is text scaled by an unrotated world transform? Box of the ink of "HHHH" in a memory bitmap, scale 1 and 0.64, font chosen before
 * or after the transform, with and without lpDx, by characters and by glyph index. Run with a KernelEx NT mode. */
#include <windows.h>
#include <stdio.h>
static void box(HDC d, const char *n)
{
    int x, y, l = 999, t = 999, r = -1, b = -1;
    for (y = 0; y < 100; y++) for (x = 0; x < 300; x++) if (GetPixel(d, x, y) == 0) { if (x < l) l = x; if (x > r) r = x; if (y < t) t = y; if (y > b) b = y; }
    printf("%-44s ink %d,%d  %d x %d\n", n, l, t, r - l + 1, b - t + 1); fflush(stdout);
}
int main(void)
{
    HDC s = GetDC(NULL), d; HBITMAP bm; HFONT f; int k; XFORM x = { 0.64f, 0, 0, 0.64f, 30.72f, 13.7f }; static const WCHAR t[] = L"HHHH"; int dx[4] = { 25, 25, 25, 25 }; char n[80]; WORD g[4];
    d = CreateCompatibleDC(s); bm = CreateCompatibleBitmap(s, 300, 100); SelectObject(d, bm);
    f = CreateFontA(-30, 0, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0, "Arial"); SelectObject(d, f); GetGlyphIndicesW(d, t, 4, g, 0);
    for (k = 0; k < 10; k++) {
        HGDIOBJ old; int sv, adv = 0; XFORM q; SIZE z; TEXTMETRICA tm;
        old = SelectObject(d, GetStockObject(SYSTEM_FONT)); PatBlt(d, 0, 0, 300, 100, WHITENESS); sv = SaveDC(d);
        adv = SetGraphicsMode(d, GM_ADVANCED);
        if (k == 2 || k == 7) SelectObject(d, f);
        if (k >= 6) { XFORM o = { 1, 0, 0, 1, 0, 0 }; ModifyWorldTransform(d, &o, MWT_IDENTITY); }
        if (k) SetWorldTransform(d, &x);
        if (k != 2 && k != 7) SelectObject(d, f);
        SetBkMode(d, TRANSPARENT);
        GetTextExtentPoint32W(d, t, 4, &z); GetTextMetricsA(d, &tm); memset(&q, 0, sizeof q); GetWorldTransform(d, &q);
        if (k == 4 || k == 8) ExtTextOutW(d, 0, 0, ETO_GLYPH_INDEX, NULL, (LPCWSTR)g, 4, dx);
        else if (k == 5 || k == 9) { RECT rc = { 0, 0, 200, 60 }; ExtTextOutW(d, 0, 0, ETO_CLIPPED | ETO_GLYPH_INDEX, &rc, (LPCWSTR)g, 4, dx); }
        else ExtTextOutW(d, 0, 0, 0, NULL, t, 4, k == 3 ? dx : NULL);
        RestoreDC(d, sv);
        sprintf(n, "%d %s%s%s", k, k ? "0.64" : "1.00", k == 2 || k == 7 ? " font first" : "", k == 3 ? " dx" : k == 4 || k == 8 ? " glyphs dx" : k == 5 || k == 9 ? " glyphs dx clipped" : ""); 
        box(d, n); printf("      mode %d, extent %ld x %ld, height %ld, transform m11 %d/1000 dx %d\n", adv, z.cx, z.cy, tm.tmHeight, (int)(q.eM11 * 1000), (int)q.eDx); SelectObject(d, old);
    }
    return 0;
}
