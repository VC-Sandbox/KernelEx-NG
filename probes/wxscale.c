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
    /* what must follow the scale: nested SaveDC, a scrolled page, a vertical font, unequal scales, the default height, a reused screen DC */
    for (k = 0; k < 7; k++) {
        XFORM o = { 0.64f, 0, 0, 0.64f, 20, 10 }; HFONT f2 = f; int sv; static const char *const what[7] = { "second block after SaveDC/RestoreDC", "window origin 0,10 (10 higher)", "viewport moved by 5,5 afterwards", "font angle 90", "0.64 x 1.0", "font height 0", "after RestoreDC to no transform" };
        PatBlt(d, 0, 0, 300, 100, WHITENESS); sv = SaveDC(d); SetGraphicsMode(d, GM_ADVANCED);
        if (k == 3) { f2 = CreateFontA(-30, 0, 900, 900, 400, 0, 0, 0, 0, 0, 0, 0, 0, "Arial"); o.eDx = 40; o.eDy = 80; }
        if (k == 4) o.eM22 = 1;
        if (k == 5) f2 = CreateFontA(0, 0, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0, "Arial");
        SetWorldTransform(d, &o); SelectObject(d, f2); SetBkMode(d, TRANSPARENT);
        if (k == 0) { int s2 = SaveDC(d); ExtTextOutW(d, 200, 0, 0, NULL, t, 1, NULL); RestoreDC(d, s2); PatBlt(d, 0, 0, 300, 100, WHITENESS); }
        if (k == 1) SetWindowOrgEx(d, 0, 10, NULL);
        if (k == 2) OffsetViewportOrgEx(d, 5, 5, NULL);
        if (k == 6) { RestoreDC(d, sv); sv = SaveDC(d); SelectObject(d, f2); SetBkMode(d, TRANSPARENT); }
        ExtTextOutW(d, 0, 0, 0, NULL, t, 4, dx); RestoreDC(d, sv); box(d, what[k]);
    }
    return 0;
}
