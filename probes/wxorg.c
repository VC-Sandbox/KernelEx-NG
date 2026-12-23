/* wxorg.c - probe: world transform and viewport origin. What does a DC say and where does a point land when both change, when the DC's handle is
 * used again, when many DCs have a transform. Run with a KernelEx NT mode; compare with Windows NT (or Wine). Prints no handles, so two outputs can
 * be compared line by line. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
static XFORM of(double s, double x, double y) { XFORM f; f.eM11 = f.eM22 = (float)s; f.eM12 = f.eM21 = 0; f.eDx = (float)x; f.eDy = (float)y; return f; }
static void show(HDC d, const char *n)
{
    XFORM x; POINT o = { -99, -99 }, p = { 10, 10 }; int g; memset(&x, 0, sizeof x); g = GetWorldTransform(d, &x); GetViewportOrgEx(d, &o); LPtoDP(d, &p, 1);
    printf("%-44s %d x%d %d,%d origin %ld,%ld 10,10 at %ld,%ld\n", n, g, (int)(x.eM11 * 100), (int)x.eDx, (int)x.eDy, o.x, o.y, p.x, p.y); fflush(stdout);
}
static void sets(HDC d, double s, double x, double y) { XFORM f = of(s, x, y); SetWorldTransform(d, &f); }
static void mods(HDC d, double s, double x, double y, DWORD m) { XFORM f = of(s, x, y); ModifyWorldTransform(d, &f, m); }
static void idt(HDC d) { ModifyWorldTransform(d, NULL, MWT_IDENTITY); }
static HDC mem(HBITMAP *b, HGDIOBJ *o) { HDC d = CreateCompatibleDC(NULL); *b = CreateBitmap(50, 50, 1, 1, NULL); *o = SelectObject(d, *b); SetGraphicsMode(d, GM_ADVANCED); return d; }
static LONG g_bad, g_rounds; static DWORD g_end;
static DWORD WINAPI thr(LPVOID p)
{
    int k = (int)(INT_PTR)p;
    while (GetTickCount() < g_end) {
        HDC d = CreateCompatibleDC(NULL); XFORM x; POINT o; SetGraphicsMode(d, GM_ADVANCED); SetViewportOrgEx(d, k, 7, NULL); sets(d, 1, 20 + k, 10); memset(&x, 0, sizeof x); GetWorldTransform(d, &x);
        if ((int)x.eDx != 20 + k || (int)x.eDy != 10) InterlockedIncrement(&g_bad);
        idt(d); GetViewportOrgEx(d, &o); if (o.x != k || o.y != 7) InterlockedIncrement(&g_bad); DeleteDC(d); InterlockedIncrement(&g_rounds);
    }
    return 0;
}
int main(int argc, char **argv)
{
    HBITMAP b; HGDIOBJ ob; HDC d; int i, k; POINT o; char t[80]; WNDCLASSA c; HWND w; static HDC many[300]; int bad;
#define NEW d = mem(&b, &ob); SetViewportOrgEx(d, 10, 10, NULL)
#define END(n) show(d, n); SelectObject(d, ob); DeleteObject(b); DeleteDC(d)
    NEW; END("untouched");
    NEW; sets(d, 1, 20, 10); END("offset 20,10");
    NEW; sets(d, 1, 20, 10); OffsetViewportOrgEx(d, 3, 4, &o); printf("  old %ld,%ld\n", o.x, o.y); END("offset, origin moved 3,4");
    NEW; sets(d, 1, 20, 10); OffsetViewportOrgEx(d, 3, 4, NULL); idt(d); END("  then identity");
    NEW; sets(d, 1, 20, 10); SetViewportOrgEx(d, 5, 6, &o); printf("  old %ld,%ld\n", o.x, o.y); END("offset, origin set to 5,6");
    NEW; sets(d, 1, 20, 10); SetViewportOrgEx(d, 5, 6, NULL); idt(d); END("  then identity");
    NEW; sets(d, 1, 20, 10); GetViewportOrgEx(d, &o); SetViewportOrgEx(d, o.x + 1, o.y + 1, NULL); idt(d); END("origin read, +1, set, identity");
    NEW; sets(d, 2, 20, 10); SetViewportOrgEx(d, 5, 6, NULL); END("scale 2, origin set to 5,6");
    NEW; sets(d, 2, 20, 10); SetViewportOrgEx(d, 5, 6, NULL); sets(d, 1, 1, 1); END("  then offset 1,1");
    NEW; sets(d, 1, -10, -10); show(d, "offset -10,-10 (the sum is 0,0)"); idt(d); END("  then identity");
    NEW; sets(d, 1, 20, 10); SetViewportOrgEx(d, -20, -10, NULL); show(d, "origin -20,-10 (the sum is 0,0)"); idt(d); END("  then identity");
    NEW; sets(d, 1, 20, 10); SetViewportOrgEx(d, 0, 0, NULL); show(d, "offset, origin set to 0,0"); idt(d); END("  then identity");
    NEW; k = SaveDC(d); sets(d, 1, 20, 10); OffsetViewportOrgEx(d, 3, 4, NULL); RestoreDC(d, k); END("SaveDC, all that, RestoreDC");
    NEW; sets(d, 1, 20, 10); SaveDC(d); OffsetViewportOrgEx(d, 3, 4, NULL); sets(d, 2, 1, 1); RestoreDC(d, -1); show(d, "inside a transform"); idt(d); END("  then identity");
    NEW; sets(d, 1, 20, 10); OffsetViewportOrgEx(d, 3, 4, NULL); SaveDC(d); sets(d, 2, 1, 1); RestoreDC(d, -1); idt(d); END("moved before SaveDC, identity");
    NEW; sets(d, 1, 20, 10); mods(d, 1, 5, 5, MWT_LEFTMULTIPLY); OffsetViewportOrgEx(d, 3, 4, NULL); show(d, "multiplied, moved"); idt(d); END("  then identity");
    NEW; sets(d, 2, 20, 10); mods(d, 1, 5, 5, MWT_LEFTMULTIPLY); END("scale 2, offset 5,5 on the left");
    NEW; sets(d, 2, 20, 10); mods(d, 1, 5, 5, MWT_RIGHTMULTIPLY); END("scale 2, offset 5,5 on the right");
    NEW; for (i = 0; i < 5; i++) { sets(d, 1, 20, 10); OffsetViewportOrgEx(d, 3, 0, NULL); idt(d); OffsetViewportOrgEx(d, -3, 0, NULL); } END("5 rounds of +3, -3");
    NEW; for (i = 0; i < 6; i++) { sets(d, 1, 20, 10); OffsetViewportOrgEx(d, 0, 5, NULL); show(d, "scrolled painting"); OffsetViewportOrgEx(d, 0, -5, NULL); idt(d); } END("  at the end");
    NEW; for (i = 0; i < 6; i++) { sets(d, 1, 20, 10); GetViewportOrgEx(d, &o); SetViewportOrgEx(d, o.x, o.y + 1, NULL); idt(d); } END("6 rounds of read, +1, set");
    /* handles used again */
    for (i = 0; i < 3; i++) { d = GetDC(NULL); SetGraphicsMode(d, GM_ADVANCED); sprintf(t, "screen DC %d", i); show(d, t); sets(d, i ? 3 : 1, 50, 40); ReleaseDC(NULL, d); }
    d = GetDC(NULL); SetGraphicsMode(d, GM_ADVANCED); mods(d, 1, 0, 0, MWT_LEFTMULTIPLY); show(d, "screen DC, multiplied"); ReleaseDC(NULL, d);
    memset(&c, 0, sizeof c); c.lpfnWndProc = DefWindowProcA; c.hInstance = GetModuleHandleA(NULL); c.style = CS_OWNDC; c.lpszClassName = "wxorg"; RegisterClassA(&c);
    for (i = 0; i < 6; i++) {
        w = CreateWindowA("wxorg", "x", WS_POPUP, 0, 0, 50, 50, NULL, NULL, c.hInstance, NULL); d = GetDC(w); SetGraphicsMode(d, GM_ADVANCED); sprintf(t, "own DC %d", i); show(d, t);
        if (i == 1) mods(d, 0.64, 5, 5, MWT_LEFTMULTIPLY); else sets(d, i == 2 ? 3 : i == 3 ? 0.5 : i == 4 ? 0.64 : 1, i == 4 ? 0 : 50, i == 4 ? 0 : 40);
        ReleaseDC(w, d); d = GetDC(w); if (i != 1) { sprintf(t, "  taken again"); show(d, t); } DestroyWindow(w);
    }
    for (i = 0; i < 3; i++) { HENHMETAFILE e; d = CreateEnhMetaFileA(NULL, NULL, NULL, NULL); SetGraphicsMode(d, GM_ADVANCED); sprintf(t, "metafile %d", i); show(d, t); sets(d, 1, 50, 40); e = CloseEnhMetaFile(d); DeleteEnhMetaFile(e); }
    /* many */
    for (k = 60; k <= 300; k += 80) {
        bad = 0; for (i = 0; i < k; i++) { many[i] = CreateCompatibleDC(NULL); if (!many[i]) { k = i; break; } SetGraphicsMode(many[i], GM_ADVANCED); sets(many[i], i % 3 ? 1 : 2, 20 + i, 10); }
        for (i = 0; i < k; i++) { XFORM x; memset(&x, 0, sizeof x); GetWorldTransform(many[i], &x); idt(many[i]); GetViewportOrgEx(many[i], &o); if ((int)x.eDx != 20 + i || (int)x.eM11 != (i % 3 ? 1 : 2) || o.x || o.y) bad++; DeleteDC(many[i]); }
        printf("%d DCs with a transform: %d wrong\n", k, bad);
    }
    { XFORM x = of(1, 0, 0); HBRUSH h = CreateSolidBrush(1); printf("a brush: %d %d %d\n", SetWorldTransform((HDC)h, &x), ModifyWorldTransform((HDC)h, NULL, MWT_IDENTITY), GetWorldTransform((HDC)h, &x)); DeleteObject(h); }
    { HANDLE h[8]; DWORD id; int sec = argc > 1 ? atoi(argv[1]) : 5; g_end = GetTickCount() + sec * 1000; for (i = 0; i < 8; i++) h[i] = CreateThread(NULL, 0, thr, (LPVOID)(INT_PTR)(i + 1), 0, &id); WaitForMultipleObjects(8, h, TRUE, INFINITE); printf("8 threads: %ld wrong\n", g_bad); fprintf(stderr, "%ld rounds\n", g_rounds); }
    return 0;
}
