/* gdipbad.c - KernelEx-NG probe: GDI+ pens that must neither hang, crash nor eat the memory.
 * Every case runs in its own process with a time limit, in a 24-bit DC and in a 32-bit bitmap (200 x 200).
 *   GDIPBAD.EXE gdiplus.dll result.txt        one line per case: status, time, pixels, box
 * Cases found with Office 2010 (0: a dashed line in an enhanced metafile, 1 to 8: equal points) and beside it: points that are not
 * numbers, very large ones, tiny dashes, pens smaller than a world unit. Compare with Microsoft's file (GDI+ 5.2.6001 needs 9 and 13
 * seconds for cases 9 and 24); HANG and CRASH are errors in ours.
 * build: i686-w64-mingw32-gcc -O2 -march=i686 -o GDIPBAD.EXE gdipbad.c -lgdi32 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#define LIMIT 20000
#define SIZE 200
#define N(a) (int)(sizeof(a) / sizeof(a[0]))
typedef struct { UINT32 version; void *callback; BOOL a, b; } STARTUP;
static HMODULE dll;
static int status;
#define G(name) ((int (WINAPI *)())GetProcAddress(dll, #name))
#define F(x) (*(DWORD *)&(float){ (float)(x) })          /* a float argument */
#define T(call) do { int r = (call); if (!status) status = r; } while (0)
#define NAN_ F(0.0f / zero)
#define INF_ F(1.0f / zero)
static volatile float zero = 0.0f;
enum { WORLD = 0, PIXEL = 2, INCH = 4, MM = 6 };

static void *pen_(float width, int unit) { void *pen = NULL; T(G(GdipCreatePen1)(0xFF000000, F(width), unit, &pen)); return pen; }
static void lines(void *gr, void *pen, const float *xy, int n) { T(G(GdipDrawLines)(gr, pen, xy, n)); }
static void caps(void *pen, int cap) { G(GdipSetPenStartCap)(pen, cap); G(GdipSetPenEndCap)(pen, cap); }
static void line(void *gr, void *pen, float x0, float y0, float x1, float y1) { float p[4] = { x0, y0, x1, y1 }; lines(gr, pen, p, 2); }

static const char *const names[] = {
    "dashed arrow, metafile", "round caps, first point twice", "round caps, last point twice", "round caps, one point", "arrow, one point",
    "thin arrow, one point", "round caps, point, wide", "round join, middle point twice", "polygon, point twice", "dashes 1e-5",
    "dashes 1e-3", "NaN control point", "infinite control point", "thin, NaN control point", "infinite rectangle", "pen 1e9, round caps",
    "pen NaN", "pen infinite", "scale 1e10", "scale 0", "line 2e9, thin", "line 2e9, pen 3", "arc, NaN width", "dashed line 4e5",
    "dashed ellipse 2e7", "odd dashes 2", "odd dashes 3 1 2", "inch, pen .02", "mm ellipse, pen .5", "scale 100, pen .05", "scale 100, dashed",
    "scale 1e4 ellipse, pen 5e-4", "inch arrow, pen .05", "dash offset 1.5", "300 ellipses, pen 3" };

static void draw(int c, void *gr)
{
    static const float first[] = { 50,50, 50,50, 120,120 }, last[] = { 50,50, 120,120, 120,120 }, mid[] = { 50,50, 120,120, 120,120, 30,150 };
    static const float tiny[] = { 1e-5f, 1e-5f }, small[] = { 1e-3f, 1e-3f }, two[] = { 2 }, three[] = { 3, 1, 2 }, custom[] = { 4, 3 };
    void *pen, *meta = NULL, *mg; int i; HDC dc;
    switch (c) {
    case 0: {
        float frame[4] = { 0, 0, 200, 200 };
        dc = GetDC(NULL); T(G(GdipRecordMetafile)(dc, 4 /* EmfTypeEmfPlusOnly */, frame, PIXEL, NULL, &meta)); ReleaseDC(NULL, dc);
        if (!meta) break;
        T(G(GdipGetImageGraphicsContext)(meta, &mg)); pen = pen_(3, WORLD); G(GdipSetPenDashArray)(pen, custom, 2); caps(pen, 0x14);
        line(mg, pen, 20, 20, 150, 120); G(GdipDeletePen)(pen); G(GdipDeleteGraphics)(mg);
        T(G(GdipDrawImageRect)(gr, meta, F(0), F(0), F(200), F(200))); G(GdipDisposeImage)(meta); break; }
    case 1: pen = pen_(9, PIXEL); caps(pen, 2); lines(gr, pen, first, 3); break;
    case 2: pen = pen_(9, PIXEL); caps(pen, 2); lines(gr, pen, last, 3); break;
    case 3: pen = pen_(3, PIXEL); caps(pen, 2); line(gr, pen, 50, 50, 50, 50); break;
    case 4: pen = pen_(3, PIXEL); caps(pen, 0x12); line(gr, pen, 50, 50, 50, 50); break;
    case 5: pen = pen_(1, PIXEL); caps(pen, 0x12); line(gr, pen, 50, 50, 50, 50); break;
    case 6: pen = pen_(9, PIXEL); caps(pen, 2); line(gr, pen, 50, 50, 50, 50); break;
    case 7: pen = pen_(6, PIXEL); G(GdipSetPenLineJoin)(pen, 2); lines(gr, pen, mid, 4); break;
    case 8: pen = pen_(6, PIXEL); G(GdipSetPenLineJoin)(pen, 2); T(G(GdipDrawPolygon)(gr, pen, mid, 4)); break;
    case 9: pen = pen_(2, PIXEL); G(GdipSetPenDashArray)(pen, tiny, 2); line(gr, pen, 10, 50, 180, 50); break;
    case 10: pen = pen_(2, PIXEL); G(GdipSetPenDashArray)(pen, small, 2); line(gr, pen, 10, 50, 180, 50); break;
    case 11: pen = pen_(3, PIXEL); T(G(GdipDrawBezier)(gr, pen, F(10), F(10), NAN_, F(50), F(100), F(20), F(150), F(150))); break;
    case 12: pen = pen_(3, PIXEL); T(G(GdipDrawBezier)(gr, pen, F(10), F(10), INF_, F(50), F(100), F(20), F(150), F(150))); break;
    case 13: pen = pen_(1, PIXEL); T(G(GdipDrawBezier)(gr, pen, F(10), F(10), NAN_, F(50), F(100), F(20), F(150), F(150))); break;
    case 14: pen = pen_(3, PIXEL); T(G(GdipDrawRectangle)(gr, pen, F(-1e30f), F(50), F(2e30f), F(1e30f))); break;
    case 15: pen = pen_(1e9f, PIXEL); caps(pen, 2); line(gr, pen, 10, 50, 180, 50); break;
    case 16: pen = pen_(0.0f / zero, PIXEL); line(gr, pen, 10, 50, 180, 50); break;
    case 17: pen = pen_(1.0f / zero, PIXEL); line(gr, pen, 10, 50, 180, 50); break;
    case 18: G(GdipScaleWorldTransform)(gr, F(1e10f), F(1e10f), 0); pen = pen_(5, WORLD); T(G(GdipDrawEllipse)(gr, pen, F(10), F(50), F(180), F(50))); break;
    case 19: G(GdipScaleWorldTransform)(gr, F(0), F(0), 0); pen = pen_(5, WORLD); T(G(GdipDrawEllipse)(gr, pen, F(10), F(50), F(180), F(50))); break;
    case 20: pen = pen_(1, PIXEL); line(gr, pen, -1e9f, 50, 1e9f, 60); break;
    case 21: pen = pen_(3, PIXEL); line(gr, pen, -1e9f, 50, 1e9f, 60); break;
    case 22: pen = pen_(3, PIXEL); T(G(GdipDrawArc)(gr, pen, F(10), F(10), NAN_, F(100), F(0), F(200))); break;
    case 23: pen = pen_(2, PIXEL); G(GdipSetPenDashStyle)(pen, 1); line(gr, pen, -200000, 50, 200000, 50); break;
    case 24: pen = pen_(3, PIXEL); G(GdipSetPenDashStyle)(pen, 1); T(G(GdipDrawEllipse)(gr, pen, F(-1e7f), F(50), F(2e7f), F(1e7f))); break;
    case 25: pen = pen_(3, PIXEL); T(G(GdipSetPenDashArray)(pen, two, 1)); line(gr, pen, 10, 50, 180, 50); break;
    case 26: pen = pen_(3, PIXEL); T(G(GdipSetPenDashArray)(pen, three, 3)); line(gr, pen, 10, 50, 180, 50); break;
    case 27: G(GdipSetPageUnit)(gr, INCH); pen = pen_(.02f, WORLD); T(G(GdipDrawRectangle)(gr, pen, F(.3f), F(.3f), F(1.2f), F(1.0f))); break;
    case 28: G(GdipSetPageUnit)(gr, MM); pen = pen_(.5f, WORLD); T(G(GdipDrawEllipse)(gr, pen, F(5), F(5), F(35), F(30))); break;
    case 29: G(GdipScaleWorldTransform)(gr, F(100), F(100), 0); pen = pen_(.05f, WORLD); T(G(GdipDrawRectangle)(gr, pen, F(.3f), F(.3f), F(1.2f), F(1.0f))); break;
    case 30: G(GdipScaleWorldTransform)(gr, F(100), F(100), 0); pen = pen_(.05f, WORLD); G(GdipSetPenDashStyle)(pen, 1); line(gr, pen, .3f, .3f, 1.6f, 1.0f); break;
    case 31: G(GdipScaleWorldTransform)(gr, F(1e4f), F(1e4f), 0); pen = pen_(5e-4f, WORLD); T(G(GdipDrawEllipse)(gr, pen, F(1e-3f), F(1e-3f), F(1.5e-2f), F(1.5e-2f))); break;
    case 32: G(GdipSetPageUnit)(gr, INCH); pen = pen_(.05f, WORLD); G(GdipSetPenEndCap)(pen, 0x14); line(gr, pen, .3f, .3f, 1.5f, 1.0f); break;
    case 33: pen = pen_(4, PIXEL); G(GdipSetPenDashStyle)(pen, 1); G(GdipSetPenDashOffset)(pen, F(1.5f)); line(gr, pen, 10, 50, 180, 50); break;
    case 34: pen = pen_(3, PIXEL); for (i = 0; i < 300; i++) T(G(GdipDrawEllipse)(gr, pen, F(10), F(20), F(180), F(150))); break;
    }
}

static int child(const char *name, const char *out, int c, int bitmap)
{
    static BYTE mem[SIZE * SIZE * 4]; BYTE *bits = mem; void *gr, *bmp; HDC dc; STARTUP si = { 1 }; ULONG_PTR token; DWORD t; FILE *f;
    int x, y, n = 0, l = SIZE, top = SIZE, r = 0, b = 0, bytes = 4;
    SetErrorMode(3); dll = LoadLibraryA(name);
    if (!dll || G(GdiplusStartup)(&token, &si, NULL)) return 7;
    memset(mem, 255, sizeof(mem));
    if (bitmap) { G(GdipCreateBitmapFromScan0)(SIZE, SIZE, SIZE * 4, 0x26200A, mem, &bmp); G(GdipGetImageGraphicsContext)(bmp, &gr); }
    else {
        BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), SIZE, -SIZE, 1, 24 } };
        dc = CreateCompatibleDC(0); bytes = 3; SelectObject(dc, CreateDIBSection(dc, &bi, 0, (void **)&bits, 0, 0));
        PatBlt(dc, 0, 0, SIZE, SIZE, WHITENESS); G(GdipCreateFromHDC)(dc, &gr);
    }
    G(GdipSetPageUnit)(gr, PIXEL); t = GetTickCount(); draw(c, gr); GdiFlush(); t = GetTickCount() - t;
    for (y = 0; y < SIZE; y++) for (x = 0; x < SIZE; x++) {
        const BYTE *p = bits + (y * SIZE + x) * bytes;
        if ((p[0] & p[1] & p[2]) != 255) { n++; if (x < l) l = x; if (x > r) r = x; if (y < top) top = y; if (y > b) b = y; }
    }
    f = fopen(out, "a"); fprintf(f, "%2d %-30s %s st %2d %5lu ms %6d px l %3d t %3d r %3d b %3d\n", c, names[c], bitmap ? "bmp" : "dc ", status, t, n, l, top, r, b); fclose(f);
    return 0;
}

int main(int argc, char **argv)
{
    int c, bitmap, bad = 0; FILE *f;
    if (argc == 5) { ExitProcess(child(argv[1], argv[2], atoi(argv[3]), atoi(argv[4]))); }
    if (argc != 3) { puts("GDIPBAD gdiplus.dll result.txt"); return 1; }
    fclose(fopen(argv[2], "w"));
    for (c = 0; c < N(names); c++) for (bitmap = 0; bitmap < 2; bitmap++) {
        char cmd[600]; STARTUPINFOA si = { sizeof(si) }; PROCESS_INFORMATION pi; DWORD code = 0; const char *what = NULL;
        sprintf(cmd, "\"%s\" \"%s\" \"%s\" %d %d", argv[0], argv[1], argv[2], c, bitmap);
        if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 9;
        if (WaitForSingleObject(pi.hProcess, LIMIT)) { what = "HANG"; TerminateProcess(pi.hProcess, 99); WaitForSingleObject(pi.hProcess, 5000); }
        else if (GetExitCodeProcess(pi.hProcess, &code) && code) what = "CRASH";
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        if (what) { bad++; f = fopen(argv[2], "a"); fprintf(f, "%2d %-30s %s %s %lx\n", c, names[c], bitmap ? "bmp" : "dc ", what, code); fclose(f); }
    }
    f = fopen(argv[2], "a"); fprintf(f, "%d hang or crash\n", bad); fclose(f);
    return bad != 0;
}
