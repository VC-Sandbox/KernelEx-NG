/* gdiprec.c - KernelEx-NG probe: a picture drawn into a metafile that is recorded as plain EMF, as Office's picture converters do it.
 *   GDIPREC.EXE gdiplus.dll picture out.emf [x y width height [alpha]]
 * alpha: the picture's left half is made half transparent, the top quarter clear. The EMF is written to out.emf; C:\GREC.TXT gets the
 * status of every call, the frame and the list of records.
 * build: i686-w64-mingw32-gcc -O1 -w -s -o GDIPREC.EXE gdiprec.c -lgdi32 -luser32 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
typedef int (WINAPI *F)();
static FILE *o;
static int CALLBACK rec(HDC d, HANDLETABLE *t, const ENHMETARECORD *r, int n, LPARAM p)
{
    const LONG *q = (const LONG *)r->dParm; int i;
    fprintf(o, "  %lu (%lu):", r->iType, r->nSize); for (i = 0; i < 24 && 8 + 4 * i < (int)r->nSize; i++) fprintf(o, " %lx", q[i]); fprintf(o, "\n"); return 1;
}
int main(int c, char **v)
{
    HMODULE m = LoadLibraryA(v[1]); DWORD tok, in[4] = {1}, w = 0, h = 0; void *b = 0, *mf = 0, *g = 0; HENHMETAFILE e = 0; int s[8] = {0}, x = 0, y = 0, W, H; WCHAR f[260]; HDC d = GetDC(0); BYTE *p; UINT n;
#define G(name) ((F)GetProcAddress(m, name))
    o = fopen("C:\\GREC.TXT", "a"); SetErrorMode(0x8003); G("GdiplusStartup")(&tok, in, 0); MultiByteToWideChar(0, 0, v[2], -1, f, 260);
    s[0] = G("GdipCreateBitmapFromFile")(f, &b); G("GdipGetImageWidth")(b, &w); G("GdipGetImageHeight")(b, &h); W = w; H = h;
    if (c > 7) { x = atoi(v[4]); y = atoi(v[5]); W = atoi(v[6]); H = atoi(v[7]); }
    if (c > 8) {
        void *a = 0; UINT i, j; G("GdipCloneBitmapAreaI")(0, 0, w, h, 0x26200A, b, &a); b = a;
        for (j = 0; j < h; j++) for (i = 0; i < w; i++) { DWORD px; G("GdipBitmapGetPixel")(b, i, j, &px); px &= 0xFFFFFF; px |= j < h / 4 ? 0 : i < w / 2 ? 0x80000000 : 0xFF000000; G("GdipBitmapSetPixel")(b, i, j, px); }
    }
    s[1] = G("GdipRecordMetafile")(d, 3, 0, 7, 0, &mf); s[2] = G("GdipGetImageGraphicsContext")(mf, &g);
    s[3] = G("GdipDrawImageRectRectI")(g, b, x, y, W, H, 0, 0, w, h, 2, 0, 0, 0); s[4] = G("GdipDeleteGraphics")(g); s[5] = G("GdipGetHemfFromMetafile")(mf, &e);
    fprintf(o, "%s %s %lux%lu to %d,%d %dx%d: load %d record %d graphics %d draw %d end %d emf %d\n", v[1], v[2], w, h, x, y, W, H, s[0], s[1], s[2], s[3], s[4], s[5]);
    if (e) { n = GetEnhMetaFileBits(e, 0, 0); p = malloc(n); GetEnhMetaFileBits(e, n, p); { FILE *t = fopen(v[3], "wb"); fwrite(p, 1, n, t); fclose(t); } EnumEnhMetaFile(0, e, (ENHMFENUMPROC)rec, 0, 0); }
    fclose(o); return 0;
}
