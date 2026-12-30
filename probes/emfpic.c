/* emfpic.c - EMFPIC.EXE out {file.emf} : a metafile played into a new compatible bitmap, as Edge Update draws its window (twice the size, then
 * StretchBlt HALFTONE to half). Counts what the bitmap holds. NT: new bitmaps are black, the picture is white with a blue part.
 * i686-w64-mingw32-gcc -O2 -o EMFPIC.EXE emfpic.c -mwindows -Wl,--major-subsystem-version,6 -Wl,--minor-subsystem-version,0 */
#include <windows.h>
#include <stdio.h>
static FILE *f; static int bad;
static int nrec; static int CALLBACK er(HDC dc, HANDLETABLE *t, const ENHMETARECORD *r, int n, LPARAM lp)
{ BOOL k; SetLastError(0); k = PlayEnhMetaFileRecord(dc, t, r, n); if (!k) fprintf(f, "    record %d type %lu size %lu: refused, error %lu\n", nrec, r->iType, r->nSize, GetLastError()); if (!k && r->iType == EMR_POLYGON) { const EMRPOLYGON *q = (const EMRPOLYGON *)r; SetLastError(0); k = Polygon(dc, (const POINT *)q->aptl, q->cptl); fprintf(f, "      Polygon itself: %d error %lu, %lu points %ld,%ld %ld,%ld\n", k, GetLastError(), q->cptl, q->aptl[0].x, q->aptl[0].y, q->aptl[1].x, q->aptl[1].y); }
  nrec++; return 1; }
static void count(HDC dc, int w, int h, const char *n, int want)
{
    int x, y, wh = 0, bl = 0, bk = 0, o = 0;
    for (y = 1; y < h; y += h / 40) for (x = 1; x < w; x += w / 40) { COLORREF c = GetPixel(dc, x, y);
        if (c == 0xffffff) wh++; else if (abs(GetRValue(c) - 0x17) < 10 && abs(GetGValue(c) - 0x3a) < 10 && abs(GetBValue(c) - 0x73) < 10) bl++; else if (!c) bk++; else o++; }
    { int ok = want ? wh + bl > 1500 && !o : !o && !wh; bad += !ok; fprintf(f, "%s %s: white %d blue %d black %d other %d\n", ok ? "PASS" : "FAIL", n, wh, bl, bk, o); }
}
int WINAPI WinMain(HINSTANCE a, HINSTANCE b, LPSTR c, int s)
{
    static const int sz[3][2] = { { 200, 150 }, { 982, 448 }, { 1964, 896 } }; int i; char *bits; DWORD n; HANDLE h; HENHMETAFILE e; HDC sc = GetDC(NULL);
    f = fopen(__argv[1], "w"); setvbuf(f, NULL, _IONBF, 0);
    h = CreateFileA(__argv[2], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL); n = GetFileSize(h, NULL); bits = malloc(n); ReadFile(h, bits, n, &n, NULL); CloseHandle(h);
    e = SetEnhMetaFileBits(n, (BYTE *)bits); fprintf(f, "metafile %p, %d bits per pixel\n", e, GetDeviceCaps(sc, BITSPIXEL));
    for (i = 0; i < 3; i++) {
        int w = sz[i][0], y = sz[i][1]; RECT r = { 0, 0, w, y }; BOOL p; char t[80]; HDC d = CreateCompatibleDC(sc), d2 = CreateCompatibleDC(sc);
        /* leave rubbish in memory first */
        { HBITMAP q = CreateCompatibleBitmap(sc, w, y); HGDIOBJ o = SelectObject(d, q); RECT z = r; HBRUSH g = CreateSolidBrush(0x33cc55); FillRect(d, &z, g); DeleteObject(g); SelectObject(d, o); DeleteObject(q); }
        { HBITMAP q = CreateCompatibleBitmap(sc, w, y), q2 = CreateCompatibleBitmap(sc, w / 2, y / 2); HGDIOBJ o = SelectObject(d, q), o2 = SelectObject(d2, q2);
          fprintf(f, "%d x %d: bitmap %p\n", w, y, q);
          sprintf(t, "new bitmap %d", i); count(d, w, y, t, 0);
          SetLastError(0); p = PlayEnhMetaFile(d, e, &r); fprintf(f, "  play %d error %lu\n", p, GetLastError()); if (!p && !i) { nrec = 0; SetLastError(0); p = EnumEnhMetaFile(d, e, er, NULL, &r); fprintf(f, "  by records: %d, %d records, error %lu\n", p, nrec, GetLastError()); } sprintf(t, "picture %d", i); count(d, w, y, t, 1);
          SetStretchBltMode(d2, HALFTONE); p = StretchBlt(d2, 0, 0, w / 2, y / 2, d, 0, 0, w, y, SRCCOPY); fprintf(f, "  stretch %d\n", p); sprintf(t, "half size %d", i); count(d2, w / 2, y / 2, t, 1);
          SelectObject(d, o); SelectObject(d2, o2); DeleteObject(q); DeleteObject(q2); }
        DeleteDC(d); DeleteDC(d2);
    }
    fprintf(f, "failed %d\n", bad); return bad;
}
