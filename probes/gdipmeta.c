/* gdipmeta.c - KernelEx-NG probe: a metafile (EMF, EMF+, WMF; whole or damaged) through one GDI+ DLL.
 *   GDIPMETA.EXE gdiplus.dll picture log
 * Loads it, draws it three times into a white 320 x 240 bitmap and notes the results, what is drawn (pixels in the left and the right half,
 * a sum), the memory that is gone afterwards and the state of the heap. One file per process; it ends itself after 15 seconds.
 * build: i686-w64-mingw32-gcc -O1 -w -s -o GDIPMETA.EXE gdipmeta.c */
#include <windows.h>
#include <stdio.h>
#include <string.h>
typedef struct { UINT32 ver; void *cb; BOOL a, b; } GSI;
static HMODULE g; static FILE *o; static DWORD bits[320 * 240];
#define G(n) ((int (WINAPI *)())GetProcAddress(g, #n))
static DWORD WINAPI dog(void *x) { Sleep(15000); fprintf(o, " HANG\n"); fclose(o); TerminateProcess(GetCurrentProcess(), 78); return 0; }
static DWORD left(void) { MEMORYSTATUS s; s.dwLength = sizeof s; GlobalMemoryStatus(&s); return (s.dwAvailPageFile + s.dwAvailPhys) / 1024; }
int main(int c, char **v)
{
    GSI si = { 1 }; ULONG_PTR t; WCHAR w[300]; void *img = NULL, *bm = NULL, *gr = NULL; int i, k, l = 0, r = 0, st; DWORD id, sum = 0, a; UINT x = 0, y = 0;
    if (c < 4) return printf("gdipmeta gdiplus.dll picture log\n");
    SetErrorMode(0x8003); o = fopen(v[3], "a"); fprintf(o, "%-14s", strrchr(v[2], '\\') ? strrchr(v[2], '\\') + 1 : v[2]); fflush(o);
    CloseHandle(CreateThread(NULL, 0, dog, NULL, 0, &id)); g = LoadLibraryA(v[1]); G(GdiplusStartup)(&t, &si, NULL);
    MultiByteToWideChar(CP_ACP, 0, v[2], -1, w, 300); st = G(GdipLoadImageFromFile)(w, &img); fprintf(o, " load %d", st); fflush(o);
    if (!st) {
        G(GdipGetImageWidth)(img, &x); G(GdipGetImageHeight)(img, &y); fprintf(o, " %ux%u", x, y); a = left();
        G(GdipCreateBitmapFromScan0)(320, 240, 1280, 0x26200A, bits, &bm); G(GdipGetImageGraphicsContext)(bm, &gr);
        for (k = 0; k < 3; k++) {
            for (i = 0; i < 320 * 240; i++) bits[i] = 0xFFFFFFFF;
            fprintf(o, " draw %d", G(GdipDrawImageRectI)(gr, img, 0, 0, 320, 240)); fflush(o);
        }
        G(GdipFlush)(gr, 1);
        for (i = 0; i < 320 * 240; i++) { sum = (sum << 5 | sum >> 27) ^ bits[i]; if ((bits[i] & 0xFFFFFF) != 0xFFFFFF) { if (i % 320 < 160) l++; else r++; } }
        fprintf(o, " left %d right %d sum %08lx lost %ld KB", l, r, sum, (long)(a - left()));
        G(GdipDeleteGraphics)(gr); G(GdipDisposeImage)(bm); G(GdipDisposeImage)(img);
    }
    fprintf(o, " heap %s\n", HeapValidate(GetProcessHeap(), 0, NULL) ? "ok" : "BAD"); fclose(o); ExitProcess(0);
}
