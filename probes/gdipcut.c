/* gdipcut.c - KernelEx-NG probe: a picture file, whole or damaged, through one GDI+ DLL: result, size, time, and the colours of its rows.
 *   GDIPCUT.EXE gdiplus.dll picture [log]
 * For files that are cut short (GIF: which colour have the missing rows?) or damaged (JPEG with a wrong Huffman table: OLEAUT32's decoder
 * never came back). One file per process; the process ends itself after 15 seconds. The log is appended to.
 * build: i686-w64-mingw32-gcc -O1 -w -s -o GDIPCUT.EXE gdipcut.c -lole32 */
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
typedef struct { UINT32 ver; void *cb; BOOL a, b; } GSI;
static HMODULE g; static FILE *o;
#define G(n) ((int (WINAPI *)())GetProcAddress(g,#n))
static DWORD WINAPI dog(void *x) { Sleep(15000); fprintf(o, " HANG\n"); fclose(o); TerminateProcess(GetCurrentProcess(), 78); return 0; }
int main(int c, char **v)
{
    GSI si = {1}; ULONG_PTR tok; WCHAR name[300]; void *im = 0; UINT w = 0, h = 0, x, y, run = 0; int e; char now[20], last[20] = ""; DWORD t, id;
    o = fopen(c > 3 ? v[3] : "C:\\GFIX.TXT", "a"); SetErrorMode(0x8003); CoInitialize(0);
    if (!(g = LoadLibraryA(v[1]))) return 1;
    G(GdiplusStartup)(&tok, &si, 0); CreateThread(0, 0, dog, 0, 0, &id);
    MultiByteToWideChar(0, 0, v[2], -1, name, 300); t = GetTickCount(); e = G(GdipLoadImageFromFile)(name, &im);
    fprintf(o, "%s: load %d, %lu ms", v[2], e, GetTickCount() - t); fflush(o);
    if (!e) {
        G(GdipGetImageWidth)(im, &w); G(GdipGetImageHeight)(im, &h); fprintf(o, ", %ux%u, rows:", w, h);
        for (y = 0; y < h; y++, run++) {
            DWORD first = 0, p = 0; BOOL mixed = FALSE;
            for (x = 0; x < w; x++) { G(GdipBitmapGetPixel)(im, x, y, &p); if (!x) first = p; else if (p != first) mixed = TRUE; }
            if (mixed) strcpy(now, "mixed"); else sprintf(now, "%08lx", first);
            if (strcmp(now, last)) { if (y) fprintf(o, " x %u", run); fprintf(o, " %s", now); strcpy(last, now); run = 0; }
        }
        fprintf(o, " x %u", run);
        G(GdipDisposeImage)(im);
    }
    fprintf(o, "\n"); fclose(o); ExitProcess(0);
}
