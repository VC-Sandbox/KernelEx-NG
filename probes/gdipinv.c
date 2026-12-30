/* gdipinv.c - GDIPINV <gdiplus.dll path> <out>: which small matrices GDI+ calls invertible, and their inverse. Run it on Microsoft's GDI+
 * and on KernelEx-NG's and compare. PowerPoint's PDF export draws in EMU: 1/1524 of a pixel at 600 dpi, a determinant of 4e-7. */
#include <windows.h>
#include <stdio.h>
#include <math.h>
typedef struct { UINT32 ver; void *cb; BOOL a, b; } GSI;
int main(int c, char **v)
{
    HMODULE g = LoadLibraryA(v[1]); FILE *o = fopen(v[2], "w"); GSI s = { 1, 0, 0, 0 }; ULONG_PTR t; int i, k; char p[MAX_PATH];
    int (WINAPI *st)(ULONG_PTR *, GSI *, void *) = (void *)GetProcAddress(g, "GdiplusStartup"); int (WINAPI *cm)(FLOAT, FLOAT, FLOAT, FLOAT, FLOAT, FLOAT, void **) = (void *)GetProcAddress(g, "GdipCreateMatrix2");
    int (WINAPI *in)(void *) = (void *)GetProcAddress(g, "GdipInvertMatrix"), (WINAPI *is)(void *, BOOL *) = (void *)GetProcAddress(g, "GdipIsMatrixInvertible"), (WINAPI *ge)(void *, FLOAT *) = (void *)GetProcAddress(g, "GdipGetMatrixElements");
    GetModuleFileNameA(g, p, sizeof p); fprintf(stderr, "%s\n", p); st(&t, &s, NULL);
    for (k = 0; k < 7; k++) for (i = 0; i < 24; i++) {
        double f = pow(10, -i / 2.0) * 3; void *m = NULL; BOOL b = -1; int r; FLOAT e[6] = { 0 };
        if (k == 0) cm(f, f, -f, f, 5, 7, &m);                                /* 45 degrees */
        if (k == 1) cm(0, f, -f, 0, 0, 0, &m);                                /* 90 degrees */
        if (k == 2) cm(f, f, f * 1.001, f, 0, 0, &m);                         /* nearly flat */
        if (k == 3) cm(f, 0, 0, f, 5, 7, &m);
        if (k == 4) cm(f, 0.001 * f, 0, f, 0, 0, &m);
        if (k == 5) cm(1, 1, 1, 1 + f * 1e-3, 0, 0, &m);                      /* from regular to singular */
        if (k == 6) cm(1000, 1000, 1000, 1000 + f, 0, 0, &m);
        is(m, &b); r = in(m); ge(m, e);
        fprintf(o, "%d %2d f %.3g: %d inv %d: %.5g %.5g %.5g %.5g %.5g %.5g\n", k, i, f, b, r, e[0], e[1], e[2], e[3], e[4], e[5]);
    }
    fclose(o); return 0;
}
