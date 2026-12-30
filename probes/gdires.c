/* gdires.c - number of installed font faces and Windows 9x free System/GDI/USER resources (RSRC32.DLL, Resource Meter's
 * helper: _MyGetFreeSystemResources32@4, 0 system / 1 GDI / 2 USER). usage: GDIRES <log> <label> */
#include <windows.h>
#include <stdio.h>
static int faces, kxf;
static int CALLBACK cb(const LOGFONTA *lf, const TEXTMETRICA *tm, DWORD t, LPARAM l) { faces++; if (lf->lfFaceName[0] == 'u' && lf->lfFaceName[1] == 'f') kxf++; return 1; }
int main(int argc, char **argv)
{
    typedef WORD (WINAPI *T_FR)(WORD); HMODULE r = LoadLibraryA("RSRC32.DLL"); T_FR fr = r ? (T_FR)GetProcAddress(r, "_MyGetFreeSystemResources32@4") : NULL;
    HDC dc = GetDC(NULL); LOGFONTA lf; FILE *o;
    memset(&lf, 0, sizeof lf); lf.lfCharSet = DEFAULT_CHARSET;
    EnumFontFamiliesExA(dc, &lf, (FONTENUMPROCA)cb, 0, 0); ReleaseDC(NULL, dc);
    if (argc < 3 || !(o = fopen(argv[1], "a"))) return 1;
    fprintf(o, "%s: font faces %d (web fonts 'uf...' %d)  free resources system %d%% GDI %d%% USER %d%%\n", argv[2], faces, kxf,
            fr ? fr(0) : -1, fr ? fr(1) : -1, fr ? fr(2) : -1);
    fclose(o); return 0;
}
