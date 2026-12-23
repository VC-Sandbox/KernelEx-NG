/* enumraster.c: full name and style in font enumerations, raster and TrueType fonts (build NEXT); writes C:\MIEN.TXT */
#include <windows.h>
#include <stdio.h>
static FILE *f;
static void hx(const WCHAR *w) { int i; for (i = 0; i < 24 && w[i]; i++) if (w[i] >= 32 && w[i] < 127) fputc(w[i], f); else fprintf(f, "<%04x>", w[i]); }
static int CALLBACK cw(const LOGFONTW *l, const TEXTMETRICW *t, DWORD ty, LPARAM p) { const ENUMLOGFONTEXW *e = (void *)l; (void)t; fprintf(f, "W type %lu cs %3d face [", ty, l->lfCharSet); hx(l->lfFaceName); fprintf(f, "] full ["); hx(e->elfFullName); fprintf(f, "] style ["); hx(e->elfStyle); fprintf(f, "] script ["); if (p) hx(e->elfScript); fprintf(f, "]\n"); return 1; }
static int CALLBACK ca(const LOGFONTA *l, const TEXTMETRICA *t, DWORD ty, LPARAM p) { const ENUMLOGFONTEXA *e = (void *)l; WCHAR w[70]; int i; (void)t; fprintf(f, "A type %lu cs %3d face [%.32s] full [", ty, l->lfCharSet, l->lfFaceName); for (i = 0; i < 64; i++) w[i] = e->elfFullName[i]; w[63] = 0; hx(w); fprintf(f, "] style ["); for (i = 0; i < 32; i++) w[i] = e->elfStyle[i]; w[31] = 0; hx(w); fprintf(f, "]\n"); return 1; }
int main(void)
{
    static const WCHAR *N[] = { L"MS Sans Serif", L"System", L"Tahoma", L"Modern", L"Courier" }; static const char *A[] = { "MS Sans Serif", "System", "Tahoma", "Modern", "Courier" }; int i; HDC d = GetDC(NULL); f = fopen("C:\\MIEN.TXT", "w"); if (!f) f = stdout;
    for (i = 0; i < 5; i++) { LOGFONTW l; LOGFONTA a; memset(&l, 0, sizeof l); memset(&a, 0, sizeof a); l.lfCharSet = a.lfCharSet = i == 2 ? ANSI_CHARSET : DEFAULT_CHARSET; lstrcpyW(l.lfFaceName, N[i]); lstrcpyA(a.lfFaceName, A[i]);
        EnumFontFamiliesExW(d, &l, (FONTENUMPROCW)cw, 1, 0); EnumFontFamiliesW(d, N[i], (FONTENUMPROCW)cw, 0); EnumFontFamiliesExA(d, &a, (FONTENUMPROCA)ca, 0, 0); }
    fclose(f); return 0;
}
