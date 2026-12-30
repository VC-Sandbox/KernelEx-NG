/* glyphi.c - probe: GetGlyphIndicesW / GetCharWidthI at many font sizes, as a PDF writer asks (Office 2010's EXP_PDF.DLL: E_FAIL). */
#include <windows.h>
#include <stdio.h>
/* GLYPHI.EXE [screen] [a USP10.DLL to load first] */
int main(int c, char **v)
{
    static const char *const f[] = { "Calibri", "Arial", "Times New Roman", "Tahoma", "Symbol", "MS Sans Serif" }; static const int h[] = { -12, -100, -1000, -2047, -2048, -2049, -4096, -10000, 2048 };
    static const WCHAR s[] = L" DEFKPdehilmnorstwx"; int i, j, k; WORD g[32]; INT w[32]; HDC d = c > 1 && v[1][0] == 's' ? GetDC(GetDesktopWindow()) : CreateCompatibleDC(NULL); char m[MAX_PATH] = "";
    setvbuf(stdout, 0, _IONBF, 0);
    if (c > 2) printf("loaded %p\n", (void *)LoadLibraryA(v[2]));
    if (GetModuleHandleA("USP10.DLL")) GetModuleFileNameA(GetModuleHandleA("USP10.DLL"), m, MAX_PATH);
    printf("usp10 before: %s\n", m);
    for (i = 0; i < 6; i++) for (j = 0; j < 9; j++) {
        LOGFONTA lf; HFONT x, o; DWORD r, e, r2; TEXTMETRICA tm; BOOL b;
        ZeroMemory(&lf, sizeof lf); lf.lfHeight = h[j]; lf.lfWeight = 400; lf.lfCharSet = DEFAULT_CHARSET; lstrcpyA(lf.lfFaceName, f[i]); x = CreateFontIndirectA(&lf); o = SelectObject(d, x);
        SetLastError(0); r = GetGlyphIndicesW(d, s, 19, g, 1); e = GetLastError(); r2 = GetGlyphIndicesW(d, s, 19, g, 0); b = GetCharWidthI(d, 0, 19, g, w); GetTextMetricsA(d, &tm);
        printf("%s %d: marked %ld error %lu plain %ld, widths %d; tm height %ld;", f[i], h[j], (long)r, e, (long)r2, b, tm.tmHeight); for (k = 0; k < 4; k++) printf(" %u=%d", g[k], w[k]); puts("");
        SelectObject(d, o); DeleteObject(x);
    }
    m[0] = 0; if (GetModuleHandleA("USP10.DLL")) GetModuleFileNameA(GetModuleHandleA("USP10.DLL"), m, MAX_PATH);
    printf("usp10 after: %s\n", m); puts("done"); return 0;
}
