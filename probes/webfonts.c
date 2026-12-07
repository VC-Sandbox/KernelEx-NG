/* webfonts.c - web fonts as Windows 98 sees them: the "uf..." faces GDI enumerates (a 9x program sees all faces) and the
 * faces kexnt recorded from each font file (HKLM\Software\KernelEx\KexNG\WebFonts), each checked with CreateFont +
 * GetTextFace (which face GDI really selects for that name). usage: WEBFONTS <log> */
#include <windows.h>
#include <stdio.h>
static FILE *o;
static int CALLBACK cb(const LOGFONTA *lf, const TEXTMETRICA *tm, DWORD t, LPARAM l)
{ if (lf->lfFaceName[0] == 'u' && lf->lfFaceName[1] == 'f') fprintf(o, "  enumerated: %s (charset %d)\n", lf->lfFaceName, lf->lfCharSet); return 1; }
int main(int argc, char **argv)
{
    HDC dc = GetDC(NULL); LOGFONTA lf; HKEY k; DWORD i, nl, dl, t; char nm[MAX_PATH], v[96];
    if (argc < 2 || !(o = fopen(argv[1], "a"))) return 1;
    memset(&lf, 0, sizeof lf); lf.lfCharSet = DEFAULT_CHARSET;
    EnumFontFamiliesExA(dc, &lf, (FONTENUMPROCA)cb, 0, 0);
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG\\WebFonts", 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
        for (i = 0; ; i++) {
            HFONT f, old; char got[64] = "";
            nl = sizeof nm; dl = sizeof v - 1;
            if (RegEnumValueA(k, i, nm, &nl, NULL, &t, (BYTE *)v, &dl) != ERROR_SUCCESS) break;
            v[dl] = 0;
            memset(&lf, 0, sizeof lf); lf.lfHeight = -20; lstrcpynA(lf.lfFaceName, v + 9, 32);
            f = CreateFontIndirectA(&lf); old = (HFONT)SelectObject(dc, f); GetTextFaceA(dc, sizeof got, got); SelectObject(dc, old); DeleteObject(f);
            fprintf(o, "  recorded: %s  file %s  -> GDI selects \"%s\"%s\n", v, nm, got, lstrcmpA(got, v + 9) ? "  MISMATCH" : "");
        }
        RegCloseKey(k);
    }
    ReleaseDC(NULL, dc); fprintf(o, "--\n"); fclose(o); return 0;
}
