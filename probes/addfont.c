/* addfont.c - AddFontResource(file), then CreateFont(face) + GetTextFace: does GDI select the font by its name?
 * usage: ADDFONT <log> <file> <face> */
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    HDC dc = GetDC(NULL); LOGFONTA lf; HFONT f, old; char got[64] = ""; int n; FILE *o;
    if (argc < 4 || !(o = fopen(argv[1], "a"))) return 1;
    n = AddFontResourceA(argv[2]);
    memset(&lf, 0, sizeof lf); lf.lfHeight = -20; lstrcpynA(lf.lfFaceName, argv[3], 32);
    f = CreateFontIndirectA(&lf); old = (HFONT)SelectObject(dc, f); GetTextFaceA(dc, sizeof got, got); SelectObject(dc, old); DeleteObject(f);
    fprintf(o, "%s: AddFontResource %d, face \"%s\" -> GDI selects \"%s\" %s\n", argv[2], n, argv[3], got, lstrcmpA(got, argv[3]) ? "MISMATCH" : "OK");
    RemoveFontResourceA(argv[2]); ReleaseDC(NULL, dc); fclose(o); return 0;
}
