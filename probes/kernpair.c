/* kernpair.c - KernelEx-NG probe: GetKerningPairs of a font, then the width of one character.
 *   KERNPAIR.EXE "font" [A|W] [height] [weight] [italic] [n|g]
 * n: only GetKerningPairs(dc, 5, NULL); g: only GetCharacterPlacement with GCP_USEKERNING. Each of them does the same damage, the first one
 * with every font that has pairs. A native program that does it cannot be helped: KernelEx-NG leaves native programs alone.
 * Windows 98 reads the number of pairs as a signed word: a font with 32768 or more (Cambria Italic, Cambria Bold Italic and Constantia of
 * Office 2010) makes GDI32 read behind the end of the font file. The call returns 0, the font is marked bad and the width is 0, for every
 * program until Windows starts again (so only the first run after a start shows the fault itself). With KernelEx-NG: the pairs, a width.
 * An exception handler shows the fault. Build it for subsystem 5.1, else KernelEx-NG leaves the program alone. The log is C:\GFIX.TXT.
 * build: i686-w64-mingw32-gcc -O1 -w -s -Wl,--subsystem,windows:5.1 -o KERNPAIR.EXE kernpair.c -lgdi32 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static FILE *o;
static LONG WINAPI seen(EXCEPTION_POINTERS *e)
{
    static int n;
    if (n++ < 5) fprintf(o, "[exception %08lx at %08lx, address %08lx] ", e->ExceptionRecord->ExceptionCode, e->ContextRecord->Eip, e->ExceptionRecord->ExceptionInformation[1]);
    fflush(o); return 0;
}
int main(int c, char **v)
{
    LOGFONTA l = {0}; HDC d = CreateCompatibleDC(0); DWORD n, k = 0, i, sum = 0; SIZE s = {0}; int w = c > 2 && *v[2] == 'W';
    void *(WINAPI *add)(ULONG, void *) = (void *)GetProcAddress(GetModuleHandleA("KERNEL32"), "AddVectoredExceptionHandler");
    o = fopen("C:\\GFIX.TXT", "a"); SetErrorMode(0x8003); if (add) add(1, seen);
    l.lfHeight = -(c > 3 ? atoi(v[3]) : 40); l.lfWeight = c > 4 ? atoi(v[4]) : 400; l.lfItalic = c > 5 && atoi(v[5]);
    lstrcpynA(l.lfFaceName, c > 1 ? v[1] : "Arial", 32); SelectObject(d, CreateFontIndirectA(&l));
    if (c > 6 && *v[6] == 'g') {
        int dx[8] = {0}; GCP_RESULTSA a = { sizeof(a) }; GCP_RESULTSW u = { sizeof(u) }; a.lpDx = u.lpDx = dx; a.nGlyphs = u.nGlyphs = 8;
        n = w ? GetCharacterPlacementW(d, L"AVAToWa.", 8, 0, &u, GCP_USEKERNING) : GetCharacterPlacementA(d, "AVAToWa.", 8, 0, &a, GCP_USEKERNING);
        fprintf(o, "placement %08lx: %d %d %d %d %d %d %d %d. ", n, dx[0], dx[1], dx[2], dx[3], dx[4], dx[5], dx[6], dx[7]); n = 0;
    } else {
        i = c > 6 ? 5 : 0; n = w ? GetKerningPairsW(d, i, 0) : GetKerningPairsA(d, i, 0);
    }
    if (n && n < 100000 && c < 7) {
        KERNINGPAIR *p = malloc(n * sizeof(*p));
        k = w ? GetKerningPairsW(d, n, p) : GetKerningPairsA(d, n, p);
        for (i = 0; i < k; i++) sum = sum * 31 + p[i].wFirst * 3 + p[i].wSecond * 5 + p[i].iKernAmount;
    }
    i = GetTextExtentPoint32A(d, "A", 1, &s);
    fprintf(o, "%s %c %ld w%ld i%d: %lu pairs, got %lu, sum %08lx; width of A %ld (%lu)\n", l.lfFaceName, w ? 'W' : 'A', -l.lfHeight, l.lfWeight, l.lfItalic, n, k, sum, s.cx, i);
    fclose(o); return 0;
}
