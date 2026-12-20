/* sizes.c - SIZES.EXE > out: what HeapSize / LocalSize / GlobalSize and an HGLOBAL stream's Stat report for blocks of 1-20
 * bytes (Windows NT: the size asked for). Outlook 2010's reading pane showed 1-3 junk characters after a plain-text mail
 * body: a text handed over in an HGLOBAL whose size reads larger than the text. Build it as a 4.0 program (Windows 98's
 * own functions) and as a 6.0 program (kexnt). */
#define COBJMACROS
#include <windows.h>
#include <objidl.h>
#include <stdio.h>
int main(void)
{
    SIZE_T n; HANDLE ph = GetProcessHeap(), hh = HeapCreate(0, 0, 0);
    CoInitialize(NULL);
    printf("asked : heap(proc) heap(own) LocalFixed LocalMove GlobalFixed GlobalMove StreamOnHGlobal(moveable)\n");
    for (n = 1; n <= 20; n++) {
        void *a = HeapAlloc(ph, 0, n), *b = HeapAlloc(hh, 0, n);
        HLOCAL lf = LocalAlloc(LMEM_FIXED, n), lm = LocalAlloc(LMEM_MOVEABLE, n);
        HGLOBAL gf = GlobalAlloc(GMEM_FIXED, n), gm = GlobalAlloc(GMEM_MOVEABLE, n), gs = GlobalAlloc(GMEM_MOVEABLE, n);
        IStream *st = NULL; STATSTG ss; DWORD ssz = 0xFFFFFFFF;
        if (gs && SUCCEEDED(CreateStreamOnHGlobal(gs, TRUE, &st))) {
            memset(&ss, 0, sizeof(ss)); if (SUCCEEDED(IStream_Stat(st, &ss, STATFLAG_NONAME))) ssz = ss.cbSize.LowPart;
            IStream_Release(st);
        }
        printf("%5lu : %10lu %9lu %10lu %9lu %11lu %10lu %10lu\n", (unsigned long)n, (unsigned long)HeapSize(ph, 0, a),
               (unsigned long)HeapSize(hh, 0, b), (unsigned long)LocalSize(lf), (unsigned long)LocalSize(lm),
               (unsigned long)GlobalSize(gf), (unsigned long)GlobalSize(gm), (unsigned long)ssz);
        HeapFree(ph, 0, a); HeapFree(hh, 0, b); LocalFree(lf); LocalFree(lm); GlobalFree(gf); GlobalFree(gm);
    }
    return 0;
}
