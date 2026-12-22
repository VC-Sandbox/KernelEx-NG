/* latefree.c [log] - a COM object released once more after CoTaskMemFree gave its memory back (reference count at +4).
 * NT keeps small freed blocks aside with only a link at +0: the count's change does nothing. Windows 98 puts both list links
 * into the block at once: the "previous" link is then one too low and the heap breaks later.
 * Default log C:\LATEFREE.LOG; exit code 0 = as on NT */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    FILE *f = fopen(argc > 1 ? argv[1] : "C:\\LATEFREE.LOG", "w"); int i, k, bad = 0, moved = 0; DWORD t; LONG *b[64], s0, s1;
    for (i = 0; i < 20; i++) {
        for (k = 0; k < 64; k++) { b[k] = CoTaskMemAlloc(24); b[k][0] = 0x1234; b[k][1] = 0; }
        for (k = 1; k < 64; k += 2) CoTaskMemFree(b[k]);
        for (k = 1; k < 64; k += 2) if (b[k][1] != 0) moved++;
        for (k = 0; k < 64; k += 2) CoTaskMemFree(b[k]);
    }
    fprintf(f, "blocks whose +4 changed right after the free (the heap keeps a link there): %d of 640\n", moved); if (moved) bad = 1;
    {                                    /* the memory does come back, and it does not cost time */
        MEMORYSTATUS m; m.dwLength = sizeof m; GlobalMemoryStatus(&m); s0 = m.dwAvailVirtual; t = GetTickCount();
        for (i = 0; i < 300000; i++) CoTaskMemFree(CoTaskMemAlloc(16 + i % 200));
        t = GetTickCount() - t; GlobalMemoryStatus(&m); s1 = m.dwAvailVirtual;
        fprintf(f, "300000 allocations and frees: %lu ms, address space used %ld KB\n", t, (s0 - s1) / 1024); CoTaskMemFree(NULL);
        if (s0 - s1 > 4 << 20) bad++;
    }
    fclose(f); return bad;
}
