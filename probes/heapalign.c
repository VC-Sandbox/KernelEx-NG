/* heapalign.c - HEAPALIGN <out>: alignment of blocks from the process heap (HeapAlloc) and from a new heap
 * (HeapCreate), sizes 1..256: NT guarantees 8 bytes (MEMORY_ALLOCATION_ALIGNMENT). Built for NT 6.0 (modern program). */
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    FILE *o = fopen(argc > 1 ? argv[1] : "HEAPALIGN.TXT", "w"); int k, i, c[2][16]; HANDLE hh[2];
    hh[0] = GetProcessHeap(); hh[1] = HeapCreate(0, 0, 0);
    for (k = 0; k < 2; k++) {
        for (i = 0; i < 16; i++) c[k][i] = 0;
        for (i = 1; i <= 256; i++) { void *p = HeapAlloc(hh[k], 0, i); if (p) c[k][(DWORD)(ULONG_PTR)p & 15]++; }
        fprintf(o, "%s: address mod 16 counts:", k ? "HeapCreate heap" : "process heap");
        for (i = 0; i < 16; i++) if (c[k][i]) fprintf(o, " [%d]=%d", i, c[k][i]);
        fprintf(o, "\n");
    }
    fclose(o); return 0;
}
