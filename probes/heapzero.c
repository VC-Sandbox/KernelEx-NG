/* heapzero.c - probe: are small blocks of the process heap cleared when they are handed out again (kexnt after build 218), and what does an
 * allocation cost? i686-w64-mingw32-gcc -O2 -s -Wl,--major-subsystem-version,6,--major-os-version,6 -o heapzero.exe heapzero.c */
#include <windows.h>
#include <stdio.h>
#include <string.h>
int main(void)
{
    static const SIZE_T sz[] = { 16, 64, 256, 1244, 4096, 16384, 65536, 262144 }; HANDLE h = GetProcessHeap(); LARGE_INTEGER f, a, b; FILE *o = fopen("C:\\heapzero.txt", "w"); int i, k, bad = 0;
    if (!o) return 9;
    QueryPerformanceFrequency(&f);
    for (i = 0; i < 8; i++) {
        BYTE *p[64]; int dirty = 0; SIZE_T j; LONG n = sz[i] >= 65536 ? 2000 : 20000, x;
        for (k = 0; k < 64; k++) if ((p[k] = HeapAlloc(h, 0, sz[i]))) memset(p[k], 0xA5, sz[i]);
        for (k = 0; k < 64; k++) if (p[k]) HeapFree(h, 0, p[k]);
        for (k = 0; k < 64; k++) if ((p[k] = HeapAlloc(h, 0, sz[i]))) { for (j = 0; j < sz[i] && !p[k][j]; j++) ; dirty += j < sz[i]; }
        for (k = 0; k < 64; k++) if (p[k]) HeapFree(h, 0, p[k]);
        QueryPerformanceCounter(&a); for (x = 0; x < n; x++) { void *q = HeapAlloc(h, 0, sz[i]); HeapFree(h, 0, q); } QueryPerformanceCounter(&b);
        fprintf(o, "%7lu bytes: %2d of 64 blocks with old contents, %6.2f us for HeapAlloc + HeapFree\n", (unsigned long)sz[i], dirty, (double)(b.QuadPart - a.QuadPart) * 1e6 / (double)f.QuadPart / n);
        if (sz[i] <= 65536) bad += dirty != 0;
    }
    fprintf(o, "heapzero: %d failures\n", bad); fclose(o); return bad;
}
