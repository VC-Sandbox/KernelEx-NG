/* heapalign2.c - HEAPAL2 <out>: 64 blocks of each size 1..24 from a HeapCreate heap (KernelEx's jemalloc heap for
 * modern programs) and from the process heap; per size, how many are at 4 mod 8. NT guarantees 8-byte alignment. */
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    FILE *o = fopen(argc > 1 ? argv[1] : "HEAPAL2.TXT", "w"); HANDLE hh[3]; int k, n, i;
    static const char *nm[3] = { "process heap", "HeapCreate(0,0,0)", "HeapCreate(NO_SERIALIZE,64K,0)" };
    hh[0] = GetProcessHeap(); hh[1] = HeapCreate(0, 0, 0); hh[2] = HeapCreate(HEAP_NO_SERIALIZE, 65536, 0);
    for (k = 0; k < 3; k++) {
        int bad = 0;
        fprintf(o, "%s: size:blocks at 4 mod 8 (of 64)\n ", nm[k]);
        for (n = 1; n <= 24; n++) {
            int c = 0;
            for (i = 0; i < 64; i++) { void *p = HeapAlloc(hh[k], 0, n); if (p && ((ULONG_PTR)p & 7)) c++; }
            fprintf(o, " %d:%d", n, c); bad += c;
        }
        fprintf(o, "\n  total %d; HeapSize of a new block of 0..5 bytes:", bad);
        for (n = 0; n <= 5; n++) { void *p = HeapAlloc(hh[k], 0, n); fprintf(o, " %d", p ? (int)HeapSize(hh[k], 0, p) : -9); }
        fprintf(o, "\n");
    }
    fclose(o); return 0;
}
