/* heapstr.c - HEAPSTR <out> [seconds] [threads] [api]: heap stress as a modern program does it. Threads allocate, grow
 * (HeapReAlloc), shrink and free blocks of 16 B .. 96 KB on the process heap (api 0) or through the C runtime's
 * malloc/realloc (api 1, msvcrt), and write every byte of every block they own. A block handed out over memory that is
 * not committed ends the program with an access violation (kexnt's crash log then shows the address and the region).
 * Built for NT 6.0 so that KernelEx-NG treats it as a modern program. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static volatile LONG g_stop, g_ops; static int g_api;
static void *al(SIZE_T n) { return g_api ? malloc(n) : HeapAlloc(GetProcessHeap(), 0, n); }
static void *ra(void *p, SIZE_T n) { return g_api ? realloc(p, n) : HeapReAlloc(GetProcessHeap(), 0, p, n); }
static void fr(void *p) { if (g_api) free(p); else HeapFree(GetProcessHeap(), 0, p); }
static DWORD WINAPI worker(LPVOID arg)
{
    void *b[64] = {0}; SIZE_T n[64] = {0}; unsigned s = (unsigned)(ULONG_PTR)arg * 2654435761u + 1; int i;
    while (!g_stop) {
        int k; SIZE_T want;
        s = s * 1103515245u + 12345u; k = (s >> 8) % 64;
        s = s * 1103515245u + 12345u; want = 16 + ((s >> 4) % ((s & 0x100) ? 98304 : 2048));
        if (!b[k]) { b[k] = al(want); n[k] = b[k] ? want : 0; }
        else if (s & 0x2000) { fr(b[k]); b[k] = NULL; n[k] = 0; }
        else { void *q = ra(b[k], want); if (q) { b[k] = q; n[k] = want; } }
        if (b[k]) memset(b[k], (int)k, n[k]);
        InterlockedIncrement(&g_ops);
    }
    for (i = 0; i < 64; i++) if (b[i]) fr(b[i]);
    return 0;
}
int main(int argc, char **argv)
{
    FILE *o = fopen(argc > 1 ? argv[1] : "HEAPSTR.TXT", "w"); int secs = argc > 2 ? atoi(argv[2]) : 60, nt = argc > 3 ? atoi(argv[3]) : 4, i;
    HANDLE h[16];
    g_api = argc > 4 ? atoi(argv[4]) : 0; if (nt > 16) nt = 16;
    fprintf(o, "threads %d seconds %d api %s\n", nt, secs, g_api ? "malloc" : "HeapAlloc"); fflush(o);
    for (i = 0; i < nt; i++) h[i] = CreateThread(NULL, 0, worker, (LPVOID)(ULONG_PTR)(i + 1), 0, NULL);
    Sleep(secs * 1000); g_stop = 1; WaitForMultipleObjects(nt, h, TRUE, 30000);
    fprintf(o, "done, %ld operations, no fault\n", g_ops); fclose(o);
    return 0;
}
