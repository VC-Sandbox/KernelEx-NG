/* localalign.c - LOCALALIGN <out>: LocalAlloc as NT does it for a modern program (build 208): fixed blocks 8-aligned
 * (MEMORY_ALLOCATION_ALIGNMENT), and the Local / Global / Heap functions still work on them and on Windows' own blocks.
 * Built for NT 6.0 (a modern program). One line per check, "ok" or "FAIL", then a summary line. */
#include <windows.h>
#include <stdio.h>
static FILE *o; static int fails;
static void check(const char *what, int ok) { fprintf(o, "%-58s %s\n", what, ok ? "ok" : "FAIL"); if (!ok) fails++; }
int main(int argc, char **argv)
{
    int i, mis = 0, zero = 1, sizes = 1; BYTE *p[256]; HLOCAL h, h2; BYTE *q; char *msg = NULL;
    o = fopen(argc > 1 ? argv[1] : "LOCALALIGN.TXT", "w"); if (!o) return 1;
    for (i = 0; i < 256; i++) {
        int j; p[i] = (BYTE *)LocalAlloc(LPTR, i + 1);
        if (!p[i]) { mis = 999; break; }
        if ((ULONG_PTR)p[i] & 7) mis++;
        for (j = 0; j <= i; j++) if (p[i][j]) zero = 0;
        if (LocalSize(p[i]) < (SIZE_T)(i + 1) || LocalSize(p[i]) > (SIZE_T)(i + 1 + 8)) sizes = 0;
        memset(p[i], 0xA5, i + 1);
    }
    fprintf(o, "LocalAlloc(LPTR, 1..256): %d of 256 not 8-aligned\n", mis);
    check("fixed blocks 8-aligned", mis == 0);
    check("LPTR zero-filled", zero);
    check("LocalSize = requested size (rounded)", sizes);
    check("LocalHandle(p) == p for a fixed block", LocalHandle(p[10]) == (HLOCAL)p[10]);
    check("LocalLock(p) == p for a fixed block", LocalLock(p[10]) == (LPVOID)p[10]);
    check("LocalFlags of a fixed block not LMEM_INVALID_HANDLE", LocalFlags(p[10]) != LMEM_INVALID_HANDLE);
    /* realloc keeps the data and the alignment, growing far enough to move */
    q = (BYTE *)LocalReAlloc(p[20], 100000, LMEM_MOVEABLE);
    check("LocalReAlloc grow (moveable allowed) succeeds", q != NULL);
    if (q) {
        int k, same = 1; for (k = 0; k < 21; k++) if (q[k] != 0xA5) same = 0;
        check("  data kept", same); check("  still 8-aligned", !((ULONG_PTR)q & 7));
        check("  LocalSize >= 100000", LocalSize(q) >= 100000);
        p[20] = q;
    }
    q = (BYTE *)LocalReAlloc(p[30], 8, 0);
    check("LocalReAlloc shrink in place", q == p[30] && q[0] == 0xA5);
    /* frees through every family */
    check("LocalFree(fixed) returns NULL", LocalFree(p[0]) == NULL);
    check("GlobalFree(LocalAlloc block) returns NULL", GlobalFree(p[1]) == NULL);
    check("GlobalSize(LocalAlloc block) >= requested", GlobalSize(p[2]) >= 3);
    check("GlobalLock/GlobalHandle of a LocalAlloc block", GlobalLock(p[2]) == p[2] && GlobalHandle(p[2]) == p[2]);
    check("HeapFree(process heap, LocalAlloc block)", HeapFree(GetProcessHeap(), 0, p[3]));
    {   void *hp = HeapAlloc(GetProcessHeap(), 0, 40);
        check("LocalFree(HeapAlloc block) returns NULL", hp && LocalFree(hp) == NULL); }
    {   void *g = GlobalAlloc(GMEM_FIXED, 40);
        check("LocalFree(GlobalAlloc block) returns NULL", g && LocalFree(g) == NULL); }
    /* moveable blocks stay Windows' own */
    h = LocalAlloc(LMEM_MOVEABLE | LMEM_ZEROINIT, 64);
    check("LocalAlloc(LMEM_MOVEABLE) gives a handle", h != NULL);
    if (h) {
        BYTE *l = (BYTE *)LocalLock(h);
        check("  LocalLock gives memory", l != NULL);
        if (l) { l[0] = 1; check("  LocalHandle(locked pointer) == handle", LocalHandle(l) == h); LocalUnlock(h); }
        h2 = LocalReAlloc(h, 4096, LMEM_MOVEABLE);
        check("  LocalReAlloc of the handle", h2 != NULL);
        check("  LocalFree of the handle returns NULL", LocalFree(h2 ? h2 : h) == NULL);
    }
    /* a block Windows allocates and the program frees */
    FormatMessageA(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL,
                   ERROR_ACCESS_DENIED, 0, (LPSTR)&msg, 0, NULL);
    check("FormatMessage(ALLOCATE_BUFFER) text", msg && *msg);
    check("  LocalSize of Windows' block", msg && LocalSize(msg) >= strlen(msg));
    check("  LocalFree of Windows' block returns NULL", msg && LocalFree(msg) == NULL);
    check("LocalFree(NULL) returns NULL", LocalFree(NULL) == NULL);
    for (i = 4; i < 256; i++) if (i != 20 && i != 30) LocalFree(p[i]);
    LocalFree(p[20]); LocalFree(p[30]); LocalFree(p[2]);
    check("process heap valid after all frees", HeapValidate(GetProcessHeap(), 0, NULL));
    fprintf(o, "%s: %d failed\n", fails ? "FAIL" : "PASS", fails);
    fclose(o);
    return fails;
}
