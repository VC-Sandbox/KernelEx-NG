/* latefree.c [log] - COM objects released once more after CoTaskMemFree gave their memory back (reference count at +4), as Office 2010's
 * IACOM2.DLL does while it is unloaded, and blocks freed twice. Two files from this source:
 *   gcc -O2 -DDLL -shared -static-libgcc -o LATEFREE.DLL latefree.c -lole32 -Wl,--major-subsystem-version,5
 *   gcc -O2 -o LATEFREE.EXE latefree.c -lole32 -Wl,--major-subsystem-version,5
 * NT keeps small freed blocks aside with only a link at +0: the count's change does nothing. Windows 98 puts both list links into the
 * block at once: the "previous" link is then one too low and the heap breaks later. A second free of the same pointer right after the
 * first is refused by Windows 98 and must stay harmless.
 * Default log C:\LATEFREE.LOG; the last line is written before the process ends with LATEFREE.DLL loaded: that must not crash either.
 * Exit code 0 = as on NT */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <stdio.h>
#define NB 24000                                            /* OneNote with a reloaded page of ink: more than 8192 at once */
typedef struct { int mode, moved, wrong; DWORD *live[NB]; } CTX;   /* mode 0: two releases, 1-5: a second free of each kind */
#ifdef DLL
static CTX *g; static LONG *b[NB];
__declspec(dllexport) void latefree_set(CTX *c) { int i; g = c; for (i = 0; i < NB; i++) { b[i] = CoTaskMemAlloc(24); b[i][0] = 0x1234; b[i][1] = 0; b[i][2] = i; } }
static void again(int mode, void *p)
{
    IMalloc *m;
    switch (mode) {
    case 1: CoTaskMemFree(p); break;
    case 2: HeapFree(GetProcessHeap(), 0, p); break;
    case 3: LocalFree(p); break;
    case 4: if (CoTaskMemRealloc(p, 100)) g->wrong++; break;
    case 5: if (!CoGetMalloc(1, &m)) { IMalloc_Free(m, p); IMalloc_Release(m); } break;
    }
}
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID x)
{
    int i, j;
    if (r != DLL_PROCESS_DETACH || !g) return TRUE;
    for (i = 0; i < NB; i += 2) { CoTaskMemFree(b[i]); if (b[i][1]) g->moved++; *(volatile DWORD *)&r = 1; /* the arguments are ours */ if (!(i % 3000)) Sleep(1); }   /* every second one: no two free blocks touch */
    if (g->mode) for (i = 0; i < NB; i += 2) {
        again(g->mode, b[i]); if (!(i % 3000)) Sleep(1);
        g->live[i] = CoTaskMemAlloc(24); for (j = 0; j < 6; j++) g->live[i][j] = 0xB0000000u + i;     /* a new owner */
    } else if (!g->moved) for (i = 0; i < NB; i += 2) b[i][1]--;                        /* the second release (it would break Windows 98's heap) */
    for (i = 1; i < NB; i += 2) CoTaskMemFree(b[i]);
    g = NULL;
    return TRUE;
}
#else
static FILE *f; static int bad;
#define CHECK(x, ...) do { int ok = (x); fprintf(f, "%s ", ok ? "ok  " : "BAD "); fprintf(f, __VA_ARGS__); fprintf(f, "\n"); fflush(f); if (!ok) bad++; } while (0)
static volatile LONG stop, churned, changed;
static DWORD WINAPI churn(LPVOID a)                          /* other owners of small blocks at the same time */
{
    DWORD *p[64] = {0}, tag = (DWORD)(ULONG_PTR)a << 24, n = 0; int i, j;
    while (!stop) { i = n++ % 64; if (p[i]) { for (j = 0; j < 6; j++) if (p[i][j] != tag + i) { InterlockedIncrement(&changed); break; } CoTaskMemFree(p[i]); }
        p[i] = CoTaskMemAlloc(24); for (j = 0; j < 6; j++) p[i][j] = tag + i; InterlockedIncrement(&churned); if (!(n & 255)) Sleep(1); }
    return 0;
}
#define NL 3000
typedef struct { int chg, dup; DWORD tag; } DFR;
static DWORD WINAPI dfree(LPVOID a)                          /* blocks freed twice at once, then live ones: is one given away? */
{
    DFR *r = a; DWORD **l = HeapAlloc(GetProcessHeap(), 0, NL * sizeof(*l)); int i, j; void *p, *q;
    for (j = 0; j < 50; j++) { p = CoTaskMemAlloc(24); q = CoTaskMemAlloc(24); CoTaskMemFree(p); if (r->tag == 0xA) CoTaskMemFree(p); CoTaskMemFree(q); }
    for (i = 0; i < NL; i++) { l[i] = CoTaskMemAlloc(24); for (j = 0; j < 6; j++) l[i][j] = (r->tag << 28) + i; p = CoTaskMemAlloc(24); CoTaskMemFree(p); if (!(i & 63)) Sleep(0); }
    for (i = 0; i < NL; i++) { for (j = 0; j < 6; j++) if (l[i][j] != (r->tag << 28) + i) { r->chg++; break; } for (j = i + 1; j < NL; j++) if (l[i] == l[j]) r->dup++; }
    if (!r->chg && !r->dup) for (i = 0; i < NL; i++) CoTaskMemFree(l[i]);
    return 0;
}
static SIZE_T avail(void) { MEMORYSTATUS m; m.dwLength = sizeof m; GlobalMemoryStatus(&m); return m.dwAvailVirtual; }
int main(int argc, char **argv)
{
    static CTX c; HMODULE d; void (*set)(CTX *); int i, j, k, chg, dup; DWORD t; LONG s0; HANDLE h[4]; DWORD id; DFR r[5] = {{0}}; char dll[MAX_PATH];
    static const char *kind[] = { "two releases", "freed again by CoTaskMemFree", "by HeapFree", "by LocalFree", "by CoTaskMemRealloc", "by IMalloc::Free" };
    f = fopen(argc > 1 ? argv[1] : "C:\\LATEFREE.LOG", "w"); GetModuleFileNameA(NULL, dll, sizeof dll); lstrcpyA(strrchr(dll, '.'), ".DLL");
    CoInitialize(NULL);
    r[0].tag = 0xA; dfree(&r[0]); CHECK(!r[0].chg && !r[0].dup, "50 blocks freed twice: live blocks changed %d, handed out twice %d", r[0].chg, r[0].dup);
    for (i = 0; i < 4; i++) { r[i + 1].tag = i + 3; h[i] = CreateThread(NULL, 0, churn, (LPVOID)(ULONG_PTR)(i + 1), 0, &id); }
    for (k = 0; k < 6; k++) {
        memset(&c, 0, sizeof c); c.mode = k; if (!(d = LoadLibraryA(dll)) || !(set = (void *)GetProcAddress(d, "latefree_set"))) { CHECK(0, "%s %lu", dll, GetLastError()); break; }
        set(&c); FreeLibrary(d); CoTaskMemFree(CoTaskMemAlloc(24));
        for (i = chg = dup = 0; k && i < NB; i += 2) { for (j = 0; j < 6; j++) if (c.live[i][j] != 0xB0000000u + i) { chg++; break; } for (j = i + 2; j < NB; j += 2) if (c.live[i] == c.live[j]) dup++; }
        CHECK(!c.moved && !c.wrong && !chg && !dup, "DLL unloaded, blocks %s: +4 changed by the free %d of %d, live blocks changed %d, handed out twice %d", kind[k], c.moved, NB / 2, chg, dup);
        for (i = 0; k && !chg && !dup && i < NB; i += 2) CoTaskMemFree(c.live[i]);
    }
    stop = 1; WaitForMultipleObjects(4, h, TRUE, 10000); CHECK(!changed, "4 threads with small blocks meanwhile: %ld frees, changed blocks %ld", churned, changed);
    for (i = 0; i < 4; i++) h[i] = CreateThread(NULL, 0, dfree, &r[i + 1], 0, &id);
    WaitForMultipleObjects(4, h, TRUE, 60000); for (i = 1, chg = dup = 0; i < 5; i++) { chg += r[i].chg; dup += r[i].dup; } CHECK(!chg && !dup, "small blocks in 4 threads at once: changed %d, handed out twice %d", chg, dup);
    s0 = (LONG)avail(); for (i = 0; i < 100 && (d = LoadLibraryA(dll)); i++) { ((void (*)(CTX *))GetProcAddress(d, "latefree_set"))(&c); c.mode = 0; FreeLibrary(d); }
    CoTaskMemFree(CoTaskMemAlloc(24)); s0 -= (LONG)avail(); CHECK(i == 100 && s0 < 1 << 20, "100 unloads with %d blocks each: address space used %ld KB", NB, s0 / 1024);
    s0 = (LONG)avail(); t = GetTickCount(); for (i = 0; i < 300000; i++) CoTaskMemFree(CoTaskMemAlloc(16 + i % 200));
    t = GetTickCount() - t; s0 -= (LONG)avail(); CHECK(s0 < 1 << 20, "300000 allocations and frees: %lu ms, address space used %ld KB", t, s0 / 1024); CoTaskMemFree(NULL);
    memset(&c, 0, sizeof c); d = LoadLibraryA(dll); if (d) ((void (*)(CTX *))GetProcAddress(d, "latefree_set"))(&c);
    fprintf(f, "%d wrong; now the end of the process with the DLL loaded\n", bad); fclose(f);
    ExitProcess(bad);
}
#endif
