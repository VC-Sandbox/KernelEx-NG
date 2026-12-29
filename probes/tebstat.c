/* tebstat.c - TEBSTAT.EXE out: a store to NT's TEB->LastStatusValue ([fs:[18h]+0BF4h], as Firefox 162's WinErrorState::Apply) must not change what lies there on
 * Windows 98, and reading or writing it must not end the program where there is no memory at that place (Firefox reads it first). TEBSTATD.DLL (-DDLL, NT 6 subsystem) has the store; the program loads it like Firefox loads xul.dll and looks at the memory around. */
#include <windows.h>
#include <stdio.h>
#ifdef DLL
__declspec(dllexport) __attribute__((naked)) void clear(void) { __asm__("movl %fs:0x18, %eax\n\txorl %ecx, %ecx\n\tmovl %ecx, 0xbf4(%eax)\n\tret"); }
__declspec(dllexport) __attribute__((naked)) void setimm(void) { __asm__("movl %fs:0x18, %edx\n\tmovl $0x12345678, 0xbf4(%edx)\n\tret"); }
__declspec(dllexport) __attribute__((naked)) DWORD get(void) { __asm__("movl %fs:0x18, %ecx\n\tmovl 0xbf4(%ecx), %eax\n\tret"); }
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) { return TRUE; }
#else
typedef void (*F)(void); static F c1, c2; static DWORD (*g1)(void); static volatile LONG empty, there, wrong; static HANDLE go; static int bad; static FILE *o;
static DWORD WINAPI th(LPVOID p)
{
    DWORD *a, v, w; BYTE *tib; int i; __asm__ volatile("movl %%fs:0x18, %0" : "=r"(tib)); a = (DWORD *)(tib + 0xBF4);
    for (i = 0; i < 2; i++) {
        if (IsBadReadPtr(a, 4)) { DWORD r; fprintf(o, "%s: nothing behind the thread block\n", (char *)p); fflush(o); r = g1(); c1(); c2(); bad += r != 0; fprintf(o, "%s: read %lx (0 expected), both stores passed\n", (char *)p, r); fflush(o); return 0; }
        v = *a; (i ? c2 : c1)(); w = *a; fprintf(o, "%s store %d: before %08lx after %08lx %s\n", (char *)p, i, v, w, v == w ? "ok" : (i ? w == 0x12345678 : w == 0) ? "CHANGED" : "changed by someone else");
        if (v != w && (i ? w == 0x12345678 : w == 0)) { bad++; *a = v; }
    }
    return 0;
}
/* many threads at once, so that some thread blocks are the last of their page */
static DWORD WINAPI many(LPVOID p)
{
    DWORD *a, v; BYTE *tib; __asm__ volatile("movl %%fs:0x18, %0" : "=r"(tib)); a = (DWORD *)(tib + 0xBF4);
    if (IsBadReadPtr(a, 4)) { InterlockedIncrement(&empty); if (g1()) InterlockedIncrement(&wrong); c1(); c2(); }
    else { InterlockedIncrement(&there); v = *a; c1(); c2(); if (*a != v && (*a == 0x12345678 || !*a)) { InterlockedIncrement(&wrong); *a = v; } }
    WaitForSingleObject(go, 60000); return 0;
}
int main(int c, char **v)
{
    HMODULE d; HANDLE h; DWORD id; o = fopen(c > 1 ? v[1] : "C:\\TS.TXT", "w"); d = LoadLibraryA("TEBSTATD.DLL"); if (!d) { fprintf(o, "no dll %lu\n", GetLastError()); return 9; }
    c1 = (F)GetProcAddress(d, "clear"); c2 = (F)GetProcAddress(d, "setimm"); g1 = (void *)GetProcAddress(d, "get"); th("main thread"); h = CreateThread(0, 0, th, "new thread", 0, &id); WaitForSingleObject(h, 5000);
    {   static HANDLE t[300]; int i, n = 0; go = CreateEventA(0, 1, 0, 0); fflush(o); for (i = 0; i < 300; i++) if ((t[n] = CreateThread(0, 0x10000, many, 0, 0, &id))) n++; Sleep(4000); SetEvent(go);
        for (i = 0; i < n; i++) WaitForSingleObject(t[i], 5000); fprintf(o, "%d threads: %ld with nothing behind, %ld with memory, %ld wrong\n", n, empty, there, wrong); bad += wrong + (empty + there != n); }
    fprintf(o, "%d failed\n", bad); fclose(o); return bad;
}
#endif
