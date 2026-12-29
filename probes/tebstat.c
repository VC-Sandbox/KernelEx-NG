/* tebstat.c - TEBSTAT.EXE out: a store to NT's TEB->LastStatusValue ([fs:[18h]+0BF4h], as Firefox 162's WinErrorState::Apply) must not change what lies there on
 * Windows 98. TEBSTATD.DLL (-DDLL, NT 6 subsystem) has the store; the program loads it like Firefox loads xul.dll and looks at the memory around. */
#include <windows.h>
#include <stdio.h>
#ifdef DLL
__declspec(dllexport) __attribute__((naked)) void clear(void) { __asm__("movl %fs:0x18, %eax\n\txorl %ecx, %ecx\n\tmovl %ecx, 0xbf4(%eax)\n\tret"); }
__declspec(dllexport) __attribute__((naked)) void setimm(void) { __asm__("movl %fs:0x18, %edx\n\tmovl $0x12345678, 0xbf4(%edx)\n\tret"); }
__declspec(dllexport) __attribute__((naked)) DWORD get(void) { __asm__("movl %fs:0x18, %ecx\n\tmovl 0xbf4(%ecx), %eax\n\tret"); }
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) { return TRUE; }
#else
typedef void (*F)(void); static F c1, c2; static int bad; static FILE *o;
static DWORD WINAPI th(LPVOID p)
{
    DWORD *a, v, w; BYTE *tib; int i; __asm__ volatile("movl %%fs:0x18, %0" : "=r"(tib)); a = (DWORD *)(tib + 0xBF4);
    for (i = 0; i < 2; i++) {
        if (IsBadReadPtr(a, 4)) { fprintf(o, "%s: nothing behind the thread block\n", (char *)p); return 0; }
        v = *a; (i ? c2 : c1)(); w = *a; fprintf(o, "%s store %d: before %08lx after %08lx %s\n", (char *)p, i, v, w, v == w ? "ok" : (i ? w == 0x12345678 : w == 0) ? "CHANGED" : "changed by someone else");
        if (v != w && (i ? w == 0x12345678 : w == 0)) { bad++; *a = v; }
    }
    return 0;
}
int main(int c, char **v)
{
    HMODULE d; HANDLE h; DWORD id; o = fopen(c > 1 ? v[1] : "C:\\TS.TXT", "w"); d = LoadLibraryA("TEBSTATD.DLL"); if (!d) { fprintf(o, "no dll %lu\n", GetLastError()); return 9; }
    c1 = (F)GetProcAddress(d, "clear"); c2 = (F)GetProcAddress(d, "setimm"); th("main thread"); h = CreateThread(0, 0, th, "new thread", 0, &id); WaitForSingleObject(h, 5000);
    fprintf(o, "%d failed\n", bad); fclose(o); return bad;
}
#endif
