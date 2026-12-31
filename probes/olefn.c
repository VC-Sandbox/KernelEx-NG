/* olefn.c - OLEFN.EXE out: Chrome 159's form of the COM apartment check (tebole_ext.c fn_site): one function returns the type, its callers insist on it
 * (call / cmp eax,2 / jnz to an int3). The breakpoints of the thread are switched off before each call, as if the report had been lost: the int3 must be answered.
 * Goes on in the apartment the caller wants; stops in the others, and where a second jump leads to the same int3. OLEFND.DLL: -DDLL -shared, subsystem 6. */
#include <windows.h>
#include <stdio.h>
#include <setjmp.h>
#ifdef DLL
__asm__(".text\n.p2align 4\n_atype: .byte 0x55,0x89,0xE5,0x64,0xA1,0x18,0,0,0,0x8B,0x80,0x80,0x0F,0,0,0x85,0xC0,0x74,0x1D,0x8B,0x48,0x0C,0x84,0xC9,0x79,0x05,0x31,0xC0,0x40,0xEB,0x13,0xF7,0xD1,"
        "0x31,0xC0,0xF7,0xC1,0x40,0x01,0,0,0x0F,0x94,0xC0,0x01,0xC0,0xEB,0x02,0x31,0xC0,0x5D,0xC3\n");
__declspec(dllexport) __attribute__((naked)) DWORD want_mta(void) { __asm__("call _atype\n\tcmpl $2,%eax\n\tjne 9f\n\taddl $100,%eax\n\tret\n9:\tint3\n\tud2\n\tint3"); }
__declspec(dllexport) __attribute__((naked)) DWORD want_sta(void) { __asm__("call _atype\n\tcmpl $1,%eax\n\t.byte 0x0F,0x85\n\t.long 9f-1f\n1:\taddl $100,%eax\n\tret\n9:\tint3\n\tud2\n\tint3"); }
__declspec(dllexport) __attribute__((naked)) DWORD shared(void) { __asm__("movl 4(%esp),%ecx\n\ttestl %ecx,%ecx\n\tje 9f\n\tcall _atype\n\tcmpl $2,%eax\n\tjne 9f\n\taddl $100,%eax\n\tret\n9:\tint3\n\tud2\n\tint3"); }
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) { return TRUE; }
#else
typedef DWORD (*F)(DWORD); static F f[3]; static FILE *o; static int bad; static HRESULT (WINAPI *ci)(LPVOID, DWORD); static void (WINAPI *cu)(void); static jmp_buf g_j;
static void back(void) { longjmp(g_j, 1); }
static LONG WINAPI flt(PEXCEPTION_POINTERS p) { if (p->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT) return EXCEPTION_CONTINUE_SEARCH; p->ContextRecord->Eip = (DWORD)back; return EXCEPTION_CONTINUE_EXECUTION; }
static DWORD WINAPI off(LPVOID h) { CONTEXT c; SuspendThread(h); c.ContextFlags = CONTEXT_DEBUG_REGISTERS; if (GetThreadContext(h, &c)) { c.Dr7 = 0; SetThreadContext(h, &c); } ResumeThread(h); return 0; }
static DWORD call(int i)                 /* with a 0 at +0F80h: the program's own read says "no COM" */
{   BYTE *tib; volatile DWORD *a, old, r; __asm__("movl %%fs:0x18, %0" : "=r"(tib)); a = (DWORD *)(tib + 0xF80); if (IsBadWritePtr((void *)a, 4)) return setjmp(g_j) ? 0 : f[i](1);
    old = *a; *a = 0; r = setjmp(g_j) ? 0 : f[i](1); *a = old; return r; }
static DWORD WINAPI th(LPVOID p)
{
    static const char *nm[] = { "no COM", "STA", "MTA" }, *cn[] = { "insists on MTA", "insists on STA", "MTA, int3 shared with another check" }; int k = (int)(INT_PTR)p, i, r; HANDLE me, t; DWORD id, v, w;
    if (k) ci(0, k == 1 ? 2 : 0);
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &me, 0, FALSE, DUPLICATE_SAME_ACCESS);
    for (r = 0; r < 2; r++) for (i = 0; i < 3; i++) {                     /* twice: the place is known the second time */
        t = CreateThread(0, 0, off, me, 0, &id); WaitForSingleObject(t, 5000); CloseHandle(t);
        v = call(i); w = i == 0 && k == 2 ? 102 : i == 1 && k == 1 ? 101 : 0; if (v != w) bad++;
        fprintf(o, "%s %s, %s: %s (%lu)\n", v == w ? "ok  " : "FAIL", nm[k], cn[i], v ? "goes on" : "stops", v); fflush(o);
    }
    if (k) cu(); return 0;
}
int main(int c, char **v)
{
    HMODULE h = LoadLibraryA("OLEFND.DLL"), ole = LoadLibraryA("OLE32.DLL"); int k; DWORD id; HANDLE t; o = fopen(v[1], "w"); f[0] = (F)GetProcAddress(h, "want_mta"); f[1] = (F)GetProcAddress(h, "want_sta"); f[2] = (F)GetProcAddress(h, "shared");
    ci = (void *)GetProcAddress(ole, "CoInitializeEx"); cu = (void *)GetProcAddress(ole, "CoUninitialize"); SetUnhandledExceptionFilter(flt); SetErrorMode(SEM_NOGPFAULTERRORBOX);
    for (k = 0; k < 3; k++) { t = CreateThread(0, 0, th, (LPVOID)(INT_PTR)k, 0, &id); WaitForSingleObject(t, 20000); CloseHandle(t); }
    fprintf(o, "%d failed\n", bad); fclose(o); return bad;
}
#endif
