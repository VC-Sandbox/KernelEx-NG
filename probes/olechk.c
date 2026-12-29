/* olechk.c - OLECHK.EXE out: Chromium's COM apartment check built into a function, as in Chrome 158 (BeginDownload, chrome.dll+c99d6cd): mov eax,fs:[18h]; mov eax,[eax+0F80h];
 * 0 = no COM; else [eax+0Ch] & 1C0h == 140h for the MTA, bit 80h for an STA. On Windows 98 that place is a record of KERNEL32: the probe puts 0, a readable and an unreadable
 * value there for the moment of the check (and the old value back: Windows may have used the record meanwhile, so restart Windows after this test) and asks in threads without COM, with an STA and with the MTA. OLECHKD.DLL (-DDLL) has the check. */
#include <windows.h>
#include <stdio.h>
#include <setjmp.h>
#ifdef DLL
__declspec(dllexport) __attribute__((naked)) DWORD check(void) { __asm__("movl %fs:0x18, %eax\n\tmovl 0xf80(%eax), %eax\n\ttestl %eax, %eax\n\tje 1f\n\tmovl 0xc(%eax), %eax\n1:\tret"); }
__declspec(dllexport) __attribute__((naked)) DWORD check2(void) { __asm__("pushl %esi\n\tmovl %fs:0x18, %ecx\n\txorl %eax, %eax\n\tmovl 0xf80(%ecx), %esi\n\ttestl %esi, %esi\n\tje 1f\n\tmovl 0xc(%esi), %eax\n1:\tpopl %esi\n\tret"); }
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) { return TRUE; }
#else
typedef DWORD (*F)(void); static F f1, f2; static FILE *o; static int bad; static HRESULT (WINAPI *ci)(LPVOID, DWORD); static void (WINAPI *cu)(void); static DWORD g_junk[8] = { 1, 1, 1, 0x40 };
static jmp_buf g_j; static void back(void) { longjmp(g_j, 1); }
static LONG WINAPI flt(PEXCEPTION_POINTERS p) { if (p->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH; p->ContextRecord->Eip = (DWORD)back; p->ContextRecord->Esp &= ~15; return EXCEPTION_CONTINUE_EXECUTION; }
static DWORD call(F f) { return setjmp(g_j) ? 0xFA17FA17 : f(); }   /* FA17FA17: it faulted */
static DWORD WINAPI th(LPVOID p)
{
    static const char *nm[] = { "no COM", "STA", "MTA" }, *vn[] = { "as it is", "0", "readable junk", "unreadable junk" }; int k = (int)(INT_PTR)p, i, j; BYTE *tib; DWORD *a, old, r, want; static const DWORD v[] = { 0, 0, (DWORD)g_junk, 0x6e756f66 };
    __asm__ volatile("movl %%fs:0x18, %0" : "=r"(tib)); a = (DWORD *)(tib + 0xF80); if (k) ci(0, k == 1 ? 2 : 0);
    if (IsBadWritePtr(a, 4)) { fprintf(o, "%s: nothing behind the thread block, the read itself faults\n", nm[k]);
        for (j = 0; j < 2; j++) { r = call(j ? f2 : f1); want = k == 0 ? r == 0 : k == 1 ? (r & 0x1C0) == 0x80 : (r & 0x1C0) == 0x140; bad += !want; fprintf(o, "%s %s, form %d: flags %lx\n", want ? "ok  " : "FAIL", nm[k], j + 1, r); } goto out; }
    for (i = 0; i < 4; i++) for (j = 0; j < 2; j++) {
        old = *a; if (i) *a = v[i];
        r = call(j ? f2 : f1);
        if (i) *a = old;
        want = k == 0 ? r == 0 : k == 1 ? (r & 0x1C0) == 0x80 : (r & 0x1C0) == 0x140; bad += !want;
        fprintf(o, "%s %s, value %s, form %d: flags %lx\n", want ? "ok  " : "FAIL", nm[k], vn[i], j + 1, r); fflush(o);
    }
out: if (k) cu(); return 0;
}
int main(int c, char **v)
{
    HMODULE d, ol = LoadLibraryA("ole32.dll"); HANDLE h, h2; DWORD id; int k; o = fopen(c > 1 ? v[1] : "C:\\OC.TXT", "w"); SetUnhandledExceptionFilter(flt);
    ci = (void *)GetProcAddress(ol, "CoInitializeEx"); cu = (void *)GetProcAddress(ol, "CoUninitialize"); d = LoadLibraryA("OLECHKD.DLL"); if (!d) return 9; f1 = (F)GetProcAddress(d, "check"); f2 = (F)GetProcAddress(d, "check2");
    fprintf(o, "main thread:\n"); th((LPVOID)1); for (k = 0; k < 3; k++) { fprintf(o, "new thread:\n"); h = CreateThread(0, 0, th, (LPVOID)(INT_PTR)k, 0, &id); WaitForSingleObject(h, 8000); CloseHandle(h); } (void)h2;
    fprintf(o, "%d failed\n", bad); fclose(o); return bad;
}
#endif
