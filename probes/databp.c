/* databp.c - DATABP.EXE out: a data breakpoint (DR1, read or write, 4 bytes) in one thread. 1. the program reads the place: is the exception there, with EIP behind the read?
 * 2. ring 0 reads and writes it (WriteFile / ReadFile with the place in the buffer): does Windows 98 survive, does an exception arrive? 3. KERNEL32 touches it in ring 3
 * (lstrcpyA, GetLocalTime). KEXNT is not needed: SetUnhandledExceptionFilter catches it. The file is written before each step. */
#include <windows.h>
#include <stdio.h>
static volatile DWORD g_v[4]; static volatile LONG g_hit; static volatile DWORD g_eip[64], g_dr6; static HANDLE g_main; static FILE *o;
static volatile LONG g_clear;                 /* 1: the filter itself takes the breakpoint out of the context it goes on with */
static LONG WINAPI flt(PEXCEPTION_POINTERS p)
{
    if (p->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP) return EXCEPTION_CONTINUE_SEARCH;
    if (g_hit < 64) g_eip[g_hit] = p->ContextRecord->Eip; g_hit++; g_dr6 = p->ContextRecord->Dr6; p->ContextRecord->Dr6 = 0;
    if (g_clear) { p->ContextRecord->Dr1 = 0; p->ContextRecord->Dr7 &= ~0xF0000CUL; } return EXCEPTION_CONTINUE_EXECUTION;
}
static DWORD WINAPI arm(LPVOID on)
{
    CONTEXT c; SuspendThread(g_main); c.ContextFlags = CONTEXT_DEBUG_REGISTERS; GetThreadContext(g_main, &c); c.Dr1 = on ? (DWORD)&g_v[1] : 0;
    c.Dr7 = on ? (c.Dr7 & ~0xF00000UL) | (1UL << 2) | (3UL << 20) | (3UL << 22) : c.Dr7 & ~4UL; c.Dr6 = 0; SetThreadContext(g_main, &c); ResumeThread(g_main); return 0;
}
static void say(const char *n) { fprintf(o, "%-44s hits %ld eip %lx dr6 %lx\n", n, g_hit, g_hit ? g_eip[0] : 0, g_dr6); fflush(o); g_hit = 0; g_dr6 = 0; }
int main(int c, char **v)
{
    HANDLE h, f; DWORD id, n, x; int i; char *b = (char *)g_v; o = fopen(c > 1 ? v[1] : "C:\\DB.TXT", "w"); SetUnhandledExceptionFilter(flt);
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &g_main, 0, FALSE, DUPLICATE_SAME_ACCESS);
    h = CreateThread(0, 0, arm, (LPVOID)1, 0, &id); WaitForSingleObject(h, 5000); Sleep(50); fprintf(o, "place %p\n", &g_v[1]); fflush(o); g_hit = 0;
    x = g_v[1]; say("program reads"); g_v[1] = 7; say("program writes"); x = g_v[0]; say("neighbour read (0 expected)");
    f = CreateFileA("C:\\DB.BIN", GENERIC_READ | GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0); g_hit = 0;
    WriteFile(f, b, 16, &n, 0); say("ring 0 reads it: WriteFile"); SetFilePointer(f, 0, 0, FILE_BEGIN); ReadFile(f, b, 16, &n, 0); say("ring 0 writes it: ReadFile");
    for (i = 0; i < 2000; i++) { SetFilePointer(f, 0, 0, FILE_BEGIN); WriteFile(f, b, 16, &n, 0); } say("2000 x WriteFile"); CloseHandle(f); DeleteFileA("C:\\DB.BIN");
    lstrcpyA(b, "0123456789"); say("KERNEL32 writes it: lstrcpyA"); GetLocalTime((SYSTEMTIME *)b); say("KERNEL32 writes it: GetLocalTime");
    h = CreateThread(0, 0, arm, 0, 0, &id); WaitForSingleObject(h, 5000); Sleep(50); g_hit = 0; x = g_v[1]; say("off again (0 expected)");
    /* 4. can a thread switch its own breakpoint off, without a helper thread (needed while the process ends)? */
    h = CreateThread(0, 0, arm, (LPVOID)1, 0, &id); WaitForSingleObject(h, 5000); Sleep(50); g_hit = 0; g_clear = 1; x = g_v[1]; g_clear = 0; say("on again, filter clears it (1 expected)");
    x = g_v[1]; say("after the filter's change (0: it counts)"); Sleep(100); x = g_v[1]; say("same after a Sleep");
    h = CreateThread(0, 0, arm, (LPVOID)1, 0, &id); WaitForSingleObject(h, 5000); Sleep(50); g_hit = 0; x = g_v[1]; say("on again (1 expected)");
    {   CONTEXT k; BOOL a, b2; k.ContextFlags = CONTEXT_DEBUG_REGISTERS; a = GetThreadContext(GetCurrentThread(), &k); fprintf(o, "own context: get %d dr1 %lx dr7 %lx\n", a, k.Dr1, k.Dr7);
        k.Dr1 = 0; k.Dr7 &= ~0xF0000CUL; k.Dr6 = 0; b2 = SetThreadContext(GetCurrentThread(), &k); fprintf(o, "own context: set %d error %lu\n", b2, GetLastError()); g_hit = 0; }
    x = g_v[1]; say("after SetThreadContext on itself (0: it counts)"); Sleep(100); x = g_v[1]; say("same after a Sleep");
    fprintf(o, "end %lu\n", x); fclose(o); return 0;
}
