/* Only for test builds with the data breakpoint that was dropped before build 222 (tebole_ext.c): with others it reports exit code 4e.
 * dbexit.c - DBEXIT.EXE out: does a program with kexnt's data breakpoint (tebole_ext.c, DR3) end, when Windows itself touches the watched memory while it tidies up?
 * That happened by chance (2026-12-29: Supermium's last thread, KERNEL32+18ece, Windows stood still); here the breakpoint is put on the head of the
 * list that was being walked (BFFC9E1C in KERNEL32 4.10.2222; -m: the program's own list of DLLs, process record + 4Ch), and a program filter is set as Chromium does. Ways to end: 0 return from main, 1 ExitProcess, 2 TerminateProcess on itself, 3 ended by another
 * program, 4 ExitProcess from a second thread, 5 a second thread ends (ExitThread) and then the program. Needs OLECHKD.DLL (olechk.c), so that kexnt sets the breakpoint. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static volatile DWORD g_off = 0x30; static int g_mod;
static LONG WINAPI flt(PEXCEPTION_POINTERS p) { return EXCEPTION_CONTINUE_SEARCH; }
static DWORD aim(void)
{
    CONTEXT c; DWORD tib, pdb; __asm__ volatile("movl %%fs:0x18, %0" : "=r"(tib)); pdb = *(volatile DWORD *)(tib + g_off); c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(GetCurrentThread(), &c) || !(c.Dr7 & 0x40)) return 0;       /* kexnt did not arm this thread */
    c.Dr3 = g_mod ? pdb + 0x4C : 0xBFFC9E1C; c.Dr6 = 0; SetThreadContext(GetCurrentThread(), &c); return c.Dr3;
}
static DWORD WINAPI th(LPVOID p) { DWORD a = aim(); if (!a) ExitProcess(78); if ((INT_PTR)p == 4) ExitProcess(4); return 5; }
int main(int c, char **v)
{
    if (c > 2 && !strcmp(v[1], "child")) {
        int m = atoi(v[2]); HANDLE h; DWORD id; g_mod = c > 3; SetUnhandledExceptionFilter(flt); if (!LoadLibraryA("OLECHKD.DLL")) return 77; if (!aim()) return 78;
        if (m == 1) ExitProcess(1); if (m == 2) TerminateProcess(GetCurrentProcess(), 2); if (m == 3) { SetEvent(OpenEventA(EVENT_MODIFY_STATE, 0, "dbexit3")); Sleep(20000); }
        if (m >= 4) { h = CreateThread(0, 0, th, (LPVOID)(INT_PTR)m, 0, &id); WaitForSingleObject(h, 8000); GetExitCodeThread(h, &id); return id == 5 ? 5 : 79; }
        return m;
    } else {
        FILE *o = fopen(c > 1 ? v[1] : "C:\\DE.TXT", "w"); int n = c > 2 ? atoi(v[2]) : 5, m, i, bad = 0; char self[MAX_PATH], cmd[MAX_PATH + 32]; GetModuleFileNameA(0, self, MAX_PATH);
        for (m = 0; m < 6; m++) { int ok = 0; DWORD last = 0, w = 0; fprintf(o, "way %d: ", m); fflush(o);
            for (i = 0; i < n; i++) { STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; HANDLE e = CreateEventA(0, 1, 0, "dbexit3"); wsprintfA(cmd, "\"%s\" child %d%s", self, m, c > 3 ? " -m" : "");
                if (!CreateProcessA(self, cmd, 0, 0, 0, 0, 0, 0, &si, &pi)) break; if (m == 3) { WaitForSingleObject(e, 8000); Sleep(50); TerminateProcess(pi.hProcess, 3); }
                w = WaitForSingleObject(pi.hProcess, 10000); GetExitCodeProcess(pi.hProcess, &last); if (w == 0 && last == (DWORD)m) ok++; CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(e); }
            fprintf(o, "%d of %d ended as they should (last: wait %lu, exit code %lx)\n", ok, n, w, last); fflush(o); bad += ok != n; }
        fprintf(o, "%d failed\n", bad); fclose(o); return bad;
    }
}
