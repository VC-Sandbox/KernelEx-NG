/* thrkill.c - THRKILL.EXE out rounds [w]: a program that makes threads all the time is ended from outside, by Windows 98's own TerminateProcess (this program
 * has no KernelEx-NG guard around it). Windows misses a thread that is made at that moment; the process must be gone all the same. w: threads that go to sleep
 * and wake each other all the time (one that is just going to sleep is missed too).
 * It loads OLECHKD.DLL (olechk.c): kexnt has breakpoints then and makes each thread suspended first, as with Chrome, Edge and Supermium.
 * THRKILM.EXE is the same file with the name of a modern program (exports KexNG_ModernProcess): it is the one that makes threads. */
#include <windows.h>
#include <stdio.h>
#if defined(KILLMODERN)
__declspec(dllexport) int KexNG_ModernProcess = 1;
#endif
#ifdef MODERN
__declspec(dllexport) int KexNG_ModernProcess = 1;
static DWORD WINAPI t(LPVOID p) { Sleep(INFINITE); return 0; }
static DWORD WINAPI m(LPVOID p) { for (;;) { DWORD i; HANDLE h = CreateThread(NULL, 0, t, NULL, 0, &i); if (h) { Sleep(0); TerminateThread(h, 0); CloseHandle(h); } } }
static HANDLE ev[24];
static DWORD WINAPI w(LPVOID p) { int k = (int)(ULONG_PTR)p; for (;;) { SetEvent(ev[k ^ 1]); WaitForSingleObject(ev[k], INFINITE); } }   /* pairs that wake each other */
int main(int c, char **v) { DWORD i; int k; if (c > 1) { for (k = 0; k < 24; k++) ev[k] = CreateEventA(NULL, FALSE, FALSE, NULL); for (k = 0; k < 24; k++) CreateThread(NULL, 0, w, (LPVOID)(ULONG_PTR)k, 0, &i); Sleep(60000); return 0; }
    LoadLibraryA("C:\\OLECHKD.DLL"); for (k = 0; k < 4; k++) CreateThread(NULL, 0, m, NULL, 0, &i); Sleep(60000); return 0; }
#else
int main(int c, char **v)
{
    FILE *o = fopen(v[1], "w"); int r, n = atoi(v[2]), left = 0; DWORD t0 = GetTickCount();
    for (r = 0; r < n; r++) {
        STARTUPINFOA si; PROCESS_INFORMATION pi; char cmd[40]; lstrcpyA(cmd, c > 3 ? "C:\\THRKILM.EXE w" : "C:\\THRKILM.EXE"); memset(&si, 0, sizeof si); si.cb = sizeof si;
        if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { fprintf(o, "no start, error %lu\n", GetLastError()); break; }
        Sleep(400 + (GetTickCount() * 7) % 150); TerminateProcess(pi.hProcess, 1);
        if (WaitForSingleObject(pi.hProcess, 5000)) left++;
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
    fprintf(o, "%d rounds, %d processes stayed (%lu s)\n", r, left, (GetTickCount() - t0) / 1000); fclose(o); return left;
}
#endif
