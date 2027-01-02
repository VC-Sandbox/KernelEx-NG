/* winkill.c - WINKILL.EXE out rounds mode: a modern program whose threads create and destroy windows all the time is ended by force. Windows 98's USER32 takes the
 * machine-wide mutex "User32WindowHandleMutex" when a window goes away. A thread ended while it has the mutex needs its process's loader lock to go; the owner of that
 * lock is destroying ITS left-over window and waits for the mutex: both stay, and every program that closes a window after that waits for ever.
 * After each round the mutex must be free within 5 s (then the test stops: only a restart of Windows helps).
 * mode S: the program ends itself (TerminateProcess(self), as browser helpers do); O: this program ends it. WINKILM.EXE: the same file with -DMODERN (subsystem 6).
 * WINKILL.EXE: without it a Windows 98 program; WINKILN.EXE: -DKILLMODERN, a modern one (its TerminateProcess goes through kexnt). */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#if defined(MODERN) || defined(KILLMODERN)
__declspec(dllexport) int KexNG_ModernProcess = 1;
#endif
#ifdef MODERN
static HWND mk(void) { return CreateWindowExA(WS_EX_TOOLWINDOW, "STATIC", "winkill", WS_POPUP, 0, 0, 5, 5, 0, 0, GetModuleHandleA(0), 0); }
static DWORD WINAPI churn(LPVOID p) { for (;;) { HWND w = mk(); if (w) DestroyWindow(w); else Sleep(1); } }
static DWORD WINAPI keep(LPVOID p) { MSG m; int i; for (i = 0; i < 3; i++) mk(); while (GetMessageA(&m, 0, 0, 0) > 0) DispatchMessageA(&m); return 0; }
int main(int c, char **v) { DWORD i; int k; for (k = 0; k < 5; k++) CreateThread(0, 0, keep, 0, 0, &i); for (k = 0; k < 6; k++) CreateThread(0, 0, churn, 0, 0, &i);
    if (c > 1 && v[1][0] == 'S') { Sleep(150 + atoi(v[2])); TerminateProcess(GetCurrentProcess(), 7); } Sleep(30000); return 0; }
#else
int main(int c, char **v)
{
    FILE *o = fopen(v[1], "w"); int r, n = atoi(v[2]), left = 0, lost = 0; char m = v[3][0]; HANDLE mx = OpenMutexA(SYNCHRONIZE, FALSE, "User32WindowHandleMutex"); DWORD t0 = GetTickCount(), w;
    fprintf(o, "mutex %s\n", mx ? "found" : "NOT FOUND"); fflush(o);
    for (r = 0; r < n && !lost; r++) {
        STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; char cmd[60]; wsprintfA(cmd, "C:\\WINKILM.EXE %c %d", m, (r * 37) % 90);
        if (!CreateProcessA(0, cmd, 0, 0, 0, 0, 0, 0, &si, &pi)) { fprintf(o, "no start %lu\n", GetLastError()); break; }
        if (m == 'O') { Sleep(250 + (r * 37) % 90); TerminateProcess(pi.hProcess, 7); }
        if (WaitForSingleObject(pi.hProcess, 6000)) left++;
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        if (mx) { w = WaitForSingleObject(mx, 5000); if (w == WAIT_TIMEOUT) lost = 1; else ReleaseMutex(mx); }
    }
    fprintf(o, "mode %c: %d rounds, %d processes stayed, mutex %s (%lu s)\n", m, r, left, lost ? "LOST" : "free", (GetTickCount() - t0) / 1000); fclose(o); return lost;
}
#endif
