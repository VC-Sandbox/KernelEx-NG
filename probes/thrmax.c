/* thrmax.c [log] [max] - how many more threads Windows makes, which error ends it, and whether a program can still be started then.
 * Plain Windows program (no KernelEx needed).
 * Link with -Wl,--stack,65536: with the usual 2 MB reserve it is this program's own 2 GB that run out (at 953), not Windows. Appends one line to the log; default C:\THRMAX.LOG */
#include <windows.h>
#include <stdio.h>
static HANDLE go;
static DWORD WINAPI w(LPVOID p) { WaitForSingleObject(go, INFINITE); return 0; }
static HANDLE t[8000];
int main(int argc, char **argv)
{
    int max = argc > 2 ? atoi(argv[2]) : 7000, n, i; DWORD id, e = 0, pe = 0; BOOL ok; MEMORYSTATUS ms;
    STARTUPINFOA si; PROCESS_INFORMATION pi; char c[] = "C:\\WINDOWS\\NOTEPAD.EXE"; FILE *f = fopen(argc > 1 ? argv[1] : "C:\\THRMAX.LOG", "a");
    go = CreateEventA(NULL, TRUE, FALSE, NULL); ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si); GlobalMemoryStatus(&ms);
    for (n = 0; n < max; n++) if (!(t[n] = CreateThread(NULL, 0, w, NULL, 0, &id))) { e = GetLastError(); break; }
    ok = CreateProcessA(NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi); pe = ok ? 0 : GetLastError();
    if (ok) { WaitForInputIdle(pi.hProcess, 10000); PostThreadMessageA(pi.dwThreadId, WM_QUIT, 0, 0); WaitForSingleObject(pi.hProcess, 10000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
    SetEvent(go); for (i = 0; i < n; i++) { WaitForSingleObject(t[i], 5000); CloseHandle(t[i]); }
    fprintf(f, "RAM %lu MB (free %lu): %d more threads, then error %lu; starting a program then: %s, error %lu\n", ms.dwTotalPhys >> 20, ms.dwAvailPhys >> 20, n, e, ok ? "works" : "fails", pe);
    fclose(f); return 0;
}
