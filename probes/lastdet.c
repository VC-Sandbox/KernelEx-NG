/* lastdet.c - which thread runs the DLLs' process detach? NT: the one that called ExitProcess. Windows 98: the one that dies last.
 * LASTDET.EXE log: 20 children; each has five threads, three of them at idle priority, that wait for an event with a time limit of 1 ms, over and over (often just waking), or read a file, and
 * calls ExitProcess; LASTDETD.DLL's detach compares the thread with the one that called and adds a line to the log.
 * i686-w64-mingw32-gcc -O1 -DDLL -shared lastdet.c -o LASTDETD.DLL ; i686-w64-mingw32-gcc -O1 lastdet.c -o LASTDET.EXE (both subsystem 6.0) */
#include <windows.h>
#include <stdio.h>
#ifdef DLL
__declspec(dllexport) volatile DWORD who; __declspec(dllexport) char logn[MAX_PATH];
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p)
{
    (void)h; (void)p;
    if (r == DLL_PROCESS_DETACH && who) { char b[80]; DWORD n; HANDLE f = CreateFileA(logn, GENERIC_WRITE, 3, NULL, OPEN_ALWAYS, 0, NULL); SetFilePointer(f, 0, NULL, FILE_END);
        n = wsprintfA(b, "%s\r\n", who == GetCurrentThreadId() ? "caller" : "ANOTHER THREAD"); WriteFile(f, b, n, &n, NULL); CloseHandle(f); }
    return TRUE;
}
#else
static HANDLE ev; static CRITICAL_SECTION cs; static DWORD WINAPI th(LPVOID p)
{
    static char b[5][65536]; static LONG n; int k = (int)InterlockedIncrement(&n) - 1; char w[MAX_PATH]; HANDLE f; DWORD g; (void)p; GetSystemDirectoryA(w, 200); lstrcatA(w, "\\SHELL32.DLL"); f = CreateFileA(w, GENERIC_READ, 3, NULL, OPEN_EXISTING, 0, NULL);
    for (;;) { if (k & 1) { SetFilePointer(f, 0, NULL, FILE_BEGIN); while (ReadFile(f, b[k], 65536, &g, NULL) && g) ; } else { WaitForSingleObject(ev, 1); EnterCriticalSection(&cs); GetTickCount(); LeaveCriticalSection(&cs); } }
}
int main(int c, char **v)
{
    int i; DWORD t; char m[MAX_PATH + 40], e[MAX_PATH]; if (c < 2) return 1;
    if (c > 2) {
        HMODULE d = LoadLibraryA("LASTDETD.DLL"); volatile DWORD *who = (volatile DWORD *)GetProcAddress(d, "who"); char *l = (char *)GetProcAddress(d, "logn");
        lstrcpyA(l, v[1]); ev = CreateEventA(NULL, TRUE, FALSE, NULL); InitializeCriticalSection(&cs); for (i = 0; i < 5; i++) { HANDLE x = CreateThread(NULL, 0, th, NULL, 0, &t); SetThreadPriority(x, i < 3 ? THREAD_PRIORITY_IDLE : THREAD_PRIORITY_NORMAL); }
        Sleep(60 + 7 * atoi(v[2])); *who = GetCurrentThreadId(); ExitProcess(0);
    }
    DeleteFileA(v[1]); GetModuleFileNameA(NULL, e, sizeof e);
    for (i = 1; i <= 20; i++) { STARTUPINFOA s = { sizeof s }; PROCESS_INFORMATION p; wsprintfA(m, "\"%s\" %s %d", e, v[1], i); if (!CreateProcessA(NULL, m, NULL, NULL, FALSE, 0, NULL, NULL, &s, &p)) continue; WaitForSingleObject(p.hProcess, 8000); }
    return 0;
}
#endif
