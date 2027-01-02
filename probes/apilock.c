/* apilock.c - APILOCK.EXE out: a function of an API set DLL called for the first time by a thread that holds lock L, while an ending thread holds the loader lock and
 * wants L in a DLL's DLL_THREAD_DETACH (the C runtime's setlocale does that). On NT the call needs no loader lock. APILOCKD.DLL is the DLL (-DDLL). */
#define _WIN32_WINNT 0x0600
#include <windows.h>
#ifdef DLL
CRITICAL_SECTION L; __declspec(dllexport) CRITICAL_SECTION *lock(void) { return &L; }
static HANDLE ev; static volatile LONG on;
__declspec(dllexport) void arm(HANDLE e) { ev = e; on = 1; }
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) { if (r == DLL_PROCESS_ATTACH) InitializeCriticalSection(&L); if (r == DLL_THREAD_DETACH && InterlockedExchange((LONG *)&on, 0)) { SetEvent(ev); EnterCriticalSection(&L); LeaveCriticalSection(&L); } return TRUE; }
#else
#include <stdio.h>
__declspec(dllexport) int KexNG_ModernProcess = 1;
static FILE *o; static volatile LONG done;
static DWORD WINAPI dog(LPVOID p) { int i; for (i = 0; i < 60 && !done; i++) Sleep(100); if (!done) { fprintf(o, "FAIL stood still: %s\n1 failed\nend\n", (char *)p); fclose(o); TerminateProcess(GetCurrentProcess(), 1); } return 0; }
static DWORD WINAPI ends(LPVOID p) { Sleep(50); return 0; }
int main(int c, char **v)
{
    HMODULE a = LoadLibraryA("api-ms-win-core-localization-l1-2-0.dll"), d = LoadLibraryA("C:\\APILOCKD.DLL"); HANDLE e = CreateEventA(NULL, FALSE, FALSE, NULL), t; DWORD x;
    DWORD (WINAPI *f)(void) = (void *)GetProcAddress(a, "GetThreadLocale"); CRITICAL_SECTION *(*lk)(void) = (void *)GetProcAddress(d, "lock"); void (*arm)(HANDLE) = (void *)GetProcAddress(d, "arm");
    o = fopen(v[1], "w"); if (!f || !lk || !arm) { fprintf(o, "FAIL missing %p %p %p\n1 failed\nend\n", f, lk, arm); fclose(o); return 1; }
    CreateThread(NULL, 0, dog, "first call of an API set function under a lock", 0, &x); Sleep(200);
    EnterCriticalSection(lk()); t = CreateThread(NULL, 0, ends, NULL, 0, &x); arm(e); WaitForSingleObject(e, 5000); Sleep(50);
    x = f(); LeaveCriticalSection(lk()); done = 1; WaitForSingleObject(t, 3000);
    fprintf(o, "ok   the call came back, locale %lx\n0 failed\nend\n", x); fclose(o); return 0;
}
#endif
