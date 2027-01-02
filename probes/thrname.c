/* THRNAME.EXE <out> [threads]: gives that many threads (200) a name, then one faults. The program's own filter must be called, once.
 * Up to build 226 the names from the 130th on were written over kexnt's pointer to that filter. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
typedef HRESULT (WINAPI *T_STD)(HANDLE, PCWSTR);
static T_STD g_std; static FILE *o; static LONG g_done, g_calls; static HANDLE g_go;
static LONG WINAPI filter(PEXCEPTION_POINTERS e) { LONG n = InterlockedIncrement(&g_calls); fprintf(o, "filter called, time %ld, code %08lx: %s\nEND\n", n, e->ExceptionRecord->ExceptionCode, n == 1 && e->ExceptionRecord->ExceptionCode == 0xC0000005 ? "PASS" : "FAIL"); fflush(o); ExitProcess(n == 1 ? 0 : 1); return 1; }
static DWORD WINAPI named(LPVOID p) { HRESULT r = g_std(GetCurrentThread(), L"thread of a pool with a long name, more than the table keeps"); (void)p; if (r >= 0) InterlockedIncrement(&g_done); WaitForSingleObject(g_go, 60000); return 0; }      /* all at once: Windows 98 gives an ended thread's number again */
static DWORD WINAPI bad(LPVOID p) { *(volatile int *)p = 1; return 0; }
int main(int c, char **v)
{
    int i, n = c > 2 ? atoi(v[2]) : 200; HANDLE h; DWORD t;
    o = fopen(c > 1 ? v[1] : "THRNAME.TXT", "w"); if (!o) return 2;
    g_std = (T_STD)(void *)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), "SetThreadDescription"); if (!g_std) { fprintf(o, "no SetThreadDescription\nEND\n"); fclose(o); return 3; }
    SetUnhandledExceptionFilter(filter); g_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (i = 0; i < n; i++) { h = CreateThread(NULL, 0x10000, named, NULL, 0, &t); if (!h) break; CloseHandle(h); }
    for (i = 0; i < 100 && g_done < n; i++) Sleep(100);
    fprintf(o, "%ld of %d threads named\n", g_done, n); fflush(o);
    h = CreateThread(NULL, 0, bad, (LPVOID)0x10, 0, &t); WaitForSingleObject(h, 20000); fprintf(o, "filter not called: FAIL\nEND\n"); fflush(o); return 1;
}
