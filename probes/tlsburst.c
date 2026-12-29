/* tlsburst.c - TLSBURST.EXE out seconds: does every new thread have its static TLS blocks (fs:[2Ch][index]) when its start routine runs? Bursts of threads while the
 * main thread loads and frees DLLs and uses TlsAlloc, as Firefox 162 does at start (two new threads found the slots of xul.dll and mozglue.dll empty).
 * -DDLL: the DLL with a TLS directory (TLSBSTA.DLL imported, TLSBDYN.DLL loaded later). mingw's start-up code brings the directory; _tls_index is its slot. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
extern ULONG _tls_index;
#ifdef DLL
__declspec(dllexport) ULONG idx(void) { return _tls_index; }
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) { return TRUE; }
#else
__declspec(dllimport) ULONG idx(void);
typedef ULONG (*IDX)(void);
static ULONG g_i[3]; static volatile LONG g_run, g_miss[3], g_done, g_late, g_nb; static char g_note[4000]; static CRITICAL_SECTION g_cs;
static DWORD *slots(void) { DWORD *s; __asm__ volatile("movl %%fs:0x2c, %0" : "=r"(s)); return s; }
static DWORD WINAPI th(LPVOID p)
{
    DWORD *s = slots(); int i, bad = 0;
    for (i = 0; i < 3; i++) if (g_i[i] != ~0u && !s[g_i[i]]) { InterlockedIncrement(&g_miss[i]); bad |= 1 << i; }
    if (bad) { int k; Sleep(20); for (k = i = 0; i < 3; i++) if (g_i[i] != ~0u && !s[g_i[i]]) k |= 1 << i; if (!k) InterlockedIncrement(&g_late);
        EnterCriticalSection(&g_cs); if (strlen(g_note) < 3600) sprintf(g_note + strlen(g_note), "  thread %lx burst %d (phase %d): missing exe/static/dynamic mask %d, 20 ms later %d; slots0-3 %lx %lx %lx %lx\n", GetCurrentThreadId(), (int)(INT_PTR)p >> 4, (int)(INT_PTR)p & 15, bad, k, s[0], s[1], s[2], s[3]); LeaveCriticalSection(&g_cs); }
    InterlockedIncrement(&g_done); return 0;
}
static DWORD WINAPI other(LPVOID p) { while (g_run) { DWORD t[6]; int i; for (i = 0; i < 6; i++) t[i] = TlsAlloc(); for (i = 0; i < 6; i++) TlsFree(t[i]); Sleep((DWORD)(INT_PTR)p); } return 0; }
int main(int c, char **v)
{
    static const char *dl[] = { "dwrite.dll", "msimg32.dll", "winspool.drv", "rasapi32.dll", "msacm32.dll", "d3d11.dll", "wininet.dll", "dbghelp.dll" };
    FILE *o = fopen(c > 1 ? v[1] : "C:\\TB.TXT", "w"); DWORD t0 = GetTickCount(), lim = (c > 2 ? atoi(v[2]) : 20) * 1000; HMODULE d; int b, i, n = 0; DWORD id; HANDLE h, x;
    InitializeCriticalSection(&g_cs); d = LoadLibraryA("TLSBDYN.DLL"); g_i[0] = _tls_index; g_i[1] = idx(); g_i[2] = d ? ((IDX)GetProcAddress(d, "idx"))() : ~0u;
    fprintf(o, "slots: exe %lu, imported dll %lu, loaded dll %ld\n", g_i[0], g_i[1], g_i[2]); fflush(o); g_run = 1; x = CreateThread(0, 0, other, (LPVOID)1, 0, &id);
    for (b = 0; GetTickCount() - t0 < lim; b++) {
        int ph = b % 4; HMODULE m = 0;
        for (i = 0; i < 4; i++) { h = CreateThread(0, 0, th, (LPVOID)(INT_PTR)(b << 4 | ph), 0, &id); if (h) { n++; CloseHandle(h); } }
        if (ph) m = LoadLibraryA(dl[b / 4 % 8]);
        for (i = 0; i < 4; i++) { h = CreateThread(0, 0, th, (LPVOID)(INT_PTR)(b << 4 | ph | 8), 0, &id); if (h) { n++; CloseHandle(h); } }
        if (ph == 3) Sleep(0);
        if (m && ph != 2) FreeLibrary(m);
        while (n - g_done > 24) Sleep(1);
    }
    g_run = 0; for (i = 0; i < 200 && g_done < n; i++) Sleep(20); WaitForSingleObject(x, 2000);
    fprintf(o, "%d bursts, %d threads (%ld ended): missing exe %ld, imported %ld, loaded %ld; there 20 ms later %ld\n%s", b, n, g_done, g_miss[0], g_miss[1], g_miss[2], g_late, g_note);
    fclose(o); ExitProcess(g_miss[0] + g_miss[1] + g_miss[2] ? 1 : 0);
}
#endif
