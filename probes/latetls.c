/* latetls.c - probe: a DLL built for Windows 6.0 with static TLS, loaded with LoadLibrary into a Windows 98 program: its DllMain and a new thread
 * must see their own initialised copy. DLL: i686-w64-mingw32-gcc -DDLL -O2 -s -shared -Wl,--major-subsystem-version,6,--major-os-version,6 -o latetls.dll latetls.c
 * program (4.0): i686-w64-mingw32-gcc -O2 -s -o latetls98.exe latetls.c */
#include <windows.h>
#include <stdio.h>
#ifdef DLL
extern DWORD _tls_index; static int seen = -1;
__attribute__((section(".tls$KEX"))) DWORD t_val = 0x1234ABCD;
static DWORD get(void) { BYTE **a = (BYTE **)__readfsdword(0x2C); extern char _tls_start[]; return a && a[_tls_index] ? *(DWORD *)(a[_tls_index] + ((char *)&t_val - _tls_start)) : 0; }
__declspec(dllexport) DWORD Val(void) { return get(); }
__declspec(dllexport) int Port(void) { HANDLE p = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0); if (p) CloseHandle(p); return p != NULL; }   /* kexnt's function for this DLL */
__declspec(dllexport) int Seen(void) { return seen; }
BOOL WINAPI DllMain(HINSTANCE h, DWORD why, LPVOID r) { (void)h; (void)r; if (why == DLL_PROCESS_ATTACH) { CRITICAL_SECTION c; InitializeCriticalSectionEx(&c, 0, 0); seen = get() == 0x1234ABCD; DeleteCriticalSection(&c); } return TRUE; }
#else
static DWORD (*val)(void); static HMODULE k32[2]; static DWORD kerr[2];
static DWORD WINAPI th(LPVOID p) { *(DWORD *)p = val(); SetLastError(0); k32[1] = GetModuleHandleA("KERNEL32.DLL"); kerr[1] = GetLastError(); return 0; }
int main(int c, char **v)
{
    HMODULE h = LoadLibraryA(c > 1 ? v[1] : "LATETLS.DLL"); DWORD t = 0, id; HANDLE x; int bad = 0;
    if (!h) { printf("not loaded: %lu\nlatetls: 1 failures\n", GetLastError()); return 1; }
    val = (DWORD (*)(void))GetProcAddress(h, "Val"); bad += ((int (*)(void))GetProcAddress(h, "Seen"))() != 1; bad += val() != 0x1234ABCD;
    x = CreateThread(NULL, 0, th, &t, 0, &id); WaitForSingleObject(x, 5000); bad += t != 0x1234ABCD;
    bad += ((int (*)(void))GetProcAddress(h, "Port"))() != 1;
    k32[0] = GetModuleHandleA("KERNEL32.DLL"); kerr[0] = GetLastError(); bad += !k32[0] + !k32[1];
    printf("KERNEL32 for the program: main thread %p (%lu), new thread %p (%lu)\n", (void *)k32[0], kerr[0], (void *)k32[1], kerr[1]);
    printf("the DLL's completion port %d; ", ((int (*)(void))GetProcAddress(h, "Port"))());
    printf("in DllMain %d, main thread %lx, new thread %lx\nlatetls: %d failures\n", ((int (*)(void))GetProcAddress(h, "Seen"))(), val(), t, bad); return bad;
}
#endif
