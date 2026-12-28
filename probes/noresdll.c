/* noresdll.c - the DLL of noresolve.c: counts its DllMain calls in a named event (exists = it ran).
 * i686-w64-mingw32-gcc -O2 -s -shared -o noresdll.dll noresdll.c */
#include <windows.h>
__declspec(dllexport) int Answer(void) { return 42; }
BOOL WINAPI DllMain(HINSTANCE h, DWORD why, LPVOID r) { (void)h; (void)r; static HANDLE e; if (why == DLL_PROCESS_ATTACH) e = CreateEventA(NULL, TRUE, TRUE, "NoResRan"); if (why == DLL_PROCESS_DETACH) CloseHandle(e); return TRUE; }
