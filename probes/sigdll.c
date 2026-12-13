/* sigdll.c: tiny test DLLs for sigcheck.c (SIGDEP.DLL, SIGSYS.DLL; SIGIMP.DLL with -DIMPORTS imports SIGDEP.DLL) */
#include <windows.h>
#ifdef IMPORTS
__declspec(dllimport) int __cdecl sigf(void);
__declspec(dllexport) int __cdecl sigg(void) { return sigf() + 1; }
#else
__declspec(dllexport) int __cdecl sigf(void) { return 41; }
#endif
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) { return TRUE; }
