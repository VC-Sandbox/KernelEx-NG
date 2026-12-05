/* aliastiny.c - ALIASTNY.DLL: an almost empty DLL that ALIASLOOP.EXE mode 10 loads (a file the Windows 98 loader
 * maps as a module while the probe also has file mappings of it). */
#include <windows.h>
__declspec(dllexport) int tiny_value = 42;
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) { return TRUE; }
