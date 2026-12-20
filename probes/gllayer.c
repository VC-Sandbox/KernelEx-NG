/* gllayer: stand-in for an OpenGL layer DLL (glpick test only): exports one function, loads nothing. */
#include <windows.h>
__declspec(dllexport) int WINAPI gllayer_marker(void) { return 42; }
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) { (void)h; (void)r; (void)p; return TRUE; }
