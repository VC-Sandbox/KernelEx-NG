/* crt_atexit486.c - KernelEx-NG (not from mingw-w64): with mingw-w64 headers older than v13 (Debian's GNU MinGW, which
 * builds the releases) the v13 start-up code in this folder calls _crt_atexit, which the older
 * libmsvcrt.a does not have (crtexe.o links it as a plain function). Windows 98's msvcrt.dll has _onexit, which does the same for a program. */
#include <stdlib.h>
#if defined(__MINGW64_VERSION_MAJOR) && __MINGW64_VERSION_MAJOR < 13
typedef void (__cdecl *pvfv486)(void);
int __cdecl _crt_atexit(pvfv486 func);
int __cdecl _crt_atexit(pvfv486 func) { return _onexit((_onexit_t)func) ? 0 : -1; }   /* crtexe.o calls it directly */
#endif
