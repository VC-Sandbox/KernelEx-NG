/* crt486_compat.h - KernelEx-NG: force-included when the C runtime start-up code in this folder (mingw-w64 v13 sources)
 * is compiled with OLDER mingw-w64 headers, e.g. Debian's GNU MinGW (v12), which builds the releases. The sources stay
 * unchanged; v13 headers make this file empty. */
#include <_mingw.h>
#if defined(__MINGW64_VERSION_MAJOR) && __MINGW64_VERSION_MAJOR < 13
#include <stddef.h>   /* wchar_t: the older corecrt_startup.h does not include it itself */
#ifndef __MINGW_IMP_SYMBOL
#define __MINGW_IMP_SYMBOL(sym) _imp__##sym   /* i386: the C name gets one more underscore */
#endif
typedef int (__cdecl *_PIFV_486)(void);
/* not dllimport: Windows 98's msvcrt.dll has no _initterm_e - crt486 has its own (_initterm_e.c) */
int __cdecl _initterm_e(_PIFV_486 *, _PIFV_486 *);
/* v13's crtexe.c atexit() calls _crt_atexit, which only v13's libmsvcrt.a has: crt_atexit486.c */
#endif
