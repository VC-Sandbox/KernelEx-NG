/* kxwine.h - KernelEx-NG: what Wine's gdiplus sources expect from Wine's build environment (force-included). */
#ifndef KXWINE_H
#define KXWINE_H
#define COBJMACROS
#define __WINE_ALLOC_SIZE(...)
#define __WINE_DEALLOC(...)
#define __WINE_MALLOC
#ifndef WINAPIV
#define WINAPIV __cdecl
#endif
#define WINE_NO_NAMELESS_EXTENSION
#endif
#ifndef KXWINE_TAIL
#define KXWINE_TAIL
#include <stdio.h>
#include <windows.h>
#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))
/* GetTransform(hdc, 0x204) (world -> device) is an undocumented GDI32 export Windows 98 lacks: kxcompat.c builds it
 * from the world transform and the window/viewport mapping */
BOOL kx_GetTransform(HDC hdc, DWORD which, XFORM *x);
#define GetTransform kx_GetTransform
#endif
#ifndef KXWINE_TAIL2
#define KXWINE_TAIL2
BOOL WINAPI kx_GetFileSizeEx(HANDLE h, PLARGE_INTEGER sz);
#define GetFileSizeEx kx_GetFileSizeEx
#endif
#ifndef KXWINE_TAIL3
#define KXWINE_TAIL3
BOOL WINAPI kx_PolyDraw(HDC hdc, const POINT *pt, const BYTE *types, int n);
#define PolyDraw kx_PolyDraw
#endif
