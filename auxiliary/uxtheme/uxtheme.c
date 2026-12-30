/*
 *  KernelEx
 *  Copyright (C) 2008-2009, Xeno86
 *
 *  This file is part of KernelEx source code.
 *
 *  KernelEx is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published
 *  by the Free Software Foundation; version 2 of the License.
 *
 *  KernelEx is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with GNU Make; see the file COPYING.  If not, write to
 *  the Free Software Foundation, 675 Mass Ave, Cambridge, MA 02139, USA.
 *
 */

#include <windows.h>

#ifdef __GNUC__
/* KernelEx-NG (build 140): the same stubs for GCC (the MSVC version below uses naked inline assembly) */
#define UX_STR2(x) #x
#define UX_STR(x) UX_STR2(x)
#define UNIMPL_FUNC(name,params,val) \
	__asm__(".text\n.globl _" #name "\n_" #name ":\n  movl $" UX_STR(val) ", %eax\n  ret $(4*" #params ")\n");
#else
#define UNIMPL_FUNC(name,params,val) \
	unsigned long __declspec(naked) __stdcall name() \
	{ \
		__asm mov eax, val \
		__asm ret 4*params \
	}
#endif

#define _E_NOTIMPL 0x80004001

/* kexnt.dll's opinion of this process: 2 = a program KernelEx runs as NT (KexGateInfo) */
static BOOL modern_program(void)
{
	typedef VOID (WINAPI *T_GI)(PDWORD, PDWORD);
	HMODULE k = GetModuleHandleA("KEXNT.DLL");
	T_GI f = k ? (T_GI)GetProcAddress(k, "KexGateInfo") : NULL;
	DWORD state = 0, why = 0;
	if (!f) return FALSE;
	f(&state, &why);
	if (state == 2) return TRUE;
	/* KernelEx-NG build 205: a DLL built for Windows NT 5+ loads it inside a Windows 98 program (Explorer loading
	 * Office 2010's MSONSEXT.DLL, which jumps through its UxTheme function table without checking the load) */
	{	typedef BOOL (WINAPI *T_NL)(void); T_NL nl = (T_NL)GetProcAddress(k, "KexNtCallerLoad");
		return nl && nl(); }
}

BOOL WINAPI DllMain (HINSTANCE hinstDLL, DWORD fdwReason, BOOL bLoadStatic)
{
	if (fdwReason == DLL_PROCESS_ATTACH)
	{
		if (!bLoadStatic)
		{
			OSVERSIONINFO osv;
			osv.dwOSVersionInfoSize = sizeof(OSVERSIONINFO);
			GetVersionEx(&osv);
			/* KernelEx-NG (build 140): this DLL lives outside the system folder, so KernelEx never resolves its imports
			 * and GetVersionEx always says 4.10 here - also in programs KernelEx runs as NT (WPF's UxThemeWrapper then
			 * failed with ERROR_DLL_INIT_FAILED). Such a program loads it: kexnt's gate says "modern program" (2). */
			if (osv.dwMajorVersion < 5 && !modern_program())
				return FALSE;
		}
		DisableThreadLibraryCalls(hinstDLL);
	}
	return TRUE;
}

UNIMPL_FUNC(CloseThemeData, 1, _E_NOTIMPL);
UNIMPL_FUNC(DrawThemeBackground, 6, _E_NOTIMPL);
UNIMPL_FUNC(DrawThemeBackgroundEx, 6, _E_NOTIMPL);
UNIMPL_FUNC(DrawThemeEdge, 8, _E_NOTIMPL);
UNIMPL_FUNC(DrawThemeIcon, 7, _E_NOTIMPL);
UNIMPL_FUNC(DrawThemeParentBackground, 3, _E_NOTIMPL);
UNIMPL_FUNC(DrawThemeText, 9, _E_NOTIMPL);
UNIMPL_FUNC(DrawThemeTextEx, 9, _E_NOTIMPL);           /* build 183: Vista (Qt 5, Prism Launcher 7.2) */
UNIMPL_FUNC(EnableThemeDialogTexture, 2, _E_NOTIMPL);
UNIMPL_FUNC(EnableTheming, 1, _E_NOTIMPL);
UNIMPL_FUNC(GetCurrentThemeName, 6, _E_NOTIMPL);
UNIMPL_FUNC(GetThemeTransitionDuration, 6, _E_NOTIMPL);   /* build 183: Vista (Qt 5 windowsvista style) */
UNIMPL_FUNC(GetThemeAppProperties, 0, 0);
UNIMPL_FUNC(GetThemeBackgroundContentRect, 6, _E_NOTIMPL);
UNIMPL_FUNC(GetThemeBackgroundExtent, 6, _E_NOTIMPL);
UNIMPL_FUNC(GetThemeBackgroundRegion, 6, _E_NOTIMPL);
UNIMPL_FUNC(GetThemeBool, 5, _E_NOTIMPL);
UNIMPL_FUNC(GetThemeColor, 5, _E_NOTIMPL);
UNIMPL_FUNC(GetThemeDocumentationProperty, 4, _E_NOTIMPL);
UNIMPL_FUNC(GetThemeEnumValue, 5, _E_NOTIMPL);
UNIMPL_FUNC(GetThemeFilename, 6, _E_NOTIMPL);
UNIMPL_FUNC(GetThemeFont, 6, _E_NOTIMPL);
UNIMPL_FUNC(GetThemeInt, 5, _E_NOTIMPL);
UNIMPL_FUNC(GetThemeIntList, 5, _E_NOTIMPL);
UNIMPL_FUNC(GetThemeMargins, 7, _E_NOTIMPL);
UNIMPL_FUNC(GetThemeMetric, 6, _E_NOTIMPL);
UNIMPL_FUNC(GetThemePartSize, 7, _E_NOTIMPL);
UNIMPL_FUNC(GetThemePosition, 5, _E_NOTIMPL);
UNIMPL_FUNC(GetThemePropertyOrigin, 5, _E_NOTIMPL);
UNIMPL_FUNC(GetThemeRect, 5, _E_NOTIMPL);
UNIMPL_FUNC(GetThemeString, 6, _E_NOTIMPL);
UNIMPL_FUNC(GetThemeTextExtent, 9, _E_NOTIMPL);
UNIMPL_FUNC(GetThemeTextMetrics, 5, _E_NOTIMPL);
UNIMPL_FUNC(GetWindowTheme, 1, 0);
UNIMPL_FUNC(HitTestThemeBackground, 10, _E_NOTIMPL);
UNIMPL_FUNC(IsAppThemed, 0, FALSE);
UNIMPL_FUNC(IsThemeActive, 0, FALSE);
UNIMPL_FUNC(IsThemeBackgroundPartiallyTransparent, 3, FALSE);
UNIMPL_FUNC(IsThemeDialogTextureEnabled, 1, FALSE);
UNIMPL_FUNC(IsThemePartDefined, 3, FALSE);
UNIMPL_FUNC(OpenThemeData, 2, 0);
UNIMPL_FUNC(SetThemeAppProperties, 1, 0);
UNIMPL_FUNC(SetWindowTheme, 3, _E_NOTIMPL);
UNIMPL_FUNC(SetWindowThemeAttribute, 4, _E_NOTIMPL);    /* build 183: Vista (Qt 5) */
