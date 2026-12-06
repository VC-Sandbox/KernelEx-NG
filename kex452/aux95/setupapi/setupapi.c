/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  SETUPAPI.DLL for Windows 95: Windows 98 SE has it, Windows 95 does not. For now every function
 *  fails cleanly (the generated setupapi_stubs.c), so programs that import the DLL start.
 */
#include "../aux95.h"

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r)
{
	if (reason == DLL_PROCESS_ATTACH)
		DisableThreadLibraryCalls(h);
	return TRUE;
}
