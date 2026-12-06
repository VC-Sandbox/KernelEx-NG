/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  CFGMGR32.DLL for Windows 95: Windows 98 SE has it, Windows 95 does not. For now every function
 *  fails cleanly (the generated cfgmgr32_stubs.c), so programs that import the DLL start.
 */
#include "../aux95.h"

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r)
{
	if (reason == DLL_PROCESS_ATTACH)
		DisableThreadLibraryCalls(h);
	return TRUE;
}
