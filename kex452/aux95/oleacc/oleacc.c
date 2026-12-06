/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  OLEACC.DLL for Windows 95 (Microsoft Active Accessibility; Windows 98 has it, Windows 95 only got it from a
 *  separate redistributable). Without accessibility support in 95's USER the functions fail with E_NOTIMPL;
 *  the interface ids Windows 98's OLEACC exports as data are here, and the role/state names are given.
 */
#include "../aux95.h"
#include <string.h>

X95DATA const GUID x95_IID_IAccessible = { 0x618736e0, 0x3c3d, 0x11cf, { 0x81, 0x0c, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
X95DATA const GUID x95_IID_IAccessibleHandler = { 0x03022430, 0xabc4, 0x11d0, { 0xbd, 0xe2, 0x00, 0xaa, 0x00, 0x1a, 0x19, 0x53 } };
X95DATA const GUID x95_LIBID_Accessibility = { 0x1ea4dbf0, 0x3c3b, 0x11cf, { 0x81, 0x0c, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r)
{
	if (reason == DLL_PROCESS_ATTACH)
		DisableThreadLibraryCalls(h);
	return TRUE;
}
