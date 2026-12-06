/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  HID.DLL for Windows 95 (Windows 98 has it with its USB HID class driver; Windows 95 has no HID devices).
 *  HidD_GetHidGuid gives the HID device interface class; everything else fails (no device can be opened).
 */
#include "../aux95.h"

X95 void WINAPI x95_HidD_GetHidGuid(GUID* g)
{
	static const GUID hid = { 0x4d1e55b2, 0xf16f, 0x11cf, { 0x88, 0xcb, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };
	if (g)
		*g = hid;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r)
{
	if (reason == DLL_PROCESS_ATTACH)
		DisableThreadLibraryCalls(h);
	return TRUE;
}
