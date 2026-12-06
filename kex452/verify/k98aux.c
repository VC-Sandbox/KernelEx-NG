/*
 *  k98aux - test of the DLLs Windows 98 SE has and Windows 95 lacks (GPL v2): imports a function or more from
 *  each (SHFOLDER, SENSAPI, POWRPROF, HID, OLEACC, CFGMGR32, SETUPAPI, IPHLPAPI - KernelEx's aux95 DLLs on 95)
 *  and from KernelEx's own auxiliary DLLs MSIMG32, PSAPI and USERENV (its PDH, UXTHEME and WTSAPI32 load only in
 *  a Windows 2000+ compatibility mode, on 98 too), so it only starts when every one of them loads. Prints what the calls return; output k98aux.log in the current directory.
 *  Build (no SSE, Windows 4.0):
 *    i686-w64-mingw32-gcc -O1 -march=i586 -mno-sse -Wl,--subsystem,console:4.0 -o k98aux.exe k98aux.c
 *      -lshfolder -lsensapi -lpowrprof -lhid -loleacc -lcfgmgr32 -lsetupapi -liphlpapi -lmsimg32 -lpsapi
 *      -luserenv -luuid -lgdi32 -luser32 -ladvapi32 -lkernel32
 */
#define _WIN32_WINNT 0x0500
#define WINVER 0x0500
#include <windows.h>
#include <shlobj.h>
#include <sensapi.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <iphlpapi.h>
#include <oleacc.h>
#include <psapi.h>
#include <userenv.h>
#include <stdio.h>
#include <string.h>

static FILE* g;
#define P(...) do { fprintf(g, __VA_ARGS__); fprintf(g, "\n"); fflush(g); } while (0)

__declspec(dllimport) HRESULT WINAPI SHGetFolderPathA(HWND, int, HANDLE, DWORD, LPSTR);
__declspec(dllimport) BOOLEAN WINAPI IsPwrSuspendAllowed(void);
__declspec(dllimport) BOOLEAN WINAPI IsPwrHibernateAllowed(void);
__declspec(dllimport) BOOLEAN WINAPI GetPwrCapabilities(void*);
__declspec(dllimport) void WINAPI HidD_GetHidGuid(GUID*);
__declspec(dllimport) BOOLEAN WINAPI HidD_GetAttributes(HANDLE, void*);

int main(void)
{
	char path[MAX_PATH];
	DWORD d = 0, n;
	HRESULT hr;
	GUID gu;
	BYTE caps[76];
	HDEVINFO di;
	ULONG ul;
	IAccessible* acc = NULL;

	g = fopen("k98aux.log", "w");
	if (!g)
		return 99;
	P("k98aux on Windows %lu.%lu", (DWORD) LOBYTE(GetVersion()), (DWORD) HIBYTE(LOWORD(GetVersion())));

	hr = SHGetFolderPathA(NULL, CSIDL_PERSONAL, NULL, 0, path);
	P("SHFOLDER SHGetFolderPathA(PERSONAL) = %lx \"%s\"", hr, SUCCEEDED(hr) ? path : "");
	hr = SHGetFolderPathA(NULL, CSIDL_APPDATA | CSIDL_FLAG_CREATE, NULL, 0, path);
	P("SHFOLDER SHGetFolderPathA(APPDATA|CREATE) = %lx \"%s\"", hr, SUCCEEDED(hr) ? path : "");

	P("SENSAPI IsNetworkAlive = %d flags %lx", IsNetworkAlive(&d), d);
	P("SENSAPI IsDestinationReachableA(127.0.0.1) = %d", IsDestinationReachableA("127.0.0.1", NULL));

	P("POWRPROF IsPwrSuspendAllowed %d IsPwrHibernateAllowed %d GetPwrCapabilities %d", IsPwrSuspendAllowed(),
			IsPwrHibernateAllowed(), GetPwrCapabilities(caps));

	HidD_GetHidGuid(&gu);
	P("HID HidD_GetHidGuid = %08lx-%04x, HidD_GetAttributes = %d", gu.Data1, gu.Data2, HidD_GetAttributes(NULL, caps));

	hr = AccessibleObjectFromWindow(GetDesktopWindow(), (DWORD) OBJID_WINDOW, &IID_IAccessible, (void**) &acc);
	P("OLEACC AccessibleObjectFromWindow = %lx, IID_IAccessible %08lx", hr, IID_IAccessible.Data1);
	if (SUCCEEDED(hr) && acc)
		acc->lpVtbl->Release(acc);

	n = CM_Locate_DevNodeA(&d, NULL, CM_LOCATE_DEVNODE_NORMAL);
	P("CFGMGR32 CM_Locate_DevNodeA(root) = %lx", n);

	di = SetupDiGetClassDevsA(NULL, NULL, NULL, DIGCF_ALLCLASSES | DIGCF_PRESENT);
	P("SETUPAPI SetupDiGetClassDevsA(all) = %s err %lu", di == INVALID_HANDLE_VALUE ? "INVALID" : "ok",
			di == INVALID_HANDLE_VALUE ? GetLastError() : 0);
	if (di != INVALID_HANDLE_VALUE)
		SetupDiDestroyDeviceInfoList(di);

	ul = 0;
	P("IPHLPAPI GetAdaptersInfo(size) = %lu size %lu", GetAdaptersInfo(NULL, &ul), ul);
	n = 0;
	P("IPHLPAPI GetNumberOfInterfaces = %lu %lu", GetNumberOfInterfaces(&n), n);

	{
		BLENDFUNCTION bf = { AC_SRC_OVER, 0, 128, 0 };
		HDC dc = GetDC(NULL), m1 = CreateCompatibleDC(dc), m2 = CreateCompatibleDC(dc);
		SelectObject(m1, CreateCompatibleBitmap(dc, 16, 16));
		SelectObject(m2, CreateCompatibleBitmap(dc, 16, 16));
		P("MSIMG32 AlphaBlend = %d", AlphaBlend(m1, 0, 0, 16, 16, m2, 0, 0, 16, 16, bf));
		ReleaseDC(NULL, dc);
	}
	{
		DWORD pids[256], cb = 0;
		BOOL r = EnumProcesses(pids, sizeof(pids), &cb);
		P("PSAPI EnumProcesses = %d, %lu processes", r, cb / 4);
	}
	n = sizeof(path);
	P("USERENV GetProfilesDirectoryA = %d \"%s\"", GetProfilesDirectoryA(path, &n), path);
	P("END");
	fclose(g);
	return 0;
}
