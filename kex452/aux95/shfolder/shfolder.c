/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  SHFOLDER.DLL for Windows 95: SHGetFolderPathA/W. Microsoft shipped SHFOLDER with Internet Explorer 5 and as a
 *  redistributable; Windows 95 has none. KernelEx is disabled for SHFOLDER.DLL itself (settings), and kexbasen
 *  calls into it, so it stands alone: the shell's special folder list, the Shell Folders key, the Windows
 *  directory (common/k95folder.h - the same code kexbasen uses when there is no SHFOLDER at all).
 */
#include "../aux95.h"
#include "k95folder.h"

X95 HRESULT WINAPI x95_SHGetFolderPathA(HWND hwnd, int csidl, HANDLE hToken, DWORD dwFlags, LPSTR pszPath)
{
	return k95_get_folder_path(hwnd, csidl, dwFlags, pszPath);
}

X95 HRESULT WINAPI x95_SHGetFolderPathW(HWND hwnd, int csidl, HANDLE hToken, DWORD dwFlags, LPWSTR pszPath)
{
	char path[MAX_PATH];
	HRESULT hr = k95_get_folder_path(hwnd, csidl, dwFlags, path);
	if (SUCCEEDED(hr) && pszPath && !MultiByteToWideChar(CP_ACP, 0, path, -1, pszPath, MAX_PATH))
		hr = E_FAIL;
	return hr;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r)
{
	if (reason == DLL_PROCESS_ATTACH)
		DisableThreadLibraryCalls(h);
	return TRUE;
}
