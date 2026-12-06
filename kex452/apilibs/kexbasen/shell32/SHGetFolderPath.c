/*
 *  KernelEx
 *  Copyright (C) 2009-2010, Xeno86, Tihiy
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
#include <shlobj.h>
#include "kexcoresdk.h"
#include "folderfix.h"

#include <pshpack1.h>
typedef struct
{
	BYTE jmp;
	DWORD func;
} LONGJMP, *PLONGJMP;
#include <poppack.h>

typedef HRESULT (WINAPI *SHGetFolderPathA_t)(HWND, int, HANDLE, DWORD, LPSTR);
typedef HRESULT (WINAPI *SHGetFolderPathW_t)(HWND, int, HANDLE, DWORD, LPWSTR);

static HMODULE hShfolder;
static HMODULE hShell32;

static SHGetFolderPathA_t SHGetFolderPathA_pfn = (SHGetFolderPathA_t)-1;
static SHGetFolderPathW_t SHGetFolderPathW_pfn = (SHGetFolderPathW_t)-1;

static BYTE prev_entry[sizeof(LONGJMP)];

static BOOL APIENTRY shfolder_entry(HINSTANCE inst, DWORD reason, BOOL load_static)
{
	if (reason == DLL_PROCESS_DETACH)
	{
		DBGPRINTF(("kexbasen: shfolder detached\n"));
		SHGetFolderPathA_pfn = (SHGetFolderPathA_t)-1;
		SHGetFolderPathW_pfn = (SHGetFolderPathW_t)-1;
		hShfolder = NULL;
	}
	return TRUE;
}

/*
 * Protection against buggy apps which call FreeLibrary on
 * a DLL handle too many times.
 */
static void protect_shfolder()
{
	DWORD fold;
	DWORD fnew;
	DWORD entry_addr;
	PLONGJMP ljmp;
	DWORD dwShfolder = (DWORD) hShfolder;
	IMAGE_DOS_HEADER* dosh = (IMAGE_DOS_HEADER*) hShfolder;
	IMAGE_NT_HEADERS* nth = (IMAGE_NT_HEADERS*) (dwShfolder + dosh->e_lfanew);

	entry_addr = dwShfolder + nth->OptionalHeader.AddressOfEntryPoint;
	memcpy(prev_entry, (PVOID) entry_addr, sizeof(LONGJMP));
	VirtualProtect((PVOID) entry_addr, sizeof(LONGJMP), PAGE_READWRITE, &fold);
	ljmp = (PLONGJMP) entry_addr;
	ljmp->jmp = 0xe9; //jmp near rel
	ljmp->func = (DWORD) shfolder_entry - (entry_addr + sizeof(LONGJMP));
	VirtualProtect((PVOID) entry_addr, sizeof(LONGJMP), fold, &fnew);
}

static void unprotect_shfolder()
{
	DWORD fold;
	DWORD fnew;
	DWORD entry_addr;
	DWORD dwShfolder = (DWORD) hShfolder;
	IMAGE_DOS_HEADER* dosh = (IMAGE_DOS_HEADER*) hShfolder;
	IMAGE_NT_HEADERS* nth = (IMAGE_NT_HEADERS*) (dwShfolder + dosh->e_lfanew);

	entry_addr = dwShfolder + nth->OptionalHeader.AddressOfEntryPoint;
	VirtualProtect((PVOID) entry_addr, sizeof(LONGJMP), PAGE_READWRITE, &fold);
	memcpy((PVOID) entry_addr, prev_entry, sizeof(LONGJMP));
	VirtualProtect((PVOID) entry_addr, sizeof(LONGJMP), fold, &fnew);
}

static PROC LoadShProc(LPCSTR proc)
{
	static const char ShfolderFn[] = "SHFOLDER.DLL";
	static const char Shell32Fn[] = "SHELL32.DLL";
	PROC ret = NULL;
	DWORD lasterr = GetLastError();
	
	//first try with shell32
	if (!hShell32)
		hShell32 = LoadLibrary(Shell32Fn);
	if (hShell32) ret = kexGetProcAddress(hShell32, proc);
	
	//fallback to shfolder
	if (!ret)
	{
		if (!hShfolder) 
		{
			hShfolder = LoadLibrary(ShfolderFn);
			if (hShfolder)
				protect_shfolder();
		}
		if (hShfolder) 
			ret = kexGetProcAddress(hShfolder, proc);
	}
	SetLastError(lasterr);
	return ret;
}

/* win95 port: without SHELL32 5 or SHFOLDER.DLL (Windows 95 before Internet Explorer 5) the folders come from the
 * shell's special folder list, then the "Shell Folders" key, then the Windows directory - what SHFOLDER.DLL does on
 * such systems. CSIDL_FLAG_CREATE creates the folder. */
static HRESULT k95_get_folder_path(HWND hwnd, int nFolder, DWORD dwFlags, LPSTR path)
{
	int csidl = nFolder & 0xff;
	BOOL create = (nFolder & CSIDL_FLAG_CREATE) != 0;
	LPITEMIDLIST pidl;
	const char* value = NULL;
	const char* sub = NULL;
	char win[MAX_PATH];
	HKEY key;
	DWORD size, type;

	if (!path)
		return E_INVALIDARG;
	path[0] = 0;
	switch (csidl)
	{
	case CSIDL_WINDOWS: return GetWindowsDirectoryA(path, MAX_PATH) ? S_OK : E_FAIL;
	case CSIDL_SYSTEM: return GetSystemDirectoryA(path, MAX_PATH) ? S_OK : E_FAIL;
	case CSIDL_PROGRAM_FILES:
		size = MAX_PATH;
		if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion", 0, KEY_READ, &key) == 0)
		{
			if (RegQueryValueExA(key, "ProgramFilesDir", NULL, &type, (BYTE*) path, &size) != 0)
				path[0] = 0;
			RegCloseKey(key);
		}
		return path[0] ? S_OK : E_FAIL;
	case CSIDL_APPDATA: value = "AppData"; sub = "Application Data"; break;
	case CSIDL_LOCAL_APPDATA: value = "Local AppData"; sub = "Local Settings\\Application Data"; break;
	case CSIDL_COMMON_APPDATA: value = "Common AppData"; sub = "All Users\\Application Data"; break;
	case CSIDL_PERSONAL: value = "Personal"; break;
	case CSIDL_MYPICTURES: value = "My Pictures"; break;
	}
	if (SUCCEEDED(SHGetSpecialFolderLocation(hwnd, csidl, &pidl)))
	{
		BOOL ok = SHGetPathFromIDListA(pidl, path);
		LPMALLOC m;
		if (SUCCEEDED(SHGetMalloc(&m)))
		{
			m->Free(pidl);
			m->Release();
		}
		if (ok && path[0])
			return S_OK;
	}
	if (value && RegOpenKeyExA(HKEY_CURRENT_USER,
			"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders", 0, KEY_READ, &key) == 0)
	{
		size = MAX_PATH;
		if (RegQueryValueExA(key, value, NULL, &type, (BYTE*) path, &size) != 0 || type != REG_SZ)
			path[0] = 0;
		RegCloseKey(key);
		if (path[0])
			return S_OK;
	}
	if (!sub || !GetWindowsDirectoryA(win, MAX_PATH) || lstrlenA(win) + lstrlenA(sub) + 2 > MAX_PATH)
		return E_FAIL;
	lstrcpyA(path, win);
	if (path[lstrlenA(path) - 1] != '\\')
		lstrcatA(path, "\\");
	lstrcatA(path, sub);
	if (GetFileAttributesA(path) == 0xFFFFFFFF)
	{
		char* p;
		if (!create)
			return S_FALSE; /* documented: a valid folder that does not exist yet */
		for (p = path + lstrlenA(win) + 1 ; *p ; p++) /* create each level */
		{
			if (*p == '\\')
			{
				*p = 0;
				CreateDirectoryA(path, NULL);
				*p = '\\';
			}
		}
		if (!CreateDirectoryA(path, NULL) && GetFileAttributesA(path) == 0xFFFFFFFF)
			return E_FAIL;
	}
	return S_OK;
}

void uninit_SHGetFolderPath()
{
	if (!hShfolder) return;

	unprotect_shfolder();
	hShfolder = NULL;
}

/* MAKE_EXPORT SHGetFolderPathA_new=SHGetFolderPathA */
HRESULT WINAPI SHGetFolderPathA_new(
		HWND hwndOwner, int nFolder, HANDLE hToken, DWORD dwFlags, LPSTR pszPath)
{
	if (SHGetFolderPathA_pfn == (void*)-1)
		SHGetFolderPathA_pfn = (SHGetFolderPathA_t) LoadShProc("SHGetFolderPathA");
	nFolder = folder_fix(nFolder);
	if (SHGetFolderPathA_pfn == NULL)
		return k95_get_folder_path(hwndOwner, nFolder, dwFlags, pszPath); /* win95 port: was E_NOTIMPL */
	return SHGetFolderPathA_pfn(hwndOwner, nFolder, hToken, dwFlags, pszPath);
}

/* MAKE_EXPORT SHGetFolderPathW_new=SHGetFolderPathW */
HRESULT WINAPI SHGetFolderPathW_new(
		HWND hwndOwner, int nFolder, HANDLE hToken, DWORD dwFlags, LPWSTR pszPath)
{
	if (SHGetFolderPathW_pfn == (void*)-1)
		SHGetFolderPathW_pfn = (SHGetFolderPathW_t) LoadShProc("SHGetFolderPathW");
	nFolder = folder_fix(nFolder);
	if (SHGetFolderPathW_pfn == NULL) /* win95 port: was E_NOTIMPL */
	{
		char path[MAX_PATH];
		HRESULT hr = k95_get_folder_path(hwndOwner, nFolder, dwFlags, path);
		if (SUCCEEDED(hr) && pszPath && !MultiByteToWideChar(CP_ACP, 0, path, -1, pszPath, MAX_PATH))
			hr = E_FAIL;
		return hr;
	}
	return SHGetFolderPathW_pfn(hwndOwner, nFolder, hToken, dwFlags, pszPath);
}
