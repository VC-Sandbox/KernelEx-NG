/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  SHELL32 functions the Windows 98 shell (4.72) added, for programs on Windows 95's shell 4.00 (see k95.h).
 *  Reference: SH95UPD (Woon Yung) gave Windows 95 shells the same set by patching SHELL32.DLL; here they come
 *  through KernelEx's API tables instead, and SHELL32.DLL stays untouched.
 *
 *  - The *_RunDLLA/W entry points: 95 has the same functions without the A suffix (ANSI).
 *  - SHGetPathFromIDListW: the ANSI function, converted. SHGetDataFromIDListW: E_NOTIMPL, as on 98.
 *  - SHGetNewLinkInfo(A): 95's SHELL32 ordinal 179 (the function 4.72 exports by name; KernelEx's
 *    SHGetSpecialFolderPath uses 95's ordinal 175 the same way).
 *  - DllGetVersion reports what the file really is (4.00.xxxx from its version resource): a program that sees
 *    4.71+ uses shell features 4.00 does not have, and 4.00 had no DllGetVersion = "4.00" to programs anyway.
 *  - SHQueryRecycleBin counts the files in each drive's RECYCLED folder; SHEmptyRecycleBin runs the Recycle
 *    Bin's own "empty" verb, so 95's shell keeps its INFO file and icon right.
 *  - SHGetSettings reads the Explorer view options 95 stores (ShellState).
 */

#include "k95.h"
#include <shlobj.h>
#include <shellapi.h>
#include <string.h>
#include <stddef.h>
#include <stdlib.h>

static HMODULE shell32(void)
{
	HMODULE h = GetModuleHandleA("SHELL32.DLL");
	return h ? h : LoadLibraryA("SHELL32.DLL");
}

/* kexbases does not import SHELL32 (it would load SHELL32 into every process, also on 98): the program that
 * calls these functions imports SHELL32, so it is loaded - everything is looked up there */
#define SHFN(type, name) ((type) GetProcAddress(shell32(), name))
typedef BOOL (WINAPI* PATHFROMIDLA)(LPCITEMIDLIST, LPSTR);
typedef HRESULT (WINAPI* GETDESKTOPFOLDER)(IShellFolder**);
typedef HRESULT (WINAPI* GETSPECIALFOLDERLOCATION)(HWND, int, LPITEMIDLIST*);
typedef HRESULT (WINAPI* GETMALLOC)(IMalloc**);
typedef void (WINAPI* CHANGENOTIFY)(LONG, UINT, LPCVOID, LPCVOID);

static void free_pidl(LPITEMIDLIST pidl)
{
	IMalloc* mal;
	GETMALLOC gm = SHFN(GETMALLOC, "SHGetMalloc");
	if (pidl && gm && SUCCEEDED(gm(&mal)))
	{
		mal->Free(pidl);
		mal->Release();
	}
}

static const IID k95_IID_IContextMenu = { 0x000214E4, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

typedef void (CALLBACK* RUNDLLA)(HWND, HINSTANCE, LPSTR, int);

static void run_dll_a(const char* name, HWND hwnd, HINSTANCE hinst, LPSTR cmd, int show)
{
	RUNDLLA f = (RUNDLLA) GetProcAddress(shell32(), name);
	if (f)
		f(hwnd, hinst, cmd, show);
}

static void run_dll_w(const char* name, HWND hwnd, HINSTANCE hinst, LPWSTR cmd, int show)
{
	char a[1024];
	if (!cmd || !WideCharToMultiByte(CP_ACP, 0, cmd, -1, a, sizeof(a), NULL, NULL))
		a[0] = 0;
	run_dll_a(name, hwnd, hinst, a, show);
}

#define RUNDLL_PAIR(name) \
	K95API("SHELL32", void, name##A, 16, (HWND hwnd, HINSTANCE hinst, LPSTR cmd, int show)) \
	{ run_dll_a(#name, hwnd, hinst, cmd, show); } \
	K95API("SHELL32", void, name##W, 16, (HWND hwnd, HINSTANCE hinst, LPWSTR cmd, int show)) \
	{ run_dll_w(#name, hwnd, hinst, cmd, show); }

RUNDLL_PAIR(Control_RunDLL)
RUNDLL_PAIR(Control_FillCache_RunDLL)
RUNDLL_PAIR(OpenAs_RunDLL)
RUNDLL_PAIR(PrintersGetCommand_RunDLL)
RUNDLL_PAIR(SHHelpShortcuts_RunDLL)

/* rundll32 shell32.dll,SHExitWindowsEx <EWX flags in decimal> */
K95API("SHELL32", void, SHExitWindowsEx, 16, (HWND hwnd, HINSTANCE hinst, LPSTR cmd, int show))
{
	UINT flags = cmd ? (UINT) strtoul(cmd, NULL, 0) : 0;
	if (hwnd && IsWindow(hwnd))
		DestroyWindow(hwnd);
	ExitWindowsEx(flags, 0);
}

K95API("SHELL32", BOOL, SHGetPathFromIDListW, 8, (LPCITEMIDLIST pidl, LPWSTR pszPath))
{
	char a[MAX_PATH];
	BOOL r;
	PATHFROMIDLA f = SHFN(PATHFROMIDLA, "SHGetPathFromIDListA");
	if (!pszPath)
		return FALSE;
	r = f ? f(pidl, a) : FALSE;
	if (!MultiByteToWideChar(CP_ACP, 0, r ? a : "", -1, pszPath, MAX_PATH))
		pszPath[0] = 0;
	return r;
}

/* Windows 98's SHELL32 4.72 exports SHGetDataFromIDListW but does not implement it: E_NOTIMPL (measured) */
K95API("SHELL32", HRESULT, SHGetDataFromIDListW, 20, (IShellFolder* psf, LPCITEMIDLIST pidl, int nFormat, PVOID pv, int cb))
{
	return E_NOTIMPL;
}

/* SHGetNewLinkInfo(A): SHELL32 4.00 ordinal 179 */
typedef BOOL (WINAPI* SHGNLI)(LPCSTR, LPCSTR, LPSTR, BOOL*, UINT);

K95API("SHELL32", BOOL, SHGetNewLinkInfo, 20, (LPCSTR pszLinkTo, LPCSTR pszDir, LPSTR pszName, BOOL* pfMustCopy, UINT uFlags))
{
	SHGNLI f = (SHGNLI) GetProcAddress(shell32(), (LPCSTR) 179);
	if (!f)
	{
		SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
		return FALSE;
	}
	return f(pszLinkTo, pszDir, pszName, pfMustCopy, uFlags);
}

typedef struct { DWORD cbSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformID; } k95_DLLVERSIONINFO;

K95API("SHELL32", HRESULT, DllGetVersion, 4, (k95_DLLVERSIONINFO* pdvi))
{
	char path[MAX_PATH];
	DWORD dummy, sz;
	void* data;
	VS_FIXEDFILEINFO* ffi;
	UINT len;
	if (!pdvi || pdvi->cbSize < sizeof(k95_DLLVERSIONINFO))
		return E_INVALIDARG;
	pdvi->dwMajorVersion = 4;
	pdvi->dwMinorVersion = 0;
	pdvi->dwBuildNumber = 950;
	pdvi->dwPlatformID = 1;   /* DLLVER_PLATFORM_WINDOWS */
	/* the real numbers from the file's version resource */
	if (GetModuleFileNameA(shell32(), path, sizeof(path)) && (sz = GetFileVersionInfoSizeA(path, &dummy)) &&
			(data = HeapAlloc(GetProcessHeap(), 0, sz)))
	{
		if (GetFileVersionInfoA(path, 0, sz, data) && VerQueryValueA(data, "\\", (void**) &ffi, &len) && len >= sizeof(*ffi))
		{
			pdvi->dwMajorVersion = HIWORD(ffi->dwFileVersionMS);
			pdvi->dwMinorVersion = LOWORD(ffi->dwFileVersionMS);
			pdvi->dwBuildNumber = LOWORD(ffi->dwFileVersionLS);
		}
		HeapFree(GetProcessHeap(), 0, data);
	}
	return S_OK;
}

K95API("SHELL32", HRESULT, DllCanUnloadNow, 0, (void))
{
	return S_FALSE;   /* SHELL32 stays loaded */
}

/****************************** Recycle Bin ******************************/

#pragma pack(push, 1)   /* packed in 32-bit shellapi.h: 20 bytes */
typedef struct { DWORD cbSize; __int64 i64Size; __int64 i64NumItems; } k95_SHQUERYRBINFO;
#pragma pack(pop)

static void count_dir(const char* dir, __int64* size, __int64* n)
{
	char pat[MAX_PATH];
	WIN32_FIND_DATAA fd;
	HANDLE h;
	if (lstrlenA(dir) + 4 >= MAX_PATH)
		return;
	lstrcpyA(pat, dir);
	lstrcatA(pat, "\\*.*");
	h = FindFirstFileA(pat, &fd);
	if (h == INVALID_HANDLE_VALUE)
		return;
	do
	{
		if (!lstrcmpA(fd.cFileName, ".") || !lstrcmpA(fd.cFileName, ".."))
			continue;
		if (!lstrcmpiA(fd.cFileName, "INFO") || !lstrcmpiA(fd.cFileName, "INFO2") || !lstrcmpiA(fd.cFileName, "desktop.ini"))
			continue;
		if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
		{
			char sub[MAX_PATH];
			if (lstrlenA(dir) + lstrlenA(fd.cFileName) + 2 < MAX_PATH)
			{
				__int64 s = 0, c = 0;
				lstrcpyA(sub, dir);
				lstrcatA(sub, "\\");
				lstrcatA(sub, fd.cFileName);
				count_dir(sub, &s, &c);   /* a deleted folder is one item */
				*size += s;
			}
			(*n)++;
		}
		else
		{
			*size += ((__int64) fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
			(*n)++;
		}
	}
	while (FindNextFileA(h, &fd));
	FindClose(h);
}

K95API("SHELL32", HRESULT, SHQueryRecycleBinA, 8, (LPCSTR pszRootPath, k95_SHQUERYRBINFO* pSHQueryRBInfo))
{
	char d;
	if (!pSHQueryRBInfo || pSHQueryRBInfo->cbSize < sizeof(k95_SHQUERYRBINFO))
		return E_INVALIDARG;
	pSHQueryRBInfo->i64Size = pSHQueryRBInfo->i64NumItems = 0;
	for (d = 'A' ; d <= 'Z' ; d++)
	{
		char root[4] = { d, ':', '\\', 0 }, dir[16];
		if (pszRootPath && *pszRootPath && (pszRootPath[0] | 0x20) != (d | 0x20))
			continue;
		if (GetDriveTypeA(root) != DRIVE_FIXED)
			continue;
		dir[0] = d;
		lstrcpyA(dir + 1, ":\\RECYCLED");
		count_dir(dir, &pSHQueryRBInfo->i64Size, &pSHQueryRBInfo->i64NumItems);
	}
	return S_OK;
}

K95API("SHELL32", HRESULT, SHQueryRecycleBinW, 8, (LPCWSTR pszRootPath, k95_SHQUERYRBINFO* pSHQueryRBInfo))
{
	char a[MAX_PATH];
	if (!pszRootPath || !WideCharToMultiByte(CP_ACP, 0, pszRootPath, -1, a, sizeof(a), NULL, NULL))
		a[0] = 0;
	return k95_SHQueryRecycleBinA(a, pSHQueryRBInfo);
}

#ifndef SHERB_NOCONFIRMATION
#define SHERB_NOCONFIRMATION 1
#define SHERB_NOPROGRESSUI 2
#define SHERB_NOSOUND 4
#endif

/* Empty without asking: SHELL32 4.00's "Empty Recycle Bin" command always asks for confirmation (it ignores
 * CMIC_MASK_FLAG_NO_UI - seen in the VM), so for SHERB_NOCONFIRMATION the bin is emptied here the way the shell
 * does it: everything in X:\RECYCLED is deleted (its INFO index included - 4.00 starts a new one with the next
 * deleted file), then the shell is told that the Recycle Bin changed. */
typedef int (WINAPI* FILEOPA)(LPSHFILEOPSTRUCTA);

static HRESULT purge_bins(LPCSTR root)
{
	FILEOPA fileop = SHFN(FILEOPA, "SHFileOperationA");
	GETSPECIALFOLDERLOCATION gsfl = SHFN(GETSPECIALFOLDERLOCATION, "SHGetSpecialFolderLocation");
	CHANGENOTIFY cn = SHFN(CHANGENOTIFY, "SHChangeNotify");
	HRESULT hr = S_OK;
	LPITEMIDLIST pidl;
	char d;
	if (!fileop)
		return E_FAIL;
	for (d = 'A' ; d <= 'Z' ; d++)
	{
		char drv[4] = { d, ':', '\\', 0 }, pat[MAX_PATH], list[4096];
		WIN32_FIND_DATAA fd;
		HANDLE h;
		int n = 0;
		if (root && *root && (root[0] | 0x20) != (d | 0x20))
			continue;
		if (GetDriveTypeA(drv) != DRIVE_FIXED)
			continue;
		wsprintfA(pat, "%c:\\RECYCLED\\*.*", d);
		h = FindFirstFileA(pat, &fd);
		if (h == INVALID_HANDLE_VALUE)
			continue;
		do
		{
			int len;
			if (!lstrcmpA(fd.cFileName, ".") || !lstrcmpA(fd.cFileName, "..") || !lstrcmpiA(fd.cFileName, "desktop.ini"))
				continue;
			len = wsprintfA(list + n, "%c:\\RECYCLED\\%s", d, fd.cFileName) + 1;
			n += len;
			if (n > (int) sizeof(list) - MAX_PATH - 2)
			{
				SHFILEOPSTRUCTA op;
				list[n] = 0;
				memset(&op, 0, sizeof(op));
				op.wFunc = FO_DELETE;
				op.pFrom = list;
				op.fFlags = FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI;
				if (fileop(&op))
					hr = E_FAIL;
				n = 0;
			}
		}
		while (FindNextFileA(h, &fd));
		FindClose(h);
		if (n)
		{
			SHFILEOPSTRUCTA op;
			list[n] = 0;
			memset(&op, 0, sizeof(op));
			op.wFunc = FO_DELETE;
			op.pFrom = list;
			op.fFlags = FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI;
			if (fileop(&op))
				hr = E_FAIL;
		}
	}
	if (gsfl && cn && SUCCEEDED(gsfl(NULL, CSIDL_BITBUCKET, &pidl)))
	{
		cn(SHCNE_UPDATEDIR, SHCNF_IDLIST, pidl, NULL);
		cn(SHCNE_UPDATEITEM, SHCNF_IDLIST, pidl, NULL);
		free_pidl(pidl);
	}
	return hr;
}

K95API("SHELL32", HRESULT, SHEmptyRecycleBinA, 12, (HWND hwnd, LPCSTR pszRootPath, DWORD dwFlags))
{
	/* the Recycle Bin's own "empty" verb (its context menu), as Explorer runs it */
	IShellFolder* desk = NULL;
	IContextMenu* cm = NULL;
	LPITEMIDLIST pidl = NULL;
	HRESULT hr = E_FAIL;
	CMINVOKECOMMANDINFO ici;
	k95_SHQUERYRBINFO qi;
	GETDESKTOPFOLDER gdf = SHFN(GETDESKTOPFOLDER, "SHGetDesktopFolder");
	GETSPECIALFOLDERLOCATION gsfl = SHFN(GETSPECIALFOLDERLOCATION, "SHGetSpecialFolderLocation");
	qi.cbSize = sizeof(qi);
	if (SUCCEEDED(k95_SHQueryRecycleBinA(pszRootPath, &qi)) && !qi.i64NumItems)
		return S_OK;                      /* nothing to empty */
	if (dwFlags & SHERB_NOCONFIRMATION)
		return purge_bins(pszRootPath);
	if (gdf && gsfl)
		hr = gdf(&desk);
	if (SUCCEEDED(hr))
		hr = gsfl(hwnd, CSIDL_BITBUCKET, &pidl);
	if (SUCCEEDED(hr))
		hr = desk->GetUIObjectOf(hwnd, 1, (LPCITEMIDLIST*) &pidl, k95_IID_IContextMenu, NULL, (void**) &cm);
	if (SUCCEEDED(hr))
	{
		memset(&ici, 0, sizeof(ici));
		ici.cbSize = sizeof(ici);
		ici.fMask = (dwFlags & SHERB_NOCONFIRMATION) ? CMIC_MASK_FLAG_NO_UI : 0;
		ici.hwnd = hwnd;
		ici.lpVerb = "empty";
		ici.nShow = SW_SHOWNORMAL;
		hr = cm->InvokeCommand(&ici);
		if (FAILED(hr))
		{
			/* SHELL32 4.00 has no "empty" verb: its "Empty Recycle Bin" item is command 141 (measured with
			 * QueryContextMenu: the one item without a verb) - run it by number when it is there */
			HMENU m = CreatePopupMenu();
			char verb[64];
			if (m && SUCCEEDED(cm->QueryContextMenu(m, 0, 1, 0x7fff, CMF_NORMAL)) &&
					GetMenuState(m, 142, MF_BYCOMMAND) != (UINT) -1 &&
					FAILED(cm->GetCommandString(141, GCS_VERBA, NULL, verb, sizeof(verb))))
			{
				ici.lpVerb = MAKEINTRESOURCEA(141);
				hr = cm->InvokeCommand(&ici);
			}
			if (m)
				DestroyMenu(m);
		}
		cm->Release();
	}
	free_pidl(pidl);
	if (desk)
		desk->Release();
	return hr;
}

K95API("SHELL32", HRESULT, SHEmptyRecycleBinW, 12, (HWND hwnd, LPCWSTR pszRootPath, DWORD dwFlags))
{
	char a[MAX_PATH];
	if (!pszRootPath || !WideCharToMultiByte(CP_ACP, 0, pszRootPath, -1, a, sizeof(a), NULL, NULL))
		a[0] = 0;
	return k95_SHEmptyRecycleBinA(hwnd, a, dwFlags);
}

K95API("SHELL32", void, SHUpdateRecycleBinIcon, 0, (void))
{
	LPITEMIDLIST pidl;
	GETSPECIALFOLDERLOCATION gsfl = SHFN(GETSPECIALFOLDERLOCATION, "SHGetSpecialFolderLocation");
	CHANGENOTIFY cn = SHFN(CHANGENOTIFY, "SHChangeNotify");
	if (gsfl && cn && SUCCEEDED(gsfl(NULL, CSIDL_BITBUCKET, &pidl)))
	{
		cn(SHCNE_UPDATEITEM, SHCNF_IDLIST, pidl, NULL);
		free_pidl(pidl);
	}
}

/******************************** settings ********************************/

/* SHGetSettings: the SSF_* mask bits select SHELLFLAGSTATE bit fields; the ShellState value 95's Explorer writes
 * holds the same bit fields in the same order (fShowAllObjects, fShowExtensions, fNoConfirmRecycle,
 * fShowSysFiles, fShowCompColor, fDoubleClickInWebView, fDesktopHTML, fWin95Classic, fDontPrettyPath,
 * fShowAttribCol, fMapNetDrvBtn, fShowInfoTip, fHideIcons) */
static const DWORD ssf_bits[13] = { 0x1, 0x2, 0x8000, 0x20, 0x8, 0x80, 0x200, 0x400, 0x800, 0x100, 0x1000, 0x2000, 0x4000 };

K95API("SHELL32", void, SHGetSettings, 8, (DWORD* lpsfs, DWORD dwMask))
{
	HKEY k;
	BYTE st[64];
	DWORD sz = sizeof(st), type, flags = 0x80;   /* no ShellState yet: the defaults, fWin95Classic set */
	int i;
	if (!lpsfs)
		return;
	if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer", 0, KEY_READ, &k)
			== ERROR_SUCCESS)
	{
		if (RegQueryValueExA(k, "ShellState", NULL, &type, st, &sz) == ERROR_SUCCESS && type == REG_BINARY && sz >= 4)
		{
			/* IE4+ layout: DWORD cbSize, then the flags; older: the flags first */
			if (sz >= 8 && *(DWORD*) st == sz)
				flags = *(DWORD*) (st + 4);
			else
				flags = *(DWORD*) st;
		}
		RegCloseKey(k);
	}
	for (i = 0 ; i < 13 ; i++)
		if (dwMask & ssf_bits[i])
			*lpsfs = (*lpsfs & ~(1u << i)) | (flags & (1u << i));
}
