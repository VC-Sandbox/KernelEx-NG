/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  SHLWAPI 5.0 registry and stream functions for Windows 95 (see k95_shlwapi.c): the user-specific registry
 *  functions (SHReg*US*: HKEY_CURRENT_USER first, then HKEY_LOCAL_MACHINE), key copy and enumeration helpers,
 *  streams on registry values and on files. The W functions convert names and string data through the ANSI code
 *  page (Windows 95's registry is ANSI).
 */

#include "k95.h"
#include "k95shlw.h"
#include <objidl.h>
#include <shlwapi.h>
#include <string.h>

/******************************** W helpers ********************************/

static BOOL is_str_type(DWORD t)
{
	return t == REG_SZ || t == REG_EXPAND_SZ || t == REG_MULTI_SZ;
}

/* convert queried ANSI data to what a W caller expects (strings widened); *pcb in/out as the W caller sees it */
static LONG data_a2w(LONG r, DWORD type, const BYTE* a, DWORD acb, void* w, DWORD* pcb)
{
	DWORD need;
	if (r != ERROR_SUCCESS && r != ERROR_MORE_DATA)
		return r;
	if (!is_str_type(type) || !pcb)
	{
		if (r == ERROR_SUCCESS && w && pcb && acb <= *pcb)
			memcpy(w, a, acb);
		if (pcb)
		{
			if (w && acb > *pcb)
				r = ERROR_MORE_DATA;
			*pcb = acb;
		}
		return r;
	}
	if (r == ERROR_MORE_DATA)
	{
		*pcb = acb * sizeof(WCHAR);   /* the most it can be */
		return r;
	}
	need = MultiByteToWideChar(CP_ACP, 0, (const char*) a, acb, NULL, 0) * sizeof(WCHAR);
	if (w)
	{
		if (need > *pcb)
		{
			*pcb = need;
			return ERROR_MORE_DATA;
		}
		MultiByteToWideChar(CP_ACP, 0, (const char*) a, acb, (LPWSTR) w, need / sizeof(WCHAR));
	}
	*pcb = need;
	return ERROR_SUCCESS;
}

/* W data to write -> ANSI heap copy */
static BYTE* data_w2a(DWORD type, const void* w, DWORD cb, DWORD* acb)
{
	BYTE* a;
	if (!is_str_type(type))
	{
		a = (BYTE*) HeapAlloc(GetProcessHeap(), 0, cb ? cb : 1);
		if (a && w)
			memcpy(a, w, cb);
		*acb = cb;
		return a;
	}
	*acb = WideCharToMultiByte(CP_ACP, 0, (LPCWSTR) w, cb / sizeof(WCHAR), NULL, 0, NULL, NULL);
	a = (BYTE*) HeapAlloc(GetProcessHeap(), 0, *acb ? *acb : 1);
	if (a)
		WideCharToMultiByte(CP_ACP, 0, (LPCWSTR) w, cb / sizeof(WCHAR), (char*) a, *acb, NULL, NULL);
	return a;
}

/* query into a temporary ANSI buffer big enough for the W caller's buffer */
#define QUERY_W(call_a, type, wdata, pcbw) \
	DWORD acb_ = (pcbw) ? *(pcbw) : 0; \
	BYTE* abuf_ = (BYTE*) HeapAlloc(GetProcessHeap(), 0, acb_ + 2); \
	LONG r_; \
	if (!abuf_) return ERROR_NOT_ENOUGH_MEMORY; \
	r_ = call_a; \
	r_ = data_a2w(r_, type, abuf_, acb_, wdata, pcbw); \
	HeapFree(GetProcessHeap(), 0, abuf_); \
	return r_;

/******************************** plain key helpers ********************************/

K95API("SHLWAPI", LONG, SHQueryInfoKeyA, 20, (HKEY hkey, LPDWORD pcSubKeys, LPDWORD pcchMaxSubKeyLen, LPDWORD pcValues,
		LPDWORD pcchMaxValueNameLen))
{
	return RegQueryInfoKeyA(hkey, NULL, NULL, NULL, pcSubKeys, pcchMaxSubKeyLen, NULL, pcValues, pcchMaxValueNameLen,
			NULL, NULL, NULL);
}

K95API("SHLWAPI", LONG, SHQueryInfoKeyW, 20, (HKEY hkey, LPDWORD pcSubKeys, LPDWORD pcchMaxSubKeyLen, LPDWORD pcValues,
		LPDWORD pcchMaxValueNameLen))
{
	return k95_SHQueryInfoKeyA(hkey, pcSubKeys, pcchMaxSubKeyLen, pcValues, pcchMaxValueNameLen);
}

K95API("SHLWAPI", LONG, SHEnumKeyExA, 16, (HKEY hkey, DWORD dwIndex, LPSTR pszName, LPDWORD pcchName))
{
	return RegEnumKeyExA(hkey, dwIndex, pszName, pcchName, NULL, NULL, NULL, NULL);
}

K95API("SHLWAPI", LONG, SHEnumKeyExW, 16, (HKEY hkey, DWORD dwIndex, LPWSTR pszName, LPDWORD pcchName))
{
	char a[MAX_PATH];
	DWORD n = sizeof(a);
	LONG r;
	if (!pcchName)
		return ERROR_INVALID_PARAMETER;
	r = RegEnumKeyExA(hkey, dwIndex, a, &n, NULL, NULL, NULL, NULL);
	if (r != ERROR_SUCCESS)
		return r;
	n = MultiByteToWideChar(CP_ACP, 0, a, -1, NULL, 0);
	if (!pszName || n > *pcchName)
	{
		*pcchName = n;
		return ERROR_MORE_DATA;
	}
	*pcchName = k95_a2w(a, pszName, *pcchName);
	return ERROR_SUCCESS;
}

K95API("SHLWAPI", LONG, SHEnumValueA, 28, (HKEY hkey, DWORD dwIndex, LPSTR pszValueName, LPDWORD pcchValueName,
		LPDWORD pdwType, LPVOID pvData, LPDWORD pcbData))
{
	return RegEnumValueA(hkey, dwIndex, pszValueName, pcchValueName, NULL, pdwType, (BYTE*) pvData, pcbData);
}

K95API("SHLWAPI", LONG, SHEnumValueW, 28, (HKEY hkey, DWORD dwIndex, LPWSTR pszValueName, LPDWORD pcchValueName,
		LPDWORD pdwType, LPVOID pvData, LPDWORD pcbData))
{
	char name[MAX_PATH];
	DWORD nn = sizeof(name), type = 0;
	DWORD acb = pcbData ? *pcbData : 0;
	BYTE* abuf = (BYTE*) HeapAlloc(GetProcessHeap(), 0, acb + 2);
	LONG r;
	if (!abuf)
		return ERROR_NOT_ENOUGH_MEMORY;
	r = RegEnumValueA(hkey, dwIndex, name, &nn, NULL, &type, pvData ? abuf : NULL, pcbData ? &acb : NULL);
	if (r == ERROR_SUCCESS || r == ERROR_MORE_DATA)
	{
		if (pcchValueName)
		{
			if (pszValueName)
				*pcchValueName = k95_a2w(name, pszValueName, *pcchValueName);
			else
				*pcchValueName = nn;
		}
		if (pdwType)
			*pdwType = type;
		r = data_a2w(r, type, abuf, acb, pvData, pcbData);
	}
	HeapFree(GetProcessHeap(), 0, abuf);
	return r;
}

/* recursive copy of values and subkeys */
static LONG copy_key(HKEY src, HKEY dst, int depth)
{
	char name[MAX_PATH];
	DWORD i, n, type, cb;
	BYTE* buf;
	LONG r;
	DWORD maxdata = 0;
	RegQueryInfoKeyA(src, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, &maxdata, NULL, NULL);
	buf = (BYTE*) HeapAlloc(GetProcessHeap(), 0, maxdata + 2);
	if (!buf)
		return ERROR_NOT_ENOUGH_MEMORY;
	for (i = 0 ; ; i++)
	{
		n = sizeof(name);
		cb = maxdata + 2;
		r = RegEnumValueA(src, i, name, &n, NULL, &type, buf, &cb);
		if (r == ERROR_NO_MORE_ITEMS)
			break;
		if (r != ERROR_SUCCESS)
			continue;
		RegSetValueExA(dst, name, 0, type, buf, cb);
	}
	HeapFree(GetProcessHeap(), 0, buf);
	if (depth > 64)
		return ERROR_SUCCESS;
	for (i = 0 ; RegEnumKeyA(src, i, name, sizeof(name)) == ERROR_SUCCESS ; i++)
	{
		HKEY s, d;
		if (RegOpenKeyExA(src, name, 0, KEY_READ, &s) != ERROR_SUCCESS)
			continue;
		if (RegCreateKeyExA(dst, name, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &d, NULL) == ERROR_SUCCESS)
		{
			copy_key(s, d, depth + 1);
			RegCloseKey(d);
		}
		RegCloseKey(s);
	}
	return ERROR_SUCCESS;
}

K95API("SHLWAPI", LONG, SHCopyKeyA, 16, (HKEY hkeySrc, LPCSTR szSrcSubKey, HKEY hkeyDest, DWORD fReserved))
{
	HKEY s = hkeySrc;
	LONG r;
	if (!hkeyDest)
		return ERROR_INVALID_PARAMETER;
	if (szSrcSubKey && *szSrcSubKey)
	{
		r = RegOpenKeyExA(hkeySrc, szSrcSubKey, 0, KEY_READ, &s);
		if (r != ERROR_SUCCESS)
			return r;
	}
	r = copy_key(s, hkeyDest, 0);
	if (s != hkeySrc)
		RegCloseKey(s);
	return r;
}

K95API("SHLWAPI", LONG, SHCopyKeyW, 16, (HKEY hkeySrc, LPCWSTR szSrcSubKey, HKEY hkeyDest, DWORD fReserved))
{
	char* a = k95_w2a(szSrcSubKey);
	LONG r = k95_SHCopyKeyA(hkeySrc, a, hkeyDest, fReserved);
	k95_free(a);
	return r;
}

K95API("SHLWAPI", HKEY, SHRegDuplicateHKey, 4, (HKEY hkey))
{
	HKEY r = NULL;
	if (RegOpenKeyExA(hkey, "", 0, KEY_ALL_ACCESS, &r) != ERROR_SUCCESS &&
			RegOpenKeyExA(hkey, "", 0, KEY_READ, &r) != ERROR_SUCCESS)
		return NULL;
	return r;
}

/******************************** user-specific keys ********************************/

typedef struct
{
	DWORD magic;
	HKEY hkcu, hklm;
	REGSAM sam;
	char path[MAX_PATH];         /* full path below HKCU / HKLM, to create a missing half later */
} usk;

#define USK_MAGIC 0x4B535535   /* "5USK" */

static usk* to_usk(HUSKEY h)
{
	usk* u = (usk*) h;
	if (!u || IsBadReadPtr(u, sizeof(*u)) || u->magic != USK_MAGIC)
		return NULL;
	return u;
}

static usk* new_usk(LPCSTR path, REGSAM sam, HUSKEY rel)
{
	usk* r = to_usk(rel);
	usk* u = (usk*) HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(usk));
	if (!u)
		return NULL;
	u->magic = USK_MAGIC;
	u->sam = sam;
	if (r && r->path[0])
	{
		lstrcpynA(u->path, r->path, MAX_PATH);
		if (path && *path)
		{
			lstrcatA(u->path, "\\");
			lstrcatA(u->path, path);
		}
	}
	else if (path)
		lstrcpynA(u->path, path, MAX_PATH);
	return u;
}

K95API("SHLWAPI", LONG, SHRegOpenUSKeyA, 20, (LPCSTR pszPath, REGSAM samDesired, HUSKEY hRelativeUSKey, PHUSKEY phNewUSKey,
		BOOL fIgnoreHKCU))
{
	usk* u;
	LONG r1 = ERROR_FILE_NOT_FOUND, r2;
	if (!phNewUSKey)
		return ERROR_INVALID_PARAMETER;
	*phNewUSKey = NULL;
	if (!(u = new_usk(pszPath, samDesired, hRelativeUSKey)))
		return ERROR_NOT_ENOUGH_MEMORY;
	if (!fIgnoreHKCU)
		r1 = RegOpenKeyExA(HKEY_CURRENT_USER, u->path, 0, samDesired, &u->hkcu);
	r2 = RegOpenKeyExA(HKEY_LOCAL_MACHINE, u->path, 0, samDesired, &u->hklm);
	if (r1 != ERROR_SUCCESS)
		u->hkcu = NULL;
	if (r2 != ERROR_SUCCESS)
		u->hklm = NULL;
	if (!u->hkcu && !u->hklm)
	{
		HeapFree(GetProcessHeap(), 0, u);
		return r2;
	}
	*phNewUSKey = (HUSKEY) u;
	return ERROR_SUCCESS;
}

K95API("SHLWAPI", LONG, SHRegOpenUSKeyW, 20, (LPCWSTR pszPath, REGSAM samDesired, HUSKEY hRelativeUSKey, PHUSKEY phNewUSKey,
		BOOL fIgnoreHKCU))
{
	char* a = k95_w2a(pszPath);
	LONG r = k95_SHRegOpenUSKeyA(a, samDesired, hRelativeUSKey, phNewUSKey, fIgnoreHKCU);
	k95_free(a);
	return r;
}

K95API("SHLWAPI", LONG, SHRegCreateUSKeyA, 20, (LPCSTR pszPath, REGSAM samDesired, HUSKEY hRelativeUSKey, PHUSKEY phNewUSKey,
		DWORD dwFlags))
{
	usk* u;
	LONG r = ERROR_SUCCESS;
	if (!phNewUSKey)
		return ERROR_INVALID_PARAMETER;
	*phNewUSKey = NULL;
	if (!(u = new_usk(pszPath, samDesired, hRelativeUSKey)))
		return ERROR_NOT_ENOUGH_MEMORY;
	if (dwFlags & (SHREGSET_HKCU | SHREGSET_FORCE_HKCU))
		r = RegCreateKeyExA(HKEY_CURRENT_USER, u->path, 0, NULL, 0, samDesired, NULL, &u->hkcu, NULL);
	if (r == ERROR_SUCCESS && (dwFlags & (SHREGSET_HKLM | SHREGSET_FORCE_HKLM)))
		r = RegCreateKeyExA(HKEY_LOCAL_MACHINE, u->path, 0, NULL, 0, samDesired, NULL, &u->hklm, NULL);
	if (r != ERROR_SUCCESS || (!u->hkcu && !u->hklm))
	{
		if (u->hkcu)
			RegCloseKey(u->hkcu);
		if (u->hklm)
			RegCloseKey(u->hklm);
		HeapFree(GetProcessHeap(), 0, u);
		return r != ERROR_SUCCESS ? r : ERROR_INVALID_PARAMETER;
	}
	*phNewUSKey = (HUSKEY) u;
	return ERROR_SUCCESS;
}

K95API("SHLWAPI", LONG, SHRegCreateUSKeyW, 20, (LPCWSTR pszPath, REGSAM samDesired, HUSKEY hRelativeUSKey, PHUSKEY phNewUSKey,
		DWORD dwFlags))
{
	char* a = k95_w2a(pszPath);
	LONG r = k95_SHRegCreateUSKeyA(a, samDesired, hRelativeUSKey, phNewUSKey, dwFlags);
	k95_free(a);
	return r;
}

K95API("SHLWAPI", LONG, SHRegCloseUSKey, 4, (HUSKEY hUSKey))
{
	usk* u = to_usk(hUSKey);
	if (!u)
		return ERROR_INVALID_PARAMETER;
	if (u->hkcu)
		RegCloseKey(u->hkcu);
	if (u->hklm)
		RegCloseKey(u->hklm);
	u->magic = 0;
	HeapFree(GetProcessHeap(), 0, u);
	return ERROR_SUCCESS;
}

K95API("SHLWAPI", LONG, SHRegQueryUSValueA, 32, (HUSKEY hUSKey, LPCSTR pszValue, LPDWORD pdwType, LPVOID pvData,
		LPDWORD pcbData, BOOL fIgnoreHKCU, LPVOID pvDefaultData, DWORD dwDefaultDataSize))
{
	usk* u = to_usk(hUSKey);
	LONG r = ERROR_FILE_NOT_FOUND;
	DWORD cb = pcbData ? *pcbData : 0;
	if (u && !fIgnoreHKCU && u->hkcu)
	{
		r = RegQueryValueExA(u->hkcu, pszValue, NULL, pdwType, (BYTE*) pvData, pcbData);
		if (r == ERROR_SUCCESS || r == ERROR_MORE_DATA)
			return r;
		if (pcbData)
			*pcbData = cb;
	}
	if (u && u->hklm)
	{
		r = RegQueryValueExA(u->hklm, pszValue, NULL, pdwType, (BYTE*) pvData, pcbData);
		if (r == ERROR_SUCCESS || r == ERROR_MORE_DATA)
			return r;
		if (pcbData)
			*pcbData = cb;
	}
	if (pvDefaultData && dwDefaultDataSize)
	{
		/* the default: copied as far as it fits */
		DWORD n = pcbData ? min(cb, dwDefaultDataSize) : 0;
		if (pvData && n)
			memcpy(pvData, pvDefaultData, n);
		if (pcbData)
			*pcbData = n;
		if (pdwType)
			*pdwType = REG_NONE;
		return ERROR_SUCCESS;
	}
	return u ? r : ERROR_INVALID_PARAMETER;
}

K95API("SHLWAPI", LONG, SHRegQueryUSValueW, 32, (HUSKEY hUSKey, LPCWSTR pszValue, LPDWORD pdwType, LPVOID pvData,
		LPDWORD pcbData, BOOL fIgnoreHKCU, LPVOID pvDefaultData, DWORD dwDefaultDataSize))
{
	char* v = k95_w2a(pszValue);
	DWORD type = 0;
	DWORD acb = pcbData ? *pcbData : 0;
	BYTE* abuf = (BYTE*) HeapAlloc(GetProcessHeap(), 0, acb + 2);
	LONG r;
	if (!abuf)
	{
		k95_free(v);
		return ERROR_NOT_ENOUGH_MEMORY;
	}
	r = k95_SHRegQueryUSValueA(hUSKey, v, &type, pvData ? abuf : NULL, pcbData ? &acb : NULL, fIgnoreHKCU, NULL, 0);
	if (r != ERROR_SUCCESS && r != ERROR_MORE_DATA && pvDefaultData && dwDefaultDataSize)
	{
		/* a W default is already W data */
		DWORD n = pcbData ? min(*pcbData, dwDefaultDataSize) : 0;
		if (pvData && n)
			memcpy(pvData, pvDefaultData, n);
		if (pcbData)
			*pcbData = n;
		if (pdwType)
			*pdwType = REG_NONE;
		r = ERROR_SUCCESS;
	}
	else
	{
		if (pdwType)
			*pdwType = type;
		r = data_a2w(r, type, abuf, acb, pvData, pcbData);
	}
	HeapFree(GetProcessHeap(), 0, abuf);
	k95_free(v);
	return r;
}

static LONG ensure_half(usk* u, BOOL hkcu)
{
	HKEY* k = hkcu ? &u->hkcu : &u->hklm;
	if (*k)
		return ERROR_SUCCESS;
	return RegCreateKeyExA(hkcu ? HKEY_CURRENT_USER : HKEY_LOCAL_MACHINE, u->path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, k,
			NULL);
}

K95API("SHLWAPI", LONG, SHRegWriteUSValueA, 24, (HUSKEY hUSKey, LPCSTR pszValue, DWORD dwType, LPCVOID pvData, DWORD cbData,
		DWORD dwFlags))
{
	usk* u = to_usk(hUSKey);
	LONG r = ERROR_SUCCESS;
	if (!u || !(dwFlags & (SHREGSET_HKCU | SHREGSET_FORCE_HKCU | SHREGSET_HKLM | SHREGSET_FORCE_HKLM)))
		return ERROR_INVALID_PARAMETER;
	if (dwFlags & (SHREGSET_HKCU | SHREGSET_FORCE_HKCU))
	{
		r = ensure_half(u, TRUE);
		/* SHREGSET_HKCU: only if there is no such value yet */
		if (r == ERROR_SUCCESS && ((dwFlags & SHREGSET_FORCE_HKCU) ||
				RegQueryValueExA(u->hkcu, pszValue, NULL, NULL, NULL, NULL) != ERROR_SUCCESS))
			r = RegSetValueExA(u->hkcu, pszValue, 0, dwType, (const BYTE*) pvData, cbData);
	}
	if (r == ERROR_SUCCESS && (dwFlags & (SHREGSET_HKLM | SHREGSET_FORCE_HKLM)))
	{
		r = ensure_half(u, FALSE);
		if (r == ERROR_SUCCESS && ((dwFlags & SHREGSET_FORCE_HKLM) ||
				RegQueryValueExA(u->hklm, pszValue, NULL, NULL, NULL, NULL) != ERROR_SUCCESS))
			r = RegSetValueExA(u->hklm, pszValue, 0, dwType, (const BYTE*) pvData, cbData);
	}
	return r;
}

K95API("SHLWAPI", LONG, SHRegWriteUSValueW, 24, (HUSKEY hUSKey, LPCWSTR pszValue, DWORD dwType, LPCVOID pvData, DWORD cbData,
		DWORD dwFlags))
{
	char* v = k95_w2a(pszValue);
	DWORD acb;
	BYTE* a = data_w2a(dwType, pvData, cbData, &acb);
	LONG r = a ? k95_SHRegWriteUSValueA(hUSKey, v, dwType, a, acb, dwFlags) : ERROR_NOT_ENOUGH_MEMORY;
	k95_free(a);
	k95_free(v);
	return r;
}

K95API("SHLWAPI", LONG, SHRegDeleteUSValueA, 12, (HUSKEY hUSKey, LPCSTR pszValue, SHREGDEL_FLAGS delRegFlags))
{
	usk* u = to_usk(hUSKey);
	LONG r = ERROR_FILE_NOT_FOUND, r2;
	if (!u)
		return ERROR_INVALID_PARAMETER;
	if (delRegFlags == SHREGDEL_DEFAULT)
	{
		/* the first one found: HKCU, else HKLM */
		if (u->hkcu && (r = RegDeleteValueA(u->hkcu, pszValue)) == ERROR_SUCCESS)
			return r;
		return u->hklm ? RegDeleteValueA(u->hklm, pszValue) : r;
	}
	if ((delRegFlags & SHREGDEL_HKCU) && u->hkcu)
		r = RegDeleteValueA(u->hkcu, pszValue);
	if ((delRegFlags & SHREGDEL_HKLM) && u->hklm)
	{
		r2 = RegDeleteValueA(u->hklm, pszValue);
		if (r != ERROR_SUCCESS)
			r = r2;
	}
	return r;
}

K95API("SHLWAPI", LONG, SHRegDeleteUSValueW, 12, (HUSKEY hUSKey, LPCWSTR pszValue, SHREGDEL_FLAGS delRegFlags))
{
	char* v = k95_w2a(pszValue);
	LONG r = k95_SHRegDeleteUSValueA(hUSKey, v, delRegFlags);
	k95_free(v);
	return r;
}

static LONG delete_if_empty(HKEY parent, LPCSTR sub)
{
	HKEY k;
	DWORD keys = 0, values = 0;
	LONG r = RegOpenKeyExA(parent, sub, 0, KEY_READ, &k);
	if (r != ERROR_SUCCESS)
		return r;
	r = RegQueryInfoKeyA(k, NULL, NULL, NULL, &keys, NULL, NULL, &values, NULL, NULL, NULL, NULL);
	RegCloseKey(k);
	if (r != ERROR_SUCCESS)
		return r;
	if (keys || values)
		return ERROR_SUCCESS;       /* not empty: left alone, and still "success" (as Windows 98) */
	return RegDeleteKeyA(parent, sub);
}

K95API("SHLWAPI", LONG, SHRegDeleteEmptyUSKeyA, 12, (HUSKEY hUSKey, LPCSTR pszSubKey, SHREGDEL_FLAGS delRegFlags))
{
	usk* u = to_usk(hUSKey);
	LONG r = ERROR_FILE_NOT_FOUND, r2;
	if (!u || !pszSubKey)
		return ERROR_INVALID_PARAMETER;
	if (delRegFlags == SHREGDEL_DEFAULT)
	{
		if (u->hkcu && (r = delete_if_empty(u->hkcu, pszSubKey)) == ERROR_SUCCESS)
			return r;
		return u->hklm ? delete_if_empty(u->hklm, pszSubKey) : r;
	}
	if ((delRegFlags & SHREGDEL_HKCU) && u->hkcu)
		r = delete_if_empty(u->hkcu, pszSubKey);
	if ((delRegFlags & SHREGDEL_HKLM) && u->hklm)
	{
		r2 = delete_if_empty(u->hklm, pszSubKey);
		if (r != ERROR_SUCCESS)
			r = r2;
	}
	return r;
}

K95API("SHLWAPI", LONG, SHRegDeleteEmptyUSKeyW, 12, (HUSKEY hUSKey, LPCWSTR pszSubKey, SHREGDEL_FLAGS delRegFlags))
{
	char* v = k95_w2a(pszSubKey);
	LONG r = k95_SHRegDeleteEmptyUSKeyA(hUSKey, v, delRegFlags);
	k95_free(v);
	return r;
}

/* the half an enumeration works on: SHREGENUM_HKCU / _HKLM, DEFAULT = HKCU if it is there, else HKLM */
static HKEY enum_half(usk* u, SHREGENUM_FLAGS f)
{
	if (f == SHREGENUM_HKCU)
		return u->hkcu;
	if (f == SHREGENUM_HKLM)
		return u->hklm;
	return u->hkcu ? u->hkcu : u->hklm;
}

K95API("SHLWAPI", LONG, SHRegEnumUSKeyA, 20, (HUSKEY hUSKey, DWORD dwIndex, LPSTR pszName, LPDWORD pcchName,
		SHREGENUM_FLAGS enumRegFlags))
{
	usk* u = to_usk(hUSKey);
	HKEY k;
	if (!u || !(k = enum_half(u, enumRegFlags)))
		return ERROR_INVALID_FUNCTION;
	return RegEnumKeyExA(k, dwIndex, pszName, pcchName, NULL, NULL, NULL, NULL);
}

K95API("SHLWAPI", LONG, SHRegEnumUSKeyW, 20, (HUSKEY hUSKey, DWORD dwIndex, LPWSTR pszName, LPDWORD pcchName,
		SHREGENUM_FLAGS enumRegFlags))
{
	usk* u = to_usk(hUSKey);
	HKEY k;
	if (!u || !(k = enum_half(u, enumRegFlags)))
		return ERROR_INVALID_FUNCTION;
	return k95_SHEnumKeyExW(k, dwIndex, pszName, pcchName);
}

K95API("SHLWAPI", LONG, SHRegEnumUSValueA, 32, (HUSKEY hUSKey, DWORD dwIndex, LPSTR pszValueName, LPDWORD pcchValueName,
		LPDWORD pdwType, LPVOID pvData, LPDWORD pcbData, SHREGENUM_FLAGS enumRegFlags))
{
	usk* u = to_usk(hUSKey);
	HKEY k;
	if (!u || !(k = enum_half(u, enumRegFlags)))
		return ERROR_INVALID_FUNCTION;
	return RegEnumValueA(k, dwIndex, pszValueName, pcchValueName, NULL, pdwType, (BYTE*) pvData, pcbData);
}

K95API("SHLWAPI", LONG, SHRegEnumUSValueW, 32, (HUSKEY hUSKey, DWORD dwIndex, LPWSTR pszValueName, LPDWORD pcchValueName,
		LPDWORD pdwType, LPVOID pvData, LPDWORD pcbData, SHREGENUM_FLAGS enumRegFlags))
{
	usk* u = to_usk(hUSKey);
	HKEY k;
	if (!u || !(k = enum_half(u, enumRegFlags)))
		return ERROR_INVALID_FUNCTION;
	return k95_SHEnumValueW(k, dwIndex, pszValueName, pcchValueName, pdwType, pvData, pcbData);
}

K95API("SHLWAPI", LONG, SHRegQueryInfoUSKeyA, 24, (HUSKEY hUSKey, LPDWORD pcSubKeys, LPDWORD pcchMaxSubKeyLen,
		LPDWORD pcValues, LPDWORD pcchMaxValueNameLen, SHREGENUM_FLAGS enumRegFlags))
{
	usk* u = to_usk(hUSKey);
	HKEY k;
	if (!u || !(k = enum_half(u, enumRegFlags)))
		return ERROR_INVALID_FUNCTION;
	return k95_SHQueryInfoKeyA(k, pcSubKeys, pcchMaxSubKeyLen, pcValues, pcchMaxValueNameLen);
}

K95API("SHLWAPI", LONG, SHRegQueryInfoUSKeyW, 24, (HUSKEY hUSKey, LPDWORD pcSubKeys, LPDWORD pcchMaxSubKeyLen,
		LPDWORD pcValues, LPDWORD pcchMaxValueNameLen, SHREGENUM_FLAGS enumRegFlags))
{
	return k95_SHRegQueryInfoUSKeyA(hUSKey, pcSubKeys, pcchMaxSubKeyLen, pcValues, pcchMaxValueNameLen, enumRegFlags);
}

K95API("SHLWAPI", LONG, SHRegGetUSValueA, 32, (LPCSTR pszSubKey, LPCSTR pszValue, LPDWORD pdwType, LPVOID pvData,
		LPDWORD pcbData, BOOL fIgnoreHKCU, LPVOID pvDefaultData, DWORD dwDefaultDataSize))
{
	HUSKEY h;
	LONG r = k95_SHRegOpenUSKeyA(pszSubKey, KEY_QUERY_VALUE, NULL, &h, fIgnoreHKCU);
	if (r == ERROR_SUCCESS)
	{
		r = k95_SHRegQueryUSValueA(h, pszValue, pdwType, pvData, pcbData, fIgnoreHKCU, pvDefaultData, dwDefaultDataSize);
		k95_SHRegCloseUSKey(h);
	}
	else if (pvDefaultData && dwDefaultDataSize)
	{
		DWORD n = pcbData ? min(*pcbData, dwDefaultDataSize) : 0;
		if (pvData && n)
			memcpy(pvData, pvDefaultData, n);
		if (pcbData)
			*pcbData = n;
		if (pdwType)
			*pdwType = REG_NONE;
		r = ERROR_SUCCESS;
	}
	return r;
}

K95API("SHLWAPI", LONG, SHRegGetUSValueW, 32, (LPCWSTR pszSubKey, LPCWSTR pszValue, LPDWORD pdwType, LPVOID pvData,
		LPDWORD pcbData, BOOL fIgnoreHKCU, LPVOID pvDefaultData, DWORD dwDefaultDataSize))
{
	char* k = k95_w2a(pszSubKey);
	HUSKEY h;
	LONG r = k95_SHRegOpenUSKeyA(k, KEY_QUERY_VALUE, NULL, &h, fIgnoreHKCU);
	k95_free(k);
	if (r == ERROR_SUCCESS)
	{
		r = k95_SHRegQueryUSValueW(h, pszValue, pdwType, pvData, pcbData, fIgnoreHKCU, pvDefaultData, dwDefaultDataSize);
		k95_SHRegCloseUSKey(h);
	}
	else if (pvDefaultData && dwDefaultDataSize)
	{
		DWORD n = pcbData ? min(*pcbData, dwDefaultDataSize) : 0;
		if (pvData && n)
			memcpy(pvData, pvDefaultData, n);
		if (pcbData)
			*pcbData = n;
		if (pdwType)
			*pdwType = REG_NONE;
		r = ERROR_SUCCESS;
	}
	return r;
}

K95API("SHLWAPI", LONG, SHRegSetUSValueA, 24, (LPCSTR pszSubKey, LPCSTR pszValue, DWORD dwType, LPCVOID pvData,
		DWORD cbData, DWORD dwFlags))
{
	HUSKEY h;
	LONG r = k95_SHRegCreateUSKeyA(pszSubKey, KEY_ALL_ACCESS, NULL, &h, dwFlags);
	if (r == ERROR_SUCCESS)
	{
		r = k95_SHRegWriteUSValueA(h, pszValue, dwType, pvData, cbData, dwFlags);
		k95_SHRegCloseUSKey(h);
	}
	return r;
}

K95API("SHLWAPI", LONG, SHRegSetUSValueW, 24, (LPCWSTR pszSubKey, LPCWSTR pszValue, DWORD dwType, LPCVOID pvData,
		DWORD cbData, DWORD dwFlags))
{
	char* k = k95_w2a(pszSubKey);
	HUSKEY h;
	LONG r = k95_SHRegCreateUSKeyA(k, KEY_ALL_ACCESS, NULL, &h, dwFlags);
	k95_free(k);
	if (r == ERROR_SUCCESS)
	{
		r = k95_SHRegWriteUSValueW(h, pszValue, dwType, pvData, cbData, dwFlags);
		k95_SHRegCloseUSKey(h);
	}
	return r;
}

/* only the strings "yes"/"true" and "no"/"false" (any case) count; numbers, "1" and anything else give the default
 * (measured on Windows 98) */
static BOOL bool_value(DWORD type, const BYTE* data, DWORD cb, BOOL def)
{
	if (type == REG_SZ || type == REG_EXPAND_SZ)
	{
		const char* s = (const char*) data;
		if (!lstrcmpiA(s, "yes") || !lstrcmpiA(s, "true"))
			return TRUE;
		if (!lstrcmpiA(s, "no") || !lstrcmpiA(s, "false"))
			return FALSE;
	}
	return def;
}

K95API("SHLWAPI", BOOL, SHRegGetBoolUSValueA, 16, (LPCSTR pszSubKey, LPCSTR pszValue, BOOL fIgnoreHKCU, BOOL fDefault))
{
	BYTE data[64];
	DWORD cb = sizeof(data) - 1, type = 0;
	if (k95_SHRegGetUSValueA(pszSubKey, pszValue, &type, data, &cb, fIgnoreHKCU, NULL, 0) != ERROR_SUCCESS)
		return fDefault;
	data[min(cb, sizeof(data) - 1)] = 0;
	return bool_value(type, data, cb, fDefault);
}

K95API("SHLWAPI", BOOL, SHRegGetBoolUSValueW, 16, (LPCWSTR pszSubKey, LPCWSTR pszValue, BOOL fIgnoreHKCU, BOOL fDefault))
{
	char *k = k95_w2a(pszSubKey), *v = k95_w2a(pszValue);
	BOOL r = k95_SHRegGetBoolUSValueA(k, v, fIgnoreHKCU, fDefault);
	k95_free(k);
	k95_free(v);
	return r;
}

/******************************** streams ********************************/

typedef HRESULT (WINAPI* COTASK_ALLOC)(ULONG);

static LPWSTR co_strdup_a(const char* s)
{
	typedef LPVOID (WINAPI* COTASKMEMALLOC)(ULONG);
	COTASKMEMALLOC alloc = (COTASKMEMALLOC) k95_shfn("OLE32.DLL", "CoTaskMemAlloc");
	int n = MultiByteToWideChar(CP_ACP, 0, s, -1, NULL, 0);
	LPWSTR w = alloc ? (LPWSTR) alloc(n * sizeof(WCHAR)) : NULL;
	if (w)
		MultiByteToWideChar(CP_ACP, 0, s, -1, w, n);
	return w;
}

static const IID iid_IUnknown = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const IID iid_IStream = { 0x0000000c, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const IID iid_ISequentialStream = { 0x0c733a30, 0x2a1c, 0x11ce, { 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d } };

/* common IStream plumbing */
class k95_stream_base : public IStream
{
protected:
	LONG refs;
public:
	k95_stream_base() : refs(1) {}
	virtual ~k95_stream_base() {}
	STDMETHODIMP QueryInterface(REFIID riid, void** ppv)
	{
		if (!ppv)
			return E_POINTER;
		if (!memcmp(&riid, &iid_IUnknown, sizeof(IID)) || !memcmp(&riid, &iid_IStream, sizeof(IID)) ||
				!memcmp(&riid, &iid_ISequentialStream, sizeof(IID)))
		{
			*ppv = (IStream*) this;
			AddRef();
			return S_OK;
		}
		*ppv = NULL;
		return E_NOINTERFACE;
	}
	STDMETHODIMP_(ULONG) AddRef() { return InterlockedIncrement(&refs); }
	STDMETHODIMP_(ULONG) Release()
	{
		LONG r = InterlockedDecrement(&refs);
		if (!r)
			delete this;
		return r;
	}
	STDMETHODIMP CopyTo(IStream* pstm, ULARGE_INTEGER cb, ULARGE_INTEGER* pcbRead, ULARGE_INTEGER* pcbWritten)
	{
		BYTE buf[4096];
		ULONGLONG left = cb.QuadPart, rd = 0, wr = 0;
		HRESULT hr = S_OK;
		if (!pstm)
			return STG_E_INVALIDPOINTER;
		while (left)
		{
			ULONG n = (ULONG) min(left, (ULONGLONG) sizeof(buf)), got = 0, put = 0;
			hr = Read(buf, n, &got);
			if (FAILED(hr) || !got)
				break;
			rd += got;
			hr = pstm->Write(buf, got, &put);
			wr += put;
			if (FAILED(hr) || put != got)
				break;
			left -= got;
		}
		if (pcbRead)
			pcbRead->QuadPart = rd;
		if (pcbWritten)
			pcbWritten->QuadPart = wr;
		return FAILED(hr) ? hr : S_OK;
	}
	STDMETHODIMP Commit(DWORD) { return S_OK; }
	STDMETHODIMP Revert() { return E_NOTIMPL; }
	STDMETHODIMP LockRegion(ULARGE_INTEGER, ULARGE_INTEGER, DWORD) { return E_NOTIMPL; }
	STDMETHODIMP UnlockRegion(ULARGE_INTEGER, ULARGE_INTEGER, DWORD) { return E_NOTIMPL; }
	STDMETHODIMP Clone(IStream** ppstm) { if (ppstm) *ppstm = NULL; return E_NOTIMPL; }
};

/* a stream on a registry value (REG_BINARY), written back on the last Release when it changed */
class k95_reg_stream : public k95_stream_base
{
	BYTE* data;
	DWORD size, alloc, pos;
	HKEY key;           /* NULL: read-only or a dummy */
	char value[MAX_PATH];
	BOOL dirty;
public:
	k95_reg_stream() : data(NULL), size(0), alloc(0), pos(0), key(NULL), dirty(FALSE) { value[0] = 0; }
	~k95_reg_stream()
	{
		if (key)
		{
			if (dirty)
				RegSetValueExA(key, value, 0, REG_BINARY, data ? data : (BYTE*) "", size);
			RegCloseKey(key);
		}
		k95_free(data);
	}
	BOOL load(HKEY k, LPCSTR v, BOOL write)
	{
		DWORD type, cb = 0;
		lstrcpynA(value, v ? v : "", MAX_PATH);
		if (RegQueryValueExA(k, v, NULL, &type, NULL, &cb) == ERROR_SUCCESS && cb)
		{
			data = (BYTE*) HeapAlloc(GetProcessHeap(), 0, cb);
			if (!data || RegQueryValueExA(k, v, NULL, &type, data, &cb) != ERROR_SUCCESS)
				return FALSE;
			size = alloc = cb;
		}
		else if (!write)
			return FALSE;
		if (write)
			key = k;
		else
			RegCloseKey(k);
		return TRUE;
	}
	STDMETHODIMP Read(void* pv, ULONG cb, ULONG* pcbRead)
	{
		ULONG n = pos < size ? min(cb, size - pos) : 0;
		if (!pv)
			return STG_E_INVALIDPOINTER;
		memcpy(pv, data + pos, n);
		pos += n;
		if (pcbRead)
			*pcbRead = n;
		return S_OK;
	}
	STDMETHODIMP Write(const void* pv, ULONG cb, ULONG* pcbWritten)
	{
		if (!key)
			return STG_E_ACCESSDENIED;
		if (pos + cb > alloc)
		{
			DWORD na = (pos + cb) * 2;
			BYTE* nd = (BYTE*) (data ? HeapReAlloc(GetProcessHeap(), 0, data, na) : HeapAlloc(GetProcessHeap(), 0, na));
			if (!nd)
				return E_OUTOFMEMORY;
			data = nd;
			alloc = na;
		}
		memcpy(data + pos, pv, cb);
		pos += cb;
		if (pos > size)
			size = pos;
		dirty = TRUE;
		if (pcbWritten)
			*pcbWritten = cb;
		return S_OK;
	}
	STDMETHODIMP Seek(LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER* pnew)
	{
		LONGLONG p = origin == STREAM_SEEK_SET ? 0 : origin == STREAM_SEEK_CUR ? (LONGLONG) pos : (LONGLONG) size;
		p += move.QuadPart;
		if (p < 0 || p > 0x7fffffff)
			return STG_E_INVALIDFUNCTION;
		pos = (DWORD) p;
		if (pnew)
			pnew->QuadPart = pos;
		return S_OK;
	}
	STDMETHODIMP SetSize(ULARGE_INTEGER ns)
	{
		if (!key)
			return STG_E_ACCESSDENIED;
		if (ns.QuadPart > size)
		{
			ULONG w;
			DWORD old = pos;
			pos = size;
			while (size < ns.QuadPart)
				if (FAILED(Write("", 1, &w)))
					return E_OUTOFMEMORY;
			pos = old;
		}
		size = (DWORD) ns.QuadPart;
		dirty = TRUE;
		return S_OK;
	}
	STDMETHODIMP Stat(STATSTG* st, DWORD flags)
	{
		if (!st)
			return STG_E_INVALIDPOINTER;
		memset(st, 0, sizeof(*st));
		st->type = STGTY_STREAM;
		st->cbSize.QuadPart = size;
		st->grfMode = key ? STGM_READWRITE : STGM_READ;
		if (!(flags & STATFLAG_NONAME))
			st->pwcsName = co_strdup_a(value);
		return S_OK;
	}
};

static IStream* open_reg_stream(HKEY hkey, LPCSTR sub, LPCSTR value, DWORD grfMode)
{
	HKEY k;
	BOOL write = (grfMode & (STGM_WRITE | STGM_READWRITE)) != 0;
	k95_reg_stream* s;
	LONG r = write ? RegCreateKeyExA(hkey, sub ? sub : "", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)
			: RegOpenKeyExA(hkey, sub ? sub : "", 0, KEY_READ, &k);
	if (r != ERROR_SUCCESS)
		return NULL;
	s = new k95_reg_stream();
	if (!s)
	{
		RegCloseKey(k);
		return NULL;
	}
	if (!s->load(k, value, write))
	{
		/* the key is there, the value is not: an empty stream (as Windows 98) */
		if (!write)
			RegCloseKey(k);
	}
	return s;
}

K95API("SHLWAPI", IStream*, SHOpenRegStream2A, 16, (HKEY hkey, LPCSTR pszSubkey, LPCSTR pszValue, DWORD grfMode))
{
	return open_reg_stream(hkey, pszSubkey, pszValue, grfMode);
}

K95API("SHLWAPI", IStream*, SHOpenRegStream2W, 16, (HKEY hkey, LPCWSTR pszSubkey, LPCWSTR pszValue, DWORD grfMode))
{
	char *s = k95_w2a(pszSubkey), *v = k95_w2a(pszValue);
	IStream* r = open_reg_stream(hkey, s, v, grfMode);
	k95_free(s);
	k95_free(v);
	return r;
}

/* SHOpenRegStream: like the 2 form, but a missing value gives an empty dummy stream instead of NULL */
K95API("SHLWAPI", IStream*, SHOpenRegStreamA, 16, (HKEY hkey, LPCSTR pszSubkey, LPCSTR pszValue, DWORD grfMode))
{
	IStream* r = open_reg_stream(hkey, pszSubkey, pszValue, grfMode);
	return r ? r : new k95_reg_stream();
}

K95API("SHLWAPI", IStream*, SHOpenRegStreamW, 16, (HKEY hkey, LPCWSTR pszSubkey, LPCWSTR pszValue, DWORD grfMode))
{
	IStream* r = k95_SHOpenRegStream2W(hkey, pszSubkey, pszValue, grfMode);
	return r ? r : new k95_reg_stream();
}

/* a stream on a file */
class k95_file_stream : public k95_stream_base
{
	HANDLE h;
	DWORD mode;
	char name[MAX_PATH];
public:
	k95_file_stream(HANDLE f, DWORD m, LPCSTR n) : h(f), mode(m) { lstrcpynA(name, n, MAX_PATH); }
	~k95_file_stream() { CloseHandle(h); }
	STDMETHODIMP Read(void* pv, ULONG cb, ULONG* pcbRead)
	{
		DWORD n = 0;
		if (!pv)
			return STG_E_INVALIDPOINTER;
		if (!ReadFile(h, pv, cb, &n, NULL))
			return HRESULT_FROM_WIN32(GetLastError());
		if (pcbRead)
			*pcbRead = n;
		return n < cb ? S_FALSE : S_OK;
	}
	STDMETHODIMP Write(const void* pv, ULONG cb, ULONG* pcbWritten)
	{
		DWORD n = 0;
		if (!pv)
			return STG_E_INVALIDPOINTER;
		if (!WriteFile(h, pv, cb, &n, NULL))
			return HRESULT_FROM_WIN32(GetLastError());
		if (pcbWritten)
			*pcbWritten = n;
		return S_OK;
	}
	STDMETHODIMP Seek(LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER* pnew)
	{
		LONG hi = move.HighPart;
		DWORD lo = SetFilePointer(h, move.LowPart, &hi, origin == STREAM_SEEK_SET ? FILE_BEGIN :
				origin == STREAM_SEEK_CUR ? FILE_CURRENT : FILE_END);
		if (lo == 0xFFFFFFFF && GetLastError() != NO_ERROR)
			return STG_E_INVALIDFUNCTION;
		if (pnew)
		{
			pnew->LowPart = lo;
			pnew->HighPart = hi;
		}
		return S_OK;
	}
	STDMETHODIMP SetSize(ULARGE_INTEGER ns)
	{
		LONG hi = 0, nhi = ns.HighPart;
		DWORD cur = SetFilePointer(h, 0, &hi, FILE_CURRENT);
		SetFilePointer(h, ns.LowPart, &nhi, FILE_BEGIN);
		if (!SetEndOfFile(h))
			return HRESULT_FROM_WIN32(GetLastError());
		SetFilePointer(h, cur, &hi, FILE_BEGIN);
		return S_OK;
	}
	STDMETHODIMP Commit(DWORD) { FlushFileBuffers(h); return S_OK; }
	STDMETHODIMP Stat(STATSTG* st, DWORD flags)
	{
		BY_HANDLE_FILE_INFORMATION fi;
		if (!st)
			return STG_E_INVALIDPOINTER;
		memset(st, 0, sizeof(*st));
		if (!GetFileInformationByHandle(h, &fi))
			return HRESULT_FROM_WIN32(GetLastError());
		st->type = STGTY_STREAM;
		st->cbSize.LowPart = fi.nFileSizeLow;
		st->cbSize.HighPart = fi.nFileSizeHigh;
		st->mtime = fi.ftLastWriteTime;
		st->ctime = fi.ftCreationTime;
		st->atime = fi.ftLastAccessTime;
		st->grfMode = mode;
		if (!(flags & STATFLAG_NONAME))
			st->pwcsName = co_strdup_a(name);
		return S_OK;
	}
};

static HRESULT stream_on_file(LPCSTR path, DWORD grfMode, IStream** ppstm)
{
	DWORD access, share, disp;
	HANDLE f;
	if (!ppstm)
		return E_INVALIDARG;
	*ppstm = NULL;
	if (!path)
		return E_INVALIDARG;
	switch (grfMode & 3)
	{
	case STGM_READ: access = GENERIC_READ; break;
	case STGM_WRITE: access = GENERIC_WRITE; break;
	default: return E_INVALIDARG;       /* SHLWAPI 5.0 refuses STGM_READWRITE (measured on Windows 98) */
	}
	switch (grfMode & 0x70)
	{
	case STGM_SHARE_DENY_NONE: share = FILE_SHARE_READ | FILE_SHARE_WRITE; break;
	case STGM_SHARE_DENY_READ: share = FILE_SHARE_WRITE; break;
	case STGM_SHARE_DENY_WRITE: share = FILE_SHARE_READ; break;
	case STGM_SHARE_EXCLUSIVE: share = 0; break;
	default: share = FILE_SHARE_READ | FILE_SHARE_WRITE; break;      /* STGM_SHARE_COMPAT */
	}
	if (grfMode & STGM_CREATE)
		disp = CREATE_ALWAYS;
	else if (grfMode & STGM_CONVERT)
		return E_INVALIDARG;
	else
		disp = OPEN_EXISTING;
	f = CreateFileA(path, access, share, NULL, disp, FILE_ATTRIBUTE_NORMAL, NULL);
	if (f == INVALID_HANDLE_VALUE)
		return HRESULT_FROM_WIN32(GetLastError());
	*ppstm = new k95_file_stream(f, grfMode, path);
	if (!*ppstm)
	{
		CloseHandle(f);
		return E_OUTOFMEMORY;
	}
	return S_OK;
}

K95API("SHLWAPI", HRESULT, SHCreateStreamOnFileA, 12, (LPCSTR pszFile, DWORD grfMode, IStream** ppstm))
{
	return stream_on_file(pszFile, grfMode, ppstm);
}

K95API("SHLWAPI", HRESULT, SHCreateStreamOnFileW, 12, (LPCWSTR pszFile, DWORD grfMode, IStream** ppstm))
{
	char* a = k95_w2a(pszFile);
	HRESULT hr = stream_on_file(a, grfMode, ppstm);
	k95_free(a);
	return hr;
}

K95API("SHLWAPI", HRESULT, SHCreateStreamOnFileAOld, 12, (LPCSTR pszFile, DWORD grfMode, IStream** ppstm))
{
	return stream_on_file(pszFile, grfMode, ppstm);
}

K95API("SHLWAPI", HRESULT, SHCreateStreamOnFileWOld, 12, (LPCWSTR pszFile, DWORD grfMode, IStream** ppstm))
{
	return k95_SHCreateStreamOnFileW(pszFile, grfMode, ppstm);
}

K95API("SHLWAPI", HRESULT, SHCreateStreamWrapper, 16, (BYTE* pbData, DWORD cbData, DWORD grfMode, IStream** ppstm))
{
	if (ppstm)
		*ppstm = NULL;
	return E_NOTIMPL;
}
