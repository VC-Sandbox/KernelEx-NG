/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  SHLWAPI 5.0 file association functions for Windows 95 (see k95_shlwapi.c): AssocQueryString, AssocQueryKey,
 *  AssocQueryStringByKey and AssocCreate (an IQueryAssociations object on top of them). Everything is read from
 *  HKEY_CLASSES_ROOT the way the shell does: ".ext" -> ProgID, "{CLSID}" -> CLSID\{...}, an executable name
 *  (ASSOCF_INIT_BYEXENAME) -> Applications\<exe>; the verb is the one given, else the class's default verb,
 *  else "open", else its first verb. Error codes, truncation and AssocCreate (E_NOTIMPL) as Windows 98's
 *  SHLWAPI 5.0 gives them (verify/k98shlw.c).
 */

#include "k95.h"
#include "k95shlw.h"
#include <shlwapi.h>
#include <string.h>

#define E_NOASSOC HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION)
#define E_NOFILE HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)

#ifndef ASSOCF_INIT_BYEXENAME
#define ASSOCF_INIT_BYEXENAME 0x00000002
#define ASSOCF_INIT_DEFAULTTOSTAR 0x00000004
#define ASSOCF_INIT_DEFAULTTOFOLDER 0x00000008
#define ASSOCF_NOTRUNCATE 0x00000020
#endif

/* the class key for pszAssoc */
static HKEY open_class(DWORD flags, LPCSTR assoc)
{
	HKEY k = NULL, e;
	char progid[MAX_PATH], path[MAX_PATH + 16];
	LONG sz;
	if (!assoc || !*assoc)
		return NULL;
	if (flags & ASSOCF_INIT_BYEXENAME)
	{
		const char* name = assoc + lstrlenA(assoc);
		while (name > assoc && name[-1] != '\\' && name[-1] != '/' && name[-1] != ':')
			name--;
		wsprintfA(path, "Applications\\%s", name);
		if (RegOpenKeyExA(HKEY_CLASSES_ROOT, path, 0, KEY_READ, &k) == ERROR_SUCCESS)
			return k;
		return NULL;
	}
	if (assoc[0] == '.')
	{
		if (RegOpenKeyExA(HKEY_CLASSES_ROOT, assoc, 0, KEY_READ, &e) != ERROR_SUCCESS)
			goto fallback;
		sz = sizeof(progid);
		if (RegQueryValueA(e, NULL, progid, &sz) == ERROR_SUCCESS && progid[0] &&
				RegOpenKeyExA(HKEY_CLASSES_ROOT, progid, 0, KEY_READ, &k) == ERROR_SUCCESS)
		{
			RegCloseKey(e);
			return k;
		}
		return e;                         /* an extension without a class: its own key */
	}
	if (assoc[0] == '{')
	{
		wsprintfA(path, "CLSID\\%s", assoc);
		if (RegOpenKeyExA(HKEY_CLASSES_ROOT, path, 0, KEY_READ, &k) == ERROR_SUCCESS)
			return k;
		return NULL;
	}
	if (RegOpenKeyExA(HKEY_CLASSES_ROOT, assoc, 0, KEY_READ, &k) == ERROR_SUCCESS)
		return k;
fallback:
	if ((flags & ASSOCF_INIT_DEFAULTTOSTAR) && RegOpenKeyExA(HKEY_CLASSES_ROOT, "*", 0, KEY_READ, &k) == ERROR_SUCCESS)
		return k;
	if ((flags & ASSOCF_INIT_DEFAULTTOFOLDER) && RegOpenKeyExA(HKEY_CLASSES_ROOT, "Folder", 0, KEY_READ, &k) == ERROR_SUCCESS)
		return k;
	return NULL;
}

/* the verb: the one asked for, else the class's default, else "open", else the first one */
static BOOL find_verb(HKEY cls, LPCSTR extra, char* verb, int size)
{
	HKEY shell, v;
	LONG sz = size;
	if (RegOpenKeyExA(cls, "shell", 0, KEY_READ, &shell) != ERROR_SUCCESS)
		return FALSE;
	if (extra && *extra)
		lstrcpynA(verb, extra, size);
	else if (RegQueryValueA(shell, NULL, verb, &sz) != ERROR_SUCCESS || !verb[0])
	{
		lstrcpyA(verb, "open");
		if (RegOpenKeyExA(shell, verb, 0, KEY_READ, &v) == ERROR_SUCCESS)
			RegCloseKey(v);
		else if (RegEnumKeyA(shell, 0, verb, size) != ERROR_SUCCESS)
		{
			RegCloseKey(shell);
			return FALSE;
		}
	}
	RegCloseKey(shell);
	return TRUE;
}

static BOOL reg_str(HKEY root, LPCSTR sub, LPCSTR value, char* out, int size)
{
	HKEY k;
	DWORD sz = size, type;
	BOOL r = FALSE;
	if (RegOpenKeyExA(root, sub ? sub : "", 0, KEY_READ, &k) != ERROR_SUCCESS)
		return FALSE;
	if (RegQueryValueExA(k, value, NULL, &type, (BYTE*) out, &sz) == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ))
		r = TRUE;
	RegCloseKey(k);
	if (!r)
		out[0] = 0;
	return r;
}

/* the program of a command line: quoted, or the longest leading part that names a file, found on the path */
static void command_exe(const char* cmd, char* exe, int size)
{
	char tmp[MAX_PATH * 2];
	const char* p = cmd;
	int n;
	exe[0] = 0;
	while (*p == ' ')
		p++;
	if (*p == '"')
	{
		const char* e = strchr(p + 1, '"');
		n = e ? (int) (e - p - 1) : lstrlenA(p + 1);
		lstrcpynA(tmp, p + 1, min(n + 1, (int) sizeof(tmp)));
	}
	else
	{
		/* grow the name word by word while it does not name a file yet */
		const char* sp = p;
		lstrcpynA(tmp, p, k95_strcspn(p, " ") + 1);
		for (;;)
		{
			sp = strchr(sp, ' ');
			if (GetFileAttributesA(tmp) != 0xFFFFFFFF || !sp)
				break;
			{
				char t2[MAX_PATH * 2];
				const char* nx = strchr(sp + 1, ' ');
				int l = nx ? (int) (nx - p) : lstrlenA(p);
				lstrcpynA(t2, p, min(l + 1, (int) sizeof(t2)));
				if (GetFileAttributesA(t2) == 0xFFFFFFFF)
					break;
				lstrcpyA(tmp, t2);
				sp++;
			}
		}
	}
	if (!strchr(tmp, '\\') && !strchr(tmp, ':'))
	{
		char found[MAX_PATH];
		char* fp;
		if (SearchPathA(NULL, tmp, ".exe", sizeof(found), found, &fp))
		{
			lstrcpynA(exe, found, size);
			return;
		}
	}
	lstrcpynA(exe, tmp, size);
}

static HRESULT out_str(const char* s, DWORD flags, LPSTR out, DWORD* pcch)
{
	DWORD n = lstrlenA(s) + 1;
	if (!pcch)
		return E_INVALIDARG;
	if (!out)
	{
		*pcch = n;
		return S_FALSE;
	}
	if (*pcch < n)
	{
		if (flags & ASSOCF_NOTRUNCATE)
		{
			*pcch = n;
			return E_POINTER;
		}
		if (*pcch)
			lstrcpynA(out, s, *pcch);          /* cut, and S_OK (as Windows 98) */
		return S_OK;
	}
	memcpy(out, s, n);
	*pcch = n;
	return S_OK;
}

/* a program's friendly name: Applications\<exe> FriendlyAppName, else its version FileDescription;
 * a program file that is not there gives ERROR_FILE_NOT_FOUND (as Windows 98) */
static HRESULT friendly_app(const char* exe, DWORD flags, LPSTR out, DWORD* pcch)
{
	char path[MAX_PATH * 2], s[MAX_PATH * 2];
	const char* name = exe + lstrlenA(exe);
	DWORD dummy, sz;
	HRESULT hr = E_NOFILE;
	while (name > exe && name[-1] != '\\')
		name--;
	wsprintfA(path, "Applications\\%s", name);
	if (reg_str(HKEY_CLASSES_ROOT, path, "FriendlyAppName", s, sizeof(s)))
		return out_str(s, flags, out, pcch);
	if (GetFileAttributesA(exe) == 0xFFFFFFFF)
		return E_NOFILE;
	if ((sz = GetFileVersionInfoSizeA((LPSTR) exe, &dummy)) != 0)
	{
		void* data = HeapAlloc(GetProcessHeap(), 0, sz);
		WORD* tr;
		UINT len;
		char* desc;
		if (data && GetFileVersionInfoA((LPSTR) exe, 0, sz, data) &&
				VerQueryValueA(data, "\\VarFileInfo\\Translation", (void**) &tr, &len) && len >= 4)
		{
			wsprintfA(path, "\\StringFileInfo\\%04x%04x\\FileDescription", tr[0], tr[1]);
			if (VerQueryValueA(data, path, (void**) &desc, &len) && len && desc[0])
				hr = out_str(desc, flags, out, pcch);
		}
		k95_free(data);
	}
	return hr;
}

static HRESULT query_string(HKEY cls, DWORD flags, ASSOCSTR str, LPCSTR extra, LPSTR out, DWORD* pcch)
{
	char verb[MAX_PATH], path[MAX_PATH * 2], s[MAX_PATH * 2], exe[MAX_PATH];
	BOOL ok = FALSE;
	switch (str)
	{
	case ASSOCSTR_COMMAND:
	case ASSOCSTR_EXECUTABLE:
	case ASSOCSTR_FRIENDLYAPPNAME:
	case ASSOCSTR_DDECOMMAND:
	case ASSOCSTR_DDEIFEXEC:
	case ASSOCSTR_DDEAPPLICATION:
	case ASSOCSTR_DDETOPIC:
		if (!find_verb(cls, extra, verb, sizeof(verb)))
			return E_NOASSOC;
		wsprintfA(path, "shell\\%s\\command", verb);
		if (!reg_str(cls, path, NULL, s, sizeof(s)))
			return E_NOASSOC;
		if (str == ASSOCSTR_COMMAND)
			return out_str(s, flags, out, pcch);
		command_exe(s, exe, sizeof(exe));
		if (str == ASSOCSTR_EXECUTABLE)
			return out_str(exe, flags, out, pcch);
		if (str == ASSOCSTR_FRIENDLYAPPNAME)
			return friendly_app(exe, flags, out, pcch);
		wsprintfA(path, "shell\\%s\\ddeexec", verb);
		if (str == ASSOCSTR_DDECOMMAND)
			ok = reg_str(cls, path, NULL, s, sizeof(s));
		else if (str == ASSOCSTR_DDEIFEXEC)
		{
			lstrcatA(path, "\\ifexec");
			ok = reg_str(cls, path, NULL, s, sizeof(s));
		}
		else
		{
			HKEY dk;
			if (RegOpenKeyExA(cls, path, 0, KEY_READ, &dk) != ERROR_SUCCESS)
				return E_FAIL;                     /* no DDE for this verb (as Windows 98) */
			RegCloseKey(dk);
			lstrcatA(path, str == ASSOCSTR_DDEAPPLICATION ? "\\application" : "\\topic");
			ok = reg_str(cls, path, NULL, s, sizeof(s));
			if (!ok && str == ASSOCSTR_DDETOPIC)
			{
				lstrcpyA(s, "System");      /* the DDE default topic */
				ok = TRUE;
			}
			if (!ok)
			{
				/* the default application name: the program's file name without extension */
				const char* name = exe + lstrlenA(exe);
				while (name > exe && name[-1] != '\\')
					name--;
				lstrcpynA(s, name, sizeof(s));
				if (strrchr(s, '.'))
					*strrchr(s, '.') = 0;
				ok = TRUE;
			}
		}
		return ok ? out_str(s, flags, out, pcch) : E_NOASSOC;
	case ASSOCSTR_FRIENDLYDOCNAME:
		return reg_str(cls, NULL, NULL, s, sizeof(s)) && s[0] ? out_str(s, flags, out, pcch) : E_NOASSOC;
	case ASSOCSTR_NOOPEN:
		return reg_str(cls, NULL, "NoOpen", s, sizeof(s)) ? out_str(s, flags, out, pcch) : E_NOFILE;
	case ASSOCSTR_INFOTIP:
		return reg_str(cls, NULL, "InfoTip", s, sizeof(s)) ? out_str(s, flags, out, pcch) : E_NOASSOC;
	case ASSOCSTR_DEFAULTICON:
		return reg_str(cls, "DefaultIcon", NULL, s, sizeof(s)) ? out_str(s, flags, out, pcch) : E_NOASSOC;
	default:
		return E_NOASSOC;
	}
}

K95API("SHLWAPI", HRESULT, AssocQueryStringA, 24, (DWORD flags, ASSOCSTR str, LPCSTR pszAssoc, LPCSTR pszExtra, LPSTR pszOut,
		DWORD* pcchOut))
{
	HKEY cls;
	HRESULT hr;
	if (!pcchOut)
		return E_INVALIDARG;
	if ((flags & ASSOCF_INIT_BYEXENAME) && pszAssoc &&
			(str == ASSOCSTR_FRIENDLYAPPNAME || str == ASSOCSTR_EXECUTABLE))
	{
		/* the program itself, found on the path like the shell finds it */
		char found[MAX_PATH];
		char* fp;
		if (!SearchPathA(NULL, pszAssoc, ".exe", sizeof(found), found, &fp))
			return E_NOFILE;
		return str == ASSOCSTR_EXECUTABLE ? out_str(found, flags, pszOut, pcchOut) : friendly_app(found, flags, pszOut, pcchOut);
	}
	if (!(cls = open_class(flags, pszAssoc)))
		return E_NOASSOC;
	hr = query_string(cls, flags, str, pszExtra, pszOut, pcchOut);
	RegCloseKey(cls);
	return hr;
}

K95API("SHLWAPI", HRESULT, AssocQueryStringByKeyA, 24, (DWORD flags, ASSOCSTR str, HKEY hkAssoc, LPCSTR pszExtra,
		LPSTR pszOut, DWORD* pcchOut))
{
	if (!pcchOut || !hkAssoc)
		return E_INVALIDARG;
	return query_string(hkAssoc, flags, str, pszExtra, pszOut, pcchOut);
}

static HRESULT query_key(HKEY cls, DWORD flags, ASSOCKEY key, LPCSTR extra, HKEY* phk)
{
	char s[MAX_PATH * 2], exe[MAX_PATH], verb[MAX_PATH], path[MAX_PATH * 2];
	const char* name;
	switch (key)
	{
	case ASSOCKEY_SHELLEXECCLASS:
	case ASSOCKEY_CLASS:
		return RegOpenKeyExA(cls, "", 0, KEY_READ, phk) == ERROR_SUCCESS ? S_OK : E_NOASSOC;
	case ASSOCKEY_APP:
		if (!find_verb(cls, extra, verb, sizeof(verb)))
			return E_NOASSOC;
		wsprintfA(path, "shell\\%s\\command", verb);
		if (!reg_str(cls, path, NULL, s, sizeof(s)))
			return E_NOASSOC;
		command_exe(s, exe, sizeof(exe));
		name = exe + lstrlenA(exe);
		while (name > exe && name[-1] != '\\')
			name--;
		wsprintfA(path, "Applications\\%s", name);
		return RegOpenKeyExA(HKEY_CLASSES_ROOT, path, 0, KEY_READ, phk) == ERROR_SUCCESS ? S_OK : E_NOASSOC;
	case ASSOCKEY_BASECLASS:
		return RegOpenKeyExA(HKEY_CLASSES_ROOT, "*", 0, KEY_READ, phk) == ERROR_SUCCESS ? S_OK : E_NOASSOC;
	}
	return E_INVALIDARG;
}

K95API("SHLWAPI", HRESULT, AssocQueryKeyA, 20, (DWORD flags, ASSOCKEY key, LPCSTR pszAssoc, LPCSTR pszExtra, HKEY* phkeyOut))
{
	HKEY cls;
	HRESULT hr;
	if (!phkeyOut)
		return E_INVALIDARG;
	*phkeyOut = NULL;
	if (!(cls = open_class(flags, pszAssoc)))
		return E_NOASSOC;
	hr = query_key(cls, flags, key, pszExtra, phkeyOut);
	RegCloseKey(cls);
	return hr;
}

/* W forms: the A ones, strings converted */
static HRESULT w_string(HRESULT hr, const char* a, DWORD flags, LPWSTR out, DWORD* pcch)
{
	DWORD need;
	if (FAILED(hr) || hr == S_FALSE)
		return hr;
	need = MultiByteToWideChar(CP_ACP, 0, a, -1, NULL, 0);
	if (!out)
	{
		*pcch = need;
		return S_FALSE;
	}
	if (*pcch < need)
	{
		if (flags & ASSOCF_NOTRUNCATE)
		{
			*pcch = need;
			return E_POINTER;
		}
		if (*pcch)
			k95_a2w(a, out, *pcch);
		return S_OK;
	}
	*pcch = k95_a2w(a, out, *pcch) + 1;
	return S_OK;
}

K95API("SHLWAPI", HRESULT, AssocQueryStringW, 24, (DWORD flags, ASSOCSTR str, LPCWSTR pszAssoc, LPCWSTR pszExtra, LPWSTR pszOut,
		DWORD* pcchOut))
{
	char *a = k95_w2a(pszAssoc), *x = k95_w2a(pszExtra), buf[MAX_PATH * 4];
	DWORD n = sizeof(buf);
	HRESULT hr;
	if (!pcchOut)
		hr = E_INVALIDARG;
	else
	{
		hr = k95_AssocQueryStringA(flags & ~ASSOCF_NOTRUNCATE, str, a, x, buf, &n);
		hr = w_string(hr, buf, flags, pszOut, pcchOut);
	}
	k95_free(a);
	k95_free(x);
	return hr;
}

K95API("SHLWAPI", HRESULT, AssocQueryStringByKeyW, 24, (DWORD flags, ASSOCSTR str, HKEY hkAssoc, LPCWSTR pszExtra,
		LPWSTR pszOut, DWORD* pcchOut))
{
	char *x = k95_w2a(pszExtra), buf[MAX_PATH * 4];
	DWORD n = sizeof(buf);
	HRESULT hr;
	if (!pcchOut)
		hr = E_INVALIDARG;
	else
	{
		hr = k95_AssocQueryStringByKeyA(flags & ~ASSOCF_NOTRUNCATE, str, hkAssoc, x, buf, &n);
		hr = w_string(hr, buf, flags, pszOut, pcchOut);
	}
	k95_free(x);
	return hr;
}

K95API("SHLWAPI", HRESULT, AssocQueryKeyW, 20, (DWORD flags, ASSOCKEY key, LPCWSTR pszAssoc, LPCWSTR pszExtra, HKEY* phkeyOut))
{
	char *a = k95_w2a(pszAssoc), *x = k95_w2a(pszExtra);
	HRESULT hr = k95_AssocQueryKeyA(flags, key, a, x, phkeyOut);
	k95_free(a);
	k95_free(x);
	return hr;
}

/* Windows 98's SHLWAPI 5.0 exports AssocCreate but has no IQueryAssociations object behind it: E_NOTIMPL (measured) */
K95API("SHLWAPI", HRESULT, AssocCreate, 24, (CLSID clsid, REFIID riid, void** ppv))
{
	if (ppv)
		*ppv = NULL;
	return E_NOTIMPL;
}
