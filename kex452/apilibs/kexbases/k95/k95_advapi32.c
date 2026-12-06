/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  ADVAPI32 CryptoAPI functions Windows 98 added, for programs on Windows 95 (see k95.h). Windows 95 OSR2's
 *  ADVAPI32 (4.70) has CryptoAPI 1.0 (CryptAcquireContextA, ...) and keeps the providers in the same registry
 *  keys Windows 98 reads:
 *    HKLM\Software\Microsoft\Cryptography\Defaults\Provider\<name>          Type (DWORD), Image Path, ...
 *    HKLM\Software\Microsoft\Cryptography\Defaults\Provider Types\Type nnn  Name (default provider), TypeName
 *    HKCU\Software\Microsoft\Cryptography\Provider Type nnn                 Name (the user's default)
 *  The enumeration and default-provider functions read and write those keys. CryptContextAddRef keeps its extra
 *  references here, and CryptReleaseContext (replaced on Windows 95 only) drops one of them before it releases
 *  the provider for real. Duplicating hashes and keys needs the provider's CPDuplicateHash/CPDuplicateKey, which
 *  the 95 base provider does not have -> ERROR_CALL_NOT_IMPLEMENTED, as from a provider without them.
 */

#include "k95.h"
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char prov_key[] = "Software\\Microsoft\\Cryptography\\Defaults\\Provider";
static const char types_key[] = "Software\\Microsoft\\Cryptography\\Defaults\\Provider Types";

/* copy a string into a (buffer, byte count) pair the CryptoAPI way */
static BOOL put_str(const char* s, LPSTR buf, DWORD* pcb)
{
	DWORD n = lstrlenA(s) + 1;
	if (!pcb)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	if (buf && *pcb < n)
	{
		*pcb = n;
		SetLastError(ERROR_MORE_DATA);
		return FALSE;
	}
	*pcb = n;
	if (buf)
		memcpy(buf, s, n);
	return TRUE;
}

K95API("ADVAPI32", BOOL, CryptEnumProvidersA, 24,
		(DWORD dwIndex, DWORD* pdwReserved, DWORD dwFlags, DWORD* pdwProvType, LPSTR pszProvName, DWORD* pcbProvName))
{
	HKEY k, sub;
	char name[MAX_PATH];
	DWORD type = 0, sz = sizeof(type);
	LONG r;
	if (pdwReserved || dwFlags || !pdwProvType || !pcbProvName)
	{
		SetLastError(pdwReserved || !pdwProvType || !pcbProvName ? ERROR_INVALID_PARAMETER : NTE_BAD_FLAGS);
		return FALSE;
	}
	if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, prov_key, 0, KEY_READ, &k) != ERROR_SUCCESS)
	{
		SetLastError(NTE_FAIL);
		return FALSE;
	}
	r = RegEnumKeyA(k, dwIndex, name, sizeof(name));
	if (r == ERROR_SUCCESS && RegOpenKeyExA(k, name, 0, KEY_READ, &sub) == ERROR_SUCCESS)
	{
		RegQueryValueExA(sub, "Type", NULL, NULL, (BYTE*) &type, &sz);
		RegCloseKey(sub);
	}
	RegCloseKey(k);
	if (r != ERROR_SUCCESS)
	{
		SetLastError(ERROR_NO_MORE_ITEMS);
		return FALSE;
	}
	*pdwProvType = type;
	return put_str(name, pszProvName, pcbProvName);
}

K95API("ADVAPI32", BOOL, CryptEnumProviderTypesA, 24,
		(DWORD dwIndex, DWORD* pdwReserved, DWORD dwFlags, DWORD* pdwProvType, LPSTR szTypeName, DWORD* pcbTypeName))
{
	HKEY k, sub;
	char name[MAX_PATH], tname[MAX_PATH];
	DWORD sz = sizeof(tname);
	LONG r;
	const char* p;
	if (pdwReserved || dwFlags || !pdwProvType || !pcbTypeName)
	{
		SetLastError(pdwReserved || !pdwProvType || !pcbTypeName ? ERROR_INVALID_PARAMETER : NTE_BAD_FLAGS);
		return FALSE;
	}
	if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, types_key, 0, KEY_READ, &k) != ERROR_SUCCESS)
	{
		SetLastError(NTE_FAIL);
		return FALSE;
	}
	tname[0] = 0;
	r = RegEnumKeyA(k, dwIndex, name, sizeof(name));
	if (r == ERROR_SUCCESS && RegOpenKeyExA(k, name, 0, KEY_READ, &sub) == ERROR_SUCCESS)
	{
		if (RegQueryValueExA(sub, "TypeName", NULL, NULL, (BYTE*) tname, &sz) != ERROR_SUCCESS)
			tname[0] = 0;
		RegCloseKey(sub);
	}
	RegCloseKey(k);
	if (r != ERROR_SUCCESS)
	{
		SetLastError(ERROR_NO_MORE_ITEMS);
		return FALSE;
	}
	/* "Type 001" -> 1 */
	p = name + lstrlenA(name);
	while (p > name && p[-1] >= '0' && p[-1] <= '9')
		p--;
	*pdwProvType = atoi(p);
	/* 95's CryptoAPI 1.0 registry has no TypeName: the names Windows 98 registers for these types */
	if (!tname[0])
		lstrcpyA(tname, *pdwProvType == PROV_RSA_FULL ? "RSA Full (Signature and Key Exchange)" :
				*pdwProvType == PROV_DSS ? "DSS Signature" :
				*pdwProvType == 12 ? "RSA SChannel" :
				*pdwProvType == 13 ? "DSS Signature with Diffie-Hellman Key Exchange" :
				*pdwProvType == 18 ? "Diffie-Hellman SChannel" : "");
	return put_str(tname, szTypeName, pcbTypeName);
}

static BOOL default_key(DWORD type, DWORD flags, BOOL create, HKEY* out)
{
	char path[MAX_PATH];
	HKEY root = (flags & CRYPT_MACHINE_DEFAULT) ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER;
	if (flags & CRYPT_MACHINE_DEFAULT)
		sprintf(path, "%s\\Type %03u", types_key, (unsigned) type);
	else
		sprintf(path, "Software\\Microsoft\\Cryptography\\Provider Type %03u", (unsigned) type);
	if (create)
		return RegCreateKeyExA(root, path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, out, NULL) == ERROR_SUCCESS;
	return RegOpenKeyExA(root, path, 0, KEY_READ, out) == ERROR_SUCCESS;
}

K95API("ADVAPI32", BOOL, CryptGetDefaultProviderA, 20,
		(DWORD dwProvType, DWORD* pdwReserved, DWORD dwFlags, LPSTR pszProvName, DWORD* pcbProvName))
{
	char name[MAX_PATH];
	DWORD sz = sizeof(name);
	HKEY k;
	BOOL found = FALSE;
	if (pdwReserved || !pcbProvName)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	if (dwFlags & ~(CRYPT_MACHINE_DEFAULT | CRYPT_USER_DEFAULT) ||
			(dwFlags & (CRYPT_MACHINE_DEFAULT | CRYPT_USER_DEFAULT)) == (CRYPT_MACHINE_DEFAULT | CRYPT_USER_DEFAULT))
	{
		SetLastError(NTE_BAD_FLAGS);
		return FALSE;
	}
	if (dwProvType > 999)
	{
		SetLastError(NTE_BAD_PROV_TYPE);
		return FALSE;
	}
	/* the user's default first (unless the machine default is asked for), then the machine's */
	if (!(dwFlags & CRYPT_MACHINE_DEFAULT) && default_key(dwProvType, CRYPT_USER_DEFAULT, FALSE, &k))
	{
		found = RegQueryValueExA(k, "Name", NULL, NULL, (BYTE*) name, &sz) == ERROR_SUCCESS;
		RegCloseKey(k);
	}
	sz = sizeof(name);
	if (!found && !(dwFlags & CRYPT_USER_DEFAULT) && default_key(dwProvType, CRYPT_MACHINE_DEFAULT, FALSE, &k))
	{
		found = RegQueryValueExA(k, "Name", NULL, NULL, (BYTE*) name, &sz) == ERROR_SUCCESS;
		RegCloseKey(k);
	}
	if (!found)
	{
		/* Windows 98 answers ERROR_INVALID_PARAMETER when the user has no default of their own (measured) */
		SetLastError((dwFlags & CRYPT_USER_DEFAULT) ? ERROR_INVALID_PARAMETER : NTE_PROV_TYPE_NOT_DEF);
		return FALSE;
	}
	return put_str(name, pszProvName, pcbProvName);
}

K95API("ADVAPI32", BOOL, CryptSetProviderExA, 16, (LPCSTR pszProvName, DWORD dwProvType, DWORD* pdwReserved, DWORD dwFlags))
{
	HKEY k;
	LONG r;
	DWORD which = dwFlags & (CRYPT_MACHINE_DEFAULT | CRYPT_USER_DEFAULT);
	if (pdwReserved || !pszProvName || dwProvType > 999)
	{
		SetLastError(dwProvType > 999 ? NTE_BAD_PROV_TYPE : ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	if (dwFlags & ~(CRYPT_MACHINE_DEFAULT | CRYPT_USER_DEFAULT | CRYPT_DELETE_DEFAULT) ||
			which == 0 || which == (CRYPT_MACHINE_DEFAULT | CRYPT_USER_DEFAULT))
	{
		SetLastError(NTE_BAD_FLAGS);
		return FALSE;
	}
	if (dwFlags & CRYPT_DELETE_DEFAULT)
	{
		if (!default_key(dwProvType, which, FALSE, &k))
			return TRUE;
		r = RegDeleteValueA(k, "Name");
		RegCloseKey(k);
		return TRUE;
	}
	/* the provider must exist */
	{
		char path[MAX_PATH];
		HKEY p;
		sprintf(path, "%s\\%s", prov_key, pszProvName);
		if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &p) != ERROR_SUCCESS)
		{
			SetLastError(NTE_BAD_PROVIDER);
			return FALSE;
		}
		RegCloseKey(p);
	}
	if (!default_key(dwProvType, which, TRUE, &k))
	{
		SetLastError(NTE_FAIL);
		return FALSE;
	}
	r = RegSetValueExA(k, "Name", 0, REG_SZ, (const BYTE*) pszProvName, lstrlenA(pszProvName) + 1);
	RegCloseKey(k);
	if (r != ERROR_SUCCESS)
	{
		SetLastError(r);
		return FALSE;
	}
	return TRUE;
}

/* CryptContextAddRef: extra references per provider handle (per process, see k95.h) */
K95API("ADVAPI32", BOOL, CryptContextAddRef, 12, (HCRYPTPROV hProv, DWORD* pdwReserved, DWORD dwFlags))
{
	k95_proc* p;
	int i, freei = -1;
	if (!hProv || pdwReserved)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	if (dwFlags)
	{
		SetLastError(NTE_BAD_FLAGS);
		return FALSE;
	}
	if (!(p = k95_get_proc()))
	{
		SetLastError(ERROR_NOT_ENOUGH_MEMORY);
		return FALSE;
	}
	EnterCriticalSection(&p->cs);
	for (i = 0 ; i < K95_MAX_CRYPTREF ; i++)
	{
		if (p->cryptref[i].h == hProv)
		{
			p->cryptref[i].n++;
			LeaveCriticalSection(&p->cs);
			return TRUE;
		}
		if (!p->cryptref[i].h && freei < 0)
			freei = i;
	}
	if (freei >= 0)
	{
		p->cryptref[freei].h = hProv;
		p->cryptref[freei].n = 1;
	}
	LeaveCriticalSection(&p->cs);
	if (freei < 0)
	{
		SetLastError(ERROR_NOT_ENOUGH_MEMORY);
		return FALSE;
	}
	return TRUE;
}

/* Windows 95 only (listed in the 95 tables although 95 has it): drop an extra reference first */
K95API("ADVAPI32", BOOL, CryptReleaseContext, 8, (HCRYPTPROV hProv, DWORD dwFlags))
{
	BOOL (WINAPI* real)(HCRYPTPROV, DWORD);
	k95_proc* p = k95_get_proc();
	int i;
	if (p && hProv)
	{
		EnterCriticalSection(&p->cs);
		for (i = 0 ; i < K95_MAX_CRYPTREF ; i++)
			if (p->cryptref[i].h == hProv)
			{
				if (--p->cryptref[i].n == 0)
					p->cryptref[i].h = 0;
				LeaveCriticalSection(&p->cs);
				return TRUE;
			}
		LeaveCriticalSection(&p->cs);
	}
	real = (BOOL (WINAPI*)(HCRYPTPROV, DWORD)) GetProcAddress(GetModuleHandleA("ADVAPI32.DLL"), "CryptReleaseContext");
	if (!real)
	{
		SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
		return FALSE;
	}
	return real(hProv, dwFlags);
}

K95API("ADVAPI32", BOOL, CryptDuplicateHash, 16, (HCRYPTHASH hHash, DWORD* pdwReserved, DWORD dwFlags, HCRYPTHASH* phHash))
{
	SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
	return FALSE;
}

K95API("ADVAPI32", BOOL, CryptDuplicateKey, 16, (HCRYPTKEY hKey, DWORD* pdwReserved, DWORD dwFlags, HCRYPTKEY* phKey))
{
	SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
	return FALSE;
}
