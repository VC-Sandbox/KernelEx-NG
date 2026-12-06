/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  SHLWAPI functions of Internet Explorer 5 (Windows 98 SE ships SHLWAPI 5.0) that the SHLWAPI 4.70 of Windows 95
 *  OSR2 lacks, for programs on Windows 95 (see k95.h): strings, paths, colours, menus, threads and misc.
 *  Registry and stream functions are in k95_shlwapi_reg.c, URL functions in k95_shlwapi_url.c.
 *
 *  Written from the documented behaviour and checked against Windows 98 SE's SHLWAPI in the VM
 *  (verify/k98shlw.c). The W functions go through the ANSI code page like the rest of Windows 9x.
 *  kexbases does not import SHLWAPI, SHELL32 or OLE32 - they are looked up at run time.
 */

#include "k95.h"
#include "k95shlw.h"
#include <shlobj.h>
#include <string.h>
#include <stdlib.h>
#include <stdarg.h>

/******************************** helpers (k95shlw.h) ********************************/

int k95_wlen(LPCWSTR s)
{
	int n = 0;
	if (s)
		while (s[n])
			n++;
	return n;
}

/* W -> A into a heap buffer (NULL stays NULL); free with k95_free */
char* k95_w2a(LPCWSTR w)
{
	int n;
	char* a;
	if (!w)
		return NULL;
	n = WideCharToMultiByte(CP_ACP, 0, w, -1, NULL, 0, NULL, NULL);
	a = (char*) HeapAlloc(GetProcessHeap(), 0, n > 0 ? n : 1);
	if (a)
	{
		if (n > 0)
			WideCharToMultiByte(CP_ACP, 0, w, -1, a, n, NULL, NULL);
		else
			a[0] = 0;
	}
	return a;
}

void k95_free(void* p)
{
	if (p)
		HeapFree(GetProcessHeap(), 0, p);
}

/* A -> W into a caller buffer of cch characters; returns characters written without the terminator */
int k95_a2w(LPCSTR a, LPWSTR w, int cch)
{
	int n;
	if (!w || cch <= 0)
		return 0;
	n = MultiByteToWideChar(CP_ACP, 0, a ? a : "", -1, w, cch);
	if (n <= 0)
	{
		w[cch - 1] = 0;
		return k95_wlen(w);
	}
	return n - 1;
}

int k95_strnicmp(const char* a, const char* b, int n)
{
	for ( ; n > 0 ; n--, a++, b++)
	{
		int x = (BYTE) *a, y = (BYTE) *b;
		if (x >= 'A' && x <= 'Z') x += 32;
		if (y >= 'A' && y <= 'Z') y += 32;
		if (x != y || !x)
			return x - y;
	}
	return 0;
}

int k95_strcspn(const char* s, const char* set)
{
	int n = 0;
	while (s[n] && !strchr(set, s[n]))
		n++;
	return n;
}

FARPROC k95_shfn(const char* dll, const char* name)
{
	HMODULE h = GetModuleHandleA(dll);
	if (!h)
		h = LoadLibraryA(dll);
	return h ? GetProcAddress(h, name) : NULL;
}

/* a W path function done with the A one: in place on a MAX_PATH buffer */
#define W_INPLACE(fa, w) do { char a_[MAX_PATH * 2]; \
	if (!WideCharToMultiByte(CP_ACP, 0, w, -1, a_, sizeof(a_), NULL, NULL)) a_[0] = 0; \
	fa(a_); k95_a2w(a_, w, MAX_PATH); } while (0)

/******************************** characters and strings ********************************/

K95API("SHLWAPI", BOOL, ChrCmpIA, 8, (WORD w1, WORD w2))
{
	char a[3], b[3];
	int la = 1, lb = 1;
	a[0] = (char) w1; b[0] = (char) w2;
	if (IsDBCSLeadByte((BYTE) w1)) { a[0] = (char) (w1 >> 8); a[1] = (char) w1; la = 2; }
	if (IsDBCSLeadByte((BYTE) w2)) { b[0] = (char) (w2 >> 8); b[1] = (char) w2; lb = 2; }
	if (w1 > 0xff) { a[0] = (char) (w1 >> 8); a[1] = (char) w1; la = 2; }
	if (w2 > 0xff) { b[0] = (char) (w2 >> 8); b[1] = (char) w2; lb = 2; }
	/* 0 = equal, as the StrChr family uses it */
	return CompareStringA(GetThreadLocale(), NORM_IGNORECASE, a, la, b, lb) - 2;
}

K95API("SHLWAPI", BOOL, ChrCmpIW, 8, (WCHAR w1, WCHAR w2))
{
	WCHAR a[2] = { w1, 0 }, b[2] = { w2, 0 };
	char x[4], y[4];
	int lx = WideCharToMultiByte(CP_ACP, 0, a, 1, x, sizeof(x), NULL, NULL);
	int ly = WideCharToMultiByte(CP_ACP, 0, b, 1, y, sizeof(y), NULL, NULL);
	return CompareStringA(GetThreadLocale(), NORM_IGNORECASE, x, lx, y, ly) - 2;
}

K95API("SHLWAPI", LPSTR, StrCatBuffA, 12, (LPSTR pszDest, LPCSTR pszSrc, int cchDestBuffSize))
{
	int n;
	if (!pszDest || !pszSrc || cchDestBuffSize <= 0)
		return pszDest;
	n = lstrlenA(pszDest);
	if (n < cchDestBuffSize - 1)
		lstrcpynA(pszDest + n, pszSrc, cchDestBuffSize - n);
	return pszDest;
}

K95API("SHLWAPI", LPWSTR, StrCatBuffW, 12, (LPWSTR pszDest, LPCWSTR pszSrc, int cchDestBuffSize))
{
	int n, i;
	if (!pszDest || !pszSrc || cchDestBuffSize <= 0)
		return pszDest;
	n = k95_wlen(pszDest);
	for (i = 0 ; n < cchDestBuffSize - 1 && pszSrc[i] ; i++)
		pszDest[n++] = pszSrc[i];
	if (n < cchDestBuffSize)
		pszDest[n] = 0;
	return pszDest;
}

/* StrNCat: append at most cchMax - 1 characters of the source (the documented 5.0 behaviour) */
K95API("SHLWAPI", LPSTR, StrNCatA, 12, (LPSTR psz1, LPCSTR psz2, int cchMax))
{
	int n;
	if (!psz1 || !psz2 || cchMax <= 0)
		return psz1;
	n = lstrlenA(psz1);
	lstrcpynA(psz1 + n, psz2, cchMax);
	return psz1;
}

K95API("SHLWAPI", LPWSTR, StrNCatW, 12, (LPWSTR psz1, LPCWSTR psz2, int cchMax))
{
	int n, i;
	if (!psz1 || !psz2 || cchMax <= 0)
		return psz1;
	n = k95_wlen(psz1);
	for (i = 0 ; i < cchMax - 1 && psz2[i] ; i++)
		psz1[n++] = psz2[i];
	psz1[n] = 0;
	return psz1;
}

K95API("SHLWAPI", BOOL, StrTrimA, 8, (LPSTR psz, LPCSTR pszTrimChars))
{
	char *s = psz, *e;
	int len;
	if (!psz || !pszTrimChars)
		return FALSE;
	while (*s && strchr(pszTrimChars, *s))
		s = CharNextA(s);
	len = lstrlenA(s);
	e = s + len;
	while (e > s)
	{
		char* p = CharPrevA(s, e);
		if (!strchr(pszTrimChars, *p) || IsDBCSLeadByte((BYTE) *p))
			break;
		e = p;
	}
	if (s == psz && e == psz + len)
		return FALSE;
	memmove(psz, s, e - s);
	psz[e - s] = 0;
	return TRUE;
}

static BOOL wchr_in(WCHAR c, LPCWSTR set)
{
	for ( ; *set ; set++)
		if (*set == c)
			return TRUE;
	return FALSE;
}

K95API("SHLWAPI", BOOL, StrTrimW, 8, (LPWSTR psz, LPCWSTR pszTrimChars))
{
	int len, s = 0, e;
	if (!psz || !pszTrimChars)
		return FALSE;
	len = k95_wlen(psz);
	while (s < len && wchr_in(psz[s], pszTrimChars))
		s++;
	e = len;
	while (e > s && wchr_in(psz[e - 1], pszTrimChars))
		e--;
	if (s == 0 && e == len)
		return FALSE;
	memmove(psz, psz + s, (e - s) * sizeof(WCHAR));
	psz[e - s] = 0;
	return TRUE;
}

K95API("SHLWAPI", HRESULT, SHStrDupA, 8, (LPCSTR psz, LPWSTR* ppwsz))
{
	typedef LPVOID (WINAPI* COTASKMEMALLOC)(ULONG);
	COTASKMEMALLOC alloc = (COTASKMEMALLOC) k95_shfn("OLE32.DLL", "CoTaskMemAlloc");
	int n;
	if (!ppwsz)
		return E_INVALIDARG;
	*ppwsz = NULL;
	if (!psz || !alloc)
		return E_INVALIDARG;
	n = MultiByteToWideChar(CP_ACP, 0, psz, -1, NULL, 0);
	*ppwsz = (LPWSTR) alloc(n * sizeof(WCHAR));
	if (!*ppwsz)
		return E_OUTOFMEMORY;
	MultiByteToWideChar(CP_ACP, 0, psz, -1, *ppwsz, n);
	return S_OK;
}

K95API("SHLWAPI", HRESULT, SHStrDupW, 8, (LPCWSTR psz, LPWSTR* ppwsz))
{
	typedef LPVOID (WINAPI* COTASKMEMALLOC)(ULONG);
	COTASKMEMALLOC alloc = (COTASKMEMALLOC) k95_shfn("OLE32.DLL", "CoTaskMemAlloc");
	int n;
	if (!ppwsz)
		return E_INVALIDARG;
	*ppwsz = NULL;
	if (!psz || !alloc)
		return E_INVALIDARG;
	n = k95_wlen(psz) + 1;
	*ppwsz = (LPWSTR) alloc(n * sizeof(WCHAR));
	if (!*ppwsz)
		return E_OUTOFMEMORY;
	memcpy(*ppwsz, psz, n * sizeof(WCHAR));
	return S_OK;
}

/* "1234 KB": Windows 98's SHLWAPI 5.0 rounds up to whole KB, keeps the count in 32 bits and prints it without
 * digit grouping (measured: 10^13 bytes -> "1175690408 KB") */
static void format_kb(LONGLONG qdw, char* out, int cch)
{
	char buf[32];
	wsprintfA(buf, "%lu KB", (DWORD) (((ULONGLONG) qdw + 1023) / 1024));
	lstrcpynA(out, buf, cch);
}

K95API("SHLWAPI", LPSTR, StrFormatKBSizeA, 16, (LONGLONG qdw, LPSTR pszBuf, UINT cchBuf))
{
	if (!pszBuf || !cchBuf)
		return NULL;
	format_kb(qdw, pszBuf, cchBuf);
	return pszBuf;
}

K95API("SHLWAPI", LPWSTR, StrFormatKBSizeW, 16, (LONGLONG qdw, LPWSTR pszBuf, UINT cchBuf))
{
	char a[64];
	if (!pszBuf || !cchBuf)
		return NULL;
	format_kb(qdw, a, sizeof(a));
	k95_a2w(a, pszBuf, cchBuf);
	return pszBuf;
}

/* StrFormatByteSize64A: like 4.70's StrFormatByteSizeA (bytes, KB, MB, GB with three significant digits) for
 * 64-bit sizes - the 32-bit function does the formatting when the value fits, so the strings are the same */
K95API("SHLWAPI", LPSTR, StrFormatByteSize64A, 16, (LONGLONG qdw, LPSTR pszBuf, UINT cchBuf))
{
	typedef LPSTR (WINAPI* SFBSA)(DWORD, LPSTR, UINT);
	SFBSA f = (SFBSA) k95_shfn("SHLWAPI.DLL", "StrFormatByteSizeA");
	static const char* units[] = { "KB", "MB", "GB", "TB", "PB", "EB" };
	char dec[8], buf[64];
	double v;
	int u = -1;
	if (!pszBuf || !cchBuf)
		return NULL;
	if (qdw >= 0 && qdw < 0x80000000 && f)
		return f((DWORD) qdw, pszBuf, cchBuf);
	/* beyond 2 GB: three significant digits, like the shell does for GB */
	v = (double) qdw;
	while (v >= 1000.0 && u < 5)
	{
		v /= 1024.0;
		u++;
	}
	GetLocaleInfoA(LOCALE_USER_DEFAULT, LOCALE_SDECIMAL, dec, sizeof(dec));
	{
		int whole = (int) v, frac;
		if (v >= 100.0)
			wsprintfA(buf, "%d %s", whole, units[u]);
		else if (v >= 10.0)
		{
			frac = (int) ((v - whole) * 10.0);
			wsprintfA(buf, "%d%s%d %s", whole, dec, frac, units[u]);
		}
		else
		{
			frac = (int) ((v - whole) * 100.0);
			wsprintfA(buf, "%d%s%02d %s", whole, dec, frac, units[u]);
		}
	}
	lstrcpynA(pszBuf, buf, cchBuf);
	return pszBuf;
}

/* STRRET -> string. STRRET_WSTR memory is freed with CoTaskMemFree, as documented */
static void strret_free(LPWSTR p)
{
	typedef void (WINAPI* COTASKMEMFREE)(LPVOID);
	COTASKMEMFREE f = (COTASKMEMFREE) k95_shfn("OLE32.DLL", "CoTaskMemFree");
	if (f && p)
		f(p);
}

static const char* strret_ansi(STRRET* pstr, LPCITEMIDLIST pidl, char* tmp, int cch)
{
	switch (pstr->uType)
	{
	case STRRET_WSTR:
		if (!WideCharToMultiByte(CP_ACP, 0, pstr->pOleStr, -1, tmp, cch, NULL, NULL))
			tmp[0] = 0;
		return tmp;
	case STRRET_OFFSET:
		return pidl ? (const char*) pidl + pstr->uOffset : "";
	case STRRET_CSTR:
		return pstr->cStr;
	}
	return NULL;
}

K95API("SHLWAPI", HRESULT, StrRetToBufA, 16, (STRRET* pstr, LPCITEMIDLIST pidl, LPSTR pszBuf, UINT cchBuf))
{
	char tmp[MAX_PATH * 2];
	const char* s;
	if (!pstr || !pszBuf || !cchBuf)
		return E_INVALIDARG;
	s = strret_ansi(pstr, pidl, tmp, sizeof(tmp));
	if (!s)
	{
		pszBuf[0] = 0;
		return E_FAIL;
	}
	lstrcpynA(pszBuf, s, cchBuf);
	if (pstr->uType == STRRET_WSTR)
	{
		strret_free(pstr->pOleStr);
		pstr->pOleStr = NULL;
	}
	return S_OK;
}

K95API("SHLWAPI", HRESULT, StrRetToBufW, 16, (STRRET* pstr, LPCITEMIDLIST pidl, LPWSTR pszBuf, UINT cchBuf))
{
	char tmp[MAX_PATH * 2];
	const char* s;
	if (!pstr || !pszBuf || !cchBuf)
		return E_INVALIDARG;
	if (pstr->uType == STRRET_WSTR)
	{
		UINT i;
		for (i = 0 ; i < cchBuf - 1 && pstr->pOleStr && pstr->pOleStr[i] ; i++)
			pszBuf[i] = pstr->pOleStr[i];
		pszBuf[i] = 0;
		strret_free(pstr->pOleStr);
		pstr->pOleStr = NULL;
		return S_OK;
	}
	s = strret_ansi(pstr, pidl, tmp, sizeof(tmp));
	if (!s)
	{
		pszBuf[0] = 0;
		return E_FAIL;
	}
	k95_a2w(s, pszBuf, cchBuf);
	return S_OK;
}

K95API("SHLWAPI", HRESULT, StrRetToStrA, 12, (STRRET* pstr, LPCITEMIDLIST pidl, LPSTR* ppsz))
{
	typedef LPVOID (WINAPI* COTASKMEMALLOC)(ULONG);
	COTASKMEMALLOC alloc = (COTASKMEMALLOC) k95_shfn("OLE32.DLL", "CoTaskMemAlloc");
	char tmp[MAX_PATH * 2];
	const char* s;
	if (!pstr || !ppsz || !alloc)
		return E_INVALIDARG;
	*ppsz = NULL;
	s = strret_ansi(pstr, pidl, tmp, sizeof(tmp));
	if (!s)
		return E_FAIL;
	*ppsz = (LPSTR) alloc(lstrlenA(s) + 1);
	if (!*ppsz)
		return E_OUTOFMEMORY;
	lstrcpyA(*ppsz, s);
	if (pstr->uType == STRRET_WSTR)
	{
		strret_free(pstr->pOleStr);
		pstr->pOleStr = NULL;
	}
	return S_OK;
}

K95API("SHLWAPI", HRESULT, StrRetToStrW, 12, (STRRET* pstr, LPCITEMIDLIST pidl, LPWSTR* ppsz))
{
	char tmp[MAX_PATH * 2];
	const char* s;
	HRESULT hr;
	if (!pstr || !ppsz)
		return E_INVALIDARG;
	*ppsz = NULL;
	if (pstr->uType == STRRET_WSTR)
	{
		*ppsz = pstr->pOleStr;      /* ownership passes to the caller */
		pstr->pOleStr = NULL;
		return *ppsz ? S_OK : E_FAIL;
	}
	s = strret_ansi(pstr, pidl, tmp, sizeof(tmp));
	if (!s)
		return E_FAIL;
	hr = k95_SHStrDupA(s, ppsz);
	return hr;
}

/******************************** wnsprintf ********************************/

/* bounded wsprintf: Windows 9x wvsprintfA writes at most 1024 characters, so format into that and cut */
K95API("SHLWAPI", int, wvnsprintfA, 16, (LPSTR lpOut, int cchLimitIn, LPCSTR pszFmt, va_list arglist))
{
	char buf[1025];
	int n;
	if (!lpOut || cchLimitIn <= 0)
		return -1;
	n = wvsprintfA(buf, pszFmt, arglist);
	if (n < 0)
		n = 0;
	if (n >= cchLimitIn)
	{
		/* cut to the buffer; Windows 98 returns the characters written then, not -1 (measured) */
		lstrcpynA(lpOut, buf, cchLimitIn);
		return cchLimitIn - 1;
	}
	memcpy(lpOut, buf, n + 1);
	return n;
}

/* K95CDECL("SHLWAPI", wnsprintfA) */
extern "C" int __cdecl k95_wnsprintfA(LPSTR lpOut, int cchLimitIn, LPCSTR pszFmt, ...) __asm__("_k95_wnsprintfA");
extern "C" int __cdecl k95_wnsprintfA(LPSTR lpOut, int cchLimitIn, LPCSTR pszFmt, ...)
{
	va_list a;
	int r;
	va_start(a, pszFmt);
	r = k95_wvnsprintfA(lpOut, cchLimitIn, pszFmt, a);
	va_end(a);
	return r;
}

/* the wide formatter: Windows 95 has no wvsprintfW, so this is our own - the wsprintf conversions
 * (%c %C %d %i %u %x %X %p %s %S %ls %hs %lu %ld %lx %lX %%, flags - 0 #, width, precision) */
static void wput(LPWSTR out, int lim, int* n, WCHAR c)
{
	if (*n < lim - 1)
		out[*n] = c;
	(*n)++;
}

K95API("SHLWAPI", int, wvnsprintfW, 16, (LPWSTR lpOut, int cchLimitIn, LPCWSTR pszFmt, va_list ap))
{
	int n = 0;
	const WCHAR* f = pszFmt;
	if (!lpOut || cchLimitIn <= 0 || !pszFmt)
		return -1;
	while (*f)
	{
		int left = 0, zero = 0, hash = 0, width = 0, prec = -1, lng = 0, shrt = 0, i;
		WCHAR conv;
		if (*f != '%')
		{
			wput(lpOut, cchLimitIn, &n, *f++);
			continue;
		}
		f++;
		for (;; f++)
		{
			if (*f == '-') left = 1;
			else if (*f == '0') zero = 1;
			else if (*f == '#') hash = 1;
			else break;
		}
		if (*f == '*') { width = va_arg(ap, int); f++; }
		else while (*f >= '0' && *f <= '9') width = width * 10 + (*f++ - '0');
		if (*f == '.')
		{
			f++;
			prec = 0;
			if (*f == '*') { prec = va_arg(ap, int); f++; }
			else while (*f >= '0' && *f <= '9') prec = prec * 10 + (*f++ - '0');
		}
		if (*f == 'l') { lng = 1; f++; }
		else if (*f == 'h') { shrt = 1; f++; }
		else if (*f == 'I' && f[1] == '6' && f[2] == '4') { lng = 2; f += 3; }
		conv = *f ? *f++ : 0;
		{
			WCHAR tmp[72];
			const WCHAR* s = tmp;
			const char* sa = NULL;
			int len = 0, neg = 0;
			switch (conv)
			{
			case '%':
				tmp[0] = '%'; len = 1; break;
			case 'c': case 'C':
			{
				int c = va_arg(ap, int);
				if ((conv == 'c' && !shrt) || lng)
					tmp[0] = (WCHAR) c;
				else
				{
					char ch = (char) c;
					MultiByteToWideChar(CP_ACP, 0, &ch, 1, tmp, 1);
				}
				len = 1;
				break;
			}
			case 's': case 'S':
				if ((conv == 's' && !shrt) || lng)
				{
					s = va_arg(ap, const WCHAR*);
					if (!s)
						s = L"(null)";
					len = k95_wlen(s);
				}
				else
				{
					sa = va_arg(ap, const char*);
					if (!sa)
						sa = "(null)";
					len = lstrlenA(sa);
				}
				if (prec >= 0 && len > prec)
					len = prec;
				break;
			case 'd': case 'i': case 'u': case 'x': case 'X': case 'p':
			{
				unsigned __int64 v;
				int base = (conv == 'x' || conv == 'X' || conv == 'p') ? 16 : 10;
				const char* dig = conv == 'X' || conv == 'p' ? "0123456789ABCDEF" : "0123456789abcdef";
				WCHAR rev[40];
				int r = 0;
				if (conv == 'p')
				{
					v = (DWORD) va_arg(ap, void*);
					if (prec < 8) prec = 8;
				}
				else if (lng == 2)
				{
					__int64 x = va_arg(ap, __int64);
					if ((conv == 'd' || conv == 'i') && x < 0) { neg = 1; v = (unsigned __int64) -x; }
					else v = (unsigned __int64) x;
				}
				else
				{
					long x = va_arg(ap, long);
					if (shrt)
						x = (conv == 'd' || conv == 'i') ? (long) (short) x : (long) (unsigned short) x;
					if ((conv == 'd' || conv == 'i') && x < 0) { neg = 1; v = (unsigned long) -x; }
					else v = (unsigned long) x;
				}
				do { rev[r++] = dig[v % base]; v /= base; } while (v);
				while (r < prec) rev[r++] = '0';
				if (hash && base == 16) { rev[r++] = conv == 'X' ? 'X' : 'x'; rev[r++] = '0'; }
				if (neg) rev[r++] = '-';
				for (i = 0 ; i < r ; i++)
					tmp[i] = rev[r - 1 - i];
				len = r;
				break;
			}
			default:
				/* unknown conversion: copy it */
				tmp[0] = conv; len = conv ? 1 : 0;
				break;
			}
			if (!left)
				for (i = len ; i < width ; i++)
					wput(lpOut, cchLimitIn, &n, zero && !sa && s == tmp && conv != 's' && conv != 'S' ? '0' : ' ');
			if (sa)
			{
				WCHAR w[2];
				for (i = 0 ; i < len ; )
				{
					int l = IsDBCSLeadByte((BYTE) sa[i]) && sa[i + 1] ? 2 : 1;
					if (MultiByteToWideChar(CP_ACP, 0, sa + i, l, w, 1) != 1)
						w[0] = '?';
					wput(lpOut, cchLimitIn, &n, w[0]);
					i += l;
				}
			}
			else
				for (i = 0 ; i < len ; i++)
					wput(lpOut, cchLimitIn, &n, s[i]);
			if (left)
				for (i = len ; i < width ; i++)
					wput(lpOut, cchLimitIn, &n, ' ');
		}
	}
	if (n >= cchLimitIn)
	{
		lpOut[cchLimitIn - 1] = 0;
		return cchLimitIn - 1;
	}
	lpOut[n] = 0;
	return n;
}

/* K95CDECL("SHLWAPI", wnsprintfW) */
extern "C" int __cdecl k95_wnsprintfW(LPWSTR lpOut, int cchLimitIn, LPCWSTR pszFmt, ...) __asm__("_k95_wnsprintfW");
extern "C" int __cdecl k95_wnsprintfW(LPWSTR lpOut, int cchLimitIn, LPCWSTR pszFmt, ...)
{
	va_list a;
	int r;
	va_start(a, pszFmt);
	r = k95_wvnsprintfW(lpOut, cchLimitIn, pszFmt, a);
	va_end(a);
	return r;
}

/******************************** paths ********************************/

K95API("SHLWAPI", BOOL, PathIsDirectoryEmptyA, 4, (LPCSTR pszPath))
{
	char pat[MAX_PATH + 4];
	WIN32_FIND_DATAA fd;
	HANDLE h;
	int n;
	if (!pszPath || (n = lstrlenA(pszPath)) > MAX_PATH - 4)
		return FALSE;
	lstrcpyA(pat, pszPath);
	if (n && pat[n - 1] != '\\' && pat[n - 1] != '/')
		lstrcatA(pat, "\\");
	lstrcatA(pat, "*.*");
	h = FindFirstFileA(pat, &fd);
	if (h == INVALID_HANDLE_VALUE)
		return FALSE;
	do
		if (lstrcmpA(fd.cFileName, ".") && lstrcmpA(fd.cFileName, ".."))
		{
			FindClose(h);
			return FALSE;
		}
	while (FindNextFileA(h, &fd));
	FindClose(h);
	return TRUE;
}

K95API("SHLWAPI", BOOL, PathIsDirectoryEmptyW, 4, (LPCWSTR pszPath))
{
	char* a = k95_w2a(pszPath);
	BOOL r = a ? k95_PathIsDirectoryEmptyA(a) : FALSE;
	k95_free(a);
	return r;
}

/* a long file name: anything an 8.3 name cannot be */
K95API("SHLWAPI", BOOL, PathIsLFNFileSpecA, 4, (LPCSTR pszName))
{
	int base = 0, ext = 0, dots = 0;
	const char* p;
	if (!pszName)
		return FALSE;
	for (p = pszName ; *p ; p = CharNextA(p))
	{
		if (*p == ' ' || *p == '+' || *p == ',' || *p == ';' || *p == '=' || *p == '[' || *p == ']')
			return TRUE;
		if (*p == '.')
		{
			if (++dots > 1)
				return TRUE;
			continue;
		}
		if (dots)
		{
			if (++ext > 3)
				return TRUE;
		}
		else if (++base > 8)
			return TRUE;
	}
	return FALSE;
}

K95API("SHLWAPI", BOOL, PathIsLFNFileSpecW, 4, (LPCWSTR pszName))
{
	char* a = k95_w2a(pszName);
	BOOL r = a ? k95_PathIsLFNFileSpecA(a) : FALSE;
	k95_free(a);
	return r;
}

K95API("SHLWAPI", BOOL, PathIsUNCServerA, 4, (LPCSTR pszPath))
{
	const char* p;
	if (!pszPath || pszPath[0] != '\\' || pszPath[1] != '\\')
		return FALSE;
	for (p = pszPath + 2 ; *p ; p = CharNextA(p))
		if (*p == '\\')
			return FALSE;
	return TRUE;
}

K95API("SHLWAPI", BOOL, PathIsUNCServerW, 4, (LPCWSTR pszPath))
{
	int i;
	if (!pszPath || pszPath[0] != '\\' || pszPath[1] != '\\')
		return FALSE;
	for (i = 2 ; pszPath[i] ; i++)
		if (pszPath[i] == '\\')
			return FALSE;
	return TRUE;
}

K95API("SHLWAPI", BOOL, PathIsUNCServerShareA, 4, (LPCSTR pszPath))
{
	const char* p;
	int seps = 0;
	if (!pszPath || pszPath[0] != '\\' || pszPath[1] != '\\')
		return FALSE;
	for (p = pszPath + 2 ; *p ; p = CharNextA(p))
		if (*p == '\\' && ++seps > 1)
			return FALSE;
	return seps == 1;
}

K95API("SHLWAPI", BOOL, PathIsUNCServerShareW, 4, (LPCWSTR pszPath))
{
	int i, seps = 0;
	if (!pszPath || pszPath[0] != '\\' || pszPath[1] != '\\')
		return FALSE;
	for (i = 2 ; pszPath[i] ; i++)
		if (pszPath[i] == '\\' && ++seps > 1)
			return FALSE;
	return seps == 1;
}

/* a UNC path or a mapped network drive */
K95API("SHLWAPI", BOOL, PathIsNetworkPathA, 4, (LPCSTR pszPath))
{
	char root[4];
	if (!pszPath)
		return FALSE;
	if (pszPath[0] == '\\' && pszPath[1] == '\\')
		return TRUE;
	if (pszPath[0] && pszPath[1] == ':')
	{
		root[0] = pszPath[0];
		root[1] = ':';
		root[2] = '\\';
		root[3] = 0;
		return GetDriveTypeA(root) == DRIVE_REMOTE;
	}
	return FALSE;
}

K95API("SHLWAPI", BOOL, PathIsNetworkPathW, 4, (LPCWSTR pszPath))
{
	char* a = k95_w2a(pszPath);
	BOOL r = a ? k95_PathIsNetworkPathA(a) : FALSE;
	k95_free(a);
	return r;
}

/* GCT_* character classes of PathGetCharType */
#ifndef GCT_INVALID
#define GCT_INVALID 0x0000
#define GCT_LFNCHAR 0x0001
#define GCT_SHORTCHAR 0x0002
#define GCT_WILD 0x0004
#define GCT_SEPARATOR 0x0008
#endif
/* the classes Windows 98's SHLWAPI 5.0 gives (all 256 values measured): control characters and " < > | are
 * invalid, * ? wild, \ / : separators, space , ; long-name only, everything else both short and long */
K95API("SHLWAPI", UINT, PathGetCharTypeA, 4, (UCHAR ch))
{
	if (ch < ' ' || ch == '"' || ch == '<' || ch == '>' || ch == '|')
		return GCT_INVALID;
	if (ch == '*' || ch == '?')
		return GCT_WILD;
	if (ch == '\\' || ch == '/' || ch == ':')
		return GCT_SEPARATOR;
	if (ch == ' ' || ch == ',' || ch == ';')
		return GCT_LFNCHAR;
	return GCT_LFNCHAR | GCT_SHORTCHAR;
}

K95API("SHLWAPI", UINT, PathGetCharTypeW, 4, (WCHAR ch))
{
	return ch > 0x7f ? (GCT_LFNCHAR | GCT_SHORTCHAR) : k95_PathGetCharTypeA((UCHAR) ch);
}

/* does the extension's registered "Content Type" match? */
K95API("SHLWAPI", BOOL, PathIsContentTypeA, 8, (LPCSTR pszPath, LPCSTR pszContentType))
{
	const char* ext;
	char ct[128];
	LONG sz = sizeof(ct);
	HKEY k;
	BOOL r = FALSE;
	if (!pszPath || !pszContentType)
		return FALSE;
	ext = strrchr(pszPath, '.');
	if (!ext || strchr(ext, '\\'))
		return FALSE;
	if (RegOpenKeyExA(HKEY_CLASSES_ROOT, ext, 0, KEY_READ, &k) == ERROR_SUCCESS)
	{
		DWORD t, s2 = sizeof(ct);
		if (RegQueryValueExA(k, "Content Type", NULL, &t, (BYTE*) ct, &s2) == ERROR_SUCCESS && t == REG_SZ)
			r = !lstrcmpiA(ct, pszContentType);
		RegCloseKey(k);
	}
	(void) sz;
	return r;
}

K95API("SHLWAPI", BOOL, PathIsContentTypeW, 8, (LPCWSTR pszPath, LPCWSTR pszContentType))
{
	char *a = k95_w2a(pszPath), *b = k95_w2a(pszContentType);
	BOOL r = a && b ? k95_PathIsContentTypeA(a, b) : FALSE;
	k95_free(a);
	k95_free(b);
	return r;
}

K95API("SHLWAPI", LPCSTR, PathFindSuffixArrayA, 12, (LPCSTR pszPath, const LPCSTR* apszSuffix, int iArraySize))
{
	int n, i;
	if (!pszPath || !apszSuffix || iArraySize <= 0)
		return NULL;
	n = lstrlenA(pszPath);
	for (i = 0 ; i < iArraySize ; i++)
	{
		int l = apszSuffix[i] ? lstrlenA(apszSuffix[i]) : 0;
		if (l && l <= n && !strcmp(pszPath + n - l, apszSuffix[i]))      /* case matters (as Windows 98) */
			return apszSuffix[i];
	}
	return NULL;
}

K95API("SHLWAPI", LPCWSTR, PathFindSuffixArrayW, 12, (LPCWSTR pszPath, const LPCWSTR* apszSuffix, int iArraySize))
{
	int n, i, j;
	if (!pszPath || !apszSuffix || iArraySize <= 0)
		return NULL;
	n = k95_wlen(pszPath);
	for (i = 0 ; i < iArraySize ; i++)
	{
		int l = k95_wlen(apszSuffix[i]);
		if (!l || l > n)
			continue;
		for (j = 0 ; j < l ; j++)
			if (pszPath[n - l + j] != apszSuffix[i][j])
				break;
		if (j == l)
			return apszSuffix[i];
	}
	return NULL;
}

/* "name[1].ext" -> "name.ext" (the browser cache's decoration) */
K95API("SHLWAPI", void, PathUndecorateA, 4, (LPSTR pszPath))
{
	char *ext, *name, *p;
	if (!pszPath)
		return;
	name = pszPath;
	for (p = pszPath ; *p ; p = CharNextA(p))
		if (*p == '\\' || *p == '/' || *p == ':')
			name = p + 1;
	ext = strrchr(name, '.');
	if (!ext)
		ext = name + lstrlenA(name);
	if (ext - name >= 2 && ext[-1] == ']')
	{
		p = ext - 2;
		while (p > name && *p >= '0' && *p <= '9')
			p--;
		if (*p == '[')                    /* "[1]", also "[]" (as Windows 98) */
			memmove(p, ext, lstrlenA(ext) + 1);
	}
}

K95API("SHLWAPI", void, PathUndecorateW, 4, (LPWSTR pszPath))
{
	if (pszPath)
		W_INPLACE(k95_PathUndecorateA, pszPath);
}

/* system folders: Windows marks them read-only (or system) and gives them a desktop.ini */
K95API("SHLWAPI", BOOL, PathIsSystemFolderA, 8, (LPCSTR pszPath, DWORD dwAttrb))
{
	if (pszPath && *pszPath)
		dwAttrb = GetFileAttributesA(pszPath);
	if (dwAttrb == 0xFFFFFFFF || !(dwAttrb & FILE_ATTRIBUTE_DIRECTORY))
		return FALSE;
	return (dwAttrb & (FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_READONLY)) != 0;
}

K95API("SHLWAPI", BOOL, PathIsSystemFolderW, 8, (LPCWSTR pszPath, DWORD dwAttrb))
{
	char* a = k95_w2a(pszPath);
	BOOL r = k95_PathIsSystemFolderA(a, dwAttrb);
	k95_free(a);
	return r;
}

K95API("SHLWAPI", BOOL, PathMakeSystemFolderA, 4, (LPCSTR pszPath))
{
	DWORD a;
	if (!pszPath || (a = GetFileAttributesA(pszPath)) == 0xFFFFFFFF || !(a & FILE_ATTRIBUTE_DIRECTORY))
		return FALSE;
	return SetFileAttributesA(pszPath, (a & ~(FILE_ATTRIBUTE_DIRECTORY)) | FILE_ATTRIBUTE_READONLY);
}

K95API("SHLWAPI", BOOL, PathMakeSystemFolderW, 4, (LPCWSTR pszPath))
{
	char* a = k95_w2a(pszPath);
	BOOL r = a ? k95_PathMakeSystemFolderA(a) : FALSE;
	k95_free(a);
	return r;
}

K95API("SHLWAPI", BOOL, PathUnmakeSystemFolderA, 4, (LPCSTR pszPath))
{
	DWORD a;
	if (!pszPath || (a = GetFileAttributesA(pszPath)) == 0xFFFFFFFF || !(a & FILE_ATTRIBUTE_DIRECTORY))
		return FALSE;
	return SetFileAttributesA(pszPath, a & ~(FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_SYSTEM));
}

K95API("SHLWAPI", BOOL, PathUnmakeSystemFolderW, 4, (LPCWSTR pszPath))
{
	char* a = k95_w2a(pszPath);
	BOOL r = a ? k95_PathUnmakeSystemFolderA(a) : FALSE;
	k95_free(a);
	return r;
}

/******************************** colours ********************************/

#define HLSMAX 240
#define RGBMAX 255

K95API("SHLWAPI", void, ColorRGBToHLS, 16, (COLORREF clrRGB, WORD* pwHue, WORD* pwLuminance, WORD* pwSaturation))
{
	int r = GetRValue(clrRGB), g = GetGValue(clrRGB), b = GetBValue(clrRGB);
	int mx = max(max(r, g), b), mn = min(min(r, g), b);
	int l = ((mx + mn) * HLSMAX + RGBMAX) / (2 * RGBMAX), h = HLSMAX * 2 / 3, s = 0;   /* grey: hue 160, as 98 */
	if (mx != mn)
	{
		int d = mx - mn, rd, gd, bd;
		s = l <= HLSMAX / 2 ? (d * HLSMAX + (mx + mn) / 2) / (mx + mn)
				: (d * HLSMAX + (2 * RGBMAX - mx - mn) / 2) / (2 * RGBMAX - mx - mn);
		rd = ((mx - r) * (HLSMAX / 6) + d / 2) / d;
		gd = ((mx - g) * (HLSMAX / 6) + d / 2) / d;
		bd = ((mx - b) * (HLSMAX / 6) + d / 2) / d;
		if (r == mx)
			h = bd - gd;
		else if (g == mx)
			h = HLSMAX / 3 + rd - bd;
		else
			h = 2 * HLSMAX / 3 + gd - rd;
		if (h < 0)
			h += HLSMAX;
		if (h > HLSMAX)
			h -= HLSMAX;
	}
	if (pwHue) *pwHue = (WORD) h;
	if (pwLuminance) *pwLuminance = (WORD) l;
	if (pwSaturation) *pwSaturation = (WORD) s;
}

static int hue_to_rgb(int n1, int n2, int hue)
{
	if (hue < 0) hue += HLSMAX;
	if (hue > HLSMAX) hue -= HLSMAX;
	if (hue < HLSMAX / 6)
		return n1 + ((n2 - n1) * hue + HLSMAX / 12) / (HLSMAX / 6);
	if (hue < HLSMAX / 2)
		return n2;
	if (hue < HLSMAX * 2 / 3)
		return n1 + ((n2 - n1) * (HLSMAX * 2 / 3 - hue) + HLSMAX / 12) / (HLSMAX / 6);
	return n1;
}

K95API("SHLWAPI", COLORREF, ColorHLSToRGB, 12, (WORD wHue, WORD wLuminance, WORD wSaturation))
{
	int r, g, b, m1, m2;
	if (!wSaturation)
		r = g = b = wLuminance * RGBMAX / HLSMAX;
	else
	{
		m2 = wLuminance <= HLSMAX / 2 ? (wLuminance * (HLSMAX + wSaturation) + HLSMAX / 2) / HLSMAX
				: wLuminance + wSaturation - (wLuminance * wSaturation + HLSMAX / 2) / HLSMAX;
		m1 = 2 * wLuminance - m2;
		r = (hue_to_rgb(m1, m2, wHue + HLSMAX / 3) * RGBMAX + HLSMAX / 2) / HLSMAX;
		g = (hue_to_rgb(m1, m2, wHue) * RGBMAX + HLSMAX / 2) / HLSMAX;
		b = (hue_to_rgb(m1, m2, wHue - HLSMAX / 3) * RGBMAX + HLSMAX / 2) / HLSMAX;
	}
	return RGB(min(r, 255), min(g, 255), min(b, 255));
}

K95API("SHLWAPI", COLORREF, ColorAdjustLuma, 12, (COLORREF clrRGB, int n, BOOL fScale))
{
	WORD h, l, s;
	int nl;
	if (!n)
		return clrRGB;
	k95_ColorRGBToHLS(clrRGB, &h, &l, &s);
	if (fScale)
		nl = n > 0 ? l + MulDiv(HLSMAX - l, n, 1000) : l * (n + 1000) / 1000;   /* truncated, as 98 */
	else
		nl = l + MulDiv(n, HLSMAX, 1000);
	if (nl < 0) nl = 0;
	if (nl > HLSMAX) nl = HLSMAX;
	return k95_ColorHLSToRGB(h, (WORD) nl, s);
}

/******************************** misc ********************************/

K95API("SHLWAPI", int, GetMenuPosFromID, 8, (HMENU hMenu, UINT id))
{
	int i, n = GetMenuItemCount(hMenu);
	for (i = 0 ; i < n ; i++)
		if (GetMenuItemID(hMenu, i) == id)
			return i;
	return -1;
}

K95API("SHLWAPI", HPALETTE, SHCreateShellPalette, 4, (HDC hdc))
{
	HDC dc = hdc ? hdc : GetDC(NULL);
	HPALETTE p = CreateHalftonePalette(dc);
	if (!hdc)
		ReleaseDC(NULL, dc);
	return p;
}

K95API("SHLWAPI", HRESULT, SHGetInverseCMAP, 8, (BYTE* pbMap, ULONG cbMap))
{
	return E_NOTIMPL;   /* the IE colour inversion map is not part of Windows 95 */
}

/* a machine with little memory, by IE 5's measure: under 32 MB (ILMM_IE4 = 0, the only value it knows) */
K95API("SHLWAPI", BOOL, SHIsLowMemoryMachine, 4, (DWORD dwType))
{
	MEMORYSTATUS ms;
	ms.dwLength = sizeof(ms);
	GlobalMemoryStatus(&ms);
	return ms.dwTotalPhys < 32 * 1024 * 1024;
}

K95API("SHLWAPI", HRESULT, SHAutoComplete, 8, (HWND hwndEdit, DWORD dwFlags))
{
	/* IE 5's auto-complete object (BROWSEUI) does not exist on Windows 95: the edit control keeps working as is */
	return IsWindow(hwndEdit) ? S_OK : E_INVALIDARG;
}

K95API("SHLWAPI", HRESULT, _SHGetInstanceExplorer, 4, (IUnknown** ppunk))
{
	typedef HRESULT (WINAPI* SHGIE)(IUnknown**);
	SHGIE f = (SHGIE) k95_shfn("SHELL32.DLL", "SHGetInstanceExplorer");
	if (!ppunk)
		return E_INVALIDARG;
	*ppunk = NULL;
	return f ? f(ppunk) : E_FAIL;
}

K95API("SHLWAPI", BOOL, SHSkipJunction, 8, (IBindCtx* pbc, const CLSID* pclsid))
{
	/* a bind context can ask to skip the junction of one class ("Skip Binding CLSID" object parameter) */
	IUnknown* unk = NULL;
	BOOL r = FALSE;
	static const WCHAR key[] = L"Skip Binding CLSID";
	if (pbc && pclsid && SUCCEEDED(pbc->GetObjectParam((LPOLESTR) key, &unk)) && unk)
	{
		IPersist* pp = NULL;
		CLSID c;
		static const IID iid_persist = { 0x0000010c, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
		if (SUCCEEDED(unk->QueryInterface(iid_persist, (void**) &pp)) && pp)
		{
			if (SUCCEEDED(pp->GetClassID(&c)) && !memcmp(&c, pclsid, sizeof(c)))
				r = TRUE;
			pp->Release();
		}
		unk->Release();
	}
	return r;
}

/* thread reference: an IUnknown the thread keeps alive (SHCreateThread CTF_THREAD_REF) - one TLS slot per process */
static DWORD thread_ref_slot(void)
{
	k95_proc* p = k95_get_proc();
	if (!p)
		return TLS_OUT_OF_INDEXES;
	EnterCriticalSection(&p->cs);
	if (!p->thread_ref_tls)
		p->thread_ref_tls = TlsAlloc() + 1;
	LeaveCriticalSection(&p->cs);
	return p->thread_ref_tls - 1;
}

K95API("SHLWAPI", HRESULT, SHGetThreadRef, 4, (IUnknown** ppunk))
{
	DWORD s = thread_ref_slot();
	IUnknown* u;
	if (!ppunk)
		return E_INVALIDARG;
	*ppunk = NULL;
	if (s == TLS_OUT_OF_INDEXES || !(u = (IUnknown*) TlsGetValue(s)))
		return E_NOINTERFACE;
	u->AddRef();
	*ppunk = u;
	return S_OK;
}

K95API("SHLWAPI", HRESULT, SHSetThreadRef, 4, (IUnknown* punk))
{
	DWORD s = thread_ref_slot();
	if (s == TLS_OUT_OF_INDEXES)
		return E_FAIL;
	TlsSetValue(s, punk);
	return S_OK;
}

#ifndef CTF_INSIST
#define CTF_INSIST 0x00000001
#define CTF_THREAD_REF 0x00000002
#define CTF_PROCESS_REF 0x00000004
#define CTF_COINIT 0x00000008
#endif

typedef struct
{
	LPTHREAD_START_ROUTINE proc, sync;
	void* data;
	DWORD flags;
	IUnknown* thread_ref;
	IUnknown* process_ref;
	HANDLE started;
} shct_args;

static DWORD WINAPI shct_thread(LPVOID p)
{
	shct_args a = *(shct_args*) p;
	typedef HRESULT (WINAPI* COINIT)(LPVOID);
	typedef void (WINAPI* COUNINIT)(void);
	COINIT coinit = NULL;
	DWORD r;
	if (a.flags & CTF_COINIT)
		coinit = (COINIT) k95_shfn("OLE32.DLL", "CoInitialize");
	if (coinit)
		coinit(NULL);
	if (a.thread_ref)
		k95_SHSetThreadRef(a.thread_ref);
	if (a.sync)
		a.sync(a.data);
	SetEvent(((shct_args*) p)->started);           /* the creator returns after the callback ran */
	r = a.proc(a.data);
	if (a.thread_ref)
		a.thread_ref->Release();
	if (a.process_ref)
		a.process_ref->Release();
	if (coinit)
		((COUNINIT) k95_shfn("OLE32.DLL", "CoUninitialize"))();
	return r;
}

K95API("SHLWAPI", BOOL, SHCreateThread, 16, (LPTHREAD_START_ROUTINE pfnThreadProc, void* pData, DWORD dwFlags,
		LPTHREAD_START_ROUTINE pfnCallback))
{
	shct_args a;
	HANDLE t;
	DWORD tid;
	if (!pfnThreadProc)
		return FALSE;
	memset(&a, 0, sizeof(a));
	a.proc = pfnThreadProc;
	a.sync = pfnCallback;
	a.data = pData;
	a.flags = dwFlags;
	if ((dwFlags & CTF_THREAD_REF) && SUCCEEDED(k95_SHGetThreadRef(&a.thread_ref)) == FALSE)
		a.thread_ref = NULL;
	if (dwFlags & CTF_PROCESS_REF)
		k95__SHGetInstanceExplorer(&a.process_ref);
	a.started = CreateEventA(NULL, FALSE, FALSE, NULL);
	t = a.started ? CreateThread(NULL, 0, shct_thread, &a, 0, &tid) : NULL;
	if (t)
	{
		WaitForSingleObject(a.started, INFINITE);
		CloseHandle(t);
		CloseHandle(a.started);
		return TRUE;
	}
	if (a.started)
		CloseHandle(a.started);
	if (a.thread_ref)
		a.thread_ref->Release();
	if (a.process_ref)
		a.process_ref->Release();
	if (dwFlags & CTF_INSIST)
	{
		/* no thread: run it on this one, as documented */
		if (pfnCallback)
			pfnCallback(pData);
		pfnThreadProc(pData);
		return TRUE;
	}
	return FALSE;
}
