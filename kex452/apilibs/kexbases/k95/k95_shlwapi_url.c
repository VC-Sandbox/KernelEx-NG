/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  SHLWAPI 5.0 URL functions and HashData for Windows 95 (see k95_shlwapi.c). The behaviour follows Windows 98
 *  SE's SHLWAPI 5.0, compared case by case in the VM (verify/k98shlw.c). The W functions work on the ANSI form.
 *
 *  HashData: a Pearson hash. The permutation table below is the output of Windows 98's HashData for each one-byte
 *  input (measured with a probe); with it, longer inputs give the same hashes as 98 (checked).
 */

#include "k95.h"
#include "k95shlw.h"
#include <shlwapi.h>
#include <string.h>
#include <stdlib.h>

#define MAXURL (2048 + 32 + 3 + 1 + 16)   /* INTERNET_MAX_URL_LENGTH + 16 */

static const BYTE hash_table[256] =
{
	0x01, 0x0e, 0x6e, 0x19, 0x61, 0xae, 0x84, 0x77, 0x8a, 0xaa, 0x7d, 0x76, 0x1b, 0xe9, 0x8c, 0x33,
	0x57, 0xc5, 0xb1, 0x6b, 0xea, 0xa9, 0x38, 0x44, 0x1e, 0x07, 0xad, 0x49, 0xbc, 0x28, 0x24, 0x41,
	0x31, 0xd5, 0x68, 0xbe, 0x39, 0xd3, 0x94, 0xdf, 0x30, 0x73, 0x0f, 0x02, 0x43, 0xba, 0xd2, 0x1c,
	0x0c, 0xb5, 0x67, 0x46, 0x16, 0x3a, 0x4b, 0x4e, 0xb7, 0xa7, 0xee, 0x9d, 0x7c, 0x93, 0xac, 0x90,
	0xb0, 0xa1, 0x8d, 0x56, 0x3c, 0x42, 0x80, 0x53, 0x9c, 0xf1, 0x4f, 0x2e, 0xa8, 0xc6, 0x29, 0xfe,
	0xb2, 0x55, 0xfd, 0xed, 0xfa, 0x9a, 0x85, 0x58, 0x23, 0xce, 0x5f, 0x74, 0xfc, 0xc0, 0x36, 0xdd,
	0x66, 0xda, 0xff, 0xf0, 0x52, 0x6a, 0x9e, 0xc9, 0x3d, 0x03, 0x59, 0x09, 0x2a, 0x9b, 0x9f, 0x5d,
	0xa6, 0x50, 0x32, 0x22, 0xaf, 0xc3, 0x64, 0x63, 0x1a, 0x96, 0x10, 0x91, 0x04, 0x21, 0x08, 0xbd,
	0x79, 0x40, 0x4d, 0x48, 0xd0, 0xf5, 0x82, 0x7a, 0x8f, 0x37, 0x69, 0x86, 0x1d, 0xa4, 0xb9, 0xc2,
	0xc1, 0xef, 0x65, 0xf2, 0x05, 0xab, 0x7e, 0x0b, 0x4a, 0x3b, 0x89, 0xe4, 0x6c, 0xbf, 0xe8, 0x8b,
	0x06, 0x18, 0x51, 0x14, 0x7f, 0x11, 0x5b, 0x5c, 0xfb, 0x97, 0xe1, 0xcf, 0x15, 0x62, 0x71, 0x70,
	0x54, 0xe2, 0x12, 0xd6, 0xc7, 0xbb, 0x0d, 0x20, 0x5e, 0xdc, 0xe0, 0xd4, 0xf7, 0xcc, 0xc4, 0x2b,
	0xf9, 0xec, 0x2d, 0xf4, 0x6f, 0xb6, 0x99, 0x88, 0x81, 0x5a, 0xd9, 0xca, 0x13, 0xa5, 0xe7, 0x47,
	0xe6, 0x8e, 0x60, 0xe3, 0x3e, 0xb3, 0xf6, 0x72, 0xa2, 0x35, 0xa0, 0xd7, 0xcd, 0xb4, 0x2f, 0x6d,
	0x2c, 0x26, 0x1f, 0x95, 0x87, 0x00, 0xd8, 0x34, 0x3f, 0x17, 0x25, 0x45, 0x27, 0x75, 0x92, 0xb8,
	0xa3, 0xc8, 0xde, 0xeb, 0xf8, 0xf3, 0xdb, 0x0a, 0x98, 0x83, 0x7b, 0xe5, 0xcb, 0x4c, 0x78, 0xd1,
};

K95API("SHLWAPI", HRESULT, HashData, 16, (const BYTE* lpSrc, DWORD nSrcLen, BYTE* lpDest, DWORD nDestLen))
{
	int s, d;
	if (!lpSrc || !lpDest)
		return E_INVALIDARG;
	for (d = (int) nDestLen - 1 ; d >= 0 ; d--)
		lpDest[d] = (BYTE) d;
	for (s = (int) nSrcLen - 1 ; s >= 0 ; s--)
		for (d = (int) nDestLen - 1 ; d >= 0 ; d--)
			lpDest[d] = hash_table[lpSrc[s] ^ lpDest[d]];
	return S_OK;
}

/******************************** parsing ********************************/

/* length of "scheme" before ':' (2+ characters, so "C:" is a drive), 0 if none */
static int scheme_len(const char* u)
{
	int i;
	if (!u || !((u[0] | 0x20) >= 'a' && (u[0] | 0x20) <= 'z'))
		return 0;
	for (i = 1 ; u[i] && u[i] != ':' ; i++)
		if (!(((u[i] | 0x20) >= 'a' && (u[i] | 0x20) <= 'z') || (u[i] >= '0' && u[i] <= '9') ||
				u[i] == '+' || u[i] == '-' || u[i] == '.'))
			return 0;
	return u[i] == ':' && i > 1 ? i : 0;
}

static BOOL scheme_is(const char* u, const char* s)
{
	int n = scheme_len(u), l = lstrlenA(s);
	return n == l && !k95_strnicmp(u, s, n);
}

static BOOL scheme_in(const char* u, const char* const* list)
{
	for ( ; *list ; list++)
		if (scheme_is(u, *list))
			return TRUE;
	return FALSE;
}

/* the scheme classes Windows 98's SHLWAPI 5.0 shows (measured with verify/k98shlw.c) */
static const char* const opaque_schemes[] = { "mailto", "javascript", "vbscript", "about", NULL };
static const char* const nohistory_schemes[] = { "javascript", "vbscript", "about", "res", NULL };
static const char* const known_schemes[] = { "http", "https", "ftp", "file", "gopher", "news", "nntp", "telnet", "wais",
		"res", "snews", "shell", "local", "mk", NULL };
static const char* const internet_schemes[] = { "http", "https", "ftp", "gopher", "telnet", "wais", NULL };

static BOOL is_opaque(const char* u)
{
	int n = scheme_len(u);
	if (!n)
		return FALSE;
	if (scheme_in(u, opaque_schemes))
		return TRUE;
	return !scheme_in(u, known_schemes) && u[n + 1] != '/' && u[n + 1] != '\\';
}

static HRESULT put_out(const char* s, LPSTR out, LPDWORD pcch)
{
	DWORD n = lstrlenA(s);
	if (!pcch)
		return E_INVALIDARG;
	if (!out || *pcch <= n)
	{
		*pcch = n + 1;
		return E_POINTER;
	}
	memcpy(out, s, n + 1);
	*pcch = n;
	return S_OK;
}

static int hexval(char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	c |= 0x20;
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	return -1;
}

static BOOL is_unsafe(BYTE c)
{
	return c <= ' ' || c >= 0x7f || strchr("\"<>{}|\\^[]`", c) != NULL;
}

static void lower_n(char* p, int n)
{
	for ( ; n > 0 && *p ; n--, p++)
		if (*p >= 'A' && *p <= 'Z')
			*p += 32;
}

/* escape [from, to) of src into dst with a character test */
static int esc_range(const char* src, int from, int to, char* dst, int o, int size, BOOL (*test)(BYTE, DWORD), DWORD arg)
{
	int i;
	for (i = from ; i < to && o < size - 4 ; i++)
	{
		BYTE c = (BYTE) src[i];
		if (test(c, arg))
			o += wsprintfA(dst + o, "%%%02X", c);
		else
			dst[o++] = (char) c;
	}
	dst[o] = 0;
	return o;
}

static BOOL t_space(BYTE c, DWORD) { return c == ' '; }
static BOOL t_unsafe(BYTE c, DWORD pct) { return is_unsafe(c) || (pct && c == '%'); }
static BOOL t_opaque(BYTE c, DWORD) { return is_unsafe(c) || c == '?' || c == '#'; }
static BOOL t_segment(BYTE c, DWORD) { return is_unsafe(c) || c == '/' || c == '?' || c == '#' || c == '&'; }
static BOOL t_filepath(BYTE c, DWORD) { return c == ' ' || c == '#' || c == '%'; }

/******************************** unescape ********************************/

static void unescape_into(const char* src, char* dst, DWORD flags)
{
	BOOL extra = FALSE;
	while (*src)
	{
		if ((*src == '?' || *src == '#') && (flags & URL_DONT_UNESCAPE_EXTRA_INFO))
			extra = TRUE;
		if (!extra && *src == '%' && hexval(src[1]) >= 0 && hexval(src[2]) >= 0)
		{
			*dst++ = (char) (hexval(src[1]) * 16 + hexval(src[2]));
			src += 3;
		}
		else
			*dst++ = *src++;
	}
	*dst = 0;
}

K95API("SHLWAPI", HRESULT, UrlUnescapeA, 16, (LPSTR pszURL, LPSTR pszUnescaped, LPDWORD pcchUnescaped, DWORD dwFlags))
{
	char* buf;
	HRESULT hr;
	if (!pszURL)
		return E_INVALIDARG;
	if (dwFlags & URL_UNESCAPE_INPLACE)
	{
		unescape_into(pszURL, pszURL, dwFlags);
		return S_OK;
	}
	if (!pcchUnescaped)
		return E_INVALIDARG;
	buf = (char*) HeapAlloc(GetProcessHeap(), 0, lstrlenA(pszURL) + 1);
	if (!buf)
		return E_OUTOFMEMORY;
	unescape_into(pszURL, buf, dwFlags);
	hr = put_out(buf, pszUnescaped, pcchUnescaped);
	HeapFree(GetProcessHeap(), 0, buf);
	return hr;
}

/******************************** normalizing ********************************/

/* where the path starts: after "scheme://authority" - for file URLs after "file://" + "/" (+ "X:" with a drive) */
static int path_start(const char* u)
{
	int n = scheme_len(u);
	if (!n)
		return 0;
	n++;
	if ((u[n] == '/' || u[n] == '\\') && (u[n + 1] == '/' || u[n + 1] == '\\'))
	{
		n += 2;
		if (scheme_is(u, "file"))
		{
			if (u[n] == '/' || u[n] == '\\')
				n++;
			if (u[n] && (u[n + 1] == ':' || u[n + 1] == '|'))
				return n + 2;          /* the drive is the root */
			if (u[n - 1] == '/' || u[n - 1] == '\\')
				return n - 1;
		}
		while (u[n] && u[n] != '/' && u[n] != '\\' && u[n] != '?' && u[n] != '#')
			n++;
	}
	return n;
}

/* remove "." and ".." segments of the path; ".." at the very start of the path is kept (as Windows 98 does) */
static void simplify_ex(char* u, BOOL keep_leading);

static void simplify(char* u)
{
	simplify_ex(u, TRUE);
}

/* keep_leading FALSE: ".." above the root is dropped (UrlCombine resolves it that way on Windows 98) */
static void simplify_ex(char* u, BOOL keep_leading)
{
	int ps = path_start(u), i, o, lead;
	char tail[MAXURL];
	char* q = u + ps + k95_strcspn(u + ps, "?#");
	lstrcpynA(tail, q, sizeof(tail));
	*q = 0;
	if (u[ps] == '/')
		ps++;
	lead = ps;
	for (i = ps, o = ps ; u[i] ; )
	{
		BOOL seg_start = (o == ps) || u[o - 1] == '/';
		if (seg_start && u[i] == '.' && (u[i + 1] == '/' || !u[i + 1]))
		{
			i += u[i + 1] ? 2 : 1;
			continue;
		}
		if (seg_start && u[i] == '.' && u[i + 1] == '.' && (u[i + 2] == '/' || !u[i + 2]))
		{
			if (keep_leading && o == lead && i == lead)
			{
				/* leading "..": kept */
				u[o++] = '.';
				u[o++] = '.';
				if (u[i + 2])
					u[o++] = '/';
				i += u[i + 2] ? 3 : 2;
				lead = o;
				continue;
			}
			if (o > lead)
			{
				o--;
				while (o > lead && u[o - 1] != '/')
					o--;
			}
			i += u[i + 2] ? 3 : 2;
			continue;
		}
		u[o++] = u[i++];
	}
	u[o] = 0;
	lstrcatA(u, tail);
}

/* "path#frag?query" -> "path?query#frag": Windows 98 rebuilds the URL with the query first */
static void query_first(char* u)
{
	char* h = strchr(u, '#');
	char* q = h ? strchr(h, '?') : NULL;
	char frag[MAXURL];
	if (!q)
		return;
	lstrcpynA(frag, h, q - h + 1);
	memmove(h, q, lstrlenA(q) + 1);
	lstrcatA(u, frag);
}

/* a file URL as Windows 98 writes it: "file:///X:/path" for drives, "file://server/share/path" for UNC */
static void file_forward(char* t)
{
	char tmp[MAXURL];
	char* p = t + 5;
	int i;
	while (*p == '/' || *p == '\\')
		p++;
	if (p[0] && (p[1] == ':' || p[1] == '|'))
		lstrcpyA(tmp, "file:///");
	else
		lstrcpyA(tmp, "file://");
	lstrcatA(tmp, p);
	for (i = 5 ; tmp[i] ; i++)
		if (tmp[i] == '\\')
			tmp[i] = '/';
	lstrcpyA(t, tmp);
}

/* the path URL form: "file://X:\path" or "file://\\server\share\path", unescaped */
static void file_pathurl(char* t)
{
	char tmp[MAXURL];
	char* p = t + 5;
	int i;
	while (*p == '/' || *p == '\\')
		p++;
	if (p[0] && (p[1] == ':' || p[1] == '|'))
		lstrcpyA(tmp, "file://");
	else
		lstrcpyA(tmp, "file://\\\\");
	lstrcatA(tmp, p);
	for (i = 7 ; tmp[i] ; i++)
		if (tmp[i] == '/')
			tmp[i] = '\\';
	unescape_into(tmp, t, 0);
}

static void canonicalize_into(const char* src, char* out, DWORD flags)
{
	char* t = (char*) HeapAlloc(GetProcessHeap(), 0, MAXURL * 3);
	int s = 0, e, i, n, ps;
	if (!t)
	{
		out[0] = 0;
		return;
	}
	while (src[s] && (BYTE) src[s] <= ' ')
		s++;
	e = lstrlenA(src);
	while (e > s && (BYTE) src[e - 1] <= ' ')
		e--;
	lstrcpynA(t, src + s, min(e - s + 1, MAXURL));
	n = scheme_len(t);
	lower_n(t, n);
	if (is_opaque(t))
	{
		if (flags & URL_UNESCAPE)
			unescape_into(t, t, flags);
		if (flags & URL_ESCAPE_UNSAFE)
		{
			lstrcpynA(out, t, n + 2);
			esc_range(t, n + 1, lstrlenA(t), out, n + 1, MAXURL * 3, t_opaque, 0);
		}
		else
			lstrcpyA(out, t);
		k95_free(t);
		return;
	}
	if (scheme_is(t, "file"))
	{
		if (flags & URL_FILE_USE_PATHURL)
		{
			file_pathurl(t);
			lstrcpyA(out, t);
			k95_free(t);
			return;
		}
		file_forward(t);
		if (!(flags & URL_DONT_SIMPLIFY))
			simplify(t);
		if (flags & URL_UNESCAPE)
		{
			unescape_into(t, t, flags);
			if (!(flags & URL_ESCAPE_UNSAFE))
			{
				lstrcpyA(out, t);
				k95_free(t);
				return;
			}
		}
		esc_range(t, 0, lstrlenA(t), out, 0, MAXURL * 3, t_space, 0);
		k95_free(t);
		return;
	}
	/* hierarchical: forward slashes, lower-case scheme and host, dots resolved */
	ps = path_start(t);
	if (n && scheme_in(t, internet_schemes))
		lower_n(t + n + 1, ps - n - 1);
	for (i = 0 ; t[i] && t[i] != '?' && t[i] != '#' ; i++)
		if (t[i] == '\\')
			t[i] = '/';
	if (!(flags & URL_DONT_SIMPLIFY))
		simplify(t);
	if (flags & URL_UNESCAPE)
	{
		/* an incomplete "%X" at the very end is dropped (as Windows 98) */
		int l = lstrlenA(t);
		if (l >= 2 && t[l - 2] == '%' && hexval(t[l - 1]) >= 0)
			t[l - 2] = 0;
		unescape_into(t, t, flags);
		if (flags & URL_ESCAPE_UNSAFE)
			query_first(t);
	}
	if (flags & URL_ESCAPE_SPACES_ONLY)
		esc_range(t, 0, lstrlenA(t), out, 0, MAXURL * 3, t_space, 0);
	else if (flags & URL_ESCAPE_UNSAFE)
	{
		/* the path only; query and fragment stay as they are */
		int pe = k95_strcspn(t, "?#");
		int o = esc_range(t, 0, pe, out, 0, MAXURL * 3, t_unsafe, 0);
		lstrcpyA(out + o, t + pe);
	}
	else
		lstrcpyA(out, t);
	k95_free(t);
}

K95API("SHLWAPI", HRESULT, UrlCanonicalizeA, 16, (LPCSTR pszUrl, LPSTR pszCanonicalized, LPDWORD pcchCanonicalized,
		DWORD dwFlags))
{
	char* buf;
	HRESULT hr;
	if (!pszUrl || !pcchCanonicalized)
		return E_INVALIDARG;
	if (!*pszUrl && (dwFlags & URL_ESCAPE_SPACES_ONLY))
	{
		*pcchCanonicalized = 0;        /* as Windows 98 */
		return S_FALSE;
	}
	buf = (char*) HeapAlloc(GetProcessHeap(), 0, MAXURL * 3);
	if (!buf)
		return E_OUTOFMEMORY;
	canonicalize_into(pszUrl, buf, dwFlags);
	hr = put_out(buf, pszCanonicalized, pcchCanonicalized);
	HeapFree(GetProcessHeap(), 0, buf);
	return hr;
}

/******************************** escape ********************************/

K95API("SHLWAPI", HRESULT, UrlEscapeA, 16, (LPCSTR pszURL, LPSTR pszEscaped, LPDWORD pcchEscaped, DWORD dwFlags))
{
	char *t, *buf;
	HRESULT hr;
	int n, l;
	if (!pszURL || !pcchEscaped)
		return E_INVALIDARG;
	if (!*pszURL && (dwFlags & URL_ESCAPE_SPACES_ONLY))
	{
		*pcchEscaped = 0;              /* as Windows 98 */
		return S_FALSE;
	}
	t = (char*) HeapAlloc(GetProcessHeap(), 0, MAXURL * 3);
	buf = (char*) HeapAlloc(GetProcessHeap(), 0, MAXURL * 3);
	if (!t || !buf)
	{
		k95_free(t);
		k95_free(buf);
		return E_OUTOFMEMORY;
	}
	lstrcpynA(t, pszURL, MAXURL);
	l = lstrlenA(t);
	n = scheme_len(t);
	if (dwFlags & URL_ESCAPE_SEGMENT_ONLY)
		esc_range(t, 0, l, buf, 0, MAXURL * 3, t_segment, 0);
	else if (dwFlags & URL_ESCAPE_SPACES_ONLY)
		esc_range(t, 0, l, buf, 0, MAXURL * 3, t_space, 0);
	else if (is_opaque(t))
	{
		lower_n(t, n);
		lstrcpynA(buf, t, n + 2);
		esc_range(t, n + 1, l, buf, n + 1, MAXURL * 3, t_opaque, 0);
	}
	else
	{
		int pe, o;
		lower_n(t, n);
		if (scheme_is(t, "file"))
			file_forward(t);
		else
			for (o = 0 ; t[o] && t[o] != '?' && t[o] != '#' ; o++)
				if (t[o] == '\\')
					t[o] = '/';
		query_first(t);
		pe = k95_strcspn(t, "?#");
		o = esc_range(t, 0, pe, buf, 0, MAXURL * 3, t_unsafe, dwFlags & URL_ESCAPE_PERCENT);
		lstrcpyA(buf + o, t + pe);
	}
	hr = put_out(buf, pszEscaped, pcchEscaped);
	k95_free(t);
	k95_free(buf);
	return hr;
}

/******************************** combine ********************************/

K95API("SHLWAPI", HRESULT, UrlCombineA, 20, (LPCSTR pszBase, LPCSTR pszRelative, LPSTR pszCombined, LPDWORD pcchCombined,
		DWORD dwFlags))
{
	char* r = (char*) HeapAlloc(GetProcessHeap(), 0, MAXURL * 2);
	char* out = (char*) HeapAlloc(GetProcessHeap(), 0, MAXURL * 3);
	int bs, rs;
	HRESULT hr;
	if (!r || !out || !pszBase || !pszRelative || !pcchCombined)
	{
		k95_free(r);
		k95_free(out);
		return E_INVALIDARG;
	}
	bs = scheme_len(pszBase);
	rs = scheme_len(pszRelative);
	if (rs && (!bs || rs != bs || k95_strnicmp(pszBase, pszRelative, bs) || is_opaque(pszBase) ||
			pszRelative[rs + 1] == '/'))
		lstrcpynA(r, pszRelative, MAXURL);                       /* absolute */
	else
	{
		const char* rel = rs ? pszRelative + rs + 1 : pszRelative; /* "http:x" relative to an http base */
		int ps = path_start(pszBase);
		BOOL nopath = !pszBase[ps] || pszBase[ps] == '?' || pszBase[ps] == '#';
		if (is_opaque(pszBase))
			lstrcpynA(r, rel, MAXURL);
		else if ((rel[0] == '/' || rel[0] == '\\') && (rel[1] == '/' || rel[1] == '\\'))
		{
			lstrcpynA(r, pszBase, bs + 2);                       /* "scheme:" + "//host/..." */
			lstrcatA(r, rel);
		}
		else if (rel[0] == '/' || rel[0] == '\\')
		{
			lstrcpynA(r, pszBase, ps + 1);
			lstrcatA(r, rel);
		}
		else if (rel[0] == '#' || rel[0] == '?' || !rel[0])
		{
			const char* q = strchr(pszBase + ps, '?');
			int end = ps + k95_strcspn(pszBase + ps, rel[0] == '#' ? "#" : "?#");
			if (!rel[0])
			{
				/* nothing: the base's folder */
				end = ps + k95_strcspn(pszBase + ps, "?#");
				while (end > ps && pszBase[end - 1] != '/' && pszBase[end - 1] != '\\')
					end--;
			}
			lstrcpynA(r, pszBase, end + 1);
			if (nopath)
				lstrcatA(r, "/");                                /* "http://host" -> "http://host/" */
			/* a fragment after a base query loses its '#' (as Windows 98) */
			lstrcatA(r, rel[0] == '#' && q && (!strchr(pszBase + ps, '#') || q < strchr(pszBase + ps, '#')) ? rel + 1 : rel);
		}
		else
		{
			int end = ps + k95_strcspn(pszBase + ps, "?#"), cut = end;
			while (cut > ps && pszBase[cut - 1] != '/' && pszBase[cut - 1] != '\\')
				cut--;
			lstrcpynA(r, pszBase, cut + 1);
			if (nopath && !rs)
				lstrcatA(r, "/");                                /* "http://host" + "x" -> "http://host/x" */
			lstrcatA(r, rel);
		}
	}
	if (!(dwFlags & URL_DONT_SIMPLIFY) && !is_opaque(r))
		simplify_ex(r, FALSE);
	canonicalize_into(r, out, dwFlags);
	hr = put_out(out, pszCombined, pcchCombined);
	k95_free(r);
	k95_free(out);
	return hr;
}

/******************************** queries ********************************/

K95API("SHLWAPI", int, UrlCompareA, 12, (LPCSTR psz1, LPCSTR psz2, BOOL fIgnoreSlash))
{
	int l1, l2, n, r;
	if (!fIgnoreSlash)
		return lstrcmpA(psz1, psz2);
	l1 = lstrlenA(psz1);
	l2 = lstrlenA(psz2);
	if (l1 && psz1[l1 - 1] == '/') l1--;
	if (l2 && psz2[l2 - 1] == '/') l2--;
	n = min(l1, l2);
	r = strncmp(psz1, psz2, n);
	if (r)
		return r;
	return l1 - l2;
}

K95API("SHLWAPI", LPCSTR, UrlGetLocationA, 4, (LPCSTR pszURL))
{
	if (!pszURL || !scheme_len(pszURL) || is_opaque(pszURL) || scheme_is(pszURL, "file"))
		return NULL;
	return strchr(pszURL, '#');
}

K95API("SHLWAPI", BOOL, UrlIsA, 8, (LPCSTR pszUrl, URLIS UrlIs))
{
	int n;
	if (!pszUrl)
		return FALSE;
	n = scheme_len(pszUrl);
	switch (UrlIs)
	{
	case URLIS_URL:
		return n > 0;
	case URLIS_OPAQUE:
		return is_opaque(pszUrl);
	case URLIS_NOHISTORY:
		return scheme_in(pszUrl, nohistory_schemes) ? 4 : 0;     /* the flag value Windows 98 returns */
	case URLIS_FILEURL:
		return scheme_is(pszUrl, "file");
	case URLIS_APPLIABLE:
		return FALSE;                                             /* as measured on 98 */
	case URLIS_DIRECTORY:
		n = lstrlenA(pszUrl);
		return n && (pszUrl[n - 1] == '/' || pszUrl[n - 1] == '\\');
	case URLIS_HASQUERY:
		return !is_opaque(pszUrl) && strchr(pszUrl, '?') != NULL;
	}
	return FALSE;
}

K95API("SHLWAPI", BOOL, UrlIsNoHistoryA, 4, (LPCSTR pszURL))
{
	return k95_UrlIsA(pszURL, URLIS_NOHISTORY);
}

K95API("SHLWAPI", BOOL, UrlIsOpaqueA, 4, (LPCSTR pszURL))
{
	return k95_UrlIsA(pszURL, URLIS_OPAQUE);
}

K95API("SHLWAPI", HRESULT, UrlHashA, 12, (LPCSTR pszURL, LPBYTE pbHash, DWORD cbHash))
{
	if (!pszURL || !pbHash || IsBadWritePtr(pbHash, cbHash))
		return E_INVALIDARG;
	return k95_HashData((const BYTE*) pszURL, lstrlenA(pszURL), pbHash, cbHash);
}

K95API("SHLWAPI", HRESULT, UrlGetPartA, 20, (LPCSTR pszIn, LPSTR pszOut, LPDWORD pcchOut, DWORD dwPart, DWORD dwFlags))
{
	char part[MAXURL];
	int n, i;
	const char *a, *end, *at, *colon, *host, *hostend;
	if (!pszIn || !pcchOut)
		return E_INVALIDARG;
	n = scheme_len(pszIn);
	if (!n)
		return E_FAIL;
	part[0] = 0;
	if (dwPart == URL_PART_SCHEME)
	{
		lstrcpynA(part, pszIn, n + 1);
		lower_n(part, n);
		return put_out(part, pszOut, pcchOut);
	}
	if (scheme_is(pszIn, "file"))
	{
		/* only a server name: "file://server/..."; KEEPSCHEME gives it without the scheme (as 98) */
		a = pszIn + n + 1;
		if (dwPart != URL_PART_HOSTNAME || a[0] != '/' || a[1] != '/')
			return E_FAIL;
		a += 2;
		if (*a == '/' || *a == '\\' || !*a || a[1] == ':' || a[1] == '|')
			return E_FAIL;
		lstrcpynA(part, a, k95_strcspn(a, "/\\") + 1);
		return put_out(part, pszOut, pcchOut);
	}
	if (!scheme_in(pszIn, internet_schemes) || is_opaque(pszIn))
		return E_FAIL;
	if (dwPart == URL_PART_QUERY)
	{
		const char* q = strchr(pszIn, '?');
		if (!q)
			return E_FAIL;
		lstrcpynA(part, q + 1, sizeof(part));
		*(part + k95_strcspn(part, "#")) = 0;
		return put_out(part, pszOut, pcchOut);
	}
	/* authority: //[user[:password]@]host[:port] */
	a = pszIn + n + 1;
	if (a[0] != '/' || a[1] != '/')
		return E_FAIL;
	a += 2;
	end = a + k95_strcspn(a, "/\\?#");
	at = NULL;
	for (i = 0 ; a + i < end ; i++)
		if (a[i] == '@')
			at = a + i;
	host = at ? at + 1 : a;
	hostend = host;
	while (hostend < end && *hostend != ':')
		hostend++;
	switch (dwPart)
	{
	case URL_PART_HOSTNAME:
		lstrcpynA(part, host, hostend - host + 1);
		break;
	case URL_PART_PORT:
		if (hostend >= end)
			return E_INVALIDARG;            /* no such part: as Windows 98 */
		lstrcpynA(part, hostend + 1, end - hostend);
		break;
	case URL_PART_USERNAME:
	case URL_PART_PASSWORD:
		if (!at)
			return E_INVALIDARG;
		colon = a;
		while (colon < at && *colon != ':')
			colon++;
		if (dwPart == URL_PART_USERNAME)
			lstrcpynA(part, a, colon - a + 1);
		else if (colon < at)
			lstrcpynA(part, colon + 1, at - colon);
		else
			return E_INVALIDARG;
		break;
	default:
		return E_INVALIDARG;
	}
	if (dwFlags & URL_PARTFLAG_KEEPSCHEME)
	{
		char tmp[MAXURL];
		lstrcpynA(tmp, pszIn, n + 2);
		lower_n(tmp, n);
		lstrcatA(tmp, part);
		return put_out(tmp, pszOut, pcchOut);
	}
	return put_out(part, pszOut, pcchOut);
}

/******************************** file paths ********************************/

K95API("SHLWAPI", HRESULT, UrlCreateFromPathA, 16, (LPCSTR pszPath, LPSTR pszUrl, LPDWORD pcchUrl, DWORD dwReserved))
{
	char buf[MAXURL * 3], tmp[MAXURL];
	const char* p = pszPath;
	int i;
	if (!pszPath || !pcchUrl)
		return E_INVALIDARG;
	if (scheme_len(pszPath))
	{
		HRESULT hr = put_out(pszPath, pszUrl, pcchUrl);
		return hr == S_OK ? S_FALSE : hr;                       /* already a URL */
	}
	if (p[0] == '\\' && p[1] == '\\')
	{
		lstrcpyA(tmp, "file:");                                  /* file://server/share */
	}
	else if (p[0] && p[1] == ':')
		lstrcpyA(tmp, "file:///");
	else
		lstrcpyA(tmp, "file:");                                  /* relative: "file:dir/x" (as 98) */
	i = lstrlenA(tmp);
	for ( ; *p && i < MAXURL - 1 ; p++)
		tmp[i++] = *p == '\\' ? '/' : *p;
	tmp[i] = 0;
	esc_range(tmp, 0, lstrlenA(tmp), buf, 0, sizeof(buf), t_filepath, 0);
	return put_out(buf, pszUrl, pcchUrl);
}

K95API("SHLWAPI", HRESULT, PathCreateFromUrlA, 16, (LPCSTR pszUrl, LPSTR pszPath, LPDWORD pcchPath, DWORD dwReserved))
{
	char buf[MAXURL];
	const char* p;
	int i;
	if (!pszUrl || !pcchPath)
		return E_INVALIDARG;
	if (!scheme_is(pszUrl, "file"))
		return E_INVALIDARG;
	p = pszUrl + 5;
	if (p[0] == '/' && p[1] == '/')
	{
		p += 2;
		if (p[0] == '/')
			p++;                                       /* file:///C:/x */
		else if (!(((p[0] | 0x20) >= 'a' && (p[0] | 0x20) <= 'z') && (p[1] == ':' || p[1] == '|')))
		{
			lstrcpyA(buf, "\\\\");                     /* file://server/share */
			lstrcpynA(buf + 2, p, sizeof(buf) - 2);
			goto convert;
		}
	}
	lstrcpynA(buf, p, sizeof(buf));
convert:
	unescape_into(buf, buf, 0);
	for (i = 0 ; buf[i] ; i++)
	{
		if (buf[i] == '/')
			buf[i] = '\\';
		if (i == 1 && buf[i] == '|')
			buf[i] = ':';
	}
	return put_out(buf, pszPath, pcchPath);
}

K95API("SHLWAPI", HRESULT, UrlApplySchemeA, 16, (LPCSTR pszIn, LPSTR pszOut, LPDWORD pcchOut, DWORD dwFlags))
{
	char buf[MAXURL + 64];
	if (!pszIn || !pcchOut)
		return E_INVALIDARG;
	if (scheme_len(pszIn) && !(dwFlags & URL_APPLY_FORCEAPPLY))
		return S_FALSE;
	if ((dwFlags & URL_APPLY_GUESSFILE) && ((pszIn[0] && pszIn[1] == ':') || (pszIn[0] == '\\' && pszIn[1] == '\\')))
	{
		DWORD n = sizeof(buf);
		if (SUCCEEDED(k95_UrlCreateFromPathA(pszIn, buf, &n, 0)))
			return put_out(buf, pszOut, pcchOut);
	}
	if (dwFlags & URL_APPLY_GUESSSCHEME)
	{
		const char* pre = !k95_strnicmp(pszIn, "www.", 4) ? "http://" : !k95_strnicmp(pszIn, "ftp.", 4) ? "ftp://" :
				!k95_strnicmp(pszIn, "gopher.", 7) ? "gopher://" : NULL;
		if (pre)
		{
			lstrcpyA(buf, pre);
			lstrcpynA(buf + lstrlenA(pre), pszIn, MAXURL);
			return put_out(buf, pszOut, pcchOut);
		}
	}
	if (dwFlags & URL_APPLY_DEFAULT)
	{
		HKEY k;
		DWORD sz = 64, type;
		lstrcpyA(buf, "http://");
		if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\URL\\DefaultPrefix", 0,
				KEY_READ, &k) == ERROR_SUCCESS)
		{
			if (RegQueryValueExA(k, NULL, NULL, &type, (BYTE*) buf, &sz) != ERROR_SUCCESS || type != REG_SZ)
				lstrcpyA(buf, "http://");
			RegCloseKey(k);
		}
		lstrcpynA(buf + lstrlenA(buf), pszIn, MAXURL);
		return put_out(buf, pszOut, pcchOut);
	}
	return S_FALSE;
}

/******************************** W forms ********************************/

/* call an A function that writes (out, pcch) with W input and output */
typedef HRESULT (WINAPI* URL_IO)(LPCSTR, LPSTR, LPDWORD, DWORD);

static HRESULT w_io(URL_IO fa, LPCWSTR in, LPWSTR out, LPDWORD pcch, DWORD flags)
{
	char* a = k95_w2a(in);
	char* b = (char*) HeapAlloc(GetProcessHeap(), 0, MAXURL * 3);
	DWORD n = MAXURL * 3, need;
	HRESULT hr;
	if (!pcch || !in)
	{
		k95_free(a);
		k95_free(b);
		return E_INVALIDARG;
	}
	if (!a || !b)
	{
		k95_free(a);
		k95_free(b);
		return E_OUTOFMEMORY;
	}
	hr = fa(a, b, &n, flags);
	if (SUCCEEDED(hr))
	{
		need = MultiByteToWideChar(CP_ACP, 0, b, -1, NULL, 0);
		if (!out || *pcch < need)
		{
			*pcch = need;
			hr = E_POINTER;
		}
		else
			*pcch = k95_a2w(b, out, *pcch);
	}
	k95_free(a);
	k95_free(b);
	return hr;
}

static HRESULT WINAPI unescape_c(LPCSTR i, LPSTR o, LPDWORD n, DWORD f) { return k95_UrlUnescapeA((LPSTR) i, o, n, f); }

K95API("SHLWAPI", HRESULT, UrlEscapeW, 16, (LPCWSTR pszURL, LPWSTR pszEscaped, LPDWORD pcchEscaped, DWORD dwFlags))
{
	return w_io(k95_UrlEscapeA, pszURL, pszEscaped, pcchEscaped, dwFlags);
}

K95API("SHLWAPI", HRESULT, UrlUnescapeW, 16, (LPWSTR pszURL, LPWSTR pszUnescaped, LPDWORD pcchUnescaped, DWORD dwFlags))
{
	if (!pszURL)
		return E_INVALIDARG;
	if (dwFlags & URL_UNESCAPE_INPLACE)
	{
		/* in place on the wide string: %XX of ASCII values */
		LPWSTR s = pszURL, d = pszURL;
		BOOL extra = FALSE;
		while (*s)
		{
			if ((*s == '?' || *s == '#') && (dwFlags & URL_DONT_UNESCAPE_EXTRA_INFO))
				extra = TRUE;
			if (!extra && *s == '%' && s[1] < 128 && s[2] < 128 && hexval((char) s[1]) >= 0 && hexval((char) s[2]) >= 0)
			{
				char c = (char) (hexval((char) s[1]) * 16 + hexval((char) s[2]));
				MultiByteToWideChar(CP_ACP, 0, &c, 1, d++, 1);
				s += 3;
			}
			else
				*d++ = *s++;
		}
		*d = 0;
		return S_OK;
	}
	return w_io(unescape_c, pszURL, pszUnescaped, pcchUnescaped, dwFlags);
}

K95API("SHLWAPI", HRESULT, UrlCanonicalizeW, 16, (LPCWSTR pszUrl, LPWSTR pszCanonicalized, LPDWORD pcchCanonicalized,
		DWORD dwFlags))
{
	return w_io(k95_UrlCanonicalizeA, pszUrl, pszCanonicalized, pcchCanonicalized, dwFlags);
}

K95API("SHLWAPI", HRESULT, UrlCreateFromPathW, 16, (LPCWSTR pszPath, LPWSTR pszUrl, LPDWORD pcchUrl, DWORD dwReserved))
{
	return w_io(k95_UrlCreateFromPathA, pszPath, pszUrl, pcchUrl, dwReserved);
}

K95API("SHLWAPI", HRESULT, PathCreateFromUrlW, 16, (LPCWSTR pszUrl, LPWSTR pszPath, LPDWORD pcchPath, DWORD dwReserved))
{
	return w_io(k95_PathCreateFromUrlA, pszUrl, pszPath, pcchPath, dwReserved);
}

K95API("SHLWAPI", HRESULT, UrlApplySchemeW, 16, (LPCWSTR pszIn, LPWSTR pszOut, LPDWORD pcchOut, DWORD dwFlags))
{
	return w_io(k95_UrlApplySchemeA, pszIn, pszOut, pcchOut, dwFlags);
}

K95API("SHLWAPI", HRESULT, UrlCombineW, 20, (LPCWSTR pszBase, LPCWSTR pszRelative, LPWSTR pszCombined, LPDWORD pcchCombined,
		DWORD dwFlags))
{
	char *b = k95_w2a(pszBase), *r = k95_w2a(pszRelative);
	char* o = (char*) HeapAlloc(GetProcessHeap(), 0, MAXURL * 3);
	DWORD n = MAXURL * 3, need;
	HRESULT hr = E_OUTOFMEMORY;
	if (!pcchCombined)
		hr = E_INVALIDARG;
	else if (b && r && o)
	{
		hr = k95_UrlCombineA(b, r, o, &n, dwFlags);
		if (SUCCEEDED(hr))
		{
			need = MultiByteToWideChar(CP_ACP, 0, o, -1, NULL, 0);
			if (!pszCombined || *pcchCombined < need)
			{
				*pcchCombined = need;
				hr = E_POINTER;
			}
			else
				*pcchCombined = k95_a2w(o, pszCombined, *pcchCombined);
		}
	}
	k95_free(b);
	k95_free(r);
	k95_free(o);
	return hr;
}

K95API("SHLWAPI", HRESULT, UrlGetPartW, 20, (LPCWSTR pszIn, LPWSTR pszOut, LPDWORD pcchOut, DWORD dwPart, DWORD dwFlags))
{
	char* a = k95_w2a(pszIn);
	char o[MAXURL];
	DWORD n = sizeof(o), need;
	HRESULT hr;
	if (!a || !pcchOut)
	{
		k95_free(a);
		return E_INVALIDARG;
	}
	hr = k95_UrlGetPartA(a, o, &n, dwPart, dwFlags);
	k95_free(a);
	if (FAILED(hr))
		return hr;
	need = MultiByteToWideChar(CP_ACP, 0, o, -1, NULL, 0);
	if (!pszOut || *pcchOut < need)
	{
		*pcchOut = need;
		return E_POINTER;
	}
	*pcchOut = k95_a2w(o, pszOut, *pcchOut);
	return hr;
}

K95API("SHLWAPI", int, UrlCompareW, 12, (LPCWSTR psz1, LPCWSTR psz2, BOOL fIgnoreSlash))
{
	char *a = k95_w2a(psz1), *b = k95_w2a(psz2);
	int r = a && b ? k95_UrlCompareA(a, b, fIgnoreSlash) : 0;
	k95_free(a);
	k95_free(b);
	return r;
}

K95API("SHLWAPI", LPCWSTR, UrlGetLocationW, 4, (LPCWSTR pszURL))
{
	char* a = k95_w2a(pszURL);
	LPCSTR p = a ? k95_UrlGetLocationA(a) : NULL;
	LPCWSTR r = NULL;
	if (p)
	{
		/* the same '#' in the wide string */
		int i;
		for (i = 0 ; pszURL[i] ; i++)
			if (pszURL[i] == '#')
			{
				r = pszURL + i;
				break;
			}
	}
	k95_free(a);
	return r;
}

K95API("SHLWAPI", BOOL, UrlIsW, 8, (LPCWSTR pszUrl, URLIS UrlIs))
{
	char* a = k95_w2a(pszUrl);
	BOOL r = a ? k95_UrlIsA(a, UrlIs) : FALSE;
	k95_free(a);
	return r;
}

K95API("SHLWAPI", BOOL, UrlIsNoHistoryW, 4, (LPCWSTR pszURL))
{
	return k95_UrlIsW(pszURL, URLIS_NOHISTORY);
}

K95API("SHLWAPI", BOOL, UrlIsOpaqueW, 4, (LPCWSTR pszURL))
{
	return k95_UrlIsW(pszURL, URLIS_OPAQUE);
}

K95API("SHLWAPI", HRESULT, UrlHashW, 12, (LPCWSTR pszURL, LPBYTE pbHash, DWORD cbHash))
{
	char* a = k95_w2a(pszURL);
	HRESULT hr = a ? k95_UrlHashA(a, pbHash, cbHash) : E_INVALIDARG;
	k95_free(a);
	return hr;
}
