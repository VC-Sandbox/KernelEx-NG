/*
 *  k98shlw - SHLWAPI 5.0 test (GPL v2): calls the SHLWAPI functions Internet Explorer 5 / Windows 98 SE added
 *  (Windows 95's SHLWAPI 4.70 lacks them) through static imports and prints every result. Run on Windows 98 SE
 *  (Microsoft's SHLWAPI 5.0) and on Windows 95 with KernelEx and compare the logs: they must be the same apart
 *  from system data. Output k98shlw.log in the current directory. Build (no SSE, Windows 4.0):
 *    i686-w64-mingw32-gcc -O1 -march=i586 -mno-sse -Wl,--subsystem,console:4.0 -o k98shlw.exe k98shlw.c
 *      -lshlwapi -lole32 -luuid -lgdi32 -luser32 -ladvapi32 -lkernel32
 */
#define _WIN32_WINNT 0x0500
#define WINVER 0x0500
#define _WIN32_IE 0x0500
#define COBJMACROS
#include <windows.h>
#include <shlwapi.h>
#include <shlobj.h>
#include <stdio.h>
#include <string.h>

__declspec(dllimport) int WINAPI GetMenuPosFromID(HMENU, UINT);
__declspec(dllimport) BOOL WINAPI SHIsLowMemoryMachine(DWORD);

static FILE* g;
#define P(...) do { fprintf(g, __VA_ARGS__); fprintf(g, "\n"); fflush(g); } while (0)

static void wa(const WCHAR* w, char* a, int n)
{
	if (!w || !WideCharToMultiByte(CP_ACP, 0, w, -1, a, n, NULL, NULL))
		lstrcpyA(a, w ? "?" : "(null)");
}

/******************************** strings ********************************/

static void t_strings(void)
{
	char a[64], b[64];
	WCHAR w[64], w2[64];
	static const LONGLONG sizes[] = { 0, 1, 532, 1023, 1024, 1025, 1340, 23506, 2400016, 123456789, 2400000000LL,
			5000000000LL, 10000000000000LL };
	int i;
	STRRET sr;
	LPWSTR dup;

	P("[strings]");
	lstrcpyA(a, "abc");
	P("StrCatBuffA(abc+defghij, 6) = \"%s\"", StrCatBuffA(a, "defghij", 6));
	lstrcpyA(a, "abc");
	P("StrNCatA(abc+defghij, 3) = \"%s\"", StrNCatA(a, "defghij", 3));
	memcpy(w, L"abc", 8);       /* not lstrcpyW: Windows 95 has only a stub */
	wa(StrNCatW(w, L"defghij", 3), b, sizeof(b));
	P("StrNCatW(abc+defghij, 3) = \"%s\"", b);
	lstrcpyA(a, "  xx yy  ");
	i = StrTrimA(a, " ");
	P("StrTrimA = %d \"%s\"", i, a);
	lstrcpyA(a, "xy");
	i = StrTrimA(a, " ");
	P("StrTrimA(nothing) = %d \"%s\"", i, a);
	memcpy(w, L"..a.b..", 16);
	i = StrTrimW(w, L".");
	wa(w, b, sizeof(b));
	P("StrTrimW = %d \"%s\"", i, b);
	P("ChrCmpIA a/A %d a/b %d", ChrCmpIA('a', 'A'), ChrCmpIA('a', 'b') != 0);
	P("ChrCmpIW a/A %d a/b %d", ChrCmpIW(L'a', L'A'), ChrCmpIW(L'a', L'b') != 0);
	for (i = 0 ; i < (int) (sizeof(sizes) / sizeof(sizes[0])) ; i++)
	{
		StrFormatKBSizeA(sizes[i], a, sizeof(a));
		StrFormatByteSize64A(sizes[i], b, sizeof(b));
		P("size %I64d: KB \"%s\" byte64 \"%s\"", sizes[i], a, b);
	}
	StrFormatKBSizeW(123456789, w, 64);
	wa(w, b, sizeof(b));
	P("StrFormatKBSizeW = \"%s\"", b);
	sr.uType = STRRET_CSTR;
	lstrcpyA(sr.cStr, "cstr");
	P("StrRetToBufA(CSTR) = %lx \"%s\"", (unsigned long) StrRetToBufA(&sr, NULL, a, sizeof(a)), a);
	P("SHStrDupA = %lx", (unsigned long) SHStrDupA("dup me", &dup));
	wa(dup, b, sizeof(b));
	P("  \"%s\"", b);
	CoTaskMemFree(dup);

	P("wnsprintfA = %d \"%s\"", wnsprintfA(a, sizeof(a), "%d|%5s|%-4x|%c|%lu|%03d", -12, "ab", 255, 'Z', 4000000000UL, 7), a);
	P("wnsprintfA(cut 8) = %d \"%s\"", wnsprintfA(a, 8, "%s", "0123456789abc"), a);
	i = wnsprintfW(w, 64, L"%d|%5s|%-4x|%c|%hs|%S|%03d|%X", -12, L"ab", 255, L'Z', "ansi", "ANSI", 7, 0xbeef);
	wa(w, b, sizeof(b));
	P("wnsprintfW = %d \"%s\"", i, b);
	i = wnsprintfW(w2, 8, L"%s", L"0123456789abc");
	wa(w2, b, sizeof(b));
	P("wnsprintfW(cut 8) = %d \"%s\"", i, b);
}

/******************************** paths ********************************/

static void t_paths(void)
{
	static const char* lfn[] = { "short.txt", "LONGNAME.TXT", "longername.txt", "a.b.c", "sp ace", "x.html", "abc", "" };
	static const char* unc[] = { "\\\\server", "\\\\server\\share", "\\\\server\\share\\x", "\\server", "c:\\", "\\\\" };
	static const char* undec[] = { "C:\\cache\\page[1].htm", "page[12].htm", "page[].htm", "page[1]", "a[1]b.htm",
			"page.htm" };
	static const char* sfx[] = { ".txt", ".html", "~" };
	char a[MAX_PATH], b[MAX_PATH];
	unsigned sum = 0;
	int i;

	P("[paths]");
	for (i = 0 ; i < (int) (sizeof(lfn) / sizeof(lfn[0])) ; i++)
		P("PathIsLFNFileSpecA(\"%s\") = %d", lfn[i], PathIsLFNFileSpecA(lfn[i]));
	for (i = 0 ; i < (int) (sizeof(unc) / sizeof(unc[0])) ; i++)
		P("PathIsUNCServer(\"%s\") = %d, ServerShare = %d", unc[i], PathIsUNCServerA(unc[i]), PathIsUNCServerShareA(unc[i]));
	for (i = 0 ; i < 256 ; i++)
		sum = sum * 31 + PathGetCharTypeA((UCHAR) i);
	P("PathGetCharTypeA: sum %08x, ' ' %x 'a' %x '*' %x '\\\\' %x ':' %x '\"' %x '|' %x 0x80 %x 0xe9 %x", sum,
			PathGetCharTypeA(' '), PathGetCharTypeA('a'), PathGetCharTypeA('*'), PathGetCharTypeA('\\'),
			PathGetCharTypeA(':'), PathGetCharTypeA('"'), PathGetCharTypeA('|'), PathGetCharTypeA(0x80),
			PathGetCharTypeA(0xe9));
	P("PathGetCharTypeW 0x100 %x", PathGetCharTypeW(0x100));
	{
		char line[300];
		int j;
		for (j = 0 ; j < 256 ; j += 64)
		{
			for (i = 0 ; i < 64 ; i++)
				line[i] = "0123456789abcdef"[PathGetCharTypeA((UCHAR) (j + i)) & 15];
			line[64] = 0;
			P("  types %02x: %s", j, line);
		}
	}
	for (i = 0 ; i < (int) (sizeof(undec) / sizeof(undec[0])) ; i++)
	{
		lstrcpyA(a, undec[i]);
		PathUndecorateA(a);
		P("PathUndecorateA(\"%s\") = \"%s\"", undec[i], a);
	}
	P("PathFindSuffixArrayA = \"%s\"", PathFindSuffixArrayA("index.HTML", sfx, 3) ? PathFindSuffixArrayA("index.HTML", sfx, 3) : "(null)");
	GetWindowsDirectoryA(a, sizeof(a));
	P("PathIsDirectoryEmptyA(windir) = %d", PathIsDirectoryEmptyA(a));
	CreateDirectoryA("C:\\K98EMPTY", NULL);
	P("PathIsDirectoryEmptyA(new dir) = %d", PathIsDirectoryEmptyA("C:\\K98EMPTY"));
	P("PathIsNetworkPathA unc %d C: %d", PathIsNetworkPathA("\\\\srv\\x"), PathIsNetworkPathA("C:\\"));
	P("PathIsContentTypeA(.txt, text/plain) = %d, (x.zzz) = %d", PathIsContentTypeA("a.txt", "text/plain"),
			PathIsContentTypeA("a.zzz", "text/plain"));
	lstrcpyA(b, a);
	lstrcatA(b, "\\FONTS");
	P("PathIsSystemFolderA(fonts) = %d, (new dir) = %d", PathIsSystemFolderA(b, 0), PathIsSystemFolderA("C:\\K98EMPTY", 0));
	P("PathMakeSystemFolderA = %d -> %d, attr %lx", PathMakeSystemFolderA("C:\\K98EMPTY"),
			PathIsSystemFolderA("C:\\K98EMPTY", 0), GetFileAttributesA("C:\\K98EMPTY"));
	P("PathUnmakeSystemFolderA = %d -> %d", PathUnmakeSystemFolderA("C:\\K98EMPTY"), PathIsSystemFolderA("C:\\K98EMPTY", 0));
	RemoveDirectoryA("C:\\K98EMPTY");
}

/******************************** colours, misc ********************************/

static DWORD WINAPI th_proc(LPVOID p) { *(int*) p += 10; return 0; }
static DWORD WINAPI th_cb(LPVOID p) { *(int*) p = 5; return 0; }

static void t_misc(void)
{
	static const COLORREF cols[] = { RGB(0, 0, 0), RGB(255, 255, 255), RGB(255, 0, 0), RGB(0, 128, 0), RGB(10, 20, 200),
			RGB(200, 150, 100), RGB(128, 128, 128) };
	WORD h, l, s;
	int i, v = 0;
	HMENU m;
	BYTE hash[8];
	IUnknown* u;

	P("[colours and misc]");
	for (i = 0 ; i < (int) (sizeof(cols) / sizeof(cols[0])) ; i++)
	{
		ColorRGBToHLS(cols[i], &h, &l, &s);
		P("RGB %06lx -> HLS %u %u %u -> RGB %06lx, luma +300 %06lx, -300 scaled %06lx", cols[i], h, l, s,
				ColorHLSToRGB(h, l, s), ColorAdjustLuma(cols[i], 300, FALSE), ColorAdjustLuma(cols[i], -300, TRUE));
	}
	m = CreatePopupMenu();
	AppendMenuA(m, MF_STRING, 10, "a");
	AppendMenuA(m, MF_STRING, 20, "b");
	P("GetMenuPosFromID 20 = %d, 99 = %d", GetMenuPosFromID(m, 20), GetMenuPosFromID(m, 99));
	HashData((const BYTE*) "hello world", 11, hash, 8);
	P("HashData(hello world) = %02x%02x%02x%02x%02x%02x%02x%02x", hash[0], hash[1], hash[2], hash[3], hash[4], hash[5],
			hash[6], hash[7]);
	P("SHCreateThread = %d", SHCreateThread(th_proc, &v, 0, th_cb));
	Sleep(300);
	P("  thread ran after the callback: %d", v);
	P("SHGetThreadRef (none) = %lx", (unsigned long) SHGetThreadRef(&u));
	P("SHIsLowMemoryMachine = %d", SHIsLowMemoryMachine(0));
	P("SHCreateShellPalette = %s", SHCreateShellPalette(NULL) ? "ok" : "NULL");
}

/******************************** registry and streams ********************************/

static void t_registry(void)
{
	char a[128];
	WCHAR w[64];
	DWORD sz, type, d = 0x11223344, n1, n2, n3, n4;
	HUSKEY us;
	HKEY k, k2;
	LONG r;
	IStream* st;
	ULONG done;
	LARGE_INTEGER li;
	ULARGE_INTEGER ul;
	STATSTG stat;
	int i;

	P("[registry]");
	r = SHRegSetUSValueA("Software\\K98SHLW", "str", REG_SZ, "hello", 6, SHREGSET_FORCE_HKCU);
	P("SHRegSetUSValueA(str) = %ld", r);
	SHRegSetUSValueA("Software\\K98SHLW", "num", REG_DWORD, &d, 4, SHREGSET_FORCE_HKCU);
	SHRegSetUSValueA("Software\\K98SHLW", "yes", REG_SZ, "yes", 4, SHREGSET_FORCE_HKCU);
	sz = sizeof(a);
	r = SHRegGetUSValueA("Software\\K98SHLW", "str", &type, a, &sz, FALSE, NULL, 0);
	P("SHRegGetUSValueA(str) = %ld type %lu size %lu \"%s\"", r, type, sz, a);
	sz = sizeof(w);
	r = SHRegGetUSValueW(L"Software\\K98SHLW", L"str", &type, w, &sz, FALSE, NULL, 0);
	wa(w, a, sizeof(a));
	P("SHRegGetUSValueW(str) = %ld type %lu size %lu \"%s\"", r, type, sz, a);
	sz = sizeof(a);
	r = SHRegGetUSValueA("Software\\K98SHLW", "missing", &type, a, &sz, FALSE, "dflt", 5);
	P("SHRegGetUSValueA(missing, default) = %ld size %lu \"%s\"", r, sz, a);
	d = 1;
	SHRegSetUSValueA("Software\\K98SHLW", "one", REG_DWORD, &d, 4, SHREGSET_FORCE_HKCU);
	d = 0;
	SHRegSetUSValueA("Software\\K98SHLW", "zero", REG_DWORD, &d, 4, SHREGSET_FORCE_HKCU);
	SHRegSetUSValueA("Software\\K98SHLW", "sone", REG_SZ, "1", 2, SHREGSET_FORCE_HKCU);
	SHRegSetUSValueA("Software\\K98SHLW", "strue", REG_SZ, "TRUE", 5, SHREGSET_FORCE_HKCU);
	SHRegSetUSValueA("Software\\K98SHLW", "sno", REG_SZ, "no", 3, SHREGSET_FORCE_HKCU);
	SHRegSetUSValueA("Software\\K98SHLW", "sjunk", REG_SZ, "junk", 5, SHREGSET_FORCE_HKCU);
	SHRegSetUSValueA("Software\\K98SHLW", "bin1", REG_BINARY, "\1", 1, SHREGSET_FORCE_HKCU);
	P("SHRegGetBoolUSValueA def0/def1: num %d/%d one %d/%d zero %d/%d sone %d/%d strue %d/%d sno %d/%d sjunk %d/%d bin1 %d/%d",
			SHRegGetBoolUSValueA("Software\\K98SHLW", "num", FALSE, FALSE), SHRegGetBoolUSValueA("Software\\K98SHLW", "num", FALSE, TRUE),
			SHRegGetBoolUSValueA("Software\\K98SHLW", "one", FALSE, FALSE), SHRegGetBoolUSValueA("Software\\K98SHLW", "one", FALSE, TRUE),
			SHRegGetBoolUSValueA("Software\\K98SHLW", "zero", FALSE, FALSE), SHRegGetBoolUSValueA("Software\\K98SHLW", "zero", FALSE, TRUE),
			SHRegGetBoolUSValueA("Software\\K98SHLW", "sone", FALSE, FALSE), SHRegGetBoolUSValueA("Software\\K98SHLW", "sone", FALSE, TRUE),
			SHRegGetBoolUSValueA("Software\\K98SHLW", "strue", FALSE, FALSE), SHRegGetBoolUSValueA("Software\\K98SHLW", "strue", FALSE, TRUE),
			SHRegGetBoolUSValueA("Software\\K98SHLW", "sno", FALSE, FALSE), SHRegGetBoolUSValueA("Software\\K98SHLW", "sno", FALSE, TRUE),
			SHRegGetBoolUSValueA("Software\\K98SHLW", "sjunk", FALSE, FALSE), SHRegGetBoolUSValueA("Software\\K98SHLW", "sjunk", FALSE, TRUE),
			SHRegGetBoolUSValueA("Software\\K98SHLW", "bin1", FALSE, FALSE), SHRegGetBoolUSValueA("Software\\K98SHLW", "bin1", FALSE, TRUE));
	P("SHRegGetBoolUSValueA yes %d num %d missing(def 1) %d", SHRegGetBoolUSValueA("Software\\K98SHLW", "yes", FALSE, FALSE),
			SHRegGetBoolUSValueA("Software\\K98SHLW", "num", FALSE, FALSE),
			SHRegGetBoolUSValueA("Software\\K98SHLW", "missing", FALSE, TRUE));
	r = SHRegOpenUSKeyA("Software\\K98SHLW", KEY_ALL_ACCESS, NULL, &us, FALSE);
	P("SHRegOpenUSKeyA = %ld", r);
	if (r == ERROR_SUCCESS)
	{
		sz = sizeof(d);
		r = SHRegQueryUSValueA(us, "num", &type, &d, &sz, FALSE, NULL, 0);
		P("  SHRegQueryUSValueA(num) = %ld type %lu %lx", r, type, d);
		r = SHRegQueryInfoUSKeyA(us, &n1, &n2, &n3, &n4, SHREGENUM_DEFAULT);
		P("  SHRegQueryInfoUSKeyA = %ld: %lu keys, %lu values, max name %lu", r, n1, n3, n4);
		for (i = 0 ; ; i++)
		{
			char nm[64];
			DWORD nn = sizeof(nm);
			sz = sizeof(a);
			if (SHRegEnumUSValueA(us, i, nm, &nn, &type, a, &sz, SHREGENUM_DEFAULT) != ERROR_SUCCESS)
				break;
			P("  SHRegEnumUSValueA(%d) = \"%s\" type %lu size %lu", i, nm, type, sz);
		}
		r = SHRegWriteUSValueA(us, "new", REG_SZ, "nv", 3, SHREGSET_FORCE_HKCU);
		P("  SHRegWriteUSValueA = %ld", r);
		r = SHRegDeleteUSValueA(us, "new", SHREGDEL_HKCU);
		P("  SHRegDeleteUSValueA = %ld", r);
		SHRegCloseUSKey(us);
	}
	RegCreateKeyA(HKEY_CURRENT_USER, "Software\\K98SHLW\\sub\\deeper", &k);
	RegSetValueExA(k, "v", 0, REG_SZ, (BYTE*) "deep", 5);
	RegCloseKey(k);
	RegCreateKeyA(HKEY_CURRENT_USER, "Software\\K98SHLW2", &k2);
	r = SHCopyKeyA(HKEY_CURRENT_USER, "Software\\K98SHLW", k2, 0);
	P("SHCopyKeyA = %ld", r);
	sz = sizeof(a);
	r = SHGetValueA(k2, "sub\\deeper", "v", &type, a, &sz);
	P("  copied deep value = %ld \"%s\"", r, r ? "" : a);
	r = SHQueryInfoKeyA(k2, &n1, &n2, &n3, &n4);
	P("SHQueryInfoKeyA = %ld: %lu keys, max %lu, %lu values, max %lu", r, n1, n2, n3, n4);
	sz = sizeof(a);
	r = SHEnumKeyExA(k2, 0, a, &sz);
	P("SHEnumKeyExA(0) = %ld \"%s\" %lu", r, a, sz);
	sz = 64;
	r = SHEnumKeyExW(k2, 0, w, &sz);
	wa(w, a, sizeof(a));
	P("SHEnumKeyExW(0) = %ld \"%s\" %lu", r, a, sz);
	{
		char nm[64];
		DWORD nn = sizeof(nm);
		sz = sizeof(a);
		r = SHEnumValueA(k2, 0, nm, &nn, &type, a, &sz);
		P("SHEnumValueA(0) = %ld \"%s\" type %lu size %lu", r, nm, type, sz);
	}
	RegCloseKey(k2);
	SHDeleteKeyA(HKEY_CURRENT_USER, "Software\\K98SHLW2");
	r = SHRegOpenUSKeyA("Software\\K98SHLW", KEY_ALL_ACCESS, NULL, &us, FALSE);
	if (r == ERROR_SUCCESS)
	{
		P("SHRegDeleteEmptyUSKeyA(sub, has children) = %ld", SHRegDeleteEmptyUSKeyA(us, "sub", SHREGDEL_HKCU));
		P("  sub still there: %d", RegOpenKeyA(HKEY_CURRENT_USER, "Software\\K98SHLW\\sub", &k) == ERROR_SUCCESS);
		RegCloseKey(k);
		RegCreateKeyA(HKEY_CURRENT_USER, "Software\\K98SHLW\\empty", &k);
		RegCloseKey(k);
		P("SHRegDeleteEmptyUSKeyA(empty) = %ld", SHRegDeleteEmptyUSKeyA(us, "empty", SHREGDEL_HKCU));
		P("  empty still there: %d", RegOpenKeyA(HKEY_CURRENT_USER, "Software\\K98SHLW\\empty", &k) == ERROR_SUCCESS);
		RegCloseKey(k);
		P("SHRegDeleteEmptyUSKeyA(missing) = %ld", SHRegDeleteEmptyUSKeyA(us, "nokey", SHREGDEL_HKCU));
		SHRegCloseUSKey(us);
	}
	k = SHRegDuplicateHKey(HKEY_CURRENT_USER);
	P("SHRegDuplicateHKey = %s", k ? "ok" : "NULL");
	if (k)
		RegCloseKey(k);

	P("[streams]");
	st = SHOpenRegStream2A(HKEY_CURRENT_USER, "Software\\K98SHLW", "stream", STGM_READWRITE);
	P("SHOpenRegStream2A(rw) = %s", st ? "ok" : "NULL");
	if (st)
	{
		IStream_Write(st, "streamdata", 10, &done);
		IStream_Release(st);
	}
	sz = sizeof(a);
	memset(a, 0, sizeof(a));
	r = SHGetValueA(HKEY_CURRENT_USER, "Software\\K98SHLW", "stream", &type, a, &sz);
	P("  written value = %ld type %lu size %lu \"%.10s\"", r, type, sz, a);
	st = SHOpenRegStream2A(HKEY_CURRENT_USER, "Software\\K98SHLW", "stream", STGM_READ);
	if (st)
	{
		memset(a, 0, sizeof(a));
		IStream_Read(st, a, 6, &done);
		P("  read back %lu \"%s\"", done, a);
		IStream_Release(st);
	}
	st = SHOpenRegStream2A(HKEY_CURRENT_USER, "Software\\K98SHLW", "nostream", STGM_READ);
	P("SHOpenRegStream2A(missing) = %s", st ? "ok" : "NULL");
	st = SHOpenRegStreamA(HKEY_CURRENT_USER, "Software\\K98SHLW", "nostream", STGM_READ);
	P("SHOpenRegStreamA(missing) = %s", st ? "stream" : "NULL");
	if (st)
	{
		HRESULT hr = IStream_Read(st, a, 4, &done);
		P("  read %lx %lu", (unsigned long) hr, done);
		IStream_Release(st);
	}
	SHDeleteKeyA(HKEY_CURRENT_USER, "Software\\K98SHLW");

	{
		static const DWORD modes[] = { STGM_READ, STGM_WRITE, STGM_READWRITE, STGM_CREATE | STGM_WRITE,
				STGM_CREATE | STGM_READWRITE, STGM_READWRITE | STGM_SHARE_DENY_NONE, STGM_WRITE | STGM_SHARE_EXCLUSIVE,
				STGM_FAILIFTHERE | STGM_WRITE, STGM_CREATE, STGM_READ | STGM_SHARE_DENY_WRITE };
		for (i = 0 ; i < (int) (sizeof(modes) / sizeof(modes[0])) ; i++)
		{
			HRESULT h1, h2;
			DeleteFileA("C:\\K98M.TXT");
			h1 = SHCreateStreamOnFileA("C:\\K98M.TXT", modes[i], &st);       /* file missing */
			if (SUCCEEDED(h1))
				IStream_Release(st);
			CloseHandle(CreateFileA("C:\\K98M.TXT", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
			h2 = SHCreateStreamOnFileA("C:\\K98M.TXT", modes[i], &st);       /* file there */
			if (SUCCEEDED(h2))
				IStream_Release(st);
			P("SHCreateStreamOnFileA mode %05lx: missing %lx, existing %lx", modes[i], (unsigned long) h1, (unsigned long) h2);
		}
		DeleteFileA("C:\\K98M.TXT");
	}
	CloseHandle(CreateFileA("C:\\K98STM.TXT", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
	r = SHCreateStreamOnFileA("C:\\K98STM.TXT", STGM_READWRITE, &st);
	P("SHCreateStreamOnFileA(existing, rw) = %lx", (unsigned long) r);
	if (SUCCEEDED(r))
	{
		IStream_Write(st, "0123456789", 10, &done);
		li.QuadPart = 3;
		IStream_Seek(st, li, STREAM_SEEK_SET, &ul);
		memset(a, 0, sizeof(a));
		r = IStream_Read(st, a, 20, &done);
		P("  seek 3, read 20 = %lx %lu \"%s\"", (unsigned long) r, done, a);
		IStream_Stat(st, &stat, STATFLAG_NONAME);
		P("  stat size %lu type %lu", stat.cbSize.LowPart, stat.type);
		IStream_Release(st);
	}
	r = SHCreateStreamOnFileA("C:\\K98NONE.TXT", STGM_READ, &st);
	P("SHCreateStreamOnFileA(missing) = %lx", (unsigned long) r);
	r = SHCreateStreamOnFileW(L"C:\\K98STM.TXT", STGM_READ, &st);
	P("SHCreateStreamOnFileW(read) = %lx", (unsigned long) r);
	if (SUCCEEDED(r))
		IStream_Release(st);
	DeleteFileA("C:\\K98STM.TXT");
}

/******************************** URLs ********************************/

static const char* urls[] =
{
	"http://www.example.com/a/b/../c/./d.html?q=1 2#frag ment",
	"http://www.example.com/dir/sub/",
	"http://user:pass@host.com:8080/path/file.htm?a=b&c=d#top",
	"  http://host/spaces in path/x y.htm  ",
	"HTTP://Host.COM/Mixed%20Case/%7Euser/",
	"http://host/a\\b\\c.htm",
	"http://host/../../x",
	"http://host/a/b/c/../../../../d",
	"ftp://ftp.host.com/pub/file.zip",
	"file://c:\\windows\\desktop\\file one.txt",
	"file:///C:/Windows/file%20two.txt",
	"file://server/share/dir/file.txt",
	"mailto:someone@example.com?subject=hi there",
	"javascript:alert('x y')",
	"news:comp.lang.c",
	"about:blank",
	"res://shdoclc.dll/navcancl.htm",
	"www.example.com",
	"relative/path/../file.htm",
	"/abs/path",
	"http://host/<>\"{}|^`[]",
	"http://host/%41%42%zz%4",
	"http://host/path#frag?notquery",
	"",
};

static const DWORD canon_flags[] = { 0, URL_UNESCAPE, URL_ESCAPE_UNSAFE, URL_ESCAPE_SPACES_ONLY, URL_DONT_SIMPLIFY,
		URL_FILE_USE_PATHURL, URL_ESCAPE_PERCENT, URL_DONT_ESCAPE_EXTRA_INFO, URL_UNESCAPE | URL_ESCAPE_UNSAFE };
static const DWORD esc_flags[] = { 0, URL_ESCAPE_SPACES_ONLY, URL_ESCAPE_SEGMENT_ONLY, URL_ESCAPE_PERCENT,
		URL_DONT_ESCAPE_EXTRA_INFO };

static void t_urls(void)
{
	char out[2200];
	WCHAR w[2200], win[600];
	DWORD n;
	HRESULT hr;
	int i, j;
	static const char* bases[] = { "http://host.com/a/b/c.htm?q#f", "http://host.com", "file:///C:/dir/file.txt",
			"ftp://ftp.host/pub/" };
	static const char* rels[] = { "d.htm", "../x/y.htm", "/root.htm", "//other.com/z", "?newq", "#newf", "", "http:rel.htm",
			"https://abs.com/", "mailto:x@y", "./.", "..", "sub/" };
	static const char* paths[] = { "C:\\Windows\\file.txt", "C:\\dir with space\\a b.txt", "\\\\server\\share\\x.txt",
			"relative\\file.txt", "http://already.url/", "C:\\#hash%pct.txt" };
	static const DWORD parts[] = { URL_PART_SCHEME, URL_PART_HOSTNAME, URL_PART_USERNAME, URL_PART_PASSWORD, URL_PART_PORT,
			URL_PART_QUERY };
	BYTE hash[4];

	P("[UrlCanonicalizeA]");
	for (i = 0 ; i < (int) (sizeof(urls) / sizeof(urls[0])) ; i++)
		for (j = 0 ; j < (int) (sizeof(canon_flags) / sizeof(canon_flags[0])) ; j++)
		{
			n = sizeof(out);
			out[0] = 0;
			hr = UrlCanonicalizeA(urls[i], out, &n, canon_flags[j]);
			P("C %d %08lx: %lx %lu \"%s\"", i, canon_flags[j], (unsigned long) hr, n, out);
		}
	n = 5;
	hr = UrlCanonicalizeA(urls[0], out, &n, 0);
	P("UrlCanonicalizeA(small buffer) = %lx need %lu", (unsigned long) hr, n);

	P("[UrlEscapeA / UrlUnescapeA]");
	for (i = 0 ; i < (int) (sizeof(urls) / sizeof(urls[0])) ; i++)
	{
		for (j = 0 ; j < (int) (sizeof(esc_flags) / sizeof(esc_flags[0])) ; j++)
		{
			n = sizeof(out);
			out[0] = 0;
			hr = UrlEscapeA(urls[i], out, &n, esc_flags[j]);
			P("E %d %08lx: %lx %lu \"%s\"", i, esc_flags[j], (unsigned long) hr, n, out);
		}
		n = sizeof(out);
		out[0] = 0;
		hr = UrlUnescapeA((LPSTR) urls[i], out, &n, 0);
		P("U %d: %lx %lu \"%s\"", i, (unsigned long) hr, n, out);
		n = sizeof(out);
		out[0] = 0;
		hr = UrlUnescapeA((LPSTR) urls[i], out, &n, URL_DONT_UNESCAPE_EXTRA_INFO);
		P("U %d extra: %lx %lu \"%s\"", i, (unsigned long) hr, n, out);
	}

	P("[UrlCombineA]");
	for (i = 0 ; i < (int) (sizeof(bases) / sizeof(bases[0])) ; i++)
		for (j = 0 ; j < (int) (sizeof(rels) / sizeof(rels[0])) ; j++)
		{
			n = sizeof(out);
			out[0] = 0;
			hr = UrlCombineA(bases[i], rels[j], out, &n, 0);
			P("B %d \"%s\": %lx %lu \"%s\"", i, rels[j], (unsigned long) hr, n, out);
		}

	P("[UrlGetPartA / UrlIsA / location / compare / hash]");
	for (i = 0 ; i < (int) (sizeof(urls) / sizeof(urls[0])) ; i++)
	{
		char line[2000] = "";
		for (j = 0 ; j < (int) (sizeof(parts) / sizeof(parts[0])) ; j++)
		{
			n = sizeof(out);
			out[0] = 0;
			hr = UrlGetPartA(urls[i], out, &n, parts[j], 0);
			sprintf(line + strlen(line), " [%lx \"%s\"]", (unsigned long) hr, out);
		}
		P("P %d:%s", i, line);
		n = sizeof(out);
		out[0] = 0;
		hr = UrlGetPartA(urls[i], out, &n, URL_PART_HOSTNAME, URL_PARTFLAG_KEEPSCHEME);
		P("P %d keepscheme: %lx \"%s\"", i, (unsigned long) hr, out);
		P("I %d: url %d opaque %d nohist %d file %d appl %d dir %d query %d | loc \"%s\"", i, UrlIsA(urls[i], URLIS_URL),
				UrlIsA(urls[i], URLIS_OPAQUE), UrlIsA(urls[i], URLIS_NOHISTORY), UrlIsA(urls[i], URLIS_FILEURL),
				UrlIsA(urls[i], URLIS_APPLIABLE), UrlIsA(urls[i], URLIS_DIRECTORY), UrlIsA(urls[i], URLIS_HASQUERY),
				UrlGetLocationA(urls[i]) ? UrlGetLocationA(urls[i]) : "(null)");
		UrlHashA(urls[i], hash, 4);
		P("H %d: %02x%02x%02x%02x", i, hash[0], hash[1], hash[2], hash[3]);
	}
	P("UrlCompareA: %d %d %d %d", UrlCompareA("http://a/b", "http://a/b/", FALSE) < 0,
			UrlCompareA("http://a/b", "http://a/b/", TRUE), UrlCompareA("http://A/b", "http://a/b", FALSE) < 0,
			UrlCompareA("http://a/c", "http://a/b", TRUE) > 0);

	P("[paths and schemes]");
	for (i = 0 ; i < (int) (sizeof(paths) / sizeof(paths[0])) ; i++)
	{
		char back[MAX_PATH];
		n = sizeof(out);
		out[0] = 0;
		hr = UrlCreateFromPathA(paths[i], out, &n, 0);
		P("F %d: %lx %lu \"%s\"", i, (unsigned long) hr, n, out);
		n = sizeof(back);
		back[0] = 0;
		hr = PathCreateFromUrlA(out, back, &n, 0);
		P("  back: %lx %lu \"%s\"", (unsigned long) hr, n, back);
	}
	for (i = 0 ; i < (int) (sizeof(urls) / sizeof(urls[0])) ; i++)
	{
		n = sizeof(out);
		out[0] = 0;
		hr = PathCreateFromUrlA(urls[i], out, &n, 0);
		P("PU %d: %lx \"%s\"", i, (unsigned long) hr, out);
	}
	{
		static const char* in[] = { "www.example.com", "ftp.host.com/x", "example.com", "C:\\file.txt", "\\\\srv\\sh",
				"http://x/", "gopher.x" };
		static const DWORD fl[] = { URL_APPLY_GUESSSCHEME, URL_APPLY_GUESSFILE, URL_APPLY_DEFAULT,
				URL_APPLY_GUESSSCHEME | URL_APPLY_GUESSFILE | URL_APPLY_DEFAULT, URL_APPLY_FORCEAPPLY | URL_APPLY_DEFAULT };
		for (i = 0 ; i < (int) (sizeof(in) / sizeof(in[0])) ; i++)
			for (j = 0 ; j < (int) (sizeof(fl) / sizeof(fl[0])) ; j++)
			{
				n = sizeof(out);
				out[0] = 0;
				hr = UrlApplySchemeA(in[i], out, &n, fl[j]);
				P("A \"%s\" %lx: %lx \"%s\"", in[i], fl[j], (unsigned long) hr, out);
			}
	}

	P("[W forms]");
	for (i = 0 ; i < 5 ; i++)
	{
		MultiByteToWideChar(CP_ACP, 0, urls[i], -1, win, 600);
		n = 2200;
		hr = UrlCanonicalizeW(win, w, &n, 0);
		wa(w, out, sizeof(out));
		P("CW %d: %lx %lu \"%s\"", i, (unsigned long) hr, n, out);
		n = 2200;
		hr = UrlEscapeW(win, w, &n, 0);
		wa(w, out, sizeof(out));
		P("EW %d: %lx %lu \"%s\"", i, (unsigned long) hr, n, out);
		n = 2200;
		hr = UrlGetPartW(win, w, &n, URL_PART_HOSTNAME, 0);
		wa(SUCCEEDED(hr) ? w : L"", out, sizeof(out));
		P("PW %d: %lx \"%s\"", i, (unsigned long) hr, out);
		UrlHashW(win, hash, 4);
		P("HW %d: %02x%02x%02x%02x opaque %d", i, hash[0], hash[1], hash[2], hash[3], UrlIsOpaqueW(win));
	}
	n = 2200;
	hr = UrlCombineW(L"http://host/a/b.htm", L"../c.htm", w, &n, 0);
	wa(w, out, sizeof(out));
	P("UrlCombineW = %lx %lu \"%s\"", (unsigned long) hr, n, out);
}

/******************************** associations ********************************/

static void t_assoc(void)
{
	static const char* assoc[] = { ".txt", "txtfile", ".bmp", ".zzz", ".exe", "Folder" };
	static const ASSOCSTR strs[] = { ASSOCSTR_COMMAND, ASSOCSTR_EXECUTABLE, ASSOCSTR_FRIENDLYDOCNAME,
			ASSOCSTR_FRIENDLYAPPNAME, ASSOCSTR_NOOPEN, ASSOCSTR_DDECOMMAND, ASSOCSTR_DDEAPPLICATION, ASSOCSTR_DDETOPIC };
	char out[MAX_PATH * 2];
	DWORD n;
	HRESULT hr;
	HKEY k;
	int i, j;
	IQueryAssociations* qa;

	P("[associations]");
	for (i = 0 ; i < (int) (sizeof(assoc) / sizeof(assoc[0])) ; i++)
		for (j = 0 ; j < (int) (sizeof(strs) / sizeof(strs[0])) ; j++)
		{
			n = sizeof(out);
			out[0] = 0;
			hr = AssocQueryStringA(0, strs[j], assoc[i], NULL, out, &n);
			P("Q \"%s\" %d: %lx %lu \"%s\"", assoc[i], strs[j], (unsigned long) hr, n, out);
		}
	n = 0;
	hr = AssocQueryStringA(0, ASSOCSTR_COMMAND, ".txt", NULL, NULL, &n);
	P("AssocQueryStringA(size) = %lx %lu", (unsigned long) hr, n);
	n = 4;
	hr = AssocQueryStringA(0, ASSOCSTR_COMMAND, ".txt", NULL, out, &n);
	P("AssocQueryStringA(small) = %lx %lu", (unsigned long) hr, n);
	n = sizeof(out);
	hr = AssocQueryStringA(ASSOCF_INIT_BYEXENAME, ASSOCSTR_FRIENDLYAPPNAME, "notepad.exe", NULL, out, &n);
	P("AssocQueryStringA(BYEXENAME notepad, FRIENDLYAPPNAME) = %lx \"%s\"", (unsigned long) hr, SUCCEEDED(hr) ? out : "");
	hr = AssocQueryKeyA(0, ASSOCKEY_CLASS, ".txt", NULL, &k);
	P("AssocQueryKeyA(CLASS, .txt) = %lx", (unsigned long) hr);
	if (SUCCEEDED(hr))
		RegCloseKey(k);
	hr = AssocQueryKeyA(0, ASSOCKEY_SHELLEXECCLASS, ".zzz", NULL, &k);
	P("AssocQueryKeyA(SHELLEXECCLASS, .zzz) = %lx", (unsigned long) hr);
	if (SUCCEEDED(hr))
		RegCloseKey(k);
	if (RegOpenKeyExA(HKEY_CLASSES_ROOT, "txtfile", 0, KEY_READ, &k) == ERROR_SUCCESS)
	{
		n = sizeof(out);
		hr = AssocQueryStringByKeyA(0, ASSOCSTR_COMMAND, k, "open", out, &n);
		P("AssocQueryStringByKeyA(txtfile, open) = %lx \"%s\"", (unsigned long) hr, SUCCEEDED(hr) ? out : "");
		RegCloseKey(k);
	}
	hr = AssocCreate(CLSID_QueryAssociations, &IID_IQueryAssociations, (void**) &qa);
	P("AssocCreate = %lx", (unsigned long) hr);
	if (SUCCEEDED(hr))
	{
		WCHAR w[MAX_PATH];
		hr = qa->lpVtbl->Init(qa, 0, L".txt", NULL, NULL);
		P("  Init(.txt) = %lx", (unsigned long) hr);
		n = MAX_PATH;
		hr = qa->lpVtbl->GetString(qa, 0, ASSOCSTR_FRIENDLYDOCNAME, NULL, w, &n);
		wa(SUCCEEDED(hr) ? w : L"", out, sizeof(out));
		P("  GetString(FRIENDLYDOCNAME) = %lx %lu \"%s\"", (unsigned long) hr, n, out);
		qa->lpVtbl->Release(qa);
	}
}

int main(void)
{
	g = fopen("k98shlw.log", "w");
	if (!g)
		return 99;
	CoInitialize(NULL);
	{
		OSVERSIONINFOA vi;
		vi.dwOSVersionInfoSize = sizeof(vi);
		GetVersionExA(&vi);
		P("k98shlw on Windows %lu.%lu.%lu", vi.dwMajorVersion, vi.dwMinorVersion, vi.dwBuildNumber & 0xffff);
	}
	t_strings();
	t_paths();
	t_misc();
	t_registry();
	t_urls();
	t_assoc();
	P("END");
	fclose(g);
	return 0;
}
