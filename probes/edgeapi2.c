/* edgeapi2.c - EDGEAPI2.EXE out: the functions of edge_ext.c (private namespaces incl. a second process, AddDllDirectory,
 * address parsers, icons, popup placement, shell names), found through GetProcAddress. */
#include <windows.h>
#include <shlobj.h>
#include <stdio.h>
static FILE *f; static int bad;
static void ck(const char *w, int ok, DWORD v) { fprintf(f, "%s %s (%lx)\n", ok ? "PASS" : "FAIL", w, v); fflush(f); bad += !ok; }
#define G(m, t, n) t n = (t)GetProcAddress(GetModuleHandleA(m) ? GetModuleHandleA(m) : LoadLibraryA(m), #n)
typedef HANDLE (WINAPI *T1)(LPCWSTR, ULONG); typedef BOOL (WINAPI *T2)(HANDLE *, PSID); typedef HANDLE (WINAPI *T3)(LPSECURITY_ATTRIBUTES, LPVOID, LPCWSTR);
typedef HANDLE (WINAPI *T4)(LPVOID, LPCWSTR); typedef BOOLEAN (WINAPI *T5)(HANDLE, ULONG); typedef PVOID (WINAPI *T6)(PCWSTR); typedef BOOL (WINAPI *T7)(PVOID);
typedef LONG (WINAPI *T8)(PCSTR, BOOLEAN, BYTE *, USHORT *); typedef LONG (WINAPI *T9)(PCSTR, BYTE *, ULONG *, USHORT *);
typedef UINT (WINAPI *TA)(LPCWSTR, int, int, int, HICON *, UINT *, UINT, UINT); typedef BOOL (WINAPI *TB)(const POINT *, const SIZE *, UINT, RECT *, RECT *);
typedef HRESULT (WINAPI *TC)(const void *, DWORD, PWSTR *);
int main(int c, char **v)
{
    G("kernel32", T1, CreateBoundaryDescriptorW); G("kernel32", T2, AddSIDToBoundaryDescriptor); G("kernel32", T3, CreatePrivateNamespaceW);
    G("kernel32", T4, OpenPrivateNamespaceW); G("kernel32", T5, ClosePrivateNamespace); G("kernel32", T6, AddDllDirectory); G("kernel32", T7, RemoveDllDirectory);
    G("ntdll", T8, RtlIpv4StringToAddressExA); G("ntdll", T9, RtlIpv6StringToAddressExA); G("user32", TA, PrivateExtractIconsW); G("user32", TB, CalculatePopupWindowPosition);
    G("shell32", TC, SHGetNameFromIDList);
    static BYTE sid[] = {1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0}; HANDLE bd, ns, m; int child = c > 2;
    if (c < 2 || !(f = fopen(v[1], "a"))) return 1;
    if (!CreateBoundaryDescriptorW || !AddSIDToBoundaryDescriptor || !CreatePrivateNamespaceW || !OpenPrivateNamespaceW || !AddDllDirectory || !RtlIpv4StringToAddressExA || !RtlIpv6StringToAddressExA || !PrivateExtractIconsW || !CalculatePopupWindowPosition || !SHGetNameFromIDList) { ck("all functions found", 0, 0); return 1; }
    bd = CreateBoundaryDescriptorW(L"EdgeProbe", 0); ck("boundary + SID", bd && AddSIDToBoundaryDescriptor(&bd, (PSID)sid), GetLastError());
    if (child) {
        SetLastError(0); ns = CreatePrivateNamespaceW(NULL, bd, L"other"); ck("child: create says exists", !ns && GetLastError() == ERROR_ALREADY_EXISTS, GetLastError());
        ns = OpenPrivateNamespaceW(bd, L"other"); ck("child: open", ns != NULL, GetLastError());
        m = OpenMutexW(SYNCHRONIZE, FALSE, L"other\\One"); ck("child: mutex through its own alias", m != NULL, GetLastError());
        SetLastError(0); m = CreateMutexW(NULL, FALSE, L"other\\One"); ck("child: mutex exists", m && GetLastError() == ERROR_ALREADY_EXISTS, GetLastError());
        m = OpenMutexW(SYNCHRONIZE, FALSE, L"One"); ck("child: not visible without namespace", !m && GetLastError() == ERROR_FILE_NOT_FOUND, GetLastError());
        fclose(f); return bad;
    }
    ns = OpenPrivateNamespaceW(bd, L"edge"); ck("open before create fails with 3", !ns && GetLastError() == ERROR_PATH_NOT_FOUND, GetLastError());
    ns = CreatePrivateNamespaceW(NULL, bd, L"edge"); ck("create", ns != NULL, GetLastError());
    m = CreateMutexW(NULL, FALSE, L"edge\\One"); ck("mutex in namespace", m != NULL, GetLastError());
    { char cl[600], me[MAX_PATH]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD x = 99; GetModuleFileNameA(NULL, me, MAX_PATH); fflush(f);
      sprintf(cl, "\"%s\" %s child", me, v[1]); if (CreateProcessA(NULL, cl, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { WaitForSingleObject(pi.hProcess, 20000); GetExitCodeProcess(pi.hProcess, &x); } ck("child", x == 0, x); }
    CloseHandle(m); ck("close", ClosePrivateNamespace(ns, 1), GetLastError()); ns = OpenPrivateNamespaceW(bd, L"edge"); ck("gone after close", !ns, GetLastError());
    { PVOID k; HMODULE h; CreateDirectoryA("C:\\EAPIDIR", NULL); CopyFileA("C:\\WINDOWS\\SYSTEM\\VERSION.DLL", "C:\\EAPIDIR\\EAPIVER.DLL", FALSE);
      h = LoadLibraryExA("EAPIVER.DLL", NULL, 0x400); ck("not found before AddDllDirectory", !h, GetLastError());
      k = AddDllDirectory(L"C:\\EAPIDIR"); ck("AddDllDirectory", k != NULL, GetLastError());
      h = LoadLibraryExA("EAPIVER.DLL", NULL, 0x400); ck("found after", h != NULL, GetLastError()); if (h) FreeLibrary(h);
      ck("RemoveDllDirectory", RemoveDllDirectory(k), 0); h = LoadLibraryExA("EAPIVER.DLL", NULL, 0x400); ck("not found after remove", !h, GetLastError()); 
      ck("missing folder refused", !AddDllDirectory(L"C:\\NODIRXX"), GetLastError()); }
    { BYTE a[16]; USHORT p; ULONG sc; LONG s;
      s = RtlIpv4StringToAddressExA("192.168.1.20:8080", TRUE, a, &p); ck("v4 with port", !s && a[0] == 192 && a[3] == 20 && p == 0x901F, p);
      s = RtlIpv4StringToAddressExA("0x7f.1", FALSE, a, &p); ck("v4 loose", !s && a[0] == 127 && a[1] == 0 && a[3] == 1 && !p, s);
      ck("v4 strict refuses it", RtlIpv4StringToAddressExA("0x7f.1", TRUE, a, &p) == (LONG)0xC000000D, 0); ck("v4 bad", RtlIpv4StringToAddressExA("1.2.3.4x", FALSE, a, &p) == (LONG)0xC000000D, 0);
      s = RtlIpv6StringToAddressExA("[fe80::1%4]:443", a, &sc, &p); ck("v6 scope port", !s && a[0] == 0xfe && a[15] == 1 && sc == 4 && p == 0xBB01, p);
      s = RtlIpv6StringToAddressExA("::1", a, &sc, &p); ck("v6 plain", !s && a[15] == 1 && !sc && !p, s); ck("v6 port needs brackets", RtlIpv6StringToAddressExA("[::1]x", a, &sc, &p) != 0, 0); }
    { HICON h[2] = {0}; UINT ids[2], n = PrivateExtractIconsW(L"C:\\WINDOWS\\EXPLORER.EXE", 0, 48, 48, h, ids, 1, 0); ICONINFO ii; BITMAP bm = {0};
      if (h[0] && GetIconInfo(h[0], &ii)) GetObjectA(ii.hbmMask, sizeof bm, &bm);
      ck("icon 48x48", n == 1 && bm.bmWidth == 48, bm.bmWidth); ck("icon count", PrivateExtractIconsW(L"C:\\WINDOWS\\EXPLORER.EXE", 0, 0, 0, NULL, NULL, 0, 0) > 1, 0);
      ck("icon file missing", PrivateExtractIconsW(L"C:\\NO.EXE", 0, 16, 16, h, ids, 1, 0) == 0xFFFFFFFF, 0); }
    { POINT at = {5000, 5000}; SIZE sz = {100, 50}; RECT r, wa; SystemParametersInfoA(SPI_GETWORKAREA, 0, &wa, 0);
      ck("popup kept on screen", CalculatePopupWindowPosition(&at, &sz, 0, NULL, &r) && r.right == wa.right && r.bottom == wa.bottom, r.right); }
    { LPITEMIDLIST pi = NULL; PWSTR n = NULL; HRESULT hr; CoInitialize(NULL); SHGetSpecialFolderLocation(NULL, CSIDL_WINDOWS == 0x24 ? CSIDL_DESKTOPDIRECTORY : 0x10, &pi);
      hr = SHGetNameFromIDList(pi, 0x80058000, &n); ck("name of folder id list", hr == 0 && n && n[1] == ':', hr); if (n) fprintf(f, "  %ls\n", n); }
    fprintf(f, "END bad %d\n", bad); fclose(f); return bad;
}
