/* dblslash.c - DBLSLASH.EXE out: the folder check of Mozilla's setup (NSIS CanWriteToInstallDir): the same calls with "folder\" and with
   "folder\\" (its folder already ends in a backslash and the script adds one). Windows NT treats both alike. Also the known folders it asks for. */
#include <windows.h>
#include <stdio.h>
#include <shlobj.h>
static FILE *o; static int bad;
static void r(const char *n, int ok, DWORD e, const WCHAR *w) { fprintf(o, "%s %-34s error %lu  %ls\n", ok ? "ok  " : "FAIL", n, ok ? 0 : e, w ? w : L""); if (!ok) bad++; fflush(o); }
static int ex(const WCHAR *p) { WIN32_FIND_DATAW d; HANDLE h = FindFirstFileW(p, &d); if (h == INVALID_HANDLE_VALUE) return 0; FindClose(h); return 1; }
static void set(const WCHAR *root, const WCHAR *tail) {
    WCHAR d[300], t[300]; int k; fprintf(o, "--- %ls%ls\n", root, tail);
    wsprintfW(d, L"%s", root); CreateDirectoryW(d, 0); wsprintfW(d, L"%s%s", root, tail);
    t[0] = 0; SetLastError(0); k = GetTempFileNameW(d, L"nst", 0, t); r("GetTempFileNameW", k != 0, GetLastError(), t);
    if (!k) wsprintfW(t, L"%snst1.tmp", d);
    SetLastError(0); k = ex(t); r("FindFirstFileW finds the file", k, GetLastError(), 0);
    SetLastError(0); k = GetFileAttributesW(t) != 0xFFFFFFFF; r("GetFileAttributesW", k, GetLastError(), 0);
    SetLastError(0); k = DeleteFileW(t); r("DeleteFileW", k, GetLastError(), 0); r("file is gone", !ex(t), 0, 0);
    SetLastError(0); k = CreateDirectoryW(t, 0); r("CreateDirectoryW", k, GetLastError(), 0); SetLastError(0); k = ex(t); r("folder is found", k, GetLastError(), 0);
    SetLastError(0); k = RemoveDirectoryW(t); r("RemoveDirectoryW", k, GetLastError(), 0); r("folder is gone", !ex(t), 0, 0);
    SetLastError(0); k = CreateDirectoryW(d, 0); r("CreateDirectoryW existing: 183", !k && GetLastError() == 183, GetLastError(), 0);
    SetLastError(0); k = RemoveDirectoryW(d); r("RemoveDirectoryW of the folder", k, GetLastError(), 0); RemoveDirectoryW(root);
}
int main(int c, char **v) {
    typedef HRESULT (WINAPI *KF)(const GUID *, DWORD, HANDLE, WCHAR **); typedef HRESULT (WINAPI *SF)(HWND, int, HANDLE, DWORD, WCHAR *);
    static const GUID la = {0xF1B32785,0x6FBA,0x4FCF,{0x9D,0x55,0x7B,0x8E,0x7F,0x15,0x70,0x91}}; HMODULE s = LoadLibraryA("shell32.dll");
    KF kf = (KF)GetProcAddress(s, "SHGetKnownFolderPath"); SF sf = (SF)GetProcAddress(s, "SHGetFolderPathW"); WCHAR *p = 0, b[300]; HRESULT h;
    o = fopen(c > 1 ? v[1] : "C:\\DS.TXT", "w"); if (!o) return 1;
    set(L"C:\\Program Files\\KxDs Test", L"\\"); set(L"C:\\Program Files\\KxDs Test", L"\\\\");
    if (kf) { h = kf(&la, 0, 0, &p); r("SHGetKnownFolderPath LocalAppData", h == 0 && p && *p, h, p); } else r("SHGetKnownFolderPath missing", 0, 0, 0);
    b[0] = 0; h = sf(0, 0x1c, 0, 0, b); r("SHGetFolderPathW 1c", h == 0 && b[0], h, b); b[0] = 0; h = sf(0, 0x801c, 0, 0, b); r("SHGetFolderPathW 801c", h == 0 && b[0], h, b);
    fprintf(o, "%d failed\n", bad); fclose(o); return bad;
}
