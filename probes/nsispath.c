/* nsispath.c - NSISPATH.EXE out: what Mozilla's setup asks for its folder: SHGetSpecialFolderPathW(LOCAL_APPDATA) and its GetLongPath steps
   (NSIS GetFullPathName: GetFullPathNameW, then the last part as FindFirstFileW spells it) for an installed copy's path. */
#include <windows.h>
#include <stdio.h>
#include <shlobj.h>
static FILE *o;
static void full(const WCHAR *in) {
    WCHAR b[1024], *f = 0; WIN32_FIND_DATAW d; HANDLE h; DWORD n, e; SetLastError(0); b[0] = 0; n = GetFullPathNameW(in, 1024, b, &f); e = GetLastError();
    fprintf(o, "GetFullPathNameW(\"%ls\") = %lu \"%ls\" file part %d error %lu", in, n, b, f ? (int)(f - b) : -1, e);
    SetLastError(0); h = FindFirstFileW(b, &d); if (h != INVALID_HANDLE_VALUE) { fprintf(o, "  found \"%ls\"", d.cFileName); FindClose(h); } else fprintf(o, "  not found, error %lu", GetLastError());
    SetLastError(0); n = GetShortPathNameW(b, b, 1024); fprintf(o, "  short %lu \"%ls\" error %lu\n", n, b, GetLastError()); fflush(o);
}
int main(int c, char **v) {
    static const int id[] = { 0x02, 0x1a, 0x1c, 0x23, 0x26, 0x2a, 0x801c }; int i; WCHAR b[MAX_PATH]; BOOL k;
    o = fopen(c > 1 ? v[1] : "C:\\NP.TXT", "w"); if (!o) return 1;
    for (i = 0; i < 7; i++) { b[0] = 0; SetLastError(0); k = SHGetSpecialFolderPathW(0, b, id[i], 0); fprintf(o, "SHGetSpecialFolderPathW(%x) = %d \"%ls\" error %lu\n", id[i], k, b, GetLastError()); }
    full(L"C:\\Program Files\\Mozilla Firefox\\firefox.exe"); full(L"C:"); full(L"C:\\"); full(L"C:\\\\Program Files"); full(L"C:\\Program Files"); full(L"C:\\Program Files\\Mozilla Firefox"); full(L"C:\\Program Files\\Mozilla Firefox\\"); full(L"C:\\Program Files\\Mozilla Firefox\\nothere.exe");
    fclose(o); return 0;
}
