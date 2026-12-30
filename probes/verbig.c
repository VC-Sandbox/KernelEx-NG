/* verbig.c - VERBIG.EXE out file: GetFileVersionInfo(Size)(Ex) on a large EXE while the memory all Windows 98 programs share is short */
#include <windows.h>
#include <stdio.h>
int main(int c, char **v)
{
    FILE *o = fopen(v[1], "w"); WCHAR w[MAX_PATH]; DWORD h = 0, n, m; BYTE *b; HMODULE l; HMODULE V = LoadLibraryA("version.dll"); WORD *tr; UINT tl;
    DWORD (WINAPI *szx)(DWORD, LPCWSTR, LPDWORD) = (void *)GetProcAddress(V, "GetFileVersionInfoSizeExW"); BOOL (WINAPI *gx)(DWORD, LPCWSTR, DWORD, DWORD, PVOID) = (void *)GetProcAddress(V, "GetFileVersionInfoExW");
    MultiByteToWideChar(CP_ACP, 0, v[2], -1, w, MAX_PATH);
    SetLastError(0); n = GetFileVersionInfoSizeA(v[2], &h); fprintf(o, "SizeA %lu error %lu\n", n, GetLastError());
    SetLastError(0); m = GetFileVersionInfoSizeW(w, &h); fprintf(o, "SizeW %lu error %lu\n", m, GetLastError());
    if (szx) { SetLastError(0); n = szx(2, w, &h); fprintf(o, "SizeExW %lu error %lu\n", n, GetLastError()); }
    if (m || n) { b = calloc(1, 65536); SetLastError(0); h = gx ? gx(2, w, 0, m ? m : n, b) : GetFileVersionInfoW(w, 0, m ? m : n, b); fprintf(o, "Info %lu error %lu\n", h, GetLastError());
        h = VerQueryValueW(b, L"\\VarFileInfo\\Translation", (void **)&tr, &tl); fprintf(o, "translation %lu len %u %04x %04x\n", h, tl, h && tl ? tr[0] : 0, h && tl ? tr[1] : 0); }
    SetLastError(0); l = LoadLibraryExA(v[2], NULL, 2); fprintf(o, "LoadLibraryEx datafile %p error %lu\n", l, GetLastError());
    fclose(o); return 0;
}
