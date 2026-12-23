/* shcrdir.c - SHELL32 ordinal 165, SHCreateDirectory(window, path): Unicode path on NT, ANSI path on Windows 98. Writes C:\SHCRDIR.TXT
 * i686-w64-mingw32-gcc -O2 -s -o shcrdir.exe shcrdir.c -Wl,--subsystem,windows:4.0 (Windows' own) or 5.1 (through KernelEx-NG) */
#include <windows.h>
#include <stdio.h>
typedef int (WINAPI *T)(HWND, const void *); static T g;
static void t(FILE *o, const char *n, const void *p, const char *a)
{
    int r; DWORD at; SetLastError(0); r = g(NULL, p); at = GetFileAttributesA(a);
    fprintf(o, "%s: returns %d (error %lu), folder %s\n", n, r, GetLastError(), at != 0xFFFFFFFF && (at & 16) ? "there" : "MISSING");
}
int main(void)
{
    FILE *o = fopen("C:\\SHCRDIR.TXT", "w"); setbuf(o, 0); SetCurrentDirectoryA("C:\\"); CreateDirectoryA("C:\\SHCRT", NULL); SetCurrentDirectoryA("C:\\SHCRT");
    g = (T)GetProcAddress(LoadLibraryA("SHELL32.DLL"), (LPCSTR)165); fprintf(o, "ordinal 165 at %p\n", (void *)g); if (!g) return 1;
    t(o, "ANSI path, two levels", "C:\\SHCRT\\A1\\A2", "C:\\SHCRT\\A1\\A2");
    t(o, "Unicode path, two levels", L"C:\\SHCRT\\W1\\W2\\", "C:\\SHCRT\\W1\\W2");
    t(o, "Unicode path, exists already", L"C:\\SHCRT\\W1\\W2", "C:\\SHCRT\\W1\\W2");
    t(o, "Unicode path, bad drive", L"Q:\\W1", "Q:\\W1");
    fclose(o); return 0;
}
