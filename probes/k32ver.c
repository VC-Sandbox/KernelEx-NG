/* k32ver.c - K32VER.EXE out: file version of kernel32.dll as a program sees it that imports no api-ms-win-* DLL (msedge.exe),
 * next to GetVersionEx: both must name the same Windows under an NT profile. */
#include <windows.h>
#include <stdio.h>
int main(int c, char **v)
{
    OSVERSIONINFOA o = { sizeof o }; DWORD h, n = GetFileVersionInfoSizeW(L"kernel32.dll", &h); void *b = malloc(n + 16); VS_FIXEDFILEINFO *f = NULL; UINT l; FILE *t = fopen(c > 1 ? v[1] : "C:\\K32V.TXT", "w");
    GetVersionExA(&o); fprintf(t, "GetVersionEx %lu.%lu.%lu platform %lu\n", o.dwMajorVersion, o.dwMinorVersion, o.dwBuildNumber & 0xFFFF, o.dwPlatformId);
    if (GetFileVersionInfoW(L"kernel32.dll", 0, n, b) && VerQueryValueW(b, L"\\", (void **)&f, &l) && f) fprintf(t, "kernel32.dll %lu.%lu.%lu\n", f->dwFileVersionMS >> 16, f->dwFileVersionMS & 0xFFFF, f->dwFileVersionLS >> 16);
    else fprintf(t, "no version info, size %lu error %lu\n", n, GetLastError());
    fprintf(t, "api-ms-win-core-sysinfo loaded: %d\n", GetModuleHandleA("api-ms-win-core-sysinfo-l1-1-0.dll") != NULL); fclose(t); return 0;
}
