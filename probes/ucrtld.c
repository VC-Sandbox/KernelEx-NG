/* ucrtld.c - UCRTLD <dll>: LoadLibraryA of one DLL (a program's own ucrtbase.dll), with the error and the Windows
 * version this process is shown. Built for NT 6.0 so that KernelEx-NG treats it as a modern program. */
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    OSVERSIONINFOA v; HMODULE h; v.dwOSVersionInfoSize = sizeof(v); GetVersionExA(&v);
    printf("version %lu.%lu.%lu platform %lu\n", v.dwMajorVersion, v.dwMinorVersion, v.dwBuildNumber, v.dwPlatformId);
    SetLastError(0); h = LoadLibraryA(argc > 1 ? argv[1] : "ucrtbase.dll");
    printf("LoadLibrary %s = %p error %lu\n", argc > 1 ? argv[1] : "ucrtbase.dll", (void *)h, GetLastError());
    if (h) printf("_initialize_onexit_table %p\n", (void *)GetProcAddress(h, "_initialize_onexit_table"));
    return 0;
}
