/* loaddll.c - LOADDLL.EXE dll...: LoadLibrary each DLL and print the module or the error (with DllMain run). Build as
 * a 4.0 (Windows 9x program, as msiexec) and a 5.1 (kexnt) program to compare. */
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    int i;
    for (i = 1; i < argc; i++) { HMODULE m; SetLastError(0); m = LoadLibraryA(argv[i]); printf("%s -> %p error %lu\n", argv[i], (void *)m, m ? 0 : GetLastError()); }
    return 0;
}
