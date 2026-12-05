/* loaddll.c - LOADDLL.EXE dll...: LoadLibrary each DLL and print the module or the error (with DllMain run);
 * "-name" frees a loaded module, "?name" shows whether a module is still loaded and mapped. Build as
 * a 4.0 (Windows 9x program, as msiexec) and a 5.1 (kexnt) program to compare. */
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    int i;
    for (i = 1; i < argc; i++) {
        HMODULE m;
        if (argv[i][0] == '-') { m = GetModuleHandleA(argv[i] + 1); printf("FreeLibrary %s (%p) -> %d\n", argv[i] + 1, (void *)m, m ? FreeLibrary(m) : -1); continue; }
        if (argv[i][0] == '?') { m = GetModuleHandleA(argv[i] + 1); printf("module %s = %p%s\n", argv[i] + 1, (void *)m, m && IsBadReadPtr(m, 2) ? " (NOT MAPPED)" : ""); continue; }
 SetLastError(0); m = LoadLibraryA(argv[i]); printf("%s -> %p error %lu\n", argv[i], (void *)m, m ? 0 : GetLastError()); }
    return 0;
}
