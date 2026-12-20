/* modlist.c - MODLIST.EXE pid > out: the modules of a process (Toolhelp) with base and size - to name the module behind
 * an address seen in a debugger. A plain Windows 9x program. */
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv)
{
    DWORD pid = argc > 1 ? strtoul(argv[1], NULL, 16) : 0; MODULEENTRY32 m; HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid);
    if (s == INVALID_HANDLE_VALUE) { printf("snapshot %lu\n", GetLastError()); return 1; }
    m.dwSize = sizeof(m);
    if (Module32First(s, &m)) do printf("%08lx %08lx %s\n", (unsigned long)(ULONG_PTR)m.modBaseAddr, m.modBaseSize, m.szExePath); while (Module32Next(s, &m));
    return 0;
}
