/* modlist: lists the modules of every process whose EXE name contains the given text (Toolhelp; works on 9x).
   Usage: modlist <name> [outfile]  (default modlist.txt). Used to see which DLLs a stuck process has loaded. */
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv)
{
    const char *want = argc > 1 ? argv[1] : "MYPAL";
    FILE *f = fopen(argc > 2 ? argv[2] : "modlist.txt", "w");
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32 pe; pe.dwSize = sizeof pe;
    if (!f || s == INVALID_HANDLE_VALUE) return 1;
    if (Process32First(s, &pe)) do {
        char up[MAX_PATH]; lstrcpynA(up, pe.szExeFile, MAX_PATH); CharUpperA(up);
        if (strstr(up, want)) {
            HANDLE m = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pe.th32ProcessID);
            MODULEENTRY32 me; me.dwSize = sizeof me;
            fprintf(f, "process %08lx threads %lu %s\n", pe.th32ProcessID, pe.cntThreads, pe.szExeFile);
            if (m != INVALID_HANDLE_VALUE && Module32First(m, &me)) do
                fprintf(f, "  %08lx %8lx glbl %3lu proc %3lu %s\n", (DWORD)me.modBaseAddr, me.modBaseSize,
                        me.GlblcntUsage, me.ProccntUsage, me.szExePath);
            while (Module32Next(m, &me));
            if (m != INVALID_HANDLE_VALUE) CloseHandle(m);
        }
    } while (Process32Next(s, &pe));
    CloseHandle(s); fclose(f);
    return 0;
}
