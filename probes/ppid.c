/* ppid.c - PPID.EXE out: every process with its parent process id and file name (Toolhelp) */
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); PROCESSENTRY32 e; FILE *o;
    if (argc < 2 || !(o = fopen(argv[1], "w"))) return 1;
    e.dwSize = sizeof(e);
    if (Process32First(s, &e)) do fprintf(o, "%08lx parent %08lx threads %lu %s\n", e.th32ProcessID, e.th32ParentProcessID, e.cntThreads, e.szExeFile); while (Process32Next(s, &e));
    fclose(o); return 0;
}
