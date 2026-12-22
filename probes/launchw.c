/* launchw.c - LAUNCHW.EXE out "command line": CreateProcessA(NULL, cmd) and waits up to 60 s; logs result + exit code.
 * Copied to a path a KernelEx rule matches, it shows what a child of a program with that profile gets. */
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    STARTUPINFOA si; PROCESS_INFORMATION pi; BOOL r; DWORD ec = 0, w = 0; FILE *o;
    if (argc < 3 || !(o = fopen(argv[1], "a"))) return 1;
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    r = CreateProcessA(NULL, argv[2], NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    if (r) { w = WaitForSingleObject(pi.hProcess, 60000); GetExitCodeProcess(pi.hProcess, &ec); }
    fprintf(o, "launch [%s]: %d error %lu wait %lu exit %lu\n", argv[2], r, r ? 0 : GetLastError(), w, ec);
    fclose(o); return 0;
}
