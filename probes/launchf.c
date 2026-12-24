/* launchf.c - LAUNCHF.EXE out cmdfile: like LAUNCHW, the command line read from a file (long, with quotes) */
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    static char cmd[8192]; STARTUPINFOA si; PROCESS_INFORMATION pi; BOOL r; DWORD ec = 0, w = 0, n; FILE *o, *c;
    if (argc < 3 || !(o = fopen(argv[1], "a")) || !(c = fopen(argv[2], "rb"))) return 1;
    n = (DWORD)fread(cmd, 1, sizeof(cmd) - 1, c); cmd[n] = 0; fclose(c);
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    r = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    if (r) { w = WaitForSingleObject(pi.hProcess, 600000); GetExitCodeProcess(pi.hProcess, &ec); }
    fprintf(o, "launch (%lu chars): %d error %lu wait %lu exit %lu (%lx)\n", n, r, r ? 0 : GetLastError(), w, ec, ec);
    fclose(o); return 0;
}
