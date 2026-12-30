/* shexe.c - SHEXE.EXE out exe verb mask paramlen: ShellExecuteExW of a program (as Microsoft Edge's updater hands off
 * to the installed copy: "/handoff ..." of ~600 characters); reports result, error, hInstApp, process. verb "-" = NULL. */
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv)
{
    SHELLEXECUTEINFOW e; static WCHAR file[MAX_PATH], verb[32], par[4096]; FILE *o; BOOL r; DWORD er; int n, i;
    if (argc < 6 || !(o = fopen(argv[1], "a"))) return 1;
    MultiByteToWideChar(CP_ACP, 0, argv[2], -1, file, MAX_PATH); MultiByteToWideChar(CP_ACP, 0, argv[3], -1, verb, 32);
    n = atoi(argv[5]); if (n > 4000) n = 4000;
    lstrcpyW(par, L"/x "); for (i = 3; i < n; i++) par[i] = 'a'; par[n] = 0;
    memset(&e, 0, sizeof(e)); e.cbSize = sizeof(e); e.fMask = strtoul(argv[4], NULL, 16);
    e.lpVerb = (verb[0] == '-' && !verb[1]) ? NULL : verb; e.lpFile = file; e.lpParameters = par; e.nShow = SW_SHOWNORMAL;
    SetLastError(0); r = ShellExecuteExW(&e); er = GetLastError();
    fprintf(o, "%s verb %s mask %s params %d: %d error %lu hInstApp %p hProcess %p\n", argv[2], argv[3], argv[4], n, r, er, (void *)e.hInstApp, (void *)e.hProcess);
    if (e.hProcess) { TerminateProcess(e.hProcess, 0); CloseHandle(e.hProcess); }
    fclose(o); return 0;
}
