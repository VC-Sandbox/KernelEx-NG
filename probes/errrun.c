/* errrun.c - ERRRUN.EXE <out.txt> <command line>: run a program with its stdout and stderr redirected to a file
 * (Gecko's printf_stderr layer dumps, for example), wait for it, print nothing. Windows 95 program. */
#include <windows.h>
#include <string.h>
int WINAPI WinMain(HINSTANCE a, HINSTANCE b, LPSTR cmd, int show)
{
    char out[MAX_PATH], *p = cmd; int i = 0; SECURITY_ATTRIBUTES sa; HANDLE f; STARTUPINFOA si; PROCESS_INFORMATION pi;
    while (*p == ' ') p++;
    while (*p && *p != ' ' && i < MAX_PATH - 1) out[i++] = *p++;
    out[i] = 0; while (*p == ' ') p++;
    sa.nLength = sizeof(sa); sa.lpSecurityDescriptor = NULL; sa.bInheritHandle = TRUE;
    f = CreateFileA(out, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, CREATE_ALWAYS, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return 1;
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si); si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE); si.hStdOutput = f; si.hStdError = f;
    if (!CreateProcessA(NULL, p, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) return 2;
    WaitForSingleObject(pi.hProcess, INFINITE); CloseHandle(f); return 0;
}
