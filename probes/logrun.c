/* logrun: logrun <outfile> <command line...> - starts the command with stdout AND stderr going to <outfile>
   (STARTF_USESTDHANDLES, inherited handle) and waits. Used to read a GUI program's dump()/printf_stderr output
   on Windows 98 (Mypal's toolkit.asyncshutdown.log during a shutdown freeze). */
#include <windows.h>
#include <string.h>
int main(int argc, char **argv)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; STARTUPINFOA si; PROCESS_INFORMATION pi;
    char *cmd = GetCommandLineA(), *p; int q = 0, skip = 2; HANDLE f;
    if (argc < 3) return 2;
    for (p = cmd; *p && skip; p++) {          /* skip program name and outfile, keep the rest verbatim */
        if (*p == '"') q = !q;
        else if (*p == ' ' && !q) { while (p[1] == ' ') p++; skip--; }
    }
    f = CreateFileA(argv[1], GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, CREATE_ALWAYS, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return 3;
    memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE); si.hStdOutput = f; si.hStdError = f;
    if (!CreateProcessA(NULL, p, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) return 4;
    CloseHandle(f); CloseHandle(pi.hThread);
    WaitForSingleObject(pi.hProcess, INFINITE); CloseHandle(pi.hProcess);
    return 0;
}
