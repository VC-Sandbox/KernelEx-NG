/* runmsi.c - RUNMSI.EXE "command line": CreateProcessW of the command line from an NT program (kexnt rewrites msiexec
 * command lines for Windows Installer 2.0, msicompat_ext.c), waits, prints the exit code. */
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    WCHAR cmd[2048]; STARTUPINFOW si; PROCESS_INFORMATION pi; DWORD ec = 0;
    if (argc < 2) return 2;
    MultiByteToWideChar(CP_ACP, 0, strchr(GetCommandLineA() + 1, ' ') + 1, -1, cmd, 2048);
    ZeroMemory(&si, sizeof si); si.cb = sizeof si;
    printf("start\n"); fflush(stdout);
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { printf("CreateProcess error %lu\n", GetLastError()); return 1; }
    WaitForSingleObject(pi.hProcess, INFINITE); GetExitCodeProcess(pi.hProcess, &ec);
    printf("exit code %lu\n", ec);
    return 0;
}
