/* SUSPTERM <out>: does Windows 98 finish a process that is terminated while one of its threads is suspended? */
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>
static DWORD WINAPI idle(LPVOID p) { (void)p; for (;;) Sleep(1000); }
static int alive(DWORD pid, DWORD *thr)
{
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); PROCESSENTRY32 pe; int r = 0; pe.dwSize = sizeof(pe);
    if (Process32First(s, &pe)) do if (pe.th32ProcessID == pid) { r = 1; *thr = pe.cntThreads; } while (Process32Next(s, &pe));
    CloseHandle(s); return r;
}
int main(int argc, char **argv)
{
    char path[MAX_PATH], cmd[MAX_PATH + 32]; STARTUPINFOA si; PROCESS_INFORMATION pi; FILE *f; DWORD thr = 0, x; int i;
    if (argc > 1 && !strcmp(argv[1], "selfsusp")) {          /* child: a suspended thread, then TerminateProcess(self) */
        HANDLE t = CreateThread(NULL, 0, idle, NULL, CREATE_SUSPENDED, &x); (void)t; Sleep(300);
        TerminateProcess(GetCurrentProcess(), 0); return 1;
    }
    if (argc > 1 && !strcmp(argv[1], "selfrun")) {           /* child: a running thread, then TerminateProcess(self) */
        HANDLE t = CreateThread(NULL, 0, idle, NULL, 0, &x); (void)t; Sleep(300);
        TerminateProcess(GetCurrentProcess(), 0); return 1;
    }
    if (argc > 1 && !strcmp(argv[1], "sleep")) { Sleep(60000); return 0; }
    f = fopen(argv[1], "w"); GetModuleFileNameA(NULL, path, MAX_PATH);
    {   const char *modes[] = { "selfrun", "selfsusp" };
        for (i = 0; i < 2; i++) {
            sprintf(cmd, "\"%s\" %s", path, modes[i]); memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
            CreateProcessA(path, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
            WaitForSingleObject(pi.hProcess, 5000); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); Sleep(1500);
            fprintf(f, "%-9s child %08lx: %s (threads %lu)\n", modes[i], pi.dwProcessId, alive(pi.dwProcessId, &thr) ? "STILL LISTED" : "gone", thr);
        }
    }
    /* parent ends a child that was created suspended and never resumed */
    sprintf(cmd, "\"%s\" sleep", path); memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    CreateProcessA(path, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
    Sleep(300); x = TerminateProcess(pi.hProcess, 1); WaitForSingleObject(pi.hProcess, 3000);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); Sleep(1500);
    fprintf(f, "suspended child terminated by parent (TerminateProcess %lu) %08lx: %s (threads %lu)\n", x, pi.dwProcessId, alive(pi.dwProcessId, &thr) ? "STILL LISTED" : "gone", thr);
    /* same, child resumed first */
    CreateProcessA(path, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
    ResumeThread(pi.hThread); Sleep(300); x = TerminateProcess(pi.hProcess, 1); WaitForSingleObject(pi.hProcess, 3000);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); Sleep(1500);
    fprintf(f, "resumed child terminated by parent (TerminateProcess %lu) %08lx: %s (threads %lu)\n", x, pi.dwProcessId, alive(pi.dwProcessId, &thr) ? "STILL LISTED" : "gone", thr);
    fclose(f); return 0;
}
