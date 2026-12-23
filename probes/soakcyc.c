/* soakcyc.c - SOAKCYC.EXE: start and end one program again and again, with SOAKMON lines between. Plain Windows 95 program.
 *   SOAKCYC <log> <tag> <n> <every> <mode> <s> <command line...>
 * n cycles, a SOAKMON line ("<tag>_<cycle>") before the first and after every <every> cycles. Mode: wait = the program ends by itself (at
 * most <s> seconds); quit = <s> seconds after the start its visible windows get WM_CLOSE, once a second, up to 40 s; kill = TerminateProcess
 * after <s> seconds. What is left after quit or wait is terminated, children too, and counted. C:\SOAKCYC.STP stops it. */
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static DWORD g_pid; static int g_n;
static BOOL CALLBACK shut(HWND h, LPARAM l) { DWORD p; GetWindowThreadProcessId(h, &p); if (p == g_pid && IsWindowVisible(h) && !(GetWindowLongA(h, GWL_STYLE) & WS_DISABLED)) { PostMessageA(h, WM_CLOSE, 0, 0); g_n++; } return TRUE; }
static void mon(const char *log, const char *tag, int i)
{
    char c[300]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    sprintf(c, "C:\\SOMON.EXE %s %s_%d", log, tag, i);
    if (CreateProcessA(NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { WaitForSingleObject(pi.hProcess, 30000); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
    else { FILE *o = fopen(log, "a"); fprintf(o, "%s_%d SOMON: CreateProcess error %lu\n", tag, i, GetLastError()); fclose(o); }
}
static void killkids(DWORD parent, int depth)
{
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); PROCESSENTRY32 p; DWORD k[64]; int n = 0, i; p.dwSize = sizeof p;
    if (Process32First(s, &p)) do if (p.th32ParentProcessID == parent && p.th32ProcessID != parent && n < 64) k[n++] = p.th32ProcessID; while (Process32Next(s, &p));
    CloseHandle(s);
    for (i = 0; i < n; i++) { HANDLE h; if (depth < 4) killkids(k[i], depth + 1); if ((h = OpenProcess(PROCESS_TERMINATE, FALSE, k[i]))) { TerminateProcess(h, 0); CloseHandle(h); } }
}
int main(int c, char **v)
{
    int n, every, secs, i, forced = 0, failed = 0; char *cmd = GetCommandLineA(), *p, t[8], line[600]; const char *mode; DWORD t0 = GetTickCount(), sum = 0; FILE *o;
    if (c < 8) return 1;
    n = atoi(v[3]); every = atoi(v[4]); mode = v[5]; secs = atoi(v[6]); (void)t;
    sprintf(line, " %s ", mode); p = strstr(cmd, line) + 1; p = strchr(p, ' ') + 1; p = strchr(p, ' ') + 1;            /* the rest of the line as it is */
    SetErrorMode(SEM_FAILCRITICALERRORS); mon(v[1], v[2], 0);
    for (i = 1; i <= n && GetFileAttributesA("C:\\SOAKCYC.STP") == 0xFFFFFFFF; i++) {
        STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD w = WAIT_TIMEOUT, a = GetTickCount(); int k;
        lstrcpynA(line, p, sizeof line);
        if (!CreateProcessA(NULL, line, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { failed++; o = fopen(v[1], "a"); fprintf(o, "%s_%d CreateProcess error %lu\n", v[2], i, GetLastError()); fclose(o); if (failed > 3) break; Sleep(1000); continue; }
        w = WaitForSingleObject(pi.hProcess, secs * 1000); g_pid = pi.dwProcessId;
        if (w && !strcmp(mode, "quit")) for (k = 0; k < 40 && w; k++) { EnumWindows(shut, 0); w = WaitForSingleObject(pi.hProcess, 1000); }
        if (w) { if (strcmp(mode, "kill")) forced++; killkids(pi.dwProcessId, 0); TerminateProcess(pi.hProcess, 1); WaitForSingleObject(pi.hProcess, 10000); }
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess); sum += GetTickCount() - a;
        if (!(i % every)) { Sleep(4000); mon(v[1], v[2], i); }
    }
    o = fopen(v[1], "a"); fprintf(o, "%s: %d cycles, %d ended by force, %d not started, %lu ms each, windows closed %d\n", v[2], i - 1, forced, failed, sum / (i > 1 ? i - 1 : 1), g_n); fclose(o); (void)t0;
    return 0;
}
