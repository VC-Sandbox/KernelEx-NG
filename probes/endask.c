/* endask.c - ENDASK.EXE [out]: every top-level window with process, thread, class and title, and whether it answers a message
 * within 2 s (plain Windows 98 program). At shutdown Windows 98 sends WM_QUERYENDSESSION to each of them, hidden ones too, and
 * one that does not answer brings the box "This program is not responding" with the window's title. */
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>
static FILE *f; static int bad;
static BOOL CALLBACK top(HWND h, LPARAM all)
{
    char c[80] = "", t[60] = "", exe[MAX_PATH] = "?"; DWORD pid = 0, tid = GetWindowThreadProcessId(h, &pid), r = 0, t0 = GetTickCount(); PROCESSENTRY32 pe; HANDLE sn; BOOL ok;
    GetClassNameA(h, c, 80);
    ok = SendMessageTimeoutA(h, WM_NULL, 0, 0, SMTO_NORMAL, 2000, &r) != 0; if (ok) GetWindowTextA(h, t, 60);
    if (ok && !all) return TRUE;
    sn = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); pe.dwSize = sizeof pe;
    if (Process32First(sn, &pe)) do if (pe.th32ProcessID == pid) { char *b = strrchr(pe.szExeFile, '\\'); strcpy(exe, b ? b + 1 : pe.szExeFile); } while (Process32Next(sn, &pe));
    CloseHandle(sn);
    fprintf(f, "%s %08lx pid %08lx tid %08lx %-13s vis %d own %08lx %-44s \"%s\" %lu ms\n", ok ? "ok  " : "DEAD", (DWORD)h, pid, tid, exe, IsWindowVisible(h), (DWORD)GetWindow(h, GW_OWNER), c, t, GetTickCount() - t0);
    if (!ok) bad++;
    return TRUE;
}
int main(int c, char **v) { f = c > 1 ? fopen(v[1], "w") : stdout; if (!f) return 9; EnumWindows(top, c > 2); fprintf(f, "%d do not answer\n", bad); fclose(f); return bad; }
