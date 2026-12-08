/*
 * winspam.c - WINSPAM.EXE: Zen 2 crash hunt. Loops what a window-list tool does: EnumWindows over all visible top-level
 * windows and their child windows, GetClassName + GetWindowText (= cross-process SendMessage WM_GETTEXT to every
 * other GUI thread, which wakes it from its message wait), GetWindowRect, GetWindowThreadProcessId.
 *   WINSPAM secs [threads] [pause_ms] [all|tray|null]   tray: only GetWindowText(Shell_TrayWnd); null: only
 *                                       SendMessageTimeout(Shell_TrayWnd, WM_NULL). Counts to C:\WINSPAM.LOG every 5 s
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_stop, g_rounds, g_calls;
static DWORD g_pause; static int g_mode; static HWND g_tray;   /* 0 all windows, 1 tray GetWindowText, 2 tray WM_NULL */

static BOOL CALLBACK child(HWND h, LPARAM l)
{
    char cls[64], txt[256]; RECT r;
    if (!IsWindowVisible(h)) return TRUE;
    GetClassNameA(h, cls, 64); txt[0] = 0; GetWindowTextA(h, txt, 256); GetWindowRect(h, &r);
    InterlockedIncrement(&g_calls);
    return TRUE;
}
static BOOL CALLBACK top(HWND h, LPARAM l)
{
    char cls[64], txt[256]; RECT r; DWORD pid;
    if (!IsWindowVisible(h)) return TRUE;
    GetClassNameA(h, cls, 64); txt[0] = 0; GetWindowTextA(h, txt, 256); GetWindowRect(h, &r);
    GetWindowThreadProcessId(h, &pid);
    InterlockedIncrement(&g_calls);
    EnumChildWindows(h, child, 0);
    return TRUE;
}
static DWORD WINAPI spam(LPVOID p)
{
    (void)p;
    char txt[256]; DWORD r;
    while (!g_stop) {
        if (g_mode == 0) EnumWindows(top, 0);
        else if (g_mode == 1) { GetWindowTextA(g_tray, txt, 256); InterlockedIncrement(&g_calls); }
        else { SendMessageTimeoutA(g_tray, WM_NULL, 0, 0, SMTO_NORMAL, 1000, &r); InterlockedIncrement(&g_calls); }
        InterlockedIncrement(&g_rounds); if (g_pause) Sleep(g_pause);
    }
    return 0;
}
int main(int argc, char **argv)
{
    int secs = argc > 1 ? atoi(argv[1]) : 60, nt = argc > 2 ? atoi(argv[2]) : 1, i; HANDLE h[8]; DWORD tid, t0;
    FILE *log = fopen("C:\\WINSPAM.LOG", "a");
    g_pause = argc > 3 ? strtoul(argv[3], NULL, 10) : 0;
    g_mode = argc > 4 ? (!strcmp(argv[4], "tray") ? 1 : !strcmp(argv[4], "null") ? 2 : 0) : 0;
    g_tray = FindWindowA("Shell_TrayWnd", NULL);
    if (nt < 1) nt = 1;
    if (nt > 8) nt = 8;
    fprintf(log, "\n##### WINSPAM %d s, %d thread(s), pause %lu ms\n", secs, nt, g_pause); fflush(log);
    for (i = 0; i < nt; i++) h[i] = CreateThread(NULL, 0, spam, NULL, 0, &tid);
    t0 = GetTickCount();
    while (GetTickCount() - t0 < (DWORD)secs * 1000) {
        Sleep(5000); fprintf(log, "  %3lu s: %ld rounds, %ld windows queried\n", (GetTickCount() - t0) / 1000, g_rounds, g_calls); fflush(log);
    }
    g_stop = 1; WaitForMultipleObjects(nt, h, TRUE, 5000);
    fprintf(log, "result: %ld rounds, %ld windows queried\n", g_rounds, g_calls); fclose(log);
    return 0;
}
