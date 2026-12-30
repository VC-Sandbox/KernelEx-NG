/*
 * xsendtst.c - XSENDTST.EXE: minimal reproducer attempt for the Windows 98 crash on AMD Zen 2 without Explorer.
 * Thread A owns a tool window (no taskbar button) and toggles it with ShowWindow(SW_SHOWNOACTIVATE/SW_HIDE);
 * thread B plays the taskbar's part and sends A's window cross-thread messages the way the taskbar does when a
 * window appears or disappears (WM_GETTEXT, WM_GETICON via SendMessageTimeout, GetWindowTextA).
 *
 *   XSENDTST secs [mode] [mask]   mode: both (default) | toggle (A only) | send (B only, window kept visible);
 *                                 append "tb" (bothtb, toggletb) for a normal window WITH a taskbar button
 *   mask (hex, default F): 1 SendMessageTimeout WM_GETTEXT, 2 SendMessageTimeout WM_GETICON, 4 GetWindowTextA, 8 SendMessageA WM_NULL
 * Counts go to C:\XSENDTST.LOG every 5 s.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_stop, g_toggles, g_sends;
static unsigned g_mask = 15;
static HWND g_wnd;
static HANDLE g_ready;
static int g_taskbar;   /* "tb" in the mode: a normal window with a taskbar button (Explorer gets shell notifications) */
static FILE *g_log;

static LRESULT CALLBACK wp(HWND w, UINT m, WPARAM a, LPARAM b) { return DefWindowProcA(w, m, a, b); }

static DWORD WINAPI thread_a(LPVOID p)
{
    const char *mode = p; MSG msg; WNDCLASSA wc; int vis = 0;
    memset(&wc, 0, sizeof(wc)); wc.lpfnWndProc = wp; wc.hInstance = GetModuleHandleA(NULL); wc.lpszClassName = "XSendTst";
    RegisterClassA(&wc);
    g_wnd = CreateWindowExA(g_taskbar ? WS_EX_APPWINDOW : WS_EX_TOOLWINDOW, "XSendTst", "xsend target", WS_OVERLAPPED | WS_CAPTION, 200, 200, 120, 80, NULL, NULL, wc.hInstance, NULL);
    if (!strcmp(mode, "send")) ShowWindow(g_wnd, SW_SHOWNOACTIVATE);
    SetEvent(g_ready);
    while (!g_stop) {
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
        if (strcmp(mode, "send")) { ShowWindow(g_wnd, vis ? SW_HIDE : SW_SHOWNOACTIVATE); vis = !vis; InterlockedIncrement(&g_toggles); }
        else Sleep(1);
    }
    DestroyWindow(g_wnd);
    return 0;
}

static DWORD WINAPI thread_b(LPVOID p)
{
    char buf[128]; DWORD r;
    (void)p;
    WaitForSingleObject(g_ready, INFINITE);
    while (!g_stop) {
        if (g_mask & 1) SendMessageTimeoutA(g_wnd, WM_GETTEXT, sizeof(buf), (LPARAM)buf, SMTO_ABORTIFHUNG, 500, &r);
        if (g_mask & 2) SendMessageTimeoutA(g_wnd, WM_GETICON, ICON_SMALL, 0, SMTO_ABORTIFHUNG, 500, &r);
        if (g_mask & 4) GetWindowTextA(g_wnd, buf, sizeof(buf));
        if (g_mask & 8) SendMessageA(g_wnd, WM_NULL, 0, 0);
        InterlockedIncrement(&g_sends);
    }
    return 0;
}

int main(int argc, char **argv)
{
    int secs = argc > 1 ? atoi(argv[1]) : 60; const char *mode = argc > 2 ? argv[2] : "both";
    static char mbuf[32]; size_t ml;
    if (argc > 3) g_mask = strtoul(argv[3], NULL, 16);   /* which cross-thread calls thread B makes */
    strncpy(mbuf, mode, sizeof mbuf - 1); ml = strlen(mbuf);
    if (ml > 2 && !strcmp(mbuf + ml - 2, "tb")) { g_taskbar = 1; mbuf[ml - 2] = 0; }
    mode = mbuf;
    HANDLE ha, hb = NULL; DWORD tid, t0; SYSTEMTIME t;
    g_log = fopen("C:\\XSENDTST.LOG", "a"); GetLocalTime(&t);
    fprintf(g_log, "\n##### XSENDTST %02d:%02d:%02d mode %s %d s\n", t.wHour, t.wMinute, t.wSecond, mode, secs); fflush(g_log);
    g_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    ha = CreateThread(NULL, 0, thread_a, (LPVOID)mode, 0, &tid);                 /* 9x: lpThreadId required */
    if (strcmp(mode, "toggle")) hb = CreateThread(NULL, 0, thread_b, NULL, 0, &tid);
    else SetEvent(g_ready);
    t0 = GetTickCount();
    while (GetTickCount() - t0 < (DWORD)secs * 1000) {
        Sleep(5000);
        fprintf(g_log, "  %3lu s: %ld toggles, %ld send rounds\n", (GetTickCount() - t0) / 1000, g_toggles, g_sends); fflush(g_log);
    }
    g_stop = 1;
    WaitForSingleObject(ha, 3000); if (hb) WaitForSingleObject(hb, 3000);
    fprintf(g_log, "result: %ld toggles, %ld send rounds\n", g_toggles, g_sends); fclose(g_log);
    return 0;
}
