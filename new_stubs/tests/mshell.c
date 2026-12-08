/*
 * mshell.c - MSHELL.EXE: Zen 2 crash hunt. A minimal stand-in for the Windows 98 taskbar, to run instead of Explorer:
 * installs a global WH_SHELL hook (SHOOK.DLL, so USER calls a hook procedure inside every thread that shows/hides a
 * top-level window), and answers each notification like a taskbar: GetWindowTextA + GetClassNameA of the window, then
 * repaints its own "button" window (InvalidateRect + UpdateWindow -> WM_PAINT with BeginPaint/FillRect/DrawEdge/
 * ExtTextOutA/EndPaint, the flat-thunk paint calls the taskbar uses).
 *   MSHELL secs [nohook]          log C:\MSHELL.LOG
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static HWND g_btn; static char g_txt[256]; static long g_notes, g_paints;
static LRESULT CALLBACK btnproc(HWND w, UINT m, WPARAM a, LPARAM b)
{
    if (m == WM_PAINT) {
        PAINTSTRUCT ps; RECT r; HDC dc = BeginPaint(w, &ps);
        GetClientRect(w, &r); FillRect(dc, &r, GetStockObject(LTGRAY_BRUSH)); DrawEdge(dc, &r, EDGE_RAISED, BF_RECT);
        ExtTextOutA(dc, 4, 4, ETO_CLIPPED, &r, g_txt, (UINT)strlen(g_txt), NULL);
        EndPaint(w, &ps); g_paints++; return 0;
    }
    return DefWindowProcA(w, m, a, b);
}
static LRESULT CALLBACK shellproc(HWND w, UINT m, WPARAM a, LPARAM b)
{
    if (m >= WM_USER + 100 && m < WM_USER + 356) {
        char cls[64]; HWND t = (HWND)a;
        if (IsWindow(t)) { GetWindowTextA(t, g_txt, sizeof g_txt); GetClassNameA(t, cls, sizeof cls); }
        InvalidateRect(g_btn, NULL, TRUE); UpdateWindow(g_btn); g_notes++;
        return 0;
    }
    return DefWindowProcA(w, m, a, b);
}
int main(int argc, char **argv)
{
    int secs = argc > 1 ? atoi(argv[1]) : 60, hook = !(argc > 2 && !strcmp(argv[2], "nohook")); WNDCLASSA wc; MSG msg; DWORD t0;
    HMODULE dll; HOOKPROC hp = NULL; HHOOK hh = NULL; FILE *log = fopen("C:\\MSHELL.LOG", "a"); HWND sw;
    memset(&wc, 0, sizeof wc); wc.hInstance = GetModuleHandleA(NULL);
    wc.lpfnWndProc = shellproc; wc.lpszClassName = "MShellWnd"; RegisterClassA(&wc);
    wc.lpfnWndProc = btnproc; wc.lpszClassName = "MShellBtn"; RegisterClassA(&wc);
    sw = CreateWindowExA(WS_EX_TOOLWINDOW, "MShellWnd", "mini shell", WS_POPUP | WS_VISIBLE, 0, 440, 640, 40, NULL, NULL, wc.hInstance, NULL);
    g_btn = CreateWindowA("MShellBtn", "", WS_CHILD | WS_VISIBLE, 2, 2, 160, 34, sw, NULL, wc.hInstance, NULL);
    if (hook && (dll = LoadLibraryA("C:\\SHOOK.DLL")) != NULL) {
        void (WINAPI *seth)(HHOOK) = (void (WINAPI *)(HHOOK))GetProcAddress(dll, "SetHookHandle@4");
        hp = (HOOKPROC)GetProcAddress(dll, "ShellProc@12");
        if (hp) hh = SetWindowsHookExA(WH_SHELL, hp, dll, 0);
        if (seth) seth(hh);
    }
    fprintf(log, "\n##### MSHELL %d s, hook %p (proc %p)\n", secs, (void *)hh, (void *)hp); fflush(log);
    t0 = GetTickCount();
    while (GetTickCount() - t0 < (DWORD)secs * 1000) {
        if (MsgWaitForMultipleObjects(0, NULL, FALSE, 1000, QS_ALLINPUT) == WAIT_OBJECT_0)
            while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
    }
    if (hh) UnhookWindowsHookEx(hh);
    fprintf(log, "result: %ld notifications, %ld button paints\n", g_notes, g_paints); fclose(log);
    return 0;
}
