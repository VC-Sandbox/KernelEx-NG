/* xwnd.c - what one process may do with another process' window: SetWindowLong(GWL_STYLE), SetParent, SetWindowPos,
 * ShowWindow, UpdateWindow - the calls Office 2010's Protected View makes on its sandboxed process' window (MSO.DLL).
 * "xwnd" starts itself as the window's owner. Results: C:\XWND.TXT. Build: -march=i686, subsystem 4.0. */
#include <windows.h>
#include <stdio.h>
static FILE *o; static char g_log[2000]; static HWND g_w;
static LRESULT CALLBACK wp(HWND w, UINT m, WPARAM a, LPARAM b)
{
    if (m == WM_STYLECHANGING || m == WM_STYLECHANGED) { STYLESTRUCT *s = (STYLESTRUCT *)b; char t[120];
        sprintf(t, "  owner got %s index %d old %08lx new %08lx\n", m == WM_STYLECHANGING ? "WM_STYLECHANGING" : "WM_STYLECHANGED", (int)a, s->styleOld, s->styleNew); lstrcatA(g_log, t); }
    if (m == WM_USER + 5) { FILE *f = fopen("C:\\XWNDC.TXT", "w"); fputs(g_log, f); fprintf(f, "  owner: style %08lx parent %08lx visible %d\n", GetWindowLongA(w, GWL_STYLE), (DWORD)GetParent(w), IsWindowVisible(w)); fclose(f); return 77; }
    if (m == WM_DESTROY) PostQuitMessage(0);
    return DefWindowProcA(w, m, a, b);
}
static void cls(const char *n) { WNDCLASSA c; memset(&c, 0, sizeof c); c.lpfnWndProc = wp; c.hInstance = GetModuleHandleA(NULL); c.lpszClassName = n; c.cbWndExtra = 8; c.hbrBackground = (HBRUSH)6; RegisterClassA(&c); }
int main(int ac, char **av)
{
    MSG m; HWND p, w = NULL; int i; LONG st, r; DWORD pid; STARTUPINFOA si; PROCESS_INFORMATION pi; char me[MAX_PATH], c[MAX_PATH + 20];
    if (ac > 1 && !strcmp(av[1], "owner")) {
        cls("XWNDOWNER"); g_w = CreateWindowExA(0, "XWNDOWNER", "owner", WS_OVERLAPPED | WS_CLIPSIBLINGS | WS_CLIPCHILDREN | WS_VISIBLE, 10, 10, 200, 100, NULL, NULL, GetModuleHandleA(NULL), NULL);
        while (GetMessageA(&m, NULL, 0, 0) > 0) { TranslateMessage(&m); DispatchMessageA(&m); } return 0; }
    o = fopen("C:\\XWND.TXT", "w"); GetModuleFileNameA(NULL, me, MAX_PATH); sprintf(c, "\"%s\" owner", me);
    memset(&si, 0, sizeof si); si.cb = sizeof si; CreateProcessA(NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    cls("XWNDPARENT"); p = CreateWindowExA(0, "XWNDPARENT", "parent", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 100, 100, 400, 300, NULL, NULL, GetModuleHandleA(NULL), NULL);
    for (i = 0; i < 50 && !w; i++) { Sleep(100); while (PeekMessageA(&m, NULL, 0, 0, 1)) DispatchMessageA(&m); w = FindWindowA("XWNDOWNER", NULL); }
    GetWindowThreadProcessId(w, &pid); fprintf(o, "window %08lx pid matches %d\n", (DWORD)w, pid == pi.dwProcessId);
    st = GetWindowLongA(w, GWL_STYLE);
    SetLastError(0); r = SetWindowLongW(w, GWL_STYLE, (st & 0x3f30ffff) | WS_CHILD); fprintf(o, "SetWindowLongW(GWL_STYLE) %08lx (was %08lx) err %lu, style now %08lx\n", r, st, GetLastError(), GetWindowLongA(w, GWL_STYLE));
    SetLastError(0); r = SetWindowLongA(w, GWL_STYLE, (st & 0x3f30ffff) | WS_CHILD); fprintf(o, "SetWindowLongA(GWL_STYLE) %08lx err %lu, style now %08lx\n", r, GetLastError(), GetWindowLongA(w, GWL_STYLE));
    SetLastError(0); r = SetWindowLongA(w, GWL_EXSTYLE, 0x20000); fprintf(o, "SetWindowLongA(GWL_EXSTYLE) %08lx err %lu now %08lx\n", r, GetLastError(), GetWindowLongA(w, GWL_EXSTYLE));
    SetLastError(0); r = SetWindowLongA(w, GWL_USERDATA, 0x1234); fprintf(o, "SetWindowLongA(GWL_USERDATA) %08lx err %lu now %08lx\n", r, GetLastError(), GetWindowLongA(w, GWL_USERDATA));
    SetLastError(0); r = SetWindowLongA(w, 0, 0x4321); fprintf(o, "SetWindowLongA(0) %08lx err %lu now %08lx\n", r, GetLastError(), GetWindowLongA(w, 0));
    SetLastError(0); r = SetWindowLongA(w, GWL_WNDPROC, 0x401000); fprintf(o, "SetWindowLongA(GWL_WNDPROC) %08lx err %lu\n", r, GetLastError());
    SetLastError(0); r = (LONG)SetParent(w, p); fprintf(o, "SetParent %08lx err %lu, parent now %08lx (wanted %08lx)\n", r, GetLastError(), (DWORD)GetParent(w), (DWORD)p);
    SetLastError(0); r = SetWindowPos(w, NULL, 0, 0, 300, 200, 0x374); fprintf(o, "SetWindowPos %ld err %lu\n", r, GetLastError());
    SetLastError(0); r = ShowWindow(w, 5); fprintf(o, "ShowWindow %ld err %lu\n", r, GetLastError());
    SetLastError(0); r = UpdateWindow(w); fprintf(o, "UpdateWindow %ld err %lu\n", r, GetLastError());
    r = SendMessageA(w, WM_USER + 5, 0, 0); fprintf(o, "asked the owner: %ld\n", r);
    PostMessageA(w, WM_CLOSE, 0, 0); WaitForSingleObject(pi.hProcess, 3000); fclose(o); return 0;
}
