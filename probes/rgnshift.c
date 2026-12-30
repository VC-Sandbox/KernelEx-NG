/* rgnshift.c [log] - does a window's region (SetWindowRgn, relative to the window) stay put when WM_NCCALCSIZE changes the client area?
 * NT: always. Windows 98: the region moves with the client origin. Default log C:\RGNSHIFT.LOG */
#include <windows.h>
#include <stdio.h>
static int g_flat, g_inset;                 /* g_flat: client area = the window without its caption; g_inset: SetWindowRgn inside the message */
static FILE *f;
static void box(HWND h, const char *what)
{
    HRGN r = CreateRectRgn(0, 0, 0, 0); RECT b, w; POINT p = {0, 0}; int t = GetWindowRgn(h, r);
    GetRgnBox(r, &b); DeleteObject(r); GetWindowRect(h, &w); ClientToScreen(h, &p);
    fprintf(f, "%-58s window %ld,%ld client origin +%ld,+%ld region type %d box %ld,%ld-%ld,%ld\n", what, w.left, w.top, p.x - w.left, p.y - w.top, t, b.left, b.top, b.right, b.bottom);
}
static LRESULT CALLBACK wp(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_NCCALCSIZE && g_flat) {
        RECT *r = (RECT *)l; LONG top = r->top; LRESULT x = DefWindowProcA(h, m, w, l);
        r->top = top; return x;
    }
    if (m == WM_WINDOWPOSCHANGED && g_inset) { g_inset = 0; SetWindowRgn(h, CreateRectRgn(4, 4, 200, 150), FALSE); }
    return DefWindowProcA(h, m, w, l);
}
int main(int argc, char **argv)
{
    WNDCLASSA c = {0}; HWND h; UINT k = SWP_NOZORDER | SWP_NOACTIVATE;
    f = fopen(argc > 1 ? argv[1] : "C:\\RGNSHIFT.LOG", "w");
    c.lpfnWndProc = wp; c.lpszClassName = "rgnshift"; c.hInstance = GetModuleHandleA(NULL); RegisterClassA(&c);
    h = CreateWindowA("rgnshift", "rgnshift", WS_OVERLAPPEDWINDOW, 100, 100, 300, 200, NULL, NULL, c.hInstance, NULL);
    SetWindowRgn(h, CreateRectRgn(4, 4, 200, 150), FALSE); box(h, "set 4,4-200,150");
    SetWindowPos(h, NULL, 0, 0, 0, 0, k | SWP_NOMOVE | SWP_NOSIZE | SWP_FRAMECHANGED); box(h, "frame changed, same client area");
    SetWindowPos(h, NULL, 150, 130, 0, 0, k | SWP_NOSIZE); box(h, "moved by 50,30");
    g_flat = 1; SetWindowPos(h, NULL, 0, 0, 0, 0, k | SWP_NOMOVE | SWP_NOSIZE | SWP_FRAMECHANGED); box(h, "frame changed, client area without caption");
    SetWindowRgn(h, CreateRectRgn(4, 4, 200, 150), FALSE); box(h, "set again 4,4-200,150");
    g_flat = 0; SetWindowPos(h, NULL, 0, 0, 0, 0, k | SWP_NOMOVE | SWP_NOSIZE | SWP_FRAMECHANGED); box(h, "frame changed, client area with caption");
    SetWindowRgn(h, CreateRectRgn(4, 4, 200, 150), FALSE); g_flat = 1;
    SetWindowPos(h, NULL, 100, 100, 320, 220, k); box(h, "moved and sized, client area without caption");
    SetWindowRgn(h, CreateRectRgn(4, 4, 200, 150), FALSE); g_flat = 0; ShowWindow(h, SW_SHOWNA); box(h, "shown (old client area)");
    ShowWindow(h, SW_SHOWMAXIMIZED); box(h, "maximized, client area with caption");
    SetWindowRgn(h, CreateRectRgn(4, 4, 200, 150), TRUE); g_flat = 1; ShowWindow(h, SW_RESTORE); box(h, "restored, client area without caption");
    g_flat = 0; g_inset = 1; SetWindowPos(h, NULL, 0, 0, 0, 0, k | SWP_NOMOVE | SWP_NOSIZE | SWP_FRAMECHANGED); box(h, "client area with caption; set in WM_WINDOWPOSCHANGED");
    DestroyWindow(h); fclose(f); return 0;
}
