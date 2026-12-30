/* randrgn.c - what GetRandomRgn(hdc, rgn, SYSRGN) returns inside WM_PAINT, as Gecko's nsWindow::GetRegionToPaint uses it
 * (NT: screen coordinates; Windows 9x: window coordinates). usage: RANDRGN <log>  (window at 100,80, 300x200) */
#include <windows.h>
#include <stdio.h>
static FILE *o; static int n;
static LRESULT CALLBACK wp(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_PAINT) {
        PAINTSTRUCT ps; HDC dc = BeginPaint(h, &ps); HRGN r = CreateRectRgn(0, 0, 0, 0); RECT b, cr; POINT org = {0, 0}, c0 = {0, 0};
        int res = GetRandomRgn(dc, r, 4 /* SYSRGN */);
        GetRgnBox(r, &b); GetDCOrgEx(dc, &org); GetClientRect(h, &cr); ClientToScreen(h, &c0);
        fprintf(o, "paint %d: GetRandomRgn=%d box (%ld,%ld)-(%ld,%ld)  DC origin (%ld,%ld)  client at screen (%ld,%ld) size %ldx%ld  rcPaint (%ld,%ld)-(%ld,%ld)\n",
                ++n, res, b.left, b.top, b.right, b.bottom, org.x, org.y, c0.x, c0.y, cr.right, cr.bottom, ps.rcPaint.left, ps.rcPaint.top, ps.rcPaint.right, ps.rcPaint.bottom);
        fflush(o); DeleteObject(r); EndPaint(h, &ps);
        if (n == 1) { RECT q = { 10, 50, 60, 90 }; InvalidateRect(h, &q, FALSE); }
        else PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcA(h, m, w, l);
}
int main(int argc, char **argv)
{
    WNDCLASSA wc = {0}; HWND h; MSG msg; OSVERSIONINFOA v; v.dwOSVersionInfoSize = sizeof(v); GetVersionExA(&v);
    if (argc < 2 || !(o = fopen(argv[1], "a"))) return 1;
    fprintf(o, "== RANDRGN, GetVersionEx says %lu.%lu\n", v.dwMajorVersion, v.dwMinorVersion);
    wc.lpfnWndProc = wp; wc.hInstance = GetModuleHandleA(NULL); wc.lpszClassName = "RANDRGN"; wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    RegisterClassA(&wc);
    h = CreateWindowA("RANDRGN", "RANDRGN", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 100, 80, 300, 200, NULL, NULL, wc.hInstance, NULL);
    SetTimer(h, 1, 5000, NULL);
    while (GetMessageA(&msg, NULL, 0, 0) > 0) { if (msg.message == WM_TIMER) break; DispatchMessageA(&msg); }
    fclose(o); return 0;
}
