/* scrolltst.c - SCROLLTST.EXE [log]: does the display driver scroll window contents correctly?
 * Paints rows with a unique colour per content row, scrolls by various amounts with ScrollWindowEx / ScrollDC /
 * screen-to-screen BitBlt (both directions), repaints only the exposed strip, then reads the client area back and counts
 * rows whose colour is wrong. A Windows 95 program (subsystem 4.0): KernelEx leaves it alone, so a failure is the
 * driver's. */
#include <windows.h>
#include <stdio.h>
#define W 400
#define H 300
static int g_off; static FILE *g_log;
static COLORREF rowc(int r) { return RGB((r * 7) & 255, (r * 13 + 50) & 255, (r >> 5) * 16 & 255); }
static void paint_rows(HDC dc, int y0, int y1)
{
    int y; for (y = y0; y < y1; y++) { HBRUSH b = CreateSolidBrush(rowc(y + g_off)); RECT r = { 0, y, W, y + 1 }; FillRect(dc, &r, b); DeleteObject(b); }
}
static LRESULT CALLBACK wp(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_PAINT) { PAINTSTRUCT ps; HDC dc = BeginPaint(h, &ps); paint_rows(dc, ps.rcPaint.top, ps.rcPaint.bottom); EndPaint(h, &ps); return 0; }
    if (m == WM_ERASEBKGND) return 1;
    return DefWindowProcA(h, m, w, l);
}
static int check(HWND h, const char *what, int d)
{
    HDC dc = GetDC(h), m = CreateCompatibleDC(dc); BITMAPINFO bi; DWORD *bits; HBITMAP b; int y, x, bad = 0, first = -1;
    memset(&bi, 0, sizeof(bi)); bi.bmiHeader.biSize = sizeof(bi.bmiHeader); bi.bmiHeader.biWidth = W; bi.bmiHeader.biHeight = -H;
    bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    b = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0); SelectObject(m, b);
    BitBlt(m, 0, 0, W, H, dc, 0, 0, SRCCOPY); GdiFlush();
    for (y = 0; y < H; y++) {
        COLORREF c = rowc(y + g_off); DWORD want = (GetRValue(c) << 16) | (GetGValue(c) << 8) | GetBValue(c);
        for (x = 0; x < W; x += 50) if ((bits[y * W + x] & 0xF0F0F0) != (want & 0xF0F0F0)) { bad++; if (first < 0) first = y; break; }
    }
    fprintf(g_log, "%-10s d=%4d off=%5d bad rows %3d first %d\n", what, d, g_off, bad, first); fflush(g_log);
    DeleteDC(m); DeleteObject(b); ReleaseDC(h, dc); return bad;
}
int main(int argc, char **argv)
{
    static const int ds[] = { 37, -53, 120, -120, 1, -1, 250, -250, 64, -17, 199, -3 };
    WNDCLASSA wc; HWND h; int i, k, total = 0; MSG msg;
    g_log = fopen(argc > 1 ? argv[1] : "C:\\SCROLLTST.TXT", "w"); if (!g_log) return 1;
    memset(&wc, 0, sizeof(wc)); wc.lpfnWndProc = wp; wc.hInstance = GetModuleHandleA(0); wc.lpszClassName = "scrolltst"; wc.hCursor = LoadCursorA(0, IDC_ARROW);
    RegisterClassA(&wc);
    h = CreateWindowExA(WS_EX_TOPMOST, "scrolltst", "scrolltst", WS_POPUP | WS_VISIBLE, 100, 80, W, H, 0, 0, wc.hInstance, 0);
    UpdateWindow(h); while (PeekMessageA(&msg, 0, 0, 0, PM_REMOVE)) DispatchMessageA(&msg); Sleep(300);
    total += check(h, "initial", 0);
    for (k = 0; k < 3; k++) for (i = 0; i < (int)(sizeof(ds) / sizeof(ds[0])); i++) {
        int d = ds[i]; HDC dc; RECT rc = { 0, 0, W, H };
        g_off += d;
        if (k == 0) { ScrollWindowEx(h, 0, -d, NULL, NULL, NULL, NULL, SW_INVALIDATE); UpdateWindow(h); total += check(h, "ScrollWnd", d); }
        else if (k == 1) {
            HRGN upd = CreateRectRgn(0, 0, 0, 0); dc = GetDC(h); ScrollDC(dc, 0, -d, &rc, &rc, upd, NULL); ReleaseDC(h, dc);
            InvalidateRgn(h, upd, FALSE); DeleteObject(upd); UpdateWindow(h); total += check(h, "ScrollDC", d);
        } else {
            dc = GetDC(h);
            if (d > 0) { BitBlt(dc, 0, 0, W, H - d, dc, 0, d, SRCCOPY); paint_rows(dc, H - d, H); }
            else { BitBlt(dc, 0, -d, W, H + d, dc, 0, 0, SRCCOPY); paint_rows(dc, 0, -d); }
            ReleaseDC(h, dc); total += check(h, "BitBlt", d);
        }
        Sleep(50);
    }
    fprintf(g_log, "TOTAL bad rows %d\n", total); fclose(g_log); DestroyWindow(h); return 0;
}
