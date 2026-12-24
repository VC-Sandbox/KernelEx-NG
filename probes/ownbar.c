/* ownbar.c - OWNBAR.EXE out: a window whose client area covers its caption (WM_NCCALCSIZE answered 0, as Chromium and Edge do) is filled
 * red; which DefWindowProc calls paint Windows 98's caption over it? NT with desktop composition paints none of it. */
#include <windows.h>
#include <stdio.h>
static LRESULT CALLBACK wp(HWND w, UINT m, WPARAM a, LPARAM l)
{
    if (m == WM_NCCALCSIZE && a) return 0;
    if (m == WM_NCPAINT) return 0;
    return DefWindowProcW(w, m, a, l);
}
static HWND w; static FILE *t; static int bad;
static void fill(void) { HDC d = GetDC(w); RECT r; HBRUSH b = CreateSolidBrush(RGB(255, 0, 0)); GetClientRect(w, &r); FillRect(d, &r, b); DeleteObject(b); ReleaseDC(w, d); GdiFlush(); }
static void look(const char *n)
{
    HDC d = GetDC(NULL); int x, y, k = 0; GdiFlush();
    for (y = 101; y < 124; y += 2) for (x = 104; x < 396; x += 3) if (GetPixel(d, x, y) != RGB(255, 0, 0)) k++;
    ReleaseDC(NULL, d); fprintf(t, "%s %s: %d foreign pixels in the caption row\n", k ? "FAIL" : "PASS", n, k); bad += k != 0; fill();
}
int main(int c, char **v)
{
    WNDCLASSW k = { 0 }; MSG m; WCHAR b[64]; t = fopen(v[1], "w"); k.lpfnWndProc = wp; k.lpszClassName = L"ownbar"; k.hInstance = GetModuleHandleW(NULL); RegisterClassW(&k);
    w = CreateWindowExW(WS_EX_TOPMOST, L"ownbar", L"first", WS_OVERLAPPEDWINDOW, 100, 100, 300, 150, NULL, NULL, k.hInstance, NULL);
    SetWindowPos(w, HWND_TOPMOST, 100, 100, 300, 150, SWP_FRAMECHANGED | SWP_SHOWWINDOW); SetForegroundWindow(w); while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    fill(); look("nothing yet");
    SetWindowTextW(w, L"second title"); look("SetWindowText"); GetWindowTextW(w, b, 64); { int o = b[0] == 's' && b[7] == 't'; fprintf(t, "%s title stored\n", o ? "PASS" : "FAIL"); bad += !o; }
    SendMessageW(w, WM_NCACTIVATE, 0, 0); look("WM_NCACTIVATE off"); SendMessageW(w, WM_NCACTIVATE, 1, 0); look("WM_NCACTIVATE on");
    DefWindowProcW(w, WM_NCPAINT, 1, 0); look("WM_NCPAINT passed on");
    fprintf(t, "still visible %d, failed %d\n", IsWindowVisible(w), bad); fclose(t); return bad;
}
