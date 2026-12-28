/* iswin.c - what Windows 98's "is ..." window functions return for yes: 1, or only something that is not 0?
 * ANGLE (libGLESv2.dll, Direct3D 9) accepts a window only when IsWindow(w) == TRUE. Writes C:\iswin.txt. */
#include <windows.h>
#include <stdio.h>
int main(void)
{
    WNDCLASSA c = { 0 }; HWND w, k, d = GetDesktopWindow(), t = FindWindowA("Shell_TrayWnd", NULL); FILE *f = fopen("C:\\iswin.txt", "w"); MSG m; int i;
    c.lpfnWndProc = DefWindowProcA; c.hInstance = GetModuleHandleA(NULL); c.lpszClassName = "iswin"; RegisterClassA(&c);
    w = CreateWindowExA(0, "iswin", "x", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 50, 50, 200, 100, NULL, NULL, c.hInstance, NULL);
    k = CreateWindowExA(0, "iswin", "y", WS_CHILD | WS_VISIBLE, 5, 5, 20, 20, w, NULL, c.hInstance, NULL);
    for (i = 0; i < 20 && PeekMessageA(&m, NULL, 0, 0, PM_REMOVE); i++) DispatchMessageA(&m);
    fprintf(f, "IsWindow own %08x child %08x tray %08x desktop %08x none %08x bad %08x\n", IsWindow(w), IsWindow(k), IsWindow(t), IsWindow(d), IsWindow(NULL), IsWindow((HWND)0x7777));
    fprintf(f, "IsWindowVisible %08x %08x %08x  IsWindowEnabled %08x %08x  IsChild %08x %08x\n", IsWindowVisible(w), IsWindowVisible(k), IsWindowVisible(t), IsWindowEnabled(w), IsWindowEnabled(t), IsChild(w, k), IsChild(k, w));
    fprintf(f, "IsIconic %08x IsZoomed %08x IsWindowUnicode %08x\n", IsIconic(w), IsZoomed(w), IsWindowUnicode(w));
    ShowWindow(w, SW_SHOWMINIMIZED); fprintf(f, "minimised: IsIconic %08x", IsIconic(w)); ShowWindow(w, SW_SHOWMAXIMIZED); fprintf(f, "  maximised: IsZoomed %08x\n", IsZoomed(w));
    fclose(f); return 0;
}
