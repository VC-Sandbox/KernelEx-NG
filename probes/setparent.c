/* setparent.c - does SetParent(w, NULL) / ShowWindow(w, SW_HIDE) on a hidden window activate it? Windows 98: SetParent does
 * (build NEXT, gdiguard_ext.c, SetParent with HWND_MESSAGE). Native program, no KernelEx-NG function. Writes C:\SETPAR.TXT
 * i686-w64-mingw32-gcc -O2 -s -o setparent.exe setparent.c -Wl,--subsystem,windows:4.0 */
#include <windows.h>
#include <stdio.h>
static FILE *o; static HWND mainw;
static LRESULT CALLBACK wp(HWND w, UINT m, WPARAM a, LPARAM b)
{
    if (m == WM_ACTIVATE) fprintf(o, "      WM_ACTIVATE window %s wParam %u other %p\n", w == mainw ? "main" : "test", LOWORD(a), (void *)b);
    return DefWindowProcA(w, m, a, b);
}
static void show(const char *s, HWND w) { fprintf(o, "   after %s: active %s, visible %d, parent %p, style %08lx\n", s, GetActiveWindow() == mainw ? "main" : GetActiveWindow() == w ? "TEST" : "other", IsWindowVisible(w), (void *)GetParent(w), GetWindowLongA(w, GWL_STYLE)); }
int main(void)
{
    static const struct { const char *n; DWORD st; int child, vis; } t[] = { { "hidden popup", WS_POPUP, 0, 0 }, { "hidden child", WS_CHILD, 1, 0 }, { "visible child", WS_CHILD | WS_VISIBLE, 1, 1 } };
    WNDCLASSA c; int i; HWND w, h;
    o = fopen("C:\\SETPAR.TXT", "w"); setbuf(o, 0); memset(&c, 0, sizeof c); c.lpfnWndProc = wp; c.hInstance = GetModuleHandleA(NULL); c.lpszClassName = "SETPARP"; RegisterClassA(&c);
    mainw = CreateWindowExA(0, "SETPARP", "main", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 50, 50, 300, 200, NULL, NULL, c.hInstance, NULL); SetForegroundWindow(mainw);
    for (i = 0; i < 3; i++) {
        SetActiveWindow(mainw); fprintf(o, "%s\n", t[i].n);
        w = CreateWindowExA(t[i].child ? 0 : WS_EX_TOOLWINDOW, "SETPARP", "test", t[i].st, 0, 0, 50, 50, t[i].child ? mainw : NULL, NULL, c.hInstance, NULL); show("CreateWindowEx", w);
        ShowWindow(w, SW_HIDE); show("ShowWindow(SW_HIDE)", w);
        h = SetParent(w, NULL); show("SetParent(NULL)", w); fprintf(o, "   SetParent returned %p (main %p, desktop %p)\n", (void *)h, (void *)mainw, (void *)GetDesktopWindow());
        h = SetParent(w, NULL); show("SetParent(NULL) again", w); fprintf(o, "   returned %p\n", (void *)h);
        DestroyWindow(w);
    }
    fclose(o); return 0;
}
