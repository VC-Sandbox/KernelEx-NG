/* glsubcls.c - GLSUBCLS.EXE <out> [ansi] [nogl] [nomc]: do window messages still reach a Unicode (W) window's own procedure
 * after OpenGL is attached to it? LWJGL 2 (Minecraft 1.12.2) registers its window with RegisterClassW, sets a pixel
 * format and makes a GL context current; on Windows 98 its window then lost every message (a posted WM_CLOSE
 * destroyed the window, clicks did nothing) and the window procedure pointed into SYSTEM\OPENGL32.DLL.
 * Steps: register + create the window (W, or A with "ansi"), log GWL_WNDPROC, SetPixelFormat, log, wglCreateContext +
 * wglMakeCurrent ("nomc": skip), log, then post WM_USER+1, a mouse move, WM_CLOSE and pump messages for 2 s; log what the
 * window procedure saw and whether the window still exists. "nogl" skips all OpenGL.
 * Build as an NT 5.0 program (KernelEx-NG active, W functions available): -Wl,--subsystem,windows:5.0 */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static FILE *o; static int seen_user, seen_move, seen_close, seen_paint;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    switch (m) {
    case WM_USER + 1: seen_user++; return 0;
    case WM_MOUSEMOVE: seen_move++; return 0;
    case WM_CLOSE: seen_close++; return 0;           /* like LWJGL: remember the request, do not destroy */
    case WM_PAINT: seen_paint++; break;
    }
    return DefWindowProcW(h, m, w, l);
}
static LRESULT CALLBACK procA(HWND h, UINT m, WPARAM w, LPARAM l)
{
    switch (m) {
    case WM_USER + 1: seen_user++; return 0;
    case WM_MOUSEMOVE: seen_move++; return 0;
    case WM_CLOSE: seen_close++; return 0;
    case WM_PAINT: seen_paint++; break;
    }
    return DefWindowProcA(h, m, w, l);
}
static void where(const char *what, HWND h)
{
    void *p = (void *)GetWindowLongA(h, GWL_WNDPROC); HMODULE m = NULL; char n[MAX_PATH] = "?";
    MEMORY_BASIC_INFORMATION mi;
    if (VirtualQuery(p, &mi, sizeof(mi))) m = (HMODULE)mi.AllocationBase;
    if (m) GetModuleFileNameA(m, n, MAX_PATH);
    fprintf(o, "%-28s GWL_WNDPROC(A) %p in %s, W %p, IsWindowUnicode %d\n", what, p, n, (void *)GetWindowLongW(h, GWL_WNDPROC), IsWindowUnicode(h));
}
int main(int argc, char **argv)
{
    int ansi = 0, nogl = 0, nomc = 0, i; HWND h; HDC dc = NULL; HGLRC rc = NULL; DWORD t0; MSG msg;
    if (argc < 2 || !(o = fopen(argv[1], "w"))) return 1;
    for (i = 2; i < argc; i++) { if (!strcmp(argv[i], "ansi")) ansi = 1; if (!strcmp(argv[i], "nogl")) nogl = 1; if (!strcmp(argv[i], "nomc")) nomc = 1; }
    fprintf(o, "glsubcls: %s window, %s\n", ansi ? "ANSI" : "Unicode", nogl ? "no OpenGL" : nomc ? "pixel format + context, not current" : "pixel format + current context");
    if (ansi) {
        WNDCLASSA c = { CS_OWNDC, procA, 0, 0, GetModuleHandleA(NULL), 0, LoadCursorA(NULL, (LPCSTR)IDC_ARROW), 0, 0, "GLSUBA" };
        if (!RegisterClassA(&c)) { fprintf(o, "RegisterClassA %lu\n", GetLastError()); return 2; }
        h = CreateWindowExA(0, "GLSUBA", "glsubcls", WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_CLIPSIBLINGS, 10, 10, 320, 240, NULL, NULL, c.hInstance, NULL);
    } else {
        WNDCLASSW c = { CS_OWNDC, proc, 0, 0, GetModuleHandleW(NULL), 0, LoadCursorW(NULL, (LPCWSTR)IDC_ARROW), 0, 0, L"GLSUBW" };
        if (!RegisterClassW(&c)) { fprintf(o, "RegisterClassW %lu\n", GetLastError()); return 2; }
        h = CreateWindowExW(0, L"GLSUBW", L"glsubcls", WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_CLIPSIBLINGS, 10, 10, 320, 240, NULL, NULL, c.hInstance, NULL);
    }
    if (!h) { fprintf(o, "CreateWindow %lu\n", GetLastError()); return 3; }
    ShowWindow(h, SW_SHOW);
    where("created", h);
    if (!nogl) {
        PIXELFORMATDESCRIPTOR pfd; int f;
        memset(&pfd, 0, sizeof(pfd)); pfd.nSize = sizeof(pfd); pfd.nVersion = 1;
        pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER; pfd.iPixelType = PFD_TYPE_RGBA;
        pfd.cColorBits = 24; pfd.cDepthBits = 16;
        dc = GetDC(h); f = ChoosePixelFormat(dc, &pfd);
        fprintf(o, "ChoosePixelFormat %d, SetPixelFormat %d\n", f, SetPixelFormat(dc, f, &pfd));
        where("after SetPixelFormat", h);
        rc = wglCreateContext(dc);
        fprintf(o, "wglCreateContext %p\n", (void *)rc);
        where("after wglCreateContext", h);
        if (!nomc) { fprintf(o, "wglMakeCurrent %d\n", wglMakeCurrent(dc, rc)); where("after wglMakeCurrent", h); }
    }
    PostMessageW(h, WM_USER + 1, 0, 0);
    PostMessageW(h, WM_MOUSEMOVE, 0, MAKELPARAM(5, 5));
    PostMessageW(h, WM_CLOSE, 0, 0);
    t0 = GetTickCount();
    while (GetTickCount() - t0 < 2000) {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
        Sleep(10);
    }
    fprintf(o, "window procedure saw: WM_USER+1 %d, WM_MOUSEMOVE %d, WM_CLOSE %d, WM_PAINT %d; window still exists: %d\n",
            seen_user, seen_move, seen_close, seen_paint, IsWindow(h));
    fprintf(o, "RESULT %s\n", seen_user && seen_move && seen_close && IsWindow(h) ? "PASS" : "FAIL");
    if (rc) { wglMakeCurrent(NULL, NULL); wglDeleteContext(rc); }
    if (IsWindow(h)) DestroyWindow(h);
    fclose(o);
    return 0;
}
