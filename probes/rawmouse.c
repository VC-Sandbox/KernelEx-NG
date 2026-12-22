/* rawmouse.c - RAWMOUSE.EXE: raw mouse input as GLFW / SDL use it (RegisterRawInputDevices, WM_INPUT, GetRawInputData ...).
 *   RAWMOUSE.EXE [log file] [a DLL to take the functions from, e.g. C:\WINDOWS\KERNELEX\KEXNT.DLL; default USER32.DLL]
 * Own window, motion made with mouse_event: leave the mouse alone for half a minute. PASS / FAIL lines on the screen and in the log
 * (default RAWMOUSE.TXT in the current folder). Runs as a modern program; also runs on Windows XP and later, for comparison.
 * Under Wine set HKCU\Software\Wine\Drivers, Graphics = null: with the X11 driver a cursor moved by another thread jumps back at times.
 * i686-w64-mingw32-gcc -O1 -march=i686 -mno-sse -Wall -std=gnu99 -fno-stack-protector -Wl,--subsystem,console:4.0
 *   -Wl,--major-os-version,4 -Wl,--minor-os-version,0 -o RAWMOUSE.EXE rawmouse.c -luser32 -lkernel32 */
#define _WIN32_WINNT 0x0501
#include <windows.h>
#include <stdio.h>
#include <stdarg.h>
__declspec(dllexport) int KexNG_ModernProcess = 1;

typedef BOOL (WINAPI *T_REG)(const RAWINPUTDEVICE *, UINT, UINT);
typedef UINT (WINAPI *T_DATA)(HRAWINPUT, UINT, LPVOID, PUINT, UINT);
typedef UINT (WINAPI *T_BUF)(PRAWINPUT, PUINT, UINT);
typedef UINT (WINAPI *T_LIST)(PRAWINPUTDEVICELIST, PUINT, UINT);
typedef UINT (WINAPI *T_INFO)(HANDLE, UINT, LPVOID, PUINT);
typedef UINT (WINAPI *T_REGD)(PRAWINPUTDEVICE, PUINT, UINT);
typedef LRESULT (WINAPI *T_DEF)(PRAWINPUT *, INT, UINT);
typedef BOOL (WINAPI *T_SCP)(int, int);
typedef BOOL (WINAPI *T_CLIP)(const RECT *);
typedef BOOL (WINAPI *T_GCP)(LPPOINT);
typedef BOOL (WINAPI *T_GCLIP)(LPRECT);
static T_REG reg; static T_DATA data; static T_BUF buf; static T_LIST list; static T_INFO infoa, infow; static T_REGD regd; static T_DEF defp;
static T_SCP setpos; static T_CLIP clip; static T_GCP getpos; static T_GCLIP getclip;

static FILE *g_f; static int g_pass, g_fail;
static HWND g_w; static int g_cx, g_cy;                     /* window, screen position of its middle */
static LONG g_x, g_y; static int g_n, g_bad, g_sink, g_legmove, g_legbtn; static char g_ev[256];   /* what WM_INPUT brought */
static int g_hide; static HCURSOR g_blank;                  /* WM_SETCURSOR: 1 no cursor, 2 an empty one */
static HRAWINPUT g_h; static int g_keep;                    /* keep: remember a handle, do not read it */

static void say(const char *f, ...)
{
    char b[512]; va_list a; va_start(a, f); _vsnprintf(b, 511, f, a); b[511] = 0; va_end(a);
    fputs(b, stdout); if (g_f) { fputs(b, g_f); fflush(g_f); }
}
static void check(int ok, const char *f, ...)
{
    char b[400]; va_list a; va_start(a, f); _vsnprintf(b, 399, f, a); b[399] = 0; va_end(a);
    if (ok) g_pass++; else g_fail++;
    say("%s %s\n", ok ? "PASS" : "FAIL", b);
}
static void note(const RAWMOUSE *m)
{
    static const struct { USHORT f; const char *n; } E[] = { { 1, "L+" }, { 2, "L-" }, { 4, "R+" }, { 8, "R-" }, { 16, "M+" }, { 32, "M-" } };
    size_t l = strlen(g_ev); int i;
    if (m->usFlags & MOUSE_MOVE_ABSOLUTE) g_bad++;
    g_x += m->lLastX; g_y += m->lLastY;
    if (l > 200) return;
    if ((m->lLastX || m->lLastY) && (!l || g_ev[l - 1] != 'm')) strcat(g_ev, "m");
    for (i = 0; i < 6; i++) if (m->usButtonFlags & E[i].f) strcat(g_ev, E[i].n);
    if (m->usButtonFlags & RI_MOUSE_WHEEL) sprintf(g_ev + strlen(g_ev), "W%d", (short)m->usButtonData);
}
static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_INPUT) {
        RAWINPUT ri; UINT n = sizeof ri;
        g_n++; if (GET_RAWINPUT_CODE_WPARAM(wp) == RIM_INPUTSINK) g_sink++;
        if (g_keep) { if (!g_h) g_h = (HRAWINPUT)lp; }
        else if (data((HRAWINPUT)lp, RID_INPUT, &ri, &n, sizeof(RAWINPUTHEADER)) == (UINT)-1 || ri.header.dwType != RIM_TYPEMOUSE) g_bad++;
        else note(&ri.data.mouse);
    }
    if (m == WM_MOUSEMOVE || m == WM_NCMOUSEMOVE) g_legmove++;
    if (m == WM_SETCURSOR && g_hide) { SetCursor(g_hide == 2 ? g_blank : NULL); return TRUE; }
    if (m == WM_RBUTTONUP) { g_legbtn++; return 0; }          /* no context menu */
    if ((m >= WM_LBUTTONDOWN && m <= WM_MOUSEWHEEL) || (m > WM_NCMOUSEMOVE && m <= WM_NCMBUTTONDBLCLK)) g_legbtn++;
    return DefWindowProcA(w, m, wp, lp);
}
static void pump(DWORD ms)
{
    MSG m; DWORD t = GetTickCount();
    do { while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageA(&m); } if (ms) Sleep(5); } while (GetTickCount() - t < ms);
}
static void clear(void) { g_x = g_y = 0; g_n = g_bad = g_sink = g_legmove = g_legbtn = 0; g_ev[0] = 0; g_h = NULL; }
static void middle(void) { setpos(g_cx, g_cy); pump(120); clear(); }
static void mv(int x, int y) { mouse_event(MOUSEEVENTF_MOVE, (DWORD)x, (DWORD)y, 0, 0); }
static BOOL on(DWORD flags, HWND w) { RAWINPUTDEVICE d; d.usUsagePage = 1; d.usUsage = 2; d.dwFlags = flags; d.hwndTarget = w; return reg(&d, 1, sizeof d); }
static DWORD regerr(USHORT page, USHORT usage, DWORD flags, HWND w, UINT n, UINT cb)
{ RAWINPUTDEVICE d; d.usUsagePage = page; d.usUsage = usage; d.dwFlags = flags; d.hwndTarget = w; SetLastError(0); return reg(&d, n, cb) ? 0 : GetLastError(); }

/* kexnt moves the cursor from a thread of its own here; one of 300 moves can fall between its look and its SetCursorPos: 1 % allowed */
static int near1(LONG got, LONG want) { LONG d = got - want; return (d < 0 ? -d : d) <= 27; }

static void t_registration(void)
{
    RAWINPUTDEVICE d[2]; UINT n; DWORD e;
    n = 5; check(regd(NULL, &n, sizeof d[0]) == 0 && n == 0, "nothing registered at first (%u)", n);
    e = regerr(1, 2, 0, g_w, 1, 4); check(e != 0, "wrong structure size refused (error %lu)", e);
    e = regerr(1, 2, RIDEV_INPUTSINK, NULL, 1, sizeof d[0]); check(e != 0, "RIDEV_INPUTSINK without a window refused (error %lu)", e);
    e = regerr(1, 2, RIDEV_REMOVE, g_w, 1, sizeof d[0]); check(e != 0, "RIDEV_REMOVE with a window refused (error %lu)", e);
    e = regerr(1, 2, 0, (HWND)0x7FF1, 1, sizeof d[0]); check(e != 0, "a window that does not exist refused (error %lu)", e);
    check(on(0, g_w), "mouse registered");
    check(on(0, g_w), "mouse registered again");
    n = 0; check(regd(d, &n, sizeof d[0]) == (UINT)-1 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && n == 1, "GetRegisteredRawInputDevices: room for none -> -1, 1 needed (%u)", n);
    n = 2; memset(d, 0, sizeof d);
    check(regd(d, &n, sizeof d[0]) == 1 && d[0].usUsagePage == 1 && d[0].usUsage == 2 && d[0].hwndTarget == g_w, "GetRegisteredRawInputDevices: the mouse, its window");
}
static void t_motion(void)
{
    int i, k; LONG wx = 0, wy = 0; RECT r; DWORD t;
    middle(); mv(4, -3); pump(120);
    check(g_x == 4 && g_y == -3 && !g_bad, "one move of 4,-3 -> %ld,%ld", g_x, g_y);
    check(g_n >= 1 && g_sink == 0, "it came as WM_INPUT with RIM_INPUT (%d, sink %d)", g_n, g_sink);
    check(g_legmove > 0, "WM_MOUSEMOVE still comes (%d)", g_legmove);
    middle(); setpos(g_cx + 60, g_cy + 40); pump(120); setpos(g_cx - 60, g_cy); pump(120);
    check(g_x == 0 && g_y == 0 && !strchr(g_ev, 'm'), "SetCursorPos gives no motion (%d messages, %ld,%ld)", g_n, g_x, g_y);
    middle(); for (i = 0; i < 200; i++) { mv(5, 2); if (i % 3 == 0) setpos(g_cx, g_cy); if (i % 7 == 0) pump(0); } pump(150);
    check(g_x == 1000 && g_y == 400, "200 moves of 5,2 while recentring -> 1000,400 expected, got %ld,%ld", g_x, g_y);
    middle(); for (i = 0; i < 60; i++) { mv(-6, 5); Sleep(3); if (i % 5 == 4) { pump(0); setpos(g_cx, g_cy); } } pump(150);
    check(g_x == -360 && g_y == 300, "the same at the speed of a program's frames -> -360,300 expected, got %ld,%ld", g_x, g_y);
    /* a slow program: nothing fetched for a second */
    middle(); t = GetTickCount(); for (i = 0; GetTickCount() - t < 1000; i++) { k = i % 20 < 10 ? 3 : -2; mv(k, 1 - 2 * (i & 1)); wx += k; wy += 1 - 2 * (i & 1); if (i % 40 == 39) setpos(g_cx, g_cy); Sleep(5); }
    pump(150);
    check(g_x == wx && g_y == wy && !g_bad, "%d moves while the program is busy -> %ld,%ld expected, got %ld,%ld in %d messages", i, wx, wy, g_x, g_y, g_n);
    /* clip rectangle */
    middle(); setpos(g_cx, g_cy); pump(50); clear();
    r.left = g_cx + 20; r.top = g_cy + 20; r.right = g_cx + 80; r.bottom = g_cy + 80; clip(&r); pump(120);
    check(g_x == 0 && g_y == 0, "ClipCursor that pulls the cursor gives no motion (%ld,%ld)", g_x, g_y);
    setpos(g_cx + 50, g_cy + 50); pump(50); clear(); mv(5, 5); pump(100);
    check(g_x == 5 && g_y == 5, "motion inside the clip rectangle 5,5 -> %ld,%ld", g_x, g_y);
    for (i = 0; i < 40; i++) { mv(6, 0); setpos(g_cx + 50, g_cy + 50); } pump(100);
    check(g_x == 245 && g_y == 5, "recentring inside it -> 245,5 expected, got %ld,%ld", g_x, g_y);
    clip(NULL); pump(50);
}
/* GLFW 3.3 with a disabled cursor and raw motion: once per frame, back to the middle if WM_INPUT said the cursor had moved */
static void t_glfw(int hide)
{
    int f, i, sets = 0; LONG sx = 0, sy = 0; RECT r;
    r.left = g_cx - 200; r.right = g_cx + 200; r.top = g_cy - 130; r.bottom = g_cy + 130; middle(); g_hide = hide; if (hide) SetCursor(NULL); clip(&r); pump(50); clear();
    for (f = 0; f < 100; f++) {
        for (i = 0; i < 3; i++) { mv(9, -7); Sleep(3); }
        pump(0);
        if (g_x != sx || g_y != sy) { sx = g_x; sy = g_y; setpos(g_cx, g_cy); sets++; }
    }
    pump(100); clip(NULL); g_hide = 0;
    check(hide ? near1(g_x, 2700) && near1(g_y, -2100) : g_x == 2700 && g_y == -2100, "GLFW's loop, %s cursor, 100 frames -> 2700,-2100 expected, got %ld,%ld (recentred %d times)", hide ? "hidden" : "visible", g_x, g_y, sets);
}
/* SDL 2 in relative mode: the cursor pinned in a clip rectangle of one pixel, never recentred */
static void t_pinned(void)
{
    RECT r, c; POINT p; int i, k, moved = 0;
    check(on(0, NULL), "pinned cursor: registered without a window"); middle();
    r.left = g_cx; r.top = g_cy; r.right = g_cx + 1; r.bottom = g_cy + 1;
    for (k = 0; k < 2; k++) {                              /* in one direction, much farther than the screen is wide; then back */
        clip(&r); pump(100); clear();
        for (i = 0; i < 300; i++) {
            mv(k ? -9 : 9, k ? 4 : -4); Sleep(2); if (i % 4 == 3) pump(0);
            if (i % 50 == 49) clip(&r);                    /* set again: must change nothing */
            getpos(&p); if (p.x != g_cx || p.y != g_cy) moved++;
        }
        pump(100);
        check(near1(g_x, k ? -2700 : 2700) && near1(g_y, k ? 1200 : -1200), "pinned in one pixel, 300 moves -> %d,%d expected, got %ld,%ld", k ? -2700 : 2700, k ? 1200 : -1200, g_x, g_y);
    }
    memset(&c, 0, sizeof c); getclip(&c); check(!memcmp(&c, &r, sizeof c), "the program sees its own clip rectangle (%ld,%ld,%ld,%ld)", c.left, c.top, c.right, c.bottom);
    check(!moved, "and a cursor that stands still (%d times not)", moved);
    clear(); mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0); mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0); pump(100);
    check(strstr(g_ev, "L+L-") && g_legbtn == 2, "a click while pinned: %s, legacy messages %d of 2", g_ev, g_legbtn);
    mv(30, 20); pump(100); clear(); clip(NULL); pump(100); getpos(&p);
    check(p.x == g_cx && p.y == g_cy && !g_x && !g_y, "released: the cursor is where it was pinned (%ld,%ld of %d,%d), no motion (%ld,%ld)", p.x, p.y, g_cx, g_cy, g_x, g_y);
    mv(7, 0); pump(100); getpos(&p); check(p.x == g_cx + 7 && g_x == 7, "and moves as usual again (%ld)", p.x - g_cx);
    clip(&r); pump(50); on(RIDEV_REMOVE, NULL); getclip(&c); GetCursorPos(&p);
    check(!memcmp(&c, &r, sizeof c) && p.x == g_cx && p.y == g_cy, "RIDEV_REMOVE while pinned: clip rectangle and cursor are the program's");
    clip(NULL); on(0, g_w);
}
/* Chromium's pointer lock with unadjustedMovement: hidden, clipped to the window, never recentred */
static void t_hidden(void)
{
    static BYTE and[128], xor[128]; RECT w, c, r; POINT p; int i, k;
    memset(and, 0xFF, sizeof and); g_blank = CreateCursor(GetModuleHandleA(NULL), 0, 0, 32, 32, and, xor);
    GetWindowRect(g_w, &w); InflateRect(&w, -5, -5); r = w;
    for (k = 1; k <= 2; k++) {
        on(RIDEV_INPUTSINK, g_w); middle(); g_hide = k; SetCursor(k == 2 ? g_blank : NULL); clip(&r); pump(50); clear();
        for (i = 0; i < 300; i++) { mv(9, 0); Sleep(2); if (i % 4 == 3) pump(0); }
        pump(100); getpos(&p); getclip(&c);
        check(near1(g_x, 2700) && g_y == 0, "%s cursor clipped to the window, 300 moves -> 2700,0 expected, got %ld,%ld", k == 1 ? "hidden" : "empty", g_x, g_y);
        check(p.x == r.right - 1 && p.y == g_cy && !memcmp(&c, &r, sizeof c), "the program sees it at the edge (%ld of %ld)", p.x, r.right - 1);
        setpos(g_cx + 10, g_cy); clear(); mv(5, 0); pump(100); getpos(&p);
        check(p.x == g_cx + 15 && g_x == 5, "SetCursorPos meanwhile: +10, move 5 -> +%ld, motion %ld", p.x - g_cx, g_x);
        for (i = 0; i < 100; i++) { mv(-9, 0); Sleep(2); if (i % 4 == 3) pump(0); }
        g_hide = 0; clip(NULL); SetCursor(LoadCursorA(NULL, (LPCSTR)IDC_ARROW)); pump(100); GetCursorPos(&p);
        check(p.x == r.left, "released at the edge where it was (%ld of %ld)", p.x, r.left);
    }
    /* a cursor one can see must not jump */
    on(0, g_w); middle(); clip(&r); pump(50); for (i = 0; i < 100; i++) { mv(9, 0); Sleep(2); if (i % 4 == 3) pump(0); }
    pump(100); GetCursorPos(&p); check(p.x == r.right - 1, "a visible cursor stays at the edge (%ld of %ld)", p.x, r.right - 1);
    clip(NULL);
}
/* registered by a thread that ends at once: buttons must go on coming (Windows removes a hook with the thread that set it) */
static DWORD WINAPI registrar(LPVOID r) { *(BOOL *)r = on(0, g_w); return 0; }
static void t_owner(void)
{
    HANDLE h; DWORD id; BOOL ok = FALSE; int i;
    on(RIDEV_REMOVE, NULL); h = CreateThread(NULL, 0, registrar, &ok, 0, &id);
    WaitForSingleObject(h, 5000); CloseHandle(h); Sleep(100);
    check(ok, "registered by another thread, which has ended"); middle();
    for (i = 0; i < 2; i++) { mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0); mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0); pump(80); }
    check(!strcmp(g_ev, "L+L-L+L-"), "buttons still come -> L+L-L+L-, got %s", g_ev);
}
static void t_buttons(void)
{
    const char *want = GetSystemMetrics(SM_SWAPBUTTON) ? "(swapped buttons)" : "mL+L-m";
    middle(); mv(3, 0); mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0); mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0); pump(60); mv(3, 0); pump(120);
    check(!strcmp(g_ev, want) && g_x == 6, "move, left click, move -> %s expected, got %s (%ld)", want, g_ev, g_x);
    middle(); mouse_event(MOUSEEVENTF_RIGHTDOWN, 0, 0, 0, 0); pump(50); mouse_event(MOUSEEVENTF_RIGHTUP, 0, 0, 0, 0); pump(50);
    mouse_event(MOUSEEVENTF_MIDDLEDOWN, 0, 0, 0, 0); pump(50); mouse_event(MOUSEEVENTF_MIDDLEUP, 0, 0, 0, 0); pump(100);
    check(!strcmp(g_ev, "R+R-M+M-") && g_legbtn == 4, "right, middle -> R+R-M+M-, got %s; legacy messages %d of 4", g_ev, g_legbtn);
    middle(); mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0); mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0); mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0); mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0); pump(120);
    check(!strcmp(g_ev, "L+L-L+L-"), "double click -> L+L-L+L-, got %s", g_ev);
    middle(); mouse_event(MOUSEEVENTF_WHEEL, 0, 0, 120, 0); pump(60); mouse_event(MOUSEEVENTF_WHEEL, 0, 0, (DWORD)-240, 0); pump(120);
    check(!strcmp(g_ev, "W120W-240"), "wheel -> W120W-240, got %s", g_ev);
}
static void t_reading(void)
{
    RAWINPUT ri, b[8]; UINT n, r; DWORD e; MSG m; int i; LONG x = 0;
    check(sizeof(RAWINPUTHEADER) == 16 && sizeof(RAWMOUSE) == 24 && sizeof(RAWINPUT) == 40, "structure sizes 16, 24, 40 (%u, %u, %u)", (unsigned)sizeof(RAWINPUTHEADER), (unsigned)sizeof(RAWMOUSE), (unsigned)sizeof(RAWINPUT));
    middle(); g_keep = 1; mv(4, 1); for (i = 0; i < 40 && !g_h; i++) { while (!g_h && PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) if (m.message == WM_INPUT) g_h = (HRAWINPUT)m.lParam; Sleep(5); }
    if (!g_h) check(0, "no WM_INPUT to read");
    else {
        n = 0; r = data(g_h, RID_INPUT, NULL, &n, 16); check(r == 0 && n == 40, "RID_INPUT size query -> 0, 40 (%d, %u)", (int)r, n);
        n = 0; r = data(g_h, RID_HEADER, NULL, &n, 16); check(r == 0 && n == 16, "RID_HEADER size query -> 0, 16 (%d, %u)", (int)r, n);
        n = 8; SetLastError(0); r = data(g_h, RID_INPUT, &ri, &n, 16); e = GetLastError(); check(r == (UINT)-1 && e == ERROR_INSUFFICIENT_BUFFER, "too small a buffer -> -1, error 122 (%d, %lu)", (int)r, e);
        n = sizeof ri; SetLastError(0); r = data(g_h, RID_INPUT, &ri, &n, 12); e = GetLastError(); check(r == (UINT)-1 && e, "wrong header size -> -1 (%d, error %lu)", (int)r, e);
        n = sizeof ri; memset(&ri, 0, sizeof ri); r = data(g_h, RID_HEADER, &ri, &n, 16); check(r == 16 && ri.header.dwType == RIM_TYPEMOUSE && ri.header.dwSize == 40, "RID_HEADER -> 16 bytes, mouse, 40 (%d, %lu, %lu)", (int)r, ri.header.dwType, ri.header.dwSize);
        n = sizeof ri; memset(&ri, 0, sizeof ri); r = data(g_h, RID_INPUT, &ri, &n, 16);
        check(r == 40 && ri.data.mouse.lLastX == 4 && ri.data.mouse.lLastY == 1 && !ri.data.mouse.usButtonFlags && ri.header.wParam == RIM_INPUT, "RID_INPUT -> 40 bytes, 4,1 (%d, %ld,%ld)", (int)r, ri.data.mouse.lLastX, ri.data.mouse.lLastY);
    }
    g_keep = 0;
    n = sizeof ri; SetLastError(0); r = data((HRAWINPUT)0x1234, RID_INPUT, &ri, &n, 16); e = GetLastError(); check(r == (UINT)-1 && e == ERROR_INVALID_HANDLE, "a wrong handle -> -1, error 6 (%d, %lu)", (int)r, e);
    middle(); n = 99; r = buf(NULL, &n, 16); check(r == 0 && n == 0, "GetRawInputBuffer: nothing there -> 0, size 0 (%d, %u)", (int)r, n);
    mv(4, 0); Sleep(150); mv(2, 0); Sleep(150);
    n = 0; r = buf(NULL, &n, 16); check(r == 0 && n >= 40, "GetRawInputBuffer: size of the next one (%d, %u)", (int)r, n);
    n = sizeof b; r = buf(b, &n, 16); for (i = 0; i < (int)r && i < 8; i++) x += b[i].data.mouse.lLastX;
    check(r != (UINT)-1 && r >= 1 && x == 6, "GetRawInputBuffer: %d entries, motion 6 (%ld)", (int)r, x);
    clear(); pump(100); check(g_n == 0, "and their messages are gone (%d)", g_n);
    check(defp(NULL, 0, 16) == 0 && defp(NULL, 0, 4) != 0, "DefRawInputProc");
}
static void t_device(void)
{
    RAWINPUTDEVICELIST l[32]; RID_DEVICE_INFO di; UINT n = 0, r, i, k; HANDLE dev = NULL; char a[256]; WCHAR w[256]; DWORD e;
    r = list(NULL, &n, sizeof l[0]); check(r == 0 && n >= 1, "GetRawInputDeviceList: %u device(s)", n);
    SetLastError(0); k = 32; r = list(l, &k, 4); check(r == (UINT)-1, "wrong structure size -> -1 (%d)", (int)r);
    n = 32; r = list(l, &n, sizeof l[0]); for (i = 0; i < r && r != (UINT)-1; i++) if (l[i].dwType == RIM_TYPEMOUSE) dev = l[i].hDevice;
    check(dev != NULL, "a mouse is in the list");
    if (!dev) return;
    n = 0; r = infoa(dev, RIDI_DEVICENAME, NULL, &n); k = n; check(r == 0 && n > 4 && n < 256, "device name: %u characters", n);
    n = 2; SetLastError(0); r = infoa(dev, RIDI_DEVICENAME, a, &n); e = GetLastError(); check(r == (UINT)-1 && e == ERROR_INSUFFICIENT_BUFFER && n >= k, "too small -> -1, error 122 (%d, %lu, %u)", (int)r, e, n);
    memset(a, 0, sizeof a); memset(w, 0, sizeof w); n = 256; r = infoa(dev, RIDI_DEVICENAME, a, &n); n = 256; k = infow(dev, RIDI_DEVICENAME, w, &n);
    check(r != (UINT)-1 && k != (UINT)-1 && a[0] == '\\' && w[0] == '\\' && a[5] == (char)w[5], "A and W names: %s", a);
    n = sizeof di; memset(&di, 0, sizeof di); di.cbSize = sizeof di; r = infoa(dev, RIDI_DEVICEINFO, &di, &n);
    check(r == sizeof di && di.dwType == RIM_TYPEMOUSE && di.mouse.dwNumberOfButtons >= 1, "device info: %d bytes, %lu buttons", (int)r, di.mouse.dwNumberOfButtons);
    n = sizeof di; SetLastError(0); r = infoa((HANDLE)0x7777, RIDI_DEVICEINFO, &di, &n); check(r == (UINT)-1, "wrong device -> -1 (%d, error %lu)", (int)r, GetLastError());
}
static void t_nolegacy(void)
{
    check(on(RIDEV_NOLEGACY, g_w), "RIDEV_NOLEGACY registered"); middle();
    mv(4, 0); pump(60); mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0); mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0); pump(120);
    check(g_x == 4 && strstr(g_ev, "L+L-") && !g_legmove && !g_legbtn, "raw only: %s, %ld; legacy moves %d, buttons %d", g_ev, g_x, g_legmove, g_legbtn);
    check(on(0, NULL), "registered without a window (= the focus window)"); middle(); mv(0, 5); pump(120);
    check(g_y == 5 && g_legmove > 0, "motion 0,5 -> %ld,%ld, WM_MOUSEMOVE back (%d)", g_x, g_y, g_legmove);
}
/* another program in front: a copy of this one */
static int front(void)
{
    HWND w = CreateWindowA("STATIC", "RAWMOUSE front", WS_POPUP | WS_VISIBLE | WS_BORDER, 0, 0, 120, 60, NULL, NULL, GetModuleHandleA(NULL), NULL);
    SetForegroundWindow(w); pump(2500); return 0;
}
static void t_sink(void)
{
    char me[MAX_PATH], c[MAX_PATH + 16]; STARTUPINFOA si; PROCESS_INFORMATION pi; int i; DWORD pid = 0;
    memset(&si, 0, sizeof si); si.cb = sizeof si; GetModuleFileNameA(NULL, me, MAX_PATH); sprintf(c, "\"%s\" front", me);
    check(on(RIDEV_INPUTSINK, g_w), "RIDEV_INPUTSINK registered");
    if (!CreateProcessA(NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { say("SKIP background test (no second process)\n"); return; }
    for (i = 0; i < 40; i++) { pump(50); GetWindowThreadProcessId(GetForegroundWindow(), &pid); if (pid == pi.dwProcessId) break; }
    if (pid != pi.dwProcessId) say("SKIP background test (the other window did not come to the front)\n");
    else {
        pump(200); middle(); mv(5, 3); pump(150); check(g_x == 5 && g_y == 3 && g_sink == g_n && g_n, "in the background: %ld,%ld, %d of %d RIM_INPUTSINK", g_x, g_y, g_sink, g_n);
        on(0, g_w); clear(); mv(5, 3); pump(150); check(g_n == 0, "without RIDEV_INPUTSINK nothing (%d)", g_n);
    }
    WaitForSingleObject(pi.hProcess, 10000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    SetForegroundWindow(g_w); pump(200);
}
static void t_keyboard(void)
{
    RAWINPUTDEVICE d[2]; UINT n = 0; DWORD e = regerr(1, 6, 0, g_w, 1, sizeof d[0]);
    on(RIDEV_REMOVE, NULL);
    if (e) {
        say("     keyboard registration refused, error %lu\n", e);
        d[0].usUsagePage = d[1].usUsagePage = 1; d[0].usUsage = 2; d[1].usUsage = 6; d[0].dwFlags = d[1].dwFlags = 0; d[0].hwndTarget = d[1].hwndTarget = g_w;
        check(!reg(d, 2, sizeof d[0]) && regd(NULL, &n, sizeof d[0]) == 0 && n == 0, "mouse + keyboard in one call: refused as a whole (%u registered)", n);
    } else {
        g_keep = 1; clear(); keybd_event(VK_F13, 0, 0, 0); keybd_event(VK_F13, 0, KEYEVENTF_KEYUP, 0); pump(150); g_keep = 0;
        check(g_n > 0, "keyboard registered: then it must deliver (%d)", g_n); regerr(1, 6, RIDEV_REMOVE, NULL, 1, sizeof d[0]);
    }
}
static void t_remove(void)
{
    UINT n = 9; int i;
    on(0, g_w); check(on(RIDEV_REMOVE, NULL), "RIDEV_REMOVE"); middle(); mv(5, 5); pump(120);
    check(g_n == 0 && g_legmove > 0, "no WM_INPUT afterwards (%d), WM_MOUSEMOVE yes (%d)", g_n, g_legmove);
    regd(NULL, &n, sizeof(RAWINPUTDEVICE)); check(n == 0, "nothing registered (%u)", n);
    for (i = 0; i < 30; i++) { on(0, g_w); mv(1, 0); on(RIDEV_REMOVE, NULL); }
    pump(50); on(0, g_w); middle(); mv(-4, 0); mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0); mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0); pump(150);
    check(g_x == -4 && !strcmp(g_ev, "mL+L-"), "on and off 30 times, then on: %ld, %s", g_x, g_ev);
    on(RIDEV_REMOVE, NULL);
}
int main(int c, char **v)
{
    WNDCLASSA wc; RECT r; HMODULE u, k; const char *from = c > 2 ? v[2] : "USER32.DLL"; int old[3], acc[3] = { 0, 0, 0 }, spd = 0; DWORD pid = 0;
    if (c > 1 && !strcmp(v[1], "front")) return front();
    g_f = fopen(c > 1 ? v[1] : "RAWMOUSE.TXT", "w");
    u = GetModuleHandleA("USER32.DLL"); k = c > 2 ? LoadLibraryA(from) : u;
#define F(p, n) p = (void *)GetProcAddress(k, n); if (!p) { check(0, "%s has no %s", from, n); return 1; }
    F(reg, "RegisterRawInputDevices") F(data, "GetRawInputData") F(buf, "GetRawInputBuffer") F(list, "GetRawInputDeviceList") F(infoa, "GetRawInputDeviceInfoA")
    F(infow, "GetRawInputDeviceInfoW") F(regd, "GetRegisteredRawInputDevices") F(defp, "DefRawInputProc") F(setpos, "SetCursorPos") F(clip, "ClipCursor")
    F(getpos, "GetCursorPos") F(getclip, "GetClipCursor")
    memset(&wc, 0, sizeof wc); wc.lpfnWndProc = proc; wc.hInstance = GetModuleHandleA(NULL); wc.lpszClassName = "RAWMOUSE"; wc.style = CS_DBLCLKS;
    wc.hCursor = LoadCursorA(NULL, (LPCSTR)IDC_ARROW); wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1); RegisterClassA(&wc);
    g_w = CreateWindowA("RAWMOUSE", "RAWMOUSE - do not touch the mouse", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 60, 60, 480, 360, NULL, NULL, wc.hInstance, NULL);
    SetForegroundWindow(g_w); SetFocus(g_w); pump(400);
    GetWindowThreadProcessId(GetForegroundWindow(), &pid); if (pid != GetCurrentProcessId()) say("NOTE: the test window is not in front, results will be wrong\n");
    GetClientRect(g_w, &r); ClientToScreen(g_w, (POINT *)&r); g_cx = r.left + r.right / 2; g_cy = r.top + r.bottom / 2;
    /* no pointer acceleration, so that n mickeys are n pixels; put back at the end */
    if (!SystemParametersInfoA(SPI_GETMOUSE, 0, old, 0)) old[0] = old[1] = old[2] = 0;
    SystemParametersInfoA(SPI_SETMOUSE, 0, acc, 0);
    SystemParametersInfoA(0x0070 /* SPI_GETMOUSESPEED */, 0, &spd, 0); if (spd && spd != 10) say("NOTE: pointer speed is %d, not 10: pixel counts differ\n", spd);
    say("functions from %s\n", from);
    t_registration();
    if (on(0, g_w)) { t_motion(); t_glfw(0); t_glfw(1); t_pinned(); t_hidden(); t_owner(); t_buttons(); t_reading(); t_nolegacy(); t_sink(); t_remove(); }
    t_device(); t_keyboard();
    SystemParametersInfoA(SPI_SETMOUSE, 0, old, 0);
    say("%d passed, %d failed\n", g_pass, g_fail);
    if (g_f) fclose(g_f);
    return g_fail != 0;
}
