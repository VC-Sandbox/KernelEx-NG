/* winframe.c - WINFRAME.EXE [pid] > out: every visible top-level window (of one process, pid in hex): style, extended style,
 * window and client rectangles (screen) and the bounding box of its window region (SetWindowRgn) - how a program with
 * its own title bar (Office 2007/2010) shapes its frame. A plain Windows 9x program. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static DWORD g_pid;
static BOOL CALLBACK one(HWND w, LPARAM l)
{
    DWORD pid = 0; RECT wr, cr, rb; POINT o = { 0, 0 }; char t[80] = "", c[64] = ""; HRGN r = CreateRectRgn(0, 0, 0, 0); int k;
    GetWindowThreadProcessId(w, &pid);
    if ((g_pid && pid != g_pid) || !IsWindowVisible(w)) { DeleteObject(r); return TRUE; }
    GetWindowTextA(w, t, sizeof(t)); GetClassNameA(w, c, sizeof(c));
    GetWindowRect(w, &wr); GetClientRect(w, &cr); ClientToScreen(w, &o);
    k = GetWindowRgn(w, r); SetRectEmpty(&rb); if (k != ERROR) GetRgnBox(r, &rb);
    printf("%08lx %-20s style %08lx ex %08lx win (%ld,%ld)-(%ld,%ld) client at (%ld,%ld) %ldx%ld region %s (%ld,%ld)-(%ld,%ld) \"%s\"\n",
           (unsigned long)(ULONG_PTR)w, c, (unsigned long)GetWindowLongA(w, GWL_STYLE), (unsigned long)GetWindowLongA(w, GWL_EXSTYLE),
           wr.left, wr.top, wr.right, wr.bottom, o.x, o.y, cr.right, cr.bottom,
           k == ERROR ? "none" : k == NULLREGION ? "null" : k == SIMPLEREGION ? "simple" : "complex", rb.left, rb.top, rb.right, rb.bottom, t);
    DeleteObject(r);
    return TRUE;
}
int main(int argc, char **argv)
{
    g_pid = argc > 1 ? strtoul(argv[1], NULL, 16) : 0;
    EnumWindows(one, 0);
    return 0;
}
