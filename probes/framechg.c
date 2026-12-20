/* framechg.c - FRAMECHG.EXE hwnd > out: SetWindowPos(hwnd, SWP_FRAMECHANGED) - the window answers WM_NCCALCSIZE again -
 * and the client rectangle before and after (does a program with its own title bar take the caption area?).
 * A plain Windows 9x program. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static void show(const char *w, HWND h)
{
    RECT wr, cr; POINT o = { 0, 0 };
    GetWindowRect(h, &wr); GetClientRect(h, &cr); ClientToScreen(h, &o);
    printf("%s: style %08lx win (%ld,%ld)-(%ld,%ld) client at (%ld,%ld) %ldx%ld\n", w, (unsigned long)GetWindowLongA(h, GWL_STYLE),
           wr.left, wr.top, wr.right, wr.bottom, o.x, o.y, cr.right, cr.bottom);
}
int main(int argc, char **argv)
{
    HWND h = (HWND)(ULONG_PTR)(argc > 1 ? strtoul(argv[1], NULL, 16) : 0);
    show("before", h);
    printf("SetWindowPos %d\n", SetWindowPos(h, NULL, 0, 0, 0, 0, SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE));
    Sleep(1500);
    show("after", h);
    return 0;
}
