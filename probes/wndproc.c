/* wndproc.c - WNDPROC.EXE hwnd > out: a window's procedure (GWL_WNDPROC, as the A and W views give it) and its class's
 * (GCL_WNDPROC) - to find the code that handles a message of another program's window. A plain Windows 9x program. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv)
{
    HWND h = (HWND)(ULONG_PTR)(argc > 1 ? strtoul(argv[1], NULL, 16) : 0); char c[64] = "";
    GetClassNameA(h, c, sizeof(c));
    printf("%s: USERDATA %08lx GWL_WNDPROC A %08lx W %08lx  GCL_WNDPROC A %08lx W %08lx unicode %d\n", c,
           (unsigned long)GetWindowLongA(h, GWL_USERDATA), (unsigned long)GetWindowLongA(h, GWL_WNDPROC), (unsigned long)GetWindowLongW(h, GWL_WNDPROC),
           (unsigned long)GetClassLongA(h, GCL_WNDPROC), (unsigned long)GetClassLongW(h, GCL_WNDPROC), IsWindowUnicode(h));
    return 0;
}
