/* wininfo.c - class style, window style and extended style of a window (and its children): WININFO <hwnd hex> <log> */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static FILE *o;
static void show(HWND h, int depth)
{
    char cls[64] = "", txt[64] = ""; RECT r;
    GetClassNameA(h, cls, sizeof(cls)); GetWindowTextA(h, txt, sizeof(txt)); GetWindowRect(h, &r);
    fprintf(o, "%*s%08lx class \"%s\" class style %08lx style %08lx exstyle %08lx visible %d rect (%ld,%ld)-(%ld,%ld) \"%s\"\n", depth * 2, "",
            (unsigned long)(ULONG_PTR)h, cls, (unsigned long)GetClassLongA(h, GCL_STYLE), (unsigned long)GetWindowLongA(h, GWL_STYLE),
            (unsigned long)GetWindowLongA(h, GWL_EXSTYLE), IsWindowVisible(h), r.left, r.top, r.right, r.bottom, txt);
}
static BOOL CALLBACK child(HWND h, LPARAM l) { if (GetParent(h) == (HWND)l) show(h, 1); return TRUE; }
static BOOL CALLBACK top(HWND h, LPARAM pid) { DWORD p = 0; GetWindowThreadProcessId(h, &p); if (p == (DWORD)pid) { show(h, 0); EnumChildWindows(h, child, (LPARAM)h); } return TRUE; }
int main(int argc, char **argv)
{
    HWND h; DWORD pid = 0;
    if (argc < 3 || !(o = fopen(argv[2], "w"))) return 1;
    h = (HWND)(ULONG_PTR)strtoul(argv[1], NULL, 16);
    GetWindowThreadProcessId(h, &pid);
    EnumWindows(top, (LPARAM)pid);        /* every top-level window of that process */
    fclose(o); return 0;
}
