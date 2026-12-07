/* ptinval.c - which window Windows thinks owns a screen point, then invalidate + erase it: PTINVAL <x> <y> <log> */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv)
{
    POINT p; HWND h; char cls[64] = ""; RECT r; FILE *o; HRGN g; int k;
    if (argc < 4 || !(o = fopen(argv[3], "a"))) return 1;
    p.x = atoi(argv[1]); p.y = atoi(argv[2]);
    h = WindowFromPoint(p); GetClassNameA(h, cls, sizeof(cls)); GetWindowRect(h, &r);
    fprintf(o, "point (%ld,%ld): window %08lx \"%s\" rect (%ld,%ld)-(%ld,%ld)\n", p.x, p.y, (unsigned long)(ULONG_PTR)h, cls, r.left, r.top, r.right, r.bottom);
    g = CreateRectRgn(0, 0, 0, 0); k = GetUpdateRgn(h, g, FALSE); GetRgnBox(g, &r);
    fprintf(o, "  its update region before: kind %d box (%ld,%ld)-(%ld,%ld)\n", k, r.left, r.top, r.right, r.bottom);
    InvalidateRect(h, NULL, TRUE);
    fprintf(o, "  invalidated whole window\n");
    fclose(o); return 0;
}
