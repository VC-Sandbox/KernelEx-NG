/* heapstock.c - HEAPSTOCK.EXE out: KEXALIAS.VXD's stock of ready pages for Windows' driver heap (from version 9 on): state (1 in use, 2 not possible here), chunks of
 * 127 pages, pages free, given to the heap, asked for in vain, come back, lowest number free. A Windows 98 program: it does not fill the stock itself. */
#include <windows.h>
#include <stdio.h>
int main(int c, char **v)
{
    FILE *o = fopen(v[1], "w"); char p[MAX_PATH] = "\\\\.\\"; DWORD a[7] = {0}, n = 0, ver = 0; HANDLE h;
    GetWindowsDirectoryA(p + 4, 200); lstrcatA(p, "\\KERNELEX\\KEXALIAS.VXD"); h = CreateFileA(p, 0, 0, NULL, 0, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) { fprintf(o, "no driver, error %lu\n", GetLastError()); fclose(o); return 1; }
    DeviceIoControl(h, 3, NULL, 0, &ver, 4, &n, NULL);
    if (!DeviceIoControl(h, 9, NULL, 0, a, 28, &n, NULL)) fprintf(o, "version %lu, no stock\n", ver);
    else fprintf(o, "version %lu state %lu chunks %lu free %lu given %lu in vain %lu back %lu lowest %lu\n", ver, a[0], a[1], a[2], a[3], a[4], a[5], a[6]);
    fclose(o); return 0;
}
