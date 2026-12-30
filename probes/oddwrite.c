/* oddwrite.c - probe: speed of 64 KB WriteFile / ReadFile calls when the file position and the buffer do not have the same
 * alignment (Windows 98 moves the whole sectors straight between the program's memory and the disk; an address that is not
 * a multiple of 4 cannot use DMA). ODDWRITE.EXE [MB] > out.txt */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static DWORD WT;
static BYTE raw[0x20000];
static void run(int wr, DWORD first, DWORD align, DWORD mb)
{
    BYTE *b = (BYTE *)(((DWORD)raw + 0xFFF) & ~0xFFFU) + align; DWORD n, i, t, cnt = mb * 16; HANDLE f;
    f = CreateFileA("C:\\ODDW.TMP", GENERIC_READ | GENERIC_WRITE, 0, NULL, wr ? CREATE_ALWAYS : OPEN_EXISTING, WT, NULL);
    if (f == INVALID_HANDLE_VALUE) { printf("open %lu\n", GetLastError()); return; }
    if (first) { if (wr) WriteFile(f, b, first, &n, NULL); else ReadFile(f, b, first, &n, NULL); }
    t = GetTickCount();
    for (i = 0; i < cnt; i++) if (!(wr ? WriteFile(f, b, 0x10000, &n, NULL) : ReadFile(f, b, 0x10000, &n, NULL)) || !n) break;
    t = GetTickCount() - t; CloseHandle(f);
    printf("%s position +%lu buffer +%lu: %lu KB in %lu ms = %lu KB/s\n", wr ? "write" : "read ", first, align, i * 64, t, t ? i * 64000 / t : 0); fflush(stdout);
}
int main(int c, char **v)   /* ODDWRITE.EXE MB flags(hex): 80000000 write-through, 08000000 sequential scan, 10000000 random access */
{
    static const DWORD P[][2] = { { 0, 0 }, { 1, 0 }, { 1, 12 }, { 2, 0 }, { 4, 0 }, { 1, 1 }, { 1, 0x201 } }; DWORD mb = c > 1 ? atoi(v[1]) : 4; int i;
    if (c > 2) WT = strtoul(v[2], NULL, 16);
    printf("flags %08lx\n", WT);
    for (i = 0; i < 7; i++) { run(1, P[i][0], P[i][1], mb); run(0, P[i][0], P[i][1], mb); }
    DeleteFileA("C:\\ODDW.TMP"); printf("done\n"); return 0;
}
