/* dibsel.c - DIBSEL <out>: what limits large DIB sections on Windows 98. The pixels of each are mapped with a row of 64 KB selectors:
 * the number of DIB sections of 1, 2 and 4 MB halves each time; with every second one of 512 KB deleted, none of 1 MB can be made though half
 * of the room is free and a file mapping of 28 MB works; one on a reserved (not committed) section keeps such a row for later. */
#include <windows.h>
#include <stdio.h>
static HBITMAP t[3000];
static HBITMAP mk(int kb, HANDLE sec) { BITMAPINFO i; void *b; memset(&i, 0, sizeof i); i.bmiHeader.biSize = 40; i.bmiHeader.biWidth = 256; i.bmiHeader.biHeight = kb; i.bmiHeader.biPlanes = 1; i.bmiHeader.biBitCount = 32; return CreateDIBSection(0, &i, 0, &b, sec, 0); }
static int room(void) { HANDLE h = CreateFileMappingA(INVALID_HANDLE_VALUE, 0, PAGE_READWRITE, 0, 28 << 20, 0); void *p = h ? MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 0) : 0; if (p) UnmapViewOfFile(p); if (h) CloseHandle(h); return p != 0; }
static int one(int kb) { HBITMAP b = mk(kb, 0); if (b) DeleteObject(b); return b != 0; }
int main(int c, char **v)
{
    FILE *o = fopen(v[1], "a"); int s, n, i, m; MEMORYSTATUS a = { sizeof a }, b = { sizeof b }; HANDLE h; HBITMAP r;
    for (s = 512; s <= 8192; s *= 2) { for (n = 0; n < 3000 && (t[n] = mk(s, 0)); n++); for (i = 0; i < n; i++) DeleteObject(t[i]); fprintf(o, "DIBs of %d KB: %d = %d selectors\n", s, n, n * s / 64); fflush(o); }
    fprintf(o, "27 MB before: %d\n", one(27000));
    GlobalMemoryStatus(&a); h = CreateFileMappingA(INVALID_HANDLE_VALUE, 0, PAGE_READWRITE | SEC_RESERVE, 0, 28 << 20, 0); r = mk(28 << 10, h); GlobalMemoryStatus(&b);
    fprintf(o, "reserve %p: takes %ld KB of memory\n", r, (long)(a.dwAvailPageFile - b.dwAvailPageFile) / 1024);
    for (n = 0; n < 3000 && (t[n] = mk(512, 0)); n++); for (i = m = 0; i < n; i += 2) { DeleteObject(t[i]); m++; }
    fprintf(o, "512 KB: %d made, %d deleted: 1 MB %d, 27 MB %d, mapping of 28 MB %d\n", n, m, one(1024), one(27000), room());
    DeleteObject(r); CloseHandle(h); fprintf(o, "reserve given back: 1 MB %d, 27 MB %d\n", one(1024), one(27000));
    for (i = 1; i < n; i += 2) DeleteObject(t[i]);
    fprintf(o, "all deleted: 27 MB %d\n", one(27000)); fclose(o); return 0;
}
