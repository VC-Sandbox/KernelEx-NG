/* arena.c - ARENA.EXE [outfile]: free space of Windows 98's shared arena (0x80000000-0xBFFFFFFF), appended as one line:
 * time, free MB, largest free block MB, committed MB, number of regions. A plain Windows 9x program (no kexnt). */
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    MEMORY_BASIC_INFORMATION m; DWORD a = 0x80000000UL, fr = 0, big = 0, com = 0, n = 0; SYSTEMTIME t; FILE *o;
    while (a < 0xC0000000UL && VirtualQuery((LPCVOID)(ULONG_PTR)a, &m, sizeof(m)) && m.RegionSize) {
        if (m.State == MEM_FREE) { fr += m.RegionSize; if (m.RegionSize > big) big = m.RegionSize; }
        else if (m.State == MEM_COMMIT) com += m.RegionSize;
        n++; a = (DWORD)(ULONG_PTR)m.BaseAddress + m.RegionSize;
    }
    GetLocalTime(&t);
    o = fopen(argc > 1 ? argv[1] : "C:\\ARENA.TXT", "a"); if (!o) return 1;
    fprintf(o, "%02d:%02d:%02d free %lu MB  largest %lu MB  committed %lu MB  regions %lu\n", t.wHour, t.wMinute, t.wSecond,
            fr >> 20, big >> 20, com >> 20, n);
    fclose(o); return 0;
}
