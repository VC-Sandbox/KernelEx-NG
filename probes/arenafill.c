/* arenafill.c - occupy Windows 9x's shared arena (0x80000000-0xBFFFFFFF) with page-file mappings of <MB> MB until the
 * largest free block is below <target MB>, report it, then hold for <seconds>. usage: ARENAFILL <MB> <targetMB> <s> <log> */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static DWORD largest(DWORD *total)
{
    MEMORY_BASIC_INFORMATION m; BYTE *p = (BYTE *)0x80000000UL; DWORD best = 0; *total = 0;
    while ((DWORD)p < 0xC0000000UL && VirtualQuery(p, &m, sizeof(m))) {
        if (m.State == MEM_FREE) { if (m.RegionSize > best) best = m.RegionSize; *total += m.RegionSize; }
        p = (BYTE *)m.BaseAddress + m.RegionSize;
    }
    return best;
}
int main(int argc, char **argv)
{
    DWORD mb, target, secs, tot, big; int n = 0; FILE *o;
    if (argc < 5) return 1;
    mb = atoi(argv[1]); target = atoi(argv[2]); secs = atoi(argv[3]);
    while ((big = largest(&tot)) >= target * 1048576UL && n < 64) {
        DWORD sz = big - mb * 1048576UL > target * 1048576UL ? mb * 1048576UL : big - (target - 8) * 1048576UL;
        HANDLE h = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, sz, NULL);
        if (!h || !MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 0)) break;
        n++;
    }
    big = largest(&tot);
    o = fopen(argv[4], "a");
    if (o) { fprintf(o, "arenafill: %d mappings, largest free block %lu MB, free total %lu MB\n", n, big >> 20, tot >> 20); fclose(o); }
    Sleep(secs * 1000);
    return 0;
}
