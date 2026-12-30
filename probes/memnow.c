/* memnow.c - one line of memory state: MEMNOW <log> <tag>. Native GlobalMemoryStatus (RAM, page file) and a VirtualQuery
 * walk of the Windows 9x shared arena 80000000-BFFFFFFF (all processes share it): free total, largest free block,
 * committed total. Windows 95 program (runs without KernelEx). */
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    MEMORYSTATUS ms; MEMORY_BASIC_INFORMATION mbi; DWORD a = 0x80000000, fr = 0, big = 0, com = 0, res = 0; FILE *o;
    if (argc < 3 || !(o = fopen(argv[1], "a"))) return 1;
    ms.dwLength = sizeof(ms); GlobalMemoryStatus(&ms);
    while (a < 0xC0000000 && VirtualQuery((void *)a, &mbi, sizeof(mbi)) == sizeof(mbi) && mbi.RegionSize) {
        if (mbi.State == MEM_FREE) { fr += mbi.RegionSize; if (mbi.RegionSize > big) big = mbi.RegionSize; }
        else if (mbi.State == MEM_COMMIT) com += mbi.RegionSize; else res += mbi.RegionSize;
        a += mbi.RegionSize;
    }
    fprintf(o, "%lu %-10s RAM free %4lu/%4lu MB  pagefile free %4lu/%4lu MB  load %2lu%%  | shared arena free %4lu MB (largest %4lu)  committed %4lu  reserved %4lu\n",
            GetTickCount() / 1000, argv[2], ms.dwAvailPhys >> 20, ms.dwTotalPhys >> 20, ms.dwAvailPageFile >> 20, ms.dwTotalPageFile >> 20, ms.dwMemoryLoad,
            fr >> 20, big >> 20, com >> 20, res >> 20);
    fclose(o); return 0;
}
