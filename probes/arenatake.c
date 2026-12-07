/* arenatake.c - reserve exactly <MB> MB of Windows 9x's shared arena (0x80000000-0xBFFFFFFF) in 32 MB page-file
 * mappings (SEC_RESERVE: address space only, no commit), like the display blocks SoftGPU / VMware SVGA take at boot
 * (~384 MB on the user's VM), then hold for <seconds> (0 = until C:\ARENATAK.STP exists).
 * usage: ARENATAK <MB> <seconds> <log>   (Windows 95 program; runs without KernelEx) */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static void arena(DWORD *fr, DWORD *big)
{
    MEMORY_BASIC_INFORMATION m; DWORD a = 0x80000000UL; *fr = *big = 0;
    while (a < 0xC0000000UL && VirtualQuery((void *)a, &m, sizeof(m)) == sizeof(m) && m.RegionSize) {
        if (m.State == MEM_FREE) { *fr += m.RegionSize; if (m.RegionSize > *big) *big = m.RegionSize; }
        a = (DWORD)m.BaseAddress + m.RegionSize;
    }
}
int main(int argc, char **argv)
{
    DWORD mb, secs, done = 0, fr0, big0, fr, big; FILE *o;
    if (argc < 4) return 1;
    mb = atoi(argv[1]); secs = atoi(argv[2]); arena(&fr0, &big0);
    while (done < mb) {
        DWORD c = mb - done > 32 ? 32 : mb - done;
        HANDLE h = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, c << 20, NULL);
        if (!h || !MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 0)) break;
        done += c;
    }
    arena(&fr, &big);
    if ((o = fopen(argv[3], "a"))) {
        fprintf(o, "arenatake: reserved %lu of %lu MB; arena free %lu -> %lu MB, largest %lu -> %lu MB\n", done, mb, fr0 >> 20,
                fr >> 20, big0 >> 20, big >> 20);
        fclose(o);
    }
    DeleteFileA("C:\\ARENATAK.STP");
    if (secs) Sleep(secs * 1000);
    else while (GetFileAttributesA("C:\\ARENATAK.STP") == 0xFFFFFFFF) Sleep(1000);
    return 0;
}
