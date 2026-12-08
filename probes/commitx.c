/* commitx.c - what does Windows 98 answer when commit (RAM + swap file) really runs out? (W3 probe)
 * usage: COMMITX <log> <mode> [chunk MB] [hold s]   (hold: keep the memory that long before freeing - for parallel runs)
 *   mode 0: VirtualAlloc(MEM_RESERVE|MEM_COMMIT) chunks, pages not touched
 *   mode 1: same, every page written (forces RAM / swap file)
 *   mode 2: reserve 1 big range first, then MEM_COMMIT it chunk by chunk and write (PartitionAlloc's pattern)
 * Stops at the first failure, logs the error code, GlobalMemoryStatus and the VMM counters
 * (HKEY_DYN_DATA PerfStats, bytes) at that moment, then frees everything. Windows 95 program (no KernelEx). */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

static DWORD stat(const char *n)
{
    HKEY h; DWORD v = 0, t, s = 4;
    if (RegOpenKeyExA(HKEY_DYN_DATA, "PerfStats\\StatData", 0, KEY_READ, &h) == ERROR_SUCCESS) {
        RegQueryValueExA(h, n, NULL, &t, (BYTE *)&v, &s); RegCloseKey(h);
    }
    return v;
}
static void line(FILE *o, const char *tag, DWORD mb)
{
    MEMORYSTATUS ms; ms.dwLength = sizeof(ms); GlobalMemoryStatus(&ms);
    fprintf(o, "%-8s %5lu MB | phys %lu/%lu pf %lu/%lu | vmm commit %lu swapfile %lu swapinuse %lu free %lu locked %lu\n", tag, mb,
            ms.dwAvailPhys >> 20, ms.dwTotalPhys >> 20, ms.dwAvailPageFile >> 20, ms.dwTotalPageFile >> 20,
            stat("VMM\\cpgCommit") >> 20, stat("VMM\\cpgSwapfile") >> 20, stat("VMM\\cpgSwapfileInUse") >> 20,
            stat("VMM\\cpgFree") >> 20, stat("VMM\\cpgLocked") >> 20);
    fflush(o);
}
int main(int argc, char **argv)
{
    static void *blk[1024]; int n = 0, mode, i; DWORD chunk, mb = 0, err = 0; FILE *o; BYTE *big = NULL; HKEY h;
    if (argc < 3 || !(o = fopen(argv[1], "a"))) return 1;
    mode = atoi(argv[2]); chunk = (argc > 3 ? atoi(argv[3]) : 16) << 20;
    if (RegOpenKeyExA(HKEY_DYN_DATA, "PerfStats\\StartStat", 0, KEY_READ, &h) == ERROR_SUCCESS) {   /* start counters */
        DWORD v, t, s = 4; const char *c[] = { "VMM\\cpgCommit", "VMM\\cpgSwapfile", "VMM\\cpgSwapfileInUse", "VMM\\cpgFree", "VMM\\cpgLocked" };
        for (i = 0; i < 5; i++) { s = 4; RegQueryValueExA(h, c[i], NULL, &t, (BYTE *)&v, &s); }
        RegCloseKey(h);
    }
    fprintf(o, "commitx mode %d chunk %lu MB\n", mode, chunk >> 20); line(o, "start", 0);
    if (mode == 2 && !(big = (BYTE *)VirtualAlloc(NULL, 1900u << 20, MEM_RESERVE, PAGE_NOACCESS))) {
        DWORD r = 1900u << 20;
        while (!big && r > (64u << 20)) { r -= 64u << 20; big = (BYTE *)VirtualAlloc(NULL, r, MEM_RESERVE, PAGE_NOACCESS); }
        fprintf(o, "reserved %lu MB at %p\n", r >> 20, big);
    }
    while (n < 1024) {
        void *p;
        if (mode == 2) p = big ? VirtualAlloc(big + (DWORD)n * chunk, chunk, MEM_COMMIT, PAGE_READWRITE) : NULL;
        else p = VirtualAlloc(NULL, chunk, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!p) { err = GetLastError(); break; }
        if (mode >= 1) for (i = 0; i < (int)chunk; i += 4096) ((BYTE *)p)[i] = (BYTE)i | 1;
        blk[n++] = p; mb += chunk >> 20;
        if (!(n % 8)) line(o, "commit", mb);
    }
    line(o, "FAILED", mb);
    fprintf(o, "first failure after %lu MB: error %lu (NT: 1455 ERROR_COMMITMENT_LIMIT)\n", mb, err); fflush(o);
    if (argc > 4) Sleep(atoi(argv[4]) * 1000);
    if (mode == 2) { if (big) VirtualFree(big, 0, MEM_RELEASE); }
    else for (i = 0; i < n; i++) VirtualFree(blk[i], 0, MEM_RELEASE);
    line(o, "freed", 0); fclose(o);
    return 0;
}
