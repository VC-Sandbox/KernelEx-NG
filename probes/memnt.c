/* memnt.c - the memory figures a modern (NT 6) program gets under kexnt, next to Windows 98's own VMM counters (W4).
 * Linked as an NT 6.0 program so KernelEx/kexnt handle its calls. usage: MEMNT <log> <tag>
 * One line: GlobalMemoryStatusEx (MB), GetPerformanceInfo (commit total/limit/peak, physical, MB), VMM counters (MB). */
#include <windows.h>
#include <stdio.h>
typedef struct { DWORD cb; SIZE_T CommitTotal, CommitLimit, CommitPeak, PhysicalTotal, PhysicalAvailable, SystemCache, KernelTotal,
                 KernelPaged, KernelNonpaged, PageSize; DWORD HandleCount, ProcessCount, ThreadCount; } PI_;
typedef BOOL (WINAPI *T_GPI)(PI_ *, DWORD);
typedef BOOL (WINAPI *T_GMSX)(MEMORYSTATUSEX *);
static DWORD vmm(const char *n)
{
    HKEY h; DWORD v = 0, t, s = 4;
    if (RegOpenKeyExA(HKEY_DYN_DATA, "PerfStats\\StartStat", 0, KEY_READ, &h) == ERROR_SUCCESS) { RegQueryValueExA(h, n, NULL, &t, (BYTE *)&v, &s); RegCloseKey(h); }
    s = 4; v = 0;
    if (RegOpenKeyExA(HKEY_DYN_DATA, "PerfStats\\StatData", 0, KEY_READ, &h) == ERROR_SUCCESS) { RegQueryValueExA(h, n, NULL, &t, (BYTE *)&v, &s); RegCloseKey(h); }
    return v >> 20;
}
int main(int argc, char **argv)
{
    MEMORYSTATUSEX m; PI_ pi; FILE *o; T_GPI gpi; T_GMSX gm; HMODULE k = GetModuleHandleA("kernel32.dll");
    if (argc < 3 || !(o = fopen(argv[1], "a"))) return 1;
    gm = (T_GMSX)GetProcAddress(k, "GlobalMemoryStatusEx");
    gpi = (T_GPI)GetProcAddress(k, "K32GetPerformanceInfo");
    memset(&m, 0, sizeof(m)); m.dwLength = sizeof(m); memset(&pi, 0, sizeof(pi)); pi.cb = sizeof(pi);
    if (gm) gm(&m);
    if (gpi) gpi(&pi, sizeof(pi));
    fprintf(o, "%-8s GMSX load %lu%% phys %lu/%lu pagefile %lu/%lu virt %lu/%lu | GPI commit %lu/%lu peak %lu phys %lu/%lu cache %lu | "
               "VMM commit %lu swapfile %lu inuse %lu free %lu locked %lu cache %lu\n", argv[2], m.dwMemoryLoad,
            (DWORD)(m.ullAvailPhys >> 20), (DWORD)(m.ullTotalPhys >> 20), (DWORD)(m.ullAvailPageFile >> 20), (DWORD)(m.ullTotalPageFile >> 20), (DWORD)(m.ullAvailVirtual >> 20),
            (DWORD)(m.ullTotalVirtual >> 20), (DWORD)(pi.CommitTotal * pi.PageSize >> 20), (DWORD)(pi.CommitLimit * pi.PageSize >> 20),
            (DWORD)(pi.CommitPeak * pi.PageSize >> 20), (DWORD)(pi.PhysicalAvailable * pi.PageSize >> 20), (DWORD)(pi.PhysicalTotal * pi.PageSize >> 20),
            (DWORD)(pi.SystemCache * pi.PageSize >> 20), vmm("VMM\\cpgCommit"), vmm("VMM\\cpgSwapfile"), vmm("VMM\\cpgSwapfileInUse"),
            vmm("VMM\\cpgFree"), vmm("VMM\\cpgLocked"), vmm("VMM\\cpgDiskcache"));
    fclose(o); return 0;
}
