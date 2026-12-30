/* memfig.c - memory timeline for multi-process runs on Windows 9x (Windows 95 program; runs without KernelEx).
 * usage: MEMFIG <log> <interval ms> [stopfile] [procname]
 *        MEMFIG <log> list      - write every VMM / KERNEL counter name System Monitor knows, once.
 * One line per interval until <stopfile> exists (default C:\MEMFIG.STP):
 *   t=<s> phys <avail>/<total> pf <avail>/<total> | vmm commit, swapfile size, swap in use, locked, free, discards,
 *   page-ins, page-outs (System Monitor counters from HKEY_DYN_DATA\PerfStats) | shared arena free / largest /
 *   committed | count of processes named <procname> (default chrome.exe).
 * All sizes MB. Counter names follow System Monitor (VMM\cpgCommit etc.: despite the name, 98 SE reports BYTES;
 * cDiscards / cPageIns / cPageOuts are running counts). */
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static const char *names[] = { "VMM\\cpgCommit", "VMM\\cpgSwapfile", "VMM\\cpgSwapfileInUse", "VMM\\cpgLocked",
                               "VMM\\cpgFree", "VMM\\cDiscards", "VMM\\cPageIns",
                               "VMM\\cPageOuts", "VMM\\cpgDiskcache", "VMM\\cpgOther" };
#define NN (sizeof(names) / sizeof(names[0]))

static int stat_read(const char *key, const char *name, DWORD *v)
{
    HKEY h; DWORD t, n = sizeof(*v); int ok = 0;
    if (RegOpenKeyExA(HKEY_DYN_DATA, key, 0, KEY_READ, &h) != ERROR_SUCCESS) return 0;
    ok = RegQueryValueExA(h, name, NULL, &t, (BYTE *)v, &n) == ERROR_SUCCESS && n == 4;
    RegCloseKey(h); return ok;
}

static void arena(DWORD *fr, DWORD *big, DWORD *com)
{
    MEMORY_BASIC_INFORMATION m; DWORD a = 0x80000000UL; *fr = *big = *com = 0;
    while (a < 0xC0000000UL && VirtualQuery((void *)a, &m, sizeof(m)) == sizeof(m) && m.RegionSize) {
        if (m.State == MEM_FREE) { *fr += m.RegionSize; if (m.RegionSize > *big) *big = m.RegionSize; }
        else if (m.State == MEM_COMMIT) *com += m.RegionSize;
        a = (DWORD)m.BaseAddress + m.RegionSize;
    }
}

static int count_procs(const char *exe)
{
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); PROCESSENTRY32 pe; int n = 0;
    if (s == INVALID_HANDLE_VALUE) return -1;
    pe.dwSize = sizeof(pe);
    if (Process32First(s, &pe)) do {
        const char *b = strrchr(pe.szExeFile, '\\'); b = b ? b + 1 : pe.szExeFile;
        if (!lstrcmpiA(b, exe)) n++;
    } while (Process32Next(s, &pe));
    CloseHandle(s); return n;
}

int main(int argc, char **argv)
{
    const char *stop = argc > 3 ? argv[3] : "C:\\MEMFIG.STP", *exe = argc > 4 ? argv[4] : "chrome.exe";
    DWORD iv, v, junk, fr, big, com, i, t0 = GetTickCount(); FILE *o; MEMORYSTATUS ms;
    if (argc < 3 || !(o = fopen(argv[1], "a"))) return 1;
    stat_read("PerfStats\\StartStat", "VMM\\cpgCommit", &junk);   /* starts the counters (System Monitor protocol) */
    for (i = 0; i < NN; i++) stat_read("PerfStats\\StartStat", names[i], &junk);
    if (!strcmp(argv[2], "list")) {
        HKEY h; char nm[256]; DWORD k, n;
        if (RegOpenKeyExA(HKEY_DYN_DATA, "PerfStats\\StatData", 0, KEY_READ, &h) == ERROR_SUCCESS) {
            for (k = 0; n = sizeof(nm), RegEnumValueA(h, k, nm, &n, NULL, NULL, NULL, NULL) == ERROR_SUCCESS; k++) {
                DWORD val = 0; stat_read("PerfStats\\StatData", nm, &val); fprintf(o, "%s = %lu\n", nm, val);
            }
            RegCloseKey(h);
        }
        fclose(o); return 0;
    }
    iv = atoi(argv[2]); if (iv < 100) iv = 1000;
    DeleteFileA(stop);
    fprintf(o, "# memfig start tick %lu interval %lu ms; MB; vmm columns: commit swapfile swapinuse locked free discards pageins pageouts diskcache other\n", t0, iv);
    fclose(o);
    while (GetFileAttributesA(stop) == 0xFFFFFFFF) {
        DWORD c[NN];
        for (i = 0; i < NN; i++) c[i] = stat_read("PerfStats\\StatData", names[i], &v) ? v : 0xFFFFFFFF;
        ms.dwLength = sizeof(ms); GlobalMemoryStatus(&ms); arena(&fr, &big, &com);
#define MB(x) ((x) == 0xFFFFFFFF ? -1L : (long)((x) >> 20))   /* the cpg* values are BYTES on 98 SE */
        if ((o = fopen(argv[1], "a"))) {
            fprintf(o, "t=%lu phys %lu/%lu pf %lu/%lu load %lu | vmm %ld %ld %ld %ld %ld %ld %ld %ld %ld %ld | arena free %lu big %lu com %lu | n=%d\n",
                    (GetTickCount() - t0) / 1000, ms.dwAvailPhys >> 20, ms.dwTotalPhys >> 20, ms.dwAvailPageFile >> 20,
                    ms.dwTotalPageFile >> 20, ms.dwMemoryLoad, MB(c[0]), MB(c[1]), MB(c[2]), MB(c[3]), MB(c[4]),
                    (long)c[5], (long)c[6], (long)c[7], MB(c[8]), MB(c[9]), fr >> 20, big >> 20, com >> 20, count_procs(exe));
            fclose(o);
        }
        Sleep(iv);
    }
    return 0;
}
