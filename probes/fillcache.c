/* fillcache.c dir [seconds] - reads every file below dir once, so that Windows' disk cache grows as in a long session */
#include <windows.h>
#include <stdio.h>
static char buf[65536]; static DWORD t0, lim; static double sum;
static void walk(const char *d)
{
    char p[MAX_PATH]; WIN32_FIND_DATAA w; HANDLE h, f; DWORD g;
    if (strlen(d) > 200) return;
    sprintf(p, "%s\\*.*", d); if ((h = FindFirstFileA(p, &w)) == INVALID_HANDLE_VALUE) return;
    do {
        if (w.cFileName[0] == '.' || GetTickCount() - t0 > lim || strlen(d) + strlen(w.cFileName) > 250) continue;
        sprintf(p, "%s\\%s", d, w.cFileName);
        if (w.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { walk(p); continue; }
        if (!lstrcmpiA(w.cFileName, "WIN386.SWP") || (f = CreateFileA(p, GENERIC_READ, 3, NULL, OPEN_EXISTING, 0, NULL)) == INVALID_HANDLE_VALUE) continue;
        while (ReadFile(f, buf, sizeof(buf), &g, NULL) && g) sum += g;
        CloseHandle(f);
    } while (FindNextFileA(h, &w));
    FindClose(h);
}
int main(int argc, char **argv)
{
    MEMORYSTATUS m; t0 = GetTickCount(); lim = (argc > 2 ? atoi(argv[2]) : 300) * 1000; walk(argc > 1 ? argv[1] : "C:");
    GlobalMemoryStatus(&m); printf("%.0f MB read in %lu s, free RAM %lu MB\n", sum / 1048576, (GetTickCount() - t0) / 1000, m.dwAvailPhys >> 20); return 0;
}
