/*
 * memstat_ext.c - KernelEx-NG: GlobalMemoryStatusEx that counts Windows 98's disk cache as available memory.
 *
 * Build 59: Chromium was slow and froze now and then. CHRLOG4 shows "Discarding multiple pages" every 5 s for the
 * whole run = Chromium's memory-pressure monitor saw CRITICAL pressure all the time (free physical memory below
 * 200 MB on a machine with less than 4 GB). Critical pressure means: tabs discarded, V8 full garbage collections,
 * image/font/raster caches thrown away and rebuilt - on every 5-second tick.
 *
 * Windows 98's dwAvailPhys counts only completely unused pages. VCACHE (the disk cache) grows into almost all
 * the rest and gives pages back the moment a program needs them - Windows NT reports such memory (its standby
 * list) as available, Windows 98 does not. So here: available = Windows 98's free pages + the disk cache above
 * its minimum size, both read from Windows 98's own performance counters (HKEY_DYN_DATA\PerfStats, the numbers
 * System Monitor shows). If the counters cannot be read, the Windows 98 numbers are passed on unchanged.
 */
#include "kexnt_common.h"

FARPROC kex_prev_impl(const char *dll, const char *name);   /* gdiguard_ext.c */

typedef struct {
    DWORD dwLength, dwMemoryLoad;
    DWORDLONG ullTotalPhys, ullAvailPhys, ullTotalPageFile, ullAvailPageFile, ullTotalVirtual, ullAvailVirtual, ullAvailExtendedVirtual;
} MSX_;

static volatile LONG g_state;          /* 0 not tried, 1 counters work, -1 not available */
static volatile DWORD g_tick, g_cur, g_min, g_which;

static BOOL dyn_read(HKEY k, const char *name, DWORD *v)
{
    DWORD t, n = sizeof(DWORD), d = 0;
    if (RegQueryValueExA(k, name, NULL, &t, (BYTE *)&d, &n) != ERROR_SUCCESS || n != sizeof(DWORD)) return FALSE;
    *v = d; return TRUE;
}

/* disk-cache pages now and its minimum (4 KB pages); which = 1 VCACHE counters, 2 VMM counters */
int kex_memstat_cache(DWORD *cur, DWORD *min)
{
    static const char *const names[4] = { "VCACHE\\cCurPages", "VCACHE\\cMinPages", "VMM\\cpgDiskcache", "VMM\\cpgDiskcacheMin" };
    HKEY k; DWORD now = GetTickCount(), c = 0, m = 0, d; int i, which = 0;
    if (g_state < 0) return 0;
    if (g_state > 0 && now - g_tick < 1000) { *cur = g_cur; *min = g_min; return (int)g_which; }
    if (g_state == 0 && RegOpenKeyExA(HKEY_DYN_DATA, "PerfStats\\StartStat", 0, KEY_READ, &k) == ERROR_SUCCESS) {
        for (i = 0; i < 4; i++) dyn_read(k, names[i], &d);     /* reading StartStat switches a counter on */
        RegCloseKey(k);
    }
    if (RegOpenKeyExA(HKEY_DYN_DATA, "PerfStats\\StatData", 0, KEY_READ, &k) != ERROR_SUCCESS) { g_state = -1; return 0; }
    if (dyn_read(k, names[0], &c) && dyn_read(k, names[1], &m)) which = 1;
    else if (dyn_read(k, names[2], &c) && dyn_read(k, names[3], &m)) which = 2;
    RegCloseKey(k);
    if (!which) { g_state = -1; return 0; }
    if (m > c) m = c;
    g_cur = c; g_min = m; g_which = (DWORD)which; g_tick = now; g_state = 1;
    *cur = c; *min = m;
    return which;
}

/* build 170 (W4): NT-style commit figures from Windows 98's own counters. Measured (probes/memnt.c, commitx.c, 2 GB VM):
 * a modern program got page file 0 / 0 and GetPerformanceInfo commit 0 / 0 / 0, while the VMM counted 235 .. 2224 MB
 * committed and refused commits at ~4094 MB = RAM 2047 + swap file 2047 (Windows 98's swap file maximum). NT reports
 * the commit limit as the page-file total and limit - charge as available page file. Here: charge = VMM cpgCommit;
 * limit = RAM + the swap file's maximum: [386Enh] MaxPagingFileSize if set, else current swap file + free space on the
 * swap drive, at most 2047 MB. KexNG\\NtMemFigures=0 = Windows 98's figures (A/B). */
static BOOL nt_figures_on(void)
{
    static LONG on = -1;
    if (on < 0) {
        HKEY hk; DWORD v = 1, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "NtMemFigures", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 1;
            RegCloseKey(hk);
        }
        on = v != 0;
    }
    return on != 0;
}
static BOOL vmm_counter(const char *name, DWORD *v)
{
    HKEY k; DWORD t, n = sizeof(DWORD), d;
    if (RegOpenKeyExA(HKEY_DYN_DATA, "PerfStats\\StartStat", 0, KEY_READ, &k) == ERROR_SUCCESS) {   /* switches the counter on */
        RegQueryValueExA(k, name, NULL, &t, (BYTE *)&d, &n); RegCloseKey(k);
    }
    n = sizeof(DWORD);
    if (RegOpenKeyExA(HKEY_DYN_DATA, "PerfStats\\StatData", 0, KEY_READ, &k) != ERROR_SUCCESS) return FALSE;
    if (RegQueryValueExA(k, name, NULL, &t, (BYTE *)v, &n) != ERROR_SUCCESS || n != sizeof(DWORD)) { RegCloseKey(k); return FALSE; }
    RegCloseKey(k); return TRUE;
}
static volatile DWORD g_cf_tick, g_cf_swapmax, g_cf_peak;
/* commit charge, limit and this process's view of the peak (bytes); FALSE when the counters are not readable */
BOOL kex_commit_figures(DWORDLONG total_phys, DWORDLONG *charge, DWORDLONG *limit, DWORDLONG *peak)
{
    DWORD commit, swap = 0, now = GetTickCount();
    if (!nt_figures_on() || !vmm_counter("VMM\\cpgCommit", &commit)) return FALSE;
    vmm_counter("VMM\\cpgSwapfile", &swap);
    if (!g_cf_tick || now - g_cf_tick > 5000) {         /* the swap file's maximum, looked up every 5 s */
        DWORD max = GetPrivateProfileIntA("386Enh", "MaxPagingFileSize", 0, "SYSTEM.INI") * 1024;   /* KB in SYSTEM.INI */
        if (!max) {
            char drive[MAX_PATH]; ULARGE_INTEGER fa, tot, fr; DWORDLONG m = swap;
            typedef BOOL (WINAPI *T_GDFSE)(LPCSTR, PULARGE_INTEGER, PULARGE_INTEGER, PULARGE_INTEGER);
            T_GDFSE g = (T_GDFSE)(void *)kex_sysproc("KERNEL32.DLL", "GetDiskFreeSpaceExA");
            if (!GetPrivateProfileStringA("386Enh", "PagingDrive", "", drive, 4, "SYSTEM.INI") || !drive[0])
                GetWindowsDirectoryA(drive, MAX_PATH);
            drive[1] = ':'; drive[2] = '\\'; drive[3] = 0;
            if (g && g(drive, &fa, &tot, &fr)) m += fa.QuadPart;
            max = m > 0x7FF00000ULL ? 0x7FF00000UL : (DWORD)m;            /* Windows 98 keeps the swap file below 2 GB */
        }
        g_cf_swapmax = max; g_cf_tick = now ? now : 1;
    }
    *charge = commit;
    *limit = total_phys + (g_cf_swapmax > swap ? g_cf_swapmax : swap);
    if (*limit < *charge) *limit = *charge;
    if (commit > g_cf_peak) g_cf_peak = commit;
    *peak = g_cf_peak;
    return TRUE;
}

typedef BOOL (WINAPI *T_GMSX)(MSX_ *);
BOOL KEXAPI kex_GlobalMemoryStatusEx(MSX_ *m)
{
    static T_GMSX prev;
    DWORD cur = 0, min = 0;
    if (!prev) prev = (T_GMSX)(void *)kex_prev_impl("KERNEL32.DLL", "GlobalMemoryStatusEx");
    if (!prev || (void *)prev == (void *)kex_GlobalMemoryStatusEx) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (!prev(m)) return FALSE;
    if (m->ullAvailPageFile < (32u << 20)) {   /* build 85: build 84's renderer died of "out of memory" with 0 here */
        static LONG once; if (!InterlockedExchange(&once, 1)) {
            void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
            char win[MAX_PATH]; ULARGE_INTEGER fa, tot, fr; DWORD freemb = 0xFFFFFFFF;
            if (GetWindowsDirectoryA(win, MAX_PATH) >= 3) {
                typedef BOOL (WINAPI *T_GDFSE)(LPCSTR, PULARGE_INTEGER, PULARGE_INTEGER, PULARGE_INTEGER);
                T_GDFSE g = (T_GDFSE)(void *)kex_sysproc("KERNEL32.DLL", "GetDiskFreeSpaceExA");
                win[3] = 0;
                if (g && g(win, &fa, &tot, &fr)) freemb = (DWORD)(fa.QuadPart >> 20);
            }
            kex_crashnote("memory status: swap file (page file) nearly full (total MB, available MB, free MB on the Windows drive, physical available MB)",
                          (DWORD)(m->ullTotalPageFile >> 20), (DWORD)(m->ullAvailPageFile >> 20), freemb, (DWORD)(m->ullAvailPhys >> 20));
        }
    }
    {   DWORDLONG charge, limit, peak;                  /* build 170 (W4): page file = commit limit, as on NT */
        if (kex_commit_figures(m->ullTotalPhys, &charge, &limit, &peak)) {
            m->ullTotalPageFile = limit; m->ullAvailPageFile = limit - charge;
        }
    }
    if (kex_memstat_cache(&cur, &min) && cur > min && m->ullTotalPhys) {
        DWORDLONG avail = m->ullAvailPhys + (DWORDLONG)(cur - min) * 4096;
        if (avail > m->ullTotalPhys) avail = m->ullTotalPhys;
        if (avail > m->ullAvailPhys) {
            m->ullAvailPhys = avail;
            m->dwMemoryLoad = (DWORD)(100 - (avail * 100) / m->ullTotalPhys);
            {   static LONG once; if (!InterlockedExchange(&once, 1)) {
                    void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
                    kex_crashnote("memory status: disk cache counted as available (cache pages, minimum, available MB, total MB)",
                                  cur, min, (DWORD)(avail >> 20), (DWORD)(m->ullTotalPhys >> 20)); } }
        }
    }
    return TRUE;
}
