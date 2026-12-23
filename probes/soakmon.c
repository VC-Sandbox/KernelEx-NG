/* soakmon.c - SOAKMON.EXE: what a long Windows 98 session uses up. A plain Windows 95 program (no kexnt).
 *   SOAKMON <log> <tag>                    one line now
 *   SOAKMON <log> <tag> full               one line, every allocation of the shared arena (80000000-BFFFFFFF), every LDT descriptor
 *   SOAKMON <log> every <s> <stop file>    a line every <s> seconds until <stop file> exists
 * Line: tag, seconds since start of Windows, MB free of RAM / page file, commit / swap / locked MB of the VMM, the shared arena's
 * free / largest / committed / reserved KB and number of allocations, LDT descriptors in use / of, free system / GDI / USER resources
 * in percent, bytes free below 1 MB in all / in one piece, processes / threads / different modules, global atoms. */
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct { DWORD base, size, com, type; } AL;
static AL al[16384]; static int nal;
static int stat_read(const char *key, const char *name, DWORD *v)
{
    HKEY h; DWORD t, n = sizeof(*v); int ok = 0;
    if (RegOpenKeyExA(HKEY_DYN_DATA, key, 0, KEY_READ, &h) != ERROR_SUCCESS) return 0;
    ok = RegQueryValueExA(h, name, NULL, &t, (BYTE *)v, &n) == ERROR_SUCCESS; RegCloseKey(h); return ok;
}
static long st(const char *n) { DWORD v = 0; return stat_read("PerfStats\\StatData", n, &v) ? (long)(v >> 20) : -1; }
static void ldt(int *used, int *all, FILE *o)
{
    BYTE gd[6], *g, *l; WORD s; DWORD base, lim, i, n; *used = *all = 0;
    __asm__ volatile("sgdt %0\n sldt %1" : "=m"(gd), "=r"(s));
    g = (BYTE *)(ULONG_PTR)(*(DWORD *)(gd + 2) + (s & ~7)); if (IsBadReadPtr(g, 8)) return;
    base = g[2] | g[3] << 8 | g[4] << 16 | (DWORD)g[7] << 24; lim = g[0] | g[1] << 8 | (g[6] & 15) << 16; if (g[6] & 0x80) lim = lim << 12 | 0xFFF;
    n = (lim + 1) / 8; *all = n;
    for (i = 0; i < n; i++) { l = (BYTE *)(ULONG_PTR)(base + i * 8); if (!(i & 511) && IsBadReadPtr(l, 4096)) { i += 511; continue; } if (l[5]) (*used)++; else continue;
        if (o) fprintf(o, "L %04lx %08lx %05lx %02x\n", i * 8 + 7, (DWORD)(l[2] | l[3] << 8 | l[4] << 16 | (DWORD)l[7] << 24), (DWORD)(l[0] | l[1] << 8 | (l[6] & 15) << 16), l[5]); }
}
/* USER.GetFreeSystemResources through KERNEL32's own thunk functions (exported by number only, which GetProcAddress refuses) */
static DWORD ord(DWORD n)
{
    BYTE *k = (BYTE *)GetModuleHandleA("KERNEL32.DLL"); IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(k + *(LONG *)(k + 0x3C));
    IMAGE_EXPORT_DIRECTORY *e = (IMAGE_EXPORT_DIRECTORY *)(k + nt->OptionalHeader.DataDirectory[0].VirtualAddress);
    return (DWORD)k + ((DWORD *)(k + e->AddressOfFunctions))[n - e->Base];
}
static DWORD g_qt, g_fr;
static int __attribute__((noinline)) fsr(DWORD what)
{
    DWORD r = 0;
    if (!g_qt) {
        HINSTANCE h = ((HINSTANCE (WINAPI *)(LPCSTR))ord(35))("USER.EXE");
        g_fr = (DWORD)h > 32 ? ((DWORD (WINAPI *)(HINSTANCE, LPCSTR))ord(37))(h, "GetFreeSystemResources") : 0;
        g_qt = (DWORD)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), "QT_Thunk");
    }
    if (!g_fr || !g_qt) return -1;
    __asm__ volatile("pushl %%ebp\n pushl %%ebx\n pushl %%esi\n pushl %%edi\n movl %%ecx, %%esi\n movl %%esp, %%ebp\n pushl %%ebp\n movl %%esp, %%ebp\n subl $0x60, %%esp\n"
                     " pushw %%ax\n call *%%esi\n movl %%ebp, %%esp\n popl %%ebp\n popl %%edi\n popl %%esi\n popl %%ebx\n popl %%ebp\n"
                     : "=a"(r) : "a"(what), "d"(g_fr), "c"(g_qt) : "memory", "cc");
    return (int)(r & 0xFFFF);
}
/* DWORD arguments: hi word pushed first (Pascal, 16-bit) */
static DWORD __attribute__((noinline)) call16(DWORD fn, DWORD arg, int isword)
{
    DWORD r = 0;
    __asm__ volatile("pushl %%ebp\n pushl %%ebx\n pushl %%esi\n pushl %%edi\n movl %%ecx, %%esi\n movl %%esp, %%ebp\n pushl %%ebp\n movl %%esp, %%ebp\n subl $0x60, %%esp\n"
                     " testl %%edi, %%edi\n jnz 1f\n pushl %%eax\n jmp 2f\n1: pushw %%ax\n2: call *%%esi\n movzwl %%ax, %%eax\n shll $16, %%edx\n orl %%edx, %%eax\n"
                     " movl %%ebp, %%esp\n popl %%ebp\n popl %%edi\n popl %%esi\n popl %%ebx\n popl %%ebp\n"
                     : "=a"(r) : "a"(arg), "d"(fn), "c"(g_qt), "D"(isword) : "memory", "cc");
    return r;
}
/* Memory below 1 MB: every new process (32-bit ones too) needs a task database and a PSP there. Taken with KERNEL.GlobalDosAlloc in
 * pieces from 64 KB down to 256 bytes and given back. */
static void low(DWORD *total, DWORD *big)
{
    static DWORD al16, fr16; static WORD sel[600]; int n = 0; DWORD z; *total = *big = 0;
    if (!al16) {
        HINSTANCE h = ((HINSTANCE (WINAPI *)(LPCSTR))ord(35))("KRNL386.EXE"); if ((DWORD)h <= 32) return;
        al16 = ((DWORD (WINAPI *)(HINSTANCE, LPCSTR))ord(37))(h, "GlobalDosAlloc"); fr16 = ((DWORD (WINAPI *)(HINSTANCE, LPCSTR))ord(37))(h, "GlobalDosFree");
    }
    if (!al16 || !fr16 || !g_qt) return;
    for (z = 0xF000; z >= 0x100; ) { DWORD r = n < 600 ? call16(al16, z, 0) : 0; if (!r) { z = z > 0x1000 ? z - 0x800 : z - 0x100; continue; } if (!n) *big = z; sel[n++] = (WORD)r; *total += z; }
    while (n) call16(fr16, sel[--n], 1);
}
static void line(const char *log, const char *tag, int full)
{
    static DWORD seen[4096]; DWORD lt, lb; int ns = 0, np = 0, nt = 0, lu, la, i, at = 0; FILE *o; MEMORYSTATUS ms; DWORD a = 0x80000000UL, fr = 0, big = 0, com = 0, res = 0; MEMORY_BASIC_INFORMATION m;
    HANDLE s; char nm[8];
    nal = 0;
    while (a < 0xC0000000UL && VirtualQuery((LPCVOID)a, &m, sizeof m) && m.RegionSize) {
        if (m.State == MEM_FREE) { fr += m.RegionSize; if (m.RegionSize > big) big = m.RegionSize; }
        else {
            if ((!nal || al[nal - 1].base != (DWORD)m.AllocationBase) && nal < 16384) { memset(&al[nal], 0, sizeof(AL)); al[nal].base = (DWORD)m.AllocationBase; al[nal].type = m.Type; nal++; }
            al[nal - 1].size += m.RegionSize; if (m.State == MEM_COMMIT) { al[nal - 1].com += m.RegionSize; com += m.RegionSize; } else res += m.RegionSize;
        }
        a = (DWORD)m.BaseAddress + m.RegionSize;
    }
    if ((s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS | TH32CS_SNAPTHREAD, 0)) != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32 p; THREADENTRY32 t; p.dwSize = sizeof p; t.dwSize = sizeof t;
        if (Thread32First(s, &t)) do nt++; while (Thread32Next(s, &t));
        if (Process32First(s, &p)) do {
            HANDLE q = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, p.th32ProcessID); MODULEENTRY32 e; e.dwSize = sizeof e; np++;
            if (q == INVALID_HANDLE_VALUE) continue;
            if (Module32First(q, &e)) do { for (i = 0; i < ns && seen[i] != (DWORD)e.modBaseAddr; i++) ; if (i == ns && ns < 4096) seen[ns++] = (DWORD)e.modBaseAddr; } while (Module32Next(q, &e));
            CloseHandle(q);
        } while (Process32Next(s, &p));
        CloseHandle(s);
    }
    for (i = 0xC000; i < 0x10000; i++) if (GlobalGetAtomNameA((ATOM)i, nm, sizeof nm)) at++;
    ldt(&lu, &la, NULL); i = fsr(0); low(&lt, &lb); ms.dwLength = sizeof ms; GlobalMemoryStatus(&ms);
    if (!(o = fopen(log, "a"))) return;
    fprintf(o, "%-14s t %6lu ram %4lu pf %4lu | vmm %ld %ld %ld | arena free %7lu big %7lu com %6lu res %6lu n %4d | ldt %4d/%d | rsrc %d %d %d | low %lu/%lu | p %d t %d m %d | atoms %d\n",
            tag, GetTickCount() / 1000, ms.dwAvailPhys >> 20, ms.dwAvailPageFile >> 20, st("VMM\\cpgCommit"), st("VMM\\cpgSwapfileInUse"), st("VMM\\cpgLocked"),
            fr >> 10, big >> 10, com >> 10, res >> 10, nal, lu, la, fsr(0), fsr(1), fsr(2), lt, lb, np, nt, ns, at);
    if (full) for (i = 0; i < nal; i++) fprintf(o, "A %08lx %7lu %7lu %lx\n", al[i].base, al[i].size >> 10, al[i].com >> 10, al[i].type >> 16);
    if (full) ldt(&lu, &la, o);
    fclose(o);
}
int main(int c, char **v)
{
    DWORD j; if (c < 3) return 1;
    stat_read("PerfStats\\StartStat", "VMM\\cpgCommit", &j); stat_read("PerfStats\\StartStat", "VMM\\cpgSwapfileInUse", &j); stat_read("PerfStats\\StartStat", "VMM\\cpgLocked", &j);
    if (!strcmp(v[2], "every") && c > 4) { while (GetFileAttributesA(v[4]) == 0xFFFFFFFF) { SYSTEMTIME t; char g[16]; GetLocalTime(&t); sprintf(g, "%02d:%02d:%02d", t.wHour, t.wMinute, t.wSecond); line(v[1], g, 0); Sleep(atoi(v[3]) * 1000); } return 0; }
    line(v[1], v[2], c > 3 && !strcmp(v[3], "full")); return 0;
}
