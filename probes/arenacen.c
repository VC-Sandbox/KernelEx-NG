/* arenacen.c - census of Windows 9x's shared arena (0x80000000-0xBFFFFFFF) (W5 probe): every allocation with its size,
 * committed part and kind; module images named through Toolhelp (all processes). Summary by kind and size class, then
 * the largest allocations. usage: ARENACEN <log> <tag>   (Windows 95 program, runs without KernelEx) */
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>
typedef struct { DWORD base, size, com, type; char name[40]; } AL;
static AL al[8192]; static int nal;
static int cmp(const void *a, const void *b) { return ((const AL *)b)->size > ((const AL *)a)->size ? 1 : ((const AL *)b)->size < ((const AL *)a)->size ? -1 : 0; }
int main(int argc, char **argv)
{
    MEMORY_BASIC_INFORMATION m; DWORD a = 0x80000000UL, fr = 0, big = 0, i; FILE *o; HANDLE s;
    DWORD cls[4][6] = {{0}}, clc[4][6] = {{0}}, cln[4][6] = {{0}}; const char *kn[4] = { "image", "mapped", "private", "other" };
    const char *sz[6] = { "<64K", "64K", "<1M", "<16M", "<64M", ">=64M" };
    if (argc < 3 || !(o = fopen(argv[1], "a"))) return 1;
    while (a < 0xC0000000UL && VirtualQuery((LPCVOID)a, &m, sizeof(m)) && m.RegionSize) {
        if (m.State == MEM_FREE) { fr += m.RegionSize; if (m.RegionSize > big) big = m.RegionSize; }
        else {
            if (!nal || al[nal - 1].base != (DWORD)m.AllocationBase) {
                if (nal < 8192) { memset(&al[nal], 0, sizeof(AL)); al[nal].base = (DWORD)m.AllocationBase; al[nal].type = m.Type; nal++; }
            }
            al[nal - 1].size += m.RegionSize;
            if (m.State == MEM_COMMIT) al[nal - 1].com += m.RegionSize;
        }
        a = (DWORD)m.BaseAddress + m.RegionSize;
    }
    if ((s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)) != INVALID_HANDLE_VALUE) {   /* name images */
        PROCESSENTRY32 pe; pe.dwSize = sizeof(pe);
        if (Process32First(s, &pe)) do {
            HANDLE ms = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pe.th32ProcessID); MODULEENTRY32 me; me.dwSize = sizeof(me);
            if (ms == INVALID_HANDLE_VALUE) continue;
            if (Module32First(ms, &me)) do {
                DWORD b = (DWORD)me.modBaseAddr; int k;
                if (b < 0x80000000UL || b >= 0xC0000000UL) continue;
                for (k = 0; k < nal; k++) if (al[k].base == b && !al[k].name[0]) { lstrcpynA(al[k].name, me.szModule, 40); break; }
            } while (Module32Next(ms, &me));
            CloseHandle(ms);
        } while (Process32Next(s, &pe));
        CloseHandle(s);
    }
    for (i = 0; i < (DWORD)nal; i++) {
        int k = al[i].type == MEM_IMAGE || al[i].name[0] ? 0 : al[i].type == MEM_MAPPED ? 1 : al[i].type == MEM_PRIVATE ? 2 : 3;
        DWORD z = al[i].size; int c = z < 0x10000 ? 0 : z == 0x10000 ? 1 : z < 0x100000 ? 2 : z < 0x1000000 ? 3 : z < 0x4000000 ? 4 : 5;
        cls[k][c] += z >> 10; clc[k][c] += al[i].com >> 10; cln[k][c]++;
    }
    fprintf(o, "== arena census %s: free %lu MB (largest %lu MB), %d allocations\n", argv[2], fr >> 20, big >> 20, nal);
    for (i = 0; i < 4; i++) {
        int c; fprintf(o, "  %-7s", kn[i]);
        for (c = 0; c < 6; c++) if (cln[i][c]) fprintf(o, " | %s: %lu x, %lu MB res, %lu MB com", sz[c], cln[i][c], cls[i][c] >> 10, clc[i][c] >> 10);
        fprintf(o, "\n");
    }
    qsort(al, nal, sizeof(AL), cmp);
    for (i = 0; i < 25 && i < (DWORD)nal; i++)
        fprintf(o, "  %08lx %6lu KB (com %6lu KB) %-7s %s\n", al[i].base, al[i].size >> 10, al[i].com >> 10,
                al[i].type == MEM_IMAGE ? "image" : al[i].type == MEM_MAPPED ? "mapped" : al[i].type == MEM_PRIVATE ? "private" : "?", al[i].name);
    fclose(o); return 0;
}
