/* arenamap: Windows 98's shared arena (0x80000000-0xBFFFFFFF) right now: free total, largest free block, and the
   biggest used regions. Optional argument: repeat every N seconds M times ("arenamap 2 30"). Output: arenamap.txt */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static void snap(FILE *o, int i)
{
    MEMORY_BASIC_INFORMATION m; DWORD a = 0x80000000UL, freeb = 0, largest = 0, resv = 0, comm = 0, nregions = 0;
    DWORD top_base[8] = {0}, top_size[8] = {0}, top_state[8] = {0}; int k, j;
    while (a < 0xC0000000UL && VirtualQuery((LPCVOID)a, &m, sizeof m)) {
        DWORD sz = (DWORD)m.RegionSize;
        if (m.State == MEM_FREE) { freeb += sz; if (sz > largest) largest = sz; }
        else {
            if (m.State == MEM_RESERVE) resv += sz; else comm += sz;
            nregions++;
            for (k = 0; k < 8; k++) if (sz > top_size[k]) { for (j = 7; j > k; j--) { top_size[j] = top_size[j-1]; top_base[j] = top_base[j-1]; top_state[j] = top_state[j-1]; }
                top_size[k] = sz; top_base[k] = (DWORD)m.BaseAddress; top_state[k] = m.State; break; }
        }
        if (a + sz < a) break;
        a = (DWORD)m.BaseAddress + sz;
    }
    fprintf(o, "[%d] tick %lu: free %lu KB, largest free %lu KB, reserved %lu KB, committed %lu KB, used regions %lu\n", i, GetTickCount(),
            freeb >> 10, largest >> 10, resv >> 10, comm >> 10, nregions);
    for (k = 0; k < 8 && top_size[k]; k++) fprintf(o, "    %08lx %7lu KB %s\n", top_base[k], top_size[k] >> 10, top_state[k] == MEM_COMMIT ? "commit" : "reserve");
    fflush(o);
}
int main(int argc, char **argv)
{
    char p[MAX_PATH], *s; FILE *o; int every = argc > 1 ? atoi(argv[1]) : 0, n = argc > 2 ? atoi(argv[2]) : 1, i;
    GetModuleFileNameA(NULL, p, MAX_PATH); s = strrchr(p, '\\'); lstrcpyA(s ? s + 1 : p, "arenamap.txt");
    if (!(o = fopen(p, "w"))) return 1;
    for (i = 0; i < n; i++) { snap(o, i); if (every && i + 1 < n) Sleep(every * 1000); }
    fclose(o); return 0;
}
