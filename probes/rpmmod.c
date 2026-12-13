/* rpmmod.c: read N dwords at an address in another process and name the module each value points into
 * (Toolhelp module list of that process). Subsystem 4.0 (plain Windows 98 program).
 * usage: RPMMOD <log> <pid hex> <address hex> <count> */
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv)
{
    FILE *f; DWORD pid, a, n, i, v[64]; HANDLE p, s; MODULEENTRY32 me; DWORD got = 0;
    if (argc < 5 || !(f = fopen(argv[1], "w"))) return 1;
    pid = strtoul(argv[2], 0, 16); a = strtoul(argv[3], 0, 16); n = atoi(argv[4]); if (n > 64) n = 64;
    p = OpenProcess(PROCESS_VM_READ, FALSE, pid);
    if (!p || !ReadProcessMemory(p, (void *)a, v, n * 4, &got)) { fprintf(f, "read failed %lu\n", GetLastError()); return 2; }
    s = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid);
    for (i = 0; i < n; i++) {
        const char *nm = "?"; DWORD off = 0;
        me.dwSize = sizeof(me);
        if (s != INVALID_HANDLE_VALUE && Module32First(s, &me)) do {
            if (v[i] >= (DWORD)me.modBaseAddr && v[i] < (DWORD)me.modBaseAddr + me.modBaseSize) { nm = me.szModule; off = v[i] - (DWORD)me.modBaseAddr; break; }
            me.dwSize = sizeof(me);
        } while (Module32Next(s, &me));
        fprintf(f, "%08lx: %08lx %s+%lx\n", a + 4 * i, v[i], nm, off);
    }
    fclose(f); return 0;
}
