/* build as a plain Windows 98 program (subsystem 4.0) so kexnt does not take it: fs:[30h] must be the PDB */
/* RPM <pid hex> <addr hex> <dwords> <out>: ReadProcessMemory dump, with module+offset for addresses */
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
static MODULEENTRY32 mods[256]; static int nm;
static void addmods(DWORD pid) { HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid); MODULEENTRY32 me; me.dwSize = sizeof(me);
    if (s != INVALID_HANDLE_VALUE && Module32First(s, &me)) do { if (nm < 256) mods[nm++] = me; } while (Module32Next(s, &me));
    if (s != INVALID_HANDLE_VALUE) CloseHandle(s); }
int main(int argc, char **argv)
{
    DWORD pid = strtoul(argv[1], NULL, 16), a = strtoul(argv[2], NULL, 16), n = strtoul(argv[3], NULL, 10), buf[1024], got = 0, i; int j;
    FILE *f = fopen(argv[4], "w"); HANDLE hp = OpenProcess(PROCESS_VM_READ, FALSE, pid);
    addmods(pid); addmods(0);
    fprintf(f, "open %p err %lu, %d modules\n", hp, GetLastError(), nm);
    if (n > 1024) n = 1024;
    if (!ReadProcessMemory(hp, (LPCVOID)(ULONG_PTR)a, buf, n * 4, &got)) fprintf(f, "read failed %lu (got %lu)\n", GetLastError(), got);
    for (i = 0; i < got / 4; i++) { fprintf(f, "%08lx: %08lx", a + i * 4, buf[i]);
        for (j = 0; j < nm; j++) if (buf[i] >= (DWORD)(ULONG_PTR)mods[j].modBaseAddr && buf[i] < (DWORD)(ULONG_PTR)mods[j].modBaseAddr + mods[j].modBaseSize) { fprintf(f, "  %s+%lx", mods[j].szModule, buf[i] - (DWORD)(ULONG_PTR)mods[j].modBaseAddr); break; }
        fprintf(f, "\n"); }
    fclose(f); return 0;
}
