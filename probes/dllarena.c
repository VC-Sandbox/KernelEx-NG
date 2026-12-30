/* dllarena.c - what does loading one big DLL cost in Windows 9x's shared arena? (W5 probe)
 * usage: DLLARENA <dll path> <log>   (linked as an NT 6 program, so kexnt is active as for Chrome)
 * Logs arena free / largest free / the largest allocation before LoadLibraryEx(DONT_RESOLVE_DLL_REFERENCES), while
 * loaded, and after FreeLibrary. */
#include <windows.h>
#include <stdio.h>
static void arena(FILE *o, const char *tag)
{
    MEMORY_BASIC_INFORMATION m; DWORD a = 0x80000000UL, fr = 0, big = 0, ab = 0, as = 0, cb = 0, cs = 0;
    while (a < 0xC0000000UL && VirtualQuery((LPCVOID)a, &m, sizeof(m)) && m.RegionSize) {
        if (m.State == MEM_FREE) { fr += m.RegionSize; if (m.RegionSize > big) big = m.RegionSize; }
        else { if ((DWORD)m.AllocationBase != cb) { if (cs > as) { as = cs; ab = cb; } cb = (DWORD)m.AllocationBase; cs = 0; } cs += m.RegionSize; }
        a = (DWORD)m.BaseAddress + m.RegionSize;
    }
    if (cs > as) { as = cs; ab = cb; }
    fprintf(o, "%-8s arena free %lu MB (largest %lu MB), largest allocation %08lx %lu KB\n", tag, fr >> 20, big >> 20, ab, as >> 10);
}
int main(int argc, char **argv)
{
    FILE *o; HMODULE h;
    if (argc < 3 || !(o = fopen(argv[2], "a"))) return 1;
    arena(o, "before");
    h = LoadLibraryExA(argv[1], NULL, DONT_RESOLVE_DLL_REFERENCES);
    fprintf(o, "LoadLibraryEx %s -> %p (error %lu)\n", argv[1], h, h ? 0 : GetLastError());
    arena(o, "loaded");
    if (h) FreeLibrary(h);
    arena(o, "freed");
    fclose(o); return 0;
}
