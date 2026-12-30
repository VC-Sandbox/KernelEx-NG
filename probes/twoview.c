/* twoview.c - TWOVIEW.EXE file offset size [mode] > out: two read-only views of the same part of a file, the way
 * Outlook 2010 maps VBE7.DLL (offset 0x260000, size 0x3db4) while loading its type library: two CreateFile +
 * CreateFileMapping(PAGE_READONLY) pairs, one MapViewOfFile each. Prints both views, their errors and the
 * VirtualQuery regions from the first view's allocation base. mode bit 0: LoadLibrary the file first (it is a DLL
 * the program also has loaded), bit 1: both views from one mapping handle. Built for NT 6.0 (runs with kexnt). */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static const char *st(DWORD s) { return s == MEM_COMMIT ? "commit" : s == MEM_RESERVE ? "reserve" : s == MEM_FREE ? "free" : "?"; }
static void regions(const char *what, void *v)
{
    MEMORY_BASIC_INFORMATION m; BYTE *p, *base; int k = 0;
    if (!v) return;
    if (VirtualQuery(v, &m, sizeof(m)) != sizeof(m)) { printf("%s: VirtualQuery failed %lu\n", what, GetLastError()); return; }
    printf("%s %p: base %p allocbase %p size %lx state %s protect %lx type %lx\n", what, v, m.BaseAddress, m.AllocationBase,
           (unsigned long)m.RegionSize, st(m.State), m.Protect, m.Type);
    base = (BYTE *)m.AllocationBase;
    for (p = base; base && k < 12 && VirtualQuery(p, &m, sizeof(m)) == sizeof(m) && m.RegionSize && m.AllocationBase == base; k++) {
        printf("   region %p size %lx state %s protect %lx\n", m.BaseAddress, (unsigned long)m.RegionSize, st(m.State), m.Protect);
        p = (BYTE *)m.BaseAddress + m.RegionSize;
    }
}
int main(int argc, char **argv)
{
    const char *fn = argc > 1 ? argv[1] : "C:\\Program Files\\Common Files\\Microsoft Shared\\VBA\\VBA7\\VBE7.DLL";
    DWORD off = argc > 2 ? strtoul(argv[2], NULL, 0) : 0x260000, n = argc > 3 ? strtoul(argv[3], NULL, 0) : 0x3db4;
    int mode = argc > 4 ? atoi(argv[4]) : 0;
    HANDLE f1, f2, m1, m2; void *v1, *v2; HMODULE lib = NULL;
    if (mode & 1) { lib = LoadLibraryA(fn); printf("LoadLibrary %p error %lu\n", (void *)lib, lib ? 0 : GetLastError()); }
    f1 = CreateFileA(fn, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    m1 = CreateFileMappingA(f1, NULL, PAGE_READONLY, 0, 0, NULL);
    printf("file1 %p mapping1 %p error %lu\n", f1, m1, m1 ? 0 : GetLastError());
    v1 = MapViewOfFile(m1, FILE_MAP_READ, 0, off, n);
    printf("view1 %p error %lu\n", v1, v1 ? 0 : GetLastError());
    regions("view1", v1);
    if (mode & 2) { f2 = NULL; m2 = m1; }
    else {
        f2 = CreateFileA(fn, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        m2 = CreateFileMappingA(f2, NULL, PAGE_READONLY, 0, 0, NULL);
        printf("file2 %p mapping2 %p error %lu (183 = existing)\n", f2, m2, m2 ? GetLastError() : GetLastError());
    }
    v2 = MapViewOfFile(m2, FILE_MAP_READ, 0, off, n);
    printf("view2 %p error %lu\n", v2, v2 ? 0 : GetLastError());
    regions("view2", v2);
    if (v1 && v2) printf("same bytes: %s\n", memcmp(v1, v2, n) ? "NO" : "yes");
    printf("done\n");
    return 0;
}
