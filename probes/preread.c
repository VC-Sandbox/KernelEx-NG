/* preread.c - Chromium's PreReadFile of chrome.dll (memory_mapped_file_win.cc: SEC_IMAGE view, touch, unmap, close)
 * and what it leaves in Windows 9x's shared arena (W5 probe). usage: PREREAD <dll> <log> <flags hex>
 * Linked as an NT 6 program (kexnt active). Logs the largest arena allocation before, mapped, after close. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static void arena(FILE *o, const char *tag)
{
    MEMORY_BASIC_INFORMATION m; DWORD a = 0x80000000UL, fr = 0, big = 0, ab = 0, as = 0, cb = 0, cs = 0;
    while (a < 0xC0000000UL && VirtualQuery((LPCVOID)a, &m, sizeof(m)) && m.RegionSize) {
        if (m.State == MEM_FREE) { fr += m.RegionSize; if (m.RegionSize > big) big = m.RegionSize; }
        else { if ((DWORD)m.AllocationBase != cb) { if (cs > as) { as = cs; ab = cb; } cb = (DWORD)m.AllocationBase; cs = 0; } cs += m.RegionSize; }
        a = (DWORD)m.BaseAddress + m.RegionSize;
    }
    if (cs > as) { as = cs; ab = cb; }
    fprintf(o, "%-8s arena free %lu MB (largest %lu MB), largest allocation %08lx %lu KB\n", tag, fr >> 20, big >> 20, ab, as >> 10); fflush(o);
}
int main(int argc, char **argv)
{
    FILE *o; HANDLE f, m; BYTE *v; DWORD flags, i, sum = 0; MEMORY_BASIC_INFORMATION mb;
    if (argc < 4 || !(o = fopen(argv[2], "a"))) return 1;
    flags = strtoul(argv[3], NULL, 16);
    arena(o, "before");
    f = CreateFileA(argv[1], GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    m = f != INVALID_HANDLE_VALUE ? CreateFileMappingA(f, NULL, PAGE_READONLY | flags, 0, 0, NULL) : NULL;
    v = m ? (BYTE *)MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0) : NULL;
    fprintf(o, "file %p mapping %p (flags %08lx) view %p error %lu\n", f, m, flags, v, GetLastError());
    if (v && VirtualQuery(v, &mb, sizeof(mb))) {
        fprintf(o, "view region %p size %lu KB state %lx\n", mb.BaseAddress, (DWORD)mb.RegionSize >> 10, mb.State);
        for (i = 0; i < 0x1000000; i += 0x10000) if (!IsBadReadPtr(v + i, 1)) sum += v[i];      /* touch the first 16 MB */
    }
    arena(o, "mapped");
    if (v) UnmapViewOfFile(v);
    if (m) CloseHandle(m);
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    arena(o, "closed");
    fclose(o); return (int)(sum & 1);
}
