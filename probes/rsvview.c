/* rsvview.c [log] - first views of SEC_RESERVE sections that share a 64 KB window with another view of the process.
 * Windows 98 places views on 4 KB boundaries. Every map must succeed and every page can be committed. Default log C:\RSVVIEW.LOG */
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    FILE *f = fopen(argc > 1 ? argv[1] : "C:\\RSVVIEW.LOG", "w"); int i, bad = 0, shared = 0; BYTE *last = NULL;
    for (i = 0; i < 24; i++) {
        BOOL rsv = i & 1; DWORD n = rsv ? 0x3000 : 0x1000; MEMORY_BASIC_INFORMATION m = {0};
        HANDLE h = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | (rsv ? SEC_RESERVE : 0), 0, n, NULL);
        BYTE *p = (BYTE *)MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 0); DWORD e = GetLastError(), st;
        VirtualQuery(p, &m, sizeof(m)); st = m.State;
        if (p && rsv && VirtualAlloc(p, n, MEM_COMMIT, PAGE_READWRITE) != p) { fprintf(f, "commit failed %lu\n", GetLastError()); bad++; }
        if (p) p[n - 1] = 1; else bad++;
        if (p && last && ((ULONG_PTR)p >> 16) == ((ULONG_PTR)last >> 16)) shared++;
        fprintf(f, "%2d %s view %p state %lx error %lu\n", i, rsv ? "SEC_RESERVE" : "committed  ", (void *)p, st, p ? 0 : e);
        if (p) last = p;
    }
    fprintf(f, "failed %d, views in the same 64 KB as the one before %d\n", bad, shared);
    fclose(f); return bad;
}
