/* xmap.c - XMAP.EXE file secs [views]: one read-only mapping of `file` (unnamed, as Google Chrome's renderers map the
 * font files the browser hands them), `views` views read once, kept `secs` seconds, then the process exits without
 * closing. Two of these at once on one file, with the harness' VMM memory-object check (vmmslots.py), show whether
 * Windows 98 frees a memory-object slot twice when two PROCESSES hold mapping objects of one file. Built as a
 * Windows 4.0 program: kexnt stays out (no shared name). */
#include <windows.h>
#include <stdlib.h>
int main(int argc, char **argv)
{
    HANDLE f, m; int secs = argc > 2 ? atoi(argv[2]) : 10, views = argc > 3 ? atoi(argv[3]) : 1, i; volatile BYTE x = 0;
    if (argc < 2) return 1;
    f = CreateFileA(argv[1], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return 2;
    m = CreateFileMappingA(f, NULL, PAGE_READONLY, 0, 0, NULL);
    if (!m) return 3;
    for (i = 0; i < views; i++) { BYTE *v = (BYTE *)MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0); if (v) x ^= v[0] ^ v[4096]; }
    Sleep(secs * 1000);
    return 0;
}
