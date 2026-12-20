/* memscan.c - MEMSCAN.EXE pid text > out: every copy of `text` (as UTF-16 and as ANSI) in another process' memory
 * (ReadProcessMemory over its committed regions below 2 GB and the shared arena), with the address, the region's
 * allocation base and the 48 bytes after it. Used to see what follows a mail body in Outlook 2010's memory when its
 * reading pane drew a stray character after the text. A plain Windows 9x program. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv)
{
    DWORD pid = argc > 1 ? strtoul(argv[1], NULL, 16) : 0; const char *t = argc > 2 ? argv[2] : "POP3.";
    HANDLE p = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    BYTE w[256], *buf; int tl = (int)strlen(t), wl = tl * 2, i, hits = 0; MEMORY_BASIC_INFORMATION m; BYTE *a;
    if (!p) { printf("OpenProcess %lu\n", GetLastError()); return 1; }
    for (i = 0; i < tl; i++) { w[2 * i] = (BYTE)t[i]; w[2 * i + 1] = 0; }
    for (a = (BYTE *)0x10000; a < (BYTE *)0xC0000000 && VirtualQueryEx(p, a, &m, sizeof(m)) == sizeof(m); a = (BYTE *)m.BaseAddress + m.RegionSize) {
        SIZE_T got = 0, k;
        if (!m.RegionSize) break;
        if (m.State != MEM_COMMIT || (m.Protect & (PAGE_NOACCESS | PAGE_GUARD)) || m.RegionSize > 64 * 1024 * 1024) continue;
        if (!(buf = (BYTE *)malloc(m.RegionSize))) continue;
        if (ReadProcessMemory(p, m.BaseAddress, buf, m.RegionSize, &got) && got > 0) {
            for (k = 0; k + wl + 48 <= got && hits < 60; k++) {
                int uni = !memcmp(buf + k, w, wl), ans = !uni && !memcmp(buf + k, t, tl);
                if (uni || ans) {
                    int n = uni ? wl : tl, j;
                    printf("%s %p (base %p): ", uni ? "W" : "A", (BYTE *)m.BaseAddress + k, m.AllocationBase);
                    for (j = 0; j < 48; j++) printf("%02x ", buf[k + n + j]);
                    printf("\n"); hits++;
                }
            }
        }
        free(buf);
    }
    printf("hits %d\n", hits);
    return 0;
}
