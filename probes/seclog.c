/*
 * seclog.c - SECLOG.EXE: shared log view for static "call integrity" test patches (Zen 2 stack-engine study).
 * Creates a 64 KB named file mapping in the shared arena (visible in every process at the same address), zeroes it,
 * writes its linear address to C:\SECLOG.TXT and, if a hex address is given, stores the view address in that dword
 * (a slack dword in a test-patched system DLL whose caves log into the view; nothing is written without the argument).
 * Then it sleeps forever to keep the view alive.
 *   SECLOG [publish_addr_hex]    install
 *   SECLOG dump                  (from another process) print counters and catches
 * Layout: 0x00 magic, 0x40 passes[16], 0x80 catch count, 0xC0 collisions[16], 0x1000 per-thread slots,
 * 0x8000 catches (64 x 256 bytes: site, TIB, saved esi/edi/ebx/ebp/esp, current esi/edi/ebx/ebp/esp, eax, tsc,
 * then 48 stack dwords from saved ESP-40h).
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VIEW_SIZE 0x10000

int main(int argc, char **argv)
{
    HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, VIEW_SIZE, "SECLOG_V1");
    BOOL existed = GetLastError() == ERROR_ALREADY_EXISTS;
    unsigned char *v = m ? MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    FILE *f;
    if (!v) { printf("no view\n"); return 1; }
    if (argc > 1 && !strcmp(argv[1], "dump")) {
        DWORD *d = (DWORD *)v, n = d[0x80 / 4], i, j;
        printf("%s view %p catches %lu\npasses:", (char *)v, v, n);
        for (i = 0; i < 16; i++) printf(" %lu", d[0x40 / 4 + i]);
        printf("\ncollisions:");
        for (i = 0; i < 16; i++) printf(" %lu", d[0xC0 / 4 + i]);
        printf("\n");
        for (i = 0; i < n && i < 64; i++) {
            DWORD *e = (DWORD *)(v + 0x8000 + i * 256);
            printf("C%02lu site %lu tib %08lx saved esi %08lx edi %08lx ebx %08lx ebp %08lx esp %08lx | now esi %08lx edi %08lx ebx %08lx ebp %08lx esp %08lx eax %08lx tsc %08lx\n",
                   i, e[0], e[1], e[2], e[3], e[4], e[5], e[6], e[7], e[8], e[9], e[10], e[11], e[12], e[13]);
            for (j = 0; j < 48; j++) { printf("%s%08lx", j % 8 ? " " : "   ", e[16 + j]); if (j % 8 == 7) printf("\n"); }
        }
        return 0;
    }
    if (existed) { printf("SECLOG already resident\n"); return 1; }
    if ((DWORD)(ULONG_PTR)v < 0x80000000u) { printf("view %p not in the shared arena\n", v); return 1; }
    memset(v, 0, VIEW_SIZE);
    strcpy((char *)v, "SECLOG-v1");
    if (argc > 1) {
        DWORD *pub = (DWORD *)(ULONG_PTR)strtoul(argv[1], NULL, 16);
        if ((DWORD)(ULONG_PTR)pub < 0x80000000u) { printf("publish address %p not shared\n", pub); return 1; }
        *pub = (DWORD)(ULONG_PTR)v;
    }
    f = fopen("C:\\SECLOG.TXT", "w");
    if (f) { fprintf(f, "SECLOG view %p\n", v); fclose(f); }
    printf("installed: view %p\n", v);
    for (;;) Sleep(60000);
}
