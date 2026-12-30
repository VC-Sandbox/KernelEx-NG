/*
 * ldtflat.c - LDTFLAT.EXE: show (and optionally replace) the Windows 98 LDT descriptor of the flat ring-3 data/stack
 * selector (DS/SS, normally 016Fh). Zen 2 crash hunt: Windows 98 makes that selector an EXPAND-DOWN 32-bit data
 * segment (access F7h, limit ~CE60h, so offsets 0..limit fault); every modern OS uses expand-up flat segments. "set"
 * rewrites it to a plain expand-up flat 4 GB data segment (access F3h, G=1, B=1, limit FFFFFh, base 0) to test
 * whether the expand-down limit check is involved. Data change only: no code is patched. The low-offset
 * protection is lost until reboot (test VMs only).
 *   LDTFLAT [set]     writes C:\LDTFLAT.TXT
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static void show(FILE *o, const char *what, const BYTE *d, WORD sel)
{
    DWORD base = d[2] | d[3] << 8 | d[4] << 16 | (DWORD)d[7] << 24, lim = d[0] | d[1] << 8 | (d[6] & 15) << 16;
    fprintf(o, "%s sel %04x: %02x %02x %02x %02x %02x %02x %02x %02x  base %08lx limit %05lx access %02x flags %x%s\n",
            what, sel, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7], base, lim, d[5], d[6] >> 4,
            (d[5] & 0x1C) == 0x14 ? " (data, EXPAND-DOWN)" : (d[5] & 0x18) == 0x10 ? " (data, expand-up)" : "");
}

int main(int argc, char **argv)
{
    FILE *o = fopen("C:\\LDTFLAT.TXT", "w"); WORD ss, ldt; BYTE gdtr[6], *ldtd; DWORD gdtbase, ldtbase; BYTE *g, *d;
    if (!o) o = stdout;
    __asm__ volatile("movw %%ss, %0\n  sgdt %1\n  sldt %2" : "=r"(ss), "=m"(gdtr), "=r"(ldt));
    gdtbase = *(DWORD *)(gdtr + 2); g = (BYTE *)(ULONG_PTR)(gdtbase + (ldt & ~7));
    ldtbase = g[2] | g[3] << 8 | g[4] << 16 | (DWORD)g[7] << 24;
    fprintf(o, "LDTFLAT: SS %04x GDT %08lx LDTR %04x LDT base %08lx\n", ss, gdtbase, ldt, ldtbase);
    if (!(ss & 4)) { fprintf(o, "SS is not an LDT selector - nothing done\n"); fclose(o); return 1; }
    d = (BYTE *)(ULONG_PTR)(ldtbase + (ss & ~7)); ldtd = d;
    show(o, "before", ldtd, ss);
    if (argc > 1 && !strcmp(argv[1], "set")) {
        BYTE n[8] = { 0xFF, 0xFF, 0, 0, 0, 0xF3, 0xCF, 0 };
        if (d[2] | d[3] | d[4] | d[7]) { fprintf(o, "base is not 0 - nothing done\n"); fclose(o); return 1; }
        memcpy(n + 2, d + 2, 3); n[7] = d[7];
        *(volatile DWORD *)(d + 4) = *(DWORD *)(n + 4);    /* access/flags dword first, then the limit word */
        *(volatile DWORD *)d = *(DWORD *)n;
        __asm__ volatile("movw %0, %%ss\n  movw %0, %%ds\n  movw %0, %%es" : : "r"(ss));   /* reload our own caches */
        show(o, "after ", ldtd, ss);
    }
    fclose(o);
    return 0;
}
