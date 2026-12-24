/* selback.c - SELBACK <log> <n> <how>: can entries of the 16-bit kernel's free list go back to Windows (VMM)? Takes n of them with
 * KERNEL.AllocSelector and gives each back: how 0 = with FreeSelector (control), 1 = with DPMI functions 0000h/0001h from 32-bit code: HANGS Windows 98 (2 of 2), 2 = the n are only taken and freed with FreeSelector at the end.
 * A plain Windows 98 program. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <io.h>
static FILE *f; static DWORD qt;
static DWORD ldt(const char *t)
{
    BYTE gd[6], *g, *l; WORD s; DWORD base, lim, i, n, u = 0, k = 0, z = 0, run = 0, best = 0;
    __asm__ volatile("sgdt %0" : "=m"(gd)); __asm__ volatile("sldt %0" : "=r"(s)); g = (BYTE *)(ULONG_PTR)(*(DWORD *)(gd + 2) + (s & ~7));
    base = g[2] | g[3] << 8 | g[4] << 16 | (DWORD)g[7] << 24; lim = g[0] | g[1] << 8 | (g[6] & 15) << 16; n = (lim + 1) / 8;
    for (i = 0; i < n; i++) { l = (BYTE *)(ULONG_PTR)(base + i * 8); if (l[5]) { u++; run = 0; continue; } if (*(DWORD *)l | *(DWORD *)(l + 4)) k++; else z++; if (++run > best) best = run; }
    if (t) { fprintf(f, "%-22s LDT %4lu: in use %4lu, kernel's free list %4lu, empty %4lu, longest free row %4lu\n", t, n, u, k, z, best); fflush(f); _commit(_fileno(f)); }
    return base;
}
static DWORD ord(DWORD n)
{
    BYTE *k = (BYTE *)GetModuleHandleA("KERNEL32.DLL"); IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(k + *(LONG *)(k + 0x3C));
    IMAGE_EXPORT_DIRECTORY *e = (IMAGE_EXPORT_DIRECTORY *)(k + nt->OptionalHeader.DataDirectory[0].VirtualAddress);
    return (DWORD)k + ((DWORD *)(k + e->AddressOfFunctions))[n - e->Base];
}
static DWORD __attribute__((noinline)) call16(DWORD fn, DWORD arg)
{
    DWORD r = 0;
    __asm__ volatile("pushl %%ebp\n pushl %%ebx\n pushl %%esi\n pushl %%edi\n movl %%ecx, %%esi\n movl %%esp, %%ebp\n pushl %%ebp\n movl %%esp, %%ebp\n subl $0x60, %%esp\n"
                     " pushw %%ax\n call *%%esi\n movl %%ebp, %%esp\n popl %%ebp\n popl %%edi\n popl %%esi\n popl %%ebx\n popl %%ebp\n"
                     : "=a"(r) : "a"(arg), "d"(fn), "c"(qt) : "memory", "cc");
    return r & 0xFFFF;
}
int main(int c, char **v)
{
    static WORD s[9000]; HINSTANCE h; DWORD al, fr, base, t0; int n = atoi(v[2]), how = atoi(v[3]), i, k = 0, bad = 0; f = fopen(v[1], "a");
    h = ((HINSTANCE (WINAPI *)(LPCSTR))ord(35))("KRNL386.EXE"); al = ((DWORD (WINAPI *)(HINSTANCE, LPCSTR))ord(37))(h, "AllocSelector"); fr = ((DWORD (WINAPI *)(HINSTANCE, LPCSTR))ord(37))(h, "FreeSelector"); qt = (DWORD)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), "QT_Thunk");
    fprintf(f, "== selback %d %d: AllocSelector %08lx FreeSelector %08lx\n", n, how, al, fr); base = ldt("start"); if (!al || !fr || !qt) return 1;
    t0 = GetTickCount(); for (i = 0; i < n; i++) if ((s[k] = (WORD)call16(al, 0))) k++; else break;
    fprintf(f, "taken %d in %lu ms, the first: %04x %04x %04x\n", k, GetTickCount() - t0, s[0], s[1], s[2]); ldt("taken"); t0 = GetTickCount();
    if (how == 1) { BYTE cf = 1; WORD ax = 0, d; __asm__ volatile("int $0x31\n setc %0" : "=q"(cf), "+a"(ax) : "c"(1) : "cc", "memory"); d = ax; fprintf(f, "DPMI 0000: cf %d sel %04x\n", cf, d); ldt("DPMI allocated"); ax = 1; __asm__ volatile("int $0x31\n setc %0" : "=q"(cf), "+a"(ax) : "b"((DWORD)d) : "cc", "memory"); fprintf(f, "DPMI 0001: cf %d\n", cf); ldt("DPMI freed"); }
    for (i = k - 1; i >= 0; i--) {
        if (how == 1) { BYTE cf = 1; WORD ax = 1; __asm__ volatile("int $0x31\n setc %0" : "=q"(cf), "+a"(ax) : "b"((DWORD)s[i]) : "cc", "memory"); if (cf) bad++; if (i > k - 4) { fprintf(f, "sel %04x: cf %d ax %04x\n", s[i], cf, ax); ldt("one"); } }
        else if (call16(fr, s[i])) bad++;
    }
    fprintf(f, "given back in %lu ms, refused %d\n", GetTickCount() - t0, bad); ldt("given back"); fclose(f); return 0;
}
