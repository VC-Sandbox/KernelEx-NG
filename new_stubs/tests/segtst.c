/*
 * segtst.c - SEGTST.EXE: does the CPU (or emulator) enforce data-segment limits for ring-3 accesses on Windows 98?
 *
 * Takes a KERNEL32 MapLS 16-bit data alias (limit FFFFh) of a committed 256 KB buffer, loads it into ES or GS and reads
 * inside the limit (control), across the limit (dword at FFFEh) and beyond it (10000h). The memory behind every offset
 * is committed, so a fault can only come from the segment limit check. Real x86 hardware raises #GP(0) for ES/GS.
 * Used to check whether QEMU TCG checks such limits: if it does not, "never faults under TCG" says nothing about
 * limit violations.
 *   SEGTST [logfile [ss]]  prints one line per case: OK (no fault) or FAULT code/info. "ss" adds the SS cases
 *   (run with GPLOG loaded to see which vector the CPU raises: #SS 0Ch is architectural).
 */
#include <windows.h>
#include <stdio.h>

typedef DWORD (WINAPI *MAPLS)(LPVOID);
static volatile DWORD g_resume, g_code, g_info0, g_info1, g_eip, g_faulted;
static DWORD g_flatds;
DWORD g_saveesp;   /* global: referenced by name from asm */

static LONG WINAPI filt(EXCEPTION_POINTERS *ep)
{
    g_faulted = 1; g_code = ep->ExceptionRecord->ExceptionCode; g_eip = ep->ContextRecord->Eip;
    g_info0 = ep->ExceptionRecord->NumberParameters > 0 ? ep->ExceptionRecord->ExceptionInformation[0] : 0xEEEEEEEE;
    g_info1 = ep->ExceptionRecord->NumberParameters > 1 ? ep->ExceptionRecord->ExceptionInformation[1] : 0xEEEEEEEE;
    ep->ContextRecord->SegEs = g_flatds; ep->ContextRecord->SegGs = 0; ep->ContextRecord->Eip = g_resume;
    if (ep->ContextRecord->SegSs != g_flatds) { ep->ContextRecord->SegSs = g_flatds; ep->ContextRecord->Esp = g_saveesp; }
    return EXCEPTION_CONTINUE_EXECUTION;
}

/* read one dword at sel:off through ES (useg=0), GS (1) or SS (2: SS itself loaded with the alias for one
   instruction, then the flat SS restored); returns the value (0 after a fault) */
static DWORD rd(DWORD sel, DWORD off, int useg)
{
    DWORD v = 0;
    g_faulted = 0;
    if (useg == 2)
        __asm__ volatile("movl $1f, _g_resume\n  movl %%esp, _g_saveesp\n  movw %w1, %%ss\n  movl %%ss:(%2), %0\n"
                         "  movw %w3, %%ss\n  movl _g_saveesp, %%esp\n1:\n"
                         : "+r"(v) : "r"(sel), "r"(off), "r"(g_flatds) : "memory");
    else if (!useg)
        __asm__ volatile("movl $1f, _g_resume\n  movw %w1, %%es\n  movl %%es:(%2), %0\n1:\n  movw %w3, %%es\n"
                         : "+r"(v) : "r"(sel), "r"(off), "r"(g_flatds) : "memory");
    else
        __asm__ volatile("movl $1f, _g_resume\n  movw %w1, %%gs\n  movl %%gs:(%2), %0\n1:\n  xorl %%edx, %%edx\n  movw %%dx, %%gs\n"
                         : "+r"(v) : "r"(sel), "r"(off) : "edx", "memory");
    return v;
}

int main(int argc, char **argv)
{
    static const struct { DWORD off; const char *what; } c[] = {
        { 0x0000, "inside limit (control)" }, { 0xFFF0, "inside limit, near end" },
        { 0xFFFE, "dword across limit FFFFh" }, { 0x10000, "beyond limit" }, { 0x20000, "far beyond limit" } };
    MAPLS mapls = (MAPLS)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), "MapLS");
    BYTE *buf = VirtualAlloc(NULL, 0x40000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD sel, i, s, ok = 1;
    if (argc > 1) freopen(argv[1], "w", stdout);   /* SEGTST C:\\SEGTST.LOG */
    setvbuf(stdout, NULL, _IONBF, 0);
    if (!mapls || !buf) { printf("no MapLS or buffer\n"); return 1; }
    for (i = 0; i < 0x40000; i += 4) *(DWORD *)(buf + i) = 0xA5000000 | i;
    __asm__ volatile("movw %%ds, %w0" : "=r"(g_flatds)); g_flatds &= 0xFFFF;   /* movw leaves the upper half undefined */
    sel = mapls(buf) >> 16;
    printf("SEGTST: buffer %p, alias selector %04lx (limit FFFFh), flat DS %04lx\n", buf, sel, g_flatds);
    SetUnhandledExceptionFilter(filt);
    for (s = 0; s < (argc > 2 ? 3 : 2); s++)
        for (i = 0; i < sizeof c / sizeof c[0]; i++) {
            DWORD v = rd(sel, c[i].off, s), want = 0xA5000000 | c[i].off;
            int expect_fault = c[i].off + 4 > 0x10000;
            if (g_faulted)
                printf("%s:%05lx %-26s FAULT code %08lx info %08lx %08lx eip %08lx%s\n", s == 2 ? "SS" : s ? "GS" : "ES", c[i].off, c[i].what,
                       g_code, g_info0, g_info1, g_eip, expect_fault ? "" : "  <-- UNEXPECTED");
            else
                printf("%s:%05lx %-26s OK value %08lx%s%s\n", s == 2 ? "SS" : s ? "GS" : "ES", c[i].off, c[i].what, v,
                       (c[i].off & 3) || v == want ? "" : " (wrong value)", expect_fault ? "  <-- LIMIT NOT ENFORCED" : "");
            if (g_faulted != expect_fault) ok = 0;
        }
    printf("result: %s\n", ok ? "segment limits enforced as on real hardware" : "MISMATCH with real-hardware behaviour");
    return 0;
}
