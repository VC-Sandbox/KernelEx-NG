/*
 * msrtool.c - MSRTOOL.EXE: read or write a model-specific register on Windows 9x (test tool).
 *
 *   MSRTOOL cpuid                    speculation-control CPUID bits
 *   MSRTOOL r <msr hex>              read
 *   MSRTOOL w <msr hex> <lo hex> [hi hex]   write, then read back
 *   MSRTOOL ssbd 0|1                 Speculative Store Bypass Disable through SPEC_CTRL (MSR 48h bit 2) when
 *                                    CPUID 8000_0008 EBX[24] says so, else VIRT_SPEC_CTRL (C001011Fh bit 2)
 *
 * Windows 9x only: ring 0 is reached through a temporary interrupt gate (DPL 3, selector 28h) placed in the
 * IDT, which is writable from ring 3 on 9x; the original gate is put back right after the call. Output also
 * goes to C:\MSRTOOL.TXT. A WRMSR the CPU refuses faults in ring 0 - only use MSRs that CPUID announces.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VEC 0x05                           /* BOUND range exceeded: unused by Windows 9x applications */

static volatile DWORD g_op, g_msr, g_lo, g_hi, g_rlo, g_rhi;
void ring0_handler(void);
__asm__(".text\n.globl _ring0_handler\n_ring0_handler:\n"
        "  pushal\n"
        "  movl _g_msr, %ecx\n"
        "  cmpl $1, _g_op\n  jne 1f\n"
        "  movl _g_lo, %eax\n  movl _g_hi, %edx\n  wrmsr\n"
        "1: rdmsr\n  movl %eax, _g_rlo\n  movl %edx, _g_rhi\n"
        "  popal\n  iretl\n");

static FILE *g_log;
static void out(const char *f, ...)
{
    char b[512]; va_list a;
    va_start(a, f); _vsnprintf(b, sizeof(b) - 1, f, a); va_end(a); b[sizeof(b) - 1] = 0;
    fputs(b, stdout); if (g_log) { fputs(b, g_log); fflush(g_log); }
}

static void cpuid(DWORD leaf, DWORD r[4])
{
    __asm__ volatile("cpuid" : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3]) : "a"(leaf), "c"(0));
}

static int msr_call(DWORD op, DWORD msr, DWORD lo, DWORD hi)
{
    struct { WORD limit; DWORD base; } __attribute__((packed)) idtr;
    BYTE *gate; BYTE save[8]; DWORD h = (DWORD)(ULONG_PTR)ring0_handler;
    __asm__ volatile("sidt %0" : "=m"(idtr));
    if (idtr.limit < VEC * 8 + 7) { out("IDT too small\n"); return 0; }
    gate = (BYTE *)(ULONG_PTR)(idtr.base + VEC * 8);
    if (IsBadWritePtr(gate, 8)) { out("IDT not writable (not Windows 9x?)\n"); return 0; }
    g_op = op; g_msr = msr; g_lo = lo; g_hi = hi;
    memcpy(save, gate, 8);
    gate[0] = (BYTE)h; gate[1] = (BYTE)(h >> 8); gate[2] = 0x28; gate[3] = 0x00;
    gate[4] = 0; gate[5] = 0xEE; gate[6] = (BYTE)(h >> 16); gate[7] = (BYTE)(h >> 24);
    __asm__ volatile("int $0x05" ::: "memory");
    memcpy(gate, save, 8);
    return 1;
}

int main(int argc, char **argv)
{
    DWORD r[4], ext_ssbd = 0, virt_ssbd = 0;
    g_log = fopen("C:\\MSRTOOL.TXT", "a");
    cpuid(0, r);
    cpuid(0x80000000, r);
    if (r[0] >= 0x80000008) { cpuid(0x80000008, r); ext_ssbd = (r[1] >> 24) & 1; virt_ssbd = (r[1] >> 25) & 1;
        out("CPUID 8000_0008 EBX=%08lx: IBPB=%lu STIBP=%lu AMD_SSBD=%lu VIRT_SSBD=%lu SSB_NO=%lu PSFD=%lu\n", r[1],
            (r[1] >> 12) & 1, (r[1] >> 15) & 1, ext_ssbd, virt_ssbd, (r[1] >> 26) & 1, (r[1] >> 28) & 1); }
    cpuid(7, r); out("CPUID 7 EDX=%08lx: SPEC_CTRL=%lu SSBD(intel)=%lu\n", r[3], (r[3] >> 26) & 1, (r[3] >> 31) & 1);
    if (argc >= 3 && !strcmp(argv[1], "r")) {
        DWORD m = strtoul(argv[2], NULL, 16);
        if (msr_call(0, m, 0, 0)) out("MSR %08lx = %08lx:%08lx\n", m, g_rhi, g_rlo);
    } else if (argc >= 4 && !strcmp(argv[1], "w")) {
        DWORD m = strtoul(argv[2], NULL, 16), lo = strtoul(argv[3], NULL, 16), hi = argc > 4 ? strtoul(argv[4], NULL, 16) : 0;
        if (msr_call(1, m, lo, hi)) out("MSR %08lx written %08lx:%08lx, reads %08lx:%08lx\n", m, hi, lo, g_rhi, g_rlo);
    } else if (argc >= 3 && !strcmp(argv[1], "ssbd")) {
        DWORD on = atoi(argv[2]) ? 4 : 0, m = ext_ssbd ? 0x48 : virt_ssbd ? 0xC001011F : 0;
        if (!m) { out("no SSBD control announced by CPUID\n"); return 1; }
        if (msr_call(0, m, 0, 0)) {
            DWORD lo = (g_rlo & ~4u) | on;
            if (msr_call(1, m, lo, g_rhi)) out("SSBD %s via MSR %08lx: now %08lx:%08lx\n", on ? "ON" : "OFF", m, g_rhi, g_rlo);
        }
    }
    if (g_log) fclose(g_log);
    return 0;
}
