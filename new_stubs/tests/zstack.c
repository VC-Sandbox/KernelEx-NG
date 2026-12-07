/*
 * zstack.c - ZSTACK.EXE: minimal user-mode reproducer attempt for the Windows 98 crash on AMD Zen 2.
 * Recreates the instruction pattern of KERNEL32's 16->32 thunk entry followed by Set/ResetEvent, with no USER/GDI:
 *   1. switch SS to a 16-bit alias selector of our own stack (KERNEL32 MapLS: base = linear address, limit FFFFh,
 *      16-bit data, like the thunks' stack alias) and do a few pushes/pops on it,
 *   2. back to the flat stack exactly like KERNEL32 BFF71984: mov ss,si (016F) ; mov esp,ecx,
 *   3. call a helper "mov eax,[abs]; mov ecx,[eax]; inc dword [ecx+38h]; ret", push edi, push 80000002h,
 *      push dword [esp+14h] (the instruction that takes the impossible #GP(0) at KERNEL32 BFF92C0E), pop them,
 *   4. loop. Any fault is logged (CONTEXT, code bytes) by the unhandled exception filter.
 *   ZSTACK secs [threads] [mode]    mode: full (default) | noss (skip step 1: flat stack only) | nopushm (step 3 with
 *                                   mov eax,[esp+14h]; push eax instead of push [esp+14h]) | code16 (step 1 also runs
 *                                   a loop in a real 16-bit code segment and far-jumps back like KRNL386 -> KERNEL32)
 *                                   | fsentry (code16 + KERNEL32's fs:[1Eh] read and push fs:[0] SEH frame before step 3)
 *                                   | fsonly (flat stack, only the fs sequence + step 3)
 * Results: C:\ZSTACK.LOG.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

static volatile LONG g_stop, g_iter;
static FILE *g_log; static CRITICAL_SECTION g_cs;
static DWORD g_cell[16];                    /* the helper increments g_cell[14] (+38h) through g_pptr -> g_ptr */
DWORD *g_ptr = g_cell; DWORD **g_pptr = &g_ptr;   /* global: referenced from the asm helper */
int g_mode;                                 /* 0 full, 1 noss, 2 nopushm, 3 code16, 4 fsentry, 5 fsonly (global: asm) */

static void logf_(const char *f, ...)
{
    char b[512]; va_list a; va_start(a, f); _vsnprintf(b, sizeof(b) - 1, f, a); va_end(a); b[sizeof(b) - 1] = 0;
    EnterCriticalSection(&g_cs); fputs(b, stdout); if (g_log) { fputs(b, g_log); fflush(g_log); } LeaveCriticalSection(&g_cs);
}

/* 16-bit code template (copied into its own buffer, which gets a 16-bit CODE selector): a short push/pop loop on the
 * 16-bit stack, then "jmp far 0167:<32-bit target>" (66 EA ptr16:32) the way KRNL386 enters KERNEL32. */
extern unsigned char z16_start[], z16_tgt[], z16_sel[], z16_end[];
__asm__(".text\n.globl _z16_start\n.globl _z16_tgt\n.globl _z16_sel\n.globl _z16_end\n.code16\n_z16_start:\n"
        "  movw $0x0100, %dx\n"
        "1: pushw %ax\n  pushw %bx\n  popw %bx\n  popw %ax\n  decw %dx\n  jnz 1b\n"
        "  .byte 0x66, 0xEA\n"
        "_z16_tgt: .long 0x22222222\n"
        "_z16_sel: .word 0x3333\n"
        "_z16_end:\n.code32\n");
DWORD g_far16[2];                            /* offset 0, 16-bit code selector (for ljmp *g_far16) */
extern unsigned char z16back[];

/* SEH handler for the frame the fs modes install (never expected to run): ExceptionContinueSearch */
void zseh(void);
__asm__(".text\n.globl _zseh\n_zseh:\n  movl $1, %eax\n  ret\n");

/* helper with the exact shape of KERNEL32 BFF7A2A7 */
void zhelper(void);
__asm__(".text\n.globl _zhelper\n_zhelper:\n"
        "  movl _g_pptr, %eax\n  movl (%eax), %ecx\n  incl 0x38(%ecx)\n  ret\n");

/* one round. Arguments: alias selector (0 = skip step 1), flat SS, mode.
 * Stack at entry of the pattern: [esp] saved regs..., a "handle" argument is pushed first so that [esp+14h] after
 * "push esi; push edi; call/ret; push edi; push imm" addresses it, exactly as in ResetEvent. */
void zround(DWORD alias, DWORD flatss, DWORD mode, DWORD base);
__asm__(".text\n.globl _zround\n_zround:\n"
        "  pushl %ebp\n  movl %esp, %ebp\n  pushl %ebx\n  pushl %esi\n  pushl %edi\n"
        "  movl 8(%ebp), %eax\n  testl %eax, %eax\n  jz 1f\n"
        "  cmpl $3, 16(%ebp)\n  je 8f\n  cmpl $4, 16(%ebp)\n  jne 6f\n"
        "8:\n"
        /* mode 3 (code16): 16-bit stack, far jmp into 16-bit code, which far-jumps back to z16back */
        "  movl 12(%ebp), %esi\n  movl %esp, %ecx\n  movl 20(%ebp), %edx\n  movl %ecx, %ebx\n  subl %edx, %ebx\n"
        "  movw %ax, %ss\n  movl %ebx, %esp\n"
        "  ljmp *_g_far16\n"
        ".globl _z16back\n_z16back:\n"
        "  movw %si, %ss\n  movl %ecx, %esp\n"       /* exactly KERNEL32 BFF71984/86 */
        "  jmp 1f\n"
        "6:\n"
        /* step 1: onto the 16-bit alias of this stack (base = ESP & ~FFFh - 8000h, like KERNEL32) */
        "  movl 12(%ebp), %esi\n"                     /* flat SS, read BEFORE the switch (EBP-relative = SS) */
        "  movl %esp, %ecx\n"                         /* flat ESP to come back to */
        "  movl 20(%ebp), %edx\n"                     /* alias base (the selector's base, from the caller) */
        "  movl %ecx, %ebx\n  subl %edx, %ebx\n"      /* SP within the alias */
        "  movw %ax, %ss\n  movl %ebx, %esp\n"         /* 16-bit stack now (B=0): pushes use SP */
        "  pushl %ecx\n  pushl $0x12345678\n  popl %edx\n  popl %ecx\n"
        /* step 2: back exactly like KERNEL32 BFF71984/86 */
        "  movw %si, %ss\n  movl %ecx, %esp\n"
        "1:\n"
        /* modes 4 (fsentry) and 5 (fsonly): KERNEL32 BFF71988..BFF719B2 - TIB word read, SEH frame via push fs:[0] */
        "  cmpl $4, %ss:16(%ebp)\n  jb 7f\n"
        "  movzwl %fs:0x1e, %ecx\n"                  /* 64 0f b7 0d 1e 00 00 00 */
        "  pushl %edi\n  pushl %ecx\n"
        "  pushl $_zseh\n"
        "  pushl %fs:0\n"                            /* 64 ff 35 00 00 00 00: FF /6 with an FS prefix */
        "  movl %esp, %fs:0\n"                       /* 64 89 25 00 00 00 00 */
        "  pushl %ebp\n  leal -4(%esp), %ebp\n"
        "  pushl $0x453A4D04\n  call 2f\n  addl $4, %esp\n"
        "  popl %ebp\n"
        "  popl %fs:0\n"                             /* 64 8f 05 00 00 00 00 */
        "  leal 4(%esp), %esp\n  popl %ecx\n  popl %edi\n"
        "  jmp 9f\n"
        "7:\n"
        /* step 3: the ResetEvent prologue pattern */
        "  pushl $0x453A4D04\n"                       /* the 'handle' argument */
        "  call 2f\n"                                 /* return address slot, like the caller's call */
        "  addl $4, %esp\n  jmp 9f\n"
        "2: cmpl $2, _g_mode\n  je 3f\n"
        "  pushl %esi\n  pushl %edi\n  xorl %edi, %edi\n"      /* exactly ResetEvent: */
        "  call _zhelper\n  pushl %edi\n  pushl $0x80000002\n  pushl 0x14(%esp)\n  jmp 4f\n"   /* ff 74 24 14 */
        "3: pushl %esi\n  pushl %edi\n  xorl %edi, %edi\n"
        "  call _zhelper\n  pushl %edi\n  pushl $0x80000002\n  movl 0x14(%esp), %eax\n  pushl %eax\n"
        "4: cmpl $0x453A4D04, (%esp)\n  je 5f\n  int3\n"   /* wrong value -> breakpoint (logged) */
        "5: addl $12, %esp\n  popl %edi\n  popl %esi\n  ret\n"
        "9: popl %edi\n  popl %esi\n  popl %ebx\n  popl %ebp\n  ret\n");

static LONG WINAPI crashed(EXCEPTION_POINTERS *e)
{
    CONTEXT *c = e->ContextRecord; EXCEPTION_RECORD *r = e->ExceptionRecord; int i; char line[200]; int n;
    logf_("CRASH exception %08lx at %08lx info %08lx %08lx after %ld iterations\n", r->ExceptionCode,
          (DWORD)(ULONG_PTR)r->ExceptionAddress, r->NumberParameters > 0 ? (DWORD)r->ExceptionInformation[0] : 0,
          r->NumberParameters > 1 ? (DWORD)r->ExceptionInformation[1] : 0, g_iter);
    logf_("  EAX=%08lx EBX=%08lx ECX=%08lx EDX=%08lx ESI=%08lx EDI=%08lx EIP=%08lx ESP=%08lx EBP=%08lx EFL=%08lx\n"
          "  CS=%04lx SS=%04lx DS=%04lx ES=%04lx FS=%04lx GS=%04lx\n", c->Eax, c->Ebx, c->Ecx, c->Edx, c->Esi, c->Edi,
          c->Eip, c->Esp, c->Ebp, c->EFlags, c->SegCs, c->SegSs, c->SegDs, c->SegEs, c->SegFs, c->SegGs);
    if (!IsBadReadPtr((void *)(ULONG_PTR)(c->Eip - 16), 32)) {
        n = sprintf(line, "  code:"); for (i = -16; i < 16; i++) n += sprintf(line + n, i ? " %02x" : " |%02x", ((BYTE *)(ULONG_PTR)c->Eip)[i]);
        logf_("%s\n", line);
    }
    if (g_log) fclose(g_log);
    return EXCEPTION_EXECUTE_HANDLER;
}

typedef DWORD (WINAPI *MAPLS)(LPVOID);
static MAPLS g_MapLS;

static DWORD WINAPI worker(LPVOID p)
{
    DWORD flatss, alias = 0, base = 0; volatile char pad[0x20000];   /* commit the alias window below ESP */
    DWORD esp;
    (void)p;
    memset((void *)pad, 0, sizeof(pad));
    __asm__ volatile("movl %%ss, %0" : "=r"(flatss));
    __asm__ volatile("movl %%esp, %0" : "=r"(esp));
    if ((g_mode == 3 || g_mode == 4) && !g_far16[1]) { logf_("no 16-bit code selector\n"); return 0; }
    if (g_mode != 1 && g_mode != 5) {
        base = (esp & 0xFFFFF000u) - 0x8000;                     /* same rule as KERNEL32's stack alias */
        alias = g_MapLS((LPVOID)(ULONG_PTR)base) >> 16;          /* MapLS returns sel:0 for a 64 KB 16-bit data alias */
        if (!alias) { logf_("MapLS failed\n"); return 0; }
    }
    while (!g_stop) { zround(alias, flatss, g_mode, base); InterlockedIncrement(&g_iter); }
    return 0;
}

int main(int argc, char **argv)
{
    int secs = argc > 1 ? atoi(argv[1]) : 60, nt = argc > 2 ? atoi(argv[2]) : 1, i; HANDLE h[8]; DWORD tid, t0;
    const char *m = argc > 3 ? argv[3] : "full";
    g_mode = !strcmp(m, "noss") ? 1 : !strcmp(m, "nopushm") ? 2 : !strcmp(m, "code16") ? 3 : !strcmp(m, "fsentry") ? 4 : !strcmp(m, "fsonly") ? 5 : 0;
    if (nt < 1) nt = 1;
    if (nt > 8) nt = 8;
    InitializeCriticalSection(&g_cs); SetUnhandledExceptionFilter(crashed);
    g_log = fopen("C:\\ZSTACK.LOG", "a");
    g_MapLS = (MAPLS)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), "MapLS");
    logf_("\n##### ZSTACK mode %s, %d thread(s), %d s, MapLS %p\n", m, nt, secs, g_MapLS);
    if (!g_MapLS && g_mode != 1) { logf_("no MapLS\n"); return 1; }
    if (g_mode == 3 || g_mode == 4) {   /* a 16-bit code segment: MapLS data alias of a code buffer, LDT access byte F2 -> FA */
        BYTE *code = VirtualAlloc(NULL, 0x1000, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        struct { WORD limit; DWORD base; } __attribute__((packed)) gdtr; WORD ldtsel, cs32; BYTE *gd, *ld; DWORD sel, ldtbase;
        memcpy(code, z16_start, z16_end - z16_start);
        __asm__ volatile("movw %%cs, %0" : "=r"(cs32));
        *(DWORD *)(code + (z16_tgt - z16_start)) = (DWORD)(ULONG_PTR)z16back;
        *(WORD *)(code + (z16_sel - z16_start)) = cs32;
        sel = g_MapLS(code) >> 16;
        __asm__ volatile("sgdt %0" : "=m"(gdtr)); __asm__ volatile("sldt %0" : "=r"(ldtsel));
        gd = (BYTE *)(ULONG_PTR)(gdtr.base + (ldtsel & ~7));
        ldtbase = gd[2] | (gd[3] << 8) | (gd[4] << 16) | ((DWORD)gd[7] << 24);
        ld = (BYTE *)(ULONG_PTR)(ldtbase + (sel & ~7));
        logf_("16-bit code: buffer %p sel %04lx LDT %08lx desc %02x %02x %02x %02x %02x %02x %02x %02x cs32 %04x\n", code, sel, ldtbase,
              ld[0], ld[1], ld[2], ld[3], ld[4], ld[5], ld[6], ld[7], cs32);
        if (!sel || IsBadWritePtr(ld, 8) || (ld[5] & 0x18) != 0x10) { logf_("cannot make a code selector\n"); return 1; }
        ld[5] = (ld[5] & 0xF0) | 0x0A;                         /* execute/read code, same DPL/present */
        g_far16[0] = 0; g_far16[1] = sel;
    }
    for (i = 0; i < nt; i++) h[i] = CreateThread(NULL, 0x40000, worker, NULL, 0, &tid);
    t0 = GetTickCount();
    while (GetTickCount() - t0 < (DWORD)secs * 1000) { Sleep(5000); logf_("  %3lu s: %ld iterations\n", (GetTickCount() - t0) / 1000, g_iter); }
    g_stop = 1; WaitForMultipleObjects(nt, h, TRUE, 5000);
    logf_("result: %ld iterations, no fault\n", g_iter);
    if (g_log) fclose(g_log);
    return 0;
}
