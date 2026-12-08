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
 *                                   | k32hi (KERNEL32 BFF71903 exactly: 32-bit pushes on the 16-bit SS with ESP[31:16]
 *                                   left from the flat stack, as KERNEL32's "66 lss" exit leaves it, then mov ss/esp)
 *                                   | k32lo (the same with ESP[31:16] = 0)
 *                                   | k32neg (the same with ESP[31:16] = CA74h, the VMM ring-0 stack bits a return to a
 *                                   16-bit stack leaves in real Win16 code)
 *                                   | mix (random 16<->32-bit SS flips between pushes/pops on two selectors mapping the
 *                                   same memory; checks every value and ESP)
 *                                   | lret (QT_Thunk's 32->16 switch: flat push of a 16:16 pointer, mov ss, lretw into
 *                                   16-bit code; back with a 32-bit far return "66 CB"; ESP/value checks)
 *                                   | cli16 (code16 with Win16 USER's pushf/cli ... pushf/pop/sti sequence: the cli/sti
 *                                   trap to the VMM, which emulates them and returns to the 16-bit stack)
 *                                   | sti16 (trapping cli, then a trapping sti directly before the far jump into the
 *                                   KERNEL32 mov ss/mov esp/push [esp+14h] sequence)
 *                                   | vxd (ResetEvent with its VxDCall int 30h round trip, then KERNEL32's thunk exit
 *                                   "66 lss (%esp),%sp", thunk entry pushes on the 16-bit SS, mov ss/mov esp, ResetEvent
 *                                   prologue; the exception-free window the LBR showed before the real fault)
 *                                   | wake (thread pairs ping-pong with events: wake from WaitForSingleObject, then the
 *                                   vxd steps 2-5 at once, then signal the partner; threads rounded up to pairs)
 *                                   | wakefull (wake + 66 lss + lretw into 16-bit code + push/pop loop + far jmp back into
 *                                   the thunk-entry pushes, mov ss/mov esp, ResetEvent prologue; pairs)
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
int g_mode;                                 /* 0 full, 1 noss, 2 nopushm, 3 code16, 4 fsentry, 5 fsonly, 6 k32hi, 7 k32lo, 8 k32neg, 9 mix, 10 lret, 11 cli16, 12 sti16, 13 vxd, 14 wake, 15 wakefull */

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

/* mode 11 (cli16) 16-bit template: the Win16 USER sequence at 17EF:102C..1088 (message posting), whose cli and sti trap
 * (#GP, IOPL 0) and are emulated by the VMM with a return to the 16-bit stack between the stack operations:
 *   pushf ; pushf ; pop bx ; cli ; push cs ; call near ; ... ; pushf ; pop dx ; pop cx ; sti ; push ax ; push dword
 * then "jmp far 0167:z16back" like code16. */
extern unsigned char z16c_start[], z16c_tgt[], z16c_sel[], z16c_end[];
__asm__(".text\n.globl _z16c_start\n.globl _z16c_tgt\n.globl _z16c_sel\n.globl _z16c_end\n.code16\n_z16c_start:\n"
        "  pushl %ecx\n  pushl %esi\n"                 /* flat ESP / SS for the way back */
        "  movw $0x0008, %si\n"
        "1: pushfw\n  pushfw\n  popw %bx\n  cli\n"
        "  pushw %cs\n  call 2f\n"
        "  pushfw\n  popw %dx\n  popw %cx\n  sti\n"
        "  pushw %ax\n  pushl %ebx\n  popl %ebx\n  popw %ax\n"
        "  decw %si\n  jnz 1b\n"
        "  popl %esi\n  popl %ecx\n"
        "  .byte 0x66, 0xEA\n"
        "_z16c_tgt: .long 0x22222222\n"
        "_z16c_sel: .word 0x3333\n"
        "2: pushw %bp\n  movw %sp, %bp\n  movw 2(%bp), %di\n  popw %bp\n  lretw\n"   /* push cs + call near = far call: retf */
        "_z16c_end:\n.code32\n");

/* mode 12 (sti16) 16-bit template: a trapping cli, then a trapping sti IMMEDIATELY followed by the far jump into the
 * 32-bit KERNEL32 entry sequence (Win16 USER: sti, then the far call into KERNEL32's ResetEvent thunk). The VMM
 * emulates the sti and irets straight onto the far jump; z16back then does mov ss,si ; mov esp,ecx ; push [esp+14h]. */
extern unsigned char z16d_start[], z16d_tgt[], z16d_sel[], z16d_end[];
__asm__(".text\n.globl _z16d_start\n.globl _z16d_tgt\n.globl _z16d_sel\n.globl _z16d_end\n.code16\n_z16d_start:\n"
        "  pushw %ax\n  pushw %bx\n  cli\n  popw %bx\n  popw %ax\n"
        "  sti\n"
        "  .byte 0x66, 0xEA\n"
        "_z16d_tgt: .long 0x22222222\n"
        "_z16d_sel: .word 0x3333\n"
        "_z16d_end:\n.code32\n");
DWORD g_far16[2];                            /* offset 0, 16-bit code selector (for ljmp *g_far16) */
extern unsigned char z16back[], zlback[], zwback[];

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
        "  cmpl $11, 16(%ebp)\n  je 8f\n  cmpl $12, 16(%ebp)\n  je 8f\n"
        "  cmpl $6, 16(%ebp)\n  jb 10f\n"
        /* modes 6/7 (k32hi/k32lo): KERNEL32 BFF71903..BFF71986 stack use: 32-bit pushes on the 16-bit SS (only SP
           changes), ESP[31:16] stale from the flat stack (mode 6) or zero (mode 7), then mov ss,si ; mov esp,ecx */
        "  movl 12(%ebp), %esi\n  movl %esp, %ecx\n  movl 20(%ebp), %edx\n  movl %ecx, %ebx\n  subl %edx, %ebx\n"
        "  subl $0x200, %ebx\n"                      /* 16-bit frame 512 bytes below: the flat pushes must not overwrite it */
        "  cmpl $8, 16(%ebp)\n  jne 12f\n  andl $0xFFFF, %ebx\n  orl $0xCA740000, %ebx\n  jmp 11f\n"   /* mode 8: VMM ring-0 bits */
        "12:\n"
        "  cmpl $6, 16(%ebp)\n  jne 11f\n  andl $0xFFFF, %ebx\n  movl %ecx, %edx\n  andl $0xFFFF0000, %edx\n  orl %edx, %ebx\n"
        "11:\n"
        "  movw %ax, %ss\n  movl %ebx, %esp\n"
        "  pushl %ds\n  pushl %edi\n  pushl %esi\n  pushf\n  pushl %edi\n"   /* BFF71903..06, BFF7194A */
        "  movl %esp, %edx\n"
        "  movw %si, %ss\n  movl %ecx, %esp\n"     /* BFF71984/86 */
        "  pushl %ecx\n  pushl %edx\n  pushl %eax\n"   /* keep flat ESP, 16-bit ESP and alias (zhelper clobbers eax/ecx) */
        "  pushl $0x453A4D04\n  call 2f\n  addl $4, %esp\n"
        "  popl %eax\n  popl %edx\n  popl %ecx\n"
        "  movw %ax, %ss\n  movl %edx, %esp\n"     /* back onto the 16-bit stack like the lss on the way out */
        "  popl %edi\n  popf\n  popl %esi\n  popl %edi\n  popl %ebx\n"   /* popl %ebx: the pushed DS image */
        "  movw %si, %ss\n  movl %ecx, %esp\n"
        "  jmp 9f\n"
        "10:\n"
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


/* mode 9 (mix). alias = 16-bit selector with base ESP & FFFF0000 (same linear memory as the flat stack while SP stays
 * above the pushes), so "mov ss" between the flat and the alias selector is architecturally harmless at ANY point
 * (the trick VMM's own 16-bit stack return path uses). A random generator decides, per step, where the SS flips sit
 * between pushes and pops (mispredicted branches, flips with stack operations in flight). Every flat switch rebuilds
 * ESP = hi16(saved ESP) | SP, like KERNEL32 (an interrupt while on the 16-bit SS leaves ring-0 bits in ESP[31:16]).
 * Checks every popped value and the final ESP; a mismatch executes int3 (logged by the exception filter). */
DWORD g_rng = 12345;
void zmix(DWORD alias, DWORD flatss);
#define ZFLAT "  movw %si, %ss\n  movl %ecx, %edx\n  andl $0xFFFF0000, %edx\n  movw %sp, %dx\n  movl %edx, %esp\n"
__asm__(".text\n.globl _zmix\n_zmix:\n"
        "  pushl %ebp\n  pushl %ebx\n  pushl %esi\n  pushl %edi\n"
        "  movl 20(%esp), %eax\n  movl 24(%esp), %esi\n  movl _g_rng, %edi\n"
        "  movl %esp, %ecx\n  movl $64, %ebp\n"
        "1: imull $1103515245, %edi\n  addl $12345, %edi\n"
        "  pushl %ebp\n"
        "  testl $0x10000, %edi\n  jz 2f\n  movw %ax, %ss\n"
        "2: pushl %ecx\n  pushl %edi\n"
        "  testl $0x20000, %edi\n  jz 3f\n" ZFLAT
        "3: testl $0x40000, %edi\n  jz 4f\n  movw %ax, %ss\n"
        "4: pushl $0x5A5A5A5A\n  popl %edx\n  cmpl $0x5A5A5A5A, %edx\n  jne 9f\n"
        "  popl %edx\n  cmpl %edx, %edi\n  jne 9f\n"
        "  testl $0x80000, %edi\n  jz 5f\n" ZFLAT
        "5: popl %edx\n  cmpl %edx, %ecx\n  jne 9f\n"
        "  testl $0x100000, %edi\n  jz 6f\n  movw %ax, %ss\n"
        "6: popl %ebp\n"
        ZFLAT
        "  cmpl %esp, %ecx\n  jne 9f\n"
        "  decl %ebp\n  jnz 1b\n"
        "  movl %edi, _g_rng\n  popl %edi\n  popl %esi\n  popl %ebx\n  popl %ebp\n  ret\n"
        "9: movl %esp, %ebx\n" ZFLAT "  int3\n  jmp 9b\n");


/* mode 10 (lret) 16-bit template: push/pop loop on the 16-bit stack, then back to 32-bit code with "66 CB" (32-bit
 * far return: pushd cs32 ; pushd target ; o32 retf), the far-return way KRNL386 glue returns into KERNEL32. */
extern unsigned char z16b_start[], z16b_cs[], z16b_tgt[], z16b_end[];
__asm__(".text\n.globl _z16b_start\n.globl _z16b_cs\n.globl _z16b_tgt\n.globl _z16b_end\n.code16\n_z16b_start:\n"
        "  movw $0x0040, %dx\n"
        "1: pushw %ax\n  pushw %bx\n  popw %bx\n  popw %ax\n  decw %dx\n  jnz 1b\n"
        "  .byte 0x66, 0x68\n_z16b_cs: .long 0x33333333\n"
        "  .byte 0x66, 0x68\n_z16b_tgt: .long 0x22222222\n"
        "  .byte 0x66, 0xCB\n"
        "_z16b_end:\n.code32\n");
DWORD g_lretptr;                             /* 16:16 far pointer sel16:0000 for lretw */
/* zlret(alias, flatss): 16 rounds of QT_Thunk's 32->16 switch (flat push of a 16:16 pointer, mov ss to the 16-bit
 * alias of the same memory, lretw into 16-bit code) and the 32-bit far return back, then ESP/value checks. */
void zlret(DWORD alias, DWORD flatss);
__asm__(".text\n.globl _zlret\n_zlret:\n"
        "  pushl %ebp\n  pushl %ebx\n  pushl %esi\n  pushl %edi\n"
        "  movl 20(%esp), %eax\n  movl 24(%esp), %esi\n  movl %esp, %ecx\n  movl $16, %edi\n"
        "1: pushl _g_lretptr\n"
        "  movw %ax, %ss\n"
        "  .byte 0x66, 0xCB\n"                                   /* lretw: exactly KERNEL32 BFF72843 */
        ".globl _zlback\n_zlback:\n"
        ZFLAT
        "  cmpl %esp, %ecx\n  jne 9f\n"
        "  pushl $0x5A5A5A5A\n  pushl %edi\n  pushl %ecx\n  cmpl $0x5A5A5A5A, 8(%esp)\n  jne 9f\n  cmpl %edi, 4(%esp)\n  jne 9f\n"
        "  addl $12, %esp\n  cmpl %esp, %ecx\n  jne 9f\n"
        "  decl %edi\n  jnz 1b\n"
        "  popl %edi\n  popl %esi\n  popl %ebx\n  popl %ebp\n  ret\n"
        "9: movl %esp, %ebx\n" ZFLAT "  int3\n  jmp 9b\n");


/* mode 13 (vxd): the exception-free window the LBR showed before the fault. Per round:
 *   1. ResetEvent(g_ev) - its internals do KERNEL32 VxDCall (pop [esp] ; lcall 003B:03D2 = int 30h ; the VMM edits the
 *      saved ESP and irets back),
 *   2. "66 lss (%esp),%sp" onto the 16-bit alias (base = ESP & FFFF0000: same memory), like KERNEL32's thunk exit,
 *   3. KERNEL32 BFF71903's 32-bit pushes on the 16-bit SS, then mov ss,si ; mov esp,<hi16|SP> (BFF71984/86),
 *   4. the ResetEvent prologue (push esi/edi, call helper, push edi, push 80000002h, push [esp+14h]) with checks,
 *   5. pops on the flat stack and an ESP check. Mismatch -> int3 (logged). */
HANDLE g_ev; void *g_pResetEvent;
void zpat(void);
__asm__(".text\n.globl _zpat\n_zpat:\n"
        "  pushl %esi\n  pushl %edi\n  xorl %edi, %edi\n  pushl %ecx\n  call _zhelper\n  popl %ecx\n"
        "  pushl %edi\n  pushl $0x80000002\n  pushl 0x14(%esp)\n"   /* ff 74 24 14 */
        "  cmpl $0x453A4D04, (%esp)\n  je 1f\n  int3\n"
        "1: addl $12, %esp\n  popl %edi\n  popl %esi\n  ret\n");
void zvxd(DWORD alias, DWORD flatss);
__asm__(".text\n.globl _zvxd\n_zvxd:\n"
        "  pushl %ebp\n  pushl %ebx\n  pushl %esi\n  pushl %edi\n"
        "  movl 24(%esp), %esi\n  movl 20(%esp), %ebp\n"     /* esi = flat SS, ebp = alias */
        "  pushl _g_ev\n  call *_g_pResetEvent\n"           /* step 1 (stdcall, cleans its argument) */
        "  movl %esp, %ecx\n"                                 /* flat ESP of this round */
        "  movl %ecx, %edx\n  andl $0xFFFF, %edx\n  movl %ebp, %ebx\n  shll $16, %ebx\n  orl %ebx, %edx\n"
        "  pushl %edx\n"
        "  .byte 0x66, 0x0F, 0xB2, 0x24, 0x24\n"            /* step 2: lss (%esp),%sp - exactly KERNEL32 BFF719D1 */
        "  pushl %ds\n  pushl %edi\n  pushl %esi\n  pushf\n  pushl %edi\n"   /* step 3 */
        "  movl %ecx, %edx\n  andl $0xFFFF0000, %edx\n"
        "  movw %si, %ss\n  movw %sp, %dx\n  movl %edx, %esp\n"
        "  pushl $0x453A4D04\n  call _zpat\n  addl $4, %esp\n"   /* step 4 */
        "  popl %edi\n  popf\n  popl %esi\n  popl %edi\n  popl %ebx\n"   /* step 5 */
        "  cmpl %esp, %ecx\n  je 2f\n  int3\n"
        "2: popl %edi\n  popl %esi\n  popl %ebx\n  popl %ebp\n  ret\n");


/* mode 14 (wake): two threads ping-pong with auto-reset events. Each round a thread WAKES from WaitForSingleObject
 * (it slept inside the VWIN32 wait, entered through KERNEL32 VxDCall's int 30h; the VMM resumes it after a thread
 * switch), then at once runs zvxd's steps 2-5 (66 lss onto the 16-bit alias, thunk-entry pushes on the 16-bit SS,
 * mov ss/mov esp, ResetEvent prologue with checks), then signals the partner. This is the receiving side of USER's
 * cross-thread SendMessage/wake path (SleepOnQueue), which every faulting thread was on. */
void *g_pWait, *g_pSetEvent;
void zwake(DWORD alias, DWORD flatss, HANDLE self, HANDLE other);
__asm__(".text\n.globl _zwake\n_zwake:\n"
        "  pushl %ebp\n  pushl %ebx\n  pushl %esi\n  pushl %edi\n"
        "  pushl $-1\n  pushl 36(%esp)\n  call *_g_pWait\n"          /* WaitForSingleObject(self, INFINITE) */
        "  movl 24(%esp), %esi\n  movl 20(%esp), %ebp\n"
        "  movl %esp, %ecx\n"
        "  movl %ecx, %edx\n  andl $0xFFFF, %edx\n  movl %ebp, %ebx\n  shll $16, %ebx\n  orl %ebx, %edx\n"
        "  pushl %edx\n"
        "  .byte 0x66, 0x0F, 0xB2, 0x24, 0x24\n"                    /* lss (%esp),%sp */
        "  pushl %ds\n  pushl %edi\n  pushl %esi\n  pushf\n  pushl %edi\n"
        "  movl %ecx, %edx\n  andl $0xFFFF0000, %edx\n"
        "  movw %si, %ss\n  movw %sp, %dx\n  movl %edx, %esp\n"
        "  pushl $0x453A4D04\n  call _zpat\n  addl $4, %esp\n"
        "  popl %edi\n  popf\n  popl %esi\n  popl %edi\n  popl %ebx\n"
        "  cmpl %esp, %ecx\n  je 2f\n  int3\n"
        "2: pushl 32(%esp)\n  call *_g_pSetEvent\n"                   /* SetEvent(other) */
        "  popl %edi\n  popl %esi\n  popl %ebx\n  popl %ebp\n  ret\n");
static HANDLE g_wev[8]; static volatile LONG g_wslot;


/* mode 15 (wakefull): the whole receiving path in one round: wake from WaitForSingleObject (int 30h sleep), 66 lss onto
 * the 16-bit alias, lretw into real 16-bit code (QT_Thunk's 32->16 transfer), the code16 push/pop loop, "66 EA" far
 * jump back to 32-bit code that does KERNEL32 BFF71903's pushes on the 16-bit SS, mov ss/mov esp, the ResetEvent
 * prologue with checks; then signal the partner. */
void zwfull(DWORD alias, DWORD flatss, HANDLE self, HANDLE other);
__asm__(".text\n.globl _zwfull\n_zwfull:\n"
        "  pushl %ebp\n  pushl %ebx\n  pushl %esi\n  pushl %edi\n"
        "  pushl $-1\n  pushl 36(%esp)\n  call *_g_pWait\n"
        "  movl 24(%esp), %esi\n  movl 20(%esp), %ebp\n"
        "  movl %esp, %ecx\n"
        "  movl %ecx, %edx\n  andl $0xFFFF, %edx\n  movl %ebp, %ebx\n  shll $16, %ebx\n  orl %ebx, %edx\n"
        "  pushl %edx\n"
        "  .byte 0x66, 0x0F, 0xB2, 0x24, 0x24\n"                    /* lss (%esp),%sp: 16-bit SS */
        "  pushl _g_lretptr\n"                                       /* 16:16 pointer on the 16-bit stack */
        "  .byte 0x66, 0xCB\n"                                       /* lretw into the 16-bit code */
        ".globl _zwback\n_zwback:\n"
        "  pushl %ds\n  pushl %edi\n  pushl %esi\n  pushf\n  pushl %edi\n"
        "  movl %ecx, %edx\n  andl $0xFFFF0000, %edx\n"
        "  movw %si, %ss\n  movw %sp, %dx\n  movl %edx, %esp\n"
        "  pushl $0x453A4D04\n  call _zpat\n  addl $4, %esp\n"
        "  popl %edi\n  popf\n  popl %esi\n  popl %edi\n  popl %ebx\n"
        "  cmpl %esp, %ecx\n  je 2f\n  int3\n"
        "2: pushl 32(%esp)\n  call *_g_pSetEvent\n"
        "  popl %edi\n  popl %esi\n  popl %ebx\n  popl %ebp\n  ret\n");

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
    if ((g_mode == 3 || g_mode == 4 || g_mode == 11 || g_mode == 12) && !g_far16[1]) { logf_("no 16-bit code selector\n"); return 0; }
    if (g_mode == 9 || g_mode == 10 || g_mode == 13 || g_mode == 14 || g_mode == 15) {   /* the alias needs base = ESP & FFFF0000 with SP well above the pushes: move ESP if needed */
        DWORD lo = esp & 0xFFFF;
        if (lo < 0x2000) { volatile char *q = __builtin_alloca(lo + 0x1000); q[0] = 0; __asm__ volatile("movl %%esp, %0" : "=r"(esp)); }
        base = esp & 0xFFFF0000u;
        alias = g_MapLS((LPVOID)(ULONG_PTR)base) >> 16;
        if (!alias) { logf_("MapLS failed\n"); return 0; }
        logf_("mix: ESP %08lx alias %04lx base %08lx\n", esp, alias, base);
        if (g_mode == 14 || g_mode == 15) { LONG me = InterlockedIncrement(&g_wslot) - 1, pair = me ^ 1;
            if (g_mode == 15) while (!g_stop) { zwfull(alias, flatss, g_wev[me], g_wev[pair]); InterlockedIncrement(&g_iter); }
            while (!g_stop) { zwake(alias, flatss, g_wev[me], g_wev[pair]); InterlockedIncrement(&g_iter); }
            SetEvent(g_wev[pair]); return 0; }
        if (g_mode == 13) { while (!g_stop) { zvxd(alias, flatss); InterlockedIncrement(&g_iter); } return 0; }
        if (g_mode == 10) { if (!g_lretptr) { logf_("no 16-bit code selector\n"); return 0; }
            while (!g_stop) { zlret(alias, flatss); InterlockedIncrement(&g_iter); } return 0; }
        while (!g_stop) { zmix(alias, flatss); InterlockedIncrement(&g_iter); }
        return 0;
    }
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
    g_mode = !strcmp(m, "noss") ? 1 : !strcmp(m, "nopushm") ? 2 : !strcmp(m, "code16") ? 3 : !strcmp(m, "fsentry") ? 4 : !strcmp(m, "fsonly") ? 5 : !strcmp(m, "k32hi") ? 6 : !strcmp(m, "k32lo") ? 7 : !strcmp(m, "k32neg") ? 8 : !strcmp(m, "mix") ? 9 : !strcmp(m, "lret") ? 10 : !strcmp(m, "cli16") ? 11 : !strcmp(m, "sti16") ? 12 : !strcmp(m, "vxd") ? 13 : !strcmp(m, "wake") ? 14 : !strcmp(m, "wakefull") ? 15 : 0;
    if (nt < 1) nt = 1;
    if (nt > 8) nt = 8;
    InitializeCriticalSection(&g_cs); SetUnhandledExceptionFilter(crashed);
    g_log = fopen("C:\\ZSTACK.LOG", "a");
    g_MapLS = (MAPLS)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), "MapLS");
    g_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_pResetEvent = (void *)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), "ResetEvent");
    g_pWait = (void *)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), "WaitForSingleObject");
    g_pSetEvent = (void *)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), "SetEvent");
    for (i = 0; i < 8; i++) g_wev[i] = CreateEventA(NULL, FALSE, (i & 1) == 0, NULL);   /* even slot starts */
    if ((g_mode == 14 || g_mode == 15) && (nt & 1)) nt++;                                                  /* pairs */
    logf_("\n##### ZSTACK mode %s, %d thread(s), %d s, MapLS %p\n", m, nt, secs, g_MapLS);
    if (!g_MapLS && g_mode != 1) { logf_("no MapLS\n"); return 1; }
    if (g_mode == 3 || g_mode == 4 || g_mode == 10 || g_mode == 11 || g_mode == 12 || g_mode == 15) {   /* a 16-bit code segment: MapLS data alias of a code buffer, LDT access byte F2 -> FA */
        BYTE *code = VirtualAlloc(NULL, 0x1000, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        struct { WORD limit; DWORD base; } __attribute__((packed)) gdtr; WORD ldtsel, cs32; BYTE *gd, *ld; DWORD sel, ldtbase;
        if (g_mode == 10) memcpy(code, z16b_start, z16b_end - z16b_start);
        else if (g_mode == 11) memcpy(code, z16c_start, z16c_end - z16c_start);
        else if (g_mode == 12) memcpy(code, z16d_start, z16d_end - z16d_start);
        else memcpy(code, z16_start, z16_end - z16_start);
        __asm__ volatile("movw %%cs, %0" : "=r"(cs32));
        if (g_mode == 10) {
            *(DWORD *)(code + (z16b_tgt - z16b_start)) = (DWORD)(ULONG_PTR)zlback;
            *(DWORD *)(code + (z16b_cs - z16b_start)) = cs32;
        } else if (g_mode == 15) {
            *(DWORD *)(code + (z16_tgt - z16_start)) = (DWORD)(ULONG_PTR)zwback;
            *(WORD *)(code + (z16_sel - z16_start)) = cs32;
        } else if (g_mode == 12) {
            *(DWORD *)(code + (z16d_tgt - z16d_start)) = (DWORD)(ULONG_PTR)z16back;
            *(WORD *)(code + (z16d_sel - z16d_start)) = cs32;
        } else if (g_mode == 11) {
            *(DWORD *)(code + (z16c_tgt - z16c_start)) = (DWORD)(ULONG_PTR)z16back;
            *(WORD *)(code + (z16c_sel - z16c_start)) = cs32;
        } else {
            *(DWORD *)(code + (z16_tgt - z16_start)) = (DWORD)(ULONG_PTR)z16back;
            *(WORD *)(code + (z16_sel - z16_start)) = cs32;
        }
        sel = g_MapLS(code) >> 16;
        __asm__ volatile("sgdt %0" : "=m"(gdtr)); __asm__ volatile("sldt %0" : "=r"(ldtsel));
        gd = (BYTE *)(ULONG_PTR)(gdtr.base + (ldtsel & ~7));
        ldtbase = gd[2] | (gd[3] << 8) | (gd[4] << 16) | ((DWORD)gd[7] << 24);
        ld = (BYTE *)(ULONG_PTR)(ldtbase + (sel & ~7));
        logf_("16-bit code: buffer %p sel %04lx LDT %08lx desc %02x %02x %02x %02x %02x %02x %02x %02x cs32 %04x\n", code, sel, ldtbase,
              ld[0], ld[1], ld[2], ld[3], ld[4], ld[5], ld[6], ld[7], cs32);
        if (!sel || IsBadWritePtr(ld, 8) || (ld[5] & 0x18) != 0x10) { logf_("cannot make a code selector\n"); return 1; }
        ld[5] = (ld[5] & 0xF0) | 0x0A;                         /* execute/read code, same DPL/present */
        g_far16[0] = 0; g_far16[1] = sel; g_lretptr = sel << 16;
    }
    for (i = 0; i < nt; i++) h[i] = CreateThread(NULL, 0x40000, worker, NULL, 0, &tid);
    t0 = GetTickCount();
    while (GetTickCount() - t0 < (DWORD)secs * 1000) { Sleep(5000); logf_("  %3lu s: %ld iterations\n", (GetTickCount() - t0) / 1000, g_iter); }
    g_stop = 1; WaitForMultipleObjects(nt, h, TRUE, 5000);
    logf_("result: %ld iterations, no fault\n", g_iter);
    if (g_log) fclose(g_log);
    return 0;
}
