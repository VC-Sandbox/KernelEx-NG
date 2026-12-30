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
 *                                   | rsb (a ret mispredicted into a never-executed gadget with mov ss to 16-bit, pushes
 *                                   and 66 lss, then the ResetEvent prologue with checks)
 *                                   | rebase (wake pairs sharing ONE 16-bit selector whose descriptor base each thread
 *                                   rewrites to its own stack before use, like Windows' shared 00BF)
 *                                   | k32full (faithful replica of the whole 16-bit -> KERNEL32 dispatcher/entry ->
 *                                   ResetEvent prologue -> exit round trip incl. repnz scasd, popf, pop es/ds, add cx,sp,
 *                                   lretw; one thread)
 *                                   | wakek32 (thread pairs: really sleep/wake through WaitForSingleObject, then one
 *                                   k32full round trip right after each wake-up)
 *                                   | xproc (the same, but the partner is a second PROCESS - a copy started as
 *                                   "xprocb" - so every wake-up is a cross-process switch with a CR3 reload)
 *                                   | xpure (cross-process ping-pong only, no 16-bit round trip)
 *                                   | pmapi (16-bit code on the 16-bit stack calls the VMM PM API entry - an int 30h
 *                                   stub, the VMM pops the far return off the 16-bit stack - then far-jumps into the
 *                                   KERNEL32 entry sequence and the ResetEvent prologue)
 *                                   | retn ("ret $8" mispredicted via a poisoned return-stack entry, and well predicted;
 *                                   ESP and slot checks after each)
 *                                   | leaveret (USER32 stub epilogue: leave or mov esp,ebp/pop ebp, then a MISPREDICTED
 *                                   ret 8; odd rounds with a pushw-misaligned frame)
 *                                   | memfile (one shared push [esp+14h] site called from randomly alternating contexts:
 *                                   slot written by push / by mov / long ago / misaligned frame; value + ESP checks)
 *                                   | edit16 (16-bit code: int3 whose handler skips it and adds 4 to the saved SP, i.e.
 *                                   a ring-0 round trip with an edited stack pointer like the VMM's int 30h return, then
 *                                   GDI's PUSH-from-memory burst, then the KERNEL32 entry + ResetEvent prologue)
 *                                   | realpath (exact replay of a TCG-captured real path USER -> KRNL386 -> thunk stub ->
 *                                   KERNEL32 entry -> table entry -> ResetEvent prologue -> exit, with the handle passed
 *                                   through a chain of PUSH-from-memory instructions over aliased stack segments)
 *                                   | cbburst (KERNEL32's 16->32 callback dispatcher: ten push [ebp+xx] loading values
 *                                   just pushed by 16-bit code through the other segment alias, then a ret 8 callback)
 *                                   | ftxchg (FT_Prolog's locked "xchg %ebp,(%esp)" sequence x64, then the realpath
 *                                   16<->32 round trip, per round)
 *                                   | ftentry (the flat-thunk entry: call stub ; push FT_Prolog ; ret ; xchg %ebp,(%esp)
 *                                   + FT_Prolog's pushes, checked, x64, then the realpath round trip)
 *                                   | w16lock (threads contend for the real Win16Mutex via KERNEL32 _EnterSysLevel/
 *                                   _LeaveSysLevel, then the realpath 16<->32 round trip, checked)
 *                                   | qt32 (32-bit skeleton of the GetDC victim path: USER32 stub, dispatch, QT_Thunk's
 *                                   pop [ebp-24h] ... jmp [ebp-24h], stub leave ; ret 4, then push [esi+38h])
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
int g_mode;                                 /* 0 full, 1 noss, 2 nopushm, 3 code16, 4 fsentry, 5 fsonly, 6 k32hi, 7 k32lo, 8 k32neg, 9 mix, 10 lret, 11 cli16, 12 sti16, 13 vxd, 14 wake, 15 wakefull, 16 rsb, 17 rebase, 18 k32full, 19 wakek32, 20 xproc, 21 pmapi, 22 retn, 23 leaveret, 24 memfile, 25 edit16, 26 realpath, 27 cbburst, 28 ftxchg, 29 ftentry, 30 w16lock, 31 qt32 */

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

/* mode 21 (pmapi) 16-bit template: a 16-bit-stack int 30h round trip like KRNL386's/GDI's VxD calls. The VMM API
 * entry (INT 2Fh AX=1684h BX=0001h -> ES:DI, a 003B:xxxx int 30h stub; fetched once by main through the same code
 * with g_pmfetch=1) is called with AX=0 (get VMM version): "call far [entry]" on the 16-bit stack, the VMM returns by
 * popping CS:IP off that stack and iret-ing here; then straight on to the far jump into the KERNEL32-entry sequence
 * (z16back: mov ss,si ; mov esp,ecx ; fs entry ; ResetEvent prologue). */
extern unsigned char z16p_start[], z16p_flat[], z16p_ent[], z16p_tgt[], z16p_sel[], z16p_end[];
__asm__(".text\n.globl _z16p_start\n.globl _z16p_flat\n.globl _z16p_ent\n.globl _z16p_tgt\n.globl _z16p_sel\n.globl _z16p_end\n.code16\n_z16p_start:\n"
        "  pushl %ecx\n  pushl %esi\n  pushw %es\n  pushw %di\n"
        "  .byte 0x66, 0xBB\n_z16p_flat: .long 0\n"          /* mov ebx, flat address of the entry pointer */
        "  .byte 0x67, 0x66, 0x83, 0x3B, 0x00\n"            /* cmp dword [ebx], 0 */
        "  jne 1f\n"
        "  pushl %ebx\n  movw $0x1684, %ax\n  movw $0x0001, %bx\n  int $0x2f\n  popl %ebx\n"
        "  .byte 0x67, 0x89, 0x3B\n"                         /* mov [ebx], di */
        "  .byte 0x67, 0x8C, 0x43, 0x02\n"                   /* mov [ebx+2], es */
        "1: movw $0, %ax\n"
        "  .byte 0x2E, 0xFF, 0x1E\n_z16p_ent: .word 0\n"      /* call far cs:[entry ptr] (patched: offset of the ptr) */
        "  popw %di\n  popw %es\n  popl %esi\n  popl %ecx\n"
        "  .byte 0x66, 0xEA\n_z16p_tgt: .long 0x22222222\n_z16p_sel: .word 0x3333\n"
        "  .long 0\n"                                         /* the entry pointer itself (off16:sel16) */
        "_z16p_end:\n.code32\n");
DWORD g_pmentry;   /* 16:16 VMM API entry */
DWORD *g_pmptr;    /* where the template keeps it */


/* mode 25 (edit16) 16-bit template: GDI seg 33 around its int 30h VxD call, with the ring-0 round trip made by an
 * int3 whose Win32 exception handler (zedit_filter) skips it and ADDS 4 TO THE SAVED SP (a simulated retf of a far
 * call's return address, as the VMM does for int 30h callers), then the iret lands on GDI's PUSH-from-memory burst:
 *   push 4 bytes ("far return address") ; int3 -> handler: Eip = after, Esp.lo16 += 4 ;
 *   push [bp-32h] ; pushl [bp-20h] ; pushl [bp-4] ; push di ; pushl [bp-24h] ; push es:[si+5Ah] ; ... ; drop them ;
 *   jmp far 0167:z16back (KERNEL32 entry sequence + ResetEvent prologue checks). BP/SI point into the 16-bit stack. */
extern unsigned char z16e_start[], z16e_res[], z16e_tgt[], z16e_sel[], z16e_end[];
__asm__(".text\n.globl _z16e_start\n.globl _z16e_res\n.globl _z16e_tgt\n.globl _z16e_sel\n.globl _z16e_end\n.code16\n_z16e_start:\n"
        "  pushl %ecx\n  pushl %esi\n  pushw %bp\n  pushw %es\n"
        "  movw %sp, %bp\n  subw $0x40, %sp\n  movw %ss, %ax\n  movw %ax, %es\n  movw %sp, %si\n"
        "  pushw %cs\n  pushw $0x1234\n"                         /* the "far return address" the handler drops */
        "  ud2\n"
        "_z16e_res:\n"
        "  pushw -0x32(%bp)\n  pushl -0x20(%bp)\n  pushl -0x4(%bp)\n  pushw %di\n  pushl -0x24(%bp)\n"
        "  pushw %es:0x5a(%si)\n  pushw $0\n  pushw %es:0x1f(%si)\n  pushl %es:0x5d(%si)\n  pushw $0\n"
        "  addw $28, %sp\n"
        "  movw %bp, %sp\n  popw %es\n  popw %bp\n  popl %esi\n  popl %ecx\n"
        "  .byte 0x66, 0xEA\n_z16e_tgt: .long 0x22222222\n_z16e_sel: .word 0x3333\n"
        "_z16e_end:\n.code32\n");
static DWORD g_e16sel, g_e16res; static volatile LONG g_e16n;

/* mode 26 (realpath): exact replay of a captured real path (TCG pathtrace, KERNEL32 thunk exit -> ResetEvent fault
 * site, 109 instructions) with its data flow: the handle travels through a chain of PUSH-from-memory instructions over
 * two aliased stack segments:
 *   16-bit "USER":    push handle ; pushl 0xc(%bx) (DS16) ; lcall callee
 *   16-bit "KRNL386": push bp ; mov bp,sp ; push edi ; push esi ; push ds ; pushl 0x6(%bp) ; lcall stub
 *   16-bit stub:      mov cx,7Ch ; mov ax,16Fh ; mov es,ax ; movzx ecx,cx ; mov edx,es:[ecx+table32] ; ljmp 0167:entry
 *   32-bit entry:     KERNEL32 BFF71903..BFF719B6 (SS base from the LDT, mov ss/mov esp, SEH frame) ; call edx
 *   table entry:      push [ebx+16h] (the handle via flat DS) ; call reset
 *   reset:            push esi ; push edi ; xor edi,edi ; call helper ; push edi ; push 80000002h ; push [esp+14h] ; check
 *   exit:             KERNEL32 BFF719B8..BFF719FB (lss, popf, pop ds, add cx,sp, lretw) back into "KRNL386", which
 *                     returns (retf 4) to "USER", which far-jumps back to 32-bit.
 * The 16-bit stack alias uses KERNEL32's base rule (ESP & ~FFFh) - 8000h, so its base has non-zero low 16 bits. */
extern unsigned char z16r_start[], z16r_call1[], z16r_callee[], z16r_call2[], z16r_stub[], z16r_tab[], z16r_back[], z16r_bsel[], z16r_ent[], z16r_esel[], z16r_end[];
__asm__(".text\n.globl _z16r_start\n.globl _z16r_call1\n.globl _z16r_callee\n.globl _z16r_call2\n.globl _z16r_stub\n"
        ".globl _z16r_tab\n.globl _z16r_back\n.globl _z16r_bsel\n.globl _z16r_ent\n.globl _z16r_esel\n.globl _z16r_end\n.code16\n"
        "_z16r_start:\n"
        "  pushw %ss\n  popw %ds\n"                           /* DS16 = the 16-bit stack alias (USER's DGROUP stand-in) */
        "  pushl $0x453A4D04\n  movw %sp, %bx\n  subw $0x0c, %bx\n"
        "  pushl 0xc(%bx)\n"                                 /* USER 3:2640 */
        "_z16r_call1:\n  lcall $0, $0\n"                      /* patched: sel, callee */
        "  addw $4, %sp\n"                                    /* drop the handle copy pushed at start */
        "  .byte 0x66, 0xEA\n_z16r_back: .long 0\n_z16r_bsel: .word 0\n"
        "_z16r_callee:\n"
        "  pushw %bp\n  movw %sp, %bp\n  pushl %edi\n  pushl %esi\n  pushw %ds\n  pushl 0x6(%bp)\n"   /* KRNL386 0147:7492 */
        "_z16r_call2:\n  lcall $0, $0\n"                      /* patched: sel, stub */
        "  popw %ds\n  popl %esi\n  popl %edi\n  popw %bp\n  lret $4\n"
        "_z16r_stub:\n"
        "  movw $0x7c, %cx\n  movw $0x16f, %ax\n  movw %ax, %es\n  movzwl %cx, %ecx\n"
        "  .byte 0x67, 0x66, 0x26, 0x8B, 0x91\n_z16r_tab: .long 0\n"     /* mov edx, es:[ecx + table32] */
        "  .byte 0x66, 0xEA\n_z16r_ent: .long 0\n_z16r_esel: .word 0\n"
        "_z16r_end:\n.code32\n");
DWORD g_rtab[1];   /* the "thunk table" slot: the 32-bit table-entry routine */
void zr_tabent(void); void zr_entry(void);
__asm__(".text\n.globl _zr_reset\n_zr_reset:\n"
        "  pushl %esi\n  pushl %edi\n  xorl %edi, %edi\n  pushl %ecx\n  call _zhelper\n  popl %ecx\n"
        "  pushl %edi\n  pushl $0x80000002\n  pushl 0x14(%esp)\n"   /* ff 74 24 14 */
        "  cmpl $0x453A4D04, (%esp)\n  je 1f\n  int3\n"
        "1: addl $12, %esp\n  popl %edi\n  popl %esi\n  ret $4\n"
        ".globl _zr_tabent\n_zr_tabent:\n"
        "  pushl 0x16(%ebx)\n  call _zr_reset\n  movb $4, %cl\n  ret\n"   /* BFF93FAB */
        ".globl _zr_entry\n_zr_entry:\n"                                    /* BFF71903 .. */
        "  pushl %ds\n  pushl %edi\n  pushl %esi\n  pushf\n"
        "  movl %es, %esi\n  movl %esi, %ds\n"
        "  movl %ss, %ebx\n  xorl %edi, %edi\n  movl %edi, %gs\n"
        "  pushl %edi\n"
        "  movw %ss, %di\n  shll $16, %edi\n  movw %sp, %di\n"
        "  xorl %ecx, %ecx\n  movl %ss, %ecx\n  andb $0xf8, %cl\n  addl _g_zkldt, %ecx\n"
        "  movb 7(%ecx), %bl\n  movl 1(%ecx), %ecx\n  shrdl $8, %ebx, %ecx\n"
        "  movzwl %di, %ebx\n  addl %ebx, %ecx\n  leal 2(%ecx), %ebx\n  andb $0xfc, %cl\n"
        "  movl %esi, %ss\n  movl %ecx, %esp\n"
        "  movzwl _g_zkdummyw, %ecx\n  pushl %edi\n  pushl %ecx\n  rorl $16, %edi\n  xchgw %di, _g_zkdummyw\n  pushl %edi\n"
        "  pushl $_zseh\n  pushl %fs:0\n  movl %esp, %fs:0\n  pushl %ebp\n  leal -4(%esp), %ebp\n"
        "  call *%edx\n"
        "  popl %ebp\n  movzbl %cl, %ecx\n  popl %fs:0\n  leal 4(%esp), %esp\n  popl %edi\n  movw %di, _g_zkdummyw\n  popl %ebx\n"
        "  .byte 0x66, 0x0F, 0xB2, 0x24, 0x24\n"
        "  movw %bx, _g_zkdummyw\n  popl %ebx\n"
        "  popf\n  popl %esi\n  popl %edi\n  popl %ds\n  popl %ebx\n"
        "  addw %cx, %sp\n  pushl %ebx\n  .byte 0x66, 0xCB\n");
DWORD g_zrflat, g_zrlret;
void zr_run(DWORD alias, DWORD sp16);
__asm__(".text\n.globl _zr_run\n_zr_run:\n"
        "  pushl %ebp\n  pushl %ebx\n  pushl %esi\n  pushl %edi\n  pushl %ds\n  pushl %es\n"
        "  movl %esp, %fs:0x14\n"                          /* per-thread (TIB pvArbitrary): no shared global */
        "  movl 28(%esp), %eax\n  movl 32(%esp), %edx\n  shll $16, %eax\n  movw %dx, %ax\n  pushl %eax\n"
        "  .byte 0x66, 0x0F, 0xB2, 0x24, 0x24\n"           /* onto the 16-bit alias: SS = alias, SP = sp16 */
        "  pushl _g_zrlret\n  .byte 0x66, 0xCB\n"          /* lretw into the 16-bit "USER" code */
        ".globl _zr_back\n_zr_back:\n"
        "  movl %es, %eax\n  movl %eax, %ds\n  movl %eax, %ss\n  movl %fs:0x14, %esp\n"   /* DS is still the 16-bit alias */
        "  popl %es\n  popl %ds\n  popl %edi\n  popl %esi\n  popl %ebx\n  popl %ebp\n  ret\n");


/* mode 27 (cbburst): the KERNEL32 16->32 callback dispatcher (BFF722D2..BFF72317) fed by real 16-bit code: the 16-bit
 * side pushes ten dwords on its 16-bit stack (alias base with non-zero low 16 bits, KERNEL32's rule) and far-jumps into
 * 32-bit code that switches to the flat SS (ESP rebuilt from the LDT base + SP), calls the dispatcher copy: push ebp ;
 * mov ebp,esp ; push edi ; push eax ; push imm ; push fs:[0] ; mov fs:[0],esp ; ten "push [ebp+30h..0Ch]" (each loading
 * a value the 16-bit code stored through the OTHER segment alias) ; call a stdcall callback ending in "ret 8" ; then
 * checks ESP == EBP-30h and the saved fs:[0] slot [ebp-10h], restores fs:[0] and returns; back to 16-bit; loop. */
extern unsigned char z16q_start[], z16q_tgt[], z16q_sel[], z16q_end[];
__asm__(".text\n.globl _z16q_start\n.globl _z16q_tgt\n.globl _z16q_sel\n.globl _z16q_end\n.code16\n_z16q_start:\n"
        "  pushl $0x0A0A0A0A\n  pushl $0x09090909\n  pushl $0x08080808\n  pushl $0x07070707\n  pushl $0x06060606\n"
        "  pushl $0x05050505\n  pushl $0x04040404\n  pushl $0x03030303\n  pushl $0x02020202\n  pushl $0x01010101\n"
        "  .byte 0x66, 0xEA\n_z16q_tgt: .long 0\n_z16q_sel: .word 0\n"
        "_z16q_end:\n.code32\n");
DWORD g_zqlret;
void zq_run(DWORD alias, DWORD sp16);
__asm__(".text\n"
        "_zq_cb:\n  pushl %ebp\n  movl %esp, %ebp\n  movl 8(%ebp), %eax\n  addl 12(%ebp), %eax\n  popl %ebp\n  ret $8\n"
        "_zq_disp:\n"
        "  pushl %ebp\n  movl %esp, %ebp\n  pushl %edi\n  pushl %eax\n  pushl $0xbff7186d\n  pushl %fs:0\n  movl %esp, %fs:0\n"
        "  pushl 0x30(%ebp)\n  pushl 0x2c(%ebp)\n  pushl 0x28(%ebp)\n  pushl 0x24(%ebp)\n  pushl 0x20(%ebp)\n"
        "  pushl 0x1c(%ebp)\n  pushl 0x18(%ebp)\n  pushl 0x14(%ebp)\n  pushl 0x10(%ebp)\n  pushl 0x0c(%ebp)\n"
        "  call _zq_cb\n"
        "  leal -0x30(%ebp), %edx\n  cmpl %esp, %edx\n  je 1f\n  int3\n"
        "1: movl -0x10(%ebp), %ecx\n  cmpl %fs:0, %esp\n"
        "  movl %ecx, %fs:0\n"
        "  cmpl $0x03030303, %eax\n  je 2f\n  int3\n"            /* callback args = the first two 16-bit dwords */
        "2: movl %ebp, %esp\n  popl %ebp\n  ret\n"
        ".globl _zq_run\n_zq_run:\n"
        "  pushl %ebp\n  pushl %ebx\n  pushl %esi\n  pushl %edi\n  pushl %ds\n  pushl %es\n"
        "  movl %esp, %fs:0x14\n"
        "  movl 28(%esp), %eax\n  movl 32(%esp), %edx\n  shll $16, %eax\n  movw %dx, %ax\n  pushl %eax\n"
        "  .byte 0x66, 0x0F, 0xB2, 0x24, 0x24\n"              /* 16-bit alias SS:SP */
        "  pushl _g_zqlret\n  .byte 0x66, 0xCB\n"             /* lretw into the 16-bit pushes */
        ".globl _zq_back\n_zq_back:\n"                        /* 32-bit, SS still the 16-bit alias */
        "  xorl %ecx, %ecx\n  movl %ss, %ecx\n  andb $0xf8, %cl\n  addl _g_zkldt, %ecx\n"
        "  movb 7(%ecx), %bl\n  movl 1(%ecx), %ecx\n  shrdl $8, %ebx, %ecx\n  movzwl %sp, %ebx\n  addl %ebx, %ecx\n"
        "  movl %es, %eax\n  movl %eax, %ss\n  movl %ecx, %esp\n"   /* flat SS, ESP = base + SP: same memory */
        "  subl $4, %esp\n"                                    /* stand-in for the callback thunk's frame: [ebp+8] = 1st dword */
        "  call _zq_disp\n"
        "  movl %fs:0x14, %esp\n"
        "  popl %es\n  popl %ds\n  popl %edi\n  popl %esi\n  popl %ebx\n  popl %ebp\n  ret\n");


/* mode 28 (ftxchg): KERNEL32 FT_Prolog's entry "xchg %ebp,(%esp)" (implicitly LOCKed read-modify-write of the stack
 * top) with its push sequence, 64x per round with checks, interleaved with the exact real-path 16<->32 round trip
 * (zr_run) so that 16-bit transitions follow the locked stack accesses. */
void zftx(void);
__asm__(".text\n.globl _zftx\n_zftx:\n"
        "  pushl %ebp\n  pushl %ebx\n  pushl %esi\n  pushl %edi\n  movl %esp, %edi\n  movl $64, %edx\n"
        "  movl $0x1234ABCD, %ebp\n"
        "1: pushl $0x0F7F7F7F\n"
        "  xchgl %ebp, (%esp)\n"                                    /* FT_Prolog BFF7268D */
        "  pushl %ebx\n  pushl %esi\n  pushl %edi\n  pushl %ecx\n  movl %ebp, %esi\n  leal 0x10(%esp), %ebp\n"
        "  pushl $0\n  subl $0x2c, %esp\n  movl %eax, -0x30(%ebp)\n  movl %edx, -0x34(%ebp)\n"
        "  cmpl $0x0F7F7F7F, %esi\n  je 2f\n  int3\n"
        "2: movl %ebp, %esp\n  subl $0x10, %esp\n  popl %ecx\n  popl %edi\n  popl %esi\n  popl %ebx\n"
        "  xchgl %ebp, (%esp)\n  popl %eax\n"
        "  cmpl $0x1234ABCD, %ebp\n  jne 9f\n  cmpl %esp, %edi\n  jne 9f\n"
        "  decl %edx\n  jnz 1b\n"
        "  popl %edi\n  popl %esi\n  popl %ebx\n  popl %ebp\n  ret\n"
        "9: int3\n  jmp 9b\n");


/* mode 29 (ftentry): the exact flat-thunk entry of Windows 98 (USER32/GDI32 stubs written by ThunkConnect32):
 *   caller: call stub ; stub: push FT_Prolog ; ret (a RET used as a jump - always mispredicted)
 *   FT_Prolog: xchg %ebp,(%esp) (LOCKed RMW of the caller's return-address slot, right after that ret) ; push ebx ;
 *   push esi ; push edi ; push ecx ; mov esi,ebp ; lea ebp,[esp+10h] ; push 0 ; sub esp,2Ch ; ... ; jmp esi
 * Our FT_Prolog copy jumps back (jmp *%esi) to the stub's continuation, which undoes it and checks EBP, the return
 * slot and ESP. 64x per round, then the realpath 16<->32 round trip. */
void zfte(void);
__asm__(".text\n"
        "_zfte_ftpro:\n"
        "  xchgl %ebp, (%esp)\n  pushl %ebx\n  pushl %esi\n  pushl %edi\n  pushl %ecx\n  movl %ebp, %esi\n  leal 0x10(%esp), %ebp\n"
        "  pushl $0\n  subl $0x2c, %esp\n  movl %eax, -0x30(%ebp)\n  movl %edx, -0x34(%ebp)\n  cld\n  jmp *%esi\n"
        "_zfte_stub:\n"
        "  pushl $3f\n"                                   /* what FT_Prolog's jmp *esi goes to: [esp] after the xchg */
        "  xchgl %ebp, (%esp)\n  xchgl %ebp, (%esp)\n"   /* (keep the slot = continuation; EBP unchanged) */
        "  pushl $_zfte_ftpro\n  ret\n"                   /* push imm ; ret  -> FT_Prolog copy */
        "3: movl %ebp, %esp\n  subl $0x10, %esp\n  popl %ecx\n  popl %edi\n  popl %esi\n  popl %ebx\n"
        "  xchgl %ebp, (%esp)\n  popl %eax\n"            /* eax = continuation (3:), ebp = caller's ebp again */
        "  ret\n"                                         /* back to the caller of the stub */
        ".globl _zfte\n_zfte:\n"
        "  pushl %ebp\n  pushl %ebx\n  pushl %esi\n  pushl %edi\n  movl %esp, %edi\n  movl $64, %ebx\n  movl $0x1234ABCD, %ebp\n"
        "1: call _zfte_stub\n"
        "  cmpl $0x1234ABCD, %ebp\n  jne 9f\n  cmpl %esp, %edi\n  jne 9f\n"
        "  decl %ebx\n  jnz 1b\n"
        "  popl %edi\n  popl %esi\n  popl %ebx\n  popl %ebp\n  ret\n"
        "9: int3\n  jmp 9b\n");


/* mode 30 (w16lock): contend for the real Win16Mutex through KERNEL32's own _EnterSysLevel/_LeaveSysLevel (ordinals 97/98,
 * lock from GetpWin16Lock = ordinal 93; resolved from KERNEL32's export table because 9x GetProcAddress refuses KERNEL32
 * ordinals). Contended entries block in VWIN32 through VxDCall(2A001Dh) -> int 30h, the exact last event the LBR showed
 * before the corruptions. Each round: enter, a few stack operations, leave, then the realpath 16<->32 round trip. */
static void *k32ord(int ord)
{
    BYTE *b = (BYTE *)GetModuleHandleA("KERNEL32.DLL"); IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(b + nt->OptionalHeader.DataDirectory[0].VirtualAddress);
    DWORD i = (DWORD)ord - ed->Base;
    return i < ed->NumberOfFunctions ? b + ((DWORD *)(b + ed->AddressOfFunctions))[i] : NULL;
}
typedef void (WINAPI *SYSLVL)(void *); typedef void (WINAPI *GETW16)(void **);
static SYSLVL g_enter, g_leave; static void *g_w16;


/* mode 31 (qt32): the 32-bit skeleton of the GetDC victim path, captured by pathtrace (USER32 1-argument stub
 * BFC024A3 -> dispatch BFC0D400 -> QT_Thunk BFF727D9..BFF728B7):
 *   stub: push ebp ; mov ebp,esp ; push ecx ; sub esp,3Ch ; pushw [ebp+8] ; call [ptr] ; movzx eax,ax ; leave ; ret 4
 *   dispatch: xor ecx,ecx ; mov cl,[ebp-4] ; mov edx,[table+ecx*4] ; mov eax,qt ; jmp eax
 *   QT_Thunk: pop [ebp-24h] (its own return address) ; push [glue] ; push edx ; mov [ebp-4/-8/-0Ch],ebx/esi/edi ;
 *             (16-bit side pops the two pointers and the 2-byte argument: 10 bytes) ;
 *             mov ebx/esi/edi,[ebp-4/-8/-0Ch] ; jmp [ebp-24h]   - no RET for the CALL that entered it
 *   caller: push [esi+38h] (COMCTL32 BFE92752) and ESP checks. */
DWORD g_qtglue = 0x12345678, g_qttab[64], g_qtobj[32];
void zqt32(void);
__asm__(".text\n"
        "_zqt_disp:\n  xorl %ecx, %ecx\n  movb -4(%ebp), %cl\n  movl _g_qttab(,%ecx,4), %edx\n  movl $_zqt_qt, %eax\n  jmp *%eax\n"
        "_zqt_qt:\n"
        "  popl -0x24(%ebp)\n  pushl _g_qtglue\n  pushl %edx\n  movl %ebx, -4(%ebp)\n  movl %esi, -8(%ebp)\n  movl %edi, -0xc(%ebp)\n"
        "  leal 10(%esp), %esp\n"                              /* what the 16-bit side pops: F, G, the 2-byte argument */
        "  movl $0x1234, %eax\n"
        "  movl -4(%ebp), %ebx\n  movl -8(%ebp), %esi\n  movl -0xc(%ebp), %edi\n  jmp *-0x24(%ebp)\n"
        "_zqt_ptr: .long _zqt_disp\n"
        "_zqt_stub:\n"
        "  movb $0x36, %cl\n"
        "  pushl %ebp\n  movl %esp, %ebp\n  pushl %ecx\n  subl $0x3c, %esp\n  pushw 8(%ebp)\n  call *_zqt_ptr\n"
        "  movzwl %ax, %eax\n  leave\n  ret $4\n"
        ".globl _zqt32\n_zqt32:\n"
        "  pushl %ebp\n  pushl %ebx\n  pushl %esi\n  pushl %edi\n  movl $_g_qtobj, %esi\n  movl $0x13572468, 0x38(%esi)\n"
        "  movl %esp, %ebx\n  movl $64, %edi\n"
        "1: pushl $0\n  call _zqt_stub\n"
        "  pushl 0x38(%esi)\n  cmpl $0x13572468, (%esp)\n  jne 9f\n  addl $4, %esp\n"
        "  cmpl %esp, %ebx\n  jne 9f\n  decl %edi\n  jnz 1b\n"
        "  popl %edi\n  popl %esi\n  popl %ebx\n  popl %ebp\n  ret\n"
        "9: int3\n  jmp 9b\n");

static LONG WINAPI crashed(EXCEPTION_POINTERS *e);
static LONG WINAPI zedit_filter(EXCEPTION_POINTERS *e)
{
    CONTEXT *c = e->ContextRecord;
    if ((e->ExceptionRecord->ExceptionCode == EXCEPTION_BREAKPOINT || e->ExceptionRecord->ExceptionCode == EXCEPTION_ILLEGAL_INSTRUCTION)
        && (c->SegCs & 0xFFFF) == g_e16sel) {
        c->Eip = g_e16res;                                                   /* past the int3 */
        c->Esp = (c->Esp & 0xFFFF0000u) | ((c->Esp + 4) & 0xFFFF);           /* simulated retf: drop 4 bytes */
        InterlockedIncrement(&g_e16n);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return crashed(e);
}
DWORD g_far16[2];                            /* offset 0, 16-bit code selector (for ljmp *g_far16) */
extern unsigned char z16back[], zlback[], zwback[], zk_back[], zr_back[], zq_back[];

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
        "  cmpl $11, 16(%ebp)\n  je 8f\n  cmpl $12, 16(%ebp)\n  je 8f\n  cmpl $21, 16(%ebp)\n  je 8f\n  cmpl $25, 16(%ebp)\n  je 8f\n"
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
        "  pushl $-1\n  pushl 32(%esp)\n  call *_g_pWait\n"   /* self: entry+12, +16 saved regs, +4 for the -1 */          /* WaitForSingleObject(self, INFINITE) */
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
static HANDLE g_wev[8]; static HANDLE g_xev[2]; static int g_xrole, g_xpure; static volatile LONG g_wslot;


/* mode 15 (wakefull): the whole receiving path in one round: wake from WaitForSingleObject (int 30h sleep), 66 lss onto
 * the 16-bit alias, lretw into real 16-bit code (QT_Thunk's 32->16 transfer), the code16 push/pop loop, "66 EA" far
 * jump back to 32-bit code that does KERNEL32 BFF71903's pushes on the 16-bit SS, mov ss/mov esp, the ResetEvent
 * prologue with checks; then signal the partner. */
void zwfull(DWORD alias, DWORD flatss, HANDLE self, HANDLE other);
__asm__(".text\n.globl _zwfull\n_zwfull:\n"
        "  pushl %ebp\n  pushl %ebx\n  pushl %esi\n  pushl %edi\n"
        "  pushl $-1\n  pushl 32(%esp)\n  call *_g_pWait\n"   /* self: entry+12, +16 saved regs, +4 for the -1 */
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


/* mode 16 (rsb): poisoned return prediction. "call 3f" leaves a return-stack-buffer entry pointing at a gadget that is
 * never executed architecturally (mov ss to the 16-bit alias, pushes, 66 lss (%esp),%sp, mov ss back), the
 * architectural return address is dropped, and the next "ret" (real target 4f) is predicted into the gadget: the
 * CPU runs the stack-size switch and pushes only on the wrong path. Then the ResetEvent prologue with checks (with the
 * expand-down SS a wrong internal ESP faults there). Models a woken thread whose first rets are predicted from the
 * previous thread's KERNEL32 thunk returns. alias = mix alias (same memory). */
void zrsb(DWORD alias, DWORD flatss);
__asm__(".text\n.globl _zrsb\n_zrsb:\n"
        "  pushl %ebp\n  pushl %ebx\n  pushl %esi\n  pushl %edi\n"
        "  movl 20(%esp), %eax\n  movl 24(%esp), %esi\n  movl %esp, %ecx\n  movl $64, %ebp\n"
        "1: call 3f\n"
        "2: movw %ax, %ss\n  pushl %ecx\n  pushl %ecx\n  .byte 0x66, 0x0F, 0xB2, 0x24, 0x24\n  pushl %ecx\n  pushl %ecx\n"
        "  movw %si, %ss\n  int3\n  int3\n"
        "3: addl $4, %esp\n"
        "  pushl $0x453A4D04\n  pushl $4f\n  ret\n"
        "4: call _zpat\n  addl $4, %esp\n"
        "  cmpl %esp, %ecx\n  je 5f\n  int3\n"
        "5: decl %ebp\n  jnz 1b\n"
        "  popl %edi\n  popl %esi\n  popl %ebx\n  popl %ebp\n  ret\n");


/* mode 17 (rebase): like Windows 98's shared 16-bit stack selector 00BF, whose LDT descriptor base is rewritten for the
 * context that uses it. Thread pairs share ONE 16-bit alias selector (g_shsel); each round a thread wakes from its
 * event, writes ITS OWN base (ESP & FFFF0000) into the shared descriptor, then runs zwake's steps (66 lss onto the
 * shared selector, thunk-entry pushes on the 16-bit SS, mov ss/mov esp, ResetEvent prologue, checks) and signals the
 * partner, which rewrites the base for itself before its own use. */
DWORD g_shsel; volatile BYTE *g_shdesc;
static void setbase(DWORD base)
{
    g_shdesc[2] = (BYTE)base; g_shdesc[3] = (BYTE)(base >> 8); g_shdesc[4] = (BYTE)(base >> 16); g_shdesc[7] = (BYTE)(base >> 24);
}


/* mode 18 (k32full): faithful replica of a whole 16-bit -> KERNEL32 -> 16-bit thunk round trip, every instruction kind
 * of BFF718C7..BFF71986 (dispatcher: push ecx/edi/es, ES load from memory, pushf, cld, repnz scasd, popf, table read,
 * pop es/edi/ecx), BFF71903..BFF719B6 (push ds/edi/esi, pushf, mov ds, mov gs, SS base from its LDT descriptor, mov
 * ss/mov esp, SEH frame via push fs:[0]), the ResetEvent prologue (zpat), and the exit BFF719B8..BFF719FB (pop fs:[0],
 * 66 lss (%esp),%sp, popf, pop esi/edi, pop ds, pop ebx, add cx,sp, push ebx, lretw). The 16-bit side is a real 16-bit
 * code segment on the 16-bit alias stack: push 2 args ; call far stub ; the stub loads EDX/ES/ECX and jmp far 0167:
 * zk_disp. KERNEL32's TIB word writes (fs:0Eh, fs:1Eh) go to dummy variables instead. One thread per process. */
struct zktab { BYTE pad[0x12]; WORD esel; DWORD ebxoff; DWORD count; } __attribute__((packed));
struct zktab g_zk; DWORD g_zkdata[128]; DWORD g_zkkeys[64]; DWORD g_zkkey, g_zkflat, g_zkldt, g_zkdummy; WORD g_zkdummyw;
extern unsigned char z16k_start[], z16k_disp[], z16k_dsel[], z16k_back[], z16k_bsel[], z16k_stub[], z16k_edx[], z16k_end[];
__asm__(".text\n.globl _z16k_start\n.globl _z16k_disp\n.globl _z16k_dsel\n.globl _z16k_back\n.globl _z16k_bsel\n"
        ".globl _z16k_stub\n.globl _z16k_edx\n.globl _z16k_end\n.code16\n_z16k_start:\n"
        "  movw $16, %bp\n"
        "1: pushw $0x1111\n  pushw $0x2222\n"
        "  lcall $0, $0\n"                              /* patched: 9A <stub off16> <own sel> */
        "  decw %bp\n  jnz 1b\n"
        "  .byte 0x66, 0xEA\n_z16k_back: .long 0\n_z16k_bsel: .word 0\n"
        "_z16k_stub:\n"
        "  .byte 0x66, 0xBA\n_z16k_edx: .long 0\n"        /* mov edx, offset g_zk (flat) */
        "  movw $4, %cx\n"                               /* argument bytes, comes back in CL */
        "  .byte 0x66, 0xEA\n_z16k_disp: .long 0\n_z16k_dsel: .word 0\n"
        "_z16k_end:\n.code32\n");
void zk_disp(void);
__asm__(".text\n.globl _zk_disp\n_zk_disp:\n"
        /* BFF718C7.. dispatcher (ES = flat data, EDX = &g_zk) */
        "  movl %es:0x14(%edx), %ebx\n  pushl %ecx\n  pushl %edi\n  pushl %es\n"
        "  movl _g_zkkey, %eax\n"
        "  movl %es:0x18(%edx), %ecx\n  .byte 0x66\n  movw %es:0x12(%edx), %es\n"
        "  xorl %edi, %edi\n  pushf\n  cld\n  orl %ecx, %ecx\n  je 9f\n  repnz scasl\n  jne 9f\n  popf\n"
        "  movl %es:-4(%edi,%ebx,4), %eax\n"
        "  popl %es\n  popl %edi\n  popl %ecx\n"
        /* BFF71903.. entry */
        "  pushl %ds\n  pushl %edi\n  pushl %esi\n  pushf\n"
        "  movl %es, %esi\n  movl %esi, %ds\n"
        "  movl %ss, %ebx\n  xorl %edi, %edi\n  movl %edi, %gs\n  andl $0xfffffff8, %ebx\n  shrl $1, %ebx\n"
        "  pushl %edi\n"
        "  movw %ss, %di\n  shll $16, %edi\n  movw %sp, %di\n"
        "  xorl %ecx, %ecx\n  movl %ss, %ecx\n  andb $0xf8, %cl\n  addl _g_zkldt, %ecx\n"
        "  movb 7(%ecx), %bl\n  movl 1(%ecx), %ecx\n  shrdl $8, %ebx, %ecx\n"
        "  movzwl %di, %ebx\n  addl %ebx, %ecx\n  leal 2(%ecx), %ebx\n  andb $0xfc, %cl\n"
        "  movl %esi, %ss\n  movl %ecx, %esp\n"            /* BFF71984/86 */
        "  movzwl _g_zkdummyw, %ecx\n  pushl %edi\n  pushl %ecx\n  rorl $16, %edi\n  xchgw %di, _g_zkdummyw\n  pushl %edi\n"
        "  pushl $_zseh\n  pushl %fs:0\n  movl %esp, %fs:0\n  pushl %ebp\n  leal -4(%esp), %ebp\n"
        "  pushl $0x453A4D04\n  call _zpat\n  addl $4, %esp\n  movb $4, %cl\n"
        /* BFF719B8.. exit */
        "  popl %ebp\n  movzbl %cl, %ecx\n  popl %fs:0\n  leal 4(%esp), %esp\n  popl %edi\n  movw %di, _g_zkdummyw\n  popl %ebx\n"
        "  .byte 0x66, 0x0F, 0xB2, 0x24, 0x24\n"           /* lss (%esp),%sp */
        "  movw %bx, _g_zkdummyw\n  popl %ebx\n"
        "  popf\n  popl %esi\n  popl %edi\n  popl %ds\n  popl %ebx\n"
        "  addw %cx, %sp\n  pushl %ebx\n  .byte 0x66, 0xCB\n"   /* add cx,sp ; push ebx ; lretw */
        "9: int3\n");
void zk_run(DWORD alias);          /* flat -> 16-bit alias SS -> 16-bit caller loop -> back */
__asm__(".text\n.globl _zk_run\n_zk_run:\n"
        "  pushl %ebp\n  pushl %ebx\n  pushl %esi\n  pushl %edi\n  pushl %ds\n  pushl %es\n"
        "  movl 28(%esp), %eax\n  movl %esp, _g_zkflat\n"
        "  movl %esp, %edx\n  andl $0xFFFF, %edx\n  shll $16, %eax\n  orl %eax, %edx\n  pushl %edx\n"
        "  .byte 0x66, 0x0F, 0xB2, 0x24, 0x24\n"           /* onto the 16-bit alias */
        "  pushl _g_lretptr\n  .byte 0x66, 0xCB\n"         /* lretw into the 16-bit caller */
        ".globl _zk_back\n_zk_back:\n"
        "  movl %ds, %eax\n  movl %eax, %ss\n  movl _g_zkflat, %esp\n"
        "  cmpl %esp, _g_zkflat\n  je 2f\n  int3\n"
        "2: popl %es\n  popl %ds\n  popl %edi\n  popl %esi\n  popl %ebx\n  popl %ebp\n  ret\n");


/* mode 22 (retn): "ret imm16" under misprediction. Variant A (mispredicted): "call 3f" leaves an RSB entry for a
 * never-executed gadget (pushes, pops, ret 8), the architectural return address is dropped, two arguments and the real
 * target are pushed and "ret $8" is predicted into the gadget. Variant B (well predicted): a normal call to a stdcall
 * routine ending in ret $8. After each: ESP must be back where it was and [esp+disp] reads must see the markers. */
void zretn(void);
__asm__(".text\n.globl _zretn\n_zretn:\n"
        "  pushl %ebp\n  pushl %ebx\n  pushl %esi\n  pushl %edi\n  movl %esp, %esi\n  movl $64, %ebp\n"
        "  pushl $0x0BADF00D\n  pushl $0x5EEDBEEF\n  movl %esp, %edi\n"
        "1: call 3f\n"
        "2: pushl %eax\n  pushl %eax\n  popl %ecx\n  popl %ecx\n  ret $8\n  int3\n"
        "3: addl $4, %esp\n"
        "  pushl $0x11111111\n  pushl $0x22222222\n  pushl $4f\n  ret $8\n"     /* mispredicted ret imm16 */
        "4: cmpl %esp, %edi\n  jne 9f\n"
        "  pushl 4(%esp)\n  cmpl $0x0BADF00D, (%esp)\n  jne 9f\n  addl $4, %esp\n"
        "  pushl $0x33333333\n  pushl $0x44444444\n  call 6f\n"                  /* well-predicted stdcall ret 8 */
        "  cmpl %esp, %edi\n  jne 9f\n"
        "  pushl (%esp)\n  cmpl $0x5EEDBEEF, (%esp)\n  jne 9f\n  addl $4, %esp\n"
        "  decl %ebp\n  jnz 1b\n"
        "  movl %esi, %esp\n  popl %edi\n  popl %esi\n  popl %ebx\n  popl %ebp\n  ret\n"
        "6: pushl %ebx\n  movl 8(%esp), %eax\n  popl %ebx\n  ret $8\n"
        "9: movl %esp, %ebx\n  int3\n  jmp 9b\n");


/* mode 23 (leaveret): USER32's stub epilogue "movzx eax,ax ; leave ; ret 8" with the ret MISPREDICTED (poisoned
 * return-stack entry), i.e. an explicit ESP write (leave = mov esp,ebp ; pop ebp) straight before a mispredicted ret
 * imm16; checks that the 8 argument bytes were dropped. Rounds alternate three epilogues: leave / mov esp,ebp + pop ebp
 * / mov esp,ebp + pop ebp after a pushw-misaligned stack. */
void zleave(void);
__asm__(".text\n.globl _zleave\n_zleave:\n"
        "  pushl %ebp\n  pushl %ebx\n  pushl %esi\n  pushl %edi\n  movl %esp, %esi\n  movl $64, %ebx\n"
        "  pushl $0x0BADF00D\n  movl %esp, %edi\n"
        "1: call 3f\n"
        "2: pushl %eax\n  popl %eax\n  ret $8\n  int3\n"            /* gadget the poisoned RSB entry points at */
        "3: addl $4, %esp\n"                                         /* RSB still holds 2: */
        "  pushl $0x11111111\n  pushl $0x22222222\n  pushl $4f\n"    /* args + real return target */
        "  pushl %ebp\n  movl %esp, %ebp\n  pushl %ecx\n  subl $0x3c, %esp\n"   /* stub prologue */
        "  testl $1, %ebx\n  jz 5f\n  pushw $0x5555\n"               /* odd rounds: 2-byte misaligned like pushw [ebp+8] */
        "5: movl $0x1234, %eax\n  movzwl %ax, %eax\n"
        "  testl $2, %ebx\n  jnz 6f\n"
        "  leave\n  ret $8\n"                                        /* -> 4: mispredicted (RSB says 2:) */
        "6: movl %ebp, %esp\n  popl %ebp\n  ret $8\n"
        "4: cmpl %esp, %edi\n  jne 9f\n"
        "  pushl (%esp)\n  cmpl $0x0BADF00D, (%esp)\n  jne 9f\n  addl $4, %esp\n"
        "  decl %ebx\n  jnz 1b\n"
        "  movl %esi, %esp\n  popl %edi\n  popl %esi\n  popl %ebx\n  popl %ebp\n  ret\n"
        "9: movl %esp, %ebx\n  int3\n  jmp 9b\n");


/* mode 24 (memfile): one shared "push [esp+14h]" site (zmfsite, ResetEvent's shape: push esi ; push edi ; call helper ;
 * push edi ; push imm ; push [esp+14h]) reached from randomly alternating contexts so a load-from-recent-store
 * (memory renaming) predictor at that PC sees conflicting history: (0) the argument slot written by a push just before
 * the call, (1) written by an explicit mov store with ESP adjusted by sub, (2) written long before (no recent store),
 * (3) as (0) but with the frame 2-byte misaligned by a pushw. Value and ESP are checked after each call. */
void zmfsite(void);
void zmf(void);
__asm__(".text\n.globl _zmfsite\n_zmfsite:\n"
        "  pushl %esi\n  pushl %edi\n  xorl %edi, %edi\n  pushl %ecx\n  call _zhelper\n  popl %ecx\n"
        "  pushl %edi\n  pushl $0x80000002\n  pushl 0x14(%esp)\n"
        "  popl %eax\n  addl $8, %esp\n  popl %edi\n  popl %esi\n  ret $4\n"
        ".globl _zmf\n_zmf:\n"
        "  pushl %ebp\n  pushl %ebx\n  pushl %esi\n  pushl %edi\n  movl %esp, %ebp\n  movl _g_rng, %edi\n  movl $64, %ebx\n"
        "  subl $0x100, %esp\n  movl $0x77777777, 0x80(%esp)\n"         /* a slot written long before (context 2) */
        "  movl %esp, %esi\n"
        "1: imull $1103515245, %edi\n  addl $12345, %edi\n  movl %edi, %eax\n  shrl $16, %eax\n  andl $3, %eax\n"
        "  movl %edi, %edx\n  orl $1, %edx\n"                            /* the value for contexts 0, 1, 3 */
        "  cmpl $1, %eax\n  je 11f\n  cmpl $2, %eax\n  je 12f\n  cmpl $3, %eax\n  je 13f\n"
        "  pushl %edx\n  call _zmfsite\n  jmp 20f\n"                           /* 0: push, call */
        "11: movl %edx, -4(%esp)\n  subl $4, %esp\n  call _zmfsite\n  jmp 20f\n"   /* 1: mov store + sub */
        "12: leal 0x80(%esp), %esp\n  call _zmfsite\n  movl $0x77777777, %edx\n  leal -0x84(%esp), %esp\n  jmp 20f\n" /* 2: long-ago slot */
        "13: pushw $0x9999\n  pushl %edx\n  call _zmfsite\n  addl $2, %esp\n  jmp 20f\n"  /* 3: misaligned frame */
        "20: cmpl %eax, %edx\n  jne 9f\n  cmpl %esp, %esi\n  jne 9f\n"
        "  decl %ebx\n  jnz 1b\n"
        "  movl %edi, _g_rng\n  movl %ebp, %esp\n  popl %edi\n  popl %esi\n  popl %ebx\n  popl %ebp\n  ret\n"
        "9: movl %esp, %ebx\n  int3\n  jmp 9b\n");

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
    if ((g_mode == 3 || g_mode == 4 || g_mode == 11 || g_mode == 12 || g_mode == 21 || g_mode == 25) && !g_far16[1]) { logf_("no 16-bit code selector\n"); return 0; }
    if (g_mode == 9 || g_mode == 10 || g_mode == 13 || g_mode == 14 || g_mode == 15 || g_mode == 16 || g_mode == 17 || g_mode == 18 || g_mode == 19 || g_mode == 20) {   /* the alias needs base = ESP & FFFF0000 with SP well above the pushes: move ESP if needed */
        DWORD lo = esp & 0xFFFF;
        if (lo < 0x2000) { volatile char *q = __builtin_alloca(lo + 0x1000); q[0] = 0; __asm__ volatile("movl %%esp, %0" : "=r"(esp)); }
        base = esp & 0xFFFF0000u;
        alias = g_MapLS((LPVOID)(ULONG_PTR)base) >> 16;
        if (!alias) { logf_("MapLS failed\n"); return 0; }
        logf_("mix: ESP %08lx alias %04lx base %08lx\n", esp, alias, base);
        if (g_mode == 17) { LONG me = InterlockedIncrement(&g_wslot) - 1, pair = me ^ 1;
            while (!g_stop) {
                WaitForSingleObject(g_wev[me], INFINITE);
                setbase(base);
                SetEvent(g_wev[me]);                            /* zwake waits on it first: pass straight through */
                zwake(g_shsel, flatss, g_wev[me], g_wev[pair]); InterlockedIncrement(&g_iter);
            }
            SetEvent(g_wev[pair]); return 0; }
        if (g_mode == 14 || g_mode == 15) { LONG me = InterlockedIncrement(&g_wslot) - 1, pair = me ^ 1;
            if (g_mode == 15) while (!g_stop) { zwfull(alias, flatss, g_wev[me], g_wev[pair]); InterlockedIncrement(&g_iter); }
            while (!g_stop) { zwake(alias, flatss, g_wev[me], g_wev[pair]); InterlockedIncrement(&g_iter); }
            SetEvent(g_wev[pair]); return 0; }
        if (g_mode == 20) { DWORD r = 7 + g_xrole;    /* cross-process ping-pong: own named event, then the round trip */
            while (!g_stop) {
                if (WaitForSingleObject(g_xev[g_xrole], 2000) != WAIT_OBJECT_0) continue;
                r = r * 1103515245u + 12345; g_zkkey = g_zkkeys[(r >> 16) % 64];
                if (!g_xpure) zk_run(alias);
                InterlockedIncrement(&g_iter);
                SetEvent(g_xev[g_xrole ^ 1]);
            }
            SetEvent(g_xev[g_xrole ^ 1]); return 0; }
        if (g_mode == 19) { LONG me = InterlockedIncrement(&g_wslot) - 1, pair = me ^ 1; DWORD r = 1 + me;
            while (!g_stop) {
                WaitForSingleObject(g_wev[me], INFINITE);
                r = r * 1103515245u + 12345; g_zkkey = g_zkkeys[(r >> 16) % 64];
                zk_run(alias); InterlockedIncrement(&g_iter);
                SetEvent(g_wev[pair]);
            }
            SetEvent(g_wev[pair]); return 0; }
        if (g_mode == 18) { DWORD r = 1;
            while (!g_stop) { r = r * 1103515245u + 12345; g_zkkey = g_zkkeys[(r >> 16) % 64]; zk_run(alias); InterlockedIncrement(&g_iter); }
            return 0; }
        if (g_mode == 16) { while (!g_stop) { zrsb(alias, flatss); InterlockedIncrement(&g_iter); } return 0; }
        if (g_mode == 13) { while (!g_stop) { zvxd(alias, flatss); InterlockedIncrement(&g_iter); } return 0; }
        if (g_mode == 10) { if (!g_lretptr) { logf_("no 16-bit code selector\n"); return 0; }
            while (!g_stop) { zlret(alias, flatss); InterlockedIncrement(&g_iter); } return 0; }
        while (!g_stop) { zmix(alias, flatss); InterlockedIncrement(&g_iter); }
        return 0;
    }
    if (g_mode == 24) { while (!g_stop) { zmf(); InterlockedIncrement(&g_iter); } return 0; }
    if (g_mode == 31) { while (!g_stop) { zqt32(); InterlockedIncrement(&g_iter); } return 0; }
    if (g_mode == 23) { while (!g_stop) { zleave(); InterlockedIncrement(&g_iter); } return 0; }
    if (g_mode == 27) {
        DWORD b = (esp & 0xFFFFF000u) - 0x8000, a = g_MapLS((LPVOID)(ULONG_PTR)b) >> 16, sp16;
        if (!a) { logf_("MapLS failed\n"); return 0; }
        sp16 = (esp - 0x400 - b) & ~3u;
        while (!g_stop) { zq_run(a, sp16); InterlockedIncrement(&g_iter); }
        return 0;
    }
    if (g_mode == 26 || g_mode == 28 || g_mode == 29 || g_mode == 30) {   /* KERNEL32's alias rule: base = (ESP & ~FFFh) - 8000h */
        DWORD b = (esp & 0xFFFFF000u) - 0x8000, a = g_MapLS((LPVOID)(ULONG_PTR)b) >> 16, sp16;
        if (!a) { logf_("MapLS failed\n"); return 0; }
        sp16 = (esp - 0x400 - b) & ~3u;
        logf_("realpath: ESP %08lx alias %04lx base %08lx SP %04lx\n", esp, a, b, sp16);
        while (!g_stop) {
            if (g_mode == 28) zftx();
            if (g_mode == 29) zfte();
            if (g_mode == 30) { g_enter(g_w16); zftx(); g_leave(g_w16); }
            zr_run(a, sp16); InterlockedIncrement(&g_iter);
        }
        return 0;
    }
    if (g_mode == 22) { while (!g_stop) { zretn(); InterlockedIncrement(&g_iter); } return 0; }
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
    g_mode = !strcmp(m, "noss") ? 1 : !strcmp(m, "nopushm") ? 2 : !strcmp(m, "code16") ? 3 : !strcmp(m, "fsentry") ? 4 : !strcmp(m, "fsonly") ? 5 : !strcmp(m, "k32hi") ? 6 : !strcmp(m, "k32lo") ? 7 : !strcmp(m, "k32neg") ? 8 : !strcmp(m, "mix") ? 9 : !strcmp(m, "lret") ? 10 : !strcmp(m, "cli16") ? 11 : !strcmp(m, "sti16") ? 12 : !strcmp(m, "vxd") ? 13 : !strcmp(m, "wake") ? 14 : !strcmp(m, "wakefull") ? 15 : !strcmp(m, "rsb") ? 16 : !strcmp(m, "rebase") ? 17 : !strcmp(m, "k32full") ? 18 : !strcmp(m, "wakek32") ? 19 : !strcmp(m, "xproc") ? 20 : !strcmp(m, "xprocb") ? 20 : !strcmp(m, "xpure") ? 20 : !strcmp(m, "xpureb") ? 20 : !strcmp(m, "pmapi") ? 21 : !strcmp(m, "retn") ? 22 : !strcmp(m, "leaveret") ? 23 : !strcmp(m, "memfile") ? 24 : !strcmp(m, "edit16") ? 25 : !strcmp(m, "realpath") ? 26 : !strcmp(m, "cbburst") ? 27 : !strcmp(m, "ftxchg") ? 28 : !strcmp(m, "ftentry") ? 29 : !strcmp(m, "w16lock") ? 30 : !strcmp(m, "qt32") ? 31 : 0;
    if (nt < 1) nt = 1;
    if (nt > 8) nt = 8;
    InitializeCriticalSection(&g_cs); SetUnhandledExceptionFilter(crashed);
    g_log = fopen("C:\\ZSTACK.LOG", "a");
    g_MapLS = (MAPLS)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), "MapLS");
    g_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_pResetEvent = (void *)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), "ResetEvent");
    if (g_mode == 30) {
        GETW16 gw = (GETW16)k32ord(93); g_enter = (SYSLVL)k32ord(97); g_leave = (SYSLVL)k32ord(98);
        if (gw) gw(&g_w16);
        logf_("w16lock: GetpWin16Lock %p -> %p, _EnterSysLevel %p, _LeaveSysLevel %p\n", (void *)gw, g_w16, (void *)g_enter, (void *)g_leave);
        if (!g_w16 || !g_enter || !g_leave) return 1;
    }
    g_pWait = (void *)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), "WaitForSingleObject");
    g_pSetEvent = (void *)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), "SetEvent");
    for (i = 0; i < 8; i++) g_wev[i] = CreateEventA(NULL, FALSE, (i & 1) == 0, NULL);   /* even slot starts */
    if ((g_mode == 14 || g_mode == 15 || g_mode == 17 || g_mode == 19) && (nt & 1)) nt++;
    if (g_mode == 20) {   /* two PROCESSES: "xproc" starts a copy of itself as "xprocb"; one thread each */
        char cmd[MAX_PATH + 64], self[MAX_PATH]; STARTUPINFOA si; PROCESS_INFORMATION pi;
        nt = 1; g_xrole = !strcmp(m, "xprocb") || !strcmp(m, "xpureb"); g_xpure = !strncmp(m, "xpure", 5);
        g_xev[0] = CreateEventA(NULL, FALSE, FALSE, "ZSTACK_XA"); g_xev[1] = CreateEventA(NULL, FALSE, FALSE, "ZSTACK_XB");
        if (!g_xrole) {
            GetModuleFileNameA(NULL, self, sizeof self); sprintf(cmd, "\"%s\" %d 1 %s", self, secs, g_xpure ? "xpureb" : "xprocb");
            memset(&si, 0, sizeof si); si.cb = sizeof si;
            if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) logf_("xproc: CreateProcess failed\n");
            Sleep(2000); SetEvent(g_xev[0]);                   /* role A starts the ping-pong */
        }
        logf_("xproc: role %c\n", g_xrole ? 'B' : 'A');
    }
    if (g_mode == 17) {   /* the shared selector: a MapLS alias whose LDT descriptor each thread rebases */
        struct { WORD limit; DWORD base; } __attribute__((packed)) gdtr; WORD ldtsel; BYTE *gd; DWORD ldtbase;
        static char dummy[16];
        g_shsel = g_MapLS(dummy) >> 16;
        __asm__ volatile("sgdt %0" : "=m"(gdtr)); __asm__ volatile("sldt %0" : "=r"(ldtsel));
        gd = (BYTE *)(ULONG_PTR)(gdtr.base + (ldtsel & ~7));
        ldtbase = gd[2] | (gd[3] << 8) | (gd[4] << 16) | ((DWORD)gd[7] << 24);
        g_shdesc = (volatile BYTE *)(ULONG_PTR)(ldtbase + (g_shsel & ~7));
        logf_("rebase: shared selector %04lx descriptor at %p\n", g_shsel, g_shdesc);
    }                                                  /* pairs */
    logf_("\n##### ZSTACK mode %s, %d thread(s), %d s, MapLS %p\n", m, nt, secs, g_MapLS);
    if (!g_MapLS && g_mode != 1) { logf_("no MapLS\n"); return 1; }
    if (g_mode == 3 || g_mode == 4 || g_mode == 10 || g_mode == 11 || g_mode == 12 || g_mode == 15 || g_mode == 18 || g_mode == 19 || g_mode == 20 || g_mode == 21 || g_mode == 25 || g_mode == 26 || g_mode == 27 || g_mode == 28 || g_mode == 29 || g_mode == 30) {   /* a 16-bit code segment: MapLS data alias of a code buffer, LDT access byte F2 -> FA */
        BYTE *code = VirtualAlloc(NULL, 0x1000, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        struct { WORD limit; DWORD base; } __attribute__((packed)) gdtr; WORD ldtsel, cs32; BYTE *gd, *ld; DWORD sel, ldtbase;
        if (g_mode == 18 || g_mode == 19 || g_mode == 20) memcpy(code, z16k_start, z16k_end - z16k_start);
        else if (g_mode == 10) memcpy(code, z16b_start, z16b_end - z16b_start);
        else if (g_mode == 11) memcpy(code, z16c_start, z16c_end - z16c_start);
        else if (g_mode == 12) memcpy(code, z16d_start, z16d_end - z16d_start);
        else if (g_mode == 21) memcpy(code, z16p_start, z16p_end - z16p_start);
        else if (g_mode == 25) memcpy(code, z16e_start, z16e_end - z16e_start);
        else if (g_mode == 26 || g_mode == 28 || g_mode == 29 || g_mode == 30) memcpy(code, z16r_start, z16r_end - z16r_start);
        else if (g_mode == 27) memcpy(code, z16q_start, z16q_end - z16q_start);
        else memcpy(code, z16_start, z16_end - z16_start);
        __asm__ volatile("movw %%cs, %0" : "=r"(cs32));
        if (g_mode == 10) {
            *(DWORD *)(code + (z16b_tgt - z16b_start)) = (DWORD)(ULONG_PTR)zlback;
            *(DWORD *)(code + (z16b_cs - z16b_start)) = cs32;
        } else if (g_mode == 18 || g_mode == 19 || g_mode == 20) {
            BYTE *lc = code + 9;                                  /* the 9A far call: movw $16,%bp (3) + 2 pushes (3+3) */
            if (lc[0] != 0x9A) { logf_("k32full: far call not at +9 (%02x)\n", lc[0]); return 1; }
            *(WORD *)(lc + 1) = (WORD)(z16k_stub - z16k_start);
            *(DWORD *)(code + (z16k_back - z16k_start)) = (DWORD)(ULONG_PTR)zk_back;
            *(WORD *)(code + (z16k_bsel - z16k_start)) = cs32;
            *(DWORD *)(code + (z16k_edx - z16k_start)) = (DWORD)(ULONG_PTR)&g_zk;
            *(DWORD *)(code + (z16k_disp - z16k_start)) = (DWORD)(ULONG_PTR)zk_disp;
            *(WORD *)(code + (z16k_dsel - z16k_start)) = cs32;
            for (i = 0; i < 64; i++) g_zkkeys[i] = 0x10000000 + i * 7;
            memcpy(g_zkdata, g_zkkeys, sizeof g_zkkeys);
            for (i = 0; i < 64; i++) g_zkdata[64 + i] = 0xBFF90000 + i;
            g_zk.esel = (WORD)(g_MapLS(g_zkdata) >> 16); g_zk.ebxoff = 64; g_zk.count = 64;
            logf_("k32full: table sel %04x\n", g_zk.esel);
        } else if (g_mode == 15) {
            *(DWORD *)(code + (z16_tgt - z16_start)) = (DWORD)(ULONG_PTR)zwback;
            *(WORD *)(code + (z16_sel - z16_start)) = cs32;
        } else if (g_mode == 27) {
            *(DWORD *)(code + (z16q_tgt - z16q_start)) = (DWORD)(ULONG_PTR)zq_back;
            *(WORD *)(code + (z16q_sel - z16q_start)) = cs32;
        } else if (g_mode == 26 || g_mode == 28 || g_mode == 29 || g_mode == 30) {
            *(DWORD *)(code + (z16r_back - z16r_start)) = (DWORD)(ULONG_PTR)zr_back;
            *(WORD *)(code + (z16r_bsel - z16r_start)) = cs32;
            *(DWORD *)(code + (z16r_ent - z16r_start)) = (DWORD)(ULONG_PTR)zr_entry;
            *(WORD *)(code + (z16r_esel - z16r_start)) = cs32;
            *(DWORD *)(code + (z16r_tab - z16r_start)) = (DWORD)(ULONG_PTR)g_rtab - 0x7c;
            g_rtab[0] = (DWORD)(ULONG_PTR)zr_tabent;
            *(WORD *)(code + (z16r_call1 - z16r_start) + 1) = (WORD)(z16r_callee - z16r_start);
            *(WORD *)(code + (z16r_call2 - z16r_start) + 1) = (WORD)(z16r_stub - z16r_start);
        } else if (g_mode == 25) {
            *(DWORD *)(code + (z16e_tgt - z16e_start)) = (DWORD)(ULONG_PTR)z16back;
            *(WORD *)(code + (z16e_sel - z16e_start)) = cs32;
            g_e16res = (DWORD)(z16e_res - z16e_start);
        } else if (g_mode == 21) {
            WORD ptroff = (WORD)(z16p_end - z16p_start - 4);
            *(WORD *)(code + (z16p_ent - z16p_start)) = ptroff;
            *(DWORD *)(code + (z16p_tgt - z16p_start)) = (DWORD)(ULONG_PTR)z16back;
            *(WORD *)(code + (z16p_sel - z16p_start)) = cs32;
            g_pmptr = (DWORD *)(code + ptroff);
            *(DWORD *)(code + (z16p_flat - z16p_start)) = (DWORD)(ULONG_PTR)g_pmptr;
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
        g_zkldt = ldtbase;
        logf_("16-bit code: buffer %p sel %04lx LDT %08lx desc %02x %02x %02x %02x %02x %02x %02x %02x cs32 %04x\n", code, sel, ldtbase,
              ld[0], ld[1], ld[2], ld[3], ld[4], ld[5], ld[6], ld[7], cs32);
        if (!sel || IsBadWritePtr(ld, 8) || (ld[5] & 0x18) != 0x10) { logf_("cannot make a code selector\n"); return 1; }
        ld[5] = (ld[5] & 0xF0) | 0x0A;                         /* execute/read code, same DPL/present */
        g_far16[0] = 0; g_far16[1] = sel; g_lretptr = sel << 16;
        if (g_mode == 25) { g_e16sel = sel; SetUnhandledExceptionFilter(zedit_filter); }
        if (g_mode == 27) g_zqlret = sel << 16;
        if (g_mode == 26 || g_mode == 28 || g_mode == 29 || g_mode == 30) {
            *(WORD *)(code + (z16r_call1 - z16r_start) + 3) = (WORD)sel;
            *(WORD *)(code + (z16r_call2 - z16r_start) + 3) = (WORD)sel;
            g_zrlret = sel << 16;
        }
        if (g_mode == 21) *g_pmptr = 0;   /* the 16-bit code fetches it with INT 2Fh AX=1684h on its first run */
        if (g_mode == 18 || g_mode == 19 || g_mode == 20) *(WORD *)(code + 9 + 3) = (WORD)sel;
        if (g_mode == 19 || g_mode == 20) *(WORD *)(code + 1) = 1;           /* one round per wake-up: the round trip right after it */   /* 9A's selector = our own code selector */
    }
    for (i = 0; i < nt; i++) h[i] = CreateThread(NULL, 0x40000, worker, NULL, 0, &tid);
    t0 = GetTickCount();
    while (GetTickCount() - t0 < (DWORD)secs * 1000) { Sleep(5000); logf_("  %3lu s: %ld iterations\n", (GetTickCount() - t0) / 1000, g_iter); }
    g_stop = 1; WaitForMultipleObjects(nt, h, TRUE, 5000);
    if (g_mode == 21 && g_pmptr) logf_("pmapi: VMM API entry %04lx:%04lx\n", *g_pmptr >> 16, *g_pmptr & 0xFFFF);
    if (g_mode == 25) logf_("edit16: %ld ring-0 round trips with an edited SP\n", g_e16n);
    logf_("result: %ld iterations, no fault\n", g_iter);
    if (g_log) fclose(g_log);
    return 0;
}
