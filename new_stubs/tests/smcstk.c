/*
 * smcstk.c - SMCSTK.EXE: Zen 2 crash hunt. Does a self-modifying-code pipeline flush with push/call/ret/pop in flight
 * corrupt the stack pointer (stack engine)? Windows 98's 16-bit code commonly keeps written variables in the same
 * lines/pages as code.
 * Generates code in a RWX buffer, one 64-byte cache line per block:
 *   +00 mov [line+3Ch],eax      store into the line being executed (forces the SMC flush; never executed bytes)
 *   +06 push eax ; push ebx ; push ecx
 *   +09 call line+3Ah           (a ret in the same line)
 *   +0E pop ecx ; pop ebx ; pop eax
 *   +11 cmp esp,ebp ; jne bad   (EBP = expected ESP)
 *   +19 inc eax ; jmp next line
 *   +3A ret, +3C data slot
 * Mode "far": the store goes to the NEXT line instead (code ahead, in flight). Mode "none": no store (control).
 * Modes "pushad"/"pushaw": the push/pop triples become pushad;push eax ... pop eax;popad (or the 16-bit pushaw/popaw),
 * no store - PUSHA/POPA are everywhere in Windows 98 (VMM entry/exit, Win16 code) and absent from 64-bit code.
 * "pushadsmc": pushad variant with the same-line store.
 * "pushw": pushw ax ; push ecx ... pop ecx ; popw ax (ESP 2-misaligned across call/ret). "user32": the USER32 stub
 * shape with pushw [ebp+8] and a ret 2 callee, then push [esi+38h] (COMCTL32 BFE92752).
 *   SMCSTK secs [threads] [same|far|none|pushad|pushaw|pushadsmc|pushw|user32]    log C:\SMCSTK.LOG
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LINES 256
static volatile LONG g_stop, g_iter;
static FILE *g_log;
static int g_mode;   /* 0 same, 1 far, 2 none, 3 pushad, 4 pushaw, 5 pushadsmc, 6 pushw, 8 user32 */

static void put32(BYTE *p, DWORD v) { memcpy(p, &v, 4); }

static BYTE *gen(void)
{
    BYTE *b = VirtualAlloc(NULL, (LINES + 4) * 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE), *l, *bad;
    int i;
    if (!b) return NULL;
    memset(b, 0xCC, (LINES + 4) * 64);
    bad = b + (LINES + 2) * 64;                                  /* a line of int3 */
    b[0] = 0x89; b[1] = 0xE5;                                    /* line 0: mov ebp,esp ; jmp line 1 */
    b[2] = 0xE9; put32(b + 3, (DWORD)((b + 64) - (b + 7)));
    for (i = 1; i <= LINES; i++) {
        l = b + i * 64;
        if (g_mode == 2 || g_mode == 3 || g_mode == 4 || g_mode == 6) { memcpy(l, "\x90\x90\x90\x90\x90\x90", 6); }
        else { l[0] = 0x89; l[1] = 0x05; put32(l + 2, (DWORD)(ULONG_PTR)(l + 0x3C + (g_mode == 1 ? 64 : 0))); }
        if (g_mode == 6) { l[6] = 0x66; l[7] = 0x50; l[8] = 0x51; }                   /* pushw ax ; push ecx: ESP 2-misaligned */
        else if (g_mode == 3 || g_mode == 5) { l[6] = 0x60; l[7] = 0x50; l[8] = 0x90; }        /* pushad ; push eax */
        else if (g_mode == 4) { l[6] = 0x66; l[7] = 0x60; l[8] = 0x50; }             /* pushaw ; push eax */
        else { l[6] = 0x50; l[7] = 0x53; l[8] = 0x51; }
        l[9] = 0xE8; put32(l + 10, (DWORD)((l + 0x3A) - (l + 14)));
        if (g_mode == 6) { l[14] = 0x59; l[15] = 0x66; l[16] = 0x58; }               /* pop ecx ; popw ax */
        else if (g_mode == 3 || g_mode == 5) { l[14] = 0x58; l[15] = 0x61; l[16] = 0x90; }   /* pop eax ; popad */
        else if (g_mode == 4) { l[14] = 0x58; l[15] = 0x66; l[16] = 0x61; }        /* pop eax ; popaw */
        else { l[14] = 0x59; l[15] = 0x5B; l[16] = 0x58; }
        l[17] = 0x39; l[18] = 0xEC;                              /* cmp esp,ebp */
        l[19] = 0x0F; l[20] = 0x85; put32(l + 21, (DWORD)(bad - (l + 25)));
        l[25] = 0x40;                                            /* inc eax */
        l[26] = 0xE9; put32(l + 27, (DWORD)((l + 64) - (l + 31)));
        l[0x3A] = 0xC3;
    }
    b[(LINES + 1) * 64] = 0xC3;                                  /* last line: ret */
    return b;
}


/* mode 8 (user32): the USER32 stub shape around a 16-bit argument: push ebp ; mov ebp,esp ; push ecx ; sub esp,3Ch ;
 * pushw [ebp+8] (ESP 2-misaligned) ; call callee ; movzx eax,ax ; leave ; ret 4 - the callee pops the word like a 16-bit
 * routine (ret 2). The caller keeps a pointer in ESI and then does COMCTL32's "push [esi+38h]"; ESP is checked. */
void u32stub(void);
void u32loop(void);
__asm__(".text\n.globl _u32callee\n_u32callee:\n  movl $0x1234, %eax\n  ret $2\n"
        ".globl _u32stub\n_u32stub:\n"
        "  pushl %ebp\n  movl %esp, %ebp\n  pushl %ecx\n  subl $0x3c, %esp\n  pushw 8(%ebp)\n  call _u32callee\n"
        "  movzwl %ax, %eax\n  leave\n  ret $4\n"
        ".globl _u32loop\n_u32loop:\n"
        "  pushl %ebp\n  pushl %ebx\n  pushl %esi\n  pushl %edi\n  movl %esp, %edi\n  movl $_g_u32obj, %esi\n  movl $256, %ebx\n"
        "1: pushl $0x5A5A\n  call _u32stub\n"
        "  pushl 0x38(%esi)\n  cmpl $0x13572468, (%esp)\n  jne 9f\n  addl $4, %esp\n"
        "  cmpl %esp, %edi\n  jne 9f\n  decl %ebx\n  jnz 1b\n"
        "  popl %edi\n  popl %esi\n  popl %ebx\n  popl %ebp\n  ret\n"
        "9: int3\n  jmp 9b\n");
DWORD g_u32obj[32];
static void run(BYTE *code)
{
    __asm__ volatile("pushal\n  call *%0\n  popal\n" : : "r"(code) : "memory");
}

static LONG WINAPI crashed(EXCEPTION_POINTERS *e)
{
    CONTEXT *c = e->ContextRecord;
    if (g_log) {
        fprintf(g_log, "CRASH exception %08lx at %08lx after %ld iterations\n  EAX=%08lx EBX=%08lx ECX=%08lx EBP=%08lx ESP=%08lx (ESP-EBP %ld) CS=%04lx SS=%04lx\n",
                e->ExceptionRecord->ExceptionCode, (DWORD)(ULONG_PTR)e->ExceptionRecord->ExceptionAddress, g_iter,
                c->Eax, c->Ebx, c->Ecx, c->Ebp, c->Esp, (long)(c->Esp - c->Ebp), c->SegCs, c->SegSs);
        fclose(g_log); g_log = NULL;
    }
    return EXCEPTION_EXECUTE_HANDLER;
}

static DWORD WINAPI worker(LPVOID p)
{
    BYTE *code = gen();
    (void)p;
    if (!code) return 0;
    if (g_mode == 8) { g_u32obj[0x38 / 4] = 0x13572468; while (!g_stop) { u32loop(); InterlockedIncrement(&g_iter); } return 0; }
    while (!g_stop) { run(code); InterlockedIncrement(&g_iter); }
    return 0;
}

int main(int argc, char **argv)
{
    int secs = argc > 1 ? atoi(argv[1]) : 30, nt = argc > 2 ? atoi(argv[2]) : 1, i;
    const char *m = argc > 3 ? argv[3] : "same";
    HANDLE h[8]; DWORD tid, t0;
    g_mode = !strcmp(m, "far") ? 1 : !strcmp(m, "none") ? 2 : !strcmp(m, "pushad") ? 3 : !strcmp(m, "pushaw") ? 4 :
             !strcmp(m, "pushadsmc") ? 5 : !strcmp(m, "pushw") ? 6 : !strcmp(m, "user32") ? 8 : 0;
    if (nt < 1) nt = 1;
    if (nt > 8) nt = 8;
    g_log = fopen("C:\\SMCSTK.LOG", "a");
    SetUnhandledExceptionFilter(crashed);
    fprintf(g_log, "\n##### SMCSTK %s, %d thread(s), %d s\n", m, nt, secs); fflush(g_log);
    for (i = 0; i < nt; i++) h[i] = CreateThread(NULL, 0, worker, NULL, 0, &tid);
    t0 = GetTickCount();
    while (GetTickCount() - t0 < (DWORD)secs * 1000) Sleep(1000);
    g_stop = 1; WaitForMultipleObjects(nt, h, TRUE, 5000);
    if (g_log) { fprintf(g_log, "result: %ld iterations (%ld blocks), no fault\n", g_iter, g_iter * LINES); fclose(g_log); }
    return 0;
}
