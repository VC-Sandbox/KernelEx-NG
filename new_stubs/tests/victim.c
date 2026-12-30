/*
 * victim.c - VICTIM.EXE: Zen 2 crash hunt. A pure 32-bit program that never calls USER, never runs 16-bit code and
 * never changes a segment register. Its threads only sleep and wake (Sleep(0), Sleep(1), WaitForSingleObject with a
 * 1 ms timeout - each a VWIN32 wait through KERNEL32 VxDCall) and after every wake-up check, in assembly:
 *   ESP equals the value saved before the call, and "push [esp+disp]" reads the slots pushed before the call.
 * Run beside a crash generator (THUNKTST cb 28 + WINSPAM): if VICTIM's checks fail (int3, logged) or it takes the
 * impossible #GP, the stack-pointer corruption is injected into threads that did nothing unusual themselves.
 *   VICTIM secs [threads]      C:\VICTIM.LOG
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

static volatile LONG g_stop, g_rounds;
static FILE *g_log;
void *g_pSleep, *g_pWait; HANDLE g_vev;

/* one round: push markers, call Sleep(0); check; push marker, call Sleep(1); check; WaitForSingleObject(ev, 1); check */
void vround(void);
__asm__(".text\n.globl _vround\n_vround:\n"
        "  pushl %ebp\n  pushl %ebx\n  pushl %esi\n  pushl %edi\n"
        "  movl %esp, %esi\n"
        "  pushl $0x11111111\n  pushl $0x22222222\n  movl %esp, %edi\n"
        "  pushl $0\n  call *_g_pSleep\n"
        "  cmpl %esp, %edi\n  jne 9f\n  pushl 4(%esp)\n  cmpl $0x11111111, (%esp)\n  jne 9f\n  addl $4, %esp\n"
        "  pushl $1\n  call *_g_pSleep\n"
        "  cmpl %esp, %edi\n  jne 9f\n  pushl (%esp)\n  cmpl $0x22222222, (%esp)\n  jne 9f\n  addl $4, %esp\n"
        "  pushl $1\n  pushl _g_vev\n  call *_g_pWait\n"
        "  cmpl %esp, %edi\n  jne 9f\n  pushl 4(%esp)\n  cmpl $0x11111111, (%esp)\n  jne 9f\n  addl $4, %esp\n"
        "  addl $8, %esp\n  cmpl %esp, %esi\n  jne 9f\n"
        "  popl %edi\n  popl %esi\n  popl %ebx\n  popl %ebp\n  ret\n"
        "9: movl %esp, %ebx\n  int3\n  jmp 9b\n");

static LONG WINAPI crashed(EXCEPTION_POINTERS *e)
{
    CONTEXT *c = e->ContextRecord;
    if (g_log) {
        fprintf(g_log, "CRASH exception %08lx at %08lx info %08lx %08lx after %ld rounds\n  ESP=%08lx EDI(expected ESP)=%08lx ESI=%08lx EBX=%08lx\n",
                e->ExceptionRecord->ExceptionCode, (DWORD)(ULONG_PTR)e->ExceptionRecord->ExceptionAddress,
                e->ExceptionRecord->NumberParameters > 0 ? (DWORD)e->ExceptionRecord->ExceptionInformation[0] : 0,
                e->ExceptionRecord->NumberParameters > 1 ? (DWORD)e->ExceptionRecord->ExceptionInformation[1] : 0,
                g_rounds, c->Esp, c->Edi, c->Esi, c->Ebx);
        fclose(g_log); g_log = NULL;
    }
    return EXCEPTION_EXECUTE_HANDLER;
}
static DWORD WINAPI worker(LPVOID p) { (void)p; while (!g_stop) { vround(); InterlockedIncrement(&g_rounds); } return 0; }
int main(int argc, char **argv)
{
    int secs = argc > 1 ? atoi(argv[1]) : 60, nt = argc > 2 ? atoi(argv[2]) : 4, i; HANDLE h[16]; DWORD tid, t0;
    g_log = fopen("C:\\VICTIM.LOG", "a");
    g_pSleep = (void *)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), "Sleep");
    g_pWait = (void *)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), "WaitForSingleObject");
    g_vev = CreateEventA(NULL, TRUE, FALSE, NULL);
    SetUnhandledExceptionFilter(crashed);
    if (nt < 1) nt = 1;
    if (nt > 16) nt = 16;
    fprintf(g_log, "\n##### VICTIM %d s, %d thread(s)\n", secs, nt); fflush(g_log);
    for (i = 0; i < nt; i++) h[i] = CreateThread(NULL, 0, worker, NULL, 0, &tid);
    t0 = GetTickCount();
    while (GetTickCount() - t0 < (DWORD)secs * 1000) {
        Sleep(5000); if (g_log) { fprintf(g_log, "  %3lu s: %ld rounds\n", (GetTickCount() - t0) / 1000, g_rounds); fflush(g_log); }
    }
    g_stop = 1; WaitForMultipleObjects(nt, h, TRUE, 5000);
    if (g_log) { fprintf(g_log, "result: %ld rounds, no fault\n", g_rounds); fclose(g_log); }
    return 0;
}
