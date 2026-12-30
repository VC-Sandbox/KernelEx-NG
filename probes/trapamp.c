/*
 * trapamp.c - TRAPAMP.EXE: Zen 2 stack-engine crash hunt, "trap with stack ops in flight" amplifier.
 * Hypothesis (StackWarp freeze/release model): a privilege-changing trap (CPL 3 -> 0) raised right after implicit stack
 * operations, with no explicit ESP reference in between, can freeze the stack engine's hidden delta; it is released
 * later into some thread. Windows 98 does this constantly: far call into the int 30h VxD stubs, and USER's
 * pushf/pop/pop/sti where sti traps (IOPL < CPL) to the VMM. This probe runs a tight loop of one pattern in N threads:
 *   a : pushfd ; pushfd ; pop edx ; pop ecx ; sti              (sti traps: stack ops in flight at the trap)
 *   s : pushfd ; pushfd ; pop edx ; pop ecx ; mov edx,esp ; sti (explicit ESP reference = stack-engine sync first)
 *   n : pushfd ; pushfd ; pop edx ; pop ecx ; nop              (same stack traffic, no trap)
 *   c : cpuid                                                  (no stack ops; a VM exit under any hypervisor)
 * It changes no Windows code; run it next to the normal reproducer and compare fault rates.
 *   TRAPAMP mode [threads [seconds]]   writes C:\TRAPAMP.TXT (iterations per thread, rate)
 */
#include <windows.h>
#include <stdio.h>

static volatile LONG stop; static char mode = 'a'; static DWORD counts[16];

static DWORD WINAPI worker(LPVOID p)
{
    DWORD i = (DWORD)(ULONG_PTR)p, n = 0;
    while (!stop) {
        if (mode == 'a')
            __asm__ volatile("pushfl\n pushfl\n popl %%edx\n popl %%ecx\n sti\n" ::: "ecx", "edx", "memory");
        else if (mode == 's')
            __asm__ volatile("pushfl\n pushfl\n popl %%edx\n popl %%ecx\n movl %%esp, %%edx\n sti\n" ::: "ecx", "edx", "memory");
        else if (mode == 'c')
            __asm__ volatile("xorl %%eax, %%eax\n cpuid\n" ::: "eax", "ebx", "ecx", "edx", "memory");
        else
            __asm__ volatile("pushfl\n pushfl\n popl %%edx\n popl %%ecx\n nop\n" ::: "ecx", "edx", "memory");
        n++;
        if ((n & 1023) == 0) counts[i] = n;
    }
    counts[i] = n;
    return 0;
}

int main(int argc, char **argv)
{
    int t = argc > 2 ? atoi(argv[2]) : 1, secs = argc > 3 ? atoi(argv[3]) : 120, i; HANDLE h[16]; DWORD t0, tot = 0;
    FILE *o;
    if (argc > 1) mode = argv[1][0];
    if (t < 1) t = 1;
    if (t > 16) t = 16;
    t0 = GetTickCount();
    for (i = 0; i < t; i++) { DWORD tid; h[i] = CreateThread(NULL, 0, worker, (LPVOID)(ULONG_PTR)i, 0, &tid); }   /* 9x: lpThreadId must not be NULL */
    for (i = 0; i < secs; i++) {
        Sleep(1000);
        if (i == 4 || i == secs - 1) {
            DWORD k, s = 0; for (k = 0; k < (DWORD)t; k++) s += counts[k];
            o = fopen("C:\\TRAPAMP.TXT", "w");
            if (o) { fprintf(o, "TRAPAMP mode %c threads %d t %lu ms iterations %lu rate %lu/s\n", mode, t,
                             GetTickCount() - t0, s, (DWORD)(s / ((GetTickCount() - t0) / 1000 + 1))); fclose(o); }
            tot = s;
        }
    }
    stop = 1; WaitForMultipleObjects(t, h, TRUE, 5000);
    return tot ? 0 : 1;
}
