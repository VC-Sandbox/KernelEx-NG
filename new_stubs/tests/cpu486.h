/* cpu486.h - build 153: CPUID for the test programs without crashing a 486 (Windows 98 SE runs on a 486DX).
 * CPUID exists only when the EFLAGS ID bit (21) can be changed. check_cpu486.py allows CPUID only inside functions
 * whose name contains "cpu486_guarded". */
#ifndef KEX_TESTS_CPU486_H
#define KEX_TESTS_CPU486_H
static int cpu486_has_cpuid(void)
{
    unsigned long a, b;
    __asm__ __volatile__("pushfl; pushfl; popl %0; movl %0,%1; xorl $0x200000,%0;"
                         "pushl %0; popfl; pushfl; popl %0; popfl"
                         : "=&r"(a), "=&r"(b) :: "cc");
    return ((a ^ b) & 0x200000) != 0;
}
static __attribute__((noinline, unused)) void cpu486_guarded_cpuid(unsigned leaf, unsigned sub, unsigned r[4])
{
    __asm__ __volatile__("cpuid" : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3]) : "a"(leaf), "c"(sub));
}
/* r = CPUID(leaf, sub); all zero (and 0 returned) on a CPU without CPUID */
static __attribute__((unused)) int cpu486_cpuid(unsigned leaf, unsigned sub, unsigned r[4])
{
    if (!cpu486_has_cpuid()) { r[0] = r[1] = r[2] = r[3] = 0; return 0; }
    cpu486_guarded_cpuid(leaf, sub, r);
    return 1;
}
#endif
