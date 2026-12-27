/* sse3trap.c - does an SSE3 instruction fault here, and what does one invalid-opcode (#UD) round trip cost through Windows 98's own
 * exception dispatch into a ring-3 handler (fs:[0] frame that skips the instruction)? The divide error (#DE) is timed as well: a
 * virtual machine monitor may intercept #UD but not #DE, so on KVM only the #DE number is free of the monitor's own cost.
 *   i686-w64-mingw32-gcc -O2 -march=i686 -mno-sse -s -o SSE3TRAP.EXE sse3trap.c
 *   SSE3TRAP.EXE logfile [rounds] [path of KXSSE3.VXD]
 * With a driver path the process registers with it and the same instructions are timed through its ring-0 handler; a driver built with
 * -DS3_MEASURE does the divide error in front of an SSE3 instruction as well (for processors with SSE3). */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

static volatile DWORD g_skip, g_code, g_eip, g_flags, g_n;
static EXCEPTION_DISPOSITION __cdecl handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, void *d)
{
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    g_n++; g_code = r->ExceptionCode; g_eip = c->Eip; g_flags = c->ContextFlags;
    if (!g_skip) return ExceptionContinueSearch;
    c->Eip += g_skip;
    return ExceptionContinueExecution;
}
static __inline__ unsigned long long tsc(void) { unsigned long long t; __asm__ volatile("rdtsc" : "=A"(t)); return t; }
typedef struct { void *next, *fn; } FRAME;
#define ENTER(f) do { (f).fn = (void *)handler; __asm__ volatile("movl %%fs:0, %0" : "=r"((f).next)); __asm__ volatile("movl %0, %%fs:0" : : "r"(&(f))); } while (0)
#define LEAVE(f) __asm__ volatile("movl %0, %%fs:0" : : "r"((f).next))

static DWORD best(unsigned long long *t, int n)      /* median */
{
    int i, j; for (i = 1; i < n; i++) { unsigned long long v = t[i]; for (j = i; j && t[j - 1] > v; j--) t[j] = t[j - 1]; t[j] = v; }
    return (DWORD)t[n / 2];
}
int main(int argc, char **argv)
{
    FILE *o = argc > 1 ? fopen(argv[1], "w") : stdout; int n = argc > 2 ? atoi(argv[2]) : 2000, i; DWORD a, b, c, d; FRAME f; float v[4] = { 1, 2, 3, 4 };
    unsigned long long *t = malloc(n * 8), t0; BYTE idt[8]; LARGE_INTEGER q0, q1, qf; char vend[13] = "";
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(0)); memcpy(vend, &b, 4); memcpy(vend + 4, &d, 4); memcpy(vend + 8, &c, 4);
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(1));
    fprintf(o, "CPU %s sig %08lx ecx %08lx edx %08lx: SSE %d SSE2 %d SSE3 %d\n", vend, a, c, d, !!(d & 1 << 25), !!(d & 1 << 26), (int)(c & 1));
    __asm__ volatile("sidt %0" : "=m"(idt)); fprintf(o, "IDT base %08lx limit %04x\n", *(DWORD *)(idt + 2), *(WORD *)idt);
    ENTER(f);
    g_n = 0; g_skip = 4;
    __asm__ volatile("movups %0, %%xmm1\n\txorps %%xmm0, %%xmm0\n\t.byte 0xF3,0x0F,0x16,0xC1\n\tmovups %%xmm0, %0" : "+m"(v));
    fprintf(o, "movshdup: faults %lu code %08lx ctxflags %08lx result %g %g %g %g\n", g_n, g_code, g_flags, v[0], v[1], v[2], v[3]);
    { long long m = 0; double x = 7.9; g_n = 0; g_skip = 3;
      __asm__ volatile("fldl %1\n\t.byte 0xDD,0x4C,0x24,0xF8\n\t" : "=m"(m) : "m"(x) : "memory"); }
    fprintf(o, "fisttp (4-byte form): faults %lu code %08lx\n", g_n, g_code); __asm__ volatile("fninit");
#define TIME(name, skip, code) do { g_n = 0; g_skip = skip; QueryPerformanceCounter(&q0); \
        for (i = 0; i < n; i++) { t0 = tsc(); __asm__ volatile(code : : : "eax", "ecx", "edx", "cc"); t[i] = tsc() - t0; } \
        QueryPerformanceCounter(&q1); QueryPerformanceFrequency(&qf); \
        fprintf(o, "%-28s faults %lu of %d, median %lu tsc, %.3f us each\n", name, g_n, n, best(t, n), (double)(q1.QuadPart - q0.QuadPart) * 1e6 / qf.QuadPart / n); } while (0)
    TIME("nothing", 0, "nop");
    TIME("ud2 through fs:[0]", 2, "ud2");
    TIME("divide error through fs:[0]", 2, "xorl %%ecx, %%ecx\n\tdivl %%ecx");
    if (!(c & 1)) TIME("movshdup through fs:[0]", 4, ".byte 0xF3,0x0F,0x16,0xC1");
    if (argc > 3) {
        char p[300]; HANDLE h; DWORD o4[15], st[20], sel[2], got; int ok; WORD cs, ds; static const char *const nm[8] = { "done", "not registered", "FPU not loaded", "not SSE3", "segment", "alignment", "page", "exception" };
        sprintf(p, "\\\\.\\%s", argv[3]); h = CreateFileA(p, 0, 0, NULL, 0, 0, NULL);
        fprintf(o, "driver %s: handle %p error %lu\n", p, h, GetLastError());
        if (h != INVALID_HANDLE_VALUE) {
            __asm__ volatile("movw %%cs, %0\n\tmovw %%ds, %1" : "=r"(cs), "=r"(ds)); sel[0] = cs; sel[1] = ds;
            for (i = 0; i < 2; i++) {
                if (DeviceIoControl(h, 4, NULL, 0, o4, sizeof o4, &got, NULL)) fprintf(o, "CR0 %08lx CR4 %08lx CR3 %08lx IDT %08lx  int0 %08lx %08lx  int1 %08lx %08lx  int6 %08lx %08lx  int7 %08lx %08lx  page window %lu registered %lu own %08lx\n", o4[0], o4[1], o4[2], o4[3], o4[4], o4[5], o4[6], o4[7], o4[8], o4[9], o4[10], o4[11], o4[12], o4[13], o4[14]);
                if (!i) { ok = DeviceIoControl(h, 2, sel, 8, NULL, 0, &got, NULL); fprintf(o, "register (cs %04x ds %04x): %d error %lu\n", cs, ds, ok, ok ? 0 : GetLastError()); }
            }
            fflush(o);
            TIME("ud2, driver passes it on", 2, "ud2");
            if (!(c & 1)) {
                TIME("movshdup r,r in ring 0", 4, ".byte 0xF3,0x0F,0x16,0xC1");
                TIME("lddqu in ring 0", 5, ".byte 0xF2,0x0F,0xF0,0x04,0x24");
                TIME("haddpd r,r in ring 0", 4, ".byte 0x66,0x0F,0x7C,0xC1");
            }
            if (c & 1) {
            TIME("#DE + movshdup r,r ring 0", 2, "xorl %%ecx, %%ecx\n\t.byte 0xF7,0xF1,0xF3,0x0F,0x16,0xC1");
            TIME("#DE + lddqu ring 0", 2, "xorl %%ecx, %%ecx\n\t.byte 0xF7,0xF1,0xF2,0x0F,0xF0,0x04,0x24");
            TIME("#DE + haddpd r,r ring 0", 2, "xorl %%ecx, %%ecx\n\t.byte 0xF7,0xF1,0x66,0x0F,0x7C,0xC1");
            TIME("#DE + fisttp m64 ring 0", 2, "fld1\n\txorl %%ecx, %%ecx\n\tsubl $8, %%esp\n\t.byte 0xF7,0xF1,0xDD,0x0C,0x24\n\taddl $8, %%esp"); __asm__ volatile("fninit");
            }
            if (DeviceIoControl(h, 3, NULL, 0, st, sizeof st, &got, NULL)) for (i = 0; i < 8; i++) fprintf(o, "%s%s %lu", i ? ", " : "driver counts: ", nm[i], st[i]);
            fprintf(o, "\n"); CloseHandle(h);
        }
    }
    LEAVE(f);
    { DWORD m = GetTickCount(); t0 = tsc(); while (GetTickCount() - m < 1000) ; fprintf(o, "tsc per second about %lu\n", (DWORD)(tsc() - t0)); }
    fclose(o); return 0;
}
