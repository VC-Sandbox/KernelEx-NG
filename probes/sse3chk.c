/* sse3chk.c - SSE3CHK.EXE logfile [cases per instruction] [v] [e]: tests/sse3forms.h outside kextest. "v" writes one line per case: the same run on a
 * processor with SSE3 and on one without it can be compared with diff; "e" makes kexnt compute every instruction,
 * also on a processor with SSE3 (its real arithmetic against the emulation). A line at the end shows how much KXSSE3.VXD did and how much kexnt.
 *   i686-w64-mingw32-gcc -O2 -march=i686 -mno-sse -s -o SSE3CHK.EXE sse3chk.c -Wl,--major-subsystem-version,6 */
#include "../new_stubs/tests/sse3forms.h"
#include <stdio.h>
#include <stdlib.h>
static FILE *o;
static void line(const char *s) { fprintf(o, "%s\n", s); }
int main(int argc, char **argv)
{
    DWORD crc[S3F_OPS], st[24], a, b, c, d, t; int i, n = argc > 2 ? atoi(argv[2]) : 500, r; DWORD (WINAPI *state)(DWORD *) = (void *)GetProcAddress(LoadLibraryA("kexnt.dll"), "KexSse3State");
    o = argc > 1 ? fopen(argv[1], "w") : stdout;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(1));
    if (argc > 3 && strchr(argv[3], 'e')) { s3f_emu = (void *)GetProcAddress(GetModuleHandleA("kexnt.dll"), "KexSse3Emulate"); if (!s3f_emu) { fprintf(o, "no KexSse3Emulate\n"); return 1; } }
    t = GetTickCount(); r = s3f_run(n, crc, argc > 3 && strchr(argv[3], 'v') ? line : NULL); t = GetTickCount() - t;
    printf("CPU SSE3 %lu; %d cases each, %d exceptions, %lu ms\n", c & 1, n, r, t);
    if (argc <= 3 || !(c & 1)) fprintf(o, "CPU SSE3 %lu; %d cases each, %d exceptions, %lu ms\n", c & 1, n, r, t);
    for (i = 0; i < S3F_OPS; i++) fprintf(o, "%s 0x%08lX\n", s3f_name[i], crc[i]);
    memset(st, 0, sizeof st);
    if (!(c & 1) && state) {
        r = state(st);
        fprintf(o, "kexnt: needed %lu driver error %lu ring 3 %lu faults %lu\n", st[0], st[1], st[2], st[3]);
        if (r) fprintf(o, "driver: done %lu; passed on: not registered %lu, FPU not loaded %lu, not SSE3 %lu, segment %lu, alignment %lu, page %lu, exception %lu\n", st[4], st[5], st[6], st[7], st[8], st[9], st[10], st[11]);
    }
    fclose(o); return 0;
}
