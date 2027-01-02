/* usershd.c - NT's shared page at 7FFE0000h (KUSER_SHARED_DATA), read directly as Go's runtime does: is it there, do its times agree with
 * Windows' functions, do they go on, never backwards.   usage: USERSHD <log>      exit code = failed checks
 * i686-w64-mingw32-gcc -O1 -o USERSHD.EXE usershd.c -Wl,--major-subsystem-version,6 -Wl,--minor-subsystem-version,0 */
#define _WIN32_WINNT 0x0600
#include <windows.h>
#include <stdio.h>
static FILE *o; static int bad;
static void check(int ok, const char *what, long a, long b) { if (!ok) bad++; fprintf(o, "%s  %s (%ld, %ld)\n", ok ? "ok  " : "FAIL", what, a, b); fflush(o); }
static ULONGLONG rd(DWORD at) { volatile DWORD *p = (volatile DWORD *)(ULONG_PTR)(0x7FFE0000 + at); DWORD h, l; do { h = p[1]; l = p[0]; } while (h != p[2]); return ((ULONGLONG)h << 32) | l; }
static LONG WINAPI none(EXCEPTION_POINTERS *e) { (void)e; return EXCEPTION_CONTINUE_SEARCH; }
int main(int argc, char **argv)
{
    ULONGLONG a, b, s, last = 0; FILETIME f; DWORD t, t2, n = 0, back = 0, step = 0; long d;
    if (argc < 2 || !(o = fopen(argv[1], "w"))) return 99;
    AddVectoredExceptionHandler(1, none);
    a = rd(8); t = GetTickCount(); check(a != 0, "interrupt time", (long)(a / 10000000), 0);
    s = rd(0x14); GetSystemTimeAsFileTime(&f); d = (long)((LONGLONG)((((ULONGLONG)f.dwHighDateTime << 32) | f.dwLowDateTime) - s) / 10000); check(d > -100 && d < 100, "system time against Windows' (ms apart)", d, 0);
    d = (long)(GetTickCount() - (DWORD)((rd(0x320) * *(DWORD *)0x7FFE0004) >> 24)); check(d > -100 && d < 100, "tick count (ms apart)", d, 0);
    while ((t2 = GetTickCount()) - t < 3000) { b = rd(8); if (b < last) back++; if (b != last) { n++; if (last && b - last > step) step = (DWORD)(b - last); } last = b; }
    check(!back, "never backwards", back, 0); check(n > 100, "goes on (steps in 3 s, longest in ms)", n, step / 10000);
    d = (long)((last - a) / 10000) - (long)(t2 - t); check(d > -100 && d < 100, "3 s are 3 s (ms apart)", d, 0);
    check(*(DWORD *)0x7FFE026C >= 5, "version", *(DWORD *)0x7FFE026C, *(DWORD *)0x7FFE0270);
    fprintf(o, "%d failed\n", bad); fclose(o); return bad;
}
