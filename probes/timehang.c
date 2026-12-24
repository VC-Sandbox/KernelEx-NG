/* timehang.c - TIMEHANG.EXE [threads]: asks for the time without a pause, for ever; then Windows is shut down (see bootab-style
 * harness). Windows 98's GetLocalTime / GetSystemTime / GetSystemTimeAsFileTime call DOS (INT 21h 2Ah, 2Ch) while they own KERNEL32's
 * global lock. DOS needs the VMM's critical section, which CONFIGMG owns at shutdown while it waits for KERNEL32's lock: both wait
 * for ever, Windows hangs at a black screen (measured 2026-12-23 with a GetLocalTime caller in a modern program).
 * Built twice: subsystem 6.0 (KernelEx-NG's clock) and 4.0 (Windows 98's own functions).
 * TIMEHANG.EXE check out: compares both clocks' results and measures the cost of a call. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static DWORD WINAPI ask(void *x) { SYSTEMTIME s; FILETIME f; (void)x; for (;;) { GetLocalTime(&s); GetSystemTimeAsFileTime(&f); GetSystemTime(&s); } }
static ULONGLONG u(const FILETIME *f) { return ((ULONGLONG)f->dwHighDateTime << 32) | f->dwLowDateTime; }
int main(int argc, char **argv)
{
    int n = argc > 1 ? atoi(argv[1]) : 2; DWORD id;
    if (argc > 2 && !strcmp(argv[1], "check")) {
        FILE *o = fopen(argv[2], "w"); FILETIME a, b, l, lu; SYSTEMTIME sl, su; DWORD t0, c, i; ULONGLONG prev = 0, back = 0, steps = 0; LONGLONG d; if (!o) return 1;
        GetSystemTimeAsFileTime(&a); t0 = GetTickCount();
        for (c = 0; GetTickCount() - t0 < 2000; c++) { GetSystemTimeAsFileTime(&b); if (u(&b) < prev) back++; if (u(&b) != prev) steps++; prev = u(&b); }
        fprintf(o, "GetSystemTimeAsFileTime: %lu calls in 2 s, went back %lu times, %lu different values, advanced %ld ms\n", c, (DWORD)back, (DWORD)steps, (LONG)((u(&b) - u(&a)) / 10000));
        for (i = 0; i < 5; i++) {
            GetLocalTime(&sl); GetSystemTime(&su); GetSystemTimeAsFileTime(&b); SystemTimeToFileTime(&sl, &l); LocalFileTimeToFileTime(&l, &lu); SystemTimeToFileTime(&su, &a);
            d = (LONGLONG)(u(&a) - u(&lu)) / 10000; fprintf(o, "local %02d:%02d:%02d.%03d day %d %02d-%02d-%d  utc %02d:%02d:%02d.%03d  utc-local(as utc) %ld ms, filetime-utc %ld ms\n", sl.wHour, sl.wMinute, sl.wSecond, sl.wMilliseconds,
                sl.wDayOfWeek, sl.wDay, sl.wMonth, sl.wYear, su.wHour, su.wMinute, su.wSecond, su.wMilliseconds, (LONG)d, (LONG)((LONGLONG)(u(&b) - u(&a)) / 10000)); Sleep(333); }
        fclose(o); return 0;
    }
    if (n < 1 || n > 16) n = 2;
    while (n-- > 1) CreateThread(NULL, 0, ask, NULL, 0, &id);
    ask(NULL); return 0;
}
