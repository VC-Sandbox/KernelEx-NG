/* pebxp.c - PEBXP.EXE out: reads the NT PEB through fs:[30h] (PEB -> ProcessParameters -> ImagePathName), as Microsoft
 * Edge's updater does. Built for Windows XP (subsystem 5.1). A fault is caught by an unhandled-exception filter. */
#include <windows.h>
#include <stdio.h>
static FILE *o;
static LONG WINAPI flt(EXCEPTION_POINTERS *x)
{
    fprintf(o, "FAULT %08lx at %p (reading %08lx)\n", x->ExceptionRecord->ExceptionCode, x->ExceptionRecord->ExceptionAddress,
            (unsigned long)x->ExceptionRecord->ExceptionInformation[1]);
    fclose(o); ExitProcess(3); return 0;
}
int main(int argc, char **argv)
{
    BYTE *peb, *pp; WORD len; WCHAR *buf;
    if (argc < 2 || !(o = fopen(argv[1], "a"))) return 1;
    SetUnhandledExceptionFilter(flt);
    __asm__ volatile("movl %%fs:0x30, %0" : "=r"(peb));
    pp = *(BYTE **)(peb + 0x10);
    len = *(WORD *)(pp + 0x38); buf = *(WCHAR **)(pp + 0x3C);
    fprintf(o, "PEB %p ProcessParameters %p Flags %08lx ImagePathName %.*ls\n", (void *)peb, (void *)pp, *(DWORD *)(pp + 8), len / 2, buf);
    fclose(o); return 0;
}
