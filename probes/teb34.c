/* teb34.c - fs:[34h] is TEB.LastErrorValue on NT; Go's runtime (asmstdcall) writes 0 there before every API call and reads the
 * error from there afterwards. On Windows 98 the same place is the head of a list of KERNEL32's (memory passed to 16-bit code).
 * Mode 0: what the place holds, and whether a failed call puts its error there. Mode 1: 0 written as Go does, then
 * GetSystemDirectoryA (asks 16-bit code): does KERNEL32 crash? The fault is caught, the old value put back.  usage: TEB34 <log>
 * i686-w64-mingw32-gcc -O1 -o TEB34.EXE teb34.c -Wl,--major-subsystem-version,6 -Wl,--minor-subsystem-version,0 */
#include <windows.h>
#include <stdio.h>
#include <setjmp.h>
static jmp_buf back; static DWORD at, code, bad;
static DWORD rd(void) { DWORD v; __asm__ volatile("movl %%fs:0x34, %0" : "=r"(v)); return v; }
static void wr(DWORD v) { __asm__ volatile("movl %0, %%fs:0x34" : : "r"(v)); }
static LONG WINAPI flt(EXCEPTION_POINTERS *e)
{
    at = e->ContextRecord->Eip; code = e->ExceptionRecord->ExceptionCode; bad = e->ExceptionRecord->ExceptionInformation[1];
    e->ContextRecord->Eip = (DWORD)(ULONG_PTR)longjmp; e->ContextRecord->Esp -= 64;
    ((DWORD *)e->ContextRecord->Esp)[1] = (DWORD)(ULONG_PTR)back; ((DWORD *)e->ContextRecord->Esp)[2] = 1;
    return EXCEPTION_CONTINUE_EXECUTION;
}
int main(int argc, char **argv)
{
    FILE *o; DWORD v, w, e; char b[MAX_PATH]; volatile DWORD keep;
    if (argc < 2 || !(o = fopen(argv[1], "w"))) return 99;
    keep = v = rd(); CreateFileA("C:\\NO\\SUCH\\FILE", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL); w = rd(); e = GetLastError();
    fprintf(o, "fs:[34h] at start %08lx; after a failed CreateFile %08lx, GetLastError %lu\n", v, w, e); fflush(o);
    SetUnhandledExceptionFilter(flt);
    if (!setjmp(back)) {
        wr(0); GetSystemDirectoryA(b, sizeof(b)); v = rd(); wr(keep);
        fprintf(o, "0 written, GetSystemDirectoryA: no crash, place now %08lx\n", v);
    } else {
        wr(keep); fprintf(o, "0 written, GetSystemDirectoryA: exception %08lx at KERNEL32+%lx, address %08lx\n", code, at - (DWORD)(ULONG_PTR)GetModuleHandleA("kernel32.dll"), bad);
    }
    fclose(o); return code != 0;
}
