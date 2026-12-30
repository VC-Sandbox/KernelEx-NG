/* vqdead.c - VQDEAD.EXE out: VirtualQueryEx, VirtualProtectEx, ReadProcessMemory on a process that has ended (its handle still
 * open), and on processes that end meanwhile. NT: FALSE / 0. Windows 98's VirtualQueryEx and VirtualProtectEx look at the
 * process's first thread without checking that there is one: they crash while holding KERNEL32's global lock, and the whole
 * system can hang. (A "CRASHED" inside KERNEL32 with a normal answer after it is IsBadReadPtr at work.) Results are flushed line by line. Windows 6.0 program. */
#include <windows.h>
#include <stdio.h>
static FILE *o;
static LONG WINAPI veh(EXCEPTION_POINTERS *p) { if (p->ExceptionRecord->ExceptionCode == 0xC0000005) { fprintf(o, "  CRASHED at %p\n", p->ExceptionRecord->ExceptionAddress); fflush(o); } return 0; }
static HANDLE child(const char *arg, DWORD wait)
{
    STARTUPINFOA si = { sizeof(si) }; PROCESS_INFORMATION pi; char me[MAX_PATH], c[MAX_PATH + 20];
    GetModuleFileNameA(NULL, me, MAX_PATH); wsprintfA(c, "\"%s\" %s", me, arg);
    if (!CreateProcessA(NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return NULL;
    CloseHandle(pi.hThread); WaitForSingleObject(pi.hProcess, wait); return pi.hProcess;
}
int main(int argc, char **argv)
{
    HANDLE h; MEMORY_BASIC_INFORMATION m; SIZE_T r; DWORD old, e, n = 0, ok = 0, i; BOOL b; char x[4];
    if (argc == 2 && !strcmp(argv[1], "x")) return 0;
    if (argc == 2 && !strcmp(argv[1], "s")) { Sleep(150); return 0; }
    if (argc < 2 || !(o = fopen(argv[1], "w"))) return 1;
    AddVectoredExceptionHandler(1, veh);
    h = child("s", 0); Sleep(50);
    r = VirtualQueryEx(h, (void *)0x401000, &m, sizeof(m)); fprintf(o, "running: query %lu base %p state %lx\n", (DWORD)r, m.BaseAddress, m.State); fflush(o);
    WaitForSingleObject(h, 5000);
    for (i = 0; i < 40 && argc > 2; i++) {                /* race: processes that end while they are asked */
        HANDLE c = child("s", 0);
        while (WaitForSingleObject(c, 0) == WAIT_TIMEOUT) { n++; if (VirtualQueryEx(c, (void *)0x401000, &m, sizeof(m))) ok++; if (VirtualProtectEx(c, (void *)0x401000, 1, PAGE_EXECUTE_READ, &old)) ok++; Sleep(n % 3); }   /* without a pause Windows itself never lets the child end: vqrace.c */
        VirtualQueryEx(c, (void *)0x401000, &m, sizeof(m)); CloseHandle(c);
    }
    if (n) { fprintf(o, "race: %lu rounds, %lu answers\n", n, ok); fflush(o); }
    SetLastError(0); b = ReadProcessMemory(h, (void *)0x401000, x, 4, NULL); e = GetLastError(); fprintf(o, "ended: read %d error %lu\n", b, e); fflush(o);
    fprintf(o, "ended: query ...\n"); fflush(o);
    SetLastError(0); r = VirtualQueryEx(h, (void *)0x401000, &m, sizeof(m)); e = GetLastError(); fprintf(o, "ended: query %lu error %lu\n", (DWORD)r, e); fflush(o);
    SetLastError(0); b = VirtualProtectEx(h, (void *)0x401000, 1, PAGE_EXECUTE_READ, &old); e = GetLastError(); fprintf(o, "ended: protect %d error %lu\n", b, e);
    fprintf(o, "done\n"); fclose(o); return 0;
}
