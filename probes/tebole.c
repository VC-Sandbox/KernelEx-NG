/* tebole.c - TEBOLE.EXE <outfile>: what Windows 98 has at NT's TEB->ReservedForOle (fs:[0F80h]).
 * The .NET 4 runtime reads fs:[0F80h] (StubHelpers::GetCOMIPFromRCW, inlined CoGetContextToken fast path) and
 * dereferences +38h when it is not NULL. Prints, for the main thread and a new thread, before and after
 * CoInitialize: the fs base (fs:[18h]), the value at fs:[0F80h], and the memory region of fs base + 0F80h.
 * Built as an NT 6 program (subsystem 6.0) so kexnt is in the process, like clr.dll. */
#include <windows.h>
#include <objbase.h>
#include <stdio.h>

static FILE *o;
static DWORD rd(DWORD off) { DWORD v; __asm__ volatile("movl %%fs:(%1), %0" : "=r"(v) : "r"(off)); return v; }
static void show(const char *what)
{
    DWORD base = rd(0x18), v = 0; MEMORY_BASIC_INFORMATION m; BOOL ok = TRUE;
    v = rd(0xF80);   /* a fault shows up in KEXCRASH_tebole.LOG */
    ZeroMemory(&m, sizeof(m)); VirtualQuery((LPCVOID)(ULONG_PTR)(base + 0xF80), &m, sizeof(m));
    fprintf(o, "%-22s tid %08lx fs base %08lx  fs:[F80] %s %08lx  region base %08lx size %08lx state %lx prot %lx\n", what,
            GetCurrentThreadId(), base, ok ? "=" : "FAULT", v, (DWORD)(ULONG_PTR)m.BaseAddress, (DWORD)m.RegionSize, m.State, m.Protect);
    if (ok && v >= 0x10000 && !IsBadReadPtr((void *)(ULONG_PTR)v, 0x40)) fprintf(o, "  [v+38h] = %08lx\n", ((DWORD *)(ULONG_PTR)v)[0x38 / 4]);
    fflush(o);
}
static DWORD WINAPI th(LPVOID p)
{
    (void)p; show("thread, before COM"); CoInitializeEx(NULL, COINIT_MULTITHREADED); show("thread, after MTA init"); CoUninitialize(); return 0;
}
int main(int argc, char **argv)
{
    HANDLE t;
    o = fopen(argc > 1 ? argv[1] : "TEBOLE.TXT", "w"); if (!o) return 1;
    show("main, before COM");
    CoInitialize(NULL); show("main, after STA init");
    t = CreateThread(NULL, 0, th, NULL, 0, NULL); WaitForSingleObject(t, 10000); CloseHandle(t);
    fclose(o); return 0;
}
