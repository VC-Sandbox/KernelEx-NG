/* vpimg.c - VPIMG.EXE out: the protect / write / restore sequence Widevine's widevinecdm.dll runs on its own writable
 * .fptable image section (MSVC CRT helper around VirtualProtect: unlock PAGE_READWRITE, write, restore the old
 * protection, unlock again, write). Each step: VirtualProtect result, old protection, VirtualQuery after, and whether a
 * write succeeded. The section is in this program's own image (.fptable, 0x80 bytes, page-aligned start). */
#include <windows.h>
#include <stdio.h>
__attribute__((section(".fptable"))) volatile DWORD fpt[32] = { 1 };
static FILE *o;
static DWORD q(void) { MEMORY_BASIC_INFORMATION m; VirtualQuery((void *)fpt, &m, sizeof(m)); return m.Protect; }

static int wr_seh(DWORD v);
static void vp(const char *what, DWORD np, DWORD *old)
{
    DWORD o2 = 0xEEEE; BOOL r = VirtualProtect((void *)fpt, 0x80, np, &o2); DWORD e = GetLastError();
    fprintf(o, "%-26s VirtualProtect(%lx) = %d err %lu old %lx -> query %lx\n", what, np, r, r ? 0 : e, o2, q());
    if (old) *old = o2;
}
int main(int argc, char **argv)
{
    DWORD old = 0, old2 = 0;
    if (argc < 2 || !(o = fopen(argv[1], "w"))) return 1;
    fprintf(o, "fptable at %p, query at start %lx\n", (void *)fpt, q());
    vp("1 unlock", PAGE_READWRITE, &old);
    fprintf(o, "  write: %d\n", wr_seh(11));
    vp("2 restore old", old, NULL);
    vp("3 unlock again", PAGE_READWRITE, &old2);
    fprintf(o, "  write: %d\n", wr_seh(12));
    vp("4 read-only", PAGE_READONLY, NULL);
    vp("5 read-write", PAGE_READWRITE, NULL);
    fprintf(o, "  write: %d\n", wr_seh(13));
    fclose(o); return 0;
}
/* write with a structured handler written by hand (mingw has no __try) */
static volatile int g_fault;
static LONG WINAPI vh(EXCEPTION_POINTERS *x) { g_fault = 1; x->ContextRecord->Eip += 5; return EXCEPTION_CONTINUE_EXECUTION; }
static int wr_seh(DWORD v)
{
    LPTOP_LEVEL_EXCEPTION_FILTER prev = SetUnhandledExceptionFilter(vh); g_fault = 0;
    __asm__ volatile("movl %0, %%eax\n\t.byte 0xa3\n\t.long _fpt\n" :: "r"(v) : "eax", "memory");   /* mov [fpt], eax (5 bytes) */
    SetUnhandledExceptionFilter(prev);
    return !g_fault;
}
