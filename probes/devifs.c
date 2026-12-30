/* devifs.c - probe: SetupDiGetClassDevs(Ex) for a device interface class (HID, flags PRESENT|DEVICEINTERFACE) as WISPTIS.EXE asks;
 * each call guarded, faults are printed with module and offset. DEVIFS.EXE > out.txt */
#include <windows.h>
#include <stdio.h>
static DWORD fa, fc, fm;
static LONG WINAPI flt(EXCEPTION_POINTERS *e) { (void)e; return EXCEPTION_CONTINUE_SEARCH; }
#include <setjmp.h>
static jmp_buf jb;
static EXCEPTION_DISPOSITION __cdecl h(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d)
{ (void)f; (void)d; if (r->ExceptionFlags & 6) return ExceptionContinueSearch; fc = r->ExceptionCode; fa = c->Eip; fm = r->NumberParameters > 1 ? r->ExceptionInformation[1] : 0; longjmp(jb, 1); }
typedef HANDLE (WINAPI *X)(const GUID *, const void *, HWND, DWORD, HANDLE, const void *, void *);
typedef HANDLE (WINAPI *N)(const GUID *, const void *, HWND, DWORD);
static void one(const char *n, FARPROC f, int ex, DWORD fl)
{
    static const GUID hid = { 0x4D1E55B2, 0xF16F, 0x11CF, { 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };
    DWORD reg[2]; HANDLE r = NULL; MEMORY_BASIC_INFORMATION m; char mod[MAX_PATH] = "?";
    if (!f) { printf("%s: missing\n", n); return; }
    reg[0] = __readfsdword(0); reg[1] = (DWORD)h; __writefsdword(0, (DWORD)reg);
    if (!setjmp(jb)) { SetLastError(0); r = ex ? ((X)f)(&hid, NULL, NULL, fl, NULL, NULL, NULL) : ((N)f)(&hid, NULL, NULL, fl); __writefsdword(0, reg[0]); printf("%s flags %lx: %p error %lu\n", n, fl, r, GetLastError()); }
    else { __writefsdword(0, reg[0]); if (VirtualQuery((void *)fa, &m, sizeof m)) GetModuleFileNameA(m.AllocationBase, mod, MAX_PATH); printf("%s flags %lx: EXCEPTION %08lx at %08lx (%s+%lx) address %08lx\n", n, fl, fc, fa, mod, fa - (DWORD)m.AllocationBase, fm); }
    fflush(stdout);
}
int main(void)
{
    HMODULE s = LoadLibraryA("SETUPAPI.DLL"); int i; DWORD F[] = { 0x12, 0x10, 0x2 }; (void)flt;
    for (i = 0; i < 3; i++) { one("SetupDiGetClassDevsA", GetProcAddress(s, "SetupDiGetClassDevsA"), 0, F[i]); one("SetupDiGetClassDevsExA", GetProcAddress(s, "SetupDiGetClassDevsExA"), 1, F[i]);
        one("SetupDiGetClassDevsW", GetProcAddress(s, "SetupDiGetClassDevsW"), 0, F[i]); one("SetupDiGetClassDevsExW", GetProcAddress(s, "SetupDiGetClassDevsExW"), 1, F[i]); }
    return 0;
}
