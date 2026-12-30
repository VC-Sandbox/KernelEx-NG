/* vsfprobe.c - probe: K-Lite's VSFilter (DirectVobSub) throws std::bad_array_new_length while it is being created on
 * Windows 98 (KernelEx-NG). Its ATL CAtlMap sizes a hash table with x87 math; a NaN result gives size 0xFFFFFFFF.
 * This probe logs the x87 state (control/status/tag words) before CoCreateInstance and, through an SEH frame of its
 * own, the x87 state saved in the CONTEXT of the first exception raised inside the filter, then exits.
 * Usage: VSFPROBE.EXE [clsid-index 0|1][a = load an api-ms shell first]. Writes C:\VSFPROBE.TXT. */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdarg.h>

DEFINE_GUID(CLSID_DVS_, 0x93A22E7A, 0x5091, 0x45EF, 0xBA, 0x61, 0x6D, 0xA2, 0x61, 0x56, 0xA5, 0xD0);
DEFINE_GUID(CLSID_DVSAuto_, 0x9852A670, 0xF845, 0x491B, 0x9B, 0xE6, 0xEB, 0xD8, 0x41, 0xB8, 0xA6, 0x13);
DEFINE_GUID(IID_IUnknown_, 0x00000000, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

static FILE *g_f;
static void say(const char *fmt, ...)
{
    va_list a; va_start(a, fmt);
    if (g_f) { vfprintf(g_f, fmt, a); fflush(g_f); }
    va_end(a);
}

static void fpustate(const char *when)
{
    unsigned char env[28];
    __asm__ volatile("fnstenv %0" : "=m"(env));
    __asm__ volatile("fldenv %0" : : "m"(env));
    say("%s: x87 control %04X status %04X tag %04X\n", when, *(unsigned short *)(env + 0), *(unsigned short *)(env + 4),
        *(unsigned short *)(env + 8));
}

static int g_seen;
static EXCEPTION_DISPOSITION __cdecl handler(EXCEPTION_RECORD *er, void *frame, CONTEXT *cx, void *dc)
{
    (void)frame; (void)dc;
    if (er->ExceptionFlags & 6) return ExceptionContinueSearch;   /* unwinding */
    say("exception %08lX at %p (flags %lX)\n", er->ExceptionCode, er->ExceptionAddress, er->ExceptionFlags);
    if (cx) {
        int i;
        say("  CONTEXT x87: control %04lX status %04lX tag %04lX  error at %08lX:%08lX\n",
            cx->FloatSave.ControlWord & 0xFFFF, cx->FloatSave.StatusWord & 0xFFFF, cx->FloatSave.TagWord & 0xFFFF,
            cx->FloatSave.ErrorSelector, cx->FloatSave.ErrorOffset);
        for (i = 0; i < 8; i++) {
            unsigned char *r = cx->FloatSave.RegisterArea + i * 10;
            say("  ST%d %02X%02X %02X%02X%02X%02X%02X%02X%02X%02X\n", i, r[9], r[8], r[7], r[6], r[5], r[4], r[3], r[2], r[1], r[0]);
        }
    }
    {   /* VSFilter's own TLS: index variable (from its TLS directory) and this thread's slot */
        HMODULE v = GetModuleHandleA("VSFILTER.DLL");
        if (v) {
            IMAGE_NT_HEADERS32 *nt = (IMAGE_NT_HEADERS32 *)((BYTE *)v + ((IMAGE_DOS_HEADER *)v)->e_lfanew);
            DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;
            if (rva) {
                IMAGE_TLS_DIRECTORY32 *td = (IMAGE_TLS_DIRECTORY32 *)((BYTE *)v + rva);
                DWORD idx = *(DWORD *)(ULONG_PTR)td->AddressOfIndex, *slots;
                __asm__ volatile("movl %%fs:0x2c, %0" : "=r"(slots));
                say("  VSFILTER at %p: TLS index variable %p = %lu, template %lu bytes + %lu zero, slot value %08lX",
                    (void *)v, (void *)(ULONG_PTR)td->AddressOfIndex, idx, td->EndAddressOfRawData - td->StartAddressOfRawData,
                    td->SizeOfZeroFill, idx < 128 ? slots[idx] : 0);
                if (idx < 128 && slots[idx] && !IsBadReadPtr((void *)(ULONG_PTR)slots[idx], 8))
                    say(", slot data %08lX %08lX", ((DWORD *)(ULONG_PTR)slots[idx])[0], ((DWORD *)(ULONG_PTR)slots[idx])[1]);
                say("\n");
            }
        }
    }
    if (++g_seen >= 1) { say("exiting after first exception\n"); if (g_f) fclose(g_f); ExitProcess(3); }
    return ExceptionContinueSearch;
}

int WINAPI WinMain(HINSTANCE hi, HINSTANCE hp, LPSTR cl, int sh)
{
    IUnknown *u = NULL; HRESULT hr; const GUID *c = (cl && *cl == '1') ? &CLSID_DVSAuto_ : &CLSID_DVS_;
    BOOL shell_first = cl && strchr(cl, 'a') != NULL;   /* "0a": an api-ms shell first, as LAV's runtime does in WMP */
    struct { void *next; void *fn; } reg;
    (void)hi; (void)hp; (void)sh;
    g_f = fopen("C:\\VSFPROBE.TXT", "w");
    say("VSFPROBE 2 - %s\n", c == &CLSID_DVS_ ? "DirectVobSub" : "DirectVobSub (auto-loading)");
    if (shell_first) say("api-ms-win-core-fibers-l1-1-1 first: %p\n", (void *)LoadLibraryA("api-ms-win-core-fibers-l1-1-1.dll"));
    CoInitialize(NULL);
    fpustate("before CoCreateInstance");
    __asm__ volatile("movl %%fs:0, %%eax\n\tmovl %%eax, %0" : "=m"(reg.next) : : "eax");
    reg.fn = (void *)handler;
    __asm__ volatile("movl %0, %%fs:0" : : "r"(&reg) : "memory");
    hr = CoCreateInstance(c, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown_, (void **)&u);
    __asm__ volatile("movl %0, %%fs:0" : : "r"(reg.next) : "memory");
    fpustate("after CoCreateInstance");
    say("CoCreateInstance hr=%08lX\n", hr);
    if (u) IUnknown_Release(u);
    CoUninitialize();
    if (g_f) fclose(g_f);
    return 0;
}
