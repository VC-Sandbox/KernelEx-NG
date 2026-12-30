/* acgcheck.c: M5 / S6 - Arbitrary Code Guard (ProcessDynamicCodePolicy) as kexnt enforces it with
 * KexNG\SandboxEnforce=1: at the API level only (Windows 98 paging has no NX bit). Each case states NT's documented
 * result under ProhibitDynamicCode (ERROR_DYNAMIC_CODE_BLOCKED / STATUS_DYNAMIC_CODE_BLOCKED); the last case records
 * the gap honestly: code written into ordinary memory still runs. Subsystem 6.0.
 * usage: ACGCHECK <log>        ACGCHECK <log> off   (expects the policy refused: KexNG\SandboxACG=0) */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static FILE *lg; static int pass, failn;
static void check_(const char *w, int ok, DWORD a, DWORD b) { fprintf(lg, "%s %-70s (%08lx %08lx)\n", ok ? "PASS" : "FAIL", w, a, b); if (ok) pass++; else failn++; fflush(lg); }
#define check(w, expr, a, b) do { int ok_ = (expr); check_(w, ok_, (DWORD)(a), (DWORD)(b)); } while (0)
typedef BOOL (WINAPI *T_SET)(int, PVOID, SIZE_T);
typedef BOOL (WINAPI *T_GET)(HANDLE, int, PVOID, SIZE_T);
typedef LONG (WINAPI *T_NTA)(HANDLE, PVOID *, ULONG_PTR, PSIZE_T, ULONG, ULONG);
typedef LONG (WINAPI *T_NTP)(HANDLE, PVOID *, PSIZE_T, ULONG, PULONG);
typedef LONG (WINAPI *T_NTM)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG);
#define DCB 1655
#define ST_DCB 0xC0000604UL

static int __attribute__((noinline)) code_here(int x) { return x * 3 + 1; }

int main(int argc, char **argv)
{
    HMODULE k = GetModuleHandleA("kernel32.dll"), nt = LoadLibraryA("ntdll.dll");
    T_SET set = (T_SET)GetProcAddress(k, "SetProcessMitigationPolicy");
    T_GET get = (T_GET)GetProcAddress(k, "GetProcessMitigationPolicy");
    T_NTA nta = nt ? (T_NTA)GetProcAddress(nt, "NtAllocateVirtualMemory") : NULL;
    T_NTP ntp = nt ? (T_NTP)GetProcAddress(nt, "NtProtectVirtualMemory") : NULL;
    T_NTM ntm = nt ? (T_NTM)GetProcAddress(nt, "NtMapViewOfSection") : NULL;
    DWORD f, e, old; BYTE *p, *rwx, *rw; BOOL b; HANDLE sec; void *v;
    if (argc < 2 || !(lg = fopen(argv[1], "w"))) return 2;
    check("SetProcessMitigationPolicy / GetProcessMitigationPolicy resolve", set && get, (DWORD)(ULONG_PTR)set, (DWORD)(ULONG_PTR)get);
    if (!set || !get) goto out;
    rwx = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    check("before ACG: executable allocation allowed", rwx != NULL, (DWORD)(ULONG_PTR)rwx, GetLastError());
    f = 0xFFFF; b = get(GetCurrentProcess(), 2, &f, sizeof(f));
    check("before ACG: policy reads 0", b && f == 0, b, f);
    if (argc > 2 && !strcmp(argv[2], "optout")) {   /* ProhibitDynamicCode + AllowThreadOptOut (Chromium's browser process) */
        typedef BOOL (WINAPI *T_STI)(HANDLE, int, LPVOID, DWORD); typedef BOOL (WINAPI *T_GTI)(HANDLE, int, LPVOID, DWORD);
        T_STI sti = (T_STI)GetProcAddress(k, "SetThreadInformation"); T_GTI gti = (T_GTI)GetProcAddress(k, "GetThreadInformation");
        DWORD one = 1, zero = 0, got = 9;
        check("SetThreadInformation / GetThreadInformation resolve", sti && gti, (DWORD)(ULONG_PTR)sti, (DWORD)(ULONG_PTR)gti);
        if (!sti || !gti) goto out;
        f = 3; SetLastError(0); b = set(2, &f, sizeof(f)); e = GetLastError();
        check("ProhibitDynamicCode + AllowThreadOptOut accepted", b, b, e);
        f = 0xFFFF; b = get(GetCurrentProcess(), 2, &f, sizeof(f));
        check("policy reads 3", b && f == 3, b, f);
        SetLastError(0); p = VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_EXECUTE_READWRITE); e = GetLastError();
        check("thread not opted out: RWX allocation blocked", !p && e == DCB, (DWORD)(ULONG_PTR)p, e);
        b = sti(GetCurrentThread(), 2, &one, sizeof(one));
        check("SetThreadInformation(ThreadDynamicCodePolicy, 1) on this thread", b, b, GetLastError());
        b = gti(GetCurrentThread(), 2, &got, sizeof(got));
        check("GetThreadInformation reads the opt-out", b && got == 1, b, got);
        SetLastError(0); p = VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_EXECUTE_READWRITE); e = GetLastError();
        check("opted-out thread: RWX allocation allowed", p != NULL, (DWORD)(ULONG_PTR)p, e);
        if (p) { ((BYTE *)p)[0] = 0xB8; *(DWORD *)((BYTE *)p + 1) = 42; ((BYTE *)p)[5] = 0xC3;
                 check("opted-out thread: generated code runs", ((int (*)(void))p)() == 42, 0, 0); VirtualFree(p, 0, MEM_RELEASE); }
        b = sti(GetCurrentThread(), 2, &zero, sizeof(zero));
        SetLastError(0); p = VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_EXECUTE_READWRITE); e = GetLastError();
        check("opt-out cleared: RWX allocation blocked again", b && !p && e == DCB, b, e);
        goto out;
    }
    f = 2; SetLastError(0); b = set(2, &f, sizeof(f)); e = GetLastError();
    check("AllowThreadOptOut alone: accepted, nothing prohibited (as NT)", b, b, e);
    SetLastError(0); p = VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_EXECUTE_READ); e = GetLastError();
    check("AllowThreadOptOut alone: executable allocation still allowed", p != NULL, (DWORD)(ULONG_PTR)p, e);
    f = 1; SetLastError(0); b = set(2, &f, sizeof(f)); e = GetLastError();
    if (argc > 2 && !strcmp(argv[2], "off")) {
        check("SandboxACG=0: ProhibitDynamicCode refused (ERROR_NOT_SUPPORTED)", !b && e == ERROR_NOT_SUPPORTED, b, e);
        p = VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_EXECUTE_READ);
        check("SandboxACG=0: executable allocation still allowed", p != NULL, (DWORD)(ULONG_PTR)p, GetLastError());
        goto out;
    }
    check("ProhibitDynamicCode accepted", b, b, e);
    f = 0xFFFF; b = get(GetCurrentProcess(), 2, &f, sizeof(f));
    check("policy reads ProhibitDynamicCode", b && f == 1, b, f);
    f = 0; SetLastError(0); b = set(2, &f, sizeof(f)); e = GetLastError();
    check("cannot be turned off again", !b && e == ERROR_ACCESS_DENIED, b, e);

    SetLastError(0); p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE); e = GetLastError();
    check("VirtualAlloc RWX -> ERROR_DYNAMIC_CODE_BLOCKED", !p && e == DCB, (DWORD)(ULONG_PTR)p, e);
    SetLastError(0); p = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_EXECUTE_READ); e = GetLastError();
    check("VirtualAlloc reserve RX -> ERROR_DYNAMIC_CODE_BLOCKED", !p && e == DCB, (DWORD)(ULONG_PTR)p, e);
    rw = VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    check("VirtualAlloc RW allowed", rw != NULL, (DWORD)(ULONG_PTR)rw, GetLastError());
    SetLastError(0); b = VirtualProtect(rw, 4096, PAGE_EXECUTE_READ, &old); e = GetLastError();
    check("VirtualProtect data -> RX blocked", !b && e == DCB, b, e);
    SetLastError(0); b = VirtualProtect(rw, 4096, PAGE_EXECUTE_READWRITE, &old); e = GetLastError();
    check("VirtualProtect data -> RWX blocked", !b && e == DCB, b, e);
    b = VirtualProtect(rw, 4096, PAGE_READONLY, &old);
    check("VirtualProtect data -> R allowed", b, b, GetLastError());
    SetLastError(0); b = VirtualProtect((void *)code_here, 16, PAGE_READWRITE, &old); e = GetLastError();
    check("VirtualProtect own .text -> RW blocked", !b && e == DCB, b, e);
    SetLastError(0); b = VirtualProtect((void *)code_here, 16, PAGE_EXECUTE_READWRITE, &old); e = GetLastError();
    check("VirtualProtect own .text -> RWX blocked", !b && e == DCB, b, e);
    b = VirtualProtect((void *)code_here, 16, PAGE_EXECUTE_READ, &old);
    check("VirtualProtect own .text -> RX (no change) allowed", b, b, GetLastError());
    check("own code still runs", code_here(4) == 13, 0, 0);
    if (rwx) { SetLastError(0); b = VirtualProtect(rwx, 4096, PAGE_READWRITE, &old); e = GetLastError();
        check("VirtualProtect earlier RWX block -> RW blocked (executable code)", !b && e == DCB, b, e); }
    if (rwx) { BYTE *again; VirtualFree(rwx, 0, MEM_RELEASE);
        again = VirtualAlloc(rwx, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        b = again && VirtualProtect(again, 4096, PAGE_READWRITE, &old);
        check("released code block: same address reused as data, RW allowed", b, (DWORD)(ULONG_PTR)again, GetLastError());
        if (again) VirtualFree(again, 0, MEM_RELEASE); }

    sec = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE, 0, 65536, NULL);
    if (!sec) sec = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 65536, NULL);
    check("pagefile section created", sec != NULL, (DWORD)(ULONG_PTR)sec, GetLastError());
    SetLastError(0); v = MapViewOfFile(sec, FILE_MAP_READ | 0x20 /* FILE_MAP_EXECUTE */, 0, 0, 0); e = GetLastError();
    check("MapViewOfFile FILE_MAP_EXECUTE of data section blocked", !v && e == DCB, (DWORD)(ULONG_PTR)v, e);
    v = MapViewOfFile(sec, FILE_MAP_WRITE, 0, 0, 0);
    check("MapViewOfFile FILE_MAP_WRITE allowed", v != NULL, (DWORD)(ULONG_PTR)v, GetLastError());
    if (v) UnmapViewOfFile(v);

    if (nta) { PVOID base = NULL; SIZE_T sz = 4096; LONG st = nta(GetCurrentProcess(), &base, 0, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READ);
        check("NtAllocateVirtualMemory RX -> STATUS_DYNAMIC_CODE_BLOCKED", (DWORD)st == ST_DCB, st, (DWORD)(ULONG_PTR)base); }
    else check("NtAllocateVirtualMemory resolves", 0, 0, 0);
    if (ntp && rw) { PVOID base = rw + 4096; SIZE_T sz = 4096; ULONG o = 0; LONG st = ntp(GetCurrentProcess(), &base, &sz, PAGE_EXECUTE_READ, &o);
        check("NtProtectVirtualMemory data -> RX: STATUS_DYNAMIC_CODE_BLOCKED", (DWORD)st == ST_DCB, st, o); }
    else check("NtProtectVirtualMemory resolves", 0, 0, 0);
    if (ntm && sec) { PVOID base = NULL; SIZE_T vs = 0; LONG st = ntm(sec, GetCurrentProcess(), &base, 0, 0, NULL, &vs, 2, 0, PAGE_EXECUTE_READ);
        check("NtMapViewOfSection RX of data section: STATUS_DYNAMIC_CODE_BLOCKED", (DWORD)st == ST_DCB, st, (DWORD)(ULONG_PTR)base); }
    else check("NtMapViewOfSection resolves", 0, 0, 0);
    if (sec) CloseHandle(sec);

    {   HMODULE m = LoadLibraryA("winmm.dll");
        check("LoadLibrary after ACG works (images are not dynamic code)", m != NULL, (DWORD)(ULONG_PTR)m, GetLastError()); }

    /* THE GAP: no NX bit on Windows 98 - code in plain read/write memory runs anyway. Recorded, not hidden. */
    if (rw) { int r; VirtualProtect(rw, 4096, PAGE_READWRITE, &old);
        rw[4096] = 0xB8; *(DWORD *)(rw + 4097) = 0x41435347; rw[4101] = 0xC3;   /* mov eax, 'GSCA'; ret */
        r = ((int (*)(void))(rw + 4096))();
        fprintf(lg, "INFO GAP: code written to RW memory %s (no NX on Windows 98; ACG here closes API routes only)\n",
                r == 0x41435347 ? "RAN - not blocked" : "did not run"); }
out:
    fprintf(lg, "TOTAL pass %d fail %d\n", pass, failn);
    fclose(lg);
    return failn ? 1 : 0;
}
