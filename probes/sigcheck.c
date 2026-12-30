/* sigcheck.c: M5 / S6 - ProcessSignaturePolicy (MicrosoftSignedOnly) as kexnt enforces it with
 * KexNG\SandboxEnforce=1: Windows 98 cannot verify signatures, so the policy is a LOCATION rule - new images only
 * from the Windows, SYSTEM and KernelEx folders; everything else fails with ERROR_INVALID_IMAGE_HASH (577) /
 * STATUS_INVALID_IMAGE_HASH, which is what NT returns for an image without a Microsoft signature. Subsystem 6.0.
 * Needs SIGDEP.DLL, SIGEARLY.DLL, SIGSYS.DLL and SIGIMP.DLL (sigdll.c) next to the exe; SIGSYS/SIGIMP are moved into
 * SYSTEM for the run (the program folder is searched first) and moved back afterwards.
 * usage: SIGCHECK <log>        SIGCHECK <log> off   (expects the policy refused: KexNG\SandboxSigPolicy=0) */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static FILE *lg; static int pass, failn;
static void check_(const char *w, int ok, DWORD a, DWORD b) { fprintf(lg, "%s %-70s (%08lx %08lx)\n", ok ? "PASS" : "FAIL", w, a, b); if (ok) pass++; else failn++; fflush(lg); }
#define check(w, expr, a, b) do { int ok_ = (expr); check_(w, ok_, (DWORD)(a), (DWORD)(b)); } while (0)
typedef BOOL (WINAPI *T_SET)(int, PVOID, SIZE_T);
typedef BOOL (WINAPI *T_GET)(HANDLE, int, PVOID, SIZE_T);
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef LONG (WINAPI *T_LDR)(PCWSTR, PULONG, USTR *, PVOID *);
#define IIH 577
#define ST_IIH 0xC0000428UL

int main(int argc, char **argv)
{
    HMODULE k = GetModuleHandleA("kernel32.dll"), nt = LoadLibraryA("ntdll.dll"), h, h2, early = NULL;
    T_SET set = (T_SET)GetProcAddress(k, "SetProcessMitigationPolicy");
    T_GET get = (T_GET)GetProcAddress(k, "GetProcessMitigationPolicy");
    T_LDR ldr = nt ? (T_LDR)GetProcAddress(nt, "LdrLoadDll") : NULL;
    char me[MAX_PATH], dir[MAX_PATH], sys[MAX_PATH], dep[MAX_PATH], ssys[MAX_PATH], simp[MAX_PATH], t[MAX_PATH], *s;
    WCHAR w[MAX_PATH]; DWORD f, e, dfe = 0; BOOL b; HANDLE fh, sec; PVOID base; USTR us; LONG st;
    if (argc < 2 || !(lg = fopen(argv[1], "w"))) return 2;
    GetModuleFileNameA(NULL, me, MAX_PATH); lstrcpyA(dir, me); if ((s = strrchr(dir, '\\'))) *s = 0;
    GetSystemDirectoryA(sys, MAX_PATH);
    sprintf(dep, "%s\\SIGDEP.DLL", dir);
    sprintf(ssys, "%s\\SIGSYS.DLL", sys); sprintf(t, "%s\\SIGSYS.DLL", dir);
    DeleteFileA(ssys); b = MoveFileA(t, ssys); check("setup: SIGSYS.DLL moved into SYSTEM", b, b, GetLastError());
    sprintf(simp, "%s\\SIGIMP.DLL", sys); sprintf(t, "%s\\SIGIMP.DLL", dir);
    DeleteFileA(simp); b = MoveFileA(t, simp); check("setup: SIGIMP.DLL (imports SIGDEP.DLL) moved into SYSTEM", b, b, GetLastError());
    check("SetProcessMitigationPolicy / GetProcessMitigationPolicy resolve", set && get, (DWORD)(ULONG_PTR)set, (DWORD)(ULONG_PTR)get);
    if (!set || !get) goto out;
    sprintf(t, "%s\\SIGEARLY.DLL", dir); early = LoadLibraryA(t);
    check("before the policy: a DLL from the program folder loads", early != NULL, (DWORD)(ULONG_PTR)early, GetLastError());
    SetLastError(0); h = LoadLibraryExA(dep, NULL, LOAD_LIBRARY_AS_DATAFILE); dfe = h ? 0 : GetLastError();
    fprintf(lg, "INFO before the policy: LOAD_LIBRARY_AS_DATAFILE of a program-folder DLL -> %p error %lu\n", (void *)h, dfe);
    if (h) FreeLibrary(h);
    f = 0xFFFF; b = get(GetCurrentProcess(), 8, &f, sizeof(f));
    check("before the policy: policy 8 reads 0", b && f == 0, b, f);
    f = 2; SetLastError(0); b = set(8, &f, sizeof(f)); e = GetLastError();
    check("StoreSignedOnly: refused (not modelled)", !b && e == ERROR_NOT_SUPPORTED, b, e);
    f = 8; SetLastError(0); b = set(8, &f, sizeof(f)); e = GetLastError();
    check("AuditMicrosoftSignedOnly: refused (not modelled)", !b && e == ERROR_NOT_SUPPORTED, b, e);
    f = 1; SetLastError(0); b = set(8, &f, sizeof(f)); e = GetLastError();
    if (argc > 2 && !strcmp(argv[2], "off")) {
        check("SandboxSigPolicy=0: MicrosoftSignedOnly refused (ERROR_NOT_SUPPORTED)", !b && e == ERROR_NOT_SUPPORTED, b, e);
        h = LoadLibraryA(dep);
        check("SandboxSigPolicy=0: program-folder DLL still loads", h != NULL, (DWORD)(ULONG_PTR)h, GetLastError());
        goto out;
    }
    check("MicrosoftSignedOnly accepted", b, b, e);
    f = 0xFFFF; b = get(GetCurrentProcess(), 8, &f, sizeof(f));
    check("policy reads MicrosoftSignedOnly", b && f == 1, b, f);
    f = 0; SetLastError(0); b = set(8, &f, sizeof(f)); e = GetLastError();
    check("cannot be turned off again", !b && e == ERROR_ACCESS_DENIED, b, e);

    SetLastError(0); h = LoadLibraryA(dep); e = GetLastError();
    check("LoadLibraryA(program folder\\SIGDEP.DLL) -> ERROR_INVALID_IMAGE_HASH", !h && e == IIH, (DWORD)(ULONG_PTR)h, e);
    SetLastError(0); h = LoadLibraryA("SIGDEP.DLL"); e = GetLastError();
    check("LoadLibraryA(\"SIGDEP.DLL\") found in program folder -> refused", !h && e == IIH, (DWORD)(ULONG_PTR)h, e);
    MultiByteToWideChar(CP_ACP, 0, dep, -1, w, MAX_PATH);
    SetLastError(0); h = LoadLibraryExW(w, NULL, 0); e = GetLastError();
    check("LoadLibraryExW(program folder DLL) -> ERROR_INVALID_IMAGE_HASH", !h && e == IIH, (DWORD)(ULONG_PTR)h, e);
    SetLastError(0); h = LoadLibraryExA(dep, NULL, LOAD_WITH_ALTERED_SEARCH_PATH); e = GetLastError();
    check("LoadLibraryExA(.., LOAD_WITH_ALTERED_SEARCH_PATH) -> refused", !h && e == IIH, (DWORD)(ULONG_PTR)h, e);
    if (ldr) {
        us.Buffer = w; us.Length = (USHORT)(lstrlenW(w) * 2); us.MaximumLength = us.Length + 2; base = NULL;
        st = ldr(NULL, NULL, &us, &base);
        check("LdrLoadDll(program folder DLL) -> STATUS_INVALID_IMAGE_HASH", (DWORD)st == ST_IIH && !base, st, (DWORD)(ULONG_PTR)base);
    } else check("LdrLoadDll resolves", 0, 0, 0);
    check("refused DLL is not loaded", GetModuleHandleA("SIGDEP.DLL") == NULL, (DWORD)(ULONG_PTR)GetModuleHandleA("SIGDEP.DLL"), 0);

    SetLastError(0); h = LoadLibraryExA(dep, NULL, LOAD_LIBRARY_AS_DATAFILE); e = GetLastError();
    check("LOAD_LIBRARY_AS_DATAFILE of it: same result as before the policy (no image)", h ? !dfe : e == dfe && e != IIH, (DWORD)(ULONG_PTR)h, e);
    if (h) FreeLibrary(h);

    SetLastError(0); h = LoadLibraryA("SIGSYS.DLL"); e = GetLastError();
    check("LoadLibraryA(\"SIGSYS.DLL\") from SYSTEM: allowed", h != NULL && GetProcAddress(h, "sigf"), (DWORD)(ULONG_PTR)h, e);
    if (h) FreeLibrary(h);
    SetLastError(0); h = LoadLibraryA(ssys); e = GetLastError();
    check("LoadLibraryA(SYSTEM full path): allowed", h != NULL, (DWORD)(ULONG_PTR)h, e);
    if (h) FreeLibrary(h);
    SetLastError(0); h = LoadLibraryA("SIGIMP.DLL"); e = GetLastError();
    check("SYSTEM DLL whose import lives in the program folder -> refused", !h && e == IIH, (DWORD)(ULONG_PTR)h, e);
    check("  and its import was not loaded", GetModuleHandleA("SIGDEP.DLL") == NULL, (DWORD)(ULONG_PTR)GetModuleHandleA("SIGDEP.DLL"), 0);
    SetLastError(0); h = LoadLibraryA("MPR.DLL"); e = GetLastError();
    check("a Windows system DLL (MPR.DLL): allowed", h != NULL, (DWORD)(ULONG_PTR)h, e);
    SetLastError(0); h = LoadLibraryA("kernel32.dll"); e = GetLastError();
    check("already-loaded kernel32: allowed", h == k, (DWORD)(ULONG_PTR)h, e);
    sprintf(t, "%s\\SIGEARLY.DLL", dir);
    SetLastError(0); h = LoadLibraryA(t); e = GetLastError();
    check("program-folder DLL loaded before the policy: same module again", early && h == early, (DWORD)(ULONG_PTR)h, e);
    if (h) FreeLibrary(h);
    SetLastError(0); h = LoadLibraryA("SIGEARLY.DLL"); e = GetLastError();
    check("  also by name", early && h == early, (DWORD)(ULONG_PTR)h, e);
    if (h) FreeLibrary(h);

    fh = CreateFileA(dep, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    SetLastError(0); sec = CreateFileMappingA(fh, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL); e = GetLastError();
    check("CreateFileMapping(SEC_IMAGE) of program-folder DLL -> refused", !sec && e == IIH, (DWORD)(ULONG_PTR)sec, e);
    if (sec) CloseHandle(sec);
    SetLastError(0); sec = CreateFileMappingA(fh, NULL, PAGE_READONLY, 0, 0, NULL); e = GetLastError();
    check("  plain data mapping of the same file: allowed", sec != NULL, (DWORD)(ULONG_PTR)sec, e);
    if (sec) CloseHandle(sec);
    CloseHandle(fh);
    fh = CreateFileA(ssys, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    SetLastError(0); sec = CreateFileMappingA(fh, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL); e = GetLastError();
    check("CreateFileMapping(SEC_IMAGE) of a SYSTEM DLL: allowed", sec != NULL, (DWORD)(ULONG_PTR)sec, e);
    if (sec) CloseHandle(sec);
    CloseHandle(fh);
    fprintf(lg, "INFO not a signature check: any file in the Windows, SYSTEM or KernelEx folder passes (sandbox tokens deny writes there)\n");
out:
    if (early) FreeLibrary(early);
    sprintf(t, "%s\\SIGSYS.DLL", dir); MoveFileA(ssys, t);
    sprintf(t, "%s\\SIGIMP.DLL", dir); MoveFileA(simp, t);
    fprintf(lg, "%d passed, %d failed\n", pass, failn);
    fclose(lg);
    return failn ? 1 : 0;
}
