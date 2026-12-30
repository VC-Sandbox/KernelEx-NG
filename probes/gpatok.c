/* gpatok.c: which implementation GetProcAddress gives a modern program for the token / desktop functions
 * (Chromium's chrome.exe resolves ADVAPI32 at run time). Prints the address and the module that contains it.
 * Subsystem 6.0. usage: GPATOK <log> */
#include <windows.h>
#include <stdio.h>
static const char *mod_of(void *p, char *b, int n)
{
    MEMORY_BASIC_INFORMATION m; b[0] = 0;
    if (p && VirtualQuery(p, &m, sizeof(m)) && m.AllocationBase) GetModuleFileNameA((HMODULE)m.AllocationBase, b, n);
    return b[0] ? b : "?";
}
int main(int argc, char **argv)
{
    static const char *const adv[] = { "OpenProcessToken", "OpenThreadToken", "DuplicateTokenEx", "DuplicateToken", "CreateRestrictedToken",
        "GetTokenInformation", "SetTokenInformation", "IsTokenRestricted", "AccessCheck", "GetSecurityInfo", "SetSecurityInfo", "SetThreadToken",
        "RevertToSelf", "ImpersonateLoggedOnUser", "CreateProcessAsUserW", 0 };
    static const char *const usr[] = { "CreateWindowStationW", "CreateDesktopW", "GetProcessWindowStation", "GetThreadDesktop", 0 };
    FILE *f; int i; char b[MAX_PATH]; HMODULE a = LoadLibraryA("advapi32.dll"), u = LoadLibraryA("user32.dll");
    if (argc < 2 || !(f = fopen(argv[1], "w"))) return 1;
    for (i = 0; adv[i]; i++) { void *p = (void *)GetProcAddress(a, adv[i]); fprintf(f, "ADVAPI32 %-26s %p %s\n", adv[i], p, mod_of(p, b, sizeof(b))); }
    for (i = 0; usr[i]; i++) { void *p = (void *)GetProcAddress(u, usr[i]); fprintf(f, "USER32   %-26s %p %s\n", usr[i], p, mod_of(p, b, sizeof(b))); }
    {   static const char *const sets[][2] = { { "api-ms-win-core-processthreads-l1-1-0.dll", "OpenProcessToken" }, { "api-ms-win-core-processthreads-l1-1-0.dll", "OpenThreadToken" },
            { "api-ms-win-security-base-l1-1-0.dll", "DuplicateTokenEx" }, { "api-ms-win-security-base-l1-1-0.dll", "CreateRestrictedToken" },
            { "api-ms-win-security-base-l1-1-0.dll", "GetTokenInformation" }, { "api-ms-win-security-base-l1-1-0.dll", "SetTokenInformation" },
            { "api-ms-win-security-provider-l1-1-0.dll", "GetSecurityInfo" }, { "kernelbase.dll", "OpenProcessToken" }, { "kernelbase.dll", "DuplicateTokenEx" }, { 0, 0 } };
        for (i = 0; sets[i][0]; i++) { HMODULE m = LoadLibraryA(sets[i][0]); void *p = m ? (void *)GetProcAddress(m, sets[i][1]) : NULL;
            fprintf(f, "%-42s %-24s module %p -> %p %s\n", sets[i][0], sets[i][1], (void *)m, p, mod_of(p, b, sizeof(b))); } }
    {   typedef BOOL (WINAPI *T_OPT)(HANDLE, DWORD, PHANDLE); typedef BOOL (WINAPI *T_DTE)(HANDLE, DWORD, void *, int, int, PHANDLE);
        T_OPT opt = (T_OPT)GetProcAddress(LoadLibraryA("api-ms-win-core-processthreads-l1-1-0.dll"), "OpenProcessToken");
        T_DTE dte = (T_DTE)GetProcAddress(LoadLibraryA("api-ms-win-security-base-l1-1-0.dll"), "DuplicateTokenEx");
        HANDLE t = NULL, d = NULL; BOOL r1 = opt ? opt(GetCurrentProcess(), TOKEN_ALL_ACCESS, &t) : 0, r2 = dte && t ? dte(t, TOKEN_ALL_ACCESS, NULL, 1, 2, &d) : 0;
        fprintf(f, "through api-ms: OpenProcessToken -> %d handle %p; DuplicateTokenEx -> %d handle %p (%s)\n", r1, t, r2, d, d && d == t ? "SAME handle: closing both closes one twice" : "new handle");
        t = NULL; d = NULL; r1 = OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &t); r2 = t ? DuplicateTokenEx(t, TOKEN_ALL_ACCESS, NULL, 1, 2, &d) : 0;
        fprintf(f, "through advapi32: OpenProcessToken -> %d handle %p; DuplicateTokenEx -> %d handle %p\n", r1, t, r2, d); }
    fprintf(f, "static import OpenProcessToken -> %p %s\n", (void *)OpenProcessToken, mod_of((void *)OpenProcessToken, b, sizeof(b)));
    fclose(f); return 0;
}
