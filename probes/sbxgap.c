/* sbxgap.c - SBXGAP.EXE out: three gaps seen from outside with build 220 (2026-12-29), 32-bit, needs SandboxEnforce (SBXON.REG).
 *  1 a thread with a lockdown token (all groups deny-only, restricting SID S-1-0-0) lists a folder: FindFirstFileA/W/ExA/ExW must all be refused (5) as on NT
 *  2 CreateIoCompletionPort by name from KERNEL32 in a program without a KernelEx rule: must make a port (it was Windows 98's own, error 120)
 *  3 CryptAcquireContextA / W, CryptGenRandom and RtlGenRandom must leave the thread's impersonation alone */
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
__declspec(dllexport) int KexNG_ModernProcess = 1;
static FILE *o; static int bad;
#define SAY(...) (fprintf(o, __VA_ARGS__), fflush(o))
static BOOL imp(void) { HANDLE t; BOOL r = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t); if (r) CloseHandle(t); return r; }
static void ck(const char *w, BOOL ok, DWORD e) { SAY("%s %s (error %lu)\n", ok ? "ok  " : "FAIL", w, e); if (!ok) bad++; }
static HANDLE lockdown(void)
{
    HANDLE p, r = 0, i = 0; BYTE b[4096]; DWORD n; TOKEN_GROUPS *g = (void *)b; SID_IDENTIFIER_AUTHORITY na = SECURITY_NULL_SID_AUTHORITY; SID_AND_ATTRIBUTES x = {0};
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &p)) { SAY("OpenProcessToken %lu\n", GetLastError()); return 0; }
    if (!GetTokenInformation(p, TokenGroups, g, sizeof b, &n)) g->GroupCount = 0;
    AllocateAndInitializeSid(&na, 1, 0, 0, 0, 0, 0, 0, 0, 0, &x.Sid);
    if (!CreateRestrictedToken(p, DISABLE_MAX_PRIVILEGE, g->GroupCount, g->Groups, 0, 0, 1, &x, &r)) SAY("CreateRestrictedToken %lu\n", GetLastError());
    if (r && !DuplicateTokenEx(r, TOKEN_ALL_ACCESS, 0, SecurityImpersonation, TokenImpersonation, &i)) SAY("DuplicateTokenEx %lu\n", GetLastError());
    return i;
}
static void find(const char *dir)
{
    char a[MAX_PATH], t[300]; WCHAR w[MAX_PATH]; WIN32_FIND_DATAA fa; WIN32_FIND_DATAW fw; HANDLE h; DWORD e; int k; static const char *const nm[] = { "FindFirstFileA", "FindFirstFileW", "FindFirstFileExA", "FindFirstFileExW" };
    sprintf(a, "%s\\*.*", dir); MultiByteToWideChar(CP_ACP, 0, a, -1, w, MAX_PATH);
    for (k = 0; k < 4; k++) { SetLastError(0);
        h = k == 0 ? FindFirstFileA(a, &fa) : k == 1 ? FindFirstFileW(w, &fw) : k == 2 ? FindFirstFileExA(a, FindExInfoStandard, &fa, FindExSearchNameMatch, 0, 0) : FindFirstFileExW(w, FindExInfoStandard, &fw, FindExSearchNameMatch, 0, 0);
        e = GetLastError(); sprintf(t, "%s of %s refused with a lockdown token", nm[k], dir); ck(t, h == INVALID_HANDLE_VALUE && e == 5, e); if (h != INVALID_HANDLE_VALUE) FindClose(h); }
}
int main(int c, char **v)
{
    HANDLE l, h; HMODULE k = GetModuleHandleA("KERNEL32.DLL"); FARPROC f; HCRYPTPROV p; BYTE b[16]; int i; BOOL r; DWORD e; WIN32_FIND_DATAA fa; HANDLE (WINAPI *cp)(HANDLE, HANDLE, ULONG_PTR, DWORD);
    o = fopen(c > 1 ? v[1] : "C:\\SG.TXT", "w"); if (!o) return 1;
    ck("a folder is listed without impersonation", (h = FindFirstFileA("C:\\WINDOWS\\*.*", &fa)) != INVALID_HANDLE_VALUE, GetLastError()); FindClose(h);
    f = GetProcAddress(k, "CreateIoCompletionPort"); cp = (void *)f; SetLastError(0); h = cp ? cp(INVALID_HANDLE_VALUE, 0, 0, 0) : 0; e = GetLastError(); SAY("CreateIoCompletionPort by name %p\n", f); ck("port by name", h != 0, e); if (h) CloseHandle(h);
    SetLastError(0); h = CreateIoCompletionPort(INVALID_HANDLE_VALUE, 0, 0, 0); ck("port by import", h != 0, GetLastError()); if (h) CloseHandle(h);
    if (!(l = lockdown())) { SAY("no token: SandboxEnforce off?\n"); fclose(o); return 2; }
    if (!SetThreadToken(0, l)) SAY("SetThreadToken %lu\n", GetLastError()); ck("impersonating", imp(), GetLastError()); find("C:\\WINDOWS"); find("C:\\TEMP"); find("C:");
    for (i = 0; i < 5; i++) { static const char *const n[] = { "CryptAcquireContextA", "CryptAcquireContextW", "CryptAcquireContextA again", "CryptGenRandom", "SystemFunction036" };
        if (!imp()) SetThreadToken(0, l); SetLastError(0); p = 0;
        if (i == 4) { BOOLEAN (WINAPI *g)(PVOID, ULONG) = (void *)GetProcAddress(GetModuleHandleA("ADVAPI32.DLL"), "SystemFunction036"); r = g ? g(b, 16) : 0; }
        else r = i == 1 ? CryptAcquireContextW(&p, 0, 0, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT) : CryptAcquireContextA(&p, 0, 0, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT);
        e = GetLastError(); if (i == 3) { if (!imp()) SetThreadToken(0, l); r = p && CryptGenRandom(p, 16, b); }
        SAY("%s: result %d error %lu\n", n[i], r, e); { char t[99]; sprintf(t, "still impersonating after %s", n[i]); ck(t, imp(), GetLastError()); } if (p) CryptReleaseContext(p, 0); }
    ck("still impersonating after CryptReleaseContext", imp(), GetLastError()); SetThreadToken(0, 0); SAY("%d failed\nend\n", bad); fclose(o); return bad;
}
