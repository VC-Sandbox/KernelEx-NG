/* impself.c - IMPSELF.EXE out: does OpenThreadToken agree with ImpersonateSelf / SetThreadToken / RevertToSelf, as on NT? */
#include <windows.h>
#include <stdio.h>
static FILE *t; static int bad;
static void ck(int ok, const char *n) { fprintf(t, "%s %s (error %lu)\n", ok ? "PASS" : "FAIL", n, GetLastError()); bad += !ok; }
static int has(void) { HANDLE h = NULL; BOOL r; SetLastError(0); r = OpenThreadToken(GetCurrentThread(), TOKEN_ALL_ACCESS, TRUE, &h); if (r && h) CloseHandle(h); return r && h; }
static DWORD WINAPI th(void *p) { int r = has(); if (p) ImpersonateSelf(SecurityImpersonation); return r; }
static DWORD run(void *p) { DWORD id, c; HANDLE h = CreateThread(NULL, 0, th, p, 0, &id); WaitForSingleObject(h, 10000); GetExitCodeThread(h, &c); CloseHandle(h); return c; }
int main(int c, char **v)
{
    HANDLE h = NULL, d = NULL; BYTE b[256]; DWORD n = 0; int i, k = 0; t = fopen(v[1], "w");
    ck(!has() && GetLastError() == ERROR_NO_TOKEN, "no token at first");
    ck(ImpersonateSelf(SecurityImpersonation), "ImpersonateSelf"); ck(OpenThreadToken(GetCurrentThread(), TOKEN_ALL_ACCESS, TRUE, &h) && h, "OpenThreadToken after it");
    ck(GetTokenInformation(h, TokenUser, b, sizeof b, &n) && n, "its TokenUser"); ck(DuplicateTokenEx(h, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &d) && d, "DuplicateTokenEx");
    ck(!run(NULL), "another thread is not impersonating");
    ck(RevertToSelf(), "RevertToSelf"); ck(!has() && GetLastError() == ERROR_NO_TOKEN, "no token after it");
    ck(SetThreadToken(NULL, d), "SetThreadToken(token)"); ck(has(), "OpenThreadToken after it"); ck(SetThreadToken(NULL, NULL), "SetThreadToken(NULL)"); ck(!has(), "no token after it");
    for (i = 0; i < 200; i++) k += run((void *)1) != 0;
    ck(!k, "200 threads that ended while impersonating leave nothing behind"); ck(ImpersonateSelf(SecurityImpersonation) && has(), "still works after them"); RevertToSelf();
    fprintf(t, "failed %d\n", bad); fclose(t); return bad;
}
