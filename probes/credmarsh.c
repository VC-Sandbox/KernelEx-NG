/* credmarsh.c - CREDMARSH <out>: CredMarshalCredentialW / CredUnmarshalCredentialW round trips (build 208; Outlook 2010's
 * OLMAPI32 imports both). Built for NT 6.0. */
#include <windows.h>
#include <stdio.h>
typedef BOOL (WINAPI *T_M)(DWORD, PVOID, LPWSTR *); typedef BOOL (WINAPI *T_U)(LPCWSTR, DWORD *, PVOID *);
typedef BOOL (WINAPI *T_I)(LPCWSTR); typedef VOID (WINAPI *T_F)(PVOID);
static FILE *o; static int fails;
static void check(const char *w, int ok) { fprintf(o, "%-50s %s\n", w, ok ? "ok" : "FAIL"); if (!ok) fails++; }
int main(int c, char **v)
{
    HMODULE a = LoadLibraryA("ADVAPI32.DLL"); T_M m = (T_M)GetProcAddress(a, "CredMarshalCredentialW");
    T_U u = (T_U)GetProcAddress(a, "CredUnmarshalCredentialW"); T_I is = (T_I)GetProcAddress(a, "CredIsMarshaledCredentialW");
    T_F f = (T_F)GetProcAddress(a, "CredFree"); LPWSTR s = NULL; DWORD t = 0; PVOID r = NULL; int i;
    o = fopen(c > 1 ? v[1] : "CREDMARSH.TXT", "w");
    check("functions present", m && u && is && f);
    if (!(m && u && is && f)) { fclose(o); return 1; }
    {   LPCWSTR name = L"someone@example.test"; LPCWSTR in = name;
        check("marshal UsernameTargetCredential", m(2, (PVOID)&in, &s) && s && s[0] == '@' && s[1] == '@');
        if (s) { char a8[200]; WideCharToMultiByte(CP_ACP, 0, s, -1, a8, sizeof a8, NULL, NULL); fprintf(o, "  string %s\n", a8); }
        check("  CredIsMarshaledCredentialW", s && is(s));
        check("  unmarshal: type 2, same name", s && u(s, &t, &r) && t == 2 && r && !lstrcmpW(*(LPCWSTR *)r, name));
        f(r); f(s); r = NULL; s = NULL; }
    {   BYTE cert[24]; *(DWORD *)cert = 24; for (i = 0; i < 20; i++) cert[4 + i] = (BYTE)(i * 13 + 7);
        check("marshal CertCredential", m(1, cert, &s) && s && lstrlenW(s) == 30);
        check("  unmarshal: type 1, same hash", s && u(s, &t, &r) && t == 1 && !memcmp((BYTE *)r + 4, cert + 4, 20));
        f(r); f(s); r = NULL; s = NULL; }
    {   BYTE data[5] = { 1, 2, 3, 250, 0 }; struct { DWORD cb; BYTE *pb; } bb = { 5, data };
        check("marshal BinaryBlobCredential", m(3, &bb, &s) && s);
        check("  unmarshal: type 3, same bytes", s && u(s, &t, &r) && t == 3 && ((DWORD *)r)[0] == 5 && !memcmp(*(BYTE **)((BYTE *)r + 4), data, 5));
        f(r); f(s); r = NULL; s = NULL; }
    check("plain text is not marshaled", !is(L"plain"));
    check("bad characters refused", !u(L"@@C!!!!!!", &t, &r));
    fprintf(o, "%s: %d failed\n", fails ? "FAIL" : "PASS", fails); fclose(o);
    return fails;
}
