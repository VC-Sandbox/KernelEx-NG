/* sspiw.c - SSPIW [out file]: Unicode SSPI with Windows 98's NTLM (kexnt sspi_ext.c): package list, credentials with and without an identity,
 * the first token, the names call. Built as a modern program: gcc -O2 -o SSPIW.EXE sspiw.c -lsecur32 -Wl,--major-subsystem-version,5 */
#include <windows.h>
#include <stdio.h>
#define SECURITY_WIN32
#include <security.h>
int main(int argc, char **argv)
{
    FILE *o = argc > 1 ? fopen(argv[1], "w") : stdout; PSecPkgInfoW p; ULONG n = 0, i; LONG r; CredHandle c; TimeStamp t; CtxtHandle x; int k;
    static SEC_WINNT_AUTH_IDENTITY_W id = { (USHORT *)L"eve", 3, (USHORT *)L"TESTDOM", 7, (USHORT *)L"made-up", 7, SEC_WINNT_AUTH_IDENTITY_UNICODE };
    r = EnumerateSecurityPackagesW(&n, &p); fprintf(o, "list %lx, %lu\n", r, n);
    if (!r) { for (i = 0; i < n; i++) fprintf(o, "  %ls (%ls) id %u token %lu\n", p[i].Name, p[i].Comment, p[i].wRPCID, p[i].cbMaxToken); FreeContextBuffer(p); }
    r = QuerySecurityPackageInfoW(L"NTLM", &p); fprintf(o, "query NTLM %lx %ls\n", r, r ? L"" : p->Name); if (!r) FreeContextBuffer(p);
    r = QuerySecurityPackageInfoW(L"Kerberos", &p); fprintf(o, "query Kerberos %lx\n", r);
    for (k = 0; k < 2; k++) {
        BYTE b[1024]; SecBuffer sb = { sizeof(b), SECBUFFER_TOKEN, b }; SecBufferDesc d = { SECBUFFER_VERSION, 1, &sb }; ULONG a; SecPkgContext_Sizes sz;
        r = AcquireCredentialsHandleW(NULL, L"NTLM", SECPKG_CRED_OUTBOUND, NULL, k ? &id : NULL, NULL, NULL, &c, &t); fprintf(o, "credentials%s %lx\n", k ? " (identity)" : "", r);
        if (r) continue;
        r = InitializeSecurityContextW(&c, NULL, L"HTTP/server", ISC_REQ_CONFIDENTIALITY, 0, SECURITY_NATIVE_DREP, NULL, 0, &x, &d, &a, &t);
        fprintf(o, "  first token: %lx, %lu bytes, %.7s type %lu\n", r, sb.cbBuffer, (char *)b, *(DWORD *)(b + 8));
        if (r >= 0) { LONG q = QueryContextAttributesW(&x, SECPKG_ATTR_SIZES, &sz); fprintf(o, "  sizes %lx\n", q); DeleteSecurityContext(&x); }
        FreeCredentialsHandle(&c);
    }
    fclose(o);
    return 0;
}
