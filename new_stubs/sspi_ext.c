/* sspi_ext.c - SSPI router for modern programs (build 186): the TLS security package comes from KEXSCHAN.DLL.
 *
 * Windows 98's SECUR32.DLL has only the ANSI SSPI calls and its SChannel speaks SSL 3.0 / TLS 1.0. For modern programs
 * (kexnt gate MODERN) the SSPI names of SECUR32, SECURITY (NT's forwarder DLL; .NET's System.Net imports SSPI from
 * security.dll) and SSPICLI are published here:
 *   - the TLS package names ("Microsoft Unified Security Protocol Provider", "Schannel", "Default TLS SSP") and every
 *     credential/context handle KEXSCHAN made (dwUpper = KS_HANDLE_TAG_VALUE) go to KEXSCHAN.DLL (schannel/kexschan.c,
 *     TLS 1.2/1.3 by mbedTLS), loaded on first use;
 *   - everything else goes to Windows 98's SECUR32 (ANSI calls; EncryptMessage/DecryptMessage = its SealMessage/
 *     UnsealMessage), or fails as before for the Unicode calls Windows 98 never had (no NTLM/Kerberos in Unicode).
 * Windows 98 programs never reach this file (gate state not MODERN -> Windows 98's SECUR32), so Internet Explorer and
 * Outlook Express keep Windows 98's own SChannel. Buffers made here or in KEXSCHAN carry the KS_BUF_MAGIC tag, so
 * FreeContextBuffer can tell them from SECUR32's. */
#include "kexnt_common.h"
#define SECURITY_WIN32
#define _NO_KSECDD_IMPORT_
#include <sspi.h>
#include <wincrypt.h>
#include "schannel/kexschan.h"

void kex_trace(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);

#define K_SEC_NOPKG  ((LONG)0x80090305L)   /* SEC_E_SECPKG_NOT_FOUND */
#define K_SEC_BADH   ((LONG)0x80090301L)   /* SEC_E_INVALID_HANDLE */
#define K_SEC_UNSUP  ((LONG)0x80090302L)   /* SEC_E_UNSUPPORTED_FUNCTION */

static HMODULE g_ks;
static LONG g_ks_tried;

static HMODULE ks_mod(void)
{
    if (!g_ks && !InterlockedExchange(&g_ks_tried, 1)) {
        char path[MAX_PATH]; UINT n = GetSystemDirectoryA(path, MAX_PATH - 16);   /* SYSTEM's copy, never one beside the program */
        if (!n || n >= MAX_PATH - 16) lstrcpyA(path, "KEXSCHAN.DLL"); else lstrcatA(path, "\\KEXSCHAN.DLL");
        g_ks = LoadLibraryA(path);
        kex_trace("sspi: KEXSCHAN.DLL loaded (module, error)", (DWORD)(ULONG_PTR)g_ks, g_ks ? 0 : GetLastError(), 0, 0);
    }
    return g_ks;
}
static FARPROC ks(const char *name) { HMODULE m = ks_mod(); return m ? GetProcAddress(m, name) : NULL; }
static FARPROC w98(const char *name) { return kex_sysproc("SECUR32.DLL", name); }

/* A handle made by KEXSCHAN? (only possible once KEXSCHAN is loaded) */
static BOOL ours(PSecHandle h) { return g_ks && h && !IsBadReadPtr(h, sizeof(*h)) && h->dwUpper == KS_HANDLE_TAG_VALUE; }

/* Package names: ASCII case-insensitive (Windows 98's lstrcmpiW is not usable from kexnt itself). */
static BOOL eqw(const WCHAR *a, const char *b)
{
    for (; *a && *b; a++, b++) {
        WCHAR x = *a, y = (unsigned char)*b;
        if (x >= 'a' && x <= 'z') x -= 32;
        if (y >= 'a' && y <= 'z') y -= 32;
        if (x != y) return FALSE;
    }
    return !*a && !*b;
}
static const char *const g_tls_names[] = { "Microsoft Unified Security Protocol Provider", "Schannel", "Default TLS SSP" };
static BOOL tls_w(const WCHAR *n)
{
    int i;
    if (!n) return FALSE;
    for (i = 0; i < 3; i++) if (eqw(n, g_tls_names[i])) return TRUE;
    return FALSE;
}
static BOOL tls_a(const char *n)
{
    int i;
    if (!n) return FALSE;
    for (i = 0; i < 3; i++) if (!lstrcmpiA(n, g_tls_names[i])) return TRUE;
    return FALSE;
}

typedef LONG (WINAPI *T_ACH)(void *, void *, ULONG, PVOID, PVOID, PVOID, PVOID, PCredHandle, PTimeStamp);
typedef LONG (WINAPI *T_ISC)(PCredHandle, PCtxtHandle, void *, ULONG, ULONG, ULONG, PSecBufferDesc, ULONG, PCtxtHandle,
                             PSecBufferDesc, PULONG, PTimeStamp);
typedef LONG (WINAPI *T_ASC)(PCredHandle, PCtxtHandle, PSecBufferDesc, ULONG, ULONG, PCtxtHandle, PSecBufferDesc, PULONG, PTimeStamp);
typedef LONG (WINAPI *T_H)(PSecHandle);
typedef LONG (WINAPI *T_HB)(PSecHandle, PSecBufferDesc);
typedef LONG (WINAPI *T_HAB)(PSecHandle, ULONG, PVOID);
typedef LONG (WINAPI *T_HABN)(PSecHandle, ULONG, PVOID, ULONG);
typedef LONG (WINAPI *T_ENC)(PSecHandle, ULONG, PSecBufferDesc, ULONG);
typedef LONG (WINAPI *T_DEC)(PSecHandle, PSecBufferDesc, ULONG, PULONG);
typedef LONG (WINAPI *T_P)(PVOID);
typedef LONG (WINAPI *T_QPI)(void *, PVOID *);
typedef LONG (WINAPI *T_ENUM)(PULONG, PVOID *);
typedef LONG (WINAPI *T_HPP)(PSecHandle, PVOID *);

#define CALL_KS(type, name, ...)  do { type f_ = (type)(void *)ks(name); return f_ ? f_(__VA_ARGS__) : K_SEC_BADH; } while (0)
#define CALL_98(type, name, ...)  do { type f_ = (type)(void *)w98(name); return f_ ? f_(__VA_ARGS__) : K_SEC_UNSUP; } while (0)

/* ---------------------------------------------------------------------------------------------- credentials */
LONG KEXAPI kex_AcquireCredentialsHandleW(LPWSTR p, LPWSTR pkg, ULONG use, PVOID luid, PVOID auth, PVOID fn, PVOID arg,
                                          PCredHandle cred, PTimeStamp exp)
{
    if (tls_w(pkg)) { T_ACH f = (T_ACH)(void *)ks("AcquireCredentialsHandleW"); return f ? f(p, pkg, use, luid, auth, fn, arg, cred, exp) : K_SEC_NOPKG; }
    return K_SEC_NOPKG;                       /* no Unicode NTLM/Kerberos on Windows 98 */
}
LONG KEXAPI kex_AcquireCredentialsHandleA(LPSTR p, LPSTR pkg, ULONG use, PVOID luid, PVOID auth, PVOID fn, PVOID arg,
                                          PCredHandle cred, PTimeStamp exp)
{
    if (tls_a(pkg)) { T_ACH f = (T_ACH)(void *)ks("AcquireCredentialsHandleA"); if (f) return f(p, pkg, use, luid, auth, fn, arg, cred, exp); }
    CALL_98(T_ACH, "AcquireCredentialsHandleA", p, pkg, use, luid, auth, fn, arg, cred, exp);
}
LONG KEXAPI kex_FreeCredentialsHandle(PCredHandle h)
{
    if (ours(h)) CALL_KS(T_H, "FreeCredentialsHandle", h);
    CALL_98(T_H, "FreeCredentialsHandle", h);
}
LONG KEXAPI kex_QueryCredentialsAttributesW(PCredHandle h, ULONG a, PVOID b)
{
    if (ours(h)) CALL_KS(T_HAB, "QueryCredentialsAttributesW", h, a, b);
    return K_SEC_BADH;
}
LONG KEXAPI kex_QueryCredentialsAttributesA(PCredHandle h, ULONG a, PVOID b)
{
    if (ours(h)) CALL_KS(T_HAB, "QueryCredentialsAttributesA", h, a, b);
    CALL_98(T_HAB, "QueryCredentialsAttributesA", h, a, b);
}

/* ---------------------------------------------------------------------------------------------- contexts */
static BOOL isc_ours(PCredHandle cred, PCtxtHandle ctx)
{
    if (ctx && !IsBadReadPtr(ctx, sizeof(*ctx)) && (ctx->dwLower || ctx->dwUpper)) return ours(ctx);
    return ours(cred);
}
LONG KEXAPI kex_InitializeSecurityContextW(PCredHandle cred, PCtxtHandle ctx, LPWSTR target, ULONG req, ULONG r1, ULONG rep,
                                           PSecBufferDesc in, ULONG r2, PCtxtHandle newctx, PSecBufferDesc out, PULONG attr, PTimeStamp exp)
{
    if (isc_ours(cred, ctx)) CALL_KS(T_ISC, "InitializeSecurityContextW", cred, ctx, target, req, r1, rep, in, r2, newctx, out, attr, exp);
    return K_SEC_BADH;
}
LONG KEXAPI kex_InitializeSecurityContextA(PCredHandle cred, PCtxtHandle ctx, LPSTR target, ULONG req, ULONG r1, ULONG rep,
                                           PSecBufferDesc in, ULONG r2, PCtxtHandle newctx, PSecBufferDesc out, PULONG attr, PTimeStamp exp)
{
    if (isc_ours(cred, ctx)) CALL_KS(T_ISC, "InitializeSecurityContextA", cred, ctx, target, req, r1, rep, in, r2, newctx, out, attr, exp);
    CALL_98(T_ISC, "InitializeSecurityContextA", cred, ctx, target, req, r1, rep, in, r2, newctx, out, attr, exp);
}
LONG KEXAPI kex_AcceptSecurityContext(PCredHandle cred, PCtxtHandle ctx, PSecBufferDesc in, ULONG req, ULONG rep,
                                      PCtxtHandle newctx, PSecBufferDesc out, PULONG attr, PTimeStamp exp)
{
    if (isc_ours(cred, ctx)) CALL_KS(T_ASC, "AcceptSecurityContext", cred, ctx, in, req, rep, newctx, out, attr, exp);
    CALL_98(T_ASC, "AcceptSecurityContext", cred, ctx, in, req, rep, newctx, out, attr, exp);
}
LONG KEXAPI kex_DeleteSecurityContext(PCtxtHandle h)
{
    if (ours(h)) CALL_KS(T_H, "DeleteSecurityContext", h);
    CALL_98(T_H, "DeleteSecurityContext", h);
}
LONG KEXAPI kex_ApplyControlToken(PCtxtHandle h, PSecBufferDesc in)
{
    if (ours(h)) CALL_KS(T_HB, "ApplyControlToken", h, in);
    CALL_98(T_HB, "ApplyControlToken", h, in);
}
LONG KEXAPI kex_CompleteAuthToken(PCtxtHandle h, PSecBufferDesc in)
{
    if (ours(h)) CALL_KS(T_HB, "CompleteAuthToken", h, in);
    return K_SEC_UNSUP;
}
LONG KEXAPI kex_QueryContextAttributesW(PCtxtHandle h, ULONG a, PVOID b)
{
    if (ours(h)) CALL_KS(T_HAB, "QueryContextAttributesW", h, a, b);
    return K_SEC_BADH;
}
LONG KEXAPI kex_QueryContextAttributesA(PCtxtHandle h, ULONG a, PVOID b)
{
    if (ours(h)) CALL_KS(T_HAB, "QueryContextAttributesA", h, a, b);
    CALL_98(T_HAB, "QueryContextAttributesA", h, a, b);
}
LONG KEXAPI kex_SetContextAttributesW(PCtxtHandle h, ULONG a, PVOID b, ULONG n)
{
    if (ours(h)) CALL_KS(T_HABN, "SetContextAttributesW", h, a, b, n);
    return K_SEC_BADH;
}
LONG KEXAPI kex_SetContextAttributesA(PCtxtHandle h, ULONG a, PVOID b, ULONG n)
{
    if (ours(h)) CALL_KS(T_HABN, "SetContextAttributesA", h, a, b, n);
    return K_SEC_BADH;
}
LONG KEXAPI kex_ImpersonateSecurityContext(PCtxtHandle h)
{
    if (ours(h)) CALL_KS(T_H, "ImpersonateSecurityContext", h);
    CALL_98(T_H, "ImpersonateSecurityContext", h);
}
LONG KEXAPI kex_RevertSecurityContext(PCtxtHandle h)
{
    if (ours(h)) CALL_KS(T_H, "RevertSecurityContext", h);
    CALL_98(T_H, "RevertSecurityContext", h);
}
LONG KEXAPI kex_QuerySecurityContextToken(PCtxtHandle h, PVOID *tok)
{
    if (ours(h)) CALL_KS(T_HPP, "QuerySecurityContextToken", h, tok);
    if (tok) *tok = NULL;
    return K_SEC_UNSUP;
}

/* ---------------------------------------------------------------------------------------------- messages */
LONG KEXAPI kex_EncryptMessage(PCtxtHandle h, ULONG q, PSecBufferDesc m, ULONG s)
{
    if (ours(h)) CALL_KS(T_ENC, "EncryptMessage", h, q, m, s);
    CALL_98(T_ENC, "SealMessage", h, q, m, s);
}
LONG KEXAPI kex_DecryptMessage(PCtxtHandle h, PSecBufferDesc m, ULONG s, PULONG q)
{
    if (ours(h)) CALL_KS(T_DEC, "DecryptMessage", h, m, s, q);
    CALL_98(T_DEC, "UnsealMessage", h, m, s, q);
}
LONG KEXAPI kex_SealMessage(PCtxtHandle h, ULONG q, PSecBufferDesc m, ULONG s) { return kex_EncryptMessage(h, q, m, s); }
LONG KEXAPI kex_UnsealMessage(PCtxtHandle h, PSecBufferDesc m, ULONG s, PULONG q) { return kex_DecryptMessage(h, m, s, q); }
LONG KEXAPI kex_MakeSignature(PCtxtHandle h, ULONG q, PSecBufferDesc m, ULONG s)
{
    if (ours(h)) CALL_KS(T_ENC, "MakeSignature", h, q, m, s);
    CALL_98(T_ENC, "MakeSignature", h, q, m, s);
}
LONG KEXAPI kex_VerifySignature(PCtxtHandle h, PSecBufferDesc m, ULONG s, PULONG q)
{
    if (ours(h)) CALL_KS(T_DEC, "VerifySignature", h, m, s, q);
    CALL_98(T_DEC, "VerifySignature", h, m, s, q);
}

/* ---------------------------------------------------------------------------------------------- packages, buffers */
LONG KEXAPI kex_FreeContextBuffer(PVOID b)
{
    DWORD *p = (DWORD *)b - 2;
    if (!b) return 0;
    if (!IsBadReadPtr(p, 8) && p[0] == KS_BUF_MAGIC) { p[0] = 0; LocalFree(p); return 0; }
    CALL_98(T_P, "FreeContextBuffer", b);
}
LONG KEXAPI kex_EnumerateSecurityPackagesW(PULONG n, PVOID *info)
{
    T_ENUM f = (T_ENUM)(void *)ks("EnumerateSecurityPackagesW");
    if (f) return f(n, info);
    if (n) *n = 0;
    if (info) *info = NULL;
    return K_SEC_NOPKG;
}
LONG KEXAPI kex_QuerySecurityPackageInfoW(LPWSTR pkg, PVOID *info)
{
    if (tls_w(pkg)) { T_QPI f = (T_QPI)(void *)ks("QuerySecurityPackageInfoW"); if (f) return f(pkg, info); }
    if (info) *info = NULL;
    return K_SEC_NOPKG;
}
LONG KEXAPI kex_QuerySecurityPackageInfoA(LPSTR pkg, PVOID *info)
{
    if (tls_a(pkg)) { T_QPI f = (T_QPI)(void *)ks("QuerySecurityPackageInfoA"); if (f) return f(pkg, info); }
    CALL_98(T_QPI, "QuerySecurityPackageInfoA", pkg, info);
}

/* ---------------------------------------------------------------------------------------------- dispatch tables */
/* The table a modern program gets from InitSecurityInterfaceW/A points at the routers above (curl, Mozilla and
 * others call SSPI only through it). Unicode calls Windows 98 never had stay NULL or fail for non-TLS packages. */
static SecurityFunctionTableW g_tw;
static SecurityFunctionTableA g_ta;
PVOID KEXAPI kex_InitSecurityInterfaceW(void)
{
    if (!g_tw.dwVersion) {
        g_tw.EnumerateSecurityPackagesW = (ENUMERATE_SECURITY_PACKAGES_FN_W)(void *)kex_EnumerateSecurityPackagesW;
        g_tw.QueryCredentialsAttributesW = (QUERY_CREDENTIALS_ATTRIBUTES_FN_W)(void *)kex_QueryCredentialsAttributesW;
        g_tw.AcquireCredentialsHandleW = (ACQUIRE_CREDENTIALS_HANDLE_FN_W)(void *)kex_AcquireCredentialsHandleW;
        g_tw.FreeCredentialsHandle = (FREE_CREDENTIALS_HANDLE_FN)(void *)kex_FreeCredentialsHandle;
        g_tw.InitializeSecurityContextW = (INITIALIZE_SECURITY_CONTEXT_FN_W)(void *)kex_InitializeSecurityContextW;
        g_tw.AcceptSecurityContext = (ACCEPT_SECURITY_CONTEXT_FN)(void *)kex_AcceptSecurityContext;
        g_tw.CompleteAuthToken = (COMPLETE_AUTH_TOKEN_FN)(void *)kex_CompleteAuthToken;
        g_tw.DeleteSecurityContext = (DELETE_SECURITY_CONTEXT_FN)(void *)kex_DeleteSecurityContext;
        g_tw.ApplyControlToken = (APPLY_CONTROL_TOKEN_FN)(void *)kex_ApplyControlToken;
        g_tw.QueryContextAttributesW = (QUERY_CONTEXT_ATTRIBUTES_FN_W)(void *)kex_QueryContextAttributesW;
        g_tw.ImpersonateSecurityContext = (IMPERSONATE_SECURITY_CONTEXT_FN)(void *)kex_ImpersonateSecurityContext;
        g_tw.RevertSecurityContext = (REVERT_SECURITY_CONTEXT_FN)(void *)kex_RevertSecurityContext;
        g_tw.MakeSignature = (MAKE_SIGNATURE_FN)(void *)kex_MakeSignature;
        g_tw.VerifySignature = (VERIFY_SIGNATURE_FN)(void *)kex_VerifySignature;
        g_tw.FreeContextBuffer = (FREE_CONTEXT_BUFFER_FN)(void *)kex_FreeContextBuffer;
        g_tw.QuerySecurityPackageInfoW = (QUERY_SECURITY_PACKAGE_INFO_FN_W)(void *)kex_QuerySecurityPackageInfoW;
        g_tw.QuerySecurityContextToken = (QUERY_SECURITY_CONTEXT_TOKEN_FN)(void *)kex_QuerySecurityContextToken;
        g_tw.EncryptMessage = (ENCRYPT_MESSAGE_FN)(void *)kex_EncryptMessage;
        g_tw.DecryptMessage = (DECRYPT_MESSAGE_FN)(void *)kex_DecryptMessage;
        g_tw.SetContextAttributesW = (SET_CONTEXT_ATTRIBUTES_FN_W)(void *)kex_SetContextAttributesW;
        InterlockedExchange((LONG *)&g_tw.dwVersion, SECURITY_SUPPORT_PROVIDER_INTERFACE_VERSION_2);
    }
    return &g_tw;
}
PVOID KEXAPI kex_InitSecurityInterfaceA(void)
{
    if (!g_ta.dwVersion) {
        g_ta.EnumerateSecurityPackagesA = (ENUMERATE_SECURITY_PACKAGES_FN_A)(void *)w98("EnumerateSecurityPackagesA");
        g_ta.QueryCredentialsAttributesA = (QUERY_CREDENTIALS_ATTRIBUTES_FN_A)(void *)kex_QueryCredentialsAttributesA;
        g_ta.AcquireCredentialsHandleA = (ACQUIRE_CREDENTIALS_HANDLE_FN_A)(void *)kex_AcquireCredentialsHandleA;
        g_ta.FreeCredentialsHandle = (FREE_CREDENTIALS_HANDLE_FN)(void *)kex_FreeCredentialsHandle;
        g_ta.InitializeSecurityContextA = (INITIALIZE_SECURITY_CONTEXT_FN_A)(void *)kex_InitializeSecurityContextA;
        g_ta.AcceptSecurityContext = (ACCEPT_SECURITY_CONTEXT_FN)(void *)kex_AcceptSecurityContext;
        g_ta.CompleteAuthToken = (COMPLETE_AUTH_TOKEN_FN)(void *)kex_CompleteAuthToken;
        g_ta.DeleteSecurityContext = (DELETE_SECURITY_CONTEXT_FN)(void *)kex_DeleteSecurityContext;
        g_ta.ApplyControlToken = (APPLY_CONTROL_TOKEN_FN)(void *)kex_ApplyControlToken;
        g_ta.QueryContextAttributesA = (QUERY_CONTEXT_ATTRIBUTES_FN_A)(void *)kex_QueryContextAttributesA;
        g_ta.ImpersonateSecurityContext = (IMPERSONATE_SECURITY_CONTEXT_FN)(void *)kex_ImpersonateSecurityContext;
        g_ta.RevertSecurityContext = (REVERT_SECURITY_CONTEXT_FN)(void *)kex_RevertSecurityContext;
        g_ta.MakeSignature = (MAKE_SIGNATURE_FN)(void *)kex_MakeSignature;
        g_ta.VerifySignature = (VERIFY_SIGNATURE_FN)(void *)kex_VerifySignature;
        g_ta.FreeContextBuffer = (FREE_CONTEXT_BUFFER_FN)(void *)kex_FreeContextBuffer;
        g_ta.QuerySecurityPackageInfoA = (QUERY_SECURITY_PACKAGE_INFO_FN_A)(void *)kex_QuerySecurityPackageInfoA;
        g_ta.QuerySecurityContextToken = (QUERY_SECURITY_CONTEXT_TOKEN_FN)(void *)kex_QuerySecurityContextToken;
        g_ta.EncryptMessage = (ENCRYPT_MESSAGE_FN)(void *)kex_EncryptMessage;
        g_ta.DecryptMessage = (DECRYPT_MESSAGE_FN)(void *)kex_DecryptMessage;
        g_ta.SetContextAttributesA = (SET_CONTEXT_ATTRIBUTES_FN_A)(void *)kex_SetContextAttributesA;
        InterlockedExchange((LONG *)&g_ta.dwVersion, SECURITY_SUPPORT_PROVIDER_INTERFACE_VERSION_2);
    }
    return &g_ta;
}

/* ---------------------------------------------------------------------------------------------- certificate chains */
/* Windows 98's CRYPT32 builds the chain of a current server certificate (the roots KEXSETUP added are found) but marks
 * every element CERT_TRUST_IS_NOT_SIGNATURE_VALID: it cannot verify ECDSA or SHA-256 signatures. .NET's SslStream (and
 * any program that checks a TLS server itself) then refuses every site ("RemoteCertificateChainErrors", probes/dotnet/
 * tls48.cs: www.google.com -> NotSignatureValid on all three elements). For modern programs such elements are checked
 * again with KEXSCHAN (mbedTLS) against the next element's key (a self-signed root against its own); only when that
 * signature really verifies is the flag cleared, here and in the simple chain / chain status when no element keeps it.
 * Every other result of Windows 98's chain engine (trust, time, usage, revocation) stays as it is. */
typedef BOOL (WINAPI *T_GCC)(HCERTCHAINENGINE, PCCERT_CONTEXT, LPFILETIME, HCERTSTORE, PCERT_CHAIN_PARA, DWORD, LPVOID, PCCERT_CHAIN_CONTEXT *);
typedef BOOL (WINAPI *T_CSIG)(const BYTE *, DWORD, const BYTE *, DWORD);
BOOL KEXAPI kex_CertGetCertificateChain(HCERTCHAINENGINE eng, PCCERT_CONTEXT cert, LPFILETIME t, HCERTSTORE store,
                                        PCERT_CHAIN_PARA para, DWORD flags, LPVOID res, PCCERT_CHAIN_CONTEXT *out)
{
    static T_GCC f; T_CSIG chk; PCERT_CHAIN_CONTEXT cc; DWORD i, j, fixed = 0, left = 0;
    if (!f) f = (T_GCC)(void *)kex_sysproc("CRYPT32.DLL", "CertGetCertificateChain");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (!f(eng, cert, t, store, para, flags, res, out)) return FALSE;
    cc = (PCERT_CHAIN_CONTEXT)*out;
    if (!cc || !(cc->TrustStatus.dwErrorStatus & CERT_TRUST_IS_NOT_SIGNATURE_VALID) || !(chk = (T_CSIG)(void *)ks("KexSchanCheckSignature")))
        return TRUE;
    for (i = 0; i < cc->cChain; i++) {
        PCERT_SIMPLE_CHAIN sc = cc->rgpChain[i]; DWORD keep = 0;
        if (!sc) continue;
        for (j = 0; j < sc->cElement; j++) {
            PCERT_CHAIN_ELEMENT el = sc->rgpElement[j]; PCCERT_CONTEXT is;
            if (!el || !(el->TrustStatus.dwErrorStatus & CERT_TRUST_IS_NOT_SIGNATURE_VALID)) continue;
            is = j + 1 < sc->cElement ? sc->rgpElement[j + 1]->pCertContext : el->pCertContext;   /* last: self-signed root */
            if (is && chk(el->pCertContext->pbCertEncoded, el->pCertContext->cbCertEncoded, is->pbCertEncoded, is->cbCertEncoded)) {
                el->TrustStatus.dwErrorStatus &= ~CERT_TRUST_IS_NOT_SIGNATURE_VALID; fixed++;
            } else keep = 1;
        }
        if (!keep) sc->TrustStatus.dwErrorStatus &= ~CERT_TRUST_IS_NOT_SIGNATURE_VALID; else left++;
    }
    if (!left) cc->TrustStatus.dwErrorStatus &= ~CERT_TRUST_IS_NOT_SIGNATURE_VALID;
    kex_trace("sspi: chain signatures checked again (fixed, chains still bad, chain error)", fixed, left, cc->TrustStatus.dwErrorStatus, 0);
    return TRUE;
}
