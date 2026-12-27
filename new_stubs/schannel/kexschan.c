/* KEXSCHAN.DLL - a TLS 1.2 / 1.3 security package for modern programs on Windows 98 SE (KernelEx-NG).
 *
 * Windows 98's own SChannel speaks SSL 3.0 / TLS 1.0 only, so programs written for Windows 7-11 that use SSPI
 * (WinHTTP, .NET's SslStream, curl's schannel backend, ...) cannot reach today's servers. This DLL is a client-side
 * security package with the SChannel interface - "Microsoft Unified Security Protocol Provider" / "Schannel" /
 * "Default TLS SSP" through AcquireCredentialsHandle, InitializeSecurityContext, EncryptMessage, DecryptMessage,
 * QueryContextAttributes, ApplyControlToken, ... - with the TLS protocol done by mbedTLS (Apache-2.0,
 * third_party/mbedtls). Written from Microsoft's public SSPI/SChannel documentation; no Microsoft code.
 *
 * Who gets it: kexnt.dll routes the SECUR32 / SECURITY / SSPICLI SSPI names of modern programs here for the TLS
 * package names and for handles made here (sspi_ext.c). Windows 98's SECUR32.DLL and SCHANNEL.DLL are not touched,
 * so Internet Explorer, Outlook Express and every other native 9x program keep using Windows 98's own provider.
 * WinHTTP (stubs/winhttp/) uses this package through its InitSecurityInterfaceW table, as Windows layers WinHTTP on
 * SChannel.
 *
 * Server certificates: unless the caller asks for manual validation (SCH_CRED_MANUAL_CRED_VALIDATION,
 * ISC_REQ_MANUAL_CRED_VALIDATION), the chain is verified against the certificates of the system ROOT store, read
 * through CRYPT32 (KEXSETUP adds Mozilla's root list there), and the host name is checked against the certificate.
 * Revocation (SCH_CRED_REVOCATION_CHECK_*, libcurl's default): OCSP or CRL over plain HTTP, checked and cached
 * (revoke.c); CRYPT_E_REVOKED / CRYPT_E_REVOCATION_OFFLINE / CRYPT_E_NO_REVOCATION_CHECK as SChannel reports them, the
 * last two unless SCH_CRED_IGNORE_REVOCATION_OFFLINE / SCH_CRED_IGNORE_NO_REVOCATION_CHECK.
 * Not supported: the server side (AcceptSecurityContext), client certificates, renegotiation.
 *
 * Diagnostics: HKLM\Software\KernelEx\KexNG "SchannelLog" (DWORD) 1 = one line per handshake/error, 2-5 = plus
 * mbedTLS debug output of that level, in %windir%\KEXSCHAN.LOG. */
#define WIN32_LEAN_AND_MEAN
#define SECURITY_WIN32
#define _NO_KSECDD_IMPORT_
#define SCHANNEL_USE_BLACKLISTS
#include <windows.h>
#include <wincrypt.h>
#include <subauth.h>
#include <sspi.h>
#include <schannel.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <wchar.h>
#include <stdlib.h>
#include <time.h>

#include "mbedtls/ssl.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/error.h"
#include "mbedtls/debug.h"
#include "mbedtls/threading.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/platform_util.h"
#include "psa/crypto.h"

#include "kexschan.h"
#include "kexschan_int.h"

/* ------------------------------------------------------------------------------------------------ status codes */
#define S_OK_                  ((SECURITY_STATUS)0x00000000L)
#define S_CONTINUE             ((SECURITY_STATUS)0x00090312L)   /* SEC_I_CONTINUE_NEEDED */
#define S_CONTEXT_EXPIRED      ((SECURITY_STATUS)0x00090317L)   /* SEC_I_CONTEXT_EXPIRED */
#define S_INCOMPLETE           ((SECURITY_STATUS)0x80090318L)   /* SEC_E_INCOMPLETE_MESSAGE */
#define S_NOMEM                ((SECURITY_STATUS)0x80090300L)   /* SEC_E_INSUFFICIENT_MEMORY */
#define S_BADHANDLE            ((SECURITY_STATUS)0x80090301L)   /* SEC_E_INVALID_HANDLE */
#define S_UNSUPPORTED          ((SECURITY_STATUS)0x80090302L)   /* SEC_E_UNSUPPORTED_FUNCTION */
#define S_TARGET_UNKNOWN       ((SECURITY_STATUS)0x80090303L)
#define S_INTERNAL             ((SECURITY_STATUS)0x80090304L)   /* SEC_E_INTERNAL_ERROR */
#define S_NOPKG                ((SECURITY_STATUS)0x80090305L)   /* SEC_E_SECPKG_NOT_FOUND */
#define S_INVALID_TOKEN        ((SECURITY_STATUS)0x80090308L)   /* SEC_E_INVALID_TOKEN */
#define S_NO_CREDENTIALS       ((SECURITY_STATUS)0x8009030EL)   /* SEC_E_NO_CREDENTIALS */
#define S_MESSAGE_ALTERED      ((SECURITY_STATUS)0x8009030FL)
#define S_BUFFER_TOO_SMALL     ((SECURITY_STATUS)0x80090321L)   /* SEC_E_BUFFER_TOO_SMALL */
#define S_WRONG_PRINCIPAL      ((SECURITY_STATUS)0x80090322L)
#define S_UNTRUSTED_ROOT       ((SECURITY_STATUS)0x80090325L)
#define S_ILLEGAL_MESSAGE      ((SECURITY_STATUS)0x80090326L)
#define S_CERT_UNKNOWN         ((SECURITY_STATUS)0x80090327L)
#define S_CERT_EXPIRED         ((SECURITY_STATUS)0x80090328L)
#define S_DECRYPT_FAILURE      ((SECURITY_STATUS)0x80090330L)
#define S_ALGORITHM_MISMATCH   ((SECURITY_STATUS)0x80090331L)
#define S_UNSUPPORTED_PROTO    ((SECURITY_STATUS)0x80090311L)   /* SEC_E_NO_AUTHENTICATING_AUTHORITY - no TLS version */
#define S_CERT_WRONG_USAGE     ((SECURITY_STATUS)0x80090349L)
#define S_INVALID_PARAMETER    ((SECURITY_STATUS)0x8009035DL)
#define S_REVOKED              ((SECURITY_STATUS)0x80092010L)   /* CRYPT_E_REVOKED */
#define S_NO_REVOCATION_CHECK  ((SECURITY_STATUS)0x80092012L)   /* CRYPT_E_NO_REVOCATION_CHECK */
#define S_REVOCATION_OFFLINE   ((SECURITY_STATUS)0x80092013L)   /* CRYPT_E_REVOCATION_OFFLINE */

#define KS_CRED_MAGIC  0x44524353u   /* 'SCRD' */
#define KS_CTX_MAGIC   0x58544353u   /* 'SCTX' */

#define TLS_MAX_PLAIN  16384

/* ------------------------------------------------------------------------------------------------ logging */
CRITICAL_SECTION ks_lock;
#define g_lock ks_lock
static int g_log = -1;
static char g_logpath[MAX_PATH];

static void log_init(void)
{
    HKEY k; DWORD v = 0, n = sizeof(v);
    if (g_log >= 0) return;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
        if (RegQueryValueExA(k, "SchannelLog", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 0;
        RegCloseKey(k);
    }
    if (v) {
        UINT l = GetWindowsDirectoryA(g_logpath, MAX_PATH - 16);
        if (!l || l >= MAX_PATH - 16) lstrcpyA(g_logpath, "C:\\");
        else if (g_logpath[l - 1] != '\\') lstrcatA(g_logpath, "\\");
        lstrcatA(g_logpath, "KEXSCHAN.LOG");
    }
    g_log = (int)v;
}

void ks_log(const char *fmt, ...)
{
    char buf[1024], mod[MAX_PATH], *m; int n; va_list ap; HANDLE f; DWORD w; SYSTEMTIME st;
    if (g_log <= 0) return;
    GetLocalTime(&st);
    GetModuleFileNameA(NULL, mod, sizeof(mod)); m = strrchr(mod, '\\'); m = m ? m + 1 : mod;
    n = _snprintf(buf, sizeof(buf) - 3, "%02d:%02d:%02d.%03d %s %lx: ", st.wHour, st.wMinute, st.wSecond,
                  st.wMilliseconds, m, (unsigned long)GetCurrentThreadId());
    if (n < 0) n = 0;
    va_start(ap, fmt);
    {   int k = _vsnprintf(buf + n, sizeof(buf) - 3 - n, fmt, ap); n = k < 0 ? (int)sizeof(buf) - 3 : n + k; }
    va_end(ap);
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) n--;
    buf[n++] = '\r'; buf[n++] = '\n';
    f = CreateFileA(g_logpath, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    SetFilePointer(f, 0, NULL, FILE_END); WriteFile(f, buf, n, &w, NULL); CloseHandle(f);
}

#define klog ks_log
static void mbed_debug(void *p, int level, const char *file, int line, const char *str)
{
    const char *b = strrchr(file, '/'); (void)p; (void)level;
    klog("  mbedtls %s:%d %s", b ? b + 1 : file, line, str);
}

static const char *errstr(int ret, char *buf, size_t n) { mbedtls_strerror(ret, buf, n); return buf; }

/* ------------------------------------------------------------------------------------------------ platform glue */
/* Windows 98's MSVCRT has neither gmtime_s, _time64 nor vsnprintf_s. */
long long kexschan_time(long long *t)
{
    FILETIME ft; ULONGLONG v; long long s;
    GetSystemTimeAsFileTime(&ft);
    v = ((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    s = (long long)(v / 10000000ULL) - 11644473600LL;
    if (t) *t = s;
    return s;
}

struct tm *mbedtls_platform_gmtime_r(const mbedtls_time_t *tt, struct tm *tm_buf)
{
    ULONGLONG v; FILETIME ft; SYSTEMTIME st; static const int cum[12] = {0,31,59,90,120,151,181,212,243,273,304,334};
    if (*tt < 0) return NULL;
    v = ((ULONGLONG)*tt + 11644473600ULL) * 10000000ULL;
    ft.dwLowDateTime = (DWORD)v; ft.dwHighDateTime = (DWORD)(v >> 32);
    if (!FileTimeToSystemTime(&ft, &st)) return NULL;
    memset(tm_buf, 0, sizeof(*tm_buf));
    tm_buf->tm_year = st.wYear - 1900; tm_buf->tm_mon = st.wMonth - 1; tm_buf->tm_mday = st.wDay;
    tm_buf->tm_hour = st.wHour; tm_buf->tm_min = st.wMinute; tm_buf->tm_sec = st.wSecond; tm_buf->tm_wday = st.wDayOfWeek;
    tm_buf->tm_yday = cum[st.wMonth - 1] + st.wDay - 1 +
        (st.wMonth > 2 && ((st.wYear % 4 == 0 && st.wYear % 100) || st.wYear % 400 == 0));
    return tm_buf;
}

int vsnprintf_s(char *s, size_t n, size_t count, const char *fmt, va_list ap)
{
    int r; (void)count;
    if (!s || !n) return -1;
    r = _vsnprintf(s, n, fmt, ap);
    if (r < 0 || (size_t)r >= n) { s[n - 1] = 0; return -1; }
    return r;
}

/* Entropy: CryptoAPI's RNG (Windows 98's base provider). */
int mbedtls_hardware_poll(void *data, unsigned char *output, size_t len, size_t *olen)
{
    static HCRYPTPROV prov;
    (void)data; *olen = 0;
    if (!prov) {
        HCRYPTPROV p = 0;
        if (!CryptAcquireContextA(&p, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT) &&
            !CryptAcquireContextA(&p, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT | CRYPT_NEWKEYSET))
            return MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
        if (InterlockedCompareExchange((LONG *)&prov, (LONG)p, 0) != 0) CryptReleaseContext(p, 0);
    }
    if (!CryptGenRandom(prov, (DWORD)len, output)) return MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
    *olen = len;
    return 0;
}

static void mx_init(mbedtls_threading_mutex_t *m) { InitializeCriticalSection((CRITICAL_SECTION *)m->cs); m->valid = 1; }
static void mx_free(mbedtls_threading_mutex_t *m) { if (m->valid) { DeleteCriticalSection((CRITICAL_SECTION *)m->cs); m->valid = 0; } }
static int mx_lock(mbedtls_threading_mutex_t *m)
{ if (!m->valid) return MBEDTLS_ERR_THREADING_BAD_INPUT_DATA; EnterCriticalSection((CRITICAL_SECTION *)m->cs); return 0; }
static int mx_unlock(mbedtls_threading_mutex_t *m)
{ if (!m->valid) return MBEDTLS_ERR_THREADING_BAD_INPUT_DATA; LeaveCriticalSection((CRITICAL_SECTION *)m->cs); return 0; }

/* ------------------------------------------------------------------------------------------------ globals */
static int g_ready;                       /* 1 = RNG + PSA up, -1 = failed */
static mbedtls_entropy_context g_entropy;
static mbedtls_ctr_drbg_context g_drbg;
static mbedtls_x509_crt g_roots;          /* trust anchors from the ROOT store */
static int g_roots_n = -1;
static DWORD g_roots_tick;

static int global_init(void);
int ks_global_init(void) { return global_init(); }      /* revoke.c: called without a TLS connection */
static int global_init(void)
{
    int r; char e[128];
    if (g_ready) return g_ready > 0;
    EnterCriticalSection(&g_lock);
    if (!g_ready) {
        mbedtls_entropy_init(&g_entropy);
        mbedtls_ctr_drbg_init(&g_drbg);
        if ((r = psa_crypto_init()) != PSA_SUCCESS) { klog("psa_crypto_init failed %d", r); g_ready = -1; }
        else if ((r = mbedtls_ctr_drbg_seed(&g_drbg, mbedtls_entropy_func, &g_entropy,
                                            (const unsigned char *)"KEXSCHAN", 8)) != 0) {
            klog("ctr_drbg_seed failed: %s", errstr(r, e, sizeof(e))); g_ready = -1;
        } else g_ready = 1;
    }
    LeaveCriticalSection(&g_lock);
    return g_ready > 0;
}

/* Trust anchors: every certificate of the system ROOT store that mbedTLS can parse. The store is looked at again at most
 * once a minute and read anew only when its certificate count changed (a program that adds a root keeps working without
 * a restart). An older list is never freed: contexts made before may still point at it. Caller holds g_lock. */
static mbedtls_x509_crt *g_roots_cur;
static int g_roots_count = -1;
static mbedtls_x509_crt *load_roots(void)
{
    HCERTSTORE st; PCCERT_CONTEXT c = NULL; int n = 0, bad = 0, count = 0; DWORD now = GetTickCount(); mbedtls_x509_crt *l;
    if (g_roots_cur && now - g_roots_tick < 60000) return g_roots_cur;
    g_roots_tick = now;
    if (!(st = CertOpenSystemStoreA(0, "ROOT"))) return g_roots_cur ? g_roots_cur : &g_roots;
    while ((c = CertEnumCertificatesInStore(st, c)) != NULL) count++;
    if (g_roots_cur && count == g_roots_count) { CertCloseStore(st, 0); return g_roots_cur; }
    l = g_roots_cur ? (mbedtls_x509_crt *)calloc(1, sizeof(*l)) : &g_roots;
    if (!l) { CertCloseStore(st, 0); return g_roots_cur; }
    mbedtls_x509_crt_init(l);
    while ((c = CertEnumCertificatesInStore(st, c)) != NULL) {
        if (mbedtls_x509_crt_parse_der(l, c->pbCertEncoded, c->cbCertEncoded) == 0) n++; else bad++;
    }
    CertCloseStore(st, 0);
    g_roots_cur = l; g_roots_count = count; g_roots_n = n;
    klog("ROOT store: %d certificates usable, %d not parsed", n, bad);
    return l;
}

/* ------------------------------------------------------------------------------------------------ allocations */
/* Buffers handed to the caller (freed with FreeContextBuffer): LocalAlloc with an 8-byte tag in front, so that
 * kexnt's FreeContextBuffer can tell them from Windows 98 SECUR32's own buffers. Same layout in sspi_ext.c. */
void *ks_alloc(size_t n)
{
    DWORD *p = (DWORD *)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, n + 8);
    if (!p) return NULL;
    p[0] = KS_BUF_MAGIC; p[1] = (DWORD)n;
    return p + 2;
}
int ks_owns(void *b)
{
    DWORD *p = (DWORD *)b - 2;
    return b && !IsBadReadPtr(p, 8) && p[0] == KS_BUF_MAGIC;
}
SECURITY_STATUS SEC_ENTRY FreeContextBuffer(PVOID b)
{
    DWORD *p = (DWORD *)b - 2;
    if (!b) return S_OK_;
    if (!ks_owns(b)) return S_INVALID_PARAMETER;
    p[0] = 0; LocalFree(p);
    return S_OK_;
}

/* ------------------------------------------------------------------------------------------------ objects */
typedef struct ks_cred {
    DWORD magic;
    LONG refs;
    DWORD flags;            /* SCH_CRED_* */
    DWORD protocols;        /* SP_PROT_*_CLIENT enabled */
    int min_ver, max_ver;   /* MBEDTLS_SSL_VERSION_* */
} ks_cred;

typedef struct ks_ctx {
    DWORD magic;
    CRITICAL_SECTION cs;
    ks_cred *cred;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    ULONG req;              /* ISC_REQ_* of the first call */
    int manual;             /* caller validates the certificate itself */
    int no_name_check;
    int started, done, failed, shutdown;
    SECURITY_STATUS fail_status;
    char host[256];
    const char *alpn_list[9];
    char alpn_buf[256];
    /* record feed (input) */
    const unsigned char *in; size_t in_len, in_pos;
    /* output collected from mbedTLS */
    unsigned char *out; size_t out_len, out_cap;
    HCERTSTORE peer_store;  /* server chain for SECPKG_ATTR_REMOTE_CERT_CONTEXT */
    unsigned char *chain[KS_MAX_CHAIN]; size_t chain_len[KS_MAX_CHAIN]; int chain_n;   /* the verified chain, leaf first */
    PCCERT_CONTEXT peer_leaf;
    unsigned char plain[TLS_MAX_PLAIN + 2048];
} ks_ctx;

#define KS_HANDLE_TAG KS_HANDLE_TAG_VALUE   /* 'KXSL' in dwUpper of every handle made here */

static ks_cred *cred_of(PCredHandle h)
{
    ks_cred *c;
    if (!h || h->dwUpper != KS_HANDLE_TAG) return NULL;
    c = (ks_cred *)h->dwLower;
    if (!c || IsBadReadPtr(c, sizeof(*c)) || c->magic != KS_CRED_MAGIC) return NULL;
    return c;
}
static ks_ctx *ctx_of(PCtxtHandle h)
{
    ks_ctx *c;
    if (!h || h->dwUpper != KS_HANDLE_TAG) return NULL;
    c = (ks_ctx *)h->dwLower;
    if (!c || IsBadReadPtr(c, sizeof(DWORD)) || c->magic != KS_CTX_MAGIC) return NULL;
    return c;
}
BOOL WINAPI KexSchanOwnsHandle(PSecHandle h) { return h && (cred_of(h) || ctx_of(h)); }
/* KernelEx-NG private (WinHTTP): the certificate checks after the handshake, as KEXSCHAN_CERT_* bits (kexschan.h);
 * revocation is never checked. FALSE for an unknown handle or before the handshake is done. */
BOOL WINAPI KexSchanVerifyResult(PCtxtHandle h, DWORD *flags)
{
    ks_ctx *c = ctx_of(h); uint32_t f; DWORD r = 0;
    if (!c || !flags || !c->done) return FALSE;
    f = mbedtls_ssl_get_verify_result(&c->ssl);
    if (f & (MBEDTLS_X509_BADCERT_NOT_TRUSTED | MBEDTLS_X509_BADCERT_MISSING | MBEDTLS_X509_BADCERT_SKIP_VERIFY)) r |= KEXSCHAN_CERT_UNKNOWN_CA;
    if (f & (MBEDTLS_X509_BADCERT_EXPIRED | MBEDTLS_X509_BADCERT_FUTURE)) r |= KEXSCHAN_CERT_DATE;
    if ((f & MBEDTLS_X509_BADCERT_CN_MISMATCH) && !c->no_name_check) r |= KEXSCHAN_CERT_NAME;
    if (f & (MBEDTLS_X509_BADCERT_KEY_USAGE | MBEDTLS_X509_BADCERT_EXT_KEY_USAGE | MBEDTLS_X509_BADCERT_NS_CERT_TYPE)) r |= KEXSCHAN_CERT_USAGE;
    if (f & MBEDTLS_X509_BADCERT_REVOKED) r |= KEXSCHAN_CERT_REVOKED;
    if (f & ~(uint32_t)(MBEDTLS_X509_BADCERT_NOT_TRUSTED | MBEDTLS_X509_BADCERT_MISSING | MBEDTLS_X509_BADCERT_SKIP_VERIFY |
              MBEDTLS_X509_BADCERT_EXPIRED | MBEDTLS_X509_BADCERT_FUTURE | MBEDTLS_X509_BADCERT_CN_MISMATCH |
              MBEDTLS_X509_BADCERT_KEY_USAGE | MBEDTLS_X509_BADCERT_EXT_KEY_USAGE | MBEDTLS_X509_BADCERT_NS_CERT_TYPE |
              MBEDTLS_X509_BADCERT_REVOKED)) r |= KEXSCHAN_CERT_OTHER;
    *flags = r;
    return TRUE;
}

static void cred_release(ks_cred *c)
{
    if (c && InterlockedDecrement(&c->refs) == 0) { c->magic = 0; HeapFree(GetProcessHeap(), 0, c); }
}

static void set_expiry(PTimeStamp ts) { if (ts) { ts->LowPart = 0xFFFFFFFF; ts->HighPart = 0x7FFFFFFF; } }

/* ------------------------------------------------------------------------------------------------ package info */
static const WCHAR W_UNISP[] = L"Microsoft Unified Security Protocol Provider";
static const WCHAR W_SCHANNEL[] = L"Schannel";
static const WCHAR W_DEFTLS[] = L"Default TLS SSP";
static const WCHAR W_COMMENT[] = L"Schannel Security Package";
static const char A_UNISP[] = "Microsoft Unified Security Protocol Provider";
static const char A_SCHANNEL[] = "Schannel";
static const char A_DEFTLS[] = "Default TLS SSP";
static const char A_COMMENT[] = "Schannel Security Package";
#define PKG_CAPS  (SECPKG_FLAG_INTEGRITY | SECPKG_FLAG_PRIVACY | SECPKG_FLAG_CONNECTION | SECPKG_FLAG_MULTI_REQUIRED | \
                   SECPKG_FLAG_EXTENDED_ERROR | SECPKG_FLAG_IMPERSONATION | SECPKG_FLAG_ACCEPT_WIN32_NAME | \
                   SECPKG_FLAG_STREAM | SECPKG_FLAG_MUTUAL_AUTH | SECPKG_FLAG_APPCONTAINER_PASSTHROUGH)
#define PKG_MAXTOKEN 0x6000
#define PKG_RPCID    14     /* UNISP_RPC_ID */

static int pkg_index_w(const WCHAR *n)
{
    if (!n) return -1;
    if (!_wcsicmp(n, W_UNISP)) return 0;
    if (!_wcsicmp(n, W_SCHANNEL)) return 1;
    if (!_wcsicmp(n, W_DEFTLS)) return 2;
    return -1;
}
static int pkg_index_a(const char *n)
{
    if (!n) return -1;
    if (!lstrcmpiA(n, A_UNISP)) return 0;
    if (!lstrcmpiA(n, A_SCHANNEL)) return 1;
    if (!lstrcmpiA(n, A_DEFTLS)) return 2;
    return -1;
}
BOOL WINAPI KexSchanIsPackageW(const WCHAR *n) { return pkg_index_w(n) >= 0; }
BOOL WINAPI KexSchanIsPackageA(const char *n) { return pkg_index_a(n) >= 0; }

static const WCHAR *pkg_wname(int i) { return i == 1 ? W_SCHANNEL : i == 2 ? W_DEFTLS : W_UNISP; }
static const char *pkg_aname(int i) { return i == 1 ? A_SCHANNEL : i == 2 ? A_DEFTLS : A_UNISP; }

/* One block: SecPkgInfoW[count] followed by the strings. */
static SecPkgInfoW *make_info_w(int first, int count)
{
    size_t sz = count * sizeof(SecPkgInfoW); int i; SecPkgInfoW *pi; WCHAR *s;
    for (i = 0; i < count; i++) sz += ((int)wcslen(pkg_wname(first + i)) + 1 + (int)wcslen(W_COMMENT) + 1) * sizeof(WCHAR);
    if (!(pi = (SecPkgInfoW *)ks_alloc(sz))) return NULL;
    s = (WCHAR *)(pi + count);
    for (i = 0; i < count; i++) {
        pi[i].fCapabilities = PKG_CAPS; pi[i].wVersion = 1; pi[i].wRPCID = PKG_RPCID; pi[i].cbMaxToken = PKG_MAXTOKEN;
        pi[i].Name = s; wcscpy(s, pkg_wname(first + i)); s += (int)wcslen(s) + 1;
        pi[i].Comment = s; wcscpy(s, W_COMMENT); s += (int)wcslen(s) + 1;
    }
    return pi;
}
static SecPkgInfoA *make_info_a(int first, int count)
{
    size_t sz = count * sizeof(SecPkgInfoA); int i; SecPkgInfoA *pi; char *s;
    for (i = 0; i < count; i++) sz += lstrlenA(pkg_aname(first + i)) + 1 + lstrlenA(A_COMMENT) + 1;
    if (!(pi = (SecPkgInfoA *)ks_alloc(sz))) return NULL;
    s = (char *)(pi + count);
    for (i = 0; i < count; i++) {
        pi[i].fCapabilities = PKG_CAPS; pi[i].wVersion = 1; pi[i].wRPCID = PKG_RPCID; pi[i].cbMaxToken = PKG_MAXTOKEN;
        pi[i].Name = s; lstrcpyA(s, pkg_aname(first + i)); s += lstrlenA(s) + 1;
        pi[i].Comment = s; lstrcpyA(s, A_COMMENT); s += lstrlenA(s) + 1;
    }
    return pi;
}

SECURITY_STATUS SEC_ENTRY EnumerateSecurityPackagesW(PULONG n, PSecPkgInfoW *info)
{
    if (!n || !info) return S_INVALID_PARAMETER;
    if (!(*info = make_info_w(0, 3))) { *n = 0; return S_NOMEM; }
    *n = 3; return S_OK_;
}
SECURITY_STATUS SEC_ENTRY EnumerateSecurityPackagesA(PULONG n, PSecPkgInfoA *info)
{
    if (!n || !info) return S_INVALID_PARAMETER;
    if (!(*info = make_info_a(0, 3))) { *n = 0; return S_NOMEM; }
    *n = 3; return S_OK_;
}
SECURITY_STATUS SEC_ENTRY QuerySecurityPackageInfoW(SEC_WCHAR *name, PSecPkgInfoW *info)
{
    int i = pkg_index_w(name);
    if (!info) return S_INVALID_PARAMETER;
    *info = NULL;
    if (i < 0) return S_NOPKG;
    return (*info = make_info_w(i, 1)) ? S_OK_ : S_NOMEM;
}
SECURITY_STATUS SEC_ENTRY QuerySecurityPackageInfoA(SEC_CHAR *name, PSecPkgInfoA *info)
{
    int i = pkg_index_a(name);
    if (!info) return S_INVALID_PARAMETER;
    *info = NULL;
    if (i < 0) return S_NOPKG;
    return (*info = make_info_a(i, 1)) ? S_OK_ : S_NOMEM;
}

/* ------------------------------------------------------------------------------------------------ credentials */
static SECURITY_STATUS acquire(int pkg, ULONG use, void *auth, PCredHandle out, PTimeStamp exp)
{
    ks_cred *c; DWORD prot = 0, flags = 0, ver = 0, disabled = 0;
    log_init();
    if (pkg < 0) return S_NOPKG;
    if (!out) return S_INVALID_PARAMETER;
    if (!(use & SECPKG_CRED_OUTBOUND)) { klog("AcquireCredentialsHandle: inbound (server) credentials not supported"); return S_UNSUPPORTED; }
    if (!global_init()) return S_INTERNAL;
    if (auth) {
        if (IsBadReadPtr(auth, 4)) return S_INVALID_PARAMETER;
        ver = *(DWORD *)auth;
        if (ver == SCH_CREDENTIALS_VERSION) {
            SCH_CREDENTIALS *sc = (SCH_CREDENTIALS *)auth; DWORD i;
            flags = sc->dwFlags;
            if (sc->cCreds) klog("AcquireCredentialsHandle: %lu client certificate(s) ignored (not supported)", sc->cCreds);
            for (i = 0; i < sc->cTlsParameters && sc->pTlsParameters; i++)
                if (!sc->pTlsParameters[i].cAlpnIds) disabled |= sc->pTlsParameters[i].grbitDisabledProtocols;
        } else if (ver >= 1 && ver <= SCHANNEL_CRED_VERSION) {
            SCHANNEL_CRED *sc = (SCHANNEL_CRED *)auth;
            flags = sc->dwFlags; prot = sc->grbitEnabledProtocols;
            if (sc->cCreds) klog("AcquireCredentialsHandle: %lu client certificate(s) ignored (not supported)", sc->cCreds);
        } else { klog("AcquireCredentialsHandle: unknown credential version %lu", ver); return S_UNKNOWN_CREDENTIALS_; }
    }
    if (!(c = (ks_cred *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*c)))) return S_NOMEM;
    if (!prot) prot = SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_3_CLIENT;   /* system default */
    prot &= ~disabled;
    c->magic = KS_CRED_MAGIC; c->refs = 1; c->flags = flags; c->protocols = prot;
    c->min_ver = (prot & SP_PROT_TLS1_2_CLIENT) ? MBEDTLS_SSL_VERSION_TLS1_2 :
                 (prot & SP_PROT_TLS1_3_CLIENT) ? MBEDTLS_SSL_VERSION_TLS1_3 : 0;
    c->max_ver = (prot & SP_PROT_TLS1_3_CLIENT) ? MBEDTLS_SSL_VERSION_TLS1_3 :
                 (prot & SP_PROT_TLS1_2_CLIENT) ? MBEDTLS_SSL_VERSION_TLS1_2 : 0;
    if (!c->min_ver && (prot & (SP_PROT_TLS1_0_CLIENT | SP_PROT_TLS1_1_CLIENT | SP_PROT_SSL3_CLIENT))) {
        /* Only TLS 1.0/1.1/SSL 3 asked for: offer TLS 1.2 anyway (what a Windows 10 with those disabled would fail);
         * programs that pin an old version list usually just never updated it. */
        c->min_ver = c->max_ver = MBEDTLS_SSL_VERSION_TLS1_2;
        klog("AcquireCredentialsHandle: only pre-1.2 protocols asked for (%lx) - using TLS 1.2", prot);
    }
    if (!c->min_ver) { c->magic = 0; HeapFree(GetProcessHeap(), 0, c); klog("AcquireCredentialsHandle: no TLS version left (%lx)", prot); return S_ALGORITHM_MISMATCH; }
    out->dwLower = (ULONG_PTR)c; out->dwUpper = KS_HANDLE_TAG;
    set_expiry(exp);
    klog("AcquireCredentialsHandle pkg %d ver %lu flags %lx protocols %lx -> %p", pkg, ver, flags, prot, (void *)c);
    return S_OK_;
}

SECURITY_STATUS SEC_ENTRY AcquireCredentialsHandleW(SEC_WCHAR *principal, SEC_WCHAR *package, ULONG use, PVOID luid,
    PVOID auth, SEC_GET_KEY_FN fn, PVOID arg, PCredHandle cred, PTimeStamp exp)
{ (void)principal; (void)luid; (void)fn; (void)arg; return acquire(pkg_index_w(package), use, auth, cred, exp); }
SECURITY_STATUS SEC_ENTRY AcquireCredentialsHandleA(SEC_CHAR *principal, SEC_CHAR *package, ULONG use, PVOID luid,
    PVOID auth, SEC_GET_KEY_FN fn, PVOID arg, PCredHandle cred, PTimeStamp exp)
{ (void)principal; (void)luid; (void)fn; (void)arg; return acquire(pkg_index_a(package), use, auth, cred, exp); }

SECURITY_STATUS SEC_ENTRY FreeCredentialsHandle(PCredHandle h)
{
    ks_cred *c = cred_of(h);
    if (!c) return S_BADHANDLE;
    h->dwLower = h->dwUpper = 0;
    cred_release(c);
    return S_OK_;
}

static SECURITY_STATUS query_cred(PCredHandle h, ULONG attr, void *buf)
{
    ks_cred *c = cred_of(h);
    if (!c) return S_BADHANDLE;
    if (!buf) return S_INVALID_PARAMETER;
    switch (attr) {
    case SECPKG_ATTR_SUPPORTED_PROTOCOLS: ((SecPkgCred_SupportedProtocols *)buf)->grbitProtocol = c->protocols; return S_OK_;
    case SECPKG_ATTR_CIPHER_STRENGTHS:
        ((SecPkgCred_CipherStrengths *)buf)->dwMinimumCipherStrength = 128;
        ((SecPkgCred_CipherStrengths *)buf)->dwMaximumCipherStrength = 256; return S_OK_;
    case SECPKG_ATTR_SUPPORTED_ALGS: {
        static const ALG_ID algs[] = { CALG_AES_128, CALG_AES_256, CALG_SHA_256, CALG_SHA_384, CALG_ECDH_EPHEM,
                                       CALG_ECDSA, CALG_RSA_KEYX, CALG_RSA_SIGN, CALG_DH_EPHEM };
        ALG_ID *a = (ALG_ID *)ks_alloc(sizeof(algs));
        if (!a) return S_NOMEM;
        memcpy(a, algs, sizeof(algs));
        ((SecPkgCred_SupportedAlgs *)buf)->cSupportedAlgs = sizeof(algs) / sizeof(algs[0]);
        ((SecPkgCred_SupportedAlgs *)buf)->palgSupportedAlgs = a;
        return S_OK_;
    }
    default: return S_UNSUPPORTED;
    }
}
SECURITY_STATUS SEC_ENTRY QueryCredentialsAttributesW(PCredHandle h, ULONG attr, PVOID buf) { return query_cred(h, attr, buf); }
SECURITY_STATUS SEC_ENTRY QueryCredentialsAttributesA(PCredHandle h, ULONG attr, PVOID buf) { return query_cred(h, attr, buf); }

/* ------------------------------------------------------------------------------------------------ BIO */
static int bio_send(void *p, const unsigned char *buf, size_t len)
{
    ks_ctx *c = (ks_ctx *)p;
    if (c->out_len + len > c->out_cap) {
        size_t cap = c->out_cap ? c->out_cap : 4096; unsigned char *n;
        while (cap < c->out_len + len) cap *= 2;
        if (!(n = (unsigned char *)realloc(c->out, cap))) return MBEDTLS_ERR_SSL_ALLOC_FAILED;
        c->out = n; c->out_cap = cap;
    }
    memcpy(c->out + c->out_len, buf, len); c->out_len += len;
    return (int)len;
}
static int bio_recv(void *p, unsigned char *buf, size_t len)
{
    ks_ctx *c = (ks_ctx *)p; size_t n;
    if (!c->in || c->in_pos >= c->in_len) return MBEDTLS_ERR_SSL_WANT_READ;
    n = c->in_len - c->in_pos; if (n > len) n = len;
    memcpy(buf, c->in + c->in_pos, n); c->in_pos += n;
    return (int)n;
}

/* Bytes of whole TLS records at the start of buf (mbedTLS only ever gets whole records, so nothing of a partial record
 * stays inside it when we answer SEC_E_INCOMPLETE_MESSAGE; *need = bytes still missing for the next record). */
static size_t whole_records(const unsigned char *b, size_t n, size_t *need)
{
    size_t pos = 0;
    *need = 0;
    while (pos < n) {
        size_t rl;
        if (n - pos < 5) { *need = 5 - (n - pos); break; }
        rl = 5 + ((size_t)b[pos + 3] << 8 | b[pos + 4]);
        if (n - pos < rl) { *need = rl - (n - pos); break; }
        pos += rl;
    }
    return pos;
}

/* ------------------------------------------------------------------------------------------------ helpers */
static SecBuffer *find_buf(PSecBufferDesc d, ULONG type)
{
    ULONG i;
    if (!d || !d->pBuffers) return NULL;
    for (i = 0; i < d->cBuffers; i++) if ((d->pBuffers[i].BufferType & ~SECBUFFER_ATTRMASK) == type) return &d->pBuffers[i];
    return NULL;
}

static SECURITY_STATUS map_tls_error(int r)
{
    switch (r) {
    case MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE: return S_ALGORITHM_MISMATCH;
    case MBEDTLS_ERR_SSL_BAD_PROTOCOL_VERSION: return S_UNSUPPORTED_PROTO;
    case MBEDTLS_ERR_SSL_INVALID_MAC: return S_DECRYPT_FAILURE;
    case MBEDTLS_ERR_SSL_ALLOC_FAILED: return S_NOMEM;
    case MBEDTLS_ERR_X509_CERT_VERIFY_FAILED: return S_UNTRUSTED_ROOT;
    default: return S_ILLEGAL_MESSAGE;
    }
}

/* Certificate check after the handshake (automatic validation). */
static SECURITY_STATUS check_cert(ks_ctx *c)
{
    uint32_t f = mbedtls_ssl_get_verify_result(&c->ssl);
    DWORD cf = c->cred->flags;
    char info[512];
    if (c->no_name_check) f &= ~MBEDTLS_X509_BADCERT_CN_MISMATCH;
    if (f) {
        mbedtls_x509_crt_verify_info(info, sizeof(info), "", f);
        { char *q; for (q = info; *q; q++) if (*q == '\n') *q = ';'; }
        klog("certificate of %s not accepted (flags %lx): %s", c->host, (unsigned long)f, info);
        if (f & MBEDTLS_X509_BADCERT_REVOKED) return S_REVOKED;
        if (f & (MBEDTLS_X509_BADCERT_NOT_TRUSTED | MBEDTLS_X509_BADCERT_MISSING | MBEDTLS_X509_BADCERT_SKIP_VERIFY))
            return S_UNTRUSTED_ROOT;
        if (f & (MBEDTLS_X509_BADCERT_EXPIRED | MBEDTLS_X509_BADCERT_FUTURE)) return S_CERT_EXPIRED;
        if (f & MBEDTLS_X509_BADCERT_CN_MISMATCH) return S_WRONG_PRINCIPAL;
        if (f & (MBEDTLS_X509_BADCERT_KEY_USAGE | MBEDTLS_X509_BADCERT_EXT_KEY_USAGE | MBEDTLS_X509_BADCERT_NS_CERT_TYPE))
            return S_CERT_WRONG_USAGE;
        return S_CERT_UNKNOWN;
    }
    if (cf & (SCH_CRED_REVOCATION_CHECK_END_CERT | SCH_CRED_REVOCATION_CHECK_CHAIN | SCH_CRED_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT)) {
        int i, r, n = c->chain_n;
        for (i = 0; i < n; i++) if (!c->chain[i]) n = i;
        r = ks_revocation(c->chain, c->chain_len, n, (cf & SCH_CRED_REVOCATION_CHECK_END_CERT) &&
                          !(cf & (SCH_CRED_REVOCATION_CHECK_CHAIN | SCH_CRED_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT)) ? 1 : 2);
        klog("revocation check for %s (flags %lx, %d certificates): %s", c->host, cf, n,
             r == KS_REV_GOOD ? "good" : r == KS_REV_REVOKED ? "REVOKED" : r == KS_REV_OFFLINE ? "offline" : "no information");
        if (r == KS_REV_REVOKED) return S_REVOKED;
        if (r == KS_REV_OFFLINE && !(cf & SCH_CRED_IGNORE_REVOCATION_OFFLINE)) return S_REVOCATION_OFFLINE;
        if (r == KS_REV_NONE && !(cf & SCH_CRED_IGNORE_NO_REVOCATION_CHECK)) return S_NO_REVOCATION_CHECK;
    }
    return S_OK_;
}

static void ctx_free(ks_ctx *c)
{
    if (!c) return;
    c->magic = 0;
    mbedtls_ssl_free(&c->ssl);
    mbedtls_ssl_config_free(&c->conf);
    free(c->out);
    if (c->peer_leaf) CertFreeCertificateContext(c->peer_leaf);
    if (c->peer_store) CertCloseStore(c->peer_store, 0);
    { int i; for (i = 0; i < KS_MAX_CHAIN; i++) free(c->chain[i]); }
    DeleteCriticalSection(&c->cs);
    cred_release(c->cred);
    mbedtls_platform_zeroize(c, sizeof(*c));
    HeapFree(GetProcessHeap(), 0, c);
}

/* ALPN list from a SECBUFFER_APPLICATION_PROTOCOLS input buffer (SEC_APPLICATION_PROTOCOLS). */
static void take_alpn(ks_ctx *c, PSecBufferDesc in)
{
    SecBuffer *b = find_buf(in, SECBUFFER_APPLICATION_PROTOCOLS);
    const unsigned char *p, *end; size_t used = 0; int n = 0;
    if (!b || !b->pvBuffer || b->cbBuffer < 4) return;
    p = (const unsigned char *)b->pvBuffer; end = p + b->cbBuffer;
    {   ULONG total = *(const ULONG *)p; p += 4; if ((size_t)(end - p) > total) end = p + total; }
    while (end - p >= 6) {
        ULONG ext = *(const ULONG *)p; USHORT ls = *(const USHORT *)(p + 4);
        const unsigned char *q = p + 6, *qe = q + ls;
        if (qe > end) break;
        if (ext == SecApplicationProtocolNegotiationExt_ALPN) {
            while (q < qe && n < 8) {
                unsigned l = *q++;
                if (!l || q + l > qe || used + l + 1 > sizeof(c->alpn_buf)) break;
                memcpy(c->alpn_buf + used, q, l); c->alpn_buf[used + l] = 0;
                c->alpn_list[n++] = c->alpn_buf + used; used += l + 1; q += l;
            }
        }
        p = qe;
    }
    c->alpn_list[n] = NULL;
    if (n) mbedtls_ssl_conf_alpn_protocols(&c->conf, c->alpn_list);
}

static int is_ip_literal(const char *h)
{
    int dots = 0, digits = 1;
    if (strchr(h, ':')) return 1;   /* IPv6 */
    for (; *h; h++) { if (*h == '.') dots++; else if (*h < '0' || *h > '9') digits = 0; }
    return digits && dots == 3;
}

/* mbedTLS calls this for every certificate of the chain it verified, from the trust anchor down to the server's
 * (depth 0): keep a copy for the revocation check. */
static int chain_cb(void *p, mbedtls_x509_crt *crt, int depth, uint32_t *flags)
{
    ks_ctx *c = (ks_ctx *)p;
    (void)flags;
    if (depth >= 0 && depth < KS_MAX_CHAIN && crt && crt->raw.p) {
        free(c->chain[depth]);
        if ((c->chain[depth] = (unsigned char *)malloc(crt->raw.len)) != NULL) { memcpy(c->chain[depth], crt->raw.p, crt->raw.len); c->chain_len[depth] = crt->raw.len; }
        if (depth + 1 > c->chain_n) c->chain_n = depth + 1;
    }
    return 0;
}

static SECURITY_STATUS ctx_create(ks_cred *cr, const char *target, ULONG req, PSecBufferDesc in, ks_ctx **out)
{
    ks_ctx *c; int r; char e[128];
    if (!(c = (ks_ctx *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*c)))) return S_NOMEM;
    c->magic = KS_CTX_MAGIC;
    InitializeCriticalSection(&c->cs);
    InterlockedIncrement(&cr->refs); c->cred = cr;
    c->req = req;
    c->manual = (cr->flags & SCH_CRED_MANUAL_CRED_VALIDATION) || (req & ISC_REQ_MANUAL_CRED_VALIDATION);
    c->no_name_check = (cr->flags & SCH_CRED_NO_SERVERNAME_CHECK) != 0;
    if (target) lstrcpynA(c->host, target, sizeof(c->host));
    mbedtls_ssl_init(&c->ssl);
    mbedtls_ssl_config_init(&c->conf);
    if ((r = mbedtls_ssl_config_defaults(&c->conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                         MBEDTLS_SSL_PRESET_DEFAULT)) != 0) goto fail;
    mbedtls_ssl_conf_rng(&c->conf, mbedtls_ctr_drbg_random, &g_drbg);
    mbedtls_ssl_conf_min_tls_version(&c->conf, (mbedtls_ssl_protocol_version)cr->min_ver);
    mbedtls_ssl_conf_max_tls_version(&c->conf, (mbedtls_ssl_protocol_version)cr->max_ver);
    mbedtls_ssl_conf_renegotiation(&c->conf, MBEDTLS_SSL_RENEGOTIATION_DISABLED);
    if (g_log >= 2) { mbedtls_ssl_conf_dbg(&c->conf, mbed_debug, NULL); mbedtls_debug_set_threshold(g_log); }
    /* the chain is checked also under manual validation (the result is then only reported, KexSchanVerifyResult):
     * WinHTTP needs to know which check failed to honour its SECURITY_FLAG_IGNORE_* options */
    {   mbedtls_x509_crt *roots;
        EnterCriticalSection(&g_lock); roots = load_roots(); LeaveCriticalSection(&g_lock);
        mbedtls_ssl_conf_authmode(&c->conf, MBEDTLS_SSL_VERIFY_OPTIONAL);
        mbedtls_ssl_conf_ca_chain(&c->conf, roots, NULL);
        mbedtls_ssl_conf_verify(&c->conf, chain_cb, c); }
    take_alpn(c, in);
    if ((r = mbedtls_ssl_setup(&c->ssl, &c->conf)) != 0) goto fail;
    /* SNI + name check; NULL tells mbedTLS 3.6 that there is no name to check */
    if ((r = mbedtls_ssl_set_hostname(&c->ssl, c->host[0] ? c->host : NULL)) != 0) goto fail;
    if (!c->host[0]) c->no_name_check = 1;
    (void)is_ip_literal;
    mbedtls_ssl_set_bio(&c->ssl, c, bio_send, bio_recv, NULL);
    *out = c;
    return S_OK_;
fail:
    klog("context setup failed: %s", errstr(r, e, sizeof(e)));
    ctx_free(c);
    return r == MBEDTLS_ERR_SSL_ALLOC_FAILED ? S_NOMEM : S_INTERNAL;
}

/* Copy collected output into the caller's token buffer. */
static SECURITY_STATUS give_output(ks_ctx *c, PSecBufferDesc out, ULONG req, ULONG *ret_attr)
{
    SecBuffer *t = find_buf(out, SECBUFFER_TOKEN);
    /* curl's schannel backend passes its first output buffer as SECBUFFER_EMPTY with ISC_REQ_ALLOCATE_MEMORY;
     * SChannel fills it in as the token */
    if (!t && (req & ISC_REQ_ALLOCATE_MEMORY) && (t = find_buf(out, SECBUFFER_EMPTY)) != NULL) t->BufferType = SECBUFFER_TOKEN;
    if (!t) { SECURITY_STATUS r = c->out_len ? S_INVALID_TOKEN : S_OK_; c->out_len = 0; return r; }
    if (!c->out_len) { t->cbBuffer = 0; if (req & ISC_REQ_ALLOCATE_MEMORY) t->pvBuffer = NULL; return S_OK_; }
    if (req & ISC_REQ_ALLOCATE_MEMORY) {
        void *p = ks_alloc(c->out_len);
        if (!p) return S_NOMEM;
        memcpy(p, c->out, c->out_len);
        t->pvBuffer = p; t->cbBuffer = (ULONG)c->out_len;
        *ret_attr |= ISC_RET_ALLOCATED_MEMORY;
    } else {
        if (!t->pvBuffer || t->cbBuffer < c->out_len) { klog("output token buffer too small (%lu < %lu)", t->cbBuffer, (ULONG)c->out_len); return S_BUFFER_TOO_SMALL; }
        memcpy(t->pvBuffer, c->out, c->out_len); t->cbBuffer = (ULONG)c->out_len;
    }
    c->out_len = 0;
    return S_OK_;
}

/* ISC_RET_* = the ISC_REQ_* bits asked for (same values), as SChannel answers: curl's schannel backend fails the
 * connection unless the flags of the last call equal its request exactly - ISC_RET_ALLOCATED_MEMORY included, also when
 * that last call returned no token ("schannel: failed to setup memory allocation", Mojang's Minecraft.exe). */
static ULONG ret_flags(ULONG req)
{
    return req & (ISC_REQ_REPLAY_DETECT | ISC_REQ_SEQUENCE_DETECT | ISC_REQ_CONFIDENTIALITY | ISC_REQ_EXTENDED_ERROR |
                  ISC_REQ_STREAM | ISC_REQ_MANUAL_CRED_VALIDATION | ISC_REQ_USE_SUPPLIED_CREDS | ISC_REQ_INTEGRITY |
                  ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_MUTUAL_AUTH | ISC_REQ_CONNECTION);
}

static SECURITY_STATUS isc(PCredHandle hcred, PCtxtHandle hctx, const char *target, ULONG req, PSecBufferDesc in,
                           PCtxtHandle newh, PSecBufferDesc out, ULONG *attr, PTimeStamp exp)
{
    ks_ctx *c = NULL; int created = 0, r; SECURITY_STATUS st; ULONG ra = 0; char e[160];
    SecBuffer *tok = NULL; size_t whole = 0, need = 0;
    log_init();
    if (hctx && (hctx->dwLower || hctx->dwUpper)) {
        if (!(c = ctx_of(hctx))) return S_BADHANDLE;
    } else {
        ks_cred *cr = cred_of(hcred);
        if (!cr) return S_BADHANDLE;
        if ((st = ctx_create(cr, target, req, in, &c)) != S_OK_) return st;
        created = 1;
    }
    EnterCriticalSection(&c->cs);
    if (c->failed) { st = c->fail_status; goto done; }

    if (c->shutdown) {                 /* after ApplyControlToken(SCHANNEL_SHUTDOWN): the close_notify alert */
        c->out_len = 0;
        if (c->done) mbedtls_ssl_close_notify(&c->ssl);
        c->shutdown = 0;
        ra = ret_flags(c->req);
        st = give_output(c, out, c->req, &ra);
        if (st == S_OK_) st = S_OK_;
        goto done;
    }

    if (c->done) { st = S_OK_; ra = ret_flags(c->req); goto done; }

    if (c->started) {
        tok = find_buf(in, SECBUFFER_TOKEN);
        if (!tok || !tok->pvBuffer) { st = S_INVALID_TOKEN; goto done; }
        whole = whole_records((const unsigned char *)tok->pvBuffer, tok->cbBuffer, &need);
        if (!whole) {
            SecBuffer *m = (in->cBuffers > 1) ? &in->pBuffers[1] : NULL;
            if (m && m->BufferType == SECBUFFER_EMPTY) { m->BufferType = SECBUFFER_MISSING; m->cbBuffer = (ULONG)need; }
            st = S_INCOMPLETE; goto done;
        }
        c->in = (const unsigned char *)tok->pvBuffer; c->in_len = whole; c->in_pos = 0;
    }
    c->started = 1;
    c->out_len = 0;
    r = mbedtls_ssl_handshake(&c->ssl);
    if (r == 0) {
        c->done = 1;
        st = c->manual ? S_OK_ : check_cert(c);
        {   const char *alpn = mbedtls_ssl_get_alpn_protocol(&c->ssl);
            klog("handshake with %s done: %s %s%s%s, certificate %s -> %08lx", c->host, mbedtls_ssl_get_version(&c->ssl),
                 mbedtls_ssl_get_ciphersuite(&c->ssl), alpn ? " alpn " : "", alpn ? alpn : "",
                 c->manual ? "left to the caller" : "checked", (unsigned long)st); }
        if (st != S_OK_) { c->failed = 1; c->fail_status = st; }
    } else if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) {
        st = S_CONTINUE;
    } else {
        st = map_tls_error(r);
        klog("handshake with %s failed: -0x%04x %s -> %08lx", c->host, -r, errstr(r, e, sizeof(e)), (unsigned long)st);
        c->failed = 1; c->fail_status = st;
    }
    if (st == S_OK_ || st == S_CONTINUE) {
        SECURITY_STATUS o;
        ra = ret_flags(c->req);
        if ((o = give_output(c, out, req, &ra)) != S_OK_) { st = o; klog("InitializeSecurityContext: no usable output buffer -> %08lx", (unsigned long)o); }
        else if (tok) {            /* unprocessed bytes -> SECBUFFER_EXTRA in the second input buffer */
            size_t left = tok->cbBuffer - c->in_pos;
            if (left && in->cBuffers > 1 && in->pBuffers[1].BufferType == SECBUFFER_EMPTY) {
                in->pBuffers[1].BufferType = SECBUFFER_EXTRA; in->pBuffers[1].cbBuffer = (ULONG)left;
                in->pBuffers[1].pvBuffer = NULL;
            }
        }
    }
done:
    c->in = NULL; c->in_len = c->in_pos = 0;
    LeaveCriticalSection(&c->cs);
    if (created) {
        if (st == S_OK_ || st == S_CONTINUE) { newh->dwLower = (ULONG_PTR)c; newh->dwUpper = KS_HANDLE_TAG; }
        else { ctx_free(c); return st; }
    } else if (newh && newh != hctx) { *newh = *hctx; }
    if (attr) *attr = ra;
    set_expiry(exp);
    return st;
}

static int w2a_host(const WCHAR *w, char *a, int n)
{
    int i;
    if (!w) return 0;
    for (i = 0; w[i] && i < n - 1; i++) a[i] = w[i] < 128 ? (char)w[i] : '?';
    a[i] = 0;
    return 1;
}

SECURITY_STATUS SEC_ENTRY InitializeSecurityContextW(PCredHandle cred, PCtxtHandle ctx, SEC_WCHAR *target, ULONG req,
    ULONG r1, ULONG rep, PSecBufferDesc in, ULONG r2, PCtxtHandle newctx, PSecBufferDesc out, PULONG attr, PTimeStamp exp)
{
    char host[256];
    (void)r1; (void)rep; (void)r2;
    return isc(cred, ctx, w2a_host(target, host, sizeof(host)) ? host : NULL, req, in, newctx, out, attr, exp);
}
SECURITY_STATUS SEC_ENTRY InitializeSecurityContextA(PCredHandle cred, PCtxtHandle ctx, SEC_CHAR *target, ULONG req,
    ULONG r1, ULONG rep, PSecBufferDesc in, ULONG r2, PCtxtHandle newctx, PSecBufferDesc out, PULONG attr, PTimeStamp exp)
{
    (void)r1; (void)rep; (void)r2;
    return isc(cred, ctx, target, req, in, newctx, out, attr, exp);
}

SECURITY_STATUS SEC_ENTRY AcceptSecurityContext(PCredHandle cred, PCtxtHandle ctx, PSecBufferDesc in, ULONG req,
    ULONG rep, PCtxtHandle newctx, PSecBufferDesc out, PULONG attr, PTimeStamp exp)
{
    (void)cred; (void)ctx; (void)in; (void)req; (void)rep; (void)newctx; (void)out; (void)attr; (void)exp;
    return S_UNSUPPORTED;
}

SECURITY_STATUS SEC_ENTRY DeleteSecurityContext(PCtxtHandle h)
{
    ks_ctx *c = ctx_of(h);
    if (!c) return S_BADHANDLE;
    h->dwLower = h->dwUpper = 0;
    ctx_free(c);
    return S_OK_;
}

SECURITY_STATUS SEC_ENTRY ApplyControlToken(PCtxtHandle h, PSecBufferDesc in)
{
    ks_ctx *c = ctx_of(h); SecBuffer *t;
    if (!c) return S_BADHANDLE;
    t = find_buf(in, SECBUFFER_TOKEN);
    if (!t || !t->pvBuffer || t->cbBuffer < 4) return S_INVALID_TOKEN;
    switch (*(DWORD *)t->pvBuffer) {
    case SCHANNEL_SHUTDOWN: c->shutdown = 1; return S_OK_;
    case SCHANNEL_ALERT: return S_OK_;
    default: return S_UNSUPPORTED;
    }
}

/* ------------------------------------------------------------------------------------------------ record layout */
static void record_layout(ks_ctx *c, ULONG *hdr, ULONG *trl)
{
    int exp = mbedtls_ssl_get_record_expansion(&c->ssl);
    ULONG h = 5;
    if (mbedtls_ssl_get_version_number(&c->ssl) == MBEDTLS_SSL_VERSION_TLS1_2) {
        const char *n = mbedtls_ssl_get_ciphersuite(&c->ssl);
        if (n && (strstr(n, "-GCM-") || strstr(n, "-CCM"))) h += 8;
        else if (n && strstr(n, "-CBC-")) h += 16;
    }
    if (exp < (int)h) exp = (int)h + 64;
    *hdr = h; *trl = (ULONG)exp - h;
}

/* ------------------------------------------------------------------------------------------------ messages */
SECURITY_STATUS SEC_ENTRY EncryptMessage(PCtxtHandle h, ULONG qop, PSecBufferDesc msg, ULONG seq)
{
    ks_ctx *c = ctx_of(h); SecBuffer *bh, *bd, *bt; ULONG hl, tl; size_t done = 0; int r; SECURITY_STATUS st = S_OK_; char e[128];
    (void)qop; (void)seq;
    if (!c) return S_BADHANDLE;
    bh = find_buf(msg, SECBUFFER_STREAM_HEADER); bd = find_buf(msg, SECBUFFER_DATA); bt = find_buf(msg, SECBUFFER_STREAM_TRAILER);
    if (!bh || !bd || !bt) return S_INVALID_TOKEN;
    EnterCriticalSection(&c->cs);
    if (!c->done || c->failed) { st = c->failed ? c->fail_status : S_INVALID_TOKEN; goto out; }
    if (bd->cbBuffer > TLS_MAX_PLAIN) { st = S_BUFFER_TOO_SMALL; goto out; }
    record_layout(c, &hl, &tl);
    c->out_len = 0;
    do {
        r = mbedtls_ssl_write(&c->ssl, (const unsigned char *)bd->pvBuffer + done, bd->cbBuffer - done);
        if (r < 0) { klog("EncryptMessage: %s", errstr(r, e, sizeof(e))); st = S_INTERNAL; goto out; }
        done += r;
    } while (done < bd->cbBuffer);
    if (c->out_len < hl + bd->cbBuffer || bh->cbBuffer < hl || bt->cbBuffer < c->out_len - hl - bd->cbBuffer) {
        klog("EncryptMessage: record %lu bytes does not fit header %lu/%lu data %lu trailer %lu", (ULONG)c->out_len,
             hl, bh->cbBuffer, bd->cbBuffer, bt->cbBuffer);
        st = S_BUFFER_TOO_SMALL; goto out;
    }
    memcpy(bh->pvBuffer, c->out, hl); bh->cbBuffer = hl;
    memcpy(bd->pvBuffer, c->out + hl, bd->cbBuffer);
    tl = (ULONG)(c->out_len - hl - bd->cbBuffer);
    memcpy(bt->pvBuffer, c->out + hl + bd->cbBuffer, tl); bt->cbBuffer = tl;
out:
    c->out_len = 0;
    LeaveCriticalSection(&c->cs);
    return st;
}

SECURITY_STATUS SEC_ENTRY DecryptMessage(PCtxtHandle h, PSecBufferDesc msg, ULONG seq, PULONG qop)
{
    ks_ctx *c = ctx_of(h); SecBuffer *bd; unsigned char *p; size_t n, rl, hl = 5; int r; SECURITY_STATUS st = S_OK_; ULONG i;
    char e[128]; size_t plain = 0;
    (void)seq;
    if (qop) *qop = 0;
    if (!c) return S_BADHANDLE;
    if (!msg || msg->cBuffers < 4 || !(bd = find_buf(msg, SECBUFFER_DATA)) || !bd->pvBuffer) return S_INVALID_TOKEN;
    p = (unsigned char *)bd->pvBuffer; n = bd->cbBuffer;
    EnterCriticalSection(&c->cs);
    if (!c->done || c->failed) { st = c->failed ? c->fail_status : S_INVALID_TOKEN; goto out; }
    if (n < 5 || n < (rl = 5 + ((size_t)p[3] << 8 | p[4]))) {
        size_t need = n < 5 ? 5 - n : rl - n;
        for (i = 0; i < msg->cBuffers; i++)
            if (msg->pBuffers[i].BufferType == SECBUFFER_EMPTY) {
                msg->pBuffers[i].BufferType = SECBUFFER_MISSING; msg->pBuffers[i].cbBuffer = (ULONG)need; break; }
        st = S_INCOMPLETE; goto out;
    }
    c->in = p; c->in_len = rl; c->in_pos = 0; c->out_len = 0;
    r = mbedtls_ssl_read(&c->ssl, c->plain, sizeof(c->plain));
    if (r > 0) {
        ULONG hdr, trl; record_layout(c, &hdr, &trl);
        plain = (size_t)r;
        hl = hdr; if (hl + plain > rl) hl = rl - plain;
        memcpy(p + hl, c->plain, plain);
        mbedtls_platform_zeroize(c->plain, plain);
    } else if (r == 0 || r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
        hl = rl; plain = 0;               /* a record without application data (ticket, empty record, ...) */
    } else if (r == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
        hl = rl; plain = 0; st = S_CONTEXT_EXPIRED;
        klog("DecryptMessage: close_notify from %s", c->host);
    } else {
        klog("DecryptMessage (%s): -0x%04x %s", c->host, -r, errstr(r, e, sizeof(e)));
        st = r == MBEDTLS_ERR_SSL_INVALID_MAC ? S_DECRYPT_FAILURE : S_ILLEGAL_MESSAGE;
        goto out;
    }
    if (c->in_pos != rl) klog("DecryptMessage: mbedTLS took %lu of %lu record bytes", (ULONG)c->in_pos, (ULONG)rl);
    {   SecBuffer *b = msg->pBuffers;
        b[0].BufferType = SECBUFFER_STREAM_HEADER; b[0].pvBuffer = p; b[0].cbBuffer = (ULONG)hl;
        b[1].BufferType = SECBUFFER_DATA; b[1].pvBuffer = p + hl; b[1].cbBuffer = (ULONG)plain;
        b[2].BufferType = SECBUFFER_STREAM_TRAILER; b[2].pvBuffer = p + hl + plain; b[2].cbBuffer = (ULONG)(rl - hl - plain);
        if (n > rl) { b[3].BufferType = SECBUFFER_EXTRA; b[3].pvBuffer = p + rl; b[3].cbBuffer = (ULONG)(n - rl); }
        else { b[3].BufferType = SECBUFFER_EMPTY; b[3].pvBuffer = NULL; b[3].cbBuffer = 0; }
        for (i = 4; i < msg->cBuffers; i++)
            if (msg->pBuffers[i].BufferType != SECBUFFER_EMPTY && msg->pBuffers[i].BufferType != SECBUFFER_ALERT) {
                msg->pBuffers[i].BufferType = SECBUFFER_EMPTY; msg->pBuffers[i].cbBuffer = 0; }
    }
out:
    c->in = NULL; c->in_len = c->in_pos = 0; c->out_len = 0;
    LeaveCriticalSection(&c->cs);
    return st;
}

/* SSPI's older names for the same calls (Windows 98's SECUR32 exports these) */
SECURITY_STATUS SEC_ENTRY SealMessage(PCtxtHandle h, ULONG qop, PSecBufferDesc msg, ULONG seq) { return EncryptMessage(h, qop, msg, seq); }
SECURITY_STATUS SEC_ENTRY UnsealMessage(PCtxtHandle h, PSecBufferDesc msg, ULONG seq, PULONG qop) { return DecryptMessage(h, msg, seq, qop); }

/* ------------------------------------------------------------------------------------------------ attributes */
static void cs_algs(ks_ctx *c, ALG_ID *cipher, DWORD *cbits, ALG_ID *hash, DWORD *hbits, ALG_ID *exch, DWORD *xbits)
{
    const char *n = mbedtls_ssl_get_ciphersuite(&c->ssl);
    *cipher = 0; *cbits = 0; *hash = 0; *hbits = 0; *exch = 0; *xbits = 0;
    if (!n) return;
    if (strstr(n, "AES-128") || strstr(n, "AES_128")) { *cipher = CALG_AES_128; *cbits = 128; }
    else if (strstr(n, "AES-256") || strstr(n, "AES_256")) { *cipher = CALG_AES_256; *cbits = 256; }
    else if (strstr(n, "CHACHA20")) { *cipher = 0; *cbits = 256; }
    if (strstr(n, "SHA384")) { *hash = CALG_SHA_384; *hbits = 384; }
    else if (strstr(n, "SHA256")) { *hash = CALG_SHA_256; *hbits = 256; }
    else if (strstr(n, "SHA")) { *hash = CALG_SHA1; *hbits = 160; }
    if (mbedtls_ssl_get_version_number(&c->ssl) == MBEDTLS_SSL_VERSION_TLS1_3 || strstr(n, "ECDHE")) { *exch = CALG_ECDH_EPHEM; *xbits = 256; }
    else if (strstr(n, "DHE-")) { *exch = CALG_DH_EPHEM; *xbits = 2048; }
    else { *exch = CALG_RSA_KEYX; *xbits = 2048; }
}

/* The server's certificate as a CRYPT32 context; the chain it sent is in the context's hCertStore (callers that check
 * the chain themselves, like .NET, take the intermediates from there). The store stays open while the security context
 * lives: Windows 98's CRYPT32 empties a memory store at CertCloseStore although a context of it is still referenced. */
static SECURITY_STATUS remote_cert(ks_ctx *c, PCCERT_CONTEXT *out)
{
    const mbedtls_x509_crt *crt = mbedtls_ssl_get_peer_cert(&c->ssl), *x;
    *out = NULL;
    if (!crt) return S_NO_CREDENTIALS;
    if (!c->peer_store) {
        HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        PCCERT_CONTEXT leaf = NULL;
        if (!st) return S_NOMEM;
        for (x = crt; x; x = x->next)
            if (!CertAddEncodedCertificateToStore(st, X509_ASN_ENCODING, x->raw.p, (DWORD)x->raw.len, CERT_STORE_ADD_ALWAYS,
                                                  x == crt ? &leaf : NULL))
                klog("remote certificate%s: CRYPT32 refused it (%lu)", x == crt ? "" : " (chain)", GetLastError());
        if (!leaf) { CertCloseStore(st, 0); return S_INTERNAL; }
        c->peer_store = st; c->peer_leaf = leaf;
    }
    *out = CertDuplicateCertificateContext(c->peer_leaf);
    return *out ? S_OK_ : S_INTERNAL;
}

static SECURITY_STATUS query_ctx(PCtxtHandle h, ULONG attr, void *buf, int wide)
{
    ks_ctx *c = ctx_of(h); SECURITY_STATUS st = S_OK_;
    if (!c) return S_BADHANDLE;
    if (!buf) return S_INVALID_PARAMETER;
    EnterCriticalSection(&c->cs);
    if (!c->done && attr != SECPKG_ATTR_SIZES && attr != SECPKG_ATTR_PACKAGE_INFO && attr != SECPKG_ATTR_ISSUER_LIST_EX
        && attr != SECPKG_ATTR_REMOTE_CERT_CONTEXT) { st = S_INVALID_TOKEN; goto out; }
    switch (attr) {
    case SECPKG_ATTR_SIZES: {
        SecPkgContext_Sizes *s = (SecPkgContext_Sizes *)buf;
        s->cbMaxToken = PKG_MAXTOKEN; s->cbMaxSignature = 0; s->cbBlockSize = 0; s->cbSecurityTrailer = 0;
        break; }
    case SECPKG_ATTR_STREAM_SIZES: {
        SecPkgContext_StreamSizes *s = (SecPkgContext_StreamSizes *)buf; ULONG hl, tl;
        record_layout(c, &hl, &tl);
        s->cbHeader = hl; s->cbTrailer = tl; s->cbMaximumMessage = TLS_MAX_PLAIN; s->cBuffers = 4; s->cbBlockSize = 16;
        break; }
    case SECPKG_ATTR_CONNECTION_INFO: {
        SecPkgContext_ConnectionInfo *ci = (SecPkgContext_ConnectionInfo *)buf;
        ci->dwProtocol = mbedtls_ssl_get_version_number(&c->ssl) == MBEDTLS_SSL_VERSION_TLS1_3 ? SP_PROT_TLS1_3_CLIENT : SP_PROT_TLS1_2_CLIENT;
        cs_algs(c, &ci->aiCipher, &ci->dwCipherStrength, &ci->aiHash, &ci->dwHashStrength, &ci->aiExch, &ci->dwExchStrength);
        break; }
    case SECPKG_ATTR_CIPHER_INFO: {
        SecPkgContext_CipherInfo *ci = (SecPkgContext_CipherInfo *)buf; const char *n = mbedtls_ssl_get_ciphersuite(&c->ssl);
        ALG_ID a, hsh, x; DWORD cb, hb, xb; int i;
        memset(ci, 0, sizeof(*ci));
        ci->dwVersion = SECPKGCONTEXT_CIPHERINFO_V1;
        ci->dwProtocol = mbedtls_ssl_get_version_number(&c->ssl) == MBEDTLS_SSL_VERSION_TLS1_3 ? 0x0304 : 0x0303;
        ci->dwCipherSuite = (DWORD)mbedtls_ssl_get_ciphersuite_id_from_ssl(&c->ssl);
        cs_algs(c, &a, &cb, &hsh, &hb, &x, &xb);
        ci->dwCipherLen = cb; ci->dwHashLen = hb; ci->dwMinExchangeLen = ci->dwMaxExchangeLen = xb;
        for (i = 0; n && n[i] && i < SZ_ALG_MAX_SIZE - 1; i++) ci->szCipherSuite[i] = (WCHAR)n[i];
        break; }
    case SECPKG_ATTR_KEY_INFO: {
        const char *n = mbedtls_ssl_get_ciphersuite(&c->ssl); ALG_ID a, hsh, x; DWORD cb, hb, xb;
        size_t l = n ? strlen(n) + 1 : 1;
        cs_algs(c, &a, &cb, &hsh, &hb, &x, &xb);
        if (wide) {
            SecPkgContext_KeyInfoW *k = (SecPkgContext_KeyInfoW *)buf; WCHAR *s = (WCHAR *)ks_alloc(l * 2), *s2 = (WCHAR *)ks_alloc(l * 2); size_t i;
            if (!s || !s2) { FreeContextBuffer(s); FreeContextBuffer(s2); st = S_NOMEM; break; }
            for (i = 0; i < l - 1; i++) s[i] = s2[i] = n[i];
            k->sSignatureAlgorithmName = s; k->sEncryptAlgorithmName = s2; k->KeySize = cb; k->SignatureAlgorithm = 0; k->EncryptAlgorithm = a;
        } else {
            SecPkgContext_KeyInfoA *k = (SecPkgContext_KeyInfoA *)buf; char *s = (char *)ks_alloc(l), *s2 = (char *)ks_alloc(l);
            if (!s || !s2) { FreeContextBuffer(s); FreeContextBuffer(s2); st = S_NOMEM; break; }
            if (n) { lstrcpyA(s, n); lstrcpyA(s2, n); }
            k->sSignatureAlgorithmName = s; k->sEncryptAlgorithmName = s2; k->KeySize = cb; k->SignatureAlgorithm = 0; k->EncryptAlgorithm = a;
        }
        break; }
    case SECPKG_ATTR_REMOTE_CERT_CONTEXT:
        if (!c->done && !mbedtls_ssl_get_peer_cert(&c->ssl)) { st = S_INVALID_TOKEN; break; }
        st = remote_cert(c, (PCCERT_CONTEXT *)buf);
        break;
    case SECPKG_ATTR_LOCAL_CERT_CONTEXT:
        *(PCCERT_CONTEXT *)buf = NULL; st = S_NO_CREDENTIALS; break;
    case SECPKG_ATTR_ISSUER_LIST_EX: {
        SecPkgContext_IssuerListInfoEx *il = (SecPkgContext_IssuerListInfoEx *)buf;
        il->aIssuers = NULL; il->cIssuers = 0; break; }
    case SECPKG_ATTR_APPLICATION_PROTOCOL: {
        SecPkgContext_ApplicationProtocol *ap = (SecPkgContext_ApplicationProtocol *)buf;
        const char *alpn = mbedtls_ssl_get_alpn_protocol(&c->ssl);
        memset(ap, 0, sizeof(*ap));
        ap->ProtoNegoExt = SecApplicationProtocolNegotiationExt_ALPN;
        if (alpn) {
            ap->ProtoNegoStatus = SecApplicationProtocolNegotiationStatus_Success;
            ap->ProtocolIdSize = (unsigned char)strlen(alpn);
            memcpy(ap->ProtocolId, alpn, ap->ProtocolIdSize);
        } else ap->ProtoNegoStatus = c->alpn_list[0] ? SecApplicationProtocolNegotiationStatus_SelectedClientOnly
                                                     : SecApplicationProtocolNegotiationStatus_None;
        break; }
    case SECPKG_ATTR_PACKAGE_INFO:
        if (wide) st = (((SecPkgContext_PackageInfoW *)buf)->PackageInfo = make_info_w(0, 1)) ? S_OK_ : S_NOMEM;
        else st = (((SecPkgContext_PackageInfoA *)buf)->PackageInfo = make_info_a(0, 1)) ? S_OK_ : S_NOMEM;
        break;
    case SECPKG_ATTR_SUPPORTED_PROTOCOLS:
        ((SecPkgCred_SupportedProtocols *)buf)->grbitProtocol = c->cred->protocols; break;
    default:
        klog("QueryContextAttributes: attribute %lu not supported", attr);
        st = S_UNSUPPORTED;
    }
out:
    LeaveCriticalSection(&c->cs);
    return st;
}
SECURITY_STATUS SEC_ENTRY QueryContextAttributesW(PCtxtHandle h, ULONG a, PVOID b) { return query_ctx(h, a, b, 1); }
SECURITY_STATUS SEC_ENTRY QueryContextAttributesA(PCtxtHandle h, ULONG a, PVOID b) { return query_ctx(h, a, b, 0); }
SECURITY_STATUS SEC_ENTRY SetContextAttributesW(PCtxtHandle h, ULONG a, PVOID b, ULONG n) { (void)a; (void)b; (void)n; return ctx_of(h) ? S_UNSUPPORTED : S_BADHANDLE; }
SECURITY_STATUS SEC_ENTRY SetContextAttributesA(PCtxtHandle h, ULONG a, PVOID b, ULONG n) { (void)a; (void)b; (void)n; return ctx_of(h) ? S_UNSUPPORTED : S_BADHANDLE; }
SECURITY_STATUS SEC_ENTRY CompleteAuthToken(PCtxtHandle h, PSecBufferDesc t) { (void)t; return ctx_of(h) ? S_UNSUPPORTED : S_BADHANDLE; }
SECURITY_STATUS SEC_ENTRY ImpersonateSecurityContext(PCtxtHandle h) { return ctx_of(h) ? S_UNSUPPORTED : S_BADHANDLE; }
SECURITY_STATUS SEC_ENTRY RevertSecurityContext(PCtxtHandle h) { return ctx_of(h) ? S_UNSUPPORTED : S_BADHANDLE; }
SECURITY_STATUS SEC_ENTRY MakeSignature(PCtxtHandle h, ULONG q, PSecBufferDesc m, ULONG s) { (void)q; (void)m; (void)s; return ctx_of(h) ? S_UNSUPPORTED : S_BADHANDLE; }
SECURITY_STATUS SEC_ENTRY VerifySignature(PCtxtHandle h, PSecBufferDesc m, ULONG s, PULONG q) { (void)q; (void)m; (void)s; return ctx_of(h) ? S_UNSUPPORTED : S_BADHANDLE; }
SECURITY_STATUS SEC_ENTRY QuerySecurityContextToken(PCtxtHandle h, void **t) { if (t) *t = NULL; return ctx_of(h) ? S_UNSUPPORTED : S_BADHANDLE; }

/* ------------------------------------------------------------------------------------------------ function tables */
static SecurityFunctionTableW g_tw = {
    SECURITY_SUPPORT_PROVIDER_INTERFACE_VERSION_2,
    EnumerateSecurityPackagesW, QueryCredentialsAttributesW, AcquireCredentialsHandleW, FreeCredentialsHandle, NULL,
    InitializeSecurityContextW, AcceptSecurityContext, CompleteAuthToken, DeleteSecurityContext, ApplyControlToken,
    QueryContextAttributesW, ImpersonateSecurityContext, RevertSecurityContext, MakeSignature, VerifySignature,
    FreeContextBuffer, QuerySecurityPackageInfoW, NULL, NULL, NULL, NULL, NULL, NULL,
    QuerySecurityContextToken, EncryptMessage, DecryptMessage, SetContextAttributesW, NULL
};
static SecurityFunctionTableA g_ta = {
    SECURITY_SUPPORT_PROVIDER_INTERFACE_VERSION_2,
    EnumerateSecurityPackagesA, QueryCredentialsAttributesA, AcquireCredentialsHandleA, FreeCredentialsHandle, NULL,
    InitializeSecurityContextA, AcceptSecurityContext, CompleteAuthToken, DeleteSecurityContext, ApplyControlToken,
    QueryContextAttributesA, ImpersonateSecurityContext, RevertSecurityContext, MakeSignature, VerifySignature,
    FreeContextBuffer, QuerySecurityPackageInfoA, NULL, NULL, NULL, NULL, NULL, NULL,
    QuerySecurityContextToken, EncryptMessage, DecryptMessage, SetContextAttributesA, NULL
};
PSecurityFunctionTableW SEC_ENTRY InitSecurityInterfaceW(void) { return &g_tw; }
PSecurityFunctionTableA SEC_ENTRY InitSecurityInterfaceA(void) { return &g_ta; }

/* ------------------------------------------------------------------------------------------------ DllMain */
BOOL WINAPI DllMain(HINSTANCE h, DWORD why, LPVOID r)
{
    (void)r;
    if (why == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(h);
        InitializeCriticalSection(&g_lock);
        mbedtls_threading_set_alt(mx_init, mx_free, mx_lock, mx_unlock);
    }
    return TRUE;
}
