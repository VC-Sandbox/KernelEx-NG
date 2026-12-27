/* revoke.c - certificate revocation checks for KEXSCHAN.DLL (SCH_CRED_REVOCATION_CHECK_END_CERT / _CHAIN /
 * _CHAIN_EXCLUDE_ROOT), as SChannel/CryptoAPI do them: OCSP when the certificate names a responder (Authority
 * Information Access), else the CRL of its CRL Distribution Point, both fetched over plain HTTP (as on Windows).
 * Every answer is checked: an OCSP response must be signed by the issuer or by a responder certificate the issuer
 * signed for OCSP signing, be for this serial number and be current; a CRL must be signed by the issuer and not be
 * past its nextUpdate. Results are cached per process (until nextUpdate, at most a day).
 * Outcome per certificate: good, revoked, offline (a source exists but gave no usable answer) or none (no source),
 * combined like CryptoAPI into CRYPT_E_REVOKED / CRYPT_E_REVOCATION_OFFLINE / CRYPT_E_NO_REVOCATION_CHECK.
 * Libcurl's schannel backend asks for SCH_CRED_REVOCATION_CHECK_CHAIN by default. */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#include <winsock2.h>
#include <windows.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include "mbedtls/x509_crt.h"
#include "mbedtls/asn1.h"
#include "mbedtls/oid.h"
#include "mbedtls/md.h"
#include "mbedtls/pk.h"
#include "kexschan_int.h"

/* ------------------------------------------------------------------------------------------------ HTTP */
static int g_wsa;
static int http_fetch(const char *url, const unsigned char *post, size_t postlen, const char *ctype,
                      unsigned char **out, size_t *outlen, int depth)
{
    char host[256], path[1024], req[1600]; const char *h, *pe; int port = 80, n; SOCKET s; struct hostent *he;
    struct sockaddr_in sa; unsigned char *buf = NULL; size_t len = 0, cap = 0; DWORD t0 = GetTickCount(); u_long nb = 1;
    *out = NULL; *outlen = 0;
    if (_strnicmp(url, "http://", 7)) return -1;               /* revocation sources are plain HTTP */
    h = url + 7;
    for (pe = h; *pe && *pe != '/' && *pe != ':'; pe++) ;
    if (pe - h >= (int)sizeof(host)) return -1;
    memcpy(host, h, pe - h); host[pe - h] = 0;
    if (*pe == ':') { port = atoi(pe + 1); while (*pe && *pe != '/') pe++; }
    lstrcpynA(path, *pe ? pe : "/", sizeof(path));
    if (!g_wsa) { WSADATA wd; if (WSAStartup(0x202, &wd)) return -1; g_wsa = 1; }
    memset(&sa, 0, sizeof(sa)); sa.sin_family = AF_INET; sa.sin_port = htons((u_short)port);
    if ((sa.sin_addr.s_addr = inet_addr(host)) == INADDR_NONE) {
        if (!(he = gethostbyname(host))) { ks_log("revocation: cannot resolve %s", host); return -1; }
        memcpy(&sa.sin_addr, he->h_addr_list[0], 4);
    }
    if ((s = socket(AF_INET, SOCK_STREAM, 0)) == INVALID_SOCKET) return -1;
    ioctlsocket(s, FIONBIO, &nb);
    connect(s, (struct sockaddr *)&sa, sizeof(sa));
    {   fd_set w; struct timeval tv = {10, 0}; FD_ZERO(&w); FD_SET(s, &w);
        if (select(0, NULL, &w, NULL, &tv) <= 0) { closesocket(s); ks_log("revocation: connect %s timed out", host); return -1; } }
    if (post) n = _snprintf(req, sizeof(req), "POST %s HTTP/1.0\r\nHost: %s\r\nUser-Agent: Microsoft-CryptoAPI/10.0\r\n"
                            "Content-Type: %s\r\nContent-Length: %lu\r\nConnection: close\r\n\r\n", path, host, ctype, (unsigned long)postlen);
    else n = _snprintf(req, sizeof(req), "GET %s HTTP/1.0\r\nHost: %s\r\nUser-Agent: Microsoft-CryptoAPI/10.0\r\nConnection: close\r\n\r\n", path, host);
    /* a few hundred bytes on a fresh connection go out at once even on a non-blocking socket */
    if (n < 0 || send(s, req, n, 0) != n || (post && send(s, (const char *)post, (int)postlen, 0) != (int)postlen)) { closesocket(s); return -1; }
    for (;;) {
        fd_set r; struct timeval tv = {2, 0}; int k;
        if (GetTickCount() - t0 > 30000) { ks_log("revocation: %s timed out", url); free(buf); closesocket(s); return -1; }
        FD_ZERO(&r); FD_SET(s, &r);
        if (select(0, &r, NULL, NULL, &tv) <= 0) continue;
        if (len + 65536 > cap) {
            unsigned char *nb2; cap = cap ? cap * 2 : 131072;
            if (cap > 32 * 1024 * 1024 || !(nb2 = (unsigned char *)realloc(buf, cap + 1))) { free(buf); closesocket(s); return -1; }
            buf = nb2;
        }
        k = recv(s, (char *)buf + len, (int)(cap - len), 0);
        if (k < 0 && WSAGetLastError() == WSAEWOULDBLOCK) continue;
        if (k <= 0) break;
        len += k;
    }
    closesocket(s);
    if (!buf) return -1;
    buf[len] = 0;
    {   char *hdr_end = strstr((char *)buf, "\r\n\r\n"); int code = 0;
        if (!hdr_end || sscanf((char *)buf, "HTTP/%*d.%*d %d", &code) != 1) { free(buf); return -1; }
        if ((code == 301 || code == 302 || code == 303 || code == 307 || code == 308) && depth < 3) {
            char *loc = NULL, *q, nurl[1024];
            for (q = (char *)buf; q && q < hdr_end; q = strstr(q, "\r\n"), q = q ? q + 2 : NULL)
                if (!_strnicmp(q, "Location:", 9)) { loc = q + 9; break; }
            if (loc) {
                int i = 0;
                while (*loc == ' ') loc++;
                while (loc[i] && loc[i] != '\r' && i < 1023) { nurl[i] = loc[i]; i++; }
                nurl[i] = 0;
                free(buf);
                return http_fetch(nurl, post, postlen, ctype, out, outlen, depth + 1);
            }
        }
        if (code != 200) { ks_log("revocation: %s -> HTTP %d", url, code); free(buf); return -1; }
        hdr_end += 4;
        *outlen = len - (hdr_end - (char *)buf);
        memmove(buf, hdr_end, *outlen);
        *out = buf;
    }
    return 0;
}

/* ------------------------------------------------------------------------------------------------ extensions */
static int find_ext(const mbedtls_x509_crt *c, const char *oid, size_t oidlen, unsigned char **v, size_t *vl)
{
    unsigned char *p = c->v3_ext.p, *end = p + c->v3_ext.len; size_t len;
    if (!p || !c->v3_ext.len) return -1;
    /* mbedTLS keeps v3_ext from the Extensions SEQUENCE on (inside the [3] wrapper) */
    if (mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)) return -1;
    end = p + len;
    while (p < end) {
        unsigned char *e; size_t el, ol; int crit = 0;
        if (mbedtls_asn1_get_tag(&p, end, &el, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)) return -1;
        e = p + el;
        if (mbedtls_asn1_get_tag(&p, e, &ol, MBEDTLS_ASN1_OID)) return -1;
        if (ol == oidlen && !memcmp(p, oid, oidlen)) {
            p += ol;
            mbedtls_asn1_get_bool(&p, e, &crit);
            if (mbedtls_asn1_get_tag(&p, e, &len, MBEDTLS_ASN1_OCTET_STRING)) return -1;
            *v = p; *vl = len; return 0;
        }
        p = e;
    }
    return -1;
}
static void uri_copy(char *dst, size_t n, const unsigned char *s, size_t l) { if (l >= n) l = n - 1; memcpy(dst, s, l); dst[l] = 0; }
static int ocsp_url(const mbedtls_x509_crt *c, char *url, size_t n)
{
    static const char aia[] = MBEDTLS_OID_PKIX "\x01\x01", ocsp[] = MBEDTLS_OID_PKIX "\x30\x01";
    unsigned char *p, *end; size_t len;
    if (find_ext(c, aia, sizeof(aia) - 1, &p, &len)) return -1;
    end = p + len;
    if (mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)) return -1;
    while (p < end) {
        unsigned char *e; size_t el, ol;
        if (mbedtls_asn1_get_tag(&p, end, &el, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)) return -1;
        e = p + el;
        if (!mbedtls_asn1_get_tag(&p, e, &ol, MBEDTLS_ASN1_OID) && ol == sizeof(ocsp) - 1 && !memcmp(p, ocsp, ol)) {
            p += ol;
            if (p < e && *p == (MBEDTLS_ASN1_CONTEXT_SPECIFIC | 6)) {       /* uniformResourceIdentifier */
                p++;
                if (mbedtls_asn1_get_len(&p, e, &len)) return -1;
                if (len > 7 && !_strnicmp((const char *)p, "http://", 7)) { uri_copy(url, n, p, len); return 0; }
            }
        }
        p = e;
    }
    return -1;
}
static int crl_url(const mbedtls_x509_crt *c, char *url, size_t n)
{
    static const char cdp[] = MBEDTLS_OID_ID_CE "\x1F";      /* 2.5.29.31 */
    unsigned char *p, *end; size_t len;
    if (find_ext(c, cdp, sizeof(cdp) - 1, &p, &len)) return -1;
    end = p + len;
    while (p + 2 < end) {        /* the first [6] URI with an http:// scheme inside the distribution points */
        if (*p == (MBEDTLS_ASN1_CONTEXT_SPECIFIC | 6)) {
            unsigned char *q = p + 1; size_t l;
            if (!mbedtls_asn1_get_len(&q, end, &l) && l > 7 && !_strnicmp((const char *)q, "http://", 7)) { uri_copy(url, n, q, l); return 0; }
        }
        p++;
    }
    return -1;
}

/* ------------------------------------------------------------------------------------------------ helpers */
static int atoi_n(const unsigned char *s, int n) { int v = 0; while (n--) { if (*s < '0' || *s > '9') return -1; v = v * 10 + (*s++ - '0'); } return v; }
static long long t_seconds(const mbedtls_x509_time *t)          /* Unix time of an X.509 time */
{
    static const int cum[12] = {0,31,59,90,120,151,181,212,243,273,304,334};
    long long y = t->year, d;
    if (t->mon < 1 || t->mon > 12) return 0;
    d = (y - 1970) * 365 + ((y - 1969) / 4) - ((y - 1901) / 100) + ((y - 1601) / 400) + cum[t->mon - 1] + t->day - 1;
    if (t->mon > 2 && ((y % 4 == 0 && y % 100) || y % 400 == 0)) d++;
    return d * 86400 + t->hour * 3600 + t->min * 60 + t->sec;
}
static int gtime(const unsigned char *s, size_t l, mbedtls_x509_time *t)
{
    memset(t, 0, sizeof(*t));
    if (l < 14) return -1;
    t->year = atoi_n(s, 4); t->mon = atoi_n(s + 4, 2); t->day = atoi_n(s + 6, 2);
    t->hour = atoi_n(s + 8, 2); t->min = atoi_n(s + 10, 2); t->sec = atoi_n(s + 12, 2);
    return t->year < 0 || t->mon < 0 || t->day < 0 ? -1 : 0;
}
static DWORD until_tick(const mbedtls_x509_time *t)             /* cache expiry: nextUpdate, between 5 min and a day */
{
    long long now = kexschan_time(NULL), then = t && t->year ? t_seconds(t) : now + 86400;
    if (then - now > 86400) then = now + 86400;
    if (then - now < 300) then = now + 300;
    return GetTickCount() + (DWORD)(then - now) * 1000;
}
static int sha1(const unsigned char *d, size_t n, unsigned char *out) { return mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA1), d, n, out); }
static int der_len(unsigned char *o, size_t l) { if (l < 128) { o[0] = (unsigned char)l; return 1; } if (l < 256) { o[0] = 0x81; o[1] = (unsigned char)l; return 2; } o[0] = 0x82; o[1] = (unsigned char)(l >> 8); o[2] = (unsigned char)l; return 3; }
static size_t der_wrap(unsigned char *o, unsigned char tag, const unsigned char *c, size_t cl) { unsigned char h[4]; size_t k = 1; h[0] = tag; k += der_len(h + 1, cl); memmove(o + k, c, cl); memcpy(o, h, k); return k + cl; }

/* the subjectPublicKey BIT STRING contents (without the unused-bits byte) */
static int key_bits(const mbedtls_x509_crt *c, const unsigned char **k, size_t *kl)
{
    unsigned char *p = c->pk_raw.p, *end = p + c->pk_raw.len; size_t len;
    if (mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)) return -1;
    if (mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)) return -1;
    p += len;
    if (mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_BIT_STRING) || len < 1) return -1;
    *k = p + 1; *kl = len - 1;
    return 0;
}
/* does key sign tbs with the algorithm alg_oid (PKCS#1 v1.5 / ECDSA) */
static int sig_ok(mbedtls_pk_context *key, const mbedtls_x509_buf *alg_oid, const unsigned char *tbs, size_t tbsl,
                  const unsigned char *sig, size_t sigl)
{
    mbedtls_md_type_t md; mbedtls_pk_type_t pkt; unsigned char hash[64]; const mbedtls_md_info_t *mi;
    if (mbedtls_oid_get_sig_alg(alg_oid, &md, &pkt) || pkt == MBEDTLS_PK_RSASSA_PSS) return 0;
    if (!(mi = mbedtls_md_info_from_type(md)) || mbedtls_md(mi, tbs, tbsl, hash)) return 0;
    return mbedtls_pk_verify(key, md, hash, mbedtls_md_get_size(mi), sig, sigl) == 0;
}

/* ------------------------------------------------------------------------------------------------ caches */
#define NCACHE 32
static struct { char key[100]; int status; DWORD until; } g_ocsp[NCACHE];
static int g_ocsp_next;

enum { R_GOOD, R_REVOKED, R_OFFLINE, R_NONE };

/* ------------------------------------------------------------------------------------------------ OCSP */
static int ocsp_check(const mbedtls_x509_crt *cert, mbedtls_x509_crt *issuer)
{
    char url[300], key[100]; unsigned char nameh[20], keyh[20], req[400], tmp[400], *resp = NULL; size_t rl = 0, n, k;
    const unsigned char *kb; size_t kbl; int i, result = R_OFFLINE; DWORD now = GetTickCount();
    static const unsigned char algsha1[] = { 0x30, 0x09, 0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A, 0x05, 0x00 };
    unsigned char *p, *end, *bend, *tbs, *tend, *sig; size_t len, sigl; int st = -1, found = -1, have_next = 0;
    mbedtls_x509_buf alg; mbedtls_x509_crt *signer = issuer, *certs = NULL; mbedtls_x509_time next;
    if (ocsp_url(cert, url, sizeof(url))) return R_NONE;
    if (cert->serial.len > 40 || key_bits(issuer, &kb, &kbl) || sha1(cert->issuer_raw.p, cert->issuer_raw.len, nameh) || sha1(kb, kbl, keyh)) return R_OFFLINE;
    for (i = 0, k = 0; i < 8; i++) k += sprintf(key + k, "%02x", keyh[i]);
    for (i = 0; i < (int)cert->serial.len && k < sizeof(key) - 3; i++) k += sprintf(key + k, "%02x", cert->serial.p[i]);
    EnterCriticalSection(&ks_lock);
    for (i = 0; i < NCACHE; i++)
        if (!strcmp(g_ocsp[i].key, key) && (int)(g_ocsp[i].until - now) > 0) { int c = g_ocsp[i].status; LeaveCriticalSection(&ks_lock); return c; }
    LeaveCriticalSection(&ks_lock);
    /* OCSPRequest { TBSRequest { requestList { Request { CertID } } } } */
    memcpy(tmp, algsha1, sizeof(algsha1)); n = sizeof(algsha1);
    n += der_wrap(tmp + n, MBEDTLS_ASN1_OCTET_STRING, nameh, 20);
    n += der_wrap(tmp + n, MBEDTLS_ASN1_OCTET_STRING, keyh, 20);
    n += der_wrap(tmp + n, MBEDTLS_ASN1_INTEGER, cert->serial.p, cert->serial.len);
    n = der_wrap(req, 0x30, tmp, n);
    n = der_wrap(tmp, 0x30, req, n);
    n = der_wrap(req, 0x30, tmp, n);
    n = der_wrap(tmp, 0x30, req, n);
    n = der_wrap(req, 0x30, tmp, n);
    if (http_fetch(url, req, n, "application/ocsp-request", &resp, &rl, 0)) { ks_log("OCSP %s: no answer", url); return R_OFFLINE; }
    memset(&next, 0, sizeof(next));
    p = resp; end = resp + rl;
    if (mbedtls_asn1_get_tag(&p, end, &len, 0x30) || mbedtls_asn1_get_enum(&p, end, &st) || st != 0) { ks_log("OCSP %s: response status %d", url, st); goto done; }
    if (mbedtls_asn1_get_tag(&p, end, &len, 0xA0) || mbedtls_asn1_get_tag(&p, end, &len, 0x30) || mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_OID)) goto bad;
    p += len;                                                         /* id-pkix-ocsp-basic */
    if (mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_OCTET_STRING)) goto bad;
    end = p + len;
    if (mbedtls_asn1_get_tag(&p, end, &len, 0x30)) goto bad;          /* BasicOCSPResponse */
    bend = p + len;
    tbs = p;
    if (mbedtls_asn1_get_tag(&p, bend, &len, 0x30)) goto bad;         /* ResponseData */
    tend = p + len;
    {   unsigned char *q = p, *rend; size_t l2;
        if (q < tend && *q == 0xA0) { if (mbedtls_asn1_get_tag(&q, tend, &l2, 0xA0)) goto bad; q += l2; }   /* version */
        if (q >= tend || (*q != 0xA1 && *q != 0xA2)) goto bad;                                            /* responderID */
        q++;
        if (mbedtls_asn1_get_len(&q, tend, &l2)) goto bad;
        q += l2;
        if (mbedtls_asn1_get_tag(&q, tend, &l2, MBEDTLS_ASN1_GENERALIZED_TIME)) goto bad;   /* producedAt */
        q += l2;
        if (mbedtls_asn1_get_tag(&q, tend, &l2, 0x30)) goto bad;                                         /* responses */
        rend = q + l2;
        while (q < rend && found < 0) {
            unsigned char *s1, *s2, *c, *ce; size_t sl, il, l3; int match; mbedtls_x509_time tu;
            if (mbedtls_asn1_get_tag(&q, rend, &sl, 0x30)) goto bad;
            s1 = q; s2 = q + sl; q = s2;
            if (mbedtls_asn1_get_tag(&s1, s2, &il, 0x30)) goto bad;      /* CertID */
            c = s1; ce = s1 + il; s1 = ce;
            if (mbedtls_asn1_get_tag(&c, ce, &l3, 0x30)) goto bad;
            c += l3;
            if (mbedtls_asn1_get_tag(&c, ce, &l3, MBEDTLS_ASN1_OCTET_STRING)) goto bad;
            c += l3;
            if (mbedtls_asn1_get_tag(&c, ce, &l3, MBEDTLS_ASN1_OCTET_STRING)) goto bad;
            match = l3 == 20 && !memcmp(c, keyh, 20); c += l3;
            if (mbedtls_asn1_get_tag(&c, ce, &l3, MBEDTLS_ASN1_INTEGER)) goto bad;
            match = match && l3 == cert->serial.len && !memcmp(c, cert->serial.p, l3);
            if (!match) continue;
            found = *s1 == 0x80 ? R_GOOD : *s1 == 0xA1 ? R_REVOKED : R_NONE;     /* good / revoked / unknown */
            s1++;
            if (mbedtls_asn1_get_len(&s1, s2, &l3)) goto bad;
            s1 += l3;
            if (mbedtls_asn1_get_tag(&s1, s2, &l3, MBEDTLS_ASN1_GENERALIZED_TIME) || gtime(s1, l3, &tu)) goto bad;
            s1 += l3;
            if (t_seconds(&tu) - kexschan_time(NULL) > 600) { ks_log("OCSP %s: thisUpdate in the future", url); found = -2; break; }
            if (s1 < s2 && *s1 == 0xA0) {
                size_t l4;
                if (!mbedtls_asn1_get_tag(&s1, s2, &l4, 0xA0) && !mbedtls_asn1_get_tag(&s1, s2, &l4, MBEDTLS_ASN1_GENERALIZED_TIME) && !gtime(s1, l4, &next)) {
                    have_next = 1;
                    if (kexschan_time(NULL) - t_seconds(&next) > 600) { ks_log("OCSP %s: answer out of date", url); found = -2; }
                }
            }
        }
    }
    if (found == -2) goto done;
    if (found < 0) { ks_log("OCSP %s: no answer for this certificate", url); goto done; }
    p = tend;
    {   mbedtls_x509_buf params; if (mbedtls_asn1_get_alg(&p, bend, &alg, &params)) goto bad; }   /* signatureAlgorithm */
    if (mbedtls_asn1_get_bitstring_null(&p, bend, &sigl)) goto bad;
    sig = p; p += sigl;
    if (p < bend && *p == 0xA0) {                                     /* certificates of a delegated responder */
        size_t l5; unsigned char *ce;
        if (mbedtls_asn1_get_tag(&p, bend, &l5, 0xA0) || mbedtls_asn1_get_tag(&p, bend, &l5, 0x30)) goto bad;
        ce = p + l5;
        if ((certs = (mbedtls_x509_crt *)calloc(1, sizeof(*certs))) != NULL) {
            mbedtls_x509_crt *c;
            mbedtls_x509_crt_init(certs);
            while (p < ce) { unsigned char *c0 = p; size_t l6; if (mbedtls_asn1_get_tag(&p, ce, &l6, 0x30)) break; p += l6; mbedtls_x509_crt_parse_der(certs, c0, p - c0); }
            for (c = certs; c && c->raw.p; c = c->next)
                if (c->issuer_raw.len == issuer->subject_raw.len && !memcmp(c->issuer_raw.p, issuer->subject_raw.p, c->issuer_raw.len) &&
                    sig_ok(&issuer->pk, &c->sig_oid, c->tbs.p, c->tbs.len, c->sig.p, c->sig.len) &&
                    !mbedtls_x509_crt_check_extended_key_usage(c, MBEDTLS_OID_OCSP_SIGNING, MBEDTLS_OID_SIZE(MBEDTLS_OID_OCSP_SIGNING)) &&
                    !mbedtls_x509_time_is_past(&c->valid_to)) { signer = c; break; }
        }
    }
    if (!sig_ok(&signer->pk, &alg, tbs, tend - tbs, sig, sigl)) { ks_log("OCSP %s: signature does not verify", url); goto done; }
    result = found == R_NONE ? R_OFFLINE : found;                     /* "unknown": no usable answer */
    ks_log("OCSP %s: %s", url, result == R_GOOD ? "good" : result == R_REVOKED ? "REVOKED" : "unknown");
    if (result == R_GOOD || result == R_REVOKED) {
        EnterCriticalSection(&ks_lock);
        lstrcpynA(g_ocsp[g_ocsp_next].key, key, sizeof(g_ocsp[0].key)); g_ocsp[g_ocsp_next].status = result;
        g_ocsp[g_ocsp_next].until = until_tick(have_next ? &next : NULL);
        g_ocsp_next = (g_ocsp_next + 1) % NCACHE;
        LeaveCriticalSection(&ks_lock);
    }
    goto done;
bad:
    ks_log("OCSP %s: malformed response (%lu bytes)", url, (unsigned long)rl);
done:
    if (certs) { mbedtls_x509_crt_free(certs); free(certs); }
    free(resp);
    return result;
}

/* ------------------------------------------------------------------------------------------------ CRL */
/* Our own small CRL reader: mbedTLS refuses every CRL with a critical extension, and the partitioned CRLs of Let's
 * Encrypt and Google Trust Services mark their Issuing Distribution Point critical. Here the IDP is honoured: its
 * distribution point must be the URL the CRL came from, and its user-only / CA-only scope must fit the certificate. */
typedef struct {
    unsigned char *der; size_t len;
    const unsigned char *tbs; size_t tbsl;
    const unsigned char *issuer; size_t issuerl;
    mbedtls_x509_time next; int has_next;
    const unsigned char *revoked; size_t revokedl;
    mbedtls_x509_buf sig_oid; const unsigned char *sig; size_t sigl;
    int only_user, only_ca, has_idp_url, idp_url_ok;
} kcrl;

static int get_time(unsigned char **p, const unsigned char *end, mbedtls_x509_time *t)
{
    size_t l; unsigned char tag;
    if (*p >= end) return -1;
    tag = **p;
    if (tag != MBEDTLS_ASN1_UTC_TIME && tag != MBEDTLS_ASN1_GENERALIZED_TIME) return -1;
    if (mbedtls_asn1_get_tag(p, end, &l, tag)) return -1;
    if (tag == MBEDTLS_ASN1_UTC_TIME) {
        unsigned char g[16]; int y;
        if (l < 12) return -1;
        y = atoi_n(*p, 2); if (y < 0) return -1;
        g[0] = y < 50 ? '2' : '1'; g[1] = y < 50 ? '0' : '9'; memcpy(g + 2, *p, 12);
        if (gtime(g, 14, t)) return -1;
    } else if (gtime(*p, l, t)) return -1;
    *p += l;
    return 0;
}
static int uri_eq(const unsigned char *u, size_t ul, const char *url) { return ul == strlen(url) && !_strnicmp((const char *)u, url, ul); }

/* walk the CRL extensions: 0 = usable, -1 = something we must not ignore */
static int crl_exts(kcrl *k, unsigned char *p, const unsigned char *end, const char *url)
{
    static const char idp[] = MBEDTLS_OID_ID_CE "\x1C", num[] = MBEDTLS_OID_ID_CE "\x14", aki[] = MBEDTLS_OID_ID_CE "\x23";
    size_t len;
    if (mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)) return -1;
    end = p + len;
    while (p < end) {
        unsigned char *e, *v; size_t el, ol, vl; int crit = 0;
        if (mbedtls_asn1_get_tag(&p, end, &el, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)) return -1;
        e = p + el;
        if (mbedtls_asn1_get_tag(&p, e, &ol, MBEDTLS_ASN1_OID)) return -1;
        v = p; p += ol;
        mbedtls_asn1_get_bool(&p, e, &crit);
        if (mbedtls_asn1_get_tag(&p, e, &vl, MBEDTLS_ASN1_OCTET_STRING)) return -1;
        if (ol == sizeof(idp) - 1 && !memcmp(v, idp, ol)) {
            /* IssuingDistributionPoint ::= SEQUENCE { distributionPoint [0], onlyContainsUserCerts [1], onlyContainsCACerts [2],
             *   onlySomeReasons [3], indirectCRL [4], onlyContainsAttributeCerts [5] } */
            unsigned char *q = p, *qe = p + vl; size_t l2;
            if (mbedtls_asn1_get_tag(&q, qe, &l2, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)) return -1;
            qe = q + l2;
            while (q < qe) {
                unsigned char tag = *q, *f; size_t fl;
                q++; if (mbedtls_asn1_get_len(&q, qe, &fl)) return -1;
                f = q; q += fl;
                if (tag == 0xA0) {                          /* distributionPoint: look for our URL among the [6] URIs */
                    unsigned char *r = f; k->has_idp_url = 1;
                    while (r + 2 < f + fl) {
                        if (*r == (MBEDTLS_ASN1_CONTEXT_SPECIFIC | 6)) { unsigned char *u = r + 1; size_t ul;
                            if (!mbedtls_asn1_get_len(&u, f + fl, &ul) && uri_eq(u, ul, url)) { k->idp_url_ok = 1; break; } }
                        r++;
                    }
                } else if (tag == 0x81) k->only_user = fl && f[0];
                else if (tag == 0x82) k->only_ca = fl && f[0];
                else if (tag == 0x83 || tag == 0x84 || tag == 0x85) { if (!(fl == 1 && !f[0])) return -1; }  /* reasons/indirect/attribute */
            }
        } else if (crit && !((ol == sizeof(num) - 1 && !memcmp(v, num, ol)) || (ol == sizeof(aki) - 1 && !memcmp(v, aki, ol)))) {
            return -1;                                      /* e.g. a delta CRL indicator: not usable alone */
        }
        p = e;
    }
    return 0;
}

static int crl_read(kcrl *k, const char *url)
{
    unsigned char *p = k->der, *end = k->der + k->len, *tend; size_t len; int ver = 0;
    if (mbedtls_asn1_get_tag(&p, end, &len, 0x30)) return -1;
    end = p + len;
    k->tbs = p;
    if (mbedtls_asn1_get_tag(&p, end, &len, 0x30)) return -1;
    tend = p + len; k->tbsl = tend - k->tbs;
    if (p < tend && *p == MBEDTLS_ASN1_INTEGER && mbedtls_asn1_get_int(&p, tend, &ver)) return -1;
    if (mbedtls_asn1_get_tag(&p, tend, &len, 0x30)) return -1;          /* signature AlgorithmIdentifier */
    p += len;
    k->issuer = p;
    if (mbedtls_asn1_get_tag(&p, tend, &len, 0x30)) return -1;
    p += len; k->issuerl = p - k->issuer;
    {   mbedtls_x509_time t; if (get_time(&p, tend, &t)) return -1; }   /* thisUpdate */
    if (p < tend && (*p == MBEDTLS_ASN1_UTC_TIME || *p == MBEDTLS_ASN1_GENERALIZED_TIME)) { if (get_time(&p, tend, &k->next)) return -1; k->has_next = 1; }
    if (p < tend && *p == 0x30) {                                         /* revokedCertificates */
        if (mbedtls_asn1_get_tag(&p, tend, &len, 0x30)) return -1;
        k->revoked = p; k->revokedl = len; p += len;
    }
    if (p < tend && *p == 0xA0) {                                         /* crlExtensions */
        if (mbedtls_asn1_get_tag(&p, tend, &len, 0xA0) || crl_exts(k, p, p + len, url)) return -1;
        p += len;
    }
    p = tend;
    {   mbedtls_x509_buf params; if (mbedtls_asn1_get_alg(&p, end, &k->sig_oid, &params)) return -1; }
    if (mbedtls_asn1_get_bitstring_null(&p, end, &k->sigl)) return -1;
    k->sig = p;
    return 0;
}

static int same_int(const unsigned char *a, size_t al, const unsigned char *b, size_t bl)
{
    while (al > 1 && !a[0]) { a++; al--; }
    while (bl > 1 && !b[0]) { b++; bl--; }
    return al == bl && !memcmp(a, b, al);
}
static int crl_lists(const kcrl *k, const mbedtls_x509_crt *cert)
{
    unsigned char *p = (unsigned char *)k->revoked, *end = p + k->revokedl;
    while (p && p < end) {
        unsigned char *e, *q; size_t l, il;
        if (mbedtls_asn1_get_tag(&p, end, &l, 0x30)) return 0;
        e = p + l; q = p;
        if (!mbedtls_asn1_get_tag(&q, e, &il, MBEDTLS_ASN1_INTEGER) && same_int(q, il, cert->serial.p, cert->serial.len)) return 1;
        p = e;
    }
    return 0;
}

static struct { char url[300]; kcrl k; DWORD until; } g_crl[16];
static int g_crl_next;

static int crl_check(const mbedtls_x509_crt *cert, mbedtls_x509_crt *issuer, int is_ca)
{
    char url[300]; kcrl k; int i, r;
    if (crl_url(cert, url, sizeof(url))) return R_NONE;
    EnterCriticalSection(&ks_lock);
    for (i = 0; i < 16; i++)
        if (g_crl[i].k.der && !strcmp(g_crl[i].url, url) && (int)(g_crl[i].until - GetTickCount()) > 0) {
            r = crl_lists(&g_crl[i].k, cert) ? R_REVOKED : R_GOOD;
            LeaveCriticalSection(&ks_lock);
            return r;
        }
    LeaveCriticalSection(&ks_lock);
    memset(&k, 0, sizeof(k));
    if (http_fetch(url, NULL, 0, NULL, &k.der, &k.len, 0)) { ks_log("CRL %s: no answer", url); return R_OFFLINE; }
    if (crl_read(&k, url)) { ks_log("CRL %s: not usable (format or extensions, %lu bytes)", url, (unsigned long)k.len); free(k.der); return R_OFFLINE; }
    if (k.issuerl != issuer->subject_raw.len || memcmp(k.issuer, issuer->subject_raw.p, k.issuerl) ||   /* both with the SEQUENCE header */
        !sig_ok(&issuer->pk, &k.sig_oid, k.tbs, k.tbsl, k.sig, k.sigl)) {
        ks_log("CRL %s: not signed by the issuer", url); free(k.der); return R_OFFLINE;
    }
    if ((k.has_idp_url && !k.idp_url_ok) || (k.only_user && is_ca) || (k.only_ca && !is_ca)) {
        ks_log("CRL %s: its scope does not cover this certificate", url); free(k.der); return R_OFFLINE;
    }
    if (k.has_next && kexschan_time(NULL) - t_seconds(&k.next) > 0) { ks_log("CRL %s: out of date", url); free(k.der); return R_OFFLINE; }
    r = crl_lists(&k, cert) ? R_REVOKED : R_GOOD;
    ks_log("CRL %s: %s (%lu bytes)", url, r == R_REVOKED ? "REVOKED" : "good", (unsigned long)k.len);
    EnterCriticalSection(&ks_lock);
    free(g_crl[g_crl_next].k.der);
    lstrcpynA(g_crl[g_crl_next].url, url, sizeof(g_crl[0].url)); g_crl[g_crl_next].k = k;
    g_crl[g_crl_next].until = until_tick(k.has_next ? &k.next : NULL);
    g_crl_next = (g_crl_next + 1) % 16;
    LeaveCriticalSection(&ks_lock);
    return r;
}

/* ------------------------------------------------------------------------------------------------ the chain */
/* ders[0] = server certificate ... ders[n-1] = trust anchor. which: 1 = server certificate only, 2 = every certificate
 * but the trust anchor (a self-signed root has nobody to ask; CryptoAPI does not check it either). */
int ks_revocation(unsigned char *const *ders, const size_t *lens, int n, int which)
{
    mbedtls_x509_crt *c; int i, last, revoked = 0, any_none = 0, any_off = 0;
    if (n < 2) return KS_REV_NONE;
    if (!(c = (mbedtls_x509_crt *)calloc(n, sizeof(*c)))) return KS_REV_OFFLINE;
    for (i = 0; i < n; i++) mbedtls_x509_crt_init(&c[i]);
    for (i = 0; i < n; i++) if (mbedtls_x509_crt_parse_der(&c[i], ders[i], lens[i])) break;
    if (i < n) ks_log("revocation: chain certificate %d does not parse", i);
    last = which == 1 ? 1 : i - 1;
    for (n = i, i = 0; i < last && i + 1 < n; i++) {
        int r = ocsp_check(&c[i], &c[i + 1]);
        if (r == R_OFFLINE || r == R_NONE) { int r2 = crl_check(&c[i], &c[i + 1], i > 0); if (r2 != R_NONE) r = r2; }
        if (r == R_REVOKED) { revoked = 1; break; }
        if (r == R_OFFLINE) any_off = 1;
        if (r == R_NONE) any_none = 1;
    }
    for (i = 0; i < n; i++) mbedtls_x509_crt_free(&c[i]);
    free(c);
    if (revoked) return KS_REV_REVOKED;
    if (any_off) return KS_REV_OFFLINE;
    if (any_none) return KS_REV_NONE;
    return KS_REV_GOOD;
}

/* ------------------------------------------------------------------------------------------------ chain signatures */
/* KernelEx-NG private (kexnt's CertGetCertificateChain): does issuer's key sign cert? Windows 98's CRYPT32 cannot verify
 * ECDSA or SHA-256 signatures and marks such chain elements CERT_TRUST_IS_NOT_SIGNATURE_VALID. */
BOOL WINAPI KexSchanCheckSignature(const BYTE *cert, DWORD clen, const BYTE *issuer, DWORD ilen)
{
    mbedtls_x509_crt c, i; BOOL ok = FALSE;
    if (!ks_global_init()) return FALSE;                 /* without it every signature failed until the program's first TLS connection (Steam) */
    mbedtls_x509_crt_init(&c); mbedtls_x509_crt_init(&i);
    if (cert && issuer && !mbedtls_x509_crt_parse_der(&c, cert, clen) && !mbedtls_x509_crt_parse_der(&i, issuer, ilen) &&
        c.issuer_raw.len == i.subject_raw.len && !memcmp(c.issuer_raw.p, i.subject_raw.p, c.issuer_raw.len)) {
        unsigned char hash[64]; const mbedtls_md_info_t *mi = mbedtls_md_info_from_type(c.sig_md);
        if (mi && !mbedtls_md(mi, c.tbs.p, c.tbs.len, hash))
            ok = mbedtls_pk_verify_ext(c.sig_pk, c.sig_opts, &i.pk, c.sig_md, hash, mbedtls_md_get_size(mi), c.sig.p, c.sig.len) == 0;
    }
    mbedtls_x509_crt_free(&c); mbedtls_x509_crt_free(&i);
    return ok;
}
/* ... and: has issuer revoked cert (OCSP, then CRL)? KS_REV_GOOD, _REVOKED, _OFFLINE or _NONE (nobody to ask). The caller has checked the signatures. */
DWORD WINAPI KexSchanCheckRevocation(const BYTE *cert, DWORD clen, const BYTE *issuer, DWORD ilen)
{
    unsigned char *d[2]; size_t l[2];
    if (!cert || !issuer || !ks_global_init()) return KS_REV_OFFLINE;
    d[0] = (unsigned char *)cert; d[1] = (unsigned char *)issuer; l[0] = clen; l[1] = ilen;
    return (DWORD)ks_revocation(d, l, 2, 1);
}
