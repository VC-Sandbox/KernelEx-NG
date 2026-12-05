/*
 * cryptstr_ext.c - CryptBinaryToString / CryptStringToBinary (CRYPT32, Windows XP) for Windows 98 (build 149).
 *
 * Windows 98's CRYPT32 has neither. Measured: the Java 8u181 JDK setup (the installer embedded in jdk-8u181-*.exe)
 * imports CryptBinaryToStringA and CryptStringToBinaryA; Windows 98 would not start it ("CreateProcess failed. System
 * error [31]", KEXIMP: missing CRYPT32 exports). Build 135's CryptBinaryToStringW (gecko115_ext.c, Firefox's mozglue)
 * moves here.
 *
 * Formats (wincrypt.h CRYPT_STRING_*): BASE64HEADER (0), BASE64 (1), BINARY (2), BASE64REQUESTHEADER (3), HEX (4),
 * HEXASCII (5, decoding only as HEX), BASE64_ANY (6), ANY (7), HEX_ANY (8), BASE64X509CRLHEADER (9), HEXADDR (10),
 * HEXASCIIADDR (11, decoding), HEXRAW (12). Encoding: base64 lines of 64 characters, hex lines of 16 bytes
 * ("xx xx ... xx"), every line ending CRLF unless CRYPT_STRING_NOCRLF / NOCR; header formats wrap the base64 in
 * "-----BEGIN ...-----" / "-----END ...-----". Sizes follow NT: with no buffer the needed size in characters
 * (counting the terminator); with a buffer the characters written (not counting it); BINARY counts bytes.
 */
#include "kexnt_common.h"

#define K_NOCRLF 0x40000000UL
#define K_NOCR   0x80000000UL

static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const char hx[] = "0123456789abcdef";

static const char *hdr_name(DWORD t)
{
    return t == 0 ? "CERTIFICATE" : t == 3 ? "NEW CERTIFICATE REQUEST" : t == 9 ? "X509 CRL" : NULL;
}

/* encode into o (may be NULL: count only); returns characters without terminator, or -1 for an unknown format */
static long encode(const BYTE *b, DWORD n, DWORD flags, char *o)
{
    DWORD t = flags & 0xFFFF, i, col = 0; long k = 0; const char *h = hdr_name(t);
    const char *eol = (flags & K_NOCRLF) ? "" : (flags & K_NOCR) ? "\n" : "\r\n";
#define PUT(c) do { char c_ = (char)(c); if (o) o[k] = c_; k++; } while (0)   /* c always evaluated (PUTS passes *q_++) */
#define PUTS(s) do { const char *q_ = (s); while (*q_) PUT(*q_++); } while (0)
    if (t == 2) { if (o) memcpy(o, b, n); return (long)n; }               /* BINARY */
    if (t == 0 || t == 1 || t == 3 || t == 9) {
        if (h) { PUTS("-----BEGIN "); PUTS(h); PUTS("-----"); PUTS(eol); }
        for (i = 0; i < n; i += 3) {
            DWORD v = (DWORD)b[i] << 16 | (i + 1 < n ? (DWORD)b[i + 1] << 8 : 0) | (i + 2 < n ? b[i + 2] : 0);
            PUT(b64[(v >> 18) & 63]); PUT(b64[(v >> 12) & 63]);
            PUT(i + 1 < n ? b64[(v >> 6) & 63] : '='); PUT(i + 2 < n ? b64[v & 63] : '=');
            col += 4;
            if (col == 64 || i + 3 >= n) { PUTS(eol); col = 0; }
        }
        if (h) { PUTS("-----END "); PUTS(h); PUTS("-----"); PUTS(eol); }
        return k;
    }
    if (t == 12) {                                                         /* HEXRAW */
        for (i = 0; i < n; i++) { PUT(hx[b[i] >> 4]); PUT(hx[b[i] & 15]); }
        PUTS(eol); return k;
    }
    if (t == 4 || t == 10) {                                               /* HEX, HEXADDR */
        for (i = 0; i < n; i++) {
            if (i % 16 == 0 && t == 10) { DWORD a = i; int s; for (s = 12; s >= 0; s -= 4) PUT(hx[(a >> s) & 15]); PUT(' '); PUT(' '); }
            PUT(hx[b[i] >> 4]); PUT(hx[b[i] & 15]);
            if (i % 16 == 15 || i + 1 == n) PUTS(eol); else { PUT(' '); if (i % 16 == 7) PUT(' '); }
        }
        return k;
    }
#undef PUT
#undef PUTS
    return -1;
}

static BOOL bin_to_string(const BYTE *b, DWORD n, DWORD flags, void *out, DWORD *cch, BOOL wide)
{
    long need; char *tmp; DWORD i;
    if (!cch || (!b && n)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if ((need = encode(b, n, flags, NULL)) < 0) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if ((flags & 0xFFFF) == 2) {                                           /* BINARY: bytes, no terminator */
        if (!out) { *cch = (DWORD)need; return TRUE; }
        if (*cch < (DWORD)need) { *cch = (DWORD)need; SetLastError(ERROR_MORE_DATA); return FALSE; }
        memcpy(out, b, n); *cch = (DWORD)need; return TRUE;
    }
    if (!out) { *cch = (DWORD)need + 1; return TRUE; }
    if (*cch < (DWORD)need + 1) { *cch = (DWORD)need + 1; SetLastError(ERROR_MORE_DATA); return FALSE; }
    if (!wide) { encode(b, n, flags, (char *)out); ((char *)out)[need] = 0; *cch = (DWORD)need; return TRUE; }
    if (!(tmp = (char *)HeapAlloc(GetProcessHeap(), 0, (DWORD)need + 1))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    encode(b, n, flags, tmp);
    for (i = 0; i < (DWORD)need; i++) ((WCHAR *)out)[i] = (WCHAR)(BYTE)tmp[i];
    ((WCHAR *)out)[need] = 0; *cch = (DWORD)need;
    HeapFree(GetProcessHeap(), 0, tmp);
    return TRUE;
}
BOOL KEXAPI kex_CryptBinaryToStringA(const BYTE *b, DWORD n, DWORD flags, LPSTR out, DWORD *cch) { return bin_to_string(b, n, flags, out, cch, FALSE); }
BOOL KEXAPI kex_CryptBinaryToStringW(const BYTE *b, DWORD n, DWORD flags, LPWSTR out, DWORD *cch) { return bin_to_string(b, n, flags, out, cch, TRUE); }

/* ---------------------------------------------------------------- decoding (the input as 8-bit characters) */
static int b64v(char c) { return c >= 'A' && c <= 'Z' ? c - 'A' : c >= 'a' && c <= 'z' ? c - 'a' + 26 : c >= '0' && c <= '9' ? c - '0' + 52 : c == '+' ? 62 : c == '/' ? 63 : -1; }
static int hexv(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }
static int is_ws(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

/* base64 between s and e (whitespace ignored, '=' ends); o may be NULL; returns bytes or -1 */
static long dec_b64(const char *s, const char *e, BYTE *o)
{
    DWORD acc = 0; int bits = 0; long k = 0; int pad = 0;
    for (; s < e; s++) {
        int v;
        if (is_ws(*s)) continue;
        if (*s == '=') { pad = 1; continue; }
        if (pad || (v = b64v(*s)) < 0) return -1;
        acc = (acc << 6) | (DWORD)v; bits += 6;
        if (bits >= 8) { bits -= 8; if (o) o[k] = (BYTE)(acc >> bits); k++; }
    }
    return k;
}
/* "-----BEGIN x-----" ... "-----END x-----": the body between; NULL if there is no such header */
static const char *find_body(const char *s, const char *e, const char **be, DWORD *skip)
{
    const char *p, *b;
    for (p = s; p + 11 <= e; p++) if (!memcmp(p, "-----BEGIN ", 11)) break;
    if (p + 11 > e) return NULL;
    for (b = p + 11; b + 5 <= e && memcmp(b, "-----", 5); b++) ;
    if (b + 5 > e) return NULL;
    if (skip) *skip = (DWORD)(p - s);
    b += 5;
    for (p = b; p + 9 <= e; p++) if (!memcmp(p, "-----END ", 9)) { *be = p; return b; }
    return NULL;
}
static long dec_hex(const char *s, const char *e, BYTE *o, BOOL addr)
{
    long k = 0; int hi = -1;
    while (s < e) {
        if (addr) {                                                         /* HEXADDR: an address column per line */
            const char *l = s; while (l < e && is_ws(*l)) l++;
            if (l < e && l + 4 < e && hexv(l[0]) >= 0 && hexv(l[1]) >= 0 && hexv(l[2]) >= 0 && hexv(l[3]) >= 0 && is_ws(l[4]) && (l == s || l[-1] == '\n')) s = l + 4;
        }
        for (; s < e && *s != '\n'; s++) {
            int v;
            if (is_ws(*s)) { if (hi >= 0) return -1; continue; }
            if ((v = hexv(*s)) < 0) return -1;
            if (hi < 0) hi = v; else { if (o) o[k] = (BYTE)(hi << 4 | v); k++; hi = -1; }
        }
        if (s < e) s++;
    }
    return hi >= 0 ? -1 : k;
}
static BOOL decode(const char *s, DWORD len, DWORD fmt, BYTE *o, DWORD *cb, DWORD *skip, DWORD *used)
{
    const char *e = s + len, *be; long r = -1; DWORD sk = 0, uf = fmt;
    switch (fmt) {
    case 0: case 3: case 9: { const char *b = find_body(s, e, &be, &sk); if (b) r = dec_b64(b, be, o); break; }
    case 1: r = dec_b64(s, e, o); break;
    case 2: r = (long)len; if (o) memcpy(o, s, len); break;
    case 4: case 5: case 12: r = dec_hex(s, e, o, FALSE); uf = fmt == 12 ? 12 : 4; break;
    case 10: case 11: r = dec_hex(s, e, o, TRUE); uf = 10; break;
    case 6: case 7: {                                                      /* BASE64_ANY / ANY */
        const char *b = find_body(s, e, &be, &sk);
        if (b && (r = dec_b64(b, be, o)) >= 0) { uf = 0; break; }
        sk = 0;
        if ((r = dec_b64(s, e, o)) >= 0) { uf = 1; break; }
        if (fmt == 7) { r = (long)len; if (o) memcpy(o, s, len); uf = 2; }
        break; }
    case 8:                                                                /* HEX_ANY */
        if ((r = dec_hex(s, e, o, TRUE)) >= 0) uf = 10; else if ((r = dec_hex(s, e, o, FALSE)) >= 0) uf = 4;
        break;
    default: SetLastError(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (r < 0) { SetLastError(ERROR_INVALID_DATA); return FALSE; }
    if (skip) *skip = sk;
    if (used) *used = uf;
    if (o && *cb < (DWORD)r) { *cb = (DWORD)r; SetLastError(ERROR_MORE_DATA); return FALSE; }
    *cb = (DWORD)r;
    return TRUE;
}
static BOOL str_to_bin(const char *s, DWORD len, DWORD fmt, BYTE *o, DWORD *cb, DWORD *skip, DWORD *used)
{
    BYTE *tmp; DWORD need = 0; BOOL ok;
    if (!s || !cb) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!len) len = (DWORD)lstrlenA(s);
    if (!o) return decode(s, len, fmt, NULL, cb, skip, used);
    /* decode into a temporary buffer first: a too-small buffer must not be written past */
    if (!decode(s, len, fmt, NULL, &need, NULL, NULL)) return FALSE;
    if (*cb < need) { *cb = need; SetLastError(ERROR_MORE_DATA); return FALSE; }
    if (!(tmp = (BYTE *)HeapAlloc(GetProcessHeap(), 0, need + 1))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    ok = decode(s, len, fmt, tmp, &need, skip, used);
    if (ok) { memcpy(o, tmp, need); *cb = need; }
    HeapFree(GetProcessHeap(), 0, tmp);
    return ok;
}
BOOL KEXAPI kex_CryptStringToBinaryA(LPCSTR s, DWORD len, DWORD fmt, BYTE *o, DWORD *cb, DWORD *skip, DWORD *used)
{ return str_to_bin(s, len, fmt, o, cb, skip, used); }
BOOL KEXAPI kex_CryptStringToBinaryW(LPCWSTR s, DWORD len, DWORD fmt, BYTE *o, DWORD *cb, DWORD *skip, DWORD *used)
{
    char *a; DWORD i, n; BOOL ok;
    if (!s || !cb) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    n = len ? len : (DWORD)lstrlenW(s);
    if (!(a = (char *)HeapAlloc(GetProcessHeap(), 0, n + 1))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    for (i = 0; i < n; i++) a[i] = s[i] < 0x100 ? (char)s[i] : '?';        /* the formats are all ASCII */
    a[n] = 0;
    ok = str_to_bin(a, n, fmt, o, cb, skip, used);
    HeapFree(GetProcessHeap(), 0, a);
    return ok;
}
