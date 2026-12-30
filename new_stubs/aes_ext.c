/* aes_ext.c - AES session keys for CryptoAPI (PROV_RSA_AES, provider type 24).
 *
 * Windows 98's providers (type 1: Base / Enhanced RSA) have no AES, with any Internet Explorer. Measured: Office 2010 with a
 * valid trial license ("cannot verify the license for this product", every program) authenticates its licensing service
 * like this: CryptAcquireContext(type 24, VERIFYCONTEXT), CryptGenKey(CALG_AES_256, EXPORTABLE), CryptImportKey(the
 * service's RSA public key), CryptExportKey(AES key, RSA key, SIMPLEBLOB), and checks the answer with
 * CryptCreateHash(CALG_HMAC, AES key) + HMAC_INFO SHA-1. CryptGenKey failed with NTE_BAD_ALGID.
 *
 * kex_CryptAcquireContextA (stubfix_ext.c) already opens a type 1 provider when type 24 does not exist; it now remembers
 * such handles here, and for them kexnt makes AES keys itself: CryptGenKey, CryptImportKey (PLAINTEXTKEYBLOB),
 * CryptDeriveKey, CryptDuplicateKey, CryptDestroyKey, CryptGet/SetKeyParam, CryptEncrypt / CryptDecrypt (CBC, ECB),
 * CryptExportKey (PLAINTEXTKEYBLOB, SIMPLEBLOB) and HMAC hashes keyed with one (authsha2_ext.c). Key handles of the
 * provider, and provider handles of any other type, go to Windows unchanged. Not offered: CFB/OFB, importing an AES
 * SIMPLEBLOB (needs the provider's private key operation); those fail with the provider's error codes.
 *
 * SIMPLEBLOB layout (probe aeskey.c on Windows 98, RC4 key wrapped to a test RSA key and unwrapped with its private half,
 * 1024 and 2048 bits): BLOBHEADER, ALGID CALG_RSA_KEYX, then the PKCS #1 v1.5 type 2 block 00 02 <nonzero random> 00 <key
 * bytes in order>, RSA-encrypted, least significant byte first. The cipher is written from FIPS 197. */
#include <windows.h>
#include <string.h>
#include "kexnt_common.h"

void kex_trace(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
void kex_ft_crypt(const char *, DWORD, DWORD, void *, int, DWORD, DWORD, DWORD, DWORD);
BOOL KEXAPI kex_KexGenRandom(PVOID buf, ULONG len);
int kex_rsa_public(const BYTE *nb, DWORD nl, const BYTE *eb, DWORD el, const BYTE *in, DWORD il, BYTE *out);
BOOL KEXAPI kex_CryptCreateHash(ULONG_PTR prov, UINT alg, ULONG_PTR key, DWORD flags, ULONG_PTR *hash);
BOOL KEXAPI kex_CryptHashData(ULONG_PTR h, const BYTE *data, DWORD len, DWORD flags);
BOOL KEXAPI kex_CryptGetHashParam(ULONG_PTR h, DWORD param, BYTE *data, DWORD *len, DWORD flags);
BOOL KEXAPI kex_CryptDestroyHash(ULONG_PTR h);

#define E_BAD_KEY    0x80090003UL
#define E_BAD_LEN    0x80090004UL
#define E_BAD_DATA   0x80090005UL
#define E_BAD_VER    0x80090007UL
#define E_BAD_ALGID  0x80090008UL
#define E_BAD_FLAGS  0x80090009UL
#define E_BAD_TYPE   0x8009000AUL
#define E_BAD_KEYST  0x8009000BUL
#define ALG128 0x660EU
#define ALG256 0x6610U
#define F(e) do { SetLastError(e); return FALSE; } while (0)

/* ---------------------------------------------------------------- FIPS 197 */
static BYTE g_s[256], g_si[256];
static DWORD g_te[256], g_td[256];              /* column = little-endian DWORD */
static volatile LONG g_tab;
#define RL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
static BYTE mul(BYTE a, BYTE b) { BYTE r = 0; while (b) { if (b & 1) r ^= a; a = (BYTE)((a << 1) ^ ((a & 0x80) ? 0x1B : 0)); b >>= 1; } return r; }
static void tables(void)                        /* the same values whoever writes them, so a race is harmless */
{
    int i; BYTE p = 1, q = 1;
    if (g_tab) return;
    do {                                        /* p runs through the field by 3, q through the inverses */
        BYTE x;
        p = (BYTE)(p ^ (p << 1) ^ ((p & 0x80) ? 0x1B : 0));
        q ^= (BYTE)(q << 1); q ^= (BYTE)(q << 2); q ^= (BYTE)(q << 4); if (q & 0x80) q ^= 0x09;
        x = (BYTE)(q ^ (BYTE)((q << 1) | (q >> 7)) ^ (BYTE)((q << 2) | (q >> 6)) ^ (BYTE)((q << 3) | (q >> 5)) ^ (BYTE)((q << 4) | (q >> 4)));
        g_s[p] = (BYTE)(x ^ 0x63);
    } while (p != 1);
    g_s[0] = 0x63;
    for (i = 0; i < 256; i++) g_si[g_s[i]] = (BYTE)i;
    for (i = 0; i < 256; i++) {
        BYTE s = g_s[i], d = g_si[i];
        g_te[i] = (DWORD)mul(s, 2) | ((DWORD)s << 8) | ((DWORD)s << 16) | ((DWORD)mul(s, 3) << 24);
        g_td[i] = (DWORD)mul(d, 14) | ((DWORD)mul(d, 9) << 8) | ((DWORD)mul(d, 13) << 16) | ((DWORD)mul(d, 11) << 24);
    }
    InterlockedExchange((LONG *)&g_tab, 1);
}
typedef struct { DWORD ek[60], dk[60]; int nr; } SCHED;
static DWORD sw(DWORD x) { return (DWORD)g_s[x & 255] | ((DWORD)g_s[(x >> 8) & 255] << 8) | ((DWORD)g_s[(x >> 16) & 255] << 16) | ((DWORD)g_s[x >> 24] << 24); }
static void sched(SCHED *c, const BYTE *key, DWORD kl)
{
    int nk = (int)kl / 4, n, i; BYTE rc = 1;
    tables(); c->nr = nk + 6; n = 4 * (c->nr + 1);
    memcpy(c->ek, key, kl);
    for (i = nk; i < n; i++) {
        DWORD t = c->ek[i - 1];
        if (i % nk == 0) { t = sw(RL(t, 24)) ^ rc; rc = mul(rc, 2); }
        else if (nk > 6 && i % nk == 4) t = sw(t);
        c->ek[i] = c->ek[i - nk] ^ t;
    }
    for (i = 0; i < n; i++) {
        DWORD w = c->ek[4 * (c->nr - i / 4) + i % 4];
        if (i >= 4 && i < n - 4) w = g_td[g_s[w & 255]] ^ RL(g_td[g_s[(w >> 8) & 255]], 8) ^ RL(g_td[g_s[(w >> 16) & 255]], 16) ^ RL(g_td[g_s[w >> 24]], 24);
        c->dk[i] = w;
    }
}
static void block(const SCHED *c, const BYTE *in, BYTE *out, int dec)
{
    const DWORD *k = dec ? c->dk : c->ek, *T = dec ? g_td : g_te; const BYTE *S = dec ? g_si : g_s;
    DWORD s[4], t[4]; int r, i, a = dec ? 3 : 1, b = dec ? 1 : 3;
    memcpy(s, in, 16); for (i = 0; i < 4; i++) s[i] ^= k[i];
    for (r = 1; r < c->nr; r++) {
        for (i = 0; i < 4; i++) t[i] = T[s[i] & 255] ^ RL(T[(s[(i + a) & 3] >> 8) & 255], 8) ^ RL(T[(s[(i + 2) & 3] >> 16) & 255], 16) ^ RL(T[s[(i + b) & 3] >> 24], 24) ^ k[4 * r + i];
        memcpy(s, t, 16);
    }
    for (i = 0; i < 4; i++) t[i] = ((DWORD)S[s[i] & 255] | ((DWORD)S[(s[(i + a) & 3] >> 8) & 255] << 8) | ((DWORD)S[(s[(i + 2) & 3] >> 16) & 255] << 16) | ((DWORD)S[s[(i + b) & 3] >> 24] << 24)) ^ k[4 * c->nr + i];
    memcpy(out, t, 16);
}

/* ---------------------------------------------------------------- provider handles opened as type 24 */
/* build 215: a list without a limit (it held 256 handles: the 257th open one was not remembered and AES keys on it were
 * refused with NTE_BAD_ALGID). 64 short lists by address; an empty one is answered without the lock (a program can only ask
 * about a handle that was entered before it got it). Nothing is allocated or freed under the lock. */
typedef struct PROV { struct PROV *next; ULONG_PTR h; LONG refs; int kind; } PROV;   /* kind 1: opened as type 24, 2: see kex_strong_flags */
#define BN 64
#define BK(h) ((((h) >> 4) ^ ((h) >> 10)) & (BN - 1))
static PROV *g_p[BN];
static volatile LONG g_lk;
static void lock(void) { kex_spin_acquire(&g_lk); }
static void unlock(void) { InterlockedExchange((LONG *)&g_lk, 0); }
static PROV **prov_at(ULONG_PTR h) { PROV **p = &g_p[BK(h)]; while (*p && (*p)->h != h) p = &(*p)->next; return p; }   /* under the lock */
static void prov_free(PROV *o) { DWORD e = GetLastError(); if (o) HeapFree(GetProcessHeap(), 0, o); SetLastError(e); }
void kex_aes_prov(ULONG_PTR h, int on)          /* a new handle: is it a type 24 (1) or a Strong one (2)? */
{
    PROV *n = NULL, *o, **p;
    if (!h || (!on && !g_p[BK(h)])) return;
    if (on && !(n = (PROV *)HeapAlloc(GetProcessHeap(), 0, sizeof(*n)))) kex_trace("AES: no memory to remember a type 24 provider, no AES keys on this one", (DWORD)h, 0, 0, 0);
    lock();
    p = prov_at(h); if ((o = *p)) *p = o->next;  /* a leftover of an earlier handle with this value */
    if (n) { n->h = h; n->refs = 1; n->kind = on; n->next = g_p[BK(h)]; g_p[BK(h)] = n; }
    unlock();
    prov_free(o);
}
void kex_aes_prov_ref(ULONG_PTR h, int d)
{
    PROV *o, **p; if (!h || !g_p[BK(h)]) return;
    lock(); p = prov_at(h); if ((o = *p)) { if ((o->refs += d) <= 0) *p = o->next; else o = NULL; } unlock();
    prov_free(o);
}
static int prov_kind(ULONG_PTR h) { int r; PROV *o; if (!h || !g_p[BK(h)]) return 0; lock(); o = *prov_at(h); r = o ? o->kind : 0; unlock(); return r; }
static int is_aes_prov(ULONG_PTR h) { return prov_kind(h) == 1; }
/* build NEXT: a handle asked for as the Strong provider that is Windows 98's Base provider (no Internet Explorer with 128-bit
 * encryption, kex_CryptAcquireContextA). Without a length in the flags the Strong provider makes 128-bit RC2 and RC4 keys, the Base
 * provider 40-bit ones: the length is written out, so that the Base provider refuses the key instead of making a weak one. */
DWORD kex_strong_flags(ULONG_PTR prov, UINT alg, DWORD flags)
{
    if ((flags >> 16) || (alg != 0x6602 /* CALG_RC2 */ && alg != 0x6801 /* CALG_RC4 */) || prov_kind(prov) != 2) return flags;
    return flags | (128UL << 16);
}

/* ---------------------------------------------------------------- key objects */
/* build 215: each key is a heap block (the table held 256: the next CryptGenKey / CryptImportKey / CryptDuplicateKey failed with
 * ERROR_NOT_ENOUGH_MEMORY). The handle is still the object's address. Windows 98's own key and hash handles are addresses of
 * live blocks of the process heap too (FileTrace: 0040BB68, 00411180), so a live object of ours never has the value of a live
 * handle of the provider; a handle is ours only when it is found in the lists below, and is not dereferenced before that.
 * refs: one for the list, one for each call working with the key, so CryptDestroyKey in another thread cannot free it under
 * a running CryptEncrypt; the last one wipes and frees it. key_get's result must be given back with key_put. */
typedef struct AKEY { struct AKEY *next; volatile LONG refs; UINT alg; DWORD kl, mode, exportable; BYTE key[32], iv[16], fb[16]; SCHED s; } AKEY;
static AKEY *g_k[BN];
static AKEY **key_at(ULONG_PTR h) { AKEY **p = &g_k[BK(h)]; while (*p && (ULONG_PTR)*p != h) p = &(*p)->next; return p; }   /* under the lock */
static AKEY *key_get(ULONG_PTR h)
{
    AKEY *k; if (!h || !g_k[BK(h)]) return NULL;
    lock(); if ((k = *key_at(h))) InterlockedIncrement((LONG *)&k->refs); unlock();
    return k;
}
static void key_put(AKEY *k)
{
    DWORD e;
    if (InterlockedDecrement((LONG *)&k->refs)) return;
    e = GetLastError(); memset(k, 0, sizeof(*k)); HeapFree(GetProcessHeap(), 0, k); SetLastError(e);
}
static AKEY *key_new(UINT alg, const BYTE *key, DWORD flags)    /* not in the list yet: key_add when it is complete */
{
    AKEY *k = (AKEY *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*k));
    if (!k) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    k->refs = 1; k->alg = alg; k->kl = 16 + 8 * (alg - ALG128); k->mode = 1; k->exportable = flags & 1;
    memcpy(k->key, key, k->kl); sched(&k->s, k->key, k->kl);
    return k;
}
static ULONG_PTR key_add(AKEY *k) { ULONG_PTR h = (ULONG_PTR)k; lock(); k->next = g_k[BK(h)]; g_k[BK(h)] = k; unlock(); return h; }
/* is it one of our keys? build 215: only that - the key bytes are copied out by kex_aes_key_copy, because a pointer to them could
 * outlive the key (key and len must be NULL) */
int kex_aes_key(ULONG_PTR h, const BYTE **key, DWORD *len)
{
    int r; if (key || len || !h || !g_k[BK(h)]) return 0;
    lock(); r = *key_at(h) != NULL; unlock(); return r;
}
int kex_aes_key_copy(ULONG_PTR h, BYTE *key /* 32 bytes */, DWORD *len)
{
    AKEY *k = key_get(h); if (!k) return 0;
    memcpy(key, k->key, k->kl); *len = k->kl; key_put(k); return 1;
}

/* after the provider refused with NTE_BAD_ALGID; 1 = made, 0 = not ours (the provider's error stands), -1 = our error set */
int kex_aes_genkey(ULONG_PTR prov, UINT alg, DWORD flags, ULONG_PTR *key)
{
    BYTE r[32]; AKEY *k; DWORD bits = flags >> 16;
    if (alg < ALG128 || alg > ALG256 || !key || !is_aes_prov(prov)) return 0;
    if (bits && bits != 128 + 64 * (alg - ALG128)) { SetLastError(E_BAD_FLAGS); return -1; }
    if (!kex_KexGenRandom(r, sizeof r)) return -1;
    k = key_new(alg, r, flags); memset(r, 0, sizeof r);
    if (!k) return -1;
    *key = key_add(k); return 1;
}
int kex_aes_import(ULONG_PTR prov, const BYTE *d, DWORD len, DWORD flags, ULONG_PTR *key)
{
    UINT alg; AKEY *k; DWORD kl;
    if (!key || !d || len < 12 || IsBadReadPtr(d, len) || d[0] != 8 /* PLAINTEXTKEYBLOB */ || !is_aes_prov(prov)) return 0;
    alg = *(const UINT *)(d + 4); kl = *(const DWORD *)(d + 8);
    if (alg < ALG128 || alg > ALG256) return 0;
    if (d[1] != 2) { SetLastError(E_BAD_VER); return -1; }
    if (kl != 16 + 8 * (alg - ALG128) || len - 12 < kl) { SetLastError(E_BAD_DATA); return -1; }
    if (!(k = key_new(alg, d + 12, flags))) return -1;
    *key = key_add(k); return 1;
}

typedef BOOL (WINAPI *T_CDK)(ULONG_PTR);
BOOL KEXAPI kex_CryptDestroyKey(ULONG_PTR h)
{
    static T_CDK f; AKEY *k = NULL, **p;
    if (h && g_k[BK(h)]) { lock(); p = key_at(h); if ((k = *p)) *p = k->next; unlock(); }
    if (k) { key_put(k); return TRUE; }         /* the list's reference */
    if (!f) f = (T_CDK)(void *)kex_sysproc("ADVAPI32.DLL", "CryptDestroyKey");
    if (!f) F(ERROR_CALL_NOT_IMPLEMENTED);
    return f(h);
}
typedef BOOL (WINAPI *T_CDUK)(ULONG_PTR, DWORD *, DWORD, ULONG_PTR *);
BOOL KEXAPI kex_CryptDuplicateKey(ULONG_PTR h, DWORD *res, DWORD flags, ULONG_PTR *out)
{
    static T_CDUK f; AKEY *k = key_get(h), *n = NULL;
    if (k) {
        if (!out || res) SetLastError(ERROR_INVALID_PARAMETER);
        else if (flags) SetLastError(E_BAD_FLAGS);
        else if ((n = key_new(k->alg, k->key, k->exportable))) { n->mode = k->mode; memcpy(n->iv, k->iv, 16); memcpy(n->fb, k->fb, 16); *out = key_add(n); }
        key_put(k); return n != NULL;
    }
    if (!f) f = (T_CDUK)(void *)kex_sysproc("ADVAPI32.DLL", "CryptDuplicateKey");
    if (!f) F(ERROR_CALL_NOT_IMPLEMENTED);
    return f(h, res, flags, out);
}
typedef BOOL (WINAPI *T_CSKP)(ULONG_PTR, DWORD, const BYTE *, DWORD);
static BOOL set_param(AKEY *k, DWORD param, const BYTE *data)
{
    if (!data || IsBadReadPtr(data, param == 1 ? 16 : 4)) F(ERROR_INVALID_PARAMETER);
    switch (param) {
    case 1: /* KP_IV */ memcpy(k->iv, data, 16); memcpy(k->fb, data, 16); return TRUE;
    case 3: /* KP_PADDING */ if (*(const DWORD *)data != 1 /* PKCS5 */) F(E_BAD_DATA); return TRUE;
    case 4: /* KP_MODE */ if (*(const DWORD *)data != 1 && *(const DWORD *)data != 2) F(E_BAD_DATA);
        k->mode = *(const DWORD *)data; memcpy(k->fb, k->iv, 16); return TRUE;
    }
    F(E_BAD_TYPE);
}
BOOL KEXAPI kex_CryptSetKeyParam(ULONG_PTR h, DWORD param, const BYTE *data, DWORD flags)
{
    static T_CSKP f; AKEY *k = key_get(h);
    if (k) { BOOL r = set_param(k, param, data); key_put(k); return r; }
    if (!f) f = (T_CSKP)(void *)kex_sysproc("ADVAPI32.DLL", "CryptSetKeyParam");
    if (!f) F(ERROR_CALL_NOT_IMPLEMENTED);
    return f(h, param, data, flags);
}
typedef BOOL (WINAPI *T_CGKP)(ULONG_PTR, DWORD, BYTE *, DWORD *, DWORD);
static BOOL get_param(AKEY *k, DWORD param, BYTE *data, DWORD *len)
{
    DWORD v = 0, need = 4; const BYTE *src = (const BYTE *)&v;
    if (!len) F(ERROR_INVALID_PARAMETER);
    switch (param) {
    case 1: src = k->iv; need = 16; break;
    case 3: v = 1; break;
    case 4: v = k->mode; break;
    case 6: /* KP_PERMISSIONS */ v = k->exportable ? 0x3F : 0x3B; break;
    case 7: v = k->alg; break;
    case 8: v = 128; break;
    case 9: v = k->kl * 8; break;
    default: F(E_BAD_TYPE);
    }
    if (data && *len < need) { *len = need; F(ERROR_MORE_DATA); }
    if (data) memcpy(data, src, need);
    *len = need; return TRUE;
}
BOOL KEXAPI kex_CryptGetKeyParam(ULONG_PTR h, DWORD param, BYTE *data, DWORD *len, DWORD flags)
{
    static T_CGKP f; AKEY *k = key_get(h);
    if (k) { BOOL r = get_param(k, param, data, len); key_put(k); return r; }
    if (!f) f = (T_CGKP)(void *)kex_sysproc("ADVAPI32.DLL", "CryptGetKeyParam");
    if (!f) F(ERROR_CALL_NOT_IMPLEMENTED);
    return f(h, param, data, len, flags);
}

/* CryptDeriveKey, as its documentation describes it: the first bytes of the hash value; for AES with a hash that is not of
 * the SHA-2 family the value is first expanded: hash(0x36 * 64 xor value) followed by hash(0x5C * 64 xor value) */
typedef BOOL (WINAPI *T_CDRK)(ULONG_PTR, UINT, ULONG_PTR, DWORD, ULONG_PTR *);
BOOL KEXAPI kex_CryptDeriveKey(ULONG_PTR prov, UINT alg, ULONG_PTR hash, DWORD flags, ULONG_PTR *key)
{
    static T_CDRK f; BOOL r; DWORD e;
    if (!f) f = (T_CDRK)(void *)kex_sysproc("ADVAPI32.DLL", "CryptDeriveKey");
    if (!f) F(ERROR_CALL_NOT_IMPLEMENTED);
    if (alg >= ALG128 && alg <= ALG256 && key && is_aes_prov(prov)) {
        BYTE v[128], b[64]; DWORD n, ha, hl = 0, kl = 16 + 8 * (alg - ALG128), bits = flags >> 16; int i, j; AKEY *k;
        if (bits && bits != kl * 8) F(E_BAD_FLAGS);
        n = 4; if (!kex_CryptGetHashParam(hash, 1, (BYTE *)&ha, &n, 0)) return FALSE;
        hl = 64; if (!kex_CryptGetHashParam(hash, 2, v, &hl, 0)) return FALSE;
        if (ha != 0x800C) {
            BYTE o[128]; DWORD at = 0;
            for (j = 0; j < 2; j++) {
                ULONG_PTR x; DWORD ol = 64;
                memset(b, j ? 0x5C : 0x36, 64); for (i = 0; i < (int)hl && i < 64; i++) b[i] ^= v[i];
                if (!kex_CryptCreateHash(prov, ha, 0, 0, &x)) return FALSE;
                r = kex_CryptHashData(x, b, 64, 0) && kex_CryptGetHashParam(x, 2, o + at, &ol, 0); e = GetLastError();
                kex_CryptDestroyHash(x); if (!r) F(e);
                at += ol;
            }
            memcpy(v, o, at); hl = at;
        }
        if (hl < kl) F(E_BAD_LEN);
        k = key_new(alg, v, flags); memset(v, 0, sizeof v);
        if (!k) return FALSE;
        *key = key_add(k); return TRUE;
    }
    if (prov_kind(prov) == 2 && (alg == 0x6601 || alg == 0x6603 || alg == 0x6609)) {   /* DES, 3DES: not in the Base provider, whose RSABASE.DLL faults inside (ADVAPI32 makes that error 87) */
        kex_ft_crypt("CryptDeriveKey refused, Base provider: prov/alg/flags", 0, E_BAD_ALGID, __builtin_return_address(0), 3, (DWORD)prov, alg, flags, 0);
        F(E_BAD_ALGID);
    }
    r = f(prov, alg, hash, kex_strong_flags(prov, alg, flags), key); e = r ? 0 : GetLastError();
    kex_ft_crypt("CryptDeriveKey prov/alg/flags/key", r, e, __builtin_return_address(0), 4, (DWORD)prov, alg, flags, r && key ? (DWORD)*key : 0);
    if (!r) SetLastError(e);
    return r;
}

/* 1 = one of our keys (result in *ok), 0 = the provider's key (the exported functions after them hold the key's reference) */
static int do_encrypt(AKEY *k, ULONG_PTR hash, BOOL fin, DWORD flags, BYTE *d, DWORD *len, DWORD cap, BOOL *ok)
{
    DWORD n, tot, i, j;
    *ok = FALSE;
    if (!len) { SetLastError(ERROR_INVALID_PARAMETER); return 1; }
    if (flags) { SetLastError(E_BAD_FLAGS); return 1; }
    n = *len; tot = fin ? (n & ~15UL) + 16 : n;
    if (!d) { *len = fin ? tot : (n + 15) & ~15UL; *ok = TRUE; return 1; }
    if (!fin && (n & 15)) { SetLastError(E_BAD_DATA); return 1; }
    if (cap < tot) { *len = tot; SetLastError(ERROR_MORE_DATA); return 1; }
    if (hash && !kex_CryptHashData(hash, d, n, 0)) return 1;
    if (fin) memset(d + n, (int)(tot - n), tot - n);
    for (i = 0; i < tot; i += 16) {
        if (k->mode == 1) for (j = 0; j < 16; j++) d[i + j] ^= k->fb[j];
        block(&k->s, d + i, d + i, 0);
        if (k->mode == 1) memcpy(k->fb, d + i, 16);
    }
    if (fin) memcpy(k->fb, k->iv, 16);
    *len = tot; *ok = TRUE; return 1;
}
int kex_aes_encrypt(ULONG_PTR h, ULONG_PTR hash, BOOL fin, DWORD flags, BYTE *d, DWORD *len, DWORD cap, BOOL *ok)
{ AKEY *k = key_get(h); if (!k) return 0; do_encrypt(k, hash, fin, flags, d, len, cap, ok); key_put(k); return 1; }
static int do_decrypt(AKEY *k, ULONG_PTR hash, BOOL fin, DWORD flags, BYTE *d, DWORD *len, BOOL *ok)
{
    DWORD n, i, j; BYTE c[16];
    *ok = FALSE;
    if (!len || !d) { SetLastError(ERROR_INVALID_PARAMETER); return 1; }
    if (flags) { SetLastError(E_BAD_FLAGS); return 1; }
    n = *len;
    if ((n & 15) || (fin && !n)) { SetLastError(E_BAD_DATA); return 1; }
    for (i = 0; i < n; i += 16) {
        memcpy(c, d + i, 16); block(&k->s, c, d + i, 1);
        if (k->mode == 1) { for (j = 0; j < 16; j++) d[i + j] ^= k->fb[j]; memcpy(k->fb, c, 16); }
    }
    if (fin) {
        DWORD p = d[n - 1];
        memcpy(k->fb, k->iv, 16);
        if (!p || p > 16) { SetLastError(E_BAD_DATA); return 1; }
        for (i = n - p; i < n; i++) if (d[i] != p) { SetLastError(E_BAD_DATA); return 1; }
        n -= p;
    }
    if (hash && !kex_CryptHashData(hash, d, n, 0)) return 1;
    *len = n; *ok = TRUE; return 1;
}
int kex_aes_decrypt(ULONG_PTR h, ULONG_PTR hash, BOOL fin, DWORD flags, BYTE *d, DWORD *len, BOOL *ok)
{ AKEY *k = key_get(h); if (!k) return 0; do_decrypt(k, hash, fin, flags, d, len, ok); key_put(k); return 1; }

typedef BOOL (WINAPI *T_CEXK2)(ULONG_PTR, ULONG_PTR, DWORD, DWORD, BYTE *, DWORD *);
static int do_export(AKEY *k, ULONG_PTR exp, DWORD type, DWORD flags, BYTE *d, DWORD *len, BOOL *ok)
{
    static T_CEXK2 f; DWORD need, pl, ml, i, e; BYTE *pub, *em, eb[4]; const BYTE *m;
    *ok = FALSE;
    if (!len) { SetLastError(ERROR_INVALID_PARAMETER); return 1; }
    if (flags) { SetLastError(E_BAD_FLAGS); return 1; }
    if (type != 1 && type != 8) { SetLastError(E_BAD_TYPE); return 1; }
    if (!k->exportable) { SetLastError(E_BAD_KEYST); return 1; }
    if (type == 8) {                            /* PLAINTEXTKEYBLOB */
        if (exp) { SetLastError(ERROR_INVALID_PARAMETER); return 1; }
        need = 12 + k->kl;
        if (d && *len < need) { *len = need; SetLastError(ERROR_MORE_DATA); return 1; }
        if (d) { memset(d, 0, 12); d[0] = 8; d[1] = 2; *(DWORD *)(d + 4) = k->alg; *(DWORD *)(d + 8) = k->kl; memcpy(d + 12, k->key, k->kl); }
        *len = need; *ok = TRUE; return 1;
    }
    if (!f) f = (T_CEXK2)(void *)kex_sysproc("ADVAPI32.DLL", "CryptExportKey");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return 1; }
    if (!exp || kex_aes_key(exp, NULL, NULL)) { SetLastError(E_BAD_KEY); return 1; }
    pl = 0; if (!f(exp, 0, 6 /* PUBLICKEYBLOB */, 0, NULL, &pl)) return 1;
    if (!(pub = (BYTE *)HeapAlloc(GetProcessHeap(), 0, pl + 16))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return 1; }
    em = NULL;
    if (!f(exp, 0, 6, 0, pub, &pl)) goto out;
    /* PUBLICKEYSTRUC (8), "RSA1", bit length, public exponent, modulus least significant byte first */
    if (pl < 20 || memcmp(pub + 8, "RSA1", 4) || *(DWORD *)(pub + 4) != 0xA400 || (ml = *(DWORD *)(pub + 12) / 8) < k->kl + 11 || pl - 20 < ml) { SetLastError(E_BAD_KEY); goto out; }
    need = 12 + ml;
    if (!d) { *len = need; *ok = TRUE; goto out; }
    if (*len < need) { *len = need; SetLastError(ERROR_MORE_DATA); goto out; }
    if (!(em = (BYTE *)HeapAlloc(GetProcessHeap(), 0, 3 * ml))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); goto out; }
    m = pub + 20; for (i = 0; i < ml; i++) em[ml + i] = m[ml - 1 - i];
    for (i = 0; i < 4; i++) eb[i] = pub[19 - i];
    em[0] = 0; em[1] = 2;
    if (!kex_KexGenRandom(em + 2, ml - 3 - k->kl)) goto out;
    for (i = 2; i < ml - 1 - k->kl; i++) while (!em[i]) if (!kex_KexGenRandom(em + i, 1)) goto out;
    em[ml - 1 - k->kl] = 0; memcpy(em + ml - k->kl, k->key, k->kl);
    if ((DWORD)kex_rsa_public(em + ml, ml, eb, 4, em, ml, em + 2 * ml) != ml) { SetLastError(E_BAD_KEY); goto out; }
    memset(d, 0, 12); d[0] = 1; d[1] = 2; *(DWORD *)(d + 4) = k->alg; *(DWORD *)(d + 8) = 0xA400;
    for (i = 0; i < ml; i++) d[12 + i] = em[3 * ml - 1 - i];
    *len = need; *ok = TRUE;
out:
    e = GetLastError();
    if (em) { memset(em, 0, ml); HeapFree(GetProcessHeap(), 0, em); }
    HeapFree(GetProcessHeap(), 0, pub);
    SetLastError(e);
    return 1;
}
int kex_aes_export(ULONG_PTR h, ULONG_PTR exp, DWORD type, DWORD flags, BYTE *d, DWORD *len, BOOL *ok)
{ AKEY *k = key_get(h); if (!k) return 0; do_export(k, exp, type, flags, d, len, ok); key_put(k); return 1; }
