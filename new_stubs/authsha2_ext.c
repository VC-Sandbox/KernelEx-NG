/*
 * authsha2_ext.c - Authenticode signatures with SHA-256 (build 145).
 *
 * Windows 98's CryptoAPI predates SHA-2: WinVerifyTrust fails on files signed with SHA-256 (0x8009200D), and the .NET
 * Framework 4.8 setup refused every file of its own package ("SetupUtility.exe ... failed authentication"). When Windows'
 * own WinVerifyTrust has failed for a file (msicompat_ext.c kex_WinVerifyTrust calls kex_ac_verify_file), this file checks
 * the signature completely and independently:
 *   1. the file's digest, for the three formats the package uses (rules confirmed against the package's own files):
 *        PE (EXE/DLL)  all bytes except the CheckSum field, the certificate-table directory entry and the table itself
 *        cabinet       bytes 0-3, 8-33 and 56 up to the signature (it skips reserved1, iCabinet and the header fields
 *                      that hold the signature's position)
 *        MSI / MSP     the MsiDigitalSignatureEx pre-hash (itself checked: names, sizes / class IDs, state bits and
 *                      times of every entry), then every stream (sorted by UTF-16 name bytes, storages recursively)
 *                      and each storage's class ID after its children; the signature streams are left out
 *      equals the digest in the signature's SpcIndirectDataContent;
 *   2. the signer's messageDigest equals the hash of that content, and the signer's RSA signature over its
 *      authenticated attributes is valid (PKCS #1 v1.5, SHA-256 or SHA-1);
 *   3. an RFC 3161 timestamp, when present: its token's imprint is the hash of the signature, the token's signature is
 *      valid and its certificate chains to a trusted root; the signing time is then the timestamp's;
 *   4. the signer certificate chains (each certificate's signature checked, each valid at that time, the leaf usable
 *      for code signing) to a certificate in the machine's ROOT store - trust comes only from that store.
 * Anything unexpected (other digest, other format, malformed data) gives "not verified" and Windows' answer stands.
 * Only RSA; SHA-1/SHA-256 (certificate signatures also SHA-384/512, build 216). No revocation checks (Windows 98 has none for these either).
 */
#include "kexnt_common.h"

void kex_trace(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);

/* ================================================================ hashes */
typedef struct { DWORD h[8]; DWORD lo, hi; BYTE buf[64]; DWORD n; int alg; } HC;   /* alg 1 SHA-1, 2 SHA-256 */
#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define ROL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
static const DWORD K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
    0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
    0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
    0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2 };
static DWORD be32(const BYTE *p) { return ((DWORD)p[0] << 24) | ((DWORD)p[1] << 16) | ((DWORD)p[2] << 8) | p[3]; }
static void blk(HC *c, const BYTE *p)
{
    DWORD w[80], a, b, cc, d, e, f, g, h, t1, t2; int i;
    if (c->alg == 2) {
        for (i = 0; i < 16; i++) w[i] = be32(p + 4 * i);
        for (i = 16; i < 64; i++) w[i] = (ROR(w[i-2], 17) ^ ROR(w[i-2], 19) ^ (w[i-2] >> 10)) + w[i-7] + (ROR(w[i-15], 7) ^ ROR(w[i-15], 18) ^ (w[i-15] >> 3)) + w[i-16];
        a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3]; e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
        for (i = 0; i < 64; i++) {
            t1 = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
            t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & cc) ^ (b & cc));
            h = g; g = f; f = e; e = d + t1; d = cc; cc = b; b = a; a = t1 + t2;
        }
        c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d; c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
    } else {
        for (i = 0; i < 16; i++) w[i] = be32(p + 4 * i);
        for (i = 16; i < 80; i++) w[i] = ROL(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
        a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3]; e = c->h[4];
        for (i = 0; i < 80; i++) {
            if (i < 20) f = ((b & cc) | (~b & d)) + 0x5A827999; else if (i < 40) f = (b ^ cc ^ d) + 0x6ED9EBA1;
            else if (i < 60) f = ((b & cc) | (b & d) | (cc & d)) + 0x8F1BBCDC; else f = (b ^ cc ^ d) + 0xCA62C1D6;
            t1 = ROL(a, 5) + f + e + w[i]; e = d; d = cc; cc = ROL(b, 30); b = a; a = t1;
        }
        c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d; c->h[4] += e;
    }
}
static void hinit(HC *c, int alg)
{
    static const DWORD i2[8] = { 0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19 };
    static const DWORD i1[5] = { 0x67452301,0xEFCDAB89,0x98BADCFE,0x10325476,0xC3D2E1F0 };
    memset(c, 0, sizeof(*c)); c->alg = alg; memcpy(c->h, alg == 2 ? i2 : i1, alg == 2 ? 32 : 20);
}
static void hupd(HC *c, const BYTE *p, DWORD n)
{
    DWORD l = c->lo; c->lo += n << 3; if (c->lo < l) c->hi++; c->hi += n >> 29;
    if (c->n) { DWORD k = 64 - c->n; if (k > n) k = n; memcpy(c->buf + c->n, p, k); c->n += k; p += k; n -= k; if (c->n == 64) { blk(c, c->buf); c->n = 0; } }
    while (n >= 64) { blk(c, p); p += 64; n -= 64; }
    if (n) { memcpy(c->buf, p, n); c->n = n; }
}
static int hfin(HC *c, BYTE *out)
{
    BYTE pad[72]; DWORD hi = c->hi, lo = c->lo, pl = (c->n < 56) ? 56 - c->n : 120 - c->n; int i, words = c->alg == 2 ? 8 : 5;
    memset(pad, 0, sizeof pad); pad[0] = 0x80; hupd(c, pad, pl);
    pad[0] = (BYTE)(hi >> 24); pad[1] = (BYTE)(hi >> 16); pad[2] = (BYTE)(hi >> 8); pad[3] = (BYTE)hi;
    pad[4] = (BYTE)(lo >> 24); pad[5] = (BYTE)(lo >> 16); pad[6] = (BYTE)(lo >> 8); pad[7] = (BYTE)lo; hupd(c, pad, 8);
    for (i = 0; i < words; i++) { out[4*i] = (BYTE)(c->h[i] >> 24); out[4*i+1] = (BYTE)(c->h[i] >> 16); out[4*i+2] = (BYTE)(c->h[i] >> 8); out[4*i+3] = (BYTE)c->h[i]; }
    return words * 4;
}
/* build 216: SHA-384 / SHA-512 (FIPS 180-4), one-shot, for certificate signatures only. Microsoft's "Code Signing PCA
 * 2024" is signed by "Microsoft Root Certificate Authority 2011" with sha384WithRSAEncryption: every file signed under it
 * (Microsoft Edge 159's installers) ended with "no trusted root certificate" and Edge Update refused its own browser
 * installer (0x8009200D). 64-bit integer arithmetic only (no SSE). */
typedef unsigned long long U64;
static const U64 K512[80] = {
    0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,
    0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,
    0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,
    0x06ca6351e003826fULL,0x142929670a0e6e70ULL,0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
    0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,
    0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,
    0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,0xca273eceea26619cULL,0xd186b8c721c0c207ULL,
    0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
    0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,
    0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL };
#define R64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))
static void blk512(U64 *H, const BYTE *p)
{
    U64 w[80], a, b, c, d, e, f, g, h, t1, t2; int i, j;
    for (i = 0; i < 16; i++) { w[i] = 0; for (j = 0; j < 8; j++) w[i] = (w[i] << 8) | p[8 * i + j]; }
    for (i = 16; i < 80; i++) w[i] = (R64(w[i-2], 19) ^ R64(w[i-2], 61) ^ (w[i-2] >> 6)) + w[i-7] + (R64(w[i-15], 1) ^ R64(w[i-15], 8) ^ (w[i-15] >> 7)) + w[i-16];
    a = H[0]; b = H[1]; c = H[2]; d = H[3]; e = H[4]; f = H[5]; g = H[6]; h = H[7];
    for (i = 0; i < 80; i++) {
        t1 = h + (R64(e, 14) ^ R64(e, 18) ^ R64(e, 41)) + ((e & f) ^ (~e & g)) + K512[i] + w[i];
        t2 = (R64(a, 28) ^ R64(a, 34) ^ R64(a, 39)) + ((a & b) ^ (a & c) ^ (b & c));
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    H[0] += a; H[1] += b; H[2] += c; H[3] += d; H[4] += e; H[5] += f; H[6] += g; H[7] += h;
}
static int sha512_of(int alg, const BYTE *p, DWORD n, BYTE *out)   /* alg 3 SHA-384, 4 SHA-512 */
{
    static const U64 i384[8] = { 0xcbbb9d5dc1059ed8ULL,0x629a292a367cd507ULL,0x9159015a3070dd17ULL,0x152fecd8f70e5939ULL,
                                 0x67332667ffc00b31ULL,0x8eb44a8768581511ULL,0xdb0c2e0d64f98fa7ULL,0x47b5481dbefa4fa4ULL };
    static const U64 i512[8] = { 0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,0xa54ff53a5f1d36f1ULL,
                                 0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL };
    U64 H[8]; BYTE last[256]; DWORD full = n & ~127UL, rest = n - full, i, tl; int words = alg == 3 ? 6 : 8, k;
    memcpy(H, alg == 3 ? i384 : i512, sizeof(H));
    for (i = 0; i < full; i += 128) blk512(H, p + i);
    memset(last, 0, sizeof(last)); memcpy(last, p + full, rest); last[rest] = 0x80;
    tl = rest < 112 ? 128 : 256;
    {   U64 bits = (U64)n << 3; for (k = 0; k < 8; k++) last[tl - 1 - k] = (BYTE)(bits >> (8 * k)); }
    blk512(H, last); if (tl == 256) blk512(H, last + 128);
    for (k = 0; k < words; k++) { int j; for (j = 0; j < 8; j++) out[8 * k + j] = (BYTE)(H[k] >> (56 - 8 * j)); }
    return words * 8;
}
static int hash_of(int alg, const BYTE *p, DWORD n, BYTE *out)
{
    HC c;
    if (alg == 3 || alg == 4) return sha512_of(alg, p, n, out);
    hinit(&c, alg); hupd(&c, p, n); return hfin(&c, out);
}
static int dlen(int alg) { return alg == 4 ? 64 : alg == 3 ? 48 : alg == 2 ? 32 : 20; }

/* ================================================================ DER */
typedef struct { BYTE t; DWORD s, cs, ce; } NODE;      /* tag, start of TLV, content start/end (absolute in the buffer) */
static int der_at(const BYTE *b, DWORD n, DWORD i, NODE *o)
{
    DWORD l, j = i + 2, k;
    if (i + 2 > n) return 0;
    o->t = b[i]; l = b[i + 1];
    if (l & 0x80) {
        k = l & 0x7f; if (k < 1 || k > 4 || j + k > n) return 0;
        for (l = 0; k--; j++) l = (l << 8) | b[j];
    }
    if (l > n - j) return 0;
    o->s = i; o->cs = j; o->ce = j + l; return 1;
}
static int kids(const BYTE *b, DWORD n, const NODE *p, NODE *o, int max)
{
    DWORD i = p->cs; int c = 0;
    while (i < p->ce && c < max) { if (!der_at(b, p->ce, i, &o[c])) return -1; i = o[c].ce; c++; }
    return (i == p->ce) ? c : -1;
}
static int is_oid(const BYTE *b, const NODE *x, const char *hex)   /* hex = DER content of the OID */
{
    DWORD n = (DWORD)lstrlenA(hex) / 2, i;
    if (x->t != 0x06 || x->ce - x->cs != n) return 0;
    for (i = 0; i < n; i++) {
        int hv = (hex[2*i] <= '9' ? hex[2*i] - '0' : hex[2*i] - 'a' + 10) * 16 + (hex[2*i+1] <= '9' ? hex[2*i+1] - '0' : hex[2*i+1] - 'a' + 10);
        if (b[x->cs + i] != (BYTE)hv) return 0;
    }
    return 1;
}
#define O_SHA256 "608648016503040201"
#define O_SHA1   "2b0e03021a"
#define O_RSA256 "2a864886f70d01010b"
#define O_RSA1   "2a864886f70d010105"
#define O_MSGDIG "2a864886f70d010904"
#define O_EKU    "551d25"
#define O_CODESIGN "2b06010505070303"
#define O_TIMESTAMPING "2b06010505070308"
static int dig_alg(const BYTE *b, const NODE *algseq, DWORD n)   /* AlgorithmIdentifier -> 1 SHA-1, 2 SHA-256, 0 other */
{
    NODE k[2];
    if (kids(b, n, algseq, k, 2) < 1) return 0;
    if (is_oid(b, &k[0], O_SHA256)) return 2;
    if (is_oid(b, &k[0], O_SHA1)) return 1;
    return 0;
}
static int sig_alg(const BYTE *b, const NODE *algseq, DWORD n)
{
    NODE k[2];
    if (kids(b, n, algseq, k, 2) < 1) return 0;
    if (is_oid(b, &k[0], O_RSA256)) return 2;
    if (is_oid(b, &k[0], O_RSA1)) return 1;
    if (is_oid(b, &k[0], "2a864886f70d01010c")) return 3;   /* build 216: sha384WithRSAEncryption */
    if (is_oid(b, &k[0], "2a864886f70d01010d")) return 4;   /*            sha512WithRSAEncryption */
    /* build 161: OIW sha1WithRSASignature (1.3.14.3.2.29) - the same SHA-1/RSA signature under its older identifier. Measured:
     * "Microsoft Code Signing PCA" and "Microsoft Timestamping PCA" (issued by Microsoft Root Authority) in the .NET 4.0
     * package's signatures use it; without it kexnt's check ended with "no trusted root certificate". */
    if (is_oid(b, &k[0], "2b0e03021d")) return 1;
    return 0;
}

/* ================================================================ RSA (PKCS #1 v1.5 verification) */
#define BNMAX 256                                         /* 8192-bit moduli at most */
typedef struct { DWORD v[BNMAX]; int k; } BN;
static void bn_from(BN *x, const BYTE *p, DWORD n, int k)
{
    DWORD i; memset(x->v, 0, sizeof x->v); x->k = k;
    for (i = 0; i < n; i++) { DWORD bit = (n - 1 - i) * 8; if (bit / 32 < BNMAX) x->v[bit / 32] |= (DWORD)p[i] << (bit % 32); }
}
static int bn_cmp(const DWORD *a, const DWORD *b, int k) { int i; for (i = k - 1; i >= 0; i--) if (a[i] != b[i]) return a[i] > b[i] ? 1 : -1; return 0; }
static void bn_sub(DWORD *a, const DWORD *b, int k) { int i; unsigned long long br = 0; for (i = 0; i < k; i++) { unsigned long long d = (unsigned long long)a[i] - b[i] - br; a[i] = (DWORD)d; br = (d >> 63) & 1; } }
/* r = a*b*R^-1 mod n (CIOS) */
static void mont(DWORD *r, const DWORD *a, const DWORD *b, const DWORD *n, int k, DWORD n0)
{
    DWORD t[BNMAX + 2]; int i, j;
    memset(t, 0, sizeof(DWORD) * (k + 2));
    for (i = 0; i < k; i++) {
        unsigned long long c = 0; DWORD m;
        for (j = 0; j < k; j++) { c += (unsigned long long)a[j] * b[i] + t[j]; t[j] = (DWORD)c; c >>= 32; }
        c += t[k]; t[k] = (DWORD)c; t[k+1] = (DWORD)(c >> 32);
        m = t[0] * n0; c = (unsigned long long)m * n[0] + t[0]; c >>= 32;
        for (j = 1; j < k; j++) { c += (unsigned long long)m * n[j] + t[j]; t[j-1] = (DWORD)c; c >>= 32; }
        c += t[k]; t[k-1] = (DWORD)c; c >>= 32; t[k] = t[k+1] + (DWORD)c; t[k+1] = 0;
    }
    if (t[k] || bn_cmp(t, n, k) >= 0) bn_sub(t, n, k);
    memcpy(r, t, sizeof(DWORD) * k);
}
static const BYTE DI256[19] = { 0x30,0x31,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01,0x05,0x00,0x04,0x20 };
static const BYTE DI1[15] = { 0x30,0x21,0x30,0x09,0x06,0x05,0x2b,0x0e,0x03,0x02,0x1a,0x05,0x00,0x04,0x14 };
static const BYTE DI384[19] = { 0x30,0x41,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x02,0x05,0x00,0x04,0x30 };
static const BYTE DI512[19] = { 0x30,0x51,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x03,0x05,0x00,0x04,0x40 };
/* s^e mod n, all big-endian bytes; em gets the result, as long as the modulus without leading zeros. That length, 0 = refused */
int kex_rsa_public(const BYTE *nb, DWORD nl, const BYTE *eb, DWORD el, const BYTE *sg, DWORD sl, BYTE *em)
{
    static BN N, S, X, R2, T; DWORD n0, x; int k, i, bits, top, ok = 0; DWORD ebytes;
    static volatile LONG lk; kex_spin_acquire(&lk);
    while (nl && !*nb) { nb++; nl--; }
    while (sl > nl && !*sg) { sg++; sl--; }
    if (!nl || nl > BNMAX * 4 || nl < 128 || sl > nl || el > 8) goto out;
    k = (int)((nl + 3) / 4);
    bn_from(&N, nb, nl, k); bn_from(&S, sg, sl, k);
    if (!(N.v[0] & 1) || bn_cmp(S.v, N.v, k) >= 0) goto out;
    x = N.v[0]; n0 = x; for (i = 0; i < 5; i++) n0 *= 2 - x * n0; n0 = (DWORD)-(long)n0;     /* -n^-1 mod 2^32 */
    memset(R2.v, 0, sizeof R2.v); R2.v[0] = 1;                                             /* R^2 mod n by doubling */
    for (i = 0; i < 64 * k; i++) {
        DWORD c = 0; int j; for (j = 0; j < k; j++) { DWORD nv = (R2.v[j] << 1) | c; c = R2.v[j] >> 31; R2.v[j] = nv; }
        if (c || bn_cmp(R2.v, N.v, k) >= 0) bn_sub(R2.v, N.v, k);
    }
    mont(X.v, S.v, R2.v, N.v, k, n0);                                                     /* s in Montgomery form */
    memcpy(T.v, X.v, sizeof(DWORD) * k);
    ebytes = el; bits = 0; top = -1;
    { unsigned long long ev = 0; DWORD q; for (q = 0; q < ebytes; q++) ev = (ev << 8) | eb[q];
      for (i = 63; i >= 0; i--) if ((ev >> i) & 1) { top = i; break; }
      if (top < 0) goto out;
      for (i = top - 1; i >= 0; i--) { mont(T.v, T.v, T.v, N.v, k, n0); if ((ev >> i) & 1) mont(T.v, T.v, X.v, N.v, k, n0); bits++; } }
    memset(X.v, 0, sizeof(DWORD) * k); X.v[0] = 1; mont(T.v, T.v, X.v, N.v, k, n0);       /* out of Montgomery form */
    for (i = 0; i < (int)nl; i++) { DWORD bit = (nl - 1 - i) * 8; em[i] = (BYTE)(T.v[bit / 32] >> (bit % 32)); }
    ok = (int)nl;
out:
    InterlockedExchange((LONG *)&lk, 0);
    return ok;
}
/* modulus n, exponent e (big-endian bytes), signature s; digest of alg (1/2) */
static int rsa_verify(const BYTE *nb, DWORD nl, const BYTE *eb, DWORD el, const BYTE *sg, DWORD sl, int alg, const BYTE *dg)
{
    const BYTE *di = alg == 4 ? DI512 : alg == 3 ? DI384 : alg == 2 ? DI256 : DI1; int dil = alg == 1 ? 15 : 19, dl = dlen(alg), i = 2, ok = 0; BYTE *em;
    if (!nl || nl > BNMAX * 4 || !(em = (BYTE *)HeapAlloc(GetProcessHeap(), 0, nl))) return 0;
    if (!(nl = (DWORD)kex_rsa_public(nb, nl, eb, el, sg, sl, em))) { HeapFree(GetProcessHeap(), 0, em); return 0; }
    if (em[0] == 0 && em[1] == 1) {
        while (i < (int)nl && em[i] == 0xff) i++;
        if (i >= 10 && i < (int)nl && em[i] == 0 && (int)nl - i - 1 == dil + dl && !memcmp(em + i + 1, di, dil) && !memcmp(em + i + 1 + dil, dg, dl)) ok = 1;
    }
    HeapFree(GetProcessHeap(), 0, em);
    return ok;
}

/* ================================================================ certificates */
typedef struct {
    const BYTE *d; DWORD n;
    NODE tbs; int salg; const BYTE *sig; DWORD sigl;
    const BYTE *serial; DWORD seriall, ser_s; const BYTE *issuer; DWORD issl; const BYTE *subject; DWORD subl;
    char nb[15], na[15];
    const BYTE *mod; DWORD modl; const BYTE *ex; DWORD exl;
    int has_eku, eku_cs, eku_ts;
} CERTK;
static void tm14(const BYTE *b, const NODE *x, char *o)   /* UTCTime / GeneralizedTime -> "YYYYMMDDHHMMSS" */
{
    DWORD l = x->ce - x->cs; const BYTE *p = b + x->cs; int i;
    memset(o, '0', 14); o[14] = 0;
    if (x->t == 0x17 && l >= 12) { o[0] = (p[0] >= '5') ? '1' : '2'; o[1] = (p[0] >= '5') ? '9' : '0'; for (i = 0; i < 12; i++) o[2 + i] = p[i]; }
    else if (x->t == 0x18 && l >= 14) for (i = 0; i < 14; i++) o[i] = p[i];
}
static int cert_parse(const BYTE *d, DWORD n, CERTK *c)
{
    NODE top, t[3], f[12], v[2], spki[2], rk[2], seq; int nf, k, i;
    memset(c, 0, sizeof(*c)); c->d = d; c->n = n;
    if (!der_at(d, n, 0, &top) || top.t != 0x30 || kids(d, n, &top, t, 3) != 3) return 0;
    c->tbs = t[0]; c->salg = sig_alg(d, &t[1], n);
    if (t[2].t != 0x03 || t[2].ce <= t[2].cs + 1) return 0;
    c->sig = d + t[2].cs + 1; c->sigl = t[2].ce - t[2].cs - 1;
    if ((nf = kids(d, n, &t[0], f, 12)) < 6) return 0;
    k = (f[0].t == 0xa0) ? 1 : 0;
    if (nf < k + 6) return 0;
    c->serial = d + f[k].cs; c->seriall = f[k].ce - f[k].cs;
    c->issuer = d + f[k+2].s; c->issl = f[k+2].ce - f[k+2].s;
    if (kids(d, n, &f[k+3], v, 2) != 2) return 0;
    tm14(d, &v[0], c->nb); tm14(d, &v[1], c->na);
    c->subject = d + f[k+4].s; c->subl = f[k+4].ce - f[k+4].s;
    if (kids(d, n, &f[k+5], spki, 2) != 2 || spki[1].t != 0x03) return 0;
    if (!der_at(d, spki[1].ce, spki[1].cs + 1, &seq) || seq.t != 0x30 || kids(d, n, &seq, rk, 2) != 2) return 0;
    c->mod = d + rk[0].cs; c->modl = rk[0].ce - rk[0].cs; c->ex = d + rk[1].cs; c->exl = rk[1].ce - rk[1].cs;
    for (i = k + 6; i < nf; i++) {
        NODE exts, e[24], p[3], ek, eo[16]; int ne, j, np, no, q;
        if (f[i].t != 0xa3 || !der_at(d, f[i].ce, f[i].cs, &exts) || (ne = kids(d, n, &exts, e, 24)) < 0) continue;
        for (j = 0; j < ne; j++) {
            if ((np = kids(d, n, &e[j], p, 3)) < 2 || !is_oid(d, &p[0], O_EKU)) continue;
            if (!der_at(d, p[np-1].ce, p[np-1].cs, &ek) || (no = kids(d, n, &ek, eo, 16)) < 0) continue;
            c->has_eku = 1;
            for (q = 0; q < no; q++) { if (is_oid(d, &eo[q], O_CODESIGN)) c->eku_cs = 1; if (is_oid(d, &eo[q], O_TIMESTAMPING)) c->eku_ts = 1; }
        }
    }
    return 1;
}
static int cert_signed_by(const CERTK *c, const CERTK *iss)
{
    BYTE h[64];
    if (!c->salg) return 0;
    hash_of(c->salg, c->d + c->tbs.s, c->tbs.ce - c->tbs.s, h);
    return rsa_verify(iss->mod, iss->modl, iss->ex, iss->exl, c->sig, c->sigl, c->salg, h);
}
static int same(const BYTE *a, DWORD al, const BYTE *b, DWORD bl) { return al == bl && !memcmp(a, b, al); }

static int g_rootcopy;
static void path_add(const BYTE *d, DWORD l);
/* trusted roots: the machine's ROOT store (CRYPT32, loaded on demand) */
typedef void *(WINAPI *T_COSS)(ULONG_PTR, LPCSTR);
typedef const void *(WINAPI *T_CECS)(void *, const void *);
typedef BOOL (WINAPI *T_CCS)(void *, DWORD);
static int root_for(const BYTE *issuer, DWORD issl, const CERTK *child)
{
    T_COSS os = (T_COSS)(void *)kex_sysproc("CRYPT32.DLL", "CertOpenSystemStoreA");
    T_CECS en = (T_CECS)(void *)kex_sysproc("CRYPT32.DLL", "CertEnumCertificatesInStore");
    T_CCS cl = (T_CCS)(void *)kex_sysproc("CRYPT32.DLL", "CertCloseStore");
    void *st; const BYTE *cc = NULL; int ok = 0;
    if (!os || !en || !cl || !(st = os(0, "ROOT"))) return 0;
    while (!ok && (cc = (const BYTE *)en(st, cc))) {
        const BYTE *der = *(const BYTE *const *)(cc + 4); DWORD dl = *(const DWORD *)(cc + 8); CERTK r;
        if (der && dl && cert_parse(der, dl, &r) && same(r.subject, r.subl, issuer, issl) && cert_signed_by(child, &r)) { ok = 1; if (g_rootcopy) path_add(der, dl); }
    }
    if (cc) { typedef BOOL (WINAPI *T_FCC)(const void *); T_FCC fc = (T_FCC)(void *)kex_sysproc("CRYPT32.DLL", "CertFreeCertificateContext"); if (fc) fc(cc); }
    cl(st, 0);
    return ok;
}
static int g_last_ms_root;
#define PATHMAX 8
typedef struct { BYTE *der[PATHMAX]; DWORD len[PATHMAX]; int n; } PATHK;   /* leaf .. root, heap copies */
static PATHK *g_path;            /* set by chain_ok for the main signature while kex_ac_verify_file runs (caller holds g_vlk) */
static void path_add(const BYTE *d, DWORD l)
{
    if (!g_path || g_path->n >= PATHMAX || !(g_path->der[g_path->n] = (BYTE *)HeapAlloc(GetProcessHeap(), 0, l))) return;
    memcpy(g_path->der[g_path->n], d, l); g_path->len[g_path->n++] = l;
}
static int ms_root_name(const BYTE *n, DWORD l)   /* the issuer Name ends in CN=Microsoft Root Certificate Authority ... */
{
    static const char m[] = "Microsoft Root Certificate Authority"; DWORD ml = sizeof(m) - 1, i;
    for (i = 0; i + ml <= l; i++) if (!memcmp(n + i, m, ml)) return 1;
    return 0;
}
/* chain from leaf through the certificates of the signature to a trusted root, all valid at time `when` */
static int chain_ok(const CERTK *leaf, const CERTK *certs, int nc, const char *when, int need_ts, char *why)
{
    const CERTK *cur = leaf; int depth, i;
    if (g_path && !need_ts) { while (g_path->n) HeapFree(GetProcessHeap(), 0, g_path->der[--g_path->n]); path_add(leaf->d, leaf->n); }
    g_rootcopy = g_path && !need_ts;
    if (leaf->has_eku && !(need_ts ? leaf->eku_ts : leaf->eku_cs)) { lstrcpyA(why, "certificate not for this use"); return 0; }
    for (depth = 0; depth < 6; depth++) {
        if (lstrcmpA(when, cur->nb) < 0 || lstrcmpA(when, cur->na) > 0) { lstrcpyA(why, "certificate not valid at the signing time"); return 0; }
        for (i = 0; i < nc; i++)
            if (&certs[i] != cur && same(certs[i].subject, certs[i].subl, cur->issuer, cur->issl) && !same(certs[i].subject, certs[i].subl, cur->subject, cur->subl)) break;
        if (i < nc) { if (!cert_signed_by(cur, &certs[i])) { lstrcpyA(why, "certificate signature invalid"); return 0; } cur = &certs[i]; if (g_rootcopy) path_add(cur->d, cur->n); continue; }
        if (root_for(cur->issuer, cur->issl, cur)) { if (!need_ts) g_last_ms_root = ms_root_name(cur->issuer, cur->issl); return 1; }
        lstrcpyA(why, "no trusted root certificate"); return 0;
    }
    lstrcpyA(why, "certificate chain too long"); return 0;
}

/* ================================================================ PKCS #7 / Authenticode */
#define MAXC 12
typedef struct { const BYTE *b; DWORD n; NODE encap; CERTK c[MAXC]; int nc; NODE signer; } SD;
static int sd_parse(const BYTE *b, DWORD n, DWORD at, SD *s)
{
    NODE ci, k[3], sd, f[8], cl[MAXC + 4], si[4]; int nf, i, ncl;
    memset(s, 0, sizeof(*s)); s->b = b; s->n = n;
    if (!der_at(b, n, at, &ci) || kids(b, n, &ci, k, 3) < 2 || k[1].t != 0xa0) return 0;
    if (!der_at(b, k[1].ce, k[1].cs, &sd) || (nf = kids(b, n, &sd, f, 8)) < 4) return 0;
    s->encap = f[2];
    for (i = 3; i < nf - 1; i++)
        if (f[i].t == 0xa0 && (ncl = kids(b, n, &f[i], cl, MAXC + 4)) > 0) {
            int j; for (j = 0; j < ncl && s->nc < MAXC; j++) if (cert_parse(b + cl[j].s, cl[j].ce - cl[j].s, &s->c[s->nc])) s->nc++;
        }
    if (f[nf-1].t != 0x31 || kids(b, n, &f[nf-1], si, 4) < 1) return 0;
    s->signer = si[0];
    return 1;
}
/* checks one SignerInfo: messageDigest = hash(content), signature over the authenticated attributes; returns the
 * signer's certificate index, the signature value and the unauthenticated attributes node */
static int signer_ok(SD *s, const BYTE *content, DWORD cl, int *ci, const BYTE **sig, DWORD *sigl, NODE *unauth, char *why)
{
    const BYTE *b = s->b; DWORD n = s->n; NODE f[8], ias[2], a[16], av[2], vals[2]; int nf, alg, salg, i, na, k = 3;
    BYTE md[64], ah[64], *aset; DWORD al; const BYTE *mdv = NULL; DWORD mdl = 0; int ok;
    if ((nf = kids(b, n, &s->signer, f, 8)) < 5 || kids(b, n, &f[1], ias, 2) != 2) { lstrcpyA(why, "signer info malformed"); return 0; }
    if (!(alg = dig_alg(b, &f[2], n))) { lstrcpyA(why, "digest algorithm not supported"); return 0; }
    if (f[3].t != 0xa0) { lstrcpyA(why, "no authenticated attributes"); return 0; }
    if ((na = kids(b, n, &f[3], a, 16)) < 0) return 0;
    for (i = 0; i < na; i++) {
        if (kids(b, n, &a[i], av, 2) != 2 || !is_oid(b, &av[0], O_MSGDIG) || kids(b, n, &av[1], vals, 1) != 1 || vals[0].t != 0x04) continue;
        mdv = b + vals[0].cs; mdl = vals[0].ce - vals[0].cs;
    }
    hash_of(alg, content, cl, md);
    if (!mdv || mdl != (DWORD)dlen(alg) || memcmp(mdv, md, mdl)) { lstrcpyA(why, "message digest mismatch"); return 0; }
    k = 4; salg = sig_alg(b, &f[k], n);
    { NODE ka[2]; if (!salg && kids(b, n, &f[k], ka, 2) >= 1 && is_oid(b, &ka[0], "2a864886f70d010101")) salg = alg; }   /* rsaEncryption */
    if (!salg || f[k+1].t != 0x04) { lstrcpyA(why, "signature algorithm not supported"); return 0; }
    *sig = b + f[k+1].cs; *sigl = f[k+1].ce - f[k+1].cs;
    memset(unauth, 0, sizeof(*unauth)); if (nf > k + 2 && f[k+2].t == 0xa1) *unauth = f[k+2];
    for (i = 0; i < s->nc; i++)
        if (same(s->c[i].issuer, s->c[i].issl, b + ias[0].s, ias[0].ce - ias[0].s) && same(s->c[i].serial, s->c[i].seriall, b + ias[1].cs, ias[1].ce - ias[1].cs)) break;
    if (i == s->nc) { lstrcpyA(why, "signer certificate missing"); return 0; }
    al = f[3].ce - f[3].s;
    if (!(aset = (BYTE *)HeapAlloc(GetProcessHeap(), 0, al))) return 0;
    memcpy(aset, b + f[3].s, al); aset[0] = 0x31;                                  /* hashed as SET OF */
    hash_of(salg, aset, al, ah); HeapFree(GetProcessHeap(), 0, aset);
    ok = rsa_verify(s->c[i].mod, s->c[i].modl, s->c[i].ex, s->c[i].exl, *sig, *sigl, salg, ah);
    if (!ok) { lstrcpyA(why, "signature invalid"); return 0; }
    *ci = i; return 1;
}
/* RFC 3161 timestamp in the unauthenticated attributes -> time "YYYYMMDDHHMMSS"; 0 if none (or not valid) */
/* build 161: the classic Authenticode timestamp - a PKCS #9 counterSignature (1.2.840.113549.1.9.6) among the signer's
 * unauthenticated attributes, as Windows' timestamp service wrote it before RFC 3161. Its value is a SignerInfo over the
 * outer signature value: messageDigest = hash of that value, signingTime (1.2.840.113549.1.9.5) among its authenticated
 * attributes, its certificate among the outer signature's certificates. Measured: netfx_Core.mzz of the .NET 4.0 package
 * (signed 2010, certificate long expired) - kexnt's check said "certificate not valid at the signing time" because only
 * RFC 3161 tokens were read, so the current date was used. */
static SD *g_outer_sd;                                    /* the outer SignedData, set by kex_ac_verify_file */
static int legacy_timestamp(const BYTE *b, DWORD n, const NODE *a, int na, const BYTE *sig, DWORD sigl, char *when, char *why)
{
    NODE av[2], vals[2], f[8], at[16], tv[2], tval[2]; int i, k, nat, ci, ok = 0; SD *cs; const BYTE *csig; DWORD csigl; NODE cun;
    if (!g_outer_sd) return 0;
    for (i = 0; i < na; i++) if (kids(b, n, &a[i], av, 2) == 2 && is_oid(b, &av[0], "2a864886f70d010906") && kids(b, n, &av[1], vals, 1) == 1) break;
    if (i == na || vals[0].t != 0x30) return 0;
    /* the signing time, from the countersigner's authenticated attributes */
    if (kids(b, n, &vals[0], f, 8) < 5 || f[3].t != 0xa0 || (nat = kids(b, n, &f[3], at, 16)) < 0) return 0;
    for (k = 0; k < nat; k++)
        if (kids(b, n, &at[k], tv, 2) == 2 && is_oid(b, &tv[0], "2a864886f70d010905") && kids(b, n, &tv[1], tval, 1) == 1 &&
            (tval[0].t == 0x17 || tval[0].t == 0x18)) break;
    if (k == nat) return 0;
    if (!(cs = (SD *)HeapAlloc(GetProcessHeap(), 0, sizeof(SD)))) return 0;
    *cs = *g_outer_sd; cs->signer = vals[0];                 /* same certificates, the countersigner's SignerInfo */
    if (!signer_ok(cs, sig, sigl, &ci, &csig, &csigl, &cun, why)) goto out;
    tm14(b, &tval[0], when);
    if (!chain_ok(&cs->c[ci], cs->c, cs->nc, when, 1, why)) goto out;
    ok = 1;
out:
    HeapFree(GetProcessHeap(), 0, cs);
    return ok;
}
static int timestamp(const BYTE *b, DWORD n, const NODE *unauth, const BYTE *sig, DWORD sigl, char *when, char *why)
{
    NODE a[8], av[2], vals[2], e[3], oc, tst, tf[10], mi[2]; int na, i, ci; SD *ts; const BYTE *tsig; DWORD tsigl; NODE tun;
    BYTE h[64]; int alg, ok = 0;
    if (!unauth->ce || (na = kids(b, n, unauth, a, 8)) < 0) return 0;
    for (i = 0; i < na; i++) if (kids(b, n, &a[i], av, 2) == 2 && is_oid(b, &av[0], "2b0601040182370303" "01") && kids(b, n, &av[1], vals, 1) == 1) break;
    if (i == na) return legacy_timestamp(b, n, a, na, sig, sigl, when, why);
    if (!(ts = (SD *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(SD)))) return 0;
    if (!sd_parse(b, n, vals[0].s, ts) || kids(b, n, &ts->encap, e, 3) < 2 || e[1].t != 0xa0 || !der_at(b, e[1].ce, e[1].cs, &oc) || oc.t != 0x04) goto out;
    if (!der_at(b, oc.ce, oc.cs, &tst) || kids(b, n, &tst, tf, 10) < 5 || kids(b, n, &tf[2], mi, 2) != 2 || !(alg = dig_alg(b, &mi[0], n))) goto out;
    hash_of(alg, sig, sigl, h);
    if (mi[1].t != 0x04 || mi[1].ce - mi[1].cs != (DWORD)dlen(alg) || memcmp(b + mi[1].cs, h, mi[1].ce - mi[1].cs)) { lstrcpyA(why, "timestamp for another signature"); goto out; }
    if (tf[4].t != 0x18) goto out;
    tm14(b, &tf[4], when);
    if (!signer_ok(ts, b + oc.cs, oc.ce - oc.cs, &ci, &tsig, &tsigl, &tun, why)) goto out;
    if (!chain_ok(&ts->c[ci], ts->c, ts->nc, when, 1, why)) goto out;
    ok = 1;
out:
    HeapFree(GetProcessHeap(), 0, ts);
    return ok;
}

/* ================================================================ files */
typedef struct { HANDLE h; DWORD size; } FK;
static int frd(FK *f, DWORD off, void *buf, DWORD n)
{
    DWORD got = 0;
    if (off > f->size || n > f->size - off) return 0;
    if (SetFilePointer(f->h, (LONG)off, NULL, FILE_BEGIN) == 0xFFFFFFFF && GetLastError() != NO_ERROR) return 0;
    return ReadFile(f->h, buf, n, &got, NULL) && got == n;
}
static int fhash(FK *f, HC *c, DWORD a, DWORD b)
{
    static BYTE buf[65536]; static volatile LONG lk; int ok = 1;
    kex_spin_acquire(&lk);
    while (a < b && ok) { DWORD n = b - a > sizeof buf ? sizeof buf : b - a; if (!frd(f, a, buf, n)) ok = 0; else { hupd(c, buf, n); a += n; } }
    InterlockedExchange((LONG *)&lk, 0);
    return ok;
}
static BYTE *fblob(FK *f, DWORD off, DWORD n) { BYTE *p; if (!n || n > (64UL << 20)) return NULL; if (!(p = (BYTE *)HeapAlloc(GetProcessHeap(), 0, n))) return NULL; if (!frd(f, off, p, n)) { HeapFree(GetProcessHeap(), 0, p); return NULL; } return p; }

/* PE: returns the signature (heap) and fills the ranges to hash */
typedef struct { DWORD a, b; } RANGE;
static BYTE *pe_sig(FK *f, RANGE *r, int *nr, DWORD *sl)
{
    BYTE h[0x400]; DWORD pe, cks, cdir, off, sz; WORD magic;
    if (f->size < sizeof h || !frd(f, 0, h, sizeof h) || h[0] != 'M' || h[1] != 'Z') return NULL;
    pe = *(DWORD *)(h + 0x3c); if (pe > sizeof h - 0xa0) return NULL;
    magic = *(WORD *)(h + pe + 24); cks = pe + 24 + 64; cdir = pe + 24 + (magic == 0x10b ? 128 : 144);
    if (cdir + 8 > sizeof h) return NULL;
    off = *(DWORD *)(h + cdir); sz = *(DWORD *)(h + cdir + 4);
    if (!off || sz < 8 || off > f->size || sz > f->size - off) return NULL;
    r[0].a = 0; r[0].b = cks; r[1].a = cks + 4; r[1].b = cdir; r[2].a = cdir + 8; r[2].b = off; r[3].a = off + sz; r[3].b = f->size; *nr = 4;
    *sl = sz - 8;
    return fblob(f, off + 8, sz - 8);
}
static BYTE *cab_sig(FK *f, RANGE *r, int *nr, DWORD *sl)
{
    BYTE h[60]; DWORD so, ss;
    if (f->size < 60 || !frd(f, 0, h, 60) || memcmp(h, "MSCF", 4) || !(*(WORD *)(h + 30) & 4) || *(WORD *)(h + 36) != 20) return NULL;
    so = *(DWORD *)(h + 44); ss = *(DWORD *)(h + 48);
    if (so < 60 || so > f->size || ss > f->size - so) return NULL;
    r[0].a = 0; r[0].b = 4; r[1].a = 8; r[1].b = 34; r[2].a = 56; r[2].b = so; *nr = 3; *sl = ss;
    return fblob(f, so, ss);
}

/* ---- OLE compound file (MSI / MSP) */
typedef struct { FK *f; DWORD ss, mss, cutoff; DWORD *fat, nfat; DWORD *mfat, nmfat; BYTE *dir; DWORD ndir; BYTE *mini; DWORD minil; } CFBK;
#define ENDCH 0xFFFFFFF0UL
static DWORD soff(CFBK *c, DWORD s) { return (s + 1) * c->ss; }
static BYTE *chain_read(CFBK *c, DWORD s, DWORD *len)
{
    DWORD n = 0, x = s, i; BYTE *p;
    /* build 161: at most 64 MB, so n * ss cannot wrap (a crafted FAT cycle made n = 2^20 with ss 4096 -> 0-byte block) */
    while (x < ENDCH && x < c->nfat && n < c->nfat) { if (n >= (64UL << 20) / c->ss) return NULL; x = c->fat[x]; n++; }
    if (!n || !(p = (BYTE *)HeapAlloc(GetProcessHeap(), 0, n * c->ss))) return NULL;
    for (i = 0, x = s; i < n; i++, x = c->fat[x]) if (!frd(c->f, soff(c, x), p + i * c->ss, c->ss)) { HeapFree(GetProcessHeap(), 0, p); return NULL; }
    *len = n * c->ss; return p;
}
static void cfb_free(CFBK *c) { HeapFree(GetProcessHeap(), 0, c->fat); HeapFree(GetProcessHeap(), 0, c->mfat); HeapFree(GetProcessHeap(), 0, c->dir); HeapFree(GetProcessHeap(), 0, c->mini); }
static int cfb_open(FK *f, CFBK *c)
{
    BYTE h[512]; DWORD nfat, ndif, dif, *secs = NULL, ns = 0, i, l; static const BYTE sigb[8] = { 0xd0,0xcf,0x11,0xe0,0xa1,0xb1,0x1a,0xe1 };
    memset(c, 0, sizeof(*c)); c->f = f;
    if (!frd(f, 0, h, 512) || memcmp(h, sigb, 8)) return 0;
    /* build 161: only the two sector sizes and the one mini-sector size the format has; FAT and DIF at most 64 MB, so no
     * size below can wrap (review: nfat 0x100000 x 4096 = 2^32 -> 0-byte block, then 4 KB reads into it) */
    if ((*(WORD *)(h + 30) != 9 && *(WORD *)(h + 30) != 12) || *(WORD *)(h + 32) != 6) return 0;
    c->ss = 1UL << *(WORD *)(h + 30); c->mss = 1UL << *(WORD *)(h + 32); c->cutoff = *(DWORD *)(h + 56);
    nfat = *(DWORD *)(h + 44); dif = *(DWORD *)(h + 68); ndif = *(DWORD *)(h + 72);
    if (nfat > (64UL << 20) / c->ss || ndif > (64UL << 20) / c->ss) return 0;
    if (!(secs = (DWORD *)HeapAlloc(GetProcessHeap(), 0, (109 + ndif * (c->ss / 4)) * 4))) return 0;
    memcpy(secs, h + 76, 109 * 4); ns = 109;
    for (i = 0; i < ndif && dif < ENDCH; i++) {
        if (!frd(f, soff(c, dif), secs + ns, c->ss)) { HeapFree(GetProcessHeap(), 0, secs); return 0; }
        ns += c->ss / 4 - 1; dif = secs[ns];
    }
    if (nfat > ns || !(c->fat = (DWORD *)HeapAlloc(GetProcessHeap(), 0, nfat * c->ss))) { HeapFree(GetProcessHeap(), 0, secs); return 0; }
    for (i = 0; i < nfat; i++) if (!frd(f, soff(c, secs[i]), (BYTE *)c->fat + i * c->ss, c->ss)) { HeapFree(GetProcessHeap(), 0, secs); return 0; }
    HeapFree(GetProcessHeap(), 0, secs);
    c->nfat = nfat * (c->ss / 4);
    if (!(c->dir = chain_read(c, *(DWORD *)(h + 48), &l))) return 0;
    c->ndir = l / 128;
    if (*(DWORD *)(h + 60) < ENDCH) { if (!(c->mfat = (DWORD *)chain_read(c, *(DWORD *)(h + 60), &l))) return 0; c->nmfat = l / 4; }
    {   DWORD rs = *(DWORD *)(c->dir + 116), rz = *(DWORD *)(c->dir + 120);
        if (rs < ENDCH) { if (!(c->mini = chain_read(c, rs, &l))) return 0; c->minil = rz < l ? rz : l; } }
    return 1;
}
static BYTE *ent(CFBK *c, DWORD i) { return c->dir + i * 128; }
static DWORD ent_namelen(const BYTE *e) { WORD nl = *(const WORD *)(e + 64); return nl >= 2 && nl <= 64 ? nl - 2u : 0; }
static int is_signame(const BYTE *e)
{
    static const char a[] = "\x05" "DigitalSignature", b[] = "\x05" "MsiDigitalSignatureEx"; DWORD l = ent_namelen(e), i; const char *s;
    for (s = a; ; s = b) {
        if (l == (DWORD)lstrlenA(s) * 2) { for (i = 0; i < l / 2; i++) if (e[2*i] != (BYTE)s[i] || e[2*i+1]) break; if (i == l / 2) return s == a ? 1 : 2; }
        if (s == b) return 0;
    }
}
static int name_cmp(CFBK *c, DWORD x, DWORD y)
{
    const BYTE *a = ent(c, x), *b = ent(c, y); DWORD la = ent_namelen(a), lb = ent_namelen(b); int r = memcmp(a, b, la < lb ? la : lb);
    return r ? r : (la < lb ? -1 : la > lb);
}
/* sorted children of storage `s` (indices), without the root's signature streams */
static int children(CFBK *c, DWORD s, DWORD *out, int max)
{
    DWORD stack[512]; int sp = 0, n = 0, i, j;
    stack[sp++] = *(DWORD *)(ent(c, s) + 76);
    while (sp) {
        DWORD k = stack[--sp];
        if (k >= c->ndir || n >= max) continue;
        if (!(s == 0 && is_signame(ent(c, k)))) out[n++] = k;
        if (sp < 510) { stack[sp++] = *(DWORD *)(ent(c, k) + 68); stack[sp++] = *(DWORD *)(ent(c, k) + 72); }
    }
    for (i = 1; i < n; i++) for (j = i; j > 0 && name_cmp(c, out[j-1], out[j]) > 0; j--) { DWORD t = out[j]; out[j] = out[j-1]; out[j-1] = t; }
    return n;
}
static int stream_hash(CFBK *c, DWORD i, HC *h)
{
    const BYTE *e = ent(c, i); DWORD st = *(DWORD *)(e + 116), sz = *(DWORD *)(e + 120), x, done = 0;
    if (sz < c->cutoff) {
        for (x = st; done < sz && x < ENDCH && x < c->nmfat; x = c->mfat[x]) {
            DWORD o = x * c->mss, n = sz - done < c->mss ? sz - done : c->mss;
            if (o + n > c->minil) return 0;
            hupd(h, c->mini + o, n); done += n;
        }
    } else {
        for (x = st; done < sz && x < ENDCH && x < c->nfat; x = c->fat[x]) {
            DWORD a = soff(c, x), n = sz - done < c->ss ? sz - done : c->ss, run = 1;
            while (done + run * c->ss < sz && c->fat[x] == x + 1 && x + 1 < c->nfat) { x++; run++; }   /* contiguous sectors in one read */
            n = sz - done < run * c->ss ? sz - done : run * c->ss;
            if (!fhash(c->f, h, a, a + n)) return 0;
            done += n;
        }
    }
    return done == sz;
}
static void meta(CFBK *c, DWORD i, HC *h, int root)
{
    const BYTE *e = ent(c, i);
    if (!root) hupd(h, e, ent_namelen(e));
    if (e[66] != 2) hupd(h, e + 80, 16); else hupd(h, e + 120, 4);
    hupd(h, e + 96, 4);
    if (!root) hupd(h, e + 100, 16);
}
static int prehash(CFBK *c, DWORD s, HC *h, int root, int depth)
{
    DWORD k[256]; int n, i;
    if (depth > 8) return 0;
    meta(c, s, h, root);
    n = children(c, s, k, 256);
    for (i = 0; i < n; i++) {
        if (ent(c, k[i])[66] == 2) meta(c, k[i], h, 0);
        else if (ent(c, k[i])[66] == 1 && !prehash(c, k[i], h, 0, depth + 1)) return 0;
    }
    return 1;
}
static int content_hash(CFBK *c, DWORD s, HC *h, int depth)
{
    DWORD k[256]; int n, i;
    if (depth > 8) return 0;
    n = children(c, s, k, 256);
    for (i = 0; i < n; i++) {
        BYTE t = ent(c, k[i])[66];
        if (is_signame(ent(c, k[i]))) continue;
        if (t == 2 && !stream_hash(c, k[i], h)) return 0;
        if (t == 1 && !content_hash(c, k[i], h, depth + 1)) return 0;
    }
    hupd(h, ent(c, s) + 80, 16);
    return 1;
}
static BYTE *cfb_stream(CFBK *c, int which, DWORD *len)
{
    DWORD k[256]; DWORD stack[512]; int sp = 0; (void)k;
    stack[sp++] = *(DWORD *)(ent(c, 0) + 76);
    while (sp) {
        DWORD i = stack[--sp]; const BYTE *e;
        if (i >= c->ndir) continue;
        e = ent(c, i);
        if (is_signame(e) == which && e[66] == 2) {
            DWORD sz = *(const DWORD *)(e + 120); BYTE *p; HC dummy; (void)dummy;
            if (!sz || sz > (16UL << 20) || !(p = (BYTE *)HeapAlloc(GetProcessHeap(), 0, sz))) return NULL;
            {   DWORD st = *(const DWORD *)(e + 116), done = 0, x;
                if (sz < c->cutoff) { for (x = st; done < sz && x < ENDCH && x < c->nmfat; x = c->mfat[x]) { DWORD n = sz - done < c->mss ? sz - done : c->mss; if (x * c->mss + n > c->minil) break; memcpy(p + done, c->mini + x * c->mss, n); done += n; } }
                else for (x = st; done < sz && x < ENDCH && x < c->nfat; x = c->fat[x]) { DWORD n = sz - done < c->ss ? sz - done : c->ss; if (!frd(c->f, soff(c, x), p + done, n)) break; done += n; }
                if (done != sz) { HeapFree(GetProcessHeap(), 0, p); return NULL; } }
            *len = sz; return p;
        }
        if (sp < 510) { stack[sp++] = *(const DWORD *)(e + 68); stack[sp++] = *(const DWORD *)(e + 72); }
    }
    return NULL;
}

/* ================================================================ entry point */
/* 1 = the file's Authenticode signature is valid and chains to a trusted root (2 = and that root is a Microsoft root);
 * 0 = not verified (why says what). */
static void *make_chain(PATHK *p);
static volatile LONG g_vlk;
int kex_ac_verify_file(LPCWSTR path, char *why, void **chain_out)
{
    char a[MAX_PATH]; FK f; BYTE *p7 = NULL; DWORD p7l = 0; RANGE r[4]; int nr = 0, fmt = 0, ok = 0, ci, alg; SD *s = NULL;
    NODE e[3], ind, sp[3], di[2]; BYTE want[32], got[32]; DWORD wl; const BYTE *sig; DWORD sigl; NODE unauth; char when[15];
    CFBK cf; BYTE *ex = NULL; DWORD exl = 0; HC h;
    PATHK pk; memset(&pk, 0, sizeof pk);
    lstrcpyA(why, "not checked");
    if (chain_out) *chain_out = NULL;
    memset(&cf, 0, sizeof cf);
    if (!path || !WideCharToMultiByte(CP_ACP, 0, path, -1, a, MAX_PATH, NULL, NULL)) return 0;
    f.h = CreateFileA(a, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (f.h == INVALID_HANDLE_VALUE) { lstrcpyA(why, "cannot open the file"); return 0; }
    kex_spin_acquire(&g_vlk); g_path = &pk;
    f.size = GetFileSize(f.h, NULL);
    if ((p7 = pe_sig(&f, r, &nr, &p7l))) fmt = 1;
    else if ((p7 = cab_sig(&f, r, &nr, &p7l))) fmt = 2;
    else if (cfb_open(&f, &cf) && (p7 = cfb_stream(&cf, 1, &p7l))) { fmt = 3; ex = cfb_stream(&cf, 2, &exl); }
    if (!fmt) { lstrcpyA(why, "no signature in a format known here"); goto out; }
    if (!(s = (SD *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(SD))) || !sd_parse(p7, p7l, 0, s)) { lstrcpyA(why, "signature malformed"); goto out; }
    /* SpcIndirectDataContent: SEQUENCE { data, DigestInfo { alg, digest } } */
    if (kids(p7, p7l, &s->encap, e, 3) < 2 || e[1].t != 0xa0 || !der_at(p7, e[1].ce, e[1].cs, &ind) || kids(p7, p7l, &ind, sp, 3) < 2 ||
        kids(p7, p7l, &sp[1], di, 2) != 2 || di[1].t != 0x04 || !(alg = dig_alg(p7, &di[0], p7l))) { lstrcpyA(why, "indirect data malformed"); goto out; }
    wl = di[1].ce - di[1].cs; if (wl != (DWORD)(alg == 2 ? 32 : 20)) goto out;
    memcpy(want, p7 + di[1].cs, wl);
    hinit(&h, alg);
    if (fmt == 3) {
        if (ex) {
            HC ph; BYTE pv[32]; hinit(&ph, alg);
            if (!prehash(&cf, 0, &ph, 1, 0) || hfin(&ph, pv) != (int)exl || memcmp(pv, ex, exl)) { lstrcpyA(why, "MSI metadata (MsiDigitalSignatureEx) mismatch"); goto out; }
            hupd(&h, ex, exl);
        }
        if (!content_hash(&cf, 0, &h, 0)) { lstrcpyA(why, "MSI streams unreadable"); goto out; }
    } else { int i; for (i = 0; i < nr; i++) if (r[i].b > r[i].a && !fhash(&f, &h, r[i].a, r[i].b)) { lstrcpyA(why, "file unreadable"); goto out; } }
    hfin(&h, got);
    if (memcmp(got, want, wl)) { lstrcpyA(why, "file digest mismatch (file changed after signing)"); goto out; }
    if (!signer_ok(s, p7 + ind.cs, ind.ce - ind.cs, &ci, &sig, &sigl, &unauth, why)) goto out;
    g_outer_sd = s;                                        /* build 161: for legacy_timestamp (under g_vlk) */
    if (!timestamp(p7, p7l, &unauth, sig, sigl, when, why)) {
        SYSTEMTIME t; GetSystemTime(&t);
        when[0] = (char)('0' + t.wYear / 1000); when[1] = (char)('0' + t.wYear / 100 % 10); when[2] = (char)('0' + t.wYear / 10 % 10); when[3] = (char)('0' + t.wYear % 10);
        when[4] = (char)('0' + t.wMonth / 10); when[5] = (char)('0' + t.wMonth % 10); when[6] = (char)('0' + t.wDay / 10); when[7] = (char)('0' + t.wDay % 10);
        when[8] = (char)('0' + t.wHour / 10); when[9] = (char)('0' + t.wHour % 10); when[10] = (char)('0' + t.wMinute / 10); when[11] = (char)('0' + t.wMinute % 10);
        when[12] = (char)('0' + t.wSecond / 10); when[13] = (char)('0' + t.wSecond % 10); when[14] = 0;
    }
    g_last_ms_root = 0;
    if (!chain_ok(&s->c[ci], s->c, s->nc, when, 0, why)) goto out;
    lstrcpyA(why, "verified");
    ok = g_last_ms_root ? 2 : 1;
    if (chain_out) *chain_out = make_chain(&pk);
out:
    g_outer_sd = NULL;
    if (s) HeapFree(GetProcessHeap(), 0, s);
    HeapFree(GetProcessHeap(), 0, p7); HeapFree(GetProcessHeap(), 0, ex); cfb_free(&cf);
    CloseHandle(f.h);
    g_path = NULL; g_rootcopy = 0; InterlockedExchange((LONG *)&g_vlk, 0);
    while (pk.n) HeapFree(GetProcessHeap(), 0, pk.der[--pk.n]);
    return ok;
}

/* ================================================================ WinTrust state after a kexnt verification
 * A program that asks WinVerifyTrust to keep its state (WTD_STATEACTION_VERIFY) reads the signer's chain back:
 * WTHelperProvDataFromStateData -> WTHelperGetProvSignerFromChain -> CertVerifyCertificateChainPolicy(signer->
 * pChainContext) (the .NET 4.8 setup engine, BASE policy). After Windows 98's own failed check that chain is NULL and
 * CRYPT32 crashed reading it (KEXCRASH: CertVerifyCertificateChainPolicy+10f, reading 00000004). For states whose file
 * kexnt verified, the signer gets kexnt's chain marker, and the policy check of that marker reports what kexnt found:
 * no error for the base and Authenticode policies, and for the Microsoft-root policy only when the chain ended at a
 * Microsoft root. Everything else goes to Windows. */
/* A CERT_CHAIN_CONTEXT for a verified file: one simple chain leaf .. root, every element a real CERT_CONTEXT from
 * CRYPT32 (CertCreateCertificateContext), trust status "no errors" (the root element: self-signed). Layouts as in
 * wincrypt.h (cbSize 36 / 32 / 32). Freed when the WinTrust state is closed. */
typedef const void *(WINAPI *T_CCC)(DWORD, const BYTE *, DWORD);
typedef BOOL (WINAPI *T_FCC2)(const void *);
typedef struct { DWORD cb, err, info, cchain; void **rgpchain; DWORD lq; void *rglq; DWORD fresh, freshv; } CHCTX;
typedef struct { DWORD cb, err, info, cel; void **rgpel; void *tl; DWORD fresh, freshv; } SCHAIN;
typedef struct { DWORD cb; const void *ctx; DWORD err, info; void *rev, *iss, *app, *ext; } CELEM;
typedef struct { CHCTX c; SCHAIN s; void *ps; void *pel[PATHMAX]; CELEM el[PATHMAX]; } CHAINK;
static void *make_chain(PATHK *p)
{
    T_CCC cc = (T_CCC)(void *)kex_sysproc("CRYPT32.DLL", "CertCreateCertificateContext"); CHAINK *k; int i;
    if (!cc || p->n < 2 || !(k = (CHAINK *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(CHAINK)))) return NULL;
    for (i = 0; i < p->n; i++) {
        k->el[i].cb = 32; k->el[i].info = (i == p->n - 1) ? 0x0C /* SELF_SIGNED | HAS_NAME_MATCH_ISSUER */ : 0x02 /* NAME_MATCH_ISSUER */;
        if (!(k->el[i].ctx = cc(1 /* X509_ASN_ENCODING */, p->der[i], p->len[i]))) {
            T_FCC2 fc = (T_FCC2)(void *)kex_sysproc("CRYPT32.DLL", "CertFreeCertificateContext");
            while (--i >= 0) if (fc) fc(k->el[i].ctx);
            HeapFree(GetProcessHeap(), 0, k); return NULL;
        }
        k->pel[i] = &k->el[i];
    }
    k->s.cb = 32; k->s.cel = p->n; k->s.rgpel = k->pel; k->ps = &k->s;
    k->c.cb = 36; k->c.cchain = 1; k->c.rgpchain = &k->ps;
    return k;
}
static void free_chain(void *v)
{
    CHAINK *k = (CHAINK *)v; T_FCC2 fc = (T_FCC2)(void *)kex_sysproc("CRYPT32.DLL", "CertFreeCertificateContext"); DWORD i;
    if (!k) return;
    for (i = 0; i < k->s.cel; i++) if (fc && k->el[i].ctx) fc(k->el[i].ctx);
    HeapFree(GetProcessHeap(), 0, k);
}

/* ================================================================ WinTrust state after a kexnt verification
 * A program that asks WinVerifyTrust to keep its state (WTD_STATEACTION_VERIFY) reads the signer's chain back:
 * WTHelperProvDataFromStateData -> WTHelperGetProvSignerFromChain -> CertVerifyCertificateChainPolicy(signer->
 * pChainContext), then walks that chain to the root certificate (the .NET 4.8 setup engine: BASE policy, then a check of
 * the root). After Windows 98's own failed check that chain is NULL and CRYPT32 crashed reading it (KEXCRASH:
 * CertVerifyCertificateChainPolicy+10f, reading 00000004). For a state whose file kexnt verified, the signer carries the
 * chain kexnt verified (above); its policy check reports what kexnt found: no error for the base and Authenticode
 * policies, and for the Microsoft-root policy only when the chain ends at a Microsoft root. Everything else goes to
 * Windows. */
typedef struct { DWORD cb; FILETIME asof; DWORD ncert; void *certs; DWORD type; void *signer; DWORD err; DWORD ncs; void *cs; void *chain; DWORD verr; } SGNR_K;
/* build 215: a list without a limit. The table held 32 states: with all of them open, the next verified file took over a random one and
 * freed its certificate chain while the program could still be reading it, and that state lost its signer (the NULL chain CRYPT32
 * crashes on, above). An entry lives until its state is closed or verified again by the same thread; the program holds
 * pointers to its sg. Newest first; allocated and freed outside the lock. */
typedef struct APPROVED { struct APPROVED *next; HANDLE state; DWORD tid; int ms; void *prov; void *chain; SGNR_K sg; } APPROVED;
static APPROVED *g_app;
static volatile LONG g_applk;
static struct { DWORD cb; BYTE rest[0x80]; } g_fake_prov = { 0x34, { 0 } };
void kex_ac_approve(HANDLE state, int ms, void *chain)
{
    APPROVED *a = (APPROVED *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*a)), *o, **p; DWORD tid = GetCurrentThreadId();
    if (a) { a->state = state; a->tid = tid; a->ms = ms; a->chain = chain; a->sg.cb = sizeof(SGNR_K); a->sg.chain = chain; }
    kex_spin_acquire(&g_applk);
    for (p = &g_app; *p && ((*p)->state != state || (*p)->tid != tid); p = &(*p)->next) ;
    if ((o = *p)) *p = o->next;                           /* what it said about an earlier file is over, also without memory */
    if (a) { a->next = g_app; g_app = a; }
    InterlockedExchange((LONG *)&g_applk, 0);
    if (!a) free_chain(chain);
    if (o) { free_chain(o->chain); HeapFree(GetProcessHeap(), 0, o); }
}
void kex_ac_forget(HANDLE state)
{
    APPROVED *fr = NULL, *a, **p;
    if (!g_app) return;
    kex_spin_acquire(&g_applk);
    for (p = &g_app; (a = *p) != NULL; ) if (a->state == state) { *p = a->next; a->next = fr; fr = a; } else p = &a->next;
    InterlockedExchange((LONG *)&g_applk, 0);
    while ((a = fr) != NULL) { fr = a->next; free_chain(a->chain); HeapFree(GetProcessHeap(), 0, a); }
}
/* these three under g_applk */
static APPROVED *find_state(HANDLE st) { APPROVED *a; for (a = g_app; a; a = a->next) if (a->state == st || (!st && a->tid == GetCurrentThreadId())) break; return a; }
static APPROVED *find_prov(void *p) { APPROVED *a; for (a = g_app; a; a = a->next) if (a->prov == p) break; return a; }
static APPROVED *find_chain(const void *c) { APPROVED *a; for (a = c ? g_app : NULL; a; a = a->next) if (a->chain == c) break; return a; }
typedef void *(WINAPI *T_PDS)(HANDLE);
void *KEXAPI kex_WTHelperProvDataFromStateData(HANDLE st)
{
    T_PDS f = (T_PDS)(void *)kex_sysproc("WINTRUST.DLL", "WTHelperProvDataFromStateData"); void *r = f ? f(st) : NULL; APPROVED *a;
    kex_spin_acquire(&g_applk);
    if ((a = find_state(st))) { if (!r) r = &g_fake_prov; a->prov = r; }
    InterlockedExchange((LONG *)&g_applk, 0);
    return r;
}
typedef void *(WINAPI *T_GPS)(void *, DWORD, BOOL, DWORD);
void *KEXAPI kex_WTHelperGetProvSignerFromChain(void *prov, DWORD idx, BOOL counter, DWORD cidx)
{
    T_GPS f = (T_GPS)(void *)kex_sysproc("WINTRUST.DLL", "WTHelperGetProvSignerFromChain"); void *r = NULL; APPROVED *a;
    if (prov != &g_fake_prov && f) r = f(prov, idx, counter, cidx);
    kex_spin_acquire(&g_applk); a = find_prov(prov);
    if (a && !counter && idx == 0 && a->chain && (!r || IsBadReadPtr(r, 0x2c) || !((SGNR_K *)r)->chain)) r = &a->sg;
    InterlockedExchange((LONG *)&g_applk, 0);
    return r;
}
typedef BOOL (WINAPI *T_CVP)(LPCSTR, const void *, void *, DWORD *);
BOOL KEXAPI kex_CertVerifyCertificateChainPolicy(LPCSTR oid, const void *chain, void *para, DWORD *status)
{
    T_CVP f; APPROVED *a; int ms = -1;
    kex_spin_acquire(&g_applk); if ((a = find_chain(chain))) ms = a->ms; InterlockedExchange((LONG *)&g_applk, 0);
    if (ms >= 0) {
        DWORD p = (DWORD)(ULONG_PTR)oid;
        if (!status || IsBadWritePtr(status, 16)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
        status[1] = 0; status[2] = 0; status[3] = (DWORD)-1;
        if (p > 0xffff || (p != 1 /* BASE */ && p != 2 /* AUTHENTICODE */ && p != 3 /* AUTHENTICODE_TS */ && p != 7 /* MICROSOFT_ROOT */))
            status[1] = 0x800B0109UL;                     /* any other policy: not vouched for here */
        else if (p == 7 && ms != 2) status[1] = 0x800B0109UL;   /* CERT_E_UNTRUSTEDROOT */
        kex_trace("authsha2: chain policy for a kexnt-verified file (policy, error)", p, status[1], 0, 0);
        return TRUE;
    }
    f = (T_CVP)(void *)kex_sysproc("CRYPT32.DLL", "CertVerifyCertificateChainPolicy");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    return f(oid, chain, para, status);
}
void kex_ac_free_chain(void *c) { free_chain(c); }

/* ================================================================ CryptQueryObject (build 161)
 * Windows 98's CryptQueryObject reads a file's embedded signature through a view of the WHOLE file, which Windows 98 maps
 * in the shared arena (0x80000000-0xBFFFFFFF, one block for everything mapped by every process). Measured (probes/cqo.c,
 * probes/arenafill.c): with the arena's largest free block at 142 MB, CryptQueryObject on the 181 MB netfx_Core.mzz
 * (a signed cabinet) FAILS, on SetupUtility.exe it still succeeds; without the filler both succeed (Windows 98's and IE6
 * SP1's CRYPT32 alike). A user's .NET 4.0 setup stopped there after a long session: "netfx_Core.mzz: failed to get
 * certificate. Error: HRESULT 0x80092009" within one second (hashing it takes 30 s), "Download failed" 0x800B010B.
 * When Windows' call fails for a file and an embedded signature was asked for, the signature is read here with plain
 * file reads (PE certificate table, cabinet reserve, MSI DigitalSignature stream - the parsers above) and handed to
 * Windows' CryptQueryObject as a PKCS #7 blob; the result is reported as embedded, as Windows would have. */
typedef BOOL (WINAPI *T_CQO)(DWORD, const void *, DWORD, DWORD, DWORD, DWORD *, DWORD *, DWORD *, void **, void **, const void **);
BOOL KEXAPI kex_CryptQueryObject(DWORD type, const void *obj, DWORD want, DWORD fmts, DWORD flags, DWORD *enc, DWORD *ct, DWORD *ft,
                                 void **store, void **msg, const void **ctx)
{
    T_CQO f = (T_CQO)(void *)kex_sysproc("CRYPT32.DLL", "CryptQueryObject");
    BOOL ok; DWORD err; char a[MAX_PATH]; FK fk; BYTE *p7 = NULL; DWORD p7l = 0; RANGE r[4]; int nr = 0; CFBK cf;
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    ok = f(type, obj, want, fmts, flags, enc, ct, ft, store, msg, ctx);
    if (ok || type != 1 /* CERT_QUERY_OBJECT_FILE */ || !(want & (1UL << 10)) /* PKCS7_SIGNED_EMBED */ || !obj ||
        IsBadStringPtrW((LPCWSTR)obj, MAX_PATH) || !WideCharToMultiByte(CP_ACP, 0, (LPCWSTR)obj, -1, a, MAX_PATH, NULL, NULL))
        return ok;
    err = GetLastError();
    fk.h = CreateFileA(a, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (fk.h == INVALID_HANDLE_VALUE) { SetLastError(err); return FALSE; }
    fk.size = GetFileSize(fk.h, NULL);
    memset(&cf, 0, sizeof cf);
    if (!(p7 = pe_sig(&fk, r, &nr, &p7l)) && !(p7 = cab_sig(&fk, r, &nr, &p7l)) && cfb_open(&fk, &cf)) p7 = cfb_stream(&cf, 1, &p7l);
    cfb_free(&cf);
    CloseHandle(fk.h);
    if (p7 && p7l) {
        struct { DWORD cb; BYTE *pb; } blob; blob.cb = p7l; blob.pb = p7;
        ok = f(2 /* CERT_QUERY_OBJECT_BLOB */, &blob, 1UL << 8 /* PKCS7_SIGNED */, 2 /* FORMAT_FLAG_BINARY */, flags, enc, ct, ft, store, msg, ctx);
        if (ok && ct) *ct = 10;                                  /* CERT_QUERY_CONTENT_PKCS7_SIGNED_EMBED */
        if (ok && ft) *ft = 1;                                   /* CERT_QUERY_FORMAT_BINARY */
        {   void kex_crashlog_text(const char *s); char line[400];
            lstrcpyA(line, ok ? "--- CryptQueryObject: Windows could not read the embedded signature, kexnt read it from the file: "
                              : "--- CryptQueryObject: embedded signature found by kexnt but not accepted: ");
            lstrcatA(line, a); kex_crashlog_text(line); }
        HeapFree(GetProcessHeap(), 0, p7);
        if (ok) return TRUE;
    }
    SetLastError(err);
    return FALSE;
}

/* ================================================================ build 168: SHA-256 hash objects for CryptoAPI
 * Windows 98's providers (Base / Enhanced RSA) know MD2/MD4/MD5/SHA-1 only: CryptCreateHash(CALG_SHA_256) fails with
 * NTE_BAD_ALGID. Measured: JDK 8u181's public-JRE installer (jre.exe, LAUNCHEDFROMJDK) stopped at
 * DeleteFaultyBaseImage: "CryptCreateHash(32780) failed ... 2148073480" -> wrapper exit 1, no public JRE (jusched.log).
 * When the provider refuses CALG_SHA_256 for a plain (unkeyed) hash, kex_CryptCreateHash (stubfix_ext.c) hands out a
 * hash object of kexnt's own (the SHA-256 above). CryptHashData / CryptGetHashParam (HP_ALGID, HP_HASHVAL, HP_HASHSIZE)
 * / CryptSetHashParam (HP_HASHVAL) / CryptDuplicateHash / CryptDestroyHash answer for such objects as the NT providers
 * do; signing or verifying with one fails with NTE_BAD_ALGID (the provider cannot do RSA with SHA-256 here). Every
 * other handle goes to Windows' functions unchanged. */
/* build 214: also HMAC (CALG_HMAC, HMAC_INFO SHA-1 or SHA-256) keyed with one of kexnt's AES keys (aes_ext.c) - the provider
 * cannot take such a key handle. h = 1 SHA-1, 2 SHA-256, 0 = HMAC whose HP_HMAC_INFO has not been set yet. */
/* build 215: each object is a heap block, without a limit. The table held 32: the 33rd live one could not be made and CryptCreateHash
 * failed with NTE_BAD_ALGID, as if SHA-256 were unknown (.NET keeps hash objects alive until its finalizers run). As with
 * the AES keys (aes_ext.c, there also why a handle cannot be mistaken for the provider's): the handle is the object's address,
 * ours only when found in one of 64 lists of live objects; refs = 1 for the list + 1 per running call, the last one wipes
 * and frees. sw_get's result must be given back with sw_put; nothing is allocated or freed under the lock. */
typedef struct SWH { struct SWH *next; volatile LONG refs; int done, hmac, h, kl; HC c; BYTE dig[32], key[32]; } SWH;
int kex_aes_key(ULONG_PTR h, const BYTE **key, DWORD *len);
int kex_aes_key_copy(ULONG_PTR h, BYTE *key, DWORD *len);
#define SWB(h) ((((h) >> 4) ^ ((h) >> 10)) & 63)
static SWH *g_swh[64];
static volatile LONG g_swlk;
static SWH **sw_at(ULONG_PTR h) { SWH **p = &g_swh[SWB(h)]; while (*p && (ULONG_PTR)*p != h) p = &(*p)->next; return p; }   /* under g_swlk */
static SWH *sw_get(ULONG_PTR h)
{
    SWH *s; if (!h || !g_swh[SWB(h)]) return NULL;       /* the usual case: no object of ours there, no lock */
    kex_spin_acquire(&g_swlk); if ((s = *sw_at(h))) InterlockedIncrement((LONG *)&s->refs); InterlockedExchange((LONG *)&g_swlk, 0);
    return s;
}
static void sw_put(SWH *s)
{
    DWORD e;
    if (InterlockedDecrement((LONG *)&s->refs)) return;
    e = GetLastError(); memset(s, 0, sizeof(*s)); HeapFree(GetProcessHeap(), 0, s); SetLastError(e);
}
int kex_swhash_is(ULONG_PTR h)
{
    int r; if (!h || !g_swh[SWB(h)]) return 0;
    kex_spin_acquire(&g_swlk); r = *sw_at(h) != NULL; InterlockedExchange((LONG *)&g_swlk, 0); return r;
}
static SWH *sw_new(void) { SWH *s = (SWH *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*s)); if (s) s->refs = 1; return s; }   /* sw_add when complete */
static ULONG_PTR sw_add(SWH *s)
{
    ULONG_PTR h = (ULONG_PTR)s;
    kex_spin_acquire(&g_swlk); s->next = g_swh[SWB(h)]; g_swh[SWB(h)] = s; InterlockedExchange((LONG *)&g_swlk, 0); return h;
}
int kex_swhash_create(UINT alg, ULONG_PTR key, ULONG_PTR *out)       /* 1 = made one */
{
    SWH *s; static LONG nn; DWORD kl;
    if (key && out && alg == 0x8009 /* CALG_HMAC */ && kex_aes_key(key, NULL, NULL)) {
        if (!(s = sw_new())) return 0;
        if (!kex_aes_key_copy(key, s->key, &kl)) { sw_put(s); return 0; }   /* destroyed meanwhile */
        s->hmac = 1; s->kl = (int)kl; *out = sw_add(s); return 1;
    }
    if (alg != 0x800C /* CALG_SHA_256 */ || key || !out || !(s = sw_new())) return 0;
    s->h = 2; hinit(&s->c, 2); *out = sw_add(s);
    if (InterlockedIncrement(&nn) <= 4) kex_trace("crypt CryptCreateHash CALG_SHA_256 served by kexnt (handle)", (DWORD)*out, 0, 0, 0);
    return 1;
}
#define NTE_BAD_HASH_ 0x80090002UL
#define NTE_BAD_TYPE_ 0x8009000AUL
#define NTE_BAD_HASH_STATE_ 0x8009000CUL
#define NTE_BAD_ALGID_ 0x80090008UL
typedef BOOL (WINAPI *T_CHD)(ULONG_PTR, const BYTE *, DWORD, DWORD);
BOOL KEXAPI kex_CryptHashData(ULONG_PTR h, const BYTE *data, DWORD len, DWORD flags)
{
    static T_CHD f; SWH *s = sw_get(h);
    if (s) {
        BOOL r = FALSE;
        if (s->done || !s->h) SetLastError(NTE_BAD_HASH_STATE_);
        else if (len && (!data || IsBadReadPtr(data, len))) SetLastError(ERROR_INVALID_PARAMETER);
        else { hupd(&s->c, data, len); r = TRUE; }
        sw_put(s); return r;
    }
    if (!f) f = (T_CHD)(void *)kex_sysproc("ADVAPI32.DLL", "CryptHashData");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    return f(h, data, len, flags);
}
static void hmac_pad(SWH *s, BYTE x, BYTE *inner, DWORD il)   /* start the inner hash, or (inner given) finish with the outer one */
{
    BYTE b[64]; int i; memset(b, x, 64); for (i = 0; i < s->kl; i++) b[i] ^= s->key[i];
    hinit(&s->c, s->h); hupd(&s->c, b, 64); memset(b, 0, 64);
    if (inner) { hupd(&s->c, inner, il); hfin(&s->c, inner); }
}
typedef BOOL (WINAPI *T_CGHP)(ULONG_PTR, DWORD, BYTE *, DWORD *, DWORD);
static BOOL sw_getparam(SWH *s, DWORD param, BYTE *data, DWORD *len)
{
    DWORD v, need; const BYTE *src;
    if (!len) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (param == 1 /* HP_ALGID */) { v = s->hmac ? 0x8009 : 0x800C; src = (const BYTE *)&v; need = 4; }
    else if (param == 4 /* HP_HASHSIZE */) { v = s->h == 1 ? 20 : 32; src = (const BYTE *)&v; need = 4; }
    else if (param == 2 /* HP_HASHVAL */) {
        need = s->h == 1 ? 20 : 32; src = s->dig;
        if (!s->h) { SetLastError(NTE_BAD_HASH_STATE_); return FALSE; }
        if (data && !s->done && *len >= need) { hfin(&s->c, s->dig); if (s->hmac) hmac_pad(s, 0x5C, s->dig, need); s->done = 1; } }
    else { SetLastError(NTE_BAD_TYPE_); return FALSE; }
    if (!data) { *len = need; return TRUE; }
    if (*len < need) { *len = need; SetLastError(ERROR_MORE_DATA); return FALSE; }
    memcpy(data, src, need); *len = need; return TRUE;
}
BOOL KEXAPI kex_CryptGetHashParam(ULONG_PTR h, DWORD param, BYTE *data, DWORD *len, DWORD flags)
{
    static T_CGHP f; SWH *s = sw_get(h);
    if (s) { BOOL r = sw_getparam(s, param, data, len); sw_put(s); return r; }
    if (!f) f = (T_CGHP)(void *)kex_sysproc("ADVAPI32.DLL", "CryptGetHashParam");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    return f(h, param, data, len, flags);
}
typedef BOOL (WINAPI *T_CSHP)(ULONG_PTR, DWORD, const BYTE *, DWORD);
static BOOL sw_setparam(SWH *s, DWORD param, const BYTE *data)
{
    if (s->hmac && param == 5 /* HP_HMAC_INFO: hash id, inner pad, length, outer pad, length */) {
        const DWORD *hi = (const DWORD *)data;
        if (!data || IsBadReadPtr(data, 20)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
        if ((hi[0] != 0x8004 && hi[0] != 0x800C) || hi[2] || hi[4]) { SetLastError(NTE_BAD_ALGID_); return FALSE; }   /* own pads: not offered */
        if (s->done) { SetLastError(NTE_BAD_HASH_STATE_); return FALSE; }
        s->h = hi[0] == 0x8004 ? 1 : 2; hmac_pad(s, 0x36, NULL, 0); return TRUE;
    }
    if (s->hmac) { SetLastError(NTE_BAD_TYPE_); return FALSE; }
    if (param != 2 /* HP_HASHVAL */ || !data || IsBadReadPtr(data, 32)) { SetLastError(param != 2 ? NTE_BAD_TYPE_ : ERROR_INVALID_PARAMETER); return FALSE; }
    memcpy(s->dig, data, 32); s->done = 1; return TRUE;
}
BOOL KEXAPI kex_CryptSetHashParam(ULONG_PTR h, DWORD param, const BYTE *data, DWORD flags)
{
    static T_CSHP f; SWH *s = sw_get(h);
    if (s) { BOOL r = sw_setparam(s, param, data); sw_put(s); return r; }
    if (!f) f = (T_CSHP)(void *)kex_sysproc("ADVAPI32.DLL", "CryptSetHashParam");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    return f(h, param, data, flags);
}
typedef BOOL (WINAPI *T_CDH)(ULONG_PTR);
BOOL KEXAPI kex_CryptDestroyHash(ULONG_PTR h)
{
    static T_CDH f; SWH *s = NULL, **p;
    if (h && g_swh[SWB(h)]) { kex_spin_acquire(&g_swlk); p = sw_at(h); if ((s = *p)) *p = s->next; InterlockedExchange((LONG *)&g_swlk, 0); }
    if (s) { sw_put(s); return TRUE; }                    /* the list's reference */
    if (!f) f = (T_CDH)(void *)kex_sysproc("ADVAPI32.DLL", "CryptDestroyHash");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    return f(h);
}
typedef BOOL (WINAPI *T_CDUP)(ULONG_PTR, DWORD *, DWORD, ULONG_PTR *);
BOOL KEXAPI kex_CryptDuplicateHash(ULONG_PTR h, DWORD *reserved, DWORD flags, ULONG_PTR *out)
{
    static T_CDUP f; SWH *s = sw_get(h), *d = NULL;
    if (s) {
        if (!out) SetLastError(ERROR_INVALID_PARAMETER);
        else if (!(d = sw_new())) SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        else { d->done = s->done; d->hmac = s->hmac; d->h = s->h; d->kl = s->kl; memcpy(d->key, s->key, 32); d->c = s->c; memcpy(d->dig, s->dig, 32); *out = sw_add(d); }
        sw_put(s); return d != NULL;
    }
    if (!f) f = (T_CDUP)(void *)kex_sysproc("ADVAPI32.DLL", "CryptDuplicateHash");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    return f(h, reserved, flags, out);
}
typedef BOOL (WINAPI *T_CSHA)(ULONG_PTR, DWORD, LPCSTR, DWORD, BYTE *, DWORD *);
BOOL KEXAPI kex_CryptSignHashA(ULONG_PTR h, DWORD key, LPCSTR desc, DWORD flags, BYTE *sig, DWORD *len)
{
    static T_CSHA f;
    if (kex_swhash_is(h)) { SetLastError(NTE_BAD_ALGID_); return FALSE; }
    if (!f) f = (T_CSHA)(void *)kex_sysproc("ADVAPI32.DLL", "CryptSignHashA");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    {   void kex_ft_crypt(const char *, DWORD, DWORD, void *, int, DWORD, DWORD, DWORD, DWORD);
        BOOL r = f(h, key, desc, flags, sig, len); DWORD e = r ? 0 : GetLastError();
        kex_ft_crypt("CryptSignHashA hash/keyspec/flags/len", r, e, __builtin_return_address(0), 4, (DWORD)h, key, flags, len ? *len : 0);
        SetLastError(e); return r; }
}
typedef BOOL (WINAPI *T_CVSA2)(ULONG_PTR, const BYTE *, DWORD, ULONG_PTR, LPCSTR, DWORD);
BOOL KEXAPI kex_CryptVerifySignatureA(ULONG_PTR h, const BYTE *sig, DWORD len, ULONG_PTR key, LPCSTR desc, DWORD flags)
{
    static T_CVSA2 f;
    if (kex_swhash_is(h)) { SetLastError(NTE_BAD_ALGID_); return FALSE; }
    if (!f) f = (T_CVSA2)(void *)kex_sysproc("ADVAPI32.DLL", "CryptVerifySignatureA");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    {   void kex_ft_crypt(const char *, DWORD, DWORD, void *, int, DWORD, DWORD, DWORD, DWORD);
        BOOL r = f(h, sig, len, key, desc, flags); DWORD e = r ? 0 : GetLastError();
        kex_ft_crypt("CryptVerifySignatureA hash/siglen/key/flags", r, e, __builtin_return_address(0), 4, (DWORD)h, len, (DWORD)key, flags);
        SetLastError(e); return r; }
}

int kex_aes_encrypt(ULONG_PTR h, ULONG_PTR hash, BOOL fin, DWORD flags, BYTE *d, DWORD *len, DWORD cap, BOOL *ok);   /* aes_ext.c */
int kex_aes_decrypt(ULONG_PTR h, ULONG_PTR hash, BOOL fin, DWORD flags, BYTE *d, DWORD *len, BOOL *ok);
int kex_aes_export(ULONG_PTR h, ULONG_PTR exp, DWORD type, DWORD flags, BYTE *d, DWORD *len, BOOL *ok);
/* Diagnostics (FileTrace, ftrace_ext.c): CryptEncrypt / CryptDecrypt / CryptExportKey pass through to Windows 98's
 * CryptoAPI and are logged when KexNG\FileTrace is on (Office 2010's licensing service). */
void kex_ft_crypt(const char *, DWORD, DWORD, void *, int, DWORD, DWORD, DWORD, DWORD);
typedef BOOL (WINAPI *T_CENC)(ULONG_PTR, ULONG_PTR, BOOL, DWORD, BYTE *, DWORD *, DWORD);
BOOL KEXAPI kex_CryptEncrypt(ULONG_PTR key, ULONG_PTR hash, BOOL fin, DWORD flags, BYTE *data, DWORD *len, DWORD buflen)
{
    static T_CENC f; BOOL r; DWORD e, in = len ? *len : 0;
    if (!f) f = (T_CENC)(void *)kex_sysproc("ADVAPI32.DLL", "CryptEncrypt");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (!kex_aes_encrypt(key, hash, fin, flags, data, len, buflen, &r)) r = f(key, hash, fin, flags, data, len, buflen); e = r ? 0 : GetLastError();
    kex_ft_crypt("CryptEncrypt key/final|flags<<8/len in->out/buflen", r, e, __builtin_return_address(0), 4, (DWORD)key, (DWORD)fin | (flags << 8),
                 (in << 16) | (len ? (*len & 0xFFFF) : 0xFFFF), buflen);
    SetLastError(e); return r;
}
typedef BOOL (WINAPI *T_CDEC)(ULONG_PTR, ULONG_PTR, BOOL, DWORD, BYTE *, DWORD *);
BOOL KEXAPI kex_CryptDecrypt(ULONG_PTR key, ULONG_PTR hash, BOOL fin, DWORD flags, BYTE *data, DWORD *len)
{
    static T_CDEC f; BOOL r; DWORD e, in = len ? *len : 0;
    if (!f) f = (T_CDEC)(void *)kex_sysproc("ADVAPI32.DLL", "CryptDecrypt");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (!kex_aes_decrypt(key, hash, fin, flags, data, len, &r)) r = f(key, hash, fin, flags, data, len); e = r ? 0 : GetLastError();
    kex_ft_crypt("CryptDecrypt key/final|flags<<8/len in->out", r, e, __builtin_return_address(0), 3, (DWORD)key, (DWORD)fin | (flags << 8),
                 (in << 16) | (len ? (*len & 0xFFFF) : 0xFFFF), 0);
    SetLastError(e); return r;
}
typedef BOOL (WINAPI *T_CEXK)(ULONG_PTR, ULONG_PTR, DWORD, DWORD, BYTE *, DWORD *);
BOOL KEXAPI kex_CryptExportKey(ULONG_PTR key, ULONG_PTR exp, DWORD type, DWORD flags, BYTE *data, DWORD *len)
{
    static T_CEXK f; BOOL r; DWORD e;
    if (!f) f = (T_CEXK)(void *)kex_sysproc("ADVAPI32.DLL", "CryptExportKey");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (!kex_aes_export(key, exp, type, flags, data, len, &r)) r = f(key, exp, type, flags, data, len); e = r ? 0 : GetLastError();
    kex_ft_crypt("CryptExportKey key/expkey/type|flags<<8/len", r, e, __builtin_return_address(0), 4, (DWORD)key, (DWORD)exp, type | (flags << 8),
                 len ? *len : 0);
    SetLastError(e); return r;
}

void kex_sha256(const void *p, DWORD n, BYTE *out) { HC c; hinit(&c, 2); hupd(&c, (const BYTE *)p, n); hfin(&c, out); }   /* appcont_ext.c */

/* CryptHashCertificate2 (Windows Vista): a hash of the encoded bytes, the algorithm by its CNG name. Steam's libavformat-62.dll
 * imports it. The hash itself is BCRYPT.DLL's work. */
BOOL KEXAPI kex_CryptHashCertificate2(LPCWSTR alg, DWORD flags, void *rsv, const BYTE *p, DWORD n, BYTE *out, DWORD *cb)
{
    typedef LONG (WINAPI *T_O)(PVOID *, LPCWSTR, LPCWSTR, ULONG); typedef LONG (WINAPI *T_C)(PVOID, ULONG); typedef LONG (WINAPI *T_D)(PVOID);
    typedef LONG (WINAPI *T_H)(PVOID, PVOID *, PBYTE, ULONG, PBYTE, ULONG, ULONG); typedef LONG (WINAPI *T_U)(PVOID, PBYTE, ULONG, ULONG);
    typedef LONG (WINAPI *T_G)(PVOID, LPCWSTR, PBYTE, ULONG, ULONG *, ULONG);
    static const WCHAR hl[] = { 'H','a','s','h','D','i','g','e','s','t','L','e','n','g','t','h',0 };
    HMODULE m = LoadLibraryA("BCRYPT.DLL"); T_O o; T_C c; T_D d; T_H h; T_U u, f; T_G g; PVOID a = NULL, x = NULL; DWORD len = 0, k = 0, room, err = 0;
    (void)flags; (void)rsv;
    if (!alg || !cb || (!p && n)) { if (m) FreeLibrary(m); SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    room = *cb;
    if (!m) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    o = (T_O)(void *)GetProcAddress(m, "BCryptOpenAlgorithmProvider"); c = (T_C)(void *)GetProcAddress(m, "BCryptCloseAlgorithmProvider");
    d = (T_D)(void *)GetProcAddress(m, "BCryptDestroyHash"); h = (T_H)(void *)GetProcAddress(m, "BCryptCreateHash");
    u = (T_U)(void *)GetProcAddress(m, "BCryptHashData"); f = (T_U)(void *)GetProcAddress(m, "BCryptFinishHash"); g = (T_G)(void *)GetProcAddress(m, "BCryptGetProperty");
    if (!o || !c || !d || !h || !u || !f || !g) err = ERROR_CALL_NOT_IMPLEMENTED;
    else if (o(&a, alg, NULL, 0) || g(a, hl, (PBYTE)&len, sizeof(len), &k, 0)) err = 0x80090008UL;       /* NTE_BAD_ALGID */
    else {
        *cb = len;
        if (out && room < len) err = ERROR_MORE_DATA;
        else if (out && (h(a, &x, NULL, 0, NULL, 0, 0) || u(x, (PBYTE)p, n, 0) || f(x, out, len, 0))) err = 0x80090020UL;   /* NTE_FAIL */
    }
    if (x) d(x);
    if (a) c(a, 0);
    FreeLibrary(m); if (err) SetLastError(err);
    return !err;
}
