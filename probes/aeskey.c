/* aeskey.c - probe: CryptoAPI session keys (AES-128/192/256 and, for comparison, RC4 which every provider has).
 * "simple": the layout of a SIMPLEBLOB; the wrapped block is printed for a throw-away RSA key whose private half is on
 * the build host, so what is inside can be compared there (RC4 = Windows' own code, AES = kexnt's).
 * AESKEY.EXE > out.txt */
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include "aeskey_pub.h"
#ifndef CALG_AES_128
#define CALG_AES_128 0x660E
#define CALG_AES_192 0x660F
#define CALG_AES_256 0x6610
#endif
#define E(r) ((r) ? 0UL : GetLastError())
static void hex(const char *n, const BYTE *b, DWORD l) { DWORD i; printf("%s ", n); for (i = 0; i < l; i++) printf("%02x", b[i]); printf("\n"); }
static void simple(HCRYPTPROV p, UINT alg, DWORD flags, const char *nm, const BYTE *pub, DWORD pl)
{
    HCRYPTKEY k = 0, r = 0; BYTE b[600], z[64]; DWORD n, m; BOOL ok;
    ok = CryptGenKey(p, alg, flags, &k); printf("%s genkey(%lx) %d %08lx\n", nm, flags, ok, E(ok)); if (!ok) return;
    ok = CryptImportKey(p, pub, pl, 0, 0, &r); printf("  import rsa %lu: %d %08lx\n", pl, ok, E(ok));
    if (ok) {
        n = 0; ok = CryptExportKey(k, r, SIMPLEBLOB, 0, NULL, &n); printf("  export size %d %08lx %lu\n", ok, E(ok), n);
        m = n ? n - 1 : 0; ok = CryptExportKey(k, r, SIMPLEBLOB, 0, b, &m); printf("  export short buffer %d %08lx %lu\n", ok, E(ok), m);
        n = sizeof b; ok = CryptExportKey(k, r, SIMPLEBLOB, 0, b, &n); printf("  export %d %08lx %lu\n", ok, E(ok), n); if (ok) hex("  blob", b, n);
        memset(z, 0, sizeof z); n = 16; ok = CryptEncrypt(k, 0, FALSE, 0, z, &n, sizeof z); printf("  encrypt %d %08lx\n", ok, E(ok)); if (ok) hex("  zeros", z, n);
        memset(z, 7, sizeof z); n = 16; ok = CryptEncrypt(r, 0, TRUE, 0, b, &n, sizeof b); printf("  rsa CryptEncrypt %d %08lx %lu\n", ok, E(ok), n);
    }
    {   static const DWORD q[] = { KP_ALGID, KP_BLOCKLEN, KP_KEYLEN, KP_MODE, KP_PADDING, KP_PERMISSIONS, KP_MODE_BITS, KP_IV, KP_SALT }; int i;
        for (i = 0; i < 9; i++) { memset(z, 0, sizeof z); n = sizeof z; ok = CryptGetKeyParam(k, q[i], z, &n, 0); printf("  param %lu: %d %08lx len %lu ", q[i], ok, E(ok), n); hex("", z, ok ? (n < 32 ? n : 32) : 0); } }
    if (r) CryptDestroyKey(r);
    ok = CryptDestroyKey(k); printf("  destroy %d %08lx\n", ok, E(ok));
}
static HCRYPTKEY plain(HCRYPTPROV p, UINT alg, const BYTE *key, DWORD kl, DWORD flags)
{
    BYTE b[64]; HCRYPTKEY k = 0; BOOL ok; memset(b, 0, 12); b[0] = 8; b[1] = 2; *(DWORD *)(b + 4) = alg; *(DWORD *)(b + 8) = kl; memcpy(b + 12, key, kl);
    ok = CryptImportKey(p, b, 12 + kl, 0, flags, &k); printf("import plain %x: %d %08lx\n", alg, ok, E(ok)); return k;
}
int main(void)
{
    HCRYPTPROV p = 0, q = 0; HCRYPTKEY k, k2; HCRYPTHASH h; BYTE key[32], b[128], iv[16]; DWORD n, m, i, a; BOOL ok; HMAC_INFO hi;
    ok = CryptAcquireContextA(&q, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT); printf("type 1: %d %08lx\n", ok, E(ok));
    if (ok) { simple(q, CALG_RC4, CRYPT_EXPORTABLE, "RC4", PUB1024, sizeof PUB1024); simple(q, CALG_RC4, CRYPT_EXPORTABLE, "RC4 to 2048", PUB2048, sizeof PUB2048); simple(q, CALG_3DES, CRYPT_EXPORTABLE, "3DES", PUB2048, sizeof PUB2048);
              simple(q, CALG_RC4, 0, "RC4 not exportable", PUB1024, sizeof PUB1024); simple(q, CALG_AES_256, CRYPT_EXPORTABLE, "AES in type 1", PUB1024, sizeof PUB1024); }
    ok = CryptAcquireContextA(&p, NULL, NULL, 24, CRYPT_VERIFYCONTEXT); printf("type 24: %d %08lx\n", ok, E(ok)); if (!ok) return 1;
    simple(p, CALG_AES_256, CRYPT_EXPORTABLE, "AES256", PUB2048, sizeof PUB2048); simple(p, CALG_AES_128, CRYPT_EXPORTABLE, "AES128", PUB1024, sizeof PUB1024);
    simple(p, CALG_AES_256, 0, "AES256 not exportable", PUB1024, sizeof PUB1024);
    for (i = 0; i < 32; i++) key[i] = (BYTE)i;
    for (a = CALG_AES_128; a <= CALG_AES_256; a++) {          /* FIPS-197 appendix C: plaintext 00112233..ff, key 00 01 02 .. */
        if (!(k = plain(p, a, key, 16 + 8 * (a - CALG_AES_128), CRYPT_EXPORTABLE))) continue;
        m = CRYPT_MODE_ECB; ok = CryptSetKeyParam(k, KP_MODE, (BYTE *)&m, 0); printf("  ecb %d %08lx\n", ok, E(ok));
        for (i = 0; i < 16; i++) b[i] = (BYTE)(i * 17);
        n = 16; ok = CryptEncrypt(k, 0, FALSE, 0, b, &n, sizeof b); hex("  fips197", b, 16); ok = CryptDecrypt(k, 0, FALSE, 0, b, &n); hex("  back   ", b, 16);
        m = CRYPT_MODE_CBC; CryptSetKeyParam(k, KP_MODE, (BYTE *)&m, 0); for (i = 0; i < 16; i++) iv[i] = (BYTE)(0xF0 + i); CryptSetKeyParam(k, KP_IV, iv, 0);
        for (i = 0; i < 50; i++) b[i] = (BYTE)i;
        ok = CryptDuplicateKey(k, NULL, 0, &k2); printf("  dup %d\n", ok);
        n = 16; ok = CryptEncrypt(k, 0, FALSE, 0, b, &n, sizeof b); m = 34; ok = ok && CryptEncrypt(k, 0, TRUE, 0, b + 16, &m, sizeof b - 16);
        printf("  cbc %d %08lx %lu+%lu ", ok, E(ok), n, m); hex("", b, n + m);
        n += m; ok = CryptDecrypt(k2, 0, TRUE, 0, b, &n); printf("  decrypt %d %08lx %lu ", ok, E(ok), n); hex("", b, n);
        n = 17; ok = CryptEncrypt(k, 0, FALSE, 0, b, &n, sizeof b); printf("  17 bytes, not final: %d %08lx\n", ok, E(ok));
        n = 16; ok = CryptEncrypt(k, 0, TRUE, 0, b, &n, 16); printf("  buffer too small: %d %08lx %lu\n", ok, E(ok), n);
        CryptDestroyKey(k2);
        memset(&hi, 0, sizeof hi); hi.HashAlgid = CALG_SHA1;
        ok = CryptCreateHash(p, CALG_HMAC, k, 0, &h); printf("  hmac create %d %08lx\n", ok, E(ok));
        if (ok) { ok = CryptSetHashParam(h, HP_HMAC_INFO, (BYTE *)&hi, 0); printf("  hmac info %d %08lx\n", ok, E(ok)); CryptHashData(h, (BYTE *)"abc", 3, 0);
                  n = 0; CryptGetHashParam(h, HP_HASHVAL, NULL, &n, 0); printf("  size %lu", n); CryptGetHashParam(h, HP_HASHVAL, b, &n, 0); hex("  hmac-sha1", b, n); CryptDestroyHash(h); }
        CryptDestroyKey(k);
    }
    CryptCreateHash(p, CALG_SHA1, 0, 0, &h); CryptHashData(h, (BYTE *)"password", 8, 0);
    ok = CryptDeriveKey(p, CALG_AES_256, h, CRYPT_EXPORTABLE, &k); printf("derive %d %08lx\n", ok, E(ok));
    if (ok) { n = sizeof b; ok = CryptExportKey(k, 0, 8, 0, b, &n); printf("  export plain %d ", ok); hex("", b, ok ? n : 0); CryptDestroyKey(k); }
    CryptDestroyHash(h); CryptReleaseContext(p, 0); CryptReleaseContext(q, 0); printf("done\n"); return 0;
}
