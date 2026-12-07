/* sha256api.c - CryptoAPI SHA-256 (CALG_SHA_256) as a modern program sees it: SHA256API <log>. Hashes "abc" (FIPS 180-2
 * vector ba7816bf...), a 1 MB buffer in pieces, a duplicate; prints HP_HASHSIZE / HP_ALGID. Subsystem 5.0 -> kexnt. */
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
static void hex(FILE *o, const BYTE *b, DWORD n) { DWORD i; for (i = 0; i < n; i++) fprintf(o, "%02x", b[i]); fprintf(o, "\n"); }
int main(int argc, char **argv)
{
    FILE *o = fopen(argc > 1 ? argv[1] : "SHA256.TXT", "w"); HCRYPTPROV p; HCRYPTHASH h, h2; BYTE d[32], *big; DWORD n, v, i;
    if (!o) return 1;
    if (!CryptAcquireContextA(&p, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) { fprintf(o, "acquire %lx\n", GetLastError()); return 1; }
    if (!CryptCreateHash(p, CALG_SHA_256, 0, 0, &h)) { fprintf(o, "create %lx\n", GetLastError()); return 1; }
    CryptHashData(h, (const BYTE *)"ab", 2, 0);
    if (!CryptDuplicateHash(h, NULL, 0, &h2)) fprintf(o, "dup %lx\n", GetLastError());
    CryptHashData(h, (const BYTE *)"c", 1, 0); CryptHashData(h2, (const BYTE *)"c", 1, 0);
    n = 4; CryptGetHashParam(h, HP_HASHSIZE, (BYTE *)&v, &n, 0); fprintf(o, "size %lu\n", v);
    n = 4; CryptGetHashParam(h, HP_ALGID, (BYTE *)&v, &n, 0); fprintf(o, "algid %lx\n", v);
    n = 32; if (CryptGetHashParam(h, HP_HASHVAL, d, &n, 0)) { fprintf(o, "abc   "); hex(o, d, n); } else fprintf(o, "val %lx\n", GetLastError());
    n = 32; if (CryptGetHashParam(h2, HP_HASHVAL, d, &n, 0)) { fprintf(o, "dup   "); hex(o, d, n); }
    fprintf(o, "after final HashData -> %d err %lx\n", CryptHashData(h, (const BYTE *)"x", 1, 0), GetLastError());
    CryptDestroyHash(h); CryptDestroyHash(h2);
    big = (BYTE *)malloc(1 << 20); for (i = 0; i < (1u << 20); i++) big[i] = (BYTE)(i * 7);
    CryptCreateHash(p, CALG_SHA_256, 0, 0, &h);
    for (i = 0; i < (1u << 20); i += 1000) CryptHashData(h, big + i, (i + 1000 > (1u << 20)) ? (1u << 20) - i : 1000, 0);
    n = 32; CryptGetHashParam(h, HP_HASHVAL, d, &n, 0); fprintf(o, "1MB   "); hex(o, d, n); CryptDestroyHash(h);
    if (CryptCreateHash(p, CALG_SHA1, 0, 0, &h)) { CryptHashData(h, (const BYTE *)"abc", 3, 0); n = 20; CryptGetHashParam(h, HP_HASHVAL, d, &n, 0); fprintf(o, "sha1  "); hex(o, d, n); CryptDestroyHash(h); }
    CryptReleaseContext(p, 0); fclose(o); return 0;
}
