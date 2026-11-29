/* crypgen.c - probe: RSA key generation on Windows 98's CryptoAPI the way .NET 4 does it (CRYPT_VERIFYCONTEXT handle,
 * CryptGenKey(AT_KEYEXCHANGE, 1024 bits | CRYPT_EXPORTABLE)) and in a named new key container, then sign + export.
 * CRYPGEN.EXE > out.txt */
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
static void try_prov(const char *what, LPCSTR cont, DWORD flags) {
    HCRYPTPROV p = 0; HCRYPTKEY k = 0; HCRYPTHASH h = 0; BYTE sig[256], blob[1024]; DWORD n = sizeof sig, bn = sizeof blob; BOOL r;
    r = CryptAcquireContextA(&p, cont, NULL, PROV_RSA_FULL, flags);
    printf("%s: acquire %d err %08lx\n", what, r, r ? 0 : GetLastError());
    if (!r) return;
    r = CryptGenKey(p, AT_KEYEXCHANGE, 0x04000000 | CRYPT_EXPORTABLE, &k);
    printf("  genkey %d err %08lx\n", r, r ? 0 : GetLastError());
    if (r) {
        r = CryptCreateHash(p, CALG_SHA1, 0, 0, &h) && CryptHashData(h, (BYTE *)"abc", 3, 0) && CryptSignHashA(h, AT_KEYEXCHANGE, NULL, 0, sig, &n);
        printf("  sign %d err %08lx len %lu\n", r, r ? 0 : GetLastError(), n);
        r = CryptExportKey(k, 0, PRIVATEKEYBLOB, 0, blob, &bn);
        printf("  export private %d err %08lx len %lu\n", r, r ? 0 : GetLastError(), bn);
        if (h) CryptDestroyHash(h);
        CryptDestroyKey(k);
    }
    CryptReleaseContext(p, 0);
    if (cont) { r = CryptAcquireContextA(&p, cont, NULL, PROV_RSA_FULL, CRYPT_DELETEKEYSET); printf("  delete keyset %d err %08lx\n", r, r ? 0 : GetLastError()); }
}
int main(void) {
    try_prov("VERIFYCONTEXT", NULL, CRYPT_VERIFYCONTEXT);
    try_prov("named NEWKEYSET", "kexprobe_tmp_1", CRYPT_NEWKEYSET);
    return 0;
}
