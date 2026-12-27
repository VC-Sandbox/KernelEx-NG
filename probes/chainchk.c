/* chainchk.c - probe: CertGetCertificateChain on certificates from files, as a program that checks a TLS server does.
 * CHAINCHK.EXE FLAGS(hex) server.der [intermediate.der ...] > out.txt - prints each element's error and info status.
 * i686-w64-mingw32-gcc -O2 -s -o chainchk.exe chainchk.c -lcrypt32 */
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
static PCCERT_CONTEXT rd(const char *n) { static BYTE b[16384]; FILE *f = fopen(n, "rb"); size_t k; if (!f) return NULL; k = fread(b, 1, sizeof b, f); fclose(f); return CertCreateCertificateContext(X509_ASN_ENCODING, b, (DWORD)k); }
int main(int c, char **v)
{
    HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL); PCCERT_CONTEXT leaf; PCCERT_CHAIN_CONTEXT ch = NULL; CERT_CHAIN_PARA p = { sizeof p }; DWORD i, j, t0 = GetTickCount(); int k;
    if (c < 3) return 1;
    leaf = rd(v[2]); printf("leaf %p store %p\n", (void *)leaf, (void *)st);
    for (k = 3; k < c; k++) { PCCERT_CONTEXT x = rd(v[k]); printf("add %s %d\n", v[k], CertAddCertificateContextToStore(st, x, CERT_STORE_ADD_ALWAYS, NULL)); }
    SetLastError(0);
    k = CertGetCertificateChain(NULL, leaf, NULL, st, &p, strtoul(v[1], 0, 16), NULL, &ch);
    printf("chain %d error %lx, %lu ms\n", k, GetLastError(), GetTickCount() - t0);
    if (k) { printf("status %lx info %lx\n", ch->TrustStatus.dwErrorStatus, ch->TrustStatus.dwInfoStatus);
        for (i = 0; i < ch->cChain; i++) for (j = 0; j < ch->rgpChain[i]->cElement; j++) { char s[128] = "", q[128] = ""; PCERT_CHAIN_ELEMENT e = ch->rgpChain[i]->rgpElement[j];
            CertNameToStrA(X509_ASN_ENCODING, &e->pCertContext->pCertInfo->Subject, CERT_SIMPLE_NAME_STR, s, 128); CertNameToStrA(X509_ASN_ENCODING, &e->pCertContext->pCertInfo->Issuer, CERT_SIMPLE_NAME_STR, q, 128);
            printf(" %lu.%lu error %lx info %lx \"%s\" by \"%s\"\n", i, j, e->TrustStatus.dwErrorStatus, e->TrustStatus.dwInfoStatus, s, q); } }
    return 0;
}
