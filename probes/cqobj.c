/* cqobj.c - CQOBJ.EXE out file [MB]: CryptQueryObject on a signed file (as Google's and Microsoft's updaters read the signer's name), while MB of
 * the memory Windows 98 shares between all programs are taken by file mappings */
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
int main(int c, char **v)
{
    FILE *o = fopen(v[1], "w"); WCHAR w[MAX_PATH]; DWORD enc = 0, ct = 0, ft = 0, t = GetTickCount(), n = 0, mb = c > 3 ? atoi(v[3]) : 0, got = 0; HCERTSTORE st = NULL; HCRYPTMSG msg = NULL; BOOL ok;
    while (got < mb) { HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 16 << 20, NULL); if (!m || !MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0)) break; got += 16; }
    MultiByteToWideChar(CP_ACP, 0, v[2], -1, w, MAX_PATH); SetLastError(0);
    ok = CryptQueryObject(CERT_QUERY_OBJECT_FILE, w, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY, 0, &enc, &ct, &ft, &st, &msg, NULL);
    fprintf(o, "%lu MB taken: CryptQueryObject %d error %lx, %lu ms, content %lu\n", got, ok, ok ? 0 : GetLastError(), GetTickCount() - t, ct);
    if (ok) { const CERT_CONTEXT *cc = NULL; char s[200]; while ((cc = CertEnumCertificatesInStore(st, cc)) != NULL) { CertGetNameStringA(cc, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, s, sizeof s); fprintf(o, "  %lu %s\n", ++n, s); } }
    if (c > 4) {   /* the signature by itself: which ways does this CRYPT32 take it? */
        HANDLE f = CreateFileA(v[2], GENERIC_READ, 1, NULL, 3, 0, NULL); BYTE h[1024], *p; DWORD r, off, sz, k; CRYPT_DATA_BLOB b; HCRYPTMSG m; static const DWORD wf[] = { 1 << 8, 1 << 10, 0x3FFE };
        ReadFile(f, h, 1024, &r, NULL); k = *(DWORD *)(h + 60) + 24 + 128; off = *(DWORD *)(h + k); sz = *(DWORD *)(h + k + 4); p = malloc(sz); SetFilePointer(f, off + 8, NULL, 0); ReadFile(f, p, sz - 8, &r, NULL); CloseHandle(f);
        b.pbData = p; b.cbData = sz - 8; fprintf(o, "blob %lu bytes, starts %02x%02x\n", b.cbData, p[0], p[1]);
        for (k = 0; k < 3; k++) { st = NULL; msg = NULL; SetLastError(0); ok = CryptQueryObject(CERT_QUERY_OBJECT_BLOB, &b, wf[k], CERT_QUERY_FORMAT_FLAG_BINARY, 0, &enc, &ct, &ft, &st, &msg, NULL); fprintf(o, "  blob, flags %lx: %d error %lx content %lu\n", wf[k], ok, GetLastError(), ct); }
        SetLastError(0); m = CryptMsgOpenToDecode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, 0, NULL, NULL); ok = m && CryptMsgUpdate(m, p, sz - 8, TRUE); fprintf(o, "  CryptMsg: %d error %lx\n", ok, GetLastError());
        SetLastError(0); st = m ? CertOpenStore(CERT_STORE_PROV_MSG, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, m) : NULL; fprintf(o, "  store from message: %d error %lx\n", st != NULL, GetLastError());
        if (st) { const CERT_CONTEXT *cc = NULL; char s[200]; n = 0; while ((cc = CertEnumCertificatesInStore(st, cc)) != NULL) { CertGetNameStringA(cc, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, s, sizeof s); fprintf(o, "    %lu %s\n", ++n, s); } }
        SetLastError(0); st = CertOpenStore(CERT_STORE_PROV_PKCS7, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, &b); fprintf(o, "  store from PKCS7: %d error %lx\n", st != NULL, GetLastError());
    }
    fclose(o); return !ok;
}
