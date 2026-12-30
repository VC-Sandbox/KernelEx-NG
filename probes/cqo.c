/* cqo.c - CryptQueryObject on a file's embedded Authenticode signature (build 161 diagnosis).
 * usage: CQO <file> <outfile>  ->  writes result, error, content type, format type */
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    WCHAR w[MAX_PATH]; DWORD enc = 0, ct = 0, ft = 0; HCERTSTORE st = NULL; HCRYPTMSG msg = NULL; BOOL ok; FILE *o;
    HMODULE c = GetModuleHandleA("CRYPT32.DLL"); char cp[MAX_PATH] = "";
    if (argc < 3) return 1;
    MultiByteToWideChar(CP_ACP, 0, argv[1], -1, w, MAX_PATH);
    ok = CryptQueryObject(CERT_QUERY_OBJECT_FILE, w, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY,
                          0, &enc, &ct, &ft, &st, &msg, NULL);
    if (c) GetModuleFileNameA(c, cp, MAX_PATH);
    o = fopen(argv[2], "a");
    if (!o) return 2;
    fprintf(o, "%s: CryptQueryObject %s err %08lx content %lu format %lu store %p msg %p (crypt32 %s)\n", argv[1],
            ok ? "OK" : "FAILED", ok ? 0 : GetLastError(), ct, ft, (void *)st, (void *)msg, cp);
    fclose(o);
    return ok ? 0 : 3;
}
