/* rsaprov.c - which RSA key sizes do the installed CryptoAPI providers make? (.NET suite CORE20, "crypto": new RSACryptoServiceProvider(1024)
 * fails with NTE_BAD_FLAGS 80090009 where only the export-restricted Base provider is installed, that is Windows 98 SE without IE 5.5/6
 * or the 128-bit update.) Subsystem 4.0 = Windows' own functions, 5.1 = through KernelEx-NG. Writes C:\RSAPROV.TXT
 * i686-w64-mingw32-gcc -O2 -s -o rsaprov.exe rsaprov.c -ladvapi32 -Wl,--subsystem,windows:4.0 */
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
static void ver(FILE *o, const char *f)
{
    typedef DWORD (WINAPI *T_S)(LPCSTR, LPDWORD); typedef BOOL (WINAPI *T_I)(LPCSTR, DWORD, DWORD, LPVOID); typedef BOOL (WINAPI *T_Q)(LPCVOID, LPCSTR, LPVOID *, UINT *);
    HMODULE v = LoadLibraryA("VERSION.DLL"); char b[4096]; VS_FIXEDFILEINFO *i; UINT n; char p[MAX_PATH];
    GetSystemDirectoryA(p, 200); strcat(p, "\\"); strcat(p, f);
    if (GetFileAttributesA(p) == 0xFFFFFFFF) { fprintf(o, "%s: not there\n", f); return; }
    if (((T_S)GetProcAddress(v, "GetFileVersionInfoSizeA"))(p, NULL) && ((T_I)GetProcAddress(v, "GetFileVersionInfoA"))(p, 0, sizeof b, b) && ((T_Q)GetProcAddress(v, "VerQueryValueA"))(b, "\\", (void **)&i, &n))
        fprintf(o, "%s: %lu.%lu.%lu.%lu\n", f, i->dwFileVersionMS >> 16, i->dwFileVersionMS & 65535, i->dwFileVersionLS >> 16, i->dwFileVersionLS & 65535);
}
int main(void)
{
    FILE *o = fopen("C:\\RSAPROV.TXT", "w"); int i, j; char n[200]; DWORD t, c; HCRYPTPROV p; HCRYPTKEY k; HKEY h;
    static const DWORD bits[] = { 384, 512, 1024, 2048 }; setbuf(o, 0);
    ver(o, "RSABASE.DLL"); ver(o, "RSAENH.DLL"); ver(o, "ADVAPI32.DLL"); ver(o, "MSHTML.DLL");
    if (!RegOpenKeyA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography\\Defaults\\Provider", &h)) {
        for (i = 0; c = sizeof n, !RegEnumKeyExA(h, i, n, &c, NULL, NULL, NULL, NULL); i++) {
            HKEY q; DWORD ty = 0, l = 4; if (!RegOpenKeyA(h, n, &q)) { RegQueryValueExA(q, "Type", NULL, NULL, (BYTE *)&ty, &l); RegCloseKey(q); }
            fprintf(o, "provider \"%s\" type %lu\n", n, ty);
        }
        RegCloseKey(h);
    }
    for (t = 1; t <= 24; t += 23) {
        p = 0; c = sizeof n; n[0] = 0;
        CryptAcquireContextA(&p, "KXRSAPROV", NULL, t, CRYPT_DELETEKEYSET); p = 0;     /* Windows 98 makes no keys in a CRYPT_VERIFYCONTEXT handle (NTE_PERM) */
        if (!CryptAcquireContextA(&p, "KXRSAPROV", NULL, t, CRYPT_NEWKEYSET)) { fprintf(o, "type %lu: CryptAcquireContext error %08lx\n", t, GetLastError()); continue; }
        CryptGetProvParam(p, PP_NAME, (BYTE *)n, &c, 0); fprintf(o, "type %lu: \"%s\"\n", t, n);
        for (j = 1; j <= 2; j++) for (i = 0; i < 4; i++) {
            BOOL ok; SetLastError(0); ok = CryptGenKey(p, j, (bits[i] << 16) | CRYPT_EXPORTABLE, &k);
            fprintf(o, "   CryptGenKey(%s, %08lx = %lu bits) %s %08lx\n", j == 1 ? "AT_KEYEXCHANGE" : "AT_SIGNATURE", (bits[i] << 16) | CRYPT_EXPORTABLE, bits[i], ok ? "ok" : "FAILED", ok ? 0 : GetLastError());
            if (ok) CryptDestroyKey(k);
        }
        CryptReleaseContext(p, 0); CryptAcquireContextA(&p, "KXRSAPROV", NULL, t, CRYPT_DELETEKEYSET);
    }
    fclose(o); return 0;
}
