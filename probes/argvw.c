/* argvw.c - probe: CommandLineToArgvW: pointers first, then the strings, in one LocalAlloc block. ARGVW.EXE > out.txt
 * i686-w64-mingw32-gcc -O2 -s -o argvw.exe argvw.c -lshell32 */
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>
int main(void)
{
    static const struct { const WCHAR *c; int n; const WCHAR *a[4]; } t[] = {
        { L"\"C:\\Program Files\\Steam\\Steam.exe\" steam://rungameid/3590", 2, { L"C:\\Program Files\\Steam\\Steam.exe", L"steam://rungameid/3590" } },
        { L"\"C:\\Program Files\\Steam\\Steam.exe\" -silent", 2, { L"C:\\Program Files\\Steam\\Steam.exe", L"-silent" } },
        { L"a.exe b  \"c d\" ", 3, { L"a.exe", L"b", L"c d" } }, { L"x \"a\\\"b\" c\\\\\\\"d", 3, { L"x", L"a\"b", L"c\\\"d" } }, { L"\"a b\" \"\" z", 3, { L"a b", L"", L"z" } },
        { L" \"C:\\Program Files\\x.exe\" y", 3, { L"", L"C:\\Program Files\\x.exe", L"y" } } };
    int i, k, r, bad = 0;
    for (r = 0; r < 200; r++) for (i = 0; i < 6; i++) {
        int n = -1, ok; LPWSTR *v = CommandLineToArgvW(t[i].c, &n); ok = v && n == t[i].n;
        for (k = 0; ok && k < n; k++) ok = !IsBadStringPtrW(v[k], 300) && !lstrcmpW(v[k], t[i].a[k]);
        if (!ok) { bad++; if (bad < 14) { printf("FAIL round %d line %d: %p count %d (%d)", r, i, (void *)v, n, t[i].n); for (k = 0; v && k < 4; k++) printf(" %p", (void *)v[k]); for (k = 0; v && k < n && k < 4; k++) if (!IsBadStringPtrW(v[k], 300)) printf(" <%ls>", v[k]); printf("\n"); } }
        if (v) LocalFree(v);
    }
    {   int n = -1; WCHAR me[300]; LPWSTR *v = CommandLineToArgvW(L"", &n); GetModuleFileNameW(NULL, me, 300);
        printf("empty line: count %d (NT 1) first <%ls>\n", n, v && !IsBadStringPtrW(v[0], 300) ? v[0] : L"-"); bad += !v || n != 1 || lstrcmpiW(v[0], me); if (v) LocalFree(v); }
    printf("argvw: %d failures\n", bad); return bad;
}
