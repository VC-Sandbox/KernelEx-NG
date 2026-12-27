/* crackq.c - CRACKQ.EXE out: WinHttpCrackUrl when the caller does not ask for the extra info: path keeps "?..." (as on NT). Wine 10 differs for url 1 and url 2 modes 1/3 (kept as kexnt had them).
 * i686-w64-mingw32-gcc -O2 -o CRACKQ.EXE crackq.c -Wl,--major-subsystem-version,6 -Wl,--minor-subsystem-version,0 */
#include <windows.h>
#include <winhttp.h>
#include <stdio.h>
int main(int c, char **v)
{
    static const WCHAR *u[] = { L"https://a.example/x/names?action=batchupdates", L"http://a.example?q=1", L"http://a.example/p#frag", L"http://a.example/p" };
    FILE *f = fopen(v[1], "w"); BOOL (WINAPI *k)(LPCWSTR, DWORD, DWORD, LPURL_COMPONENTS) = (void *)GetProcAddress(LoadLibraryA("winhttp.dll"), "WinHttpCrackUrl"); int i, m, bad = 0;
    static const WCHAR *w0[] = { L"/x/names?action=batchupdates", L"?q=1", L"/p#frag", L"/p" }, *w1[] = { L"/x/names", L"", L"/p", L"/p" }, *w2[] = { L"?action=batchupdates", L"?q=1", L"#frag", L"" };
    for (i = 0; i < 4; i++) for (m = 0; m < 4; m++) {
        URL_COMPONENTS uc; WCHAR host[64], path[64] = L"-", ex[64] = L"-"; BOOL r, ok;
        memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc; uc.lpszHostName = host; uc.dwHostNameLength = 64;
        if (m < 2) { uc.lpszUrlPath = path; uc.dwUrlPathLength = 64; } else uc.dwUrlPathLength = 1;       /* copy / pointer into the URL */
        if (m == 1) { uc.lpszExtraInfo = ex; uc.dwExtraInfoLength = 64; } else if (m == 3) uc.dwExtraInfoLength = 1;
        r = k(u[i], 0, 0, &uc);
        ok = r && uc.dwUrlPathLength == lstrlenW((m & 1) ? w1[i] : w0[i]) && !memcmp(uc.lpszUrlPath, (m & 1) ? w1[i] : w0[i], uc.dwUrlPathLength * 2) &&
             (!(m & 1) || (uc.dwExtraInfoLength == lstrlenW(w2[i]) && !memcmp(uc.lpszExtraInfo, w2[i], uc.dwExtraInfoLength * 2)));
        bad += !ok; fprintf(f, "%s url %d mode %d: %d path %lu extra %lu\n", ok ? "PASS" : "FAIL", i, m, r, uc.dwUrlPathLength, uc.dwExtraInfoLength);
    }
    fprintf(f, "failed %d\n", bad); fclose(f); return bad;
}
