/* whttp.c - WinHTTP test (build 184): every request prints status, a few headers, body size and time.
 *   i686-w64-mingw32-gcc -O2 -o WHTTP.EXE whttp.c -lwinhttp -Wl,--subsystem,console:6.0
 * Usage: WHTTP [-a] [-p] [-i] [-k] [-u user:pass] [-d data] [-v] url ...
 *   -a async mode (WINHTTP_FLAG_ASYNC + status callback, prints the callback sequence with -v)
 *   -p WINHTTP_ACCESS_TYPE_DEFAULT_PROXY (Internet Explorer's proxy), else NO_PROXY
 *   -i SECURITY_FLAG_IGNORE_ALL_CERT_ERRORS   -k second request on the same connect handle (keep-alive)
 *   -u Basic credentials, sent after a 401   -d POST this body   -v verbose (headers / callbacks) */
#include <windows.h>
#include <winhttp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int o_async, o_proxy, o_ignore, o_keep, o_verbose; static char *o_user, *o_data;
static HANDLE g_done; static DWORD g_err, g_status_seen; static long g_total; static char g_first[200]; static BYTE g_buf[16384];
static HINTERNET g_req;

static void show_headers(HINTERNET r)
{
    DWORD st = 0, len = sizeof(st), n = 0; WCHAR *raw;
    WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &st, &len, NULL);
    printf("  status %lu", st);
    {   WCHAR v[256]; len = sizeof(v);
        if (WinHttpQueryHeaders(r, WINHTTP_QUERY_CONTENT_TYPE, NULL, v, &len, NULL)) printf(", type %ls", v);
        len = sizeof(v); if (WinHttpQueryHeaders(r, WINHTTP_QUERY_CONTENT_LENGTH, NULL, v, &len, NULL)) printf(", length %ls", v);
        len = sizeof(v); if (WinHttpQueryHeaders(r, WINHTTP_QUERY_TRANSFER_ENCODING, NULL, v, &len, NULL)) printf(", %ls", v);
        len = sizeof(v); if (WinHttpQueryOption(r, WINHTTP_OPTION_URL, v, &len)) printf("\n  final URL %ls", v); }
    printf("\n");
    if (o_verbose) {
        WinHttpQueryHeaders(r, WINHTTP_QUERY_RAW_HEADERS_CRLF, NULL, NULL, &n, NULL);
        if ((raw = (WCHAR *)malloc(n + 2)) && WinHttpQueryHeaders(r, WINHTTP_QUERY_RAW_HEADERS_CRLF, NULL, raw, &n, NULL)) printf("%ls", raw);
        free(raw);
    }
}

static void CALLBACK cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    if (o_verbose) printf("    callback %08lx len %lu\n", status, len);
    switch (status) {
    case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
        if (!WinHttpReceiveResponse(h, NULL)) { g_err = GetLastError(); SetEvent(g_done); } break;
    case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE:
        show_headers(h);
        if (!WinHttpQueryDataAvailable(h, NULL)) { g_err = GetLastError(); SetEvent(g_done); } break;
    case WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE: {
        DWORD n = *(DWORD *)info;
        if (!n) { SetEvent(g_done); break; }
        if (n > sizeof(g_buf)) n = sizeof(g_buf);
        if (!WinHttpReadData(h, g_buf, n, NULL)) { g_err = GetLastError(); SetEvent(g_done); }
        break; }
    case WINHTTP_CALLBACK_STATUS_READ_COMPLETE:
        if (!len) { SetEvent(g_done); break; }
        if (!g_total) { int k = len < sizeof(g_first) - 1 ? (int)len : (int)sizeof(g_first) - 1; memcpy(g_first, info, k); g_first[k] = 0; }
        g_total += len;
        if (!WinHttpQueryDataAvailable(h, NULL)) { g_err = GetLastError(); SetEvent(g_done); }
        break;
    case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR: {
        WINHTTP_ASYNC_RESULT *r = (WINHTTP_ASYNC_RESULT *)info; g_err = r->dwError;
        printf("  REQUEST_ERROR api %lu error %lu\n", (DWORD)r->dwResult, r->dwError); SetEvent(g_done); break; }
    case WINHTTP_CALLBACK_STATUS_SECURE_FAILURE: printf("  SECURE_FAILURE flags %08lx\n", *(DWORD *)info); break;
    case WINHTTP_CALLBACK_STATUS_REDIRECT: printf("  REDIRECT -> %ls\n", (WCHAR *)info); break;
    case WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING: if (h == g_req && o_verbose) printf("  HANDLE_CLOSING request\n"); break;
    }
    (void)ctx;
}

static int one(HINTERNET ses, const char *url, int again)
{
    WCHAR wurl[1024], host[256], path[1024]; URL_COMPONENTS uc; HINTERNET con, req; DWORD t0 = GetTickCount(), flags = 0;
    int i, ok = 0, round;
    for (i = 0; url[i] && i < 1023; i++) wurl[i] = url[i];
    wurl[i] = 0;
    memset(&uc, 0, sizeof(uc)); uc.dwStructSize = sizeof(uc);
    uc.lpszHostName = host; uc.dwHostNameLength = 256; uc.lpszUrlPath = path; uc.dwUrlPathLength = 1024; uc.dwExtraInfoLength = (DWORD)-1;
    if (!WinHttpCrackUrl(wurl, 0, 0, &uc)) { printf("CrackUrl %s error %lu\n", url, GetLastError()); return 1; }
    if (uc.lpszExtraInfo && uc.dwExtraInfoLength) { int pl = lstrlenW(path); memcpy(path + pl, uc.lpszExtraInfo, uc.dwExtraInfoLength * 2); path[pl + uc.dwExtraInfoLength] = 0; }
    printf("== %s (%s)\n", url, o_async ? "async" : "sync");
    con = WinHttpConnect(ses, host, uc.nPort, 0);
    if (!con) { printf("  Connect error %lu\n", GetLastError()); return 1; }
    for (round = 0; round < (again ? 2 : 1); round++) {
        DWORD wt = GetTickCount();
        req = g_req = WinHttpOpenRequest(con, o_data ? L"POST" : L"GET", path, NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                          uc.nScheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0);
        if (!req) { printf("  OpenRequest error %lu\n", GetLastError()); break; }
        if (o_ignore) { flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID | SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
                        WinHttpSetOption(req, WINHTTP_OPTION_SECURITY_FLAGS, &flags, sizeof(flags)); }
        if (o_data) WinHttpAddRequestHeaders(req, L"Content-Type: application/x-www-form-urlencoded", (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD);
        g_total = 0; g_err = 0; g_first[0] = 0;
        if (o_async) {
            ResetEvent(g_done);
            if (!WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0, o_data, o_data ? (DWORD)strlen(o_data) : 0, o_data ? (DWORD)strlen(o_data) : 0, 1)) { g_err = GetLastError(); }
            else WaitForSingleObject(g_done, 120000);
        } else {
            int tries;
            for (tries = 0; tries < 2; tries++) {
                DWORD st = 0, sl = sizeof(st);
                if (!WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0, o_data, o_data ? (DWORD)strlen(o_data) : 0, o_data ? (DWORD)strlen(o_data) : 0, 0) ||
                    !WinHttpReceiveResponse(req, NULL)) { g_err = GetLastError(); break; }
                WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &st, &sl, NULL);
                if (st == 401 && o_user && !tries) {
                    DWORD sup, fst, tgt; WCHAR u[128], p[128]; char *c = strchr(o_user, ':'); int k;
                    WinHttpQueryAuthSchemes(req, &sup, &fst, &tgt);
                    printf("  401: schemes %lx first %lx target %lu -> Basic credentials\n", sup, fst, tgt);
                    for (k = 0; o_user[k] && o_user + k != c; k++) u[k] = o_user[k]; u[k] = 0;
                    for (k = 0; c && c[1 + k]; k++) p[k] = c[1 + k]; p[k] = 0;
                    WinHttpSetCredentials(req, tgt, WINHTTP_AUTH_SCHEME_BASIC, u, p, NULL);
                    continue;
                }
                break;
            }
            if (!g_err) {
                show_headers(req);
                for (;;) {
                    DWORD av = 0, got = 0;
                    if (!WinHttpQueryDataAvailable(req, &av)) { g_err = GetLastError(); break; }
                    if (!av) break;
                    if (av > sizeof(g_buf)) av = sizeof(g_buf);
                    if (!WinHttpReadData(req, g_buf, av, &got)) { g_err = GetLastError(); break; }
                    if (!got) break;
                    if (!g_total) { int k = got < sizeof(g_first) - 1 ? (int)got : (int)sizeof(g_first) - 1; memcpy(g_first, g_buf, k); g_first[k] = 0; }
                    g_total += got;
                }
            }
        }
        if (g_err) printf("  FAILED error %lu after %lu ms\n", g_err, GetTickCount() - wt);
        else {
            char *q; for (q = g_first; *q; q++) if (*q == '\r' || *q == '\n') *q = ' ';
            printf("  body %ld bytes in %lu ms: %.120s\n", g_total, GetTickCount() - wt, g_first);
            ok++;
        }
        WinHttpCloseHandle(req);
    }
    WinHttpCloseHandle(con);
    printf("  %s %lu ms\n", ok == (again ? 2 : 1) ? "OK" : "FAIL", GetTickCount() - t0);
    return ok == (again ? 2 : 1) ? 0 : 1;
}

int main(int argc, char **argv)
{
    HINTERNET ses; int i, fails = 0, n = 0;
    for (i = 1; i < argc && argv[i][0] == '-'; i++)
        switch (argv[i][1]) {
        case 'a': o_async = 1; break; case 'p': o_proxy = 1; break; case 'i': o_ignore = 1; break; case 'k': o_keep = 1; break;
        case 'v': o_verbose = 1; break; case 'u': o_user = argv[++i]; break; case 'd': o_data = argv[++i]; break;
        }
    g_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    ses = WinHttpOpen(L"kexng-whttp/1", o_proxy ? WINHTTP_ACCESS_TYPE_DEFAULT_PROXY : WINHTTP_ACCESS_TYPE_NO_PROXY,
                      WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, o_async ? WINHTTP_FLAG_ASYNC : 0);
    if (!ses) { printf("WinHttpOpen error %lu\n", GetLastError()); return 3; }
    if (o_async && WinHttpSetStatusCallback(ses, cb, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0) == WINHTTP_INVALID_STATUS_CALLBACK) {
        printf("SetStatusCallback error %lu\n", GetLastError()); return 3; }
    {   WINHTTP_CURRENT_USER_IE_PROXY_CONFIG ie; if (WinHttpGetIEProxyConfigForCurrentUser(&ie)) printf("IE proxy: %ls / bypass %ls / pac %ls\n",
            ie.lpszProxy ? ie.lpszProxy : L"(none)", ie.lpszProxyBypass ? ie.lpszProxyBypass : L"-", ie.lpszAutoConfigUrl ? ie.lpszAutoConfigUrl : L"-"); }
    for (; i < argc; i++) { n++; fails += one(ses, argv[i], o_keep); }
    WinHttpCloseHandle(ses);
    printf("done: %d of %d OK\n", n - fails, n);
    return fails;
}
