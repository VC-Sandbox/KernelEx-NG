/*
 * conntime.c - how long a connection attempt to an address that does not answer takes: CONNTIME.EXE a.b.c.d port > file
 *   1 blocking connect  2 InternetOpenUrl-like request through WININET (its defaults)  3 the same with
 *   INTERNET_OPTION_CONNECT_TIMEOUT 5 s and one retry  4 blocking connect in one thread, closesocket from another after 3 s
 *   5 WININET request in one thread, InternetCloseHandle from another after 3 s
 * Build with subsystem 4.0 (Windows 98's own answer) and 5.1 (through KernelEx-NG). Windows XP is documented to need 21 s for 1 (3 + 6 + 12; not measured).
 * i686-w64-mingw32-gcc -O2 -o conntime.exe conntime.c -lws2_32 -lwininet -Wl,--subsystem,console:5.1. Build NEXT.
 */
#include <winsock2.h>
#include <windows.h>
#include <wininet.h>
#include <stdio.h>
static const char *ip; static int port; static SOCKET gs; static HINTERNET gh;
static void conn(const char *t)
{
    struct sockaddr_in a = { 0 }; DWORD t0 = GetTickCount(); int r, e;
    gs = socket(AF_INET, SOCK_STREAM, 0); a.sin_family = AF_INET; a.sin_port = htons(port); a.sin_addr.s_addr = inet_addr(ip);
    r = connect(gs, (struct sockaddr *)&a, sizeof a); e = r ? WSAGetLastError() : 0;
    printf("%s: %d error %d, %lu ms\n", t, r, e, GetTickCount() - t0); fflush(stdout); closesocket(gs);
}
static void inet(const char *t, DWORD to, DWORD retries)
{
    HINTERNET i = InternetOpenA("conntime", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0), c, r; DWORD v = 0, n = 4, w = 0, t0; BOOL ok;
    if (to) { InternetSetOptionA(i, INTERNET_OPTION_CONNECT_TIMEOUT, &to, 4); InternetSetOptionA(i, INTERNET_OPTION_CONNECT_RETRIES, &retries, 4); }
    InternetQueryOptionA(i, INTERNET_OPTION_CONNECT_TIMEOUT, &v, &n); n = 4; InternetQueryOptionA(i, INTERNET_OPTION_CONNECT_RETRIES, &w, &n);
    c = InternetConnectA(i, ip, port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0); r = gh = HttpOpenRequestA(c, "GET", "/", NULL, NULL, NULL, INTERNET_FLAG_RELOAD, 0);
    t0 = GetTickCount(); ok = HttpSendRequestA(r, NULL, 0, NULL, 0);
    printf("%s (timeout %lu, retries %lu): %d error %lu, %lu ms\n", t, v, w, ok, ok ? 0 : GetLastError(), GetTickCount() - t0); fflush(stdout);
    InternetCloseHandle(r); InternetCloseHandle(c); InternetCloseHandle(i);
}
static DWORD WINAPI closer(LPVOID p) { Sleep(3000); if (p) InternetCloseHandle(gh); else closesocket(gs); return 0; }
int main(int c, char **v)
{
    WSADATA d; DWORD tid; const char *w = c > 3 ? v[3] : "12345";
    if (c < 3) return 1;
    ip = v[1]; port = atoi(v[2]); WSAStartup(0x202, &d);
    if (strchr(w, '1')) conn("blocking connect");
    if (strchr(w, '4')) { CloseHandle(CreateThread(NULL, 0, closer, NULL, 0, &tid)); conn("connect, socket closed after 3 s"); }
    if (strchr(w, '2')) inet("HttpSendRequest", 0, 0);
    if (strchr(w, '3')) inet("HttpSendRequest", 5000, 1);
    if (strchr(w, '5')) { CloseHandle(CreateThread(NULL, 0, closer, (void *)1, 0, &tid)); inet("HttpSendRequest, handle closed after 3 s", 0, 0); }
    return 0;
}
