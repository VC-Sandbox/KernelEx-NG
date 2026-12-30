/* tcpown.c - probe: GetExtendedTcpTable gives the owner of a TCP connection. TCPOWN.EXE > out.txt starts itself as the other end.
 * i686-w64-mingw32-gcc -O2 -s -o tcpown.exe tcpown.c -lws2_32 -liphlpapi */
#include <winsock2.h>
#include <iphlpapi.h>
#include <stdio.h>
#include <stdlib.h>
typedef DWORD (WINAPI *T)(PVOID, PDWORD, BOOL, ULONG, int, ULONG);
int main(int c, char **v)
{
    WSADATA wd; struct sockaddr_in a = { 0 }, p = { 0 }; SOCKET l, s; int n = sizeof a, bad = 0; DWORD i, sz = 0, r, lown = 0, cown = 0; char cmd[600], me[300]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    static DWORD b[20000]; T f = (T)(void *)GetProcAddress(LoadLibraryA("IPHLPAPI.DLL"), "GetExtendedTcpTable");
    WSAStartup(0x202, &wd); a.sin_family = AF_INET; a.sin_addr.s_addr = inet_addr("127.0.0.1"); s = l = socket(AF_INET, SOCK_STREAM, 0);
    if (c > 1) { a.sin_port = htons((u_short)atoi(v[1])); connect(s, (struct sockaddr *)&a, sizeof a); Sleep(6000); return 0; }
    bind(l, (struct sockaddr *)&a, sizeof a); listen(l, 2); getsockname(l, (struct sockaddr *)&a, &n);
    GetModuleFileNameA(NULL, me, 300); sprintf(cmd, "\"%s\" %u", me, ntohs(a.sin_port)); CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    n = sizeof p; s = accept(l, (struct sockaddr *)&p, &n); Sleep(300);
    r = f(NULL, &sz, FALSE, AF_INET, 5, 0); printf("size query %lu, %lu bytes\n", r, sz); bad += r != ERROR_INSUFFICIENT_BUFFER;
    sz = sizeof b; r = f(b, &sz, FALSE, AF_INET, 5, 0); printf("table %lu, %lu rows\n", r, b[0]); bad += r != 0;
    for (i = 0; i < b[0]; i++) { DWORD *w = b + 1 + 6 * i; if (w[0] == 2 && (u_short)w[2] == a.sin_port) lown = w[5]; if (w[0] == 5 && (u_short)w[2] == p.sin_port && (u_short)w[4] == a.sin_port) cown = w[5]; }
    printf("listener owner %lu (me %lu), client owner %lu (child %lu)\n", lown, GetCurrentProcessId(), cown, pi.dwProcessId); bad += lown != GetCurrentProcessId(); bad += cown != pi.dwProcessId;
    printf("tcpown: %d failures\n", bad); return bad;
}
