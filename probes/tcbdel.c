/*
 * tcbdel.c - can a blocking connect() that gets no answer be ended from outside, with the socket still usable?
 *   TCBDEL.EXE a.b.c.d port log.txt     (an address that does not answer)
 * A thread sits in a blocking connect. After 3 s the main thread asks getsockname for the local port, looks for the connection
 * in GetTcpTable and deletes it with SetTcpEntry (MIB_TCP_STATE_DELETE_TCB). Printed: what connect returns, whether the socket
 * is still blocking, whether the same socket can be connected to a listener afterwards and carries data.
 * Runs: 1 plain  2 bound to a local port first  3 WSAConnect  4 socket of WSOCK32 (Winsock 1.1)  5 two at once to the same address, one deleted
 * i686-w64-mingw32-gcc -O2 -o tcbdel.exe tcbdel.c -lws2_32 -Wl,--subsystem,console:4.0 (4.0 = Windows 98's own Winsock). Build NEXT.
 */
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <stdio.h>
static const char *lg; static struct sockaddr_in D, L; static SOCKET lst;
#define P(...) do { FILE *f_ = fopen(lg, "a"); fprintf(f_, __VA_ARGS__); fclose(f_); } while (0)
typedef DWORD (WINAPI *T_GT)(PMIB_TCPTABLE, PDWORD, BOOL); typedef DWORD (WINAPI *T_ST)(PMIB_TCPROW);
static T_GT gt; static T_ST st; static int (WINAPI *c1)(SOCKET, const void *, int); static SOCKET (WINAPI *s1)(int, int, int);
typedef struct { SOCKET s; int how, r, e; DWORD ms; } J;
static DWORD WINAPI con(LPVOID p)
{
    J *j = p; DWORD t = GetTickCount();
    j->r = j->how == 3 ? WSAConnect(j->s, (void *)&D, sizeof D, 0, 0, 0, 0) : j->how == 4 ? c1(j->s, &D, sizeof D) : connect(j->s, (void *)&D, sizeof D);
    j->e = j->r ? WSAGetLastError() : 0; j->ms = GetTickCount() - t; return 0;
}
static void del(SOCKET s)
{
    static MIB_TCPTABLE *t; DWORD n = 60000, i, r, t0 = GetTickCount(); struct sockaddr_in a; int l = sizeof a, k, found = 0;
    if (!t) t = malloc(60000);
    memset(&a, 0, sizeof a); k = getsockname(s, (void *)&a, &l); P("   getsockname %d (error %d) %s:%d, %lu ms\n", k, k ? WSAGetLastError() : 0, inet_ntoa(a.sin_addr), ntohs(a.sin_port), GetTickCount() - t0);
    r = gt(t, &n, FALSE); if (r) { P("   GetTcpTable %lu\n", r); return; }
    for (i = 0; i < t->dwNumEntries; i++) { MIB_TCPROW *w = &t->table[i];
        if (w->dwRemoteAddr != D.sin_addr.s_addr) continue;
        P("   table: state %lu local %08lx:%d remote port %d%s\n", w->dwState, w->dwLocalAddr, ntohs((u_short)w->dwLocalPort), ntohs((u_short)w->dwRemotePort), (u_short)w->dwLocalPort == a.sin_port ? "  <-" : "");
        if ((u_short)w->dwLocalPort == a.sin_port && w->dwState == 3 && !found) { MIB_TCPROW d = *w; found = 1; d.dwState = 12; t0 = GetTickCount(); r = st(&d); P("   SetTcpEntry DELETE_TCB: %lu, %lu ms\n", r, GetTickCount() - t0); } }
    if (!found) P("   not found\n");
}
static void again(SOCKET s)
{
    char b[4]; SOCKET c; DWORD t = GetTickCount(); int r = connect(s, (void *)&L, sizeof L), e = r ? WSAGetLastError() : 0, l; struct sockaddr_in a;
    P("   same socket to a listener: %d (error %d), %lu ms\n", r, e, GetTickCount() - t); if (r) return;
    c = accept(lst, 0, 0); r = send(s, "ab", 2, 0); l = recv(c, b, 4, 0); P("   data: sent %d received %d\n", r, l);
    r = 700; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&r, 4); t = GetTickCount(); r = recv(s, b, 1, 0); P("   recv without data: %d error %d, %lu ms\n", r, WSAGetLastError(), GetTickCount() - t);
    l = sizeof a; r = getpeername(s, (void *)&a, &l); P("   peer port %s\n", !r && a.sin_port == L.sin_port ? "right" : "WRONG"); closesocket(c);
}
int main(int c, char **v)
{
    WSADATA d; int k, n; DWORD id; HANDLE h, h2; J j, j2; HMODULE m = LoadLibraryA("IPHLPAPI.DLL"), w1 = LoadLibraryA("WSOCK32.DLL");
    if (c < 4) return 1;
    lg = v[3]; gt = (T_GT)GetProcAddress(m, "GetTcpTable"); st = (T_ST)GetProcAddress(m, "SetTcpEntry"); c1 = (void *)GetProcAddress(w1, (char *)4); s1 = (void *)GetProcAddress(w1, (char *)23);
    P("GetTcpTable %p SetTcpEntry %p\n", gt, st); if (!gt || !st) return 1;
    WSAStartup(0x202, &d); D.sin_family = AF_INET; D.sin_port = htons(atoi(v[2])); D.sin_addr.s_addr = inet_addr(v[1]);
    lst = socket(AF_INET, SOCK_STREAM, 0); L.sin_family = AF_INET; L.sin_addr.s_addr = inet_addr("127.0.0.1"); bind(lst, (void *)&L, sizeof L); listen(lst, 5); n = sizeof L; getsockname(lst, (void *)&L, &n);
    for (k = 1; k <= 5; k++) {
        P("run %d\n", k); j.how = j2.how = k; j.s = k == 4 ? s1(2, 1, 0) : socket(AF_INET, SOCK_STREAM, 0);
        if (k == 2) { struct sockaddr_in b = { 0 }; b.sin_family = AF_INET; b.sin_port = htons(3456); n = bind(j.s, (void *)&b, sizeof b); P("   bind %d\n", n); }
        h = CreateThread(0, 0, con, &j, 0, &id); if (k == 5) { j2.s = socket(AF_INET, SOCK_STREAM, 0); h2 = CreateThread(0, 0, con, &j2, 0, &id); }
        Sleep(3000); del(j.s); WaitForSingleObject(h, 90000); P("   connect: %d error %d after %lu ms\n", j.r, j.e, j.ms); again(j.s); closesocket(j.s);
        if (k == 5) { WaitForSingleObject(h2, 90000); P("   the other one: %d error %d after %lu ms\n", j2.r, j2.e, j2.ms); closesocket(j2.s); }
    }
    P("END\n"); return 0;
}
