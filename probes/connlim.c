/*
 * connlim.c - the 21 s limit of a blocking connect (sock_ext.c) under unfriendly conditions: CONNLIM.EXE a.b.c.d port log.txt cases
 * (an address that does not answer). a: closed after 20 s, the number goes to a new socket that connects at once: it must have its own 21 s
 * b: 70 connects at once (more than kexnt watches)  c: the same socket again to the same address  d: WSAConnect; WSOCK32; bound to address and port
 * g: closed early, 60 times, a non-blocking UDP socket made at once
 * e: threads that open and close sockets during 40 connects  f: 200 quick connects and how many threads that leaves  x: exit in the middle of a connect
 * i686-w64-mingw32-gcc -O2 -o connlim.exe connlim.c -lws2_32 -Wl,--subsystem,console:5.1 (4.0 = Windows 98's own). Build NEXT.
 */
#include <winsock2.h>
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
static const char *lg; static struct sockaddr_in D, L; static SOCKET lst;
#define P(...) do { FILE *f_ = fopen(lg, "a"); fprintf(f_, __VA_ARGS__); fclose(f_); } while (0)
static int (WINAPI *c1)(SOCKET, const void *, int); static SOCKET (WINAPI *s1)(int, int, int); static int (WINAPI *x1)(SOCKET);
typedef struct { SOCKET s; int how, r, e; DWORD ms; HANDLE h; } J;
static DWORD WINAPI con(LPVOID p)
{
    J *j = p; DWORD t = GetTickCount();
    j->r = j->how == 1 ? WSAConnect(j->s, (void *)&D, sizeof D, 0, 0, 0, 0) : j->how == 2 ? c1(j->s, &D, sizeof D) : connect(j->s, (void *)&D, sizeof D);
    j->e = j->r ? WSAGetLastError() : 0; j->ms = GetTickCount() - t; return 0;
}
static void go(J *j, SOCKET s, int how) { DWORD id; j->s = s; j->how = how; j->h = CreateThread(0, 0, con, j, 0, &id); }
static void end(J *j) { WaitForSingleObject(j->h, 120000); CloseHandle(j->h); }
static int again(SOCKET s) { int r = connect(s, (void *)&L, sizeof L); if (r) return WSAGetLastError(); closesocket(accept(lst, 0, 0)); return 0; }
static volatile LONG stop, made;
static DWORD WINAPI churn(LPVOID p) { u_long one = 1; while (!stop) { SOCKET s = socket(AF_INET, SOCK_STREAM, 0); ioctlsocket(s, FIONBIO, &one); connect(s, (void *)&D, sizeof D); Sleep(40); closesocket(s); InterlockedIncrement((LONG *)&made); } return 0; }
static int threads(void) { HANDLE h = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0); THREADENTRY32 t; int n = 0; t.dwSize = sizeof t; if (Thread32First(h, &t)) do n += t.th32OwnerProcessID == GetCurrentProcessId(); while (Thread32Next(h, &t)); CloseHandle(h); return n; }
int main(int c, char **v)
{
    WSADATA d; int k, n, r; J j[70], q; HMODULE w1 = LoadLibraryA("WSOCK32.DLL"); const char *w; DWORD t, id;
    if (c < 5) return 1;
    lg = v[3]; w = v[4]; c1 = (void *)GetProcAddress(w1, (char *)4); s1 = (void *)GetProcAddress(w1, (char *)23); x1 = (void *)GetProcAddress(w1, (char *)3);
    WSAStartup(0x202, &d); D.sin_family = AF_INET; D.sin_port = htons(atoi(v[2])); D.sin_addr.s_addr = inet_addr(v[1]);
    lst = socket(AF_INET, SOCK_STREAM, 0); L.sin_family = AF_INET; L.sin_addr.s_addr = inet_addr("127.0.0.1"); bind(lst, (void *)&L, sizeof L); listen(lst, 5); n = sizeof L; getsockname(lst, (void *)&L, &n);
    if (strchr(w, 'a')) for (k = 0; k < 2; k++) {
        SOCKET s = k ? s1(2, 1, 0) : socket(2, 1, 0); go(&q, s, k ? 2 : 0); Sleep(20000); if (k) x1(s); else closesocket(s);
        go(&j[0], socket(2, 1, 0), 0); end(&q); end(&j[0]);
        P("a%s closed after 20 s: error %d, %lu ms; new socket (same number %d): error %d, %lu ms\n", k ? " (WSOCK32)" : "", q.e, q.ms, j[0].s == s, j[0].e, j[0].ms); closesocket(j[0].s);
    }
    if (strchr(w, 'g')) { int e4 = 0, e38 = 0, other = 0, wrong = 0; u_long one = 1; char ch;
        for (k = 0; k < 60; k++) { SOCKET s = socket(2, 1, 0), u; go(&q, s, 0); Sleep(60); closesocket(s); u = socket(2, 2, 0); ioctlsocket(u, FIONBIO, &one); bind(u, (void *)&L, sizeof L); end(&q);
            if (q.e == 10004) e4++; else if (q.e == 10038) e38++; else other++;
            t = GetTickCount(); n = 1000; setsockopt(u, SOL_SOCKET, SO_RCVTIMEO, (char *)&n, 4); r = recv(u, &ch, 1, 0); n = WSAGetLastError(); if (r != -1 || n != WSAEWOULDBLOCK || GetTickCount() - t > 500) wrong++; closesocket(u); }
        P("g 60 sockets closed 60 ms into their connect: error 10004 %d, 10038 %d, other %d; next socket not non-blocking any more: %d\n", e4, e38, other, wrong); }
    if (strchr(w, 'b')) { DWORD lo = ~0u, hi = 0; int s21 = 0, bad = 0, ok = 0;
        for (k = 0; k < 70; k++) go(&j[k], socket(2, 1, 0), 0);
        for (k = 0; k < 70; k++) { end(&j[k]); if (j[k].ms < 25000) s21++; if (j[k].e != 10060) bad++; if (j[k].ms < lo) lo = j[k].ms; if (j[k].ms > hi) hi = j[k].ms; }
        for (k = 0; k < 70; k++) { if (!again(j[k].s)) ok++; closesocket(j[k].s); }
        P("b 70 connects: %d ended below 25 s, shortest %lu, longest %lu ms, not 10060: %d; connected afterwards: %d\n", s21, lo, hi, bad, ok); }
    if (strchr(w, 'c')) { SOCKET s = socket(2, 1, 0); for (k = 0; k < 3; k++) { go(&q, s, 0); end(&q); P("c connect %d of one socket: error %d, %lu ms\n", k + 1, q.e, q.ms); } P("c then to the listener: error %d\n", again(s)); closesocket(s); }
    if (strchr(w, 'd')) for (k = 1; k < 4; k++) { SOCKET s = k == 2 ? s1(2, 1, 0) : socket(2, 1, 0); if (k == 3) { struct sockaddr_in b = { 0 }; char nm[99]; struct hostent *h; gethostname(nm, 99); h = gethostbyname(nm); b.sin_family = AF_INET; b.sin_port = htons(3457); if (h) memcpy(&b.sin_addr, h->h_addr, 4); r = bind(s, (void *)&b, sizeof b); P("d bind %s: %d\n", inet_ntoa(b.sin_addr), r); }
        go(&q, s, k); end(&q); P("d %s: error %d, %lu ms; again: error %d\n", k == 1 ? "WSAConnect" : k == 2 ? "WSOCK32 connect" : "bound socket", q.e, q.ms, again(s)); closesocket(s); }
    if (strchr(w, 'e')) { HANDLE h[4]; int bad = 0, ok = 0; DWORD hi = 0; for (k = 0; k < 40; k++) { go(&j[k], socket(2, 1, 0), 0); Sleep(50); } for (k = 0; k < 4; k++) h[k] = CreateThread(0, 0, churn, 0, 0, &id);
        for (k = 0; k < 40; k++) { end(&j[k]); if (j[k].e != 10060) bad++; if (j[k].ms > hi) hi = j[k].ms; } stop = 1; P("e connects ended, waiting for the others: %lu\n", WaitForMultipleObjects(4, h, TRUE, 9000));
        for (k = 0; k < 40; k++) { r = again(j[k].s); if (!r) ok++; else P("e again %d: error %d\n", k, r); closesocket(j[k].s); } P("e 40 connects while %ld other sockets came and went: not 10060: %d, longest %lu ms, connected afterwards %d\n", made, bad, hi, ok); }
    if (strchr(w, 'f')) { int before = threads(), after; struct sockaddr_in m = L; LARGE_INTEGER f, a, b; QueryPerformanceFrequency(&f); m.sin_addr.s_addr = D.sin_addr.s_addr;
        n = 0; { char nm[99]; struct hostent *h; SOCKET l2 = socket(2, 1, 0); gethostname(nm, 99); h = gethostbyname(nm); if (h) memcpy(&m.sin_addr, h->h_addr, 4); m.sin_port = 0; bind(l2, (void *)&m, sizeof m); listen(l2, 5); r = sizeof m; getsockname(l2, (void *)&m, &r);
        QueryPerformanceCounter(&a); for (k = 0; k < 200; k++) { SOCKET s = socket(2, 1, 0); if (!connect(s, (void *)&m, sizeof m)) { n++; closesocket(accept(l2, 0, 0)); } closesocket(s); } QueryPerformanceCounter(&b); }
        after = threads(); Sleep(22000); P("f 200 connects to the own address %s: %d good, %lu us each; threads before %d, right after %d, 22 s later %d\n", inet_ntoa(m.sin_addr), n, (DWORD)((b.QuadPart - a.QuadPart) * 1000000 / f.QuadPart / 200), before, after, threads()); }
    if (strchr(w, 'x')) { go(&q, socket(2, 1, 0), 0); t = atoi(strchr(w, 'x') + 1); Sleep(t); P("x exit %lu ms into a connect\n", t); ExitProcess(7); }
    P("END\n"); return 0;
}
