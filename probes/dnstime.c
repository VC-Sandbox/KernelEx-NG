/*
 * dnstime.c - how long name lookups take, and whether they wait for each other: DNSTIME.EXE name... [-p] > file
 *   DNSTIME a.example b.example : gethostbyname one after the other, then getaddrinfo when there is one
 *   -p : all names at the same time, one thread each, plus gethostname + gethostbyname(own name)
 * Build twice: subsystem 4.0 = Windows 98's own answer, 5.1 = through KernelEx-NG.
 * i686-w64-mingw32-gcc -O2 -o dnstime.exe dnstime.c -lws2_32 -Wl,--subsystem,console:5.1 (or 4.0). Build NEXT.
 */
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
struct ai { int fl, fam, st, pr; size_t len; char *cn; struct sockaddr *a; struct ai *next; };
typedef int (WSAAPI *T_GAI)(const char *, const char *, const void *, struct ai **);
static T_GAI gai; static DWORD t0;
static DWORD WINAPI one(LPVOID p)
{
    const char *n = (const char *)p; DWORD t = GetTickCount(), e; struct hostent *h; struct ai *r = NULL; int x;
    h = gethostbyname(n); e = h ? 0 : WSAGetLastError();
    printf("%6lu gethostbyname(%s): %s error %lu, %lu ms\n", t - t0, n, h ? inet_ntoa(*(struct in_addr *)h->h_addr_list[0]) : "-", e, GetTickCount() - t); fflush(stdout);
    if (gai) { t = GetTickCount(); x = gai(n, "80", NULL, &r); printf("%6lu getaddrinfo(%s): %d, %lu ms\n", t - t0, n, x, GetTickCount() - t); fflush(stdout); }
    return 0;
}
int main(int c, char **v)
{
    WSADATA d; int i, par = 0, n = 0; HANDLE h[32]; char me[200]; DWORD tid;
    WSAStartup(0x202, &d); gai = (T_GAI)(void *)GetProcAddress(GetModuleHandleA("WS2_32.DLL"), "getaddrinfo"); t0 = GetTickCount();
    for (i = 1; i < c; i++) if (!strcmp(v[i], "-p")) par = 1;
    for (i = 1; i < c && n < 31; i++) if (strcmp(v[i], "-p")) { if (par) h[n++] = CreateThread(NULL, 0, one, v[i], 0, &tid); else one(v[i]); }
    if (par) { Sleep(500); gethostname(me, sizeof me); h[n++] = CreateThread(NULL, 0, one, me, 0, &tid); WaitForMultipleObjects(n, h, TRUE, INFINITE); }
    return 0;
}
