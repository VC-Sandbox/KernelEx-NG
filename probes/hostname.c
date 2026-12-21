/* hostname.c - HOSTNAME.EXE <log>: how long do gethostname and the name's own lookup take? (Java's InetAddress.getLocalHost
 * calls them; Minecraft's networking does so at every world start.) Three rounds, each line flushed.
 * Build as a 4.0 program (plain Windows 98) and as a 6.0 program (KernelEx-NG active) to compare. */
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv)
{
    WSADATA w; char h[256] = "", l[400]; int i, r; DWORD t, n; HANDLE f;
    if (argc < 2) return 2;
    f = CreateFileA(argv[1], GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, 0, NULL);
#undef OUT
#define OUT WriteFile(f, l, lstrlenA(l), &n, NULL); FlushFileBuffers(f)
    t = GetTickCount(); r = WSAStartup(MAKEWORD(2, 2), &w); wsprintfA(l, "WSAStartup %d: %lu ms\r\n", r, GetTickCount() - t); OUT;
    for (i = 0; i < 3; i++) {
        struct hostent *e;
        t = GetTickCount(); r = gethostname(h, sizeof(h)); wsprintfA(l, "gethostname %d (length %d): %lu ms\r\n", r, lstrlenA(h), GetTickCount() - t); OUT;
        t = GetTickCount(); e = gethostbyname(h); wsprintfA(l, "gethostbyname(own name) %s: %lu ms\r\n", e ? inet_ntoa(*(struct in_addr *)e->h_addr_list[0]) : "failed", GetTickCount() - t); OUT;
    }
    lstrcpyA(l, "done\r\n"); OUT; return 0;
}
