/* evsel.c - curl 7.71's connect wait on Windows, step by step: non-blocking connect, then per round
 * WSAEventSelect(s, ev, FD_WRITE|FD_CONNECT|FD_CLOSE) -> WSAWaitForMultipleEvents -> WSAEnumNetworkEvents ->
 * WSAEventSelect(s, ev, 0) -> select() writability (curl's Curl_socket_check) -> getsockopt(SO_ERROR).
 * Prints what Windows reports each round. Mojang's Minecraft.exe (libcurl 7.71.1) connects but never sends its
 * ClientHello on Windows 98: does the connect ever become visible?
 * Usage: EVSEL host port [mode]   mode 0 = curl order, 1 = no WSAEventSelect at all (select only),
 *        2 = curl order but without the WSAEventSelect(s, ev, 0) between rounds
 *        3 = mask FD_CONNECT|FD_CLOSE only (no FD_WRITE)   4 = mask FD_READ|FD_CLOSE only
 *        5 = curl order, then readability: sends "HEAD / HTTP/1.0" after the first FD_CONNECT, select() for read
 *        6 = as 5, also prints FIONREAD and recv(MSG_PEEK) each round (EOF after the server closes) */
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static int dl(const char *host, int port, const char *path)
{
    WSADATA wd; SOCKET s; struct sockaddr_in sa; struct hostent *he; u_long nb = 1; WSAEVENT ev; char req[512], buf[16384];
    long total = 0; int sig = 0, to = 0, pre = 0, rounds = 0, closed = 0; DWORD t0, longest = 0;
    WSAStartup(0x202, &wd);
    if (!(he = gethostbyname(host))) { printf("resolve %d\n", WSAGetLastError()); return 1; }
    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    memset(&sa, 0, sizeof(sa)); sa.sin_family = AF_INET; sa.sin_port = htons((u_short)port); memcpy(&sa.sin_addr, he->h_addr_list[0], 4);
    if (connect(s, (struct sockaddr *)&sa, sizeof(sa))) { printf("connect %d\n", WSAGetLastError()); return 1; }
    ioctlsocket(s, FIONBIO, &nb);
    sprintf(req, "GET %s HTTP/1.0\r\nHost: %s\r\n\r\n", path, host); send(s, req, (int)strlen(req), 0);
    ev = WSACreateEvent(); t0 = GetTickCount();
    while (!closed && rounds < 20000) {
        WSANETWORKEVENTS ne; u_long av = 0; char c; int k, ready; DWORD w = WSA_WAIT_TIMEOUT, tw;
        rounds++;
        send(s, NULL, 0, 0);
        WSAEventSelect(s, ev, FD_READ | FD_CLOSE);
        ioctlsocket(s, FIONREAD, &av); k = recv(s, &c, 1, MSG_PEEK);
        ready = av > 0 || k == 0;
        if (ready) pre++;
        else { tw = GetTickCount(); w = WSAWaitForMultipleEvents(1, &ev, FALSE, 2000, FALSE); tw = GetTickCount() - tw; if (tw > longest) longest = tw;
               if (w == WSA_WAIT_TIMEOUT) to++; else sig++; }
        WSAEnumNetworkEvents(s, NULL, &ne); WSAEventSelect(s, ev, 0); WSAResetEvent(ev);
        for (;;) { k = recv(s, buf, sizeof(buf), 0); if (k > 0) total += k; else { if (k == 0) closed = 1; break; } }
    }
    printf("%ld bytes in %lu ms, %d rounds: ready at pre-check %d, event signaled %d, wait timed out %d (longest wait %lu ms)%s\n",
           total, GetTickCount() - t0, rounds, pre, sig, to, longest, closed ? ", EOF seen" : "");
    return 0;
}
int main(int argc, char **argv)
{
    WSADATA wd; SOCKET s; struct sockaddr_in sa; struct hostent *he; u_long nb = 1; WSAEVENT ev; int i, r, mode;
    DWORD t0;
    if (argc < 3) return 2;
    mode = argc > 3 ? atoi(argv[3]) : 0;
    if (mode == 7) return dl(argv[1], atoi(argv[2]), argc > 4 ? argv[4] : "/");
    WSAStartup(0x202, &wd);
    if (!(he = gethostbyname(argv[1]))) { printf("resolve %d\n", WSAGetLastError()); return 1; }
    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    ioctlsocket(s, FIONBIO, &nb);
    memset(&sa, 0, sizeof(sa)); sa.sin_family = AF_INET; sa.sin_port = htons((u_short)atoi(argv[2]));
    memcpy(&sa.sin_addr, he->h_addr_list[0], 4);
    ev = WSACreateEvent();
    t0 = GetTickCount();
    r = connect(s, (struct sockaddr *)&sa, sizeof(sa));
    printf("connect %d err %d (mode %d)\n", r, r ? WSAGetLastError() : 0, mode);
    for (i = 0; i < 12; i++) {
        WSANETWORKEVENTS ne; fd_set wf, ef; struct timeval tv = {0, 0}; int so = -1, sl = sizeof(so), sr; DWORD w = 0;
        memset(&ne, 0, sizeof(ne));
        if (mode != 1) {
            long mk = mode == 3 ? FD_CONNECT | FD_CLOSE : mode == 4 ? FD_READ | FD_CLOSE : FD_WRITE | FD_CONNECT | FD_CLOSE;
            if (mode >= 5 && i > 0) mk = FD_READ | FD_CLOSE;
            r = WSAEventSelect(s, ev, mk);
            w = WSAWaitForMultipleEvents(1, &ev, FALSE, 500, FALSE);
            WSAEnumNetworkEvents(s, NULL, &ne);
            if (mode != 2) WSAEventSelect(s, ev, 0);
            WSAResetEvent(ev);
        } else Sleep(500);
        FD_ZERO(&wf); FD_ZERO(&ef); FD_SET(s, &wf); FD_SET(s, &ef);
        if (mode >= 5 && i == 0) { int k = send(s, "HEAD / HTTP/1.0\r\n\r\n", 19, 0); printf("send %d err %d\n", k, k < 0 ? WSAGetLastError() : 0); }
        if (mode >= 5 && i > 0) sr = select(0, &wf, NULL, &ef, &tv); else
        sr = select(0, NULL, &wf, &ef, &tv);
        getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&so, &sl);
        printf("%5lu ms: wait %lu events %lx (connect err %d) select %d err %d writable %d except %d SO_ERROR %d\n",
               GetTickCount() - t0, w, ne.lNetworkEvents, ne.iErrorCode[FD_CONNECT_BIT], sr, sr < 0 ? WSAGetLastError() : 0,
               FD_ISSET(s, &wf) ? 1 : 0, FD_ISSET(s, &ef) ? 1 : 0, so);
        if (mode == 6) { u_long av = 0; char c; int k; ioctlsocket(s, FIONREAD, &av); k = recv(s, &c, 1, MSG_PEEK);
            printf("        FIONREAD %lu, recv(MSG_PEEK) %d err %d\n", av, k, k < 0 ? WSAGetLastError() : 0);
            if (i == 3) { char b[4096]; k = recv(s, b, sizeof(b), 0); printf("        recv all: %d\n", k); } }
        if (sr > 0 && FD_ISSET(s, &wf) && mode < 5) break;
    }
    closesocket(s);
    return 0;
}
/* mode 7 (EVSEL host port 7 path): curl's receive loop on a download. Per round: send(s, NULL, 0) re-arm, then
 * WSAEventSelect(FD_READ|FD_CLOSE), pre-check readiness the way a FIXED select() would (FIONREAD / MSG_PEEK),
 * wait 2000 ms only if nothing is ready, WSAEnumNetworkEvents, WSAEventSelect(s, ev, 0), drain with recv.
 * Counts waits that ended by the event vs by timeout: does Windows 98 signal fresh data after a drain? */
