/* wsaov.c - probe: what Windows 98 SE's Winsock 2 does with overlapped sockets (the I/O .NET and WCF run through
 * completion ports): AcceptEx from MSWSOCK with an event, WSARecv/WSASend with an event, WSAGetOverlappedResult,
 * GetAcceptExSockaddrs, SO_UPDATE_ACCEPT_CONTEXT. WSAOV.EXE > out.txt */
#include <winsock2.h>
#include <mswsock.h>
#include <stdio.h>
typedef BOOL (PASCAL *T_AX)(SOCKET, SOCKET, PVOID, DWORD, DWORD, DWORD, LPDWORD, LPOVERLAPPED);
typedef VOID (PASCAL *T_GAS)(PVOID, DWORD, DWORD, DWORD, struct sockaddr **, LPINT, struct sockaddr **, LPINT);
int main(void)
{
    WSADATA wd; SOCKET l, a, c; struct sockaddr_in sa; HMODULE mw; T_AX ax; T_GAS gas; char buf[256], rb[16];
    WSAOVERLAPPED ov; DWORD n = 0, fl = 0, r; WSABUF wb; int e;
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("WSAStartup %d\n", WSAStartup(MAKEWORD(2, 2), &wd));
    mw = LoadLibraryA("MSWSOCK.DLL"); ax = mw ? (T_AX)GetProcAddress(mw, "AcceptEx") : NULL; gas = mw ? (T_GAS)GetProcAddress(mw, "GetAcceptExSockaddrs") : NULL;
    printf("mswsock %p AcceptEx %p GetAcceptExSockaddrs %p\n", (void *)mw, (void *)ax, (void *)gas);
    l = WSASocket(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    a = WSASocket(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    memset(&sa, 0, sizeof(sa)); sa.sin_family = AF_INET; sa.sin_port = htons(8751); sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    { int b = bind(l, (struct sockaddr *)&sa, sizeof(sa)); int be = WSAGetLastError(); int li = listen(l, 5); int le = WSAGetLastError();
      printf("sockets %d %d bind %d err %d listen %d err %d\n", (int)l, (int)a, b, be, li, le); }
    memset(&ov, 0, sizeof(ov)); ov.hEvent = WSACreateEvent();
    if (ax) { BOOL ok = ax(l, a, buf, 0, sizeof(struct sockaddr_in) + 16, sizeof(struct sockaddr_in) + 16, &n, &ov); e = WSAGetLastError();
        printf("AcceptEx -> %d err %d (997 = pending)\n", ok, e); }
    c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    { int cr = connect(c, (struct sockaddr *)&sa, sizeof(sa)); printf("connect %d err %d\n", cr, WSAGetLastError()); }
    r = WaitForSingleObject(ov.hEvent, 3000); printf("accept event wait %lu\n", r);
    if (ax) { BOOL ok = WSAGetOverlappedResult(l, &ov, &n, FALSE, &fl); printf("WSAGetOverlappedResult(accept) %d bytes %lu err %d Internal %lx\n", ok, n, ok ? 0 : WSAGetLastError(), (DWORD)ov.Internal); }
    { int so = setsockopt(a, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT, (char *)&l, sizeof(l)); printf("SO_UPDATE_ACCEPT_CONTEXT %d err %d\n", so, WSAGetLastError()); }
    a = accept(l, NULL, NULL); printf("plain accept -> %d err %d\n", (int)a, WSAGetLastError());
    memset(&ov, 0, sizeof(ov)); ov.hEvent = WSACreateEvent(); wb.buf = rb; wb.len = sizeof(rb); fl = 0;
    r = WSARecv(a, &wb, 1, &n, &fl, &ov, NULL); e = WSAGetLastError(); printf("WSARecv (nothing sent yet) -> %lu err %d\n", r, e);
    send(c, "hello", 5, 0);
    r = WaitForSingleObject(ov.hEvent, 3000); printf("recv event wait %lu\n", r);
    { BOOL ok = WSAGetOverlappedResult(a, &ov, &n, FALSE, &fl); printf("WSAGetOverlappedResult(recv) %d bytes %lu err %d data %.5s\n", ok, n, ok ? 0 : WSAGetLastError(), rb); }
    memset(&ov, 0, sizeof(ov)); ov.hEvent = WSACreateEvent(); wb.buf = "world"; wb.len = 5;
    r = WSASend(a, &wb, 1, &n, 0, &ov, NULL); e = WSAGetLastError(); printf("WSASend -> %lu err %d sent %lu event %lu\n", r, e, n, WaitForSingleObject(ov.hEvent, 3000));
    memset(&ov, 0, sizeof(ov)); ov.hEvent = NULL; wb.buf = rb; wb.len = sizeof(rb); fl = 0;
    r = WSARecv(a, &wb, 1, &n, &fl, &ov, NULL); e = WSAGetLastError(); printf("WSARecv with hEvent NULL -> %lu err %d\n", r, e);
    closesocket(c); Sleep(200);
    { BOOL ok = WSAGetOverlappedResult(a, &ov, &n, FALSE, &fl); printf("  after peer close: %d bytes %lu err %d\n", ok, n, ok ? 0 : WSAGetLastError()); }
    closesocket(a); closesocket(l); WSACleanup();
    return 0;
}
