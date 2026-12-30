/* connex.c - probe: NT's socket model as Steam uses it (sock_ext.c). ConnectEx/DisconnectEx from WSAIoctl, every result from a
 * completion port. Against a listener of its own on 127.0.0.1. CONNEX.EXE > out.txt; last line "connex: N failures".
 * i686-w64-mingw32-gcc -O2 -s -o connex.exe connex.c -lws2_32 */
#include <winsock2.h>
#include <mswsock.h>
#include <stdio.h>
static int bad; static HANDLE port;
#define T(c, ...) do { int ok_ = (c); if (!ok_) bad++; printf("%s ", ok_ ? "ok  " : "FAIL"); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } while (0)
static SOCKET mk(int nb)
{
    struct sockaddr_in a = { 0 }; u_long on = 1;
    SOCKET s = WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    a.sin_family = AF_INET; bind(s, (struct sockaddr *)&a, sizeof a); if (nb) ioctlsocket(s, FIONBIO, &on);
    return s;
}
static int get(OVERLAPPED **ov, DWORD *n, ULONG_PTR *k, DWORD *e) { BOOL r; *ov = NULL; *n = 0; *k = 0; SetLastError(0); r = GetQueuedCompletionStatus(port, n, k, ov, 8000); *e = r ? 0 : GetLastError(); return *ov != NULL; }
int main(void)
{
    WSADATA wd; SOCKET l, s, c; struct sockaddr_in a = { 0 }; int n = sizeof a, i; DWORD got, e; ULONG_PTR k; OVERLAPPED ov, *po; BOOL r;
    LPFN_CONNECTEX cx = NULL; LPFN_DISCONNECTEX dx = NULL; GUID gc = WSAID_CONNECTEX, gd = WSAID_DISCONNECTEX; char b[64]; WSABUF wb; DWORD fl;
    WSAStartup(0x202, &wd); port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0); T(port != NULL, "port");
    l = socket(AF_INET, SOCK_STREAM, 0); a.sin_family = AF_INET; a.sin_addr.s_addr = inet_addr("127.0.0.1"); bind(l, (struct sockaddr *)&a, sizeof a); listen(l, 5); getsockname(l, (struct sockaddr *)&a, &n);
    s = mk(0);
    T(!WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &gc, sizeof gc, &cx, sizeof cx, &got, NULL, NULL) && cx, "ConnectEx pointer, error %d", WSAGetLastError());
    T(!WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &gd, sizeof gd, &dx, sizeof dx, &got, NULL, NULL) && dx, "DisconnectEx pointer, error %d", WSAGetLastError());
    closesocket(s);
    s = WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED | 0x80); T(s != INVALID_SOCKET, "WSA_FLAG_NO_HANDLE_INHERIT, error %d", WSAGetLastError()); closesocket(s);
    if (!cx || !dx) { printf("connex: %d failures\n", bad); return 1; }
    s = WSASocketA(AF_INET, SOCK_STREAM, 0, NULL, 0, WSA_FLAG_OVERLAPPED); memset(&ov, 0, sizeof ov);
    r = cx(s, (struct sockaddr *)&a, sizeof a, NULL, 0, NULL, &ov); T(!r && WSAGetLastError() == WSAEINVAL, "not bound: %d", WSAGetLastError()); closesocket(s);
    for (i = 0; i < 2; i++) {
        s = mk(i); T(CreateIoCompletionPort((HANDLE)s, port, 100 + i, 0) == port, "socket joins the port (non-blocking %d), error %lu", i, GetLastError());
        memset(&ov, 0, sizeof ov); r = cx(s, (struct sockaddr *)&a, sizeof a, "hello", 5, NULL, &ov); e = WSAGetLastError(); T(r || e == ERROR_IO_PENDING, "ConnectEx: %d %lu", r, e);
        T(get(&po, &got, &k, &e) && po == &ov && k == 100 + i && got == 5 && !e, "its packet: key %lu bytes %lu error %lu", (DWORD)k, got, e);
        T(!setsockopt(s, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, NULL, 0), "SO_UPDATE_CONNECT_CONTEXT");
        c = accept(l, NULL, NULL); memset(b, 0, sizeof b); T(recv(c, b, sizeof b, 0) == 5 && !strcmp(b, "hello"), "listener got \"%s\"", b);
        memset(b, 0, sizeof b); wb.buf = b; wb.len = sizeof b; fl = 0;      /* the same OVERLAPPED again */
        {   OVERLAPPED o2 = { 0 }; DWORD g2, f2 = 0; char x[4]; WSABUF w2 = { 0, x };        /* asks for 0 bytes: which part does Windows refuse? */
            r = WSARecv(s, &w2, 1, &g2, &f2, &o2, NULL); e = WSAGetLastError(); printf("     0 bytes, count pointer given: %d %lu\n", r, r ? e : 0);
            if (!r || e == WSA_IO_PENDING) get(&po, &got, &k, &e); }
        r = WSARecv(s, &wb, 1, NULL, &fl, &ov, NULL); e = WSAGetLastError(); T(!r || e == WSA_IO_PENDING, "WSARecv %d %lu", r, e);
        send(c, "answer", 6, 0);
        T(get(&po, &got, &k, &e) && po == &ov && got == 6 && !e && !strcmp(b, "answer"), "its packet: bytes %lu error %lu \"%s\"", got, e, b);
        T(WSAGetOverlappedResult(s, &ov, &got, FALSE, &fl) && got == 6, "WSAGetOverlappedResult bytes %lu", got);
        fl = 0; r = WSARecv(s, &wb, 1, NULL, &fl, &ov, NULL); closesocket(s);
        T(get(&po, &got, &k, &e) && po == &ov && e, "closed with a read waiting: packet error %lu", e); closesocket(c);
    }
    s = mk(1); CreateIoCompletionPort((HANDLE)s, port, 7, 0); closesocket(l); memset(&ov, 0, sizeof ov); r = cx(s, (struct sockaddr *)&a, sizeof a, NULL, 0, NULL, &ov);
    T(get(&po, &got, &k, &e) && po == &ov && e == 1225, "refused: packet error %lu (NT 1225)", e);
    T(!get(&po, &got, &k, &e) && e == WAIT_TIMEOUT, "no further packet (%lu)", e);
    printf("connex: %d failures\n", bad); return bad;
}
