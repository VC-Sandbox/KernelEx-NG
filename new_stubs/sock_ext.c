/*
 * sock_ext.c - sockets on I/O completion ports for .NET programs (build 139).
 *
 * The .NET runtime (2.0 - 3.5) uses NT's socket model when it believes it runs on NT (KernelEx says XP): every socket
 * that does asynchronous I/O is bound to the runtime's completion port (ThreadPool.BindHandle ->
 * CreateIoCompletionPort), connections are accepted with MSWSOCK AcceptEx into a socket made beforehand, and the
 * results arrive as completion packets. Windows 98 has none of that (probe wsaov.c: AcceptEx -> WSAEOPNOTSUPP,
 * SO_UPDATE_ACCEPT_CONTEXT -> WSAENOPROTOOPT, iocp_ext.c refuses sockets), so Socket.BeginAccept threw
 * PlatformNotSupportedException and no WCF net.tcp service could listen (probes dotnet/wcfhost.cs, sockiocp.cs).
 * Windows 98's Winsock 2 does complete overlapped WSARecv/WSASend through the OVERLAPPED's event.
 *
 * In a process that runs the .NET runtime (MSCORWKS.DLL, or CLR.DLL for .NET 4 - build 144) - nowhere else:
 *   - a socket may join a kexnt completion port (iocp_ext.c completable());
 *   - an overlapped WSARecv/WSASend/WSARecvFrom/WSASendTo on such a socket runs with an event of ours in the
 *     OVERLAPPED (or the caller's), and a watcher thread queues the packet when Windows signals it (NT queues one for
 *     every operation that does not fail at once, also when it finished inside the call);
 *   - AcceptEx is done by a worker thread with accept() (and the first recv when the caller asked for data). The new
 *     connection cannot become the socket the program made beforehand, so that SOCKET value is MAPPED to the accepted
 *     one: every socket call .NET makes (the list was taken from System.dll / System.ServiceModel.dll's P/Invokes,
 *     probe dotnet/pinvokes.cs) translates it first. The program's own socket stays open, unused, until it is closed,
 *     so its value is not handed out again meanwhile. GetAcceptExSockaddrs reads the addresses the worker wrote.
 * The same happens in a program that asks Winsock for ConnectEx (WSAIoctl SIO_GET_EXTENSION_FUNCTION_POINTER) and thereby
 * says that it uses NT's socket model (ConnectEx section below); from that call on.
 * Other programs: the map stays empty, every call goes straight to Windows, as before.
 */
#include "kexnt_common.h"
#include <winsock2.h>
#include <mswsock.h>
#include <iphlpapi.h>
#include <string.h>

void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
void kex_trace(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
void kex_iocp_done2(HANDLE h, LPOVERLAPPED ov, HANDLE ev, DWORD bytes, DWORD err, BOOL immediate);   /* iocp_ext.c */
void kex_iocp_close(HANDLE h);
BOOL kex_iocp_ref(HANDLE h, HANDLE *port, ULONG_PTR *key);
void kex_iocp_post_ref(HANDLE port, ULONG_PTR key, LPOVERLAPPED ov, DWORD bytes, DWORD err);
BOOL kex_iocp_is_assoc(HANDLE h);

static FARPROC wsf(const char *n) { return kex_sysproc("WS2_32.DLL", n); }
static FARPROC msf(const char *n) { return kex_sysproc("MSWSOCK.DLL", n); }
typedef int (WSAAPI *T_GLE)(void);
typedef void (WSAAPI *T_SLE)(int);
static int wserr(void) { static T_GLE f; if (!f) f = (T_GLE)wsf("WSAGetLastError"); return f ? f() : 0; }
static void wsset(int e) { static T_SLE f; if (!f) f = (T_SLE)wsf("WSASetLastError"); if (f) f(e); }

#define ntohs_(v) ((WORD)(((WORD)(v) >> 8) | ((WORD)(v) << 8)))
static volatile LONG g_ntsock;                       /* the program asked for ConnectEx (kex_WSAIoctl) */
/* NT's socket model is in use: the .NET runtime is in this process, or the program asked for ConnectEx */
static int clr(void)
{
    static volatile LONG v;
    if (v || g_ntsock) return 1;
    /* build 144: .NET 4's runtime is CLR.DLL (BeginAccept was PlatformNotSupportedException again: sockets refused) */
    if (GetModuleHandleA("MSCORWKS.DLL") || GetModuleHandleA("CLR.DLL")) { InterlockedExchange((LONG *)&v, 1); return 1; }
    return 0;
}

/* ---------------------------------------------------------------- the socket map */
#define NMAP 512
typedef struct { SOCKET user, real; } SMAP;
static SMAP g_map[NMAP];
static volatile LONG g_nmap, g_maplk;

SOCKET kex_sock_real(SOCKET s)
{
    int i; SOCKET r = s;
    if (!g_nmap) return s;
    kex_spin_acquire(&g_maplk);
    for (i = 0; i < NMAP; i++) if (g_map[i].user == s && g_map[i].real) { r = g_map[i].real; break; }
    InterlockedExchange((LONG *)&g_maplk, 0);
    return r;
}
static SOCKET user_of(SOCKET real)
{
    int i; SOCKET u = real;
    if (!g_nmap) return real;
    kex_spin_acquire(&g_maplk);
    for (i = 0; i < NMAP; i++) if (g_map[i].real == real && g_map[i].user) { u = g_map[i].user; break; }
    InterlockedExchange((LONG *)&g_maplk, 0);
    return u;
}
static BOOL map_add(SOCKET user, SOCKET real)
{
    int i;
    kex_spin_acquire(&g_maplk);
    for (i = 0; i < NMAP; i++) if (!g_map[i].user) { g_map[i].user = user; g_map[i].real = real; InterlockedIncrement((LONG *)&g_nmap); break; }
    InterlockedExchange((LONG *)&g_maplk, 0);
    return i < NMAP;
}
static SOCKET map_take(SOCKET user)               /* removes the entry, returns the real socket (0 if none) */
{
    int i; SOCKET r = 0;
    if (!g_nmap) return 0;
    kex_spin_acquire(&g_maplk);
    for (i = 0; i < NMAP; i++) if (g_map[i].user == user) { r = g_map[i].real; g_map[i].user = g_map[i].real = 0; InterlockedDecrement((LONG *)&g_nmap); break; }
    InterlockedExchange((LONG *)&g_maplk, 0);
    return r;
}

/* iocp_ext.c: may h join a completion port? A socket, in a .NET process. */
BOOL kex_sock_portable(HANDLE h)
{
    typedef int (WSAAPI *T)(SOCKET, int, int, char *, int *);
    static T f; int t = 0, n = sizeof(t);
    if (!clr()) return FALSE;
    if (!f) f = (T)wsf("getsockopt");
    return f && f(kex_sock_real((SOCKET)h), SOL_SOCKET, SO_TYPE, (char *)&t, &n) == 0;
}

/* ---------------------------------------------------------------- completion watchers */
typedef struct { SOCKET user, real; LPWSAOVERLAPPED ov; HANDLE uev, ev; HANDLE port; ULONG_PTR key; } OP;   /* port: ConnectEx programs only */
#define NW 8
#define WSLOTS 62
typedef struct { HANDLE th, wake; OP op[WSLOTS]; int n; } WATCH;
static WATCH g_w[NW];
static volatile LONG g_wlk;
static HANDLE g_pool[256]; static int g_npool;

static HANDLE ev_get(void)
{
    HANDLE e = NULL;
    kex_spin_acquire(&g_wlk);
    if (g_npool) e = g_pool[--g_npool];
    InterlockedExchange((LONG *)&g_wlk, 0);
    if (!e) e = CreateEventA(NULL, TRUE, FALSE, NULL);
    else ResetEvent(e);
    return e;
}
static void ev_put(HANDLE e)
{
    kex_spin_acquire(&g_wlk);
    if (g_npool < 256) { g_pool[g_npool++] = e; e = NULL; }
    InterlockedExchange((LONG *)&g_wlk, 0);
    if (e) CloseHandle(e);
}

/* what GetQueuedCompletionStatus reports on NT for a failed socket operation: Win32 codes, not Winsock's */
static DWORD nt_err(DWORD e)
{
    switch (e) {
    case WSAECONNREFUSED: return 1225;                   /* ERROR_CONNECTION_REFUSED */
    case WSAETIMEDOUT:    return ERROR_SEM_TIMEOUT;
    case WSAENETUNREACH:  return 1231;                   /* ERROR_NETWORK_UNREACHABLE */
    case WSAEHOSTUNREACH: return 1232;                   /* ERROR_HOST_UNREACHABLE */
    case WSAECONNRESET:   return ERROR_NETNAME_DELETED;
    case WSAECONNABORTED: return 1236;                   /* ERROR_CONNECTION_ABORTED */
    case WSAENOTSOCK: case WSAEINTR: return ERROR_OPERATION_ABORTED;   /* the socket was closed meanwhile */
    case WSAEMSGSIZE:     return ERROR_MORE_DATA;
    }
    return e;
}
typedef BOOL (WSAAPI *T_WGOR)(SOCKET, LPWSAOVERLAPPED, LPDWORD, BOOL, LPDWORD);
static void op_complete(const OP *o)
{
    static T_WGOR gor; DWORD n = 0, fl = 0, err = 0;
    if (!gor) gor = (T_WGOR)wsf("WSAGetOverlappedResult");
    if (!gor || !gor(o->real, o->ov, &n, FALSE, &fl)) err = gor ? (DWORD)wserr() : WSAENOTSOCK;
    o->ov->hEvent = o->uev;                              /* the program's OVERLAPPED as it was, before it gets it back */
    if (o->ev != o->uev) ev_put(o->ev);
    /* NT also delivers the operations that closesocket() ended; the socket's own note of its port is gone by then */
    if (o->port) { kex_iocp_post_ref(o->port, o->key, (LPOVERLAPPED)o->ov, n, nt_err(err)); return; }
    kex_iocp_done2((HANDLE)o->user, (LPOVERLAPPED)o->ov, o->uev, n, err, FALSE);
}

static DWORD WINAPI watcher(LPVOID arg)
{
    WATCH *w = (WATCH *)arg;
    for (;;) {
        HANDLE hs[WSLOTS + 1]; int n, i; DWORD r;
        kex_spin_acquire(&g_wlk);
        hs[0] = w->wake; n = w->n;
        for (i = 0; i < n; i++) hs[i + 1] = w->op[i].ev;
        InterlockedExchange((LONG *)&g_wlk, 0);
        r = WaitForMultipleObjects((DWORD)n + 1, hs, FALSE, INFINITE);
        if (r == WAIT_OBJECT_0 || r == WAIT_FAILED) { if (r == WAIT_FAILED) Sleep(10); continue; }
        if (r > WAIT_OBJECT_0 && r <= WAIT_OBJECT_0 + (DWORD)n) {
            HANDLE ev = hs[r - WAIT_OBJECT_0]; OP o; BOOL got = FALSE;
            kex_spin_acquire(&g_wlk);
            for (i = 0; i < w->n; i++) if (w->op[i].ev == ev) { o = w->op[i]; w->op[i] = w->op[--w->n]; got = TRUE; break; }
            InterlockedExchange((LONG *)&g_wlk, 0);
            if (got) op_complete(&o);
        }
    }
    return 0;
}

static BOOL watch_add(const OP *o)
{
    int i; WATCH *w = NULL;
    kex_spin_acquire(&g_wlk);
    for (i = 0; i < NW && !w; i++) if (g_w[i].n < WSLOTS) w = &g_w[i];
    if (w) w->op[w->n++] = *o;
    InterlockedExchange((LONG *)&g_wlk, 0);
    if (!w) return FALSE;
    if (!w->th) {                                        /* first use: its thread (only ever started from here) */
        static volatile LONG once[NW]; int k = (int)(w - g_w);
        if (!InterlockedExchange((LONG *)&once[k], 1)) {
            DWORD id; w->wake = CreateEventA(NULL, FALSE, FALSE, NULL);
            w->th = kex_service_thread(0, watcher, w, 0, &id);
        } else while (!w->wake) Sleep(1);
    }
    SetEvent(w->wake);
    return TRUE;
}

/* An overlapped call is about to be made on user socket s. Managed = its completion must become a packet. */
typedef struct { int managed; HANDLE uev, ev; } KOV;   /* also in ws_ext.c */
void kex_sock_ov_pre(SOCKET s, LPWSAOVERLAPPED ov, LPVOID cr, KOV *k)
{
    k->managed = 0; k->uev = k->ev = NULL;
    if (!ov || cr || !clr() || ((ULONG_PTR)ov->hEvent & 1) || !kex_iocp_is_assoc((HANDLE)s)) return;
    k->managed = 1; k->uev = ov->hEvent;
    if (g_ntsock && ov->Offset == 0x5841584BUL) ov->Offset = 0;   /* used for ConnectEx before: no longer its result */
    k->ev = k->uev ? k->uev : ev_get();
    if (!k->ev) { k->managed = 0; return; }
    ov->hEvent = k->ev;
}
/* ... and was made: r = its result, e = its error. Returns the error the caller should see. */
int kex_sock_ov_post(SOCKET s, SOCKET real, LPWSAOVERLAPPED ov, KOV *k, int r, int e)
{
    OP o;
    if (!k->managed) return e;
    if (r && e != WSA_IO_PENDING) {                      /* failed at once: NT queues nothing */
        ov->hEvent = k->uev; if (k->ev != k->uev) ev_put(k->ev);
        return e;
    }
    o.user = s; o.real = real; o.ov = ov; o.uev = k->uev; o.ev = k->ev; o.port = NULL; o.key = 0;
    if (g_ntsock) kex_iocp_ref((HANDLE)s, &o.port, &o.key);
    if (!watch_add(&o)) {
        static LONG nf; if (InterlockedIncrement(&nf) <= 5) kex_crashnote("socket completion: all watchers full (socket, -, -, -)", (DWORD)s, 0, 0, 0);
    }
    return e;
}

/* ---------------------------------------------------------------- AcceptEx */
#define KXAX 0x5841584BUL           /* "KXAX": an address block written by the AcceptEx worker */
typedef struct { SOCKET ls, as; BYTE *buf; DWORD rlen, llen, alen; LPOVERLAPPED ov; HANDLE uev; } AXJOB;
typedef int (WSAAPI *T_SEL)(int, fd_set *, fd_set *, fd_set *, const struct timeval *);
typedef SOCKET (WSAAPI *T_ACC)(SOCKET, struct sockaddr *, int *);
typedef int (WSAAPI *T_RECV)(SOCKET, char *, int, int);
typedef int (WSAAPI *T_GN)(SOCKET, struct sockaddr *, int *);

static BOOL wait_readable(SOCKET s, int *err)
{
    static T_SEL sel; fd_set rd; struct timeval tv; int r;
    if (!sel) sel = (T_SEL)wsf("select");
    for (;;) {
        rd.fd_count = 1; rd.fd_array[0] = kex_sock_real(s); tv.tv_sec = 1; tv.tv_usec = 0;
        r = sel(0, &rd, NULL, NULL, &tv);
        if (r > 0) return TRUE;
        if (r < 0) { *err = wserr(); return FALSE; }
    }
}
static void put_addr(BYTE *at, DWORD room, const struct sockaddr *sa, int len)
{
    if (room < 8 + (DWORD)len) return;
    ((DWORD *)at)[0] = KXAX; ((DWORD *)at)[1] = (DWORD)len; memcpy(at + 8, sa, len);
}
static DWORD WINAPI accept_worker(LPVOID arg)
{
    AXJOB *j = (AXJOB *)arg; static T_ACC acc; static T_RECV rcv; static T_GN gsn;
    struct sockaddr_in la, ra; int ll = sizeof(la), rl = sizeof(ra), err = 0; SOCKET ns = INVALID_SOCKET; DWORD bytes = 0;
    if (!acc) acc = (T_ACC)wsf("accept");
    if (!rcv) rcv = (T_RECV)wsf("recv");
    if (!gsn) gsn = (T_GN)wsf("getsockname");
    for (;;) {
        if (!wait_readable(j->ls, &err)) break;
        ns = acc(kex_sock_real(j->ls), (struct sockaddr *)&ra, &rl);
        if (ns != INVALID_SOCKET) break;
        err = wserr();
        if (err != WSAEWOULDBLOCK) break;
        err = 0; rl = sizeof(ra);
    }
    if (ns != INVALID_SOCKET && j->rlen) {                /* AcceptEx with a receive buffer completes on the first data */
        if (wait_readable(ns, &err)) { int n = rcv(ns, (char *)j->buf, (int)j->rlen, 0); if (n >= 0) bytes = (DWORD)n; else err = wserr(); }
    }
    if (ns != INVALID_SOCKET && !err) {
        memset(&la, 0, sizeof(la)); gsn(ns, (struct sockaddr *)&la, &ll);
        put_addr(j->buf + j->rlen, j->llen, (struct sockaddr *)&la, sizeof(la));
        put_addr(j->buf + j->rlen + j->llen, j->alen, (struct sockaddr *)&ra, sizeof(ra));
        if (!map_add(j->as, ns)) err = WSAEMFILE;
    }
    if (err && ns != INVALID_SOCKET) { typedef int (WSAAPI *T)(SOCKET); ((T)wsf("closesocket"))(ns); }
    {   static LONG nn; if (InterlockedIncrement(&nn) <= 10)
            kex_crashnote("AcceptEx done by kexnt (listen socket, accept socket, accepted socket, error)", (DWORD)j->ls, (DWORD)j->as, (DWORD)ns, (DWORD)err); }
    j->ov->Offset = KXAX; j->ov->OffsetHigh = (DWORD)err;  /* kex_WSAGetOverlappedResult answers from these */
    j->ov->InternalHigh = bytes; j->ov->Internal = err ? 0xC0000001UL : 0;
    if (j->uev && !((ULONG_PTR)j->uev & 1)) SetEvent(j->uev);
    kex_iocp_done2((HANDLE)j->ls, j->ov, j->uev, bytes, (DWORD)err, FALSE);
    HeapFree(GetProcessHeap(), 0, j);
    return 0;
}

typedef BOOL (PASCAL *T_AX)(SOCKET, SOCKET, PVOID, DWORD, DWORD, DWORD, LPDWORD, LPOVERLAPPED);
BOOL KEXAPI kex_AcceptEx(SOCKET ls, SOCKET as, PVOID buf, DWORD rlen, DWORD llen, DWORD alen, LPDWORD got, LPOVERLAPPED ov)
{
    AXJOB *j; HANDLE th; DWORD id;
    if (!clr()) { static T_AX f; if (!f) f = (T_AX)msf("AcceptEx"); if (!f) { wsset(WSAEOPNOTSUPP); return FALSE; } return f(ls, as, buf, rlen, llen, alen, got, ov); }
    if (!ov || !buf || llen < 8 + sizeof(struct sockaddr_in) || alen < 8 + sizeof(struct sockaddr_in)) { wsset(WSAEINVAL); return FALSE; }
    if (!(j = (AXJOB *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*j)))) { wsset(WSAENOBUFS); return FALSE; }
    j->ls = ls; j->as = as; j->buf = (BYTE *)buf; j->rlen = rlen; j->llen = llen; j->alen = alen; j->ov = ov; j->uev = ov->hEvent;
    ov->Internal = 0x103; ov->InternalHigh = 0;            /* STATUS_PENDING */
    if (!(th = kex_service_thread(0, accept_worker, j, 0, &id))) { HeapFree(GetProcessHeap(), 0, j); wsset(WSAENOBUFS); return FALSE; }
    CloseHandle(th);
    if (got) *got = 0;
    wsset(WSA_IO_PENDING);
    return FALSE;
}

typedef VOID (PASCAL *T_GAS)(PVOID, DWORD, DWORD, DWORD, struct sockaddr **, LPINT, struct sockaddr **, LPINT);
VOID KEXAPI kex_GetAcceptExSockaddrs(PVOID buf, DWORD rlen, DWORD llen, DWORD alen, struct sockaddr **la, LPINT lal, struct sockaddr **ra, LPINT ral)
{
    BYTE *l = (BYTE *)buf + rlen, *r = l + llen;
    if (buf && ((DWORD *)l)[0] == KXAX && ((DWORD *)r)[0] == KXAX) {
        if (la) *la = (struct sockaddr *)(l + 8); if (lal) *lal = (int)((DWORD *)l)[1];
        if (ra) *ra = (struct sockaddr *)(r + 8); if (ral) *ral = (int)((DWORD *)r)[1];
        return;
    }
    {   static T_GAS f; if (!f) f = (T_GAS)msf("GetAcceptExSockaddrs"); if (f) f(buf, rlen, llen, alen, la, lal, ra, ral); }
}

/* emulated AcceptEx operations: their result is in the OVERLAPPED (Offset = KXAX, OffsetHigh = error) */
BOOL kex_sock_axresult(LPWSAOVERLAPPED ov, LPDWORD n, BOOL *ok)
{
    if (!ov || ov->Offset != KXAX || !clr()) return FALSE;
    if (n) *n = (DWORD)ov->InternalHigh;
    *ok = ov->OffsetHigh == 0;
    if (!*ok) wsset((int)ov->OffsetHigh);
    return TRUE;
}

static void evs_nb(SOCKET real, LONG nb);   /* select() after WSAEventSelect, below */
static void evs_forget(SOCKET real);
static void cw_closed(SOCKET real);                 /* time limit of a blocking connect, below */
static void cw_soerror(SOCKET real, char *v);
/* ---------------------------------------------------------------- the socket calls .NET makes */
#define FWD(name, T) static T f; if (!f) f = (T)wsf(name); if (!f) { wsset(WSANOTINITIALISED); return SOCKET_ERROR; }
typedef SOCKET (WSAAPI *T_ACC2)(SOCKET, struct sockaddr *, int *);
SOCKET KEXAPI kex_accept(SOCKET s, struct sockaddr *a, int *l) { static T_ACC2 f; if (!f) f = (T_ACC2)wsf("accept"); if (!f) { wsset(WSANOTINITIALISED); return INVALID_SOCKET; } return f(kex_sock_real(s), a, l); }
static void own_note(SOCKET real, int kind);             /* who has this TCP port (GetExtendedTcpTable), below */
typedef int (WSAAPI *T_BIND)(SOCKET, const struct sockaddr *, int);
int KEXAPI kex_bind(SOCKET s, const struct sockaddr *a, int l) { FWD("bind", T_BIND) { SOCKET real = kex_sock_real(s); int r = f(real, a, l); if (!r) own_note(real, 0); return r; } }
typedef int (WSAAPI *T_LIS)(SOCKET, int);
int KEXAPI kex_listen(SOCKET s, int n) { FWD("listen", T_LIS) { SOCKET real = kex_sock_real(s); int r = f(real, n); if (!r) own_note(real, 1); return r; } }
typedef int (WSAAPI *T_CLS)(SOCKET);
int KEXAPI kex_closesocket(SOCKET s)
{
    FWD("closesocket", T_CLS)
    {   SOCKET real = map_take(s); int r;
        own_note(real ? real : s, 2);
        evs_forget(s); if (real) evs_forget(real);
        cw_closed(real ? real : s);
        if (clr()) kex_iocp_close((HANDLE)s);
        if (!real) return f(s);
        r = f(real); f(s);                               /* the accepted connection, then the program's placeholder */
        return r;
    }
}
typedef int (WSAAPI *T_PEER)(SOCKET, struct sockaddr *, int *);
int KEXAPI kex_getpeername(SOCKET s, struct sockaddr *a, int *l) { FWD("getpeername", T_PEER) return f(kex_sock_real(s), a, l); }
int KEXAPI kex_getsockname(SOCKET s, struct sockaddr *a, int *l) { int KEXAPI kex_ws2_getsockname(SOCKET, struct sockaddr *, int *); return kex_ws2_getsockname(kex_sock_real(s), a, l); }
typedef int (WSAAPI *T_GSO)(SOCKET, int, int, char *, int *);
int KEXAPI kex_getsockopt(SOCKET s, int lv, int nm, char *v, int *l) 
{
    FWD("getsockopt", T_GSO)
    {   SOCKET real = kex_sock_real(s); int r = f(real, lv, nm, v, l);
        if (!r && lv == SOL_SOCKET && nm == SO_ERROR && v && l && *l >= (int)sizeof(int)) cw_soerror(real, v);
        return r; }
}
typedef int (WSAAPI *T_SSO)(SOCKET, int, int, const char *, int);
int KEXAPI kex_setsockopt(SOCKET s, int lv, int nm, const char *v, int l)
{
    FWD("setsockopt", T_SSO)
    /* NT's "this socket came from AcceptEx/ConnectEx" notes; Windows 98 does not know them (WSAENOPROTOOPT), and a
     * kexnt-accepted socket already is the connected one */
    if (lv == SOL_SOCKET && (nm == 0x700B || nm == 0x7010) && clr()) return 0;
    return f(kex_sock_real(s), lv, nm, v, l);
}
typedef int (WSAAPI *T_IOC)(SOCKET, long, u_long *);
int KEXAPI kex_ioctlsocket(SOCKET s, long c, u_long *a)
{
    FWD("ioctlsocket", T_IOC)
    {   SOCKET real = kex_sock_real(s); int r = f(real, c, a);
        if (!r && c == (long)FIONBIO && a) evs_nb(real, *a != 0);   /* select() after WSAEventSelect: peek only if non-blocking */
        return r; }
}
typedef int (WSAAPI *T_RCV)(SOCKET, char *, int, int);
int KEXAPI kex_recv(SOCKET s, char *b, int n, int fl) { FWD("recv", T_RCV) return f(kex_sock_real(s), b, n, fl); }
typedef int (WSAAPI *T_SND)(SOCKET, const char *, int, int);
int KEXAPI kex_send(SOCKET s, const char *b, int n, int fl) { FWD("send", T_SND) return f(kex_sock_real(s), b, n, fl); }
typedef int (WSAAPI *T_RF)(SOCKET, char *, int, int, struct sockaddr *, int *);
int KEXAPI kex_recvfrom(SOCKET s, char *b, int n, int fl, struct sockaddr *a, int *l) { FWD("recvfrom", T_RF) return f(kex_sock_real(s), b, n, fl, a, l); }
typedef int (WSAAPI *T_ST)(SOCKET, const char *, int, int, const struct sockaddr *, int);
int KEXAPI kex_sendto(SOCKET s, const char *b, int n, int fl, const struct sockaddr *a, int l) { FWD("sendto", T_ST) return f(kex_sock_real(s), b, n, fl, a, l); }
typedef int (WSAAPI *T_SHUT)(SOCKET, int);
int KEXAPI kex_shutdown(SOCKET s, int h) { FWD("shutdown", T_SHUT) return f(kex_sock_real(s), h); }
static int cw_begin(SOCKET real, const struct sockaddr *a, int l);
static int cw_end(int slot, int r);
typedef int (WSAAPI *T_WCON)(SOCKET, const struct sockaddr *, int, LPWSABUF, LPWSABUF, LPQOS, LPQOS);
int KEXAPI kex_WSAConnect(SOCKET s, const struct sockaddr *a, int l, LPWSABUF ci, LPWSABUF co, LPQOS q, LPQOS gq) { FWD("WSAConnect", T_WCON) { SOCKET real = kex_sock_real(s); int k = cw_begin(real, a, l), r = cw_end(k, f(real, a, l, ci, co, q, gq)); own_note(real, 0); return r; } }
typedef int (WSAAPI *T_DUPA)(SOCKET, DWORD, LPWSAPROTOCOL_INFOA);
int KEXAPI kex_WSADuplicateSocketA(SOCKET s, DWORD pid, LPWSAPROTOCOL_INFOA pi) { FWD("WSADuplicateSocketA", T_DUPA) return f(kex_sock_real(s), pid, pi); }
typedef int (WSAAPI *T_DUPW)(SOCKET, DWORD, LPWSAPROTOCOL_INFOW);
int KEXAPI kex_WSADuplicateSocketW(SOCKET s, DWORD pid, LPWSAPROTOCOL_INFOW pi) { FWD("WSADuplicateSocketW", T_DUPW) return f(kex_sock_real(s), pid, pi); }
typedef int (WSAAPI *T_WIOC)(SOCKET, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
BOOL KEXAPI kex_TransmitFile(SOCKET s, HANDLE fh, DWORD n, DWORD per, LPOVERLAPPED ov, LPTRANSMIT_FILE_BUFFERS tb, DWORD fl);
/* build 144: .NET 4 (System.dll DynamicWinsockMethods) gets AcceptEx & co. with WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER)
 * instead of importing them from MSWSOCK. Windows 98 answers WSAEINVAL for every one of them (probe wsaext.c), so WCF 4's
 * listener faulted (SocketException 10022 in SocketConnectionListener.EndAccept). In a .NET process the functions this
 * file already provides are handed out; the others (TransmitPackets, WSARecvMsg) stay WSAEINVAL, as before.
 * ConnectEx is handed to any program that asks for it, DisconnectEx after that. */
BOOL PASCAL kex_ConnectEx(SOCKET s, const struct sockaddr *a, int l, PVOID sb, DWORD sl, LPDWORD sent, LPOVERLAPPED ov);
BOOL PASCAL kex_DisconnectEx(SOCKET s, LPOVERLAPPED ov, DWORD fl, DWORD rsv);
int KEXAPI kex_WSAIoctl(SOCKET s, DWORD c, LPVOID in, DWORD inl, LPVOID out, DWORD outl, LPDWORD ret, LPWSAOVERLAPPED ov, LPWSAOVERLAPPED_COMPLETION_ROUTINE cr)
{
    FWD("WSAIoctl", T_WIOC)
    if (c == SIO_GET_EXTENSION_FUNCTION_POINTER && in && (clr() || !memcmp(in, &(const GUID)WSAID_CONNECTEX, sizeof(GUID))) && inl >= sizeof(GUID) && out && outl >= sizeof(void *)) {
        static const GUID ga = WSAID_ACCEPTEX, gs = WSAID_GETACCEPTEXSOCKADDRS, gt = WSAID_TRANSMITFILE,
                          gc = WSAID_CONNECTEX, gd = WSAID_DISCONNECTEX;
        void *p = NULL;
        if (!memcmp(in, &ga, sizeof(GUID))) p = (void *)kex_AcceptEx;
        else if (!memcmp(in, &gs, sizeof(GUID))) p = (void *)kex_GetAcceptExSockaddrs;
        else if (!memcmp(in, &gt, sizeof(GUID))) p = (void *)kex_TransmitFile;
        else if (!memcmp(in, &gc, sizeof(GUID))) { InterlockedExchange((LONG *)&g_ntsock, 1); p = (void *)kex_ConnectEx; }
        else if (g_ntsock && !memcmp(in, &gd, sizeof(GUID))) p = (void *)kex_DisconnectEx;
        if (p) {
            *(void **)out = p;
            if (ret) *ret = sizeof(void *);
            kex_trace("sock WSAIoctl extension pointer (first GUID dword)", *(DWORD *)in, 0, 0, 0);
            wsset(0);
            return 0;
        }
    }
    {   int r = f(kex_sock_real(s), c, in, inl, out, outl, ret, ov, cr), e = r ? wserr() : 0;
        if (r && e != WSA_IO_PENDING && e != WSAEWOULDBLOCK) {   /* what a program asks for that Windows 98 lacks */
            static LONG n;
            if (InterlockedIncrement(&n) <= 40) kex_trace("sock WSAIoctl refused (code, error, first input dword, caller)", c, (DWORD)e,
                in && inl >= 4 ? *(DWORD *)in : 0, (DWORD)(ULONG_PTR)__builtin_return_address(0));
            wsset(e);
        }
        return r;
    }
}
typedef BOOL (PASCAL *T_TF)(SOCKET, HANDLE, DWORD, DWORD, LPOVERLAPPED, LPTRANSMIT_FILE_BUFFERS, DWORD);
BOOL KEXAPI kex_TransmitFile(SOCKET s, HANDLE fh, DWORD n, DWORD per, LPOVERLAPPED ov, LPTRANSMIT_FILE_BUFFERS tb, DWORD fl)
{ static T_TF f; if (!f) f = (T_TF)msf("TransmitFile"); if (!f) { wsset(WSAEOPNOTSUPP); return FALSE; } return f(kex_sock_real(s), fh, n, per, ov, tb, fl); }

/* select: the sets hold the program's SOCKET values; Windows gets the real ones and the answer is mapped back */
static void fs_in(fd_set *d, const fd_set *s) { u_int i; d->fd_count = s->fd_count; for (i = 0; i < s->fd_count && i < FD_SETSIZE; i++) d->fd_array[i] = kex_sock_real(s->fd_array[i]); }
static void fs_out(fd_set *d, const fd_set *s) { u_int i; d->fd_count = s->fd_count; for (i = 0; i < s->fd_count && i < FD_SETSIZE; i++) d->fd_array[i] = user_of(s->fd_array[i]); }
/* ---------------------------------------------------------------- select() after WSAEventSelect (build 186)
 * Windows 98 shares one readiness record between WSAEventSelect and select(): once WSAEnumNetworkEvents has reported
 * FD_WRITE/FD_CONNECT (or FD_READ), select() never again reports that socket writable (readable), although the
 * connection is up (data is waiting, the peer has closed). probes/evsel.c: connect -> curl's round (WSAEventSelect
 * FD_WRITE|FD_CONNECT|FD_CLOSE, wait, WSAEnumNetworkEvents, WSAEventSelect(s, ev, 0)) -> select() 0 for 6 s while
 * select() alone reports it writable at once; after FD_READ, select() 0 with FIONREAD 301; after the peer closed,
 * select() 0 with recv(MSG_PEEK) 0. NT's select() reports the socket's real state. libcurl does exactly that round
 * and then asks select() whether the connect finished, so Mojang's Minecraft.exe (libcurl 7.71.1) connected and then
 * waited forever without sending its ClientHello. The events themselves keep working (fresh data after a drain is
 * signaled: probes/evsel.c mode 7, 12 MB in 1.2 s, no timeouts).
 * So for a socket that has been through WSAEventSelect, select()/WSAPoll also look at its state directly: readable =
 * data waiting (FIONREAD) or the peer closed/reset it (recv MSG_PEEK, only while the socket is non-blocking, which
 * WSAEventSelect makes it); writable = connected (getpeername) or a datagram socket; exception = the connect failed
 * (SO_ERROR). Other sockets and Windows 98 programs (gate) see Windows 98's select() unchanged. */
#define NEVS 256
static struct { SOCKET s; LONG nb; } g_evs[NEVS];
static volatile LONG g_nevs, g_evslk;
static int evs_find(SOCKET s) { int i; for (i = 0; i < NEVS; i++) if (g_evs[i].s == s) return i; return -1; }
void kex_evsel_note(SOCKET real, long mask)
{
    int i;
    if (!mask || real == INVALID_SOCKET) return;
    kex_spin_acquire(&g_evslk);
    if ((i = evs_find(real)) < 0 && (i = evs_find(0)) >= 0) { g_evs[i].s = real; InterlockedIncrement((LONG *)&g_nevs); }
    if (i >= 0) g_evs[i].nb = 1;                        /* WSAEventSelect makes the socket non-blocking */
    InterlockedExchange((LONG *)&g_evslk, 0);
}
static void evs_nb(SOCKET real, LONG nb)
{
    int i;
    if (!g_nevs) return;
    kex_spin_acquire(&g_evslk);
    if ((i = evs_find(real)) >= 0) g_evs[i].nb = nb;
    InterlockedExchange((LONG *)&g_evslk, 0);
}
static void evs_forget(SOCKET real)
{
    int i;
    if (!g_nevs) return;
    kex_spin_acquire(&g_evslk);
    if ((i = evs_find(real)) >= 0) { g_evs[i].s = 0; g_evs[i].nb = 0; InterlockedDecrement((LONG *)&g_nevs); }
    InterlockedExchange((LONG *)&g_evslk, 0);
}
static int evs_state(SOCKET s, LONG *nb)
{
    int i, r = 0;
    if (!g_nevs) return 0;
    kex_spin_acquire(&g_evslk);
    if ((i = evs_find(s)) >= 0) { r = 1; *nb = g_evs[i].nb; }
    InterlockedExchange((LONG *)&g_evslk, 0);
    return r;
}
static int fs_has(const fd_set *f, SOCKET s) { u_int i; if (f) for (i = 0; i < f->fd_count; i++) if (f->fd_array[i] == s) return 1; return 0; }
static void fs_add(fd_set *f, SOCKET s) { if (f && !fs_has(f, s) && f->fd_count < FD_SETSIZE) f->fd_array[f->fd_count++] = s; }
typedef int (WSAAPI *T_IOC2)(SOCKET, long, u_long *);
typedef int (WSAAPI *T_RCV2)(SOCKET, char *, int, int);
typedef int (WSAAPI *T_GSO2)(SOCKET, int, int, char *, int *);
typedef int (WSAAPI *T_PEER2)(SOCKET, struct sockaddr *, int *);
/* what NT's select() would say about a socket that went through WSAEventSelect: 1 readable, 2 writable, 4 exception */
static int evs_ready(SOCKET s, int want)
{
    static T_IOC2 ioc; static T_RCV2 rcv; static T_GSO2 gso; static T_PEER2 peer;
    LONG nb = 0; int r = 0, e = wserr();
    struct sockaddr_in pa; int pl = sizeof(pa), connected;
    if (!evs_state(s, &nb)) return 0;
    if (!ioc) { ioc = (T_IOC2)wsf("ioctlsocket"); rcv = (T_RCV2)wsf("recv"); gso = (T_GSO2)wsf("getsockopt"); peer = (T_PEER2)wsf("getpeername"); }
    if (!ioc || !rcv || !gso || !peer) return 0;
    connected = peer(s, (struct sockaddr *)&pa, &pl) == 0;
    if (want & 1) {
        u_long av = 0;
        if (ioc(s, FIONREAD, &av) == 0 && av > 0) r |= 1;
        else if (connected && nb) {
            char c; int k = rcv(s, &c, 1, MSG_PEEK);
            if (k == 0 || (k < 0 && wserr() != WSAEWOULDBLOCK && wserr() != WSAENOTCONN)) r |= 1;   /* closed / reset */
        }
    }
    if (want & 2) {
        int t = 0, tl = sizeof(t);
        if (connected) r |= 2;
        else if (gso(s, SOL_SOCKET, SO_TYPE, (char *)&t, &tl) == 0 && t == SOCK_DGRAM) r |= 2;
    }
    if ((want & 4) && !connected) {
        int so = 0, sl = sizeof(so);
        if (gso(s, SOL_SOCKET, SO_ERROR, (char *)&so, &sl) == 0 && so) r |= 4;
    }
    wsset(e);
    return r;
}
static int any_evs(const fd_set *a, const fd_set *b, const fd_set *c)
{
    u_int i; LONG nb;
    const fd_set *f[3]; int k;
    if (!g_nevs) return 0;
    f[0] = a; f[1] = b; f[2] = c;
    for (k = 0; k < 3; k++) if (f[k]) for (i = 0; i < f[k]->fd_count; i++) if (evs_state(f[k]->fd_array[i], &nb)) return 1;
    return 0;
}
/* select() on Windows' own SOCKET values, with the WSAEventSelect correction above (also used by WSAPoll, ws_ext.c) */
int kex_select_real(fd_set *rd, fd_set *wr, fd_set *ex, const struct timeval *tv)
{
    static T_SEL f; fd_set *o; DWORD t0 = GetTickCount(), lim = INFINITE; int first = 1;
    if (!f) f = (T_SEL)wsf("select");
    if (!f) { wsset(WSANOTINITIALISED); return SOCKET_ERROR; }
    if (!any_evs(rd, wr, ex)) return f(0, rd, wr, ex, tv);
    if (tv) lim = (DWORD)tv->tv_sec * 1000 + (DWORD)tv->tv_usec / 1000;
    if (!(o = (fd_set *)HeapAlloc(GetProcessHeap(), 0, 3 * sizeof(fd_set)))) return f(0, rd, wr, ex, tv);
    if (rd) o[0] = *rd;
    if (wr) o[1] = *wr;
    if (ex) o[2] = *ex;
    for (;;) {
        DWORD el = GetTickCount() - t0, slice = first ? 0 : (lim == INFINITE || lim - el > 20 ? 20 : lim - el);
        struct timeval st; int r, n = 0; u_int i;
        st.tv_sec = 0; st.tv_usec = slice * 1000;
        if (rd) *rd = o[0];
        if (wr) *wr = o[1];
        if (ex) *ex = o[2];
        r = f(0, rd, wr, ex, &st);
        if (r < 0) { HeapFree(GetProcessHeap(), 0, o); return r; }
        for (i = 0; rd && i < o[0].fd_count; i++) if (evs_ready(o[0].fd_array[i], 1)) fs_add(rd, o[0].fd_array[i]);
        for (i = 0; wr && i < o[1].fd_count; i++) if (evs_ready(o[1].fd_array[i], 2)) fs_add(wr, o[1].fd_array[i]);
        for (i = 0; ex && i < o[2].fd_count; i++) if (evs_ready(o[2].fd_array[i], 4)) fs_add(ex, o[2].fd_array[i]);
        n = (rd ? (int)rd->fd_count : 0) + (wr ? (int)wr->fd_count : 0) + (ex ? (int)ex->fd_count : 0);
        first = 0;
        if (n > 0 || (lim != INFINITE && GetTickCount() - t0 >= lim)) { HeapFree(GetProcessHeap(), 0, o); return n; }
    }
}
int KEXAPI kex_select(int nfds, fd_set *rd, fd_set *wr, fd_set *ex, const struct timeval *tv)
{
    fd_set r2, w2, e2; int r;
    if (!g_nmap) return kex_select_real(rd, wr, ex, tv);
    if (rd) fs_in(&r2, rd);
    if (wr) fs_in(&w2, wr);
    if (ex) fs_in(&e2, ex);
    r = kex_select_real(rd ? &r2 : NULL, wr ? &w2 : NULL, ex ? &e2 : NULL, tv);
    if (r >= 0) { if (rd) fs_out(rd, &r2); if (wr) fs_out(wr, &w2); if (ex) fs_out(ex, &e2); }
    (void)nfds;
    return r;
}

/* ---------------------------------------------------------------- how long a blocking connect() tries (build 217)
 * To an address that does not answer, Windows 98 sends four SYNs (0, 3, 9, 21 s) and gives up after 45 s (probe
 * conntime.c). Windows XP is documented to send three (TcpMaxConnectRetransmissions 2), which makes 21 s; that was not
 * measured. WININET's synchronous requests connect with a blocking socket and no limit of their own
 * (INTERNET_OPTION_CONNECT_TIMEOUT of 5 s: still 45 s), and SharePoint Workspace 2010 makes them with a lock held that
 * its window needs when it closes. WSOCK32 and WININET take connect from WS2_32 with GetProcAddress, so they arrive here.
 * The call itself stays Windows' own, on the program's socket as it is. A thread of ours (only there while connects run)
 * looks after 21 s whether it still waits, and then removes that one connection attempt from Windows' TCP table
 * (SetTcpEntry, MIB_TCP_STATE_DELETE_TCB). connect() returns at once (WSAECONNABORTED, given to the program as the
 * WSAETIMEDOUT it would have got) and the socket can be connected again, as after Windows' own time-out: probe tcbdel.c.
 * (Waiting with select() on a socket switched to non-blocking, the first try, did neither: the attempt went on inside
 * Windows, so the next connect gave WSAEINVAL, and the switch back could hit another socket that had got the number.)
 * A non-blocking connect returns at once and is not affected. Without IPHLPAPI, or with more than NCW connects at a time,
 * Windows' 45 s stay. MaxConnectRetries in the registry (Windows 98's own setting) is the user's choice and switches this off. */
#define CONNECT_MS 21000
#define NCW 64
static struct { int used, cut, done; SOCKET s; ULONG ip; USHORT port; DWORD t0; } g_cw[NCW];
static volatile LONG g_cwlk, g_ncw;
/* The thread ends together with the last connect, and that connect waits for it: otherwise a program whose main thread leaves with
 * ExitThread stays until our thread is done and gets the exit code of our thread instead of its own. Both under g_cwlk: */
static HANDLE g_cwev;                                    /* wakes the running thread, NULL = none runs; the thread closes it */
static HANDLE g_cwh;                                     /* the thread, also after it ended by itself */
static SOCKET g_cwto[NCW]; static LONG g_ncwto;          /* sockets whose connect was cut and not tried again: SO_ERROR, below */
static int own_retries(void)
{
    static LONG v = -1; HKEY k;
    if (v < 0) {
        LONG x = 0;
        if (!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "System\\CurrentControlSet\\Services\\VxD\\MSTCP", 0, KEY_READ, &k)) {
            x = RegQueryValueExA(k, "MaxConnectRetries", NULL, NULL, NULL, NULL) == ERROR_SUCCESS;
            RegCloseKey(k);
        }
        v = x;
    }
    return v;
}
typedef DWORD (WINAPI *T_GTT)(PMIB_TCPTABLE, PDWORD, BOOL);
typedef DWORD (WINAPI *T_STE)(PMIB_TCPROW);
/* under g_cwlk, so that the socket cannot be closed (and its number given to another) meanwhile: kex_closesocket waits */
static void cw_cut(int i, T_GTT gtt, T_STE ste)
{
    typedef int (WSAAPI *T_GSN)(SOCKET, struct sockaddr *, int *);
    static T_GSN gsn; struct sockaddr_in me; int l = sizeof(me); DWORD n = 0, k; PMIB_TCPTABLE t;
    g_cw[i].done = 1;
    if (!gsn) gsn = (T_GSN)wsf("getsockname");
    memset(&me, 0, sizeof(me));
    if (!gsn || gsn(g_cw[i].s, (struct sockaddr *)&me, &l) || !me.sin_port) return;
    gtt(NULL, &n, FALSE); n += 16 * sizeof(MIB_TCPROW);
    if (!(t = (PMIB_TCPTABLE)HeapAlloc(GetProcessHeap(), 0, n))) return;
    if (gtt(t, &n, FALSE) == NO_ERROR)
        for (k = 0; k < t->dwNumEntries; k++) {
            MIB_TCPROW w = t->table[k];
            if (w.dwState != MIB_TCP_STATE_SYN_SENT || w.dwRemoteAddr != g_cw[i].ip || (USHORT)w.dwRemotePort != g_cw[i].port
                || (USHORT)w.dwLocalPort != me.sin_port || (me.sin_addr.s_addr && me.sin_addr.s_addr != w.dwLocalAddr)) continue;
            w.dwState = MIB_TCP_STATE_DELETE_TCB;
            g_cw[i].cut = 1;                             /* before: connect() returns inside SetTcpEntry */
            if (ste(&w) != NO_ERROR) g_cw[i].cut = 0;
            break;
        }
    HeapFree(GetProcessHeap(), 0, t);
}
static DWORD WINAPI cw_thread(LPVOID arg)
{
    T_GTT gtt = NULL; T_STE ste = NULL; int loaded = 0; HANDLE ev = (HANDLE)arg;
    for (;;) {
        DWORD left = CONNECT_MS, now; int i, any = 0, load = 0;
        kex_spin_acquire(&g_cwlk);
        if (g_cwev != ev) { InterlockedExchange((LONG *)&g_cwlk, 0); CloseHandle(ev); return 0; }   /* the last connect is over */
        now = GetTickCount();
        for (i = 0; i < NCW; i++) {
            DWORD el = now - g_cw[i].t0;
            if (!g_cw[i].used || g_cw[i].done) continue;
            if (el < CONNECT_MS) { any = 1; if (CONNECT_MS - el < left) left = CONNECT_MS - el; }
            else if (!loaded) any = load = 1;            /* IPHLPAPI only when needed, and not under the lock */
            else if (gtt && ste) cw_cut(i, gtt, ste);
            else g_cw[i].done = 1;
        }
        if (!any) g_cwev = NULL;
        InterlockedExchange((LONG *)&g_cwlk, 0);
        if (!any) { CloseHandle(ev); return 0; }
        if (load) { gtt = (T_GTT)kex_sysproc("IPHLPAPI.DLL", "GetTcpTable"); ste = (T_STE)kex_sysproc("IPHLPAPI.DLL", "SetTcpEntry"); loaded = 1; }
        else WaitForSingleObject(ev, left);
    }
}
/* The threads of the program take the lock with a limit: the owner can be a thread that ExitProcess ended */
static void cw_to(SOCKET real, int add)                  /* under g_cwlk */
{
    int i, f = -1;
    for (i = 0; i < NCW; i++) { if (g_cwto[i] == real) { if (!add) { g_cwto[i] = 0; g_ncwto--; } return; } if (!g_cwto[i]) f = i; }
    if (add && f >= 0) { g_cwto[f] = real; g_ncwto++; }
}
static int is_dgram(SOCKET real)
{
    static T_GSO f; int t = 0, l = sizeof(t);
    if (!f) f = (T_GSO)wsf("getsockopt");
    return f && !f(real, SOL_SOCKET, SO_TYPE, (char *)&t, &l) && t == SOCK_DGRAM;
}
static int cw_begin(SOCKET real, const struct sockaddr *a, int l)      /* -1 = no limit for this one */
{
    const struct sockaddr_in *in = (const struct sockaddr_in *)a; int i; HANDLE th, ev = NULL; DWORD id;
    if (g_ncwto && kex_spin_try(&g_cwlk, 2000)) { cw_to(real, 0); InterlockedExchange((LONG *)&g_cwlk, 0); }
    if (!a || l < (int)sizeof(*in) || IsBadReadPtr(a, sizeof(*in)) || in->sin_family != AF_INET || *(const BYTE *)&in->sin_addr == 127 || own_retries() || is_dgram(real)) return -1;
    if (!kex_spin_try(&g_cwlk, 2000)) return -1;
    for (i = 0; i < NCW && g_cw[i].used; i++) ;
    if (i < NCW && !g_cwev) {
        if ((ev = CreateEventA(NULL, FALSE, FALSE, NULL))) { g_cwev = ev; if (g_cwh) { CloseHandle(g_cwh); g_cwh = NULL; } }
        else i = NCW;
    }
    if (i < NCW) {
        g_cw[i].used = 1; g_cw[i].cut = g_cw[i].done = 0; g_cw[i].s = real; g_cw[i].ip = in->sin_addr.s_addr; g_cw[i].port = in->sin_port;
        g_cw[i].t0 = GetTickCount(); InterlockedIncrement((LONG *)&g_ncw);
    }
    InterlockedExchange((LONG *)&g_cwlk, 0);
    if (i == NCW) return -1;
    if (ev) {
        th = kex_service_thread(0, cw_thread, ev, 0, &id);           /* must not keep the program alive nor give it its exit code */
        if (!kex_spin_try(&g_cwlk, 2000)) { if (th) CloseHandle(th); return i; }
        /* unlocked meanwhile: another thread can have closed this socket and a third ended the last connect (g_cwev taken away,
         * a new thread started); then these belong to that one */
        if (th) { if (g_cwev == ev && !g_cwh) g_cwh = th; else CloseHandle(th); }
        else { if (g_cwev == ev) g_cwev = NULL; CloseHandle(ev); }   /* the next connect tries again */
        InterlockedExchange((LONG *)&g_cwlk, 0);
    }
    return i;
}
static int cw_end(int i, int r)
{
    int e, cut, k; HANDLE th = NULL;
    if (i < 0) return r;
    e = r ? wserr() : 0;
    if (!kex_spin_try(&g_cwlk, 2000)) { if (r) wsset(e); return r; }
    cut = r && g_cw[i].cut && e != WSAENOTSOCK && e != WSAEINTR;
    g_cw[i].used = 0; InterlockedDecrement((LONG *)&g_ncw);
    if (cut) cw_to(g_cw[i].s, 1);
    for (k = 0; k < NCW && !(g_cw[k].used && !g_cw[k].done); k++) ;
    if (k == NCW) {                                      /* nothing left to watch */
        if (g_cwev) { SetEvent(g_cwev); g_cwev = NULL; }
        th = g_cwh; g_cwh = NULL;
    }
    InterlockedExchange((LONG *)&g_cwlk, 0);
    if (th) { WaitForSingleObject(th, 200); CloseHandle(th); }   /* with a limit: inside a DllMain it cannot end */
    if (cut) {
        kex_trace("sock blocking connect: no answer for 21 s (error Windows gave)", (DWORD)e, 0, 0, 0);
        e = WSAETIMEDOUT;
    }
    if (r) wsset(e);
    return r;
}
static void cw_closed(SOCKET real)                       /* its number may belong to another socket from now on */
{
    int i;
    if ((!g_ncw && !g_ncwto) || !kex_spin_try(&g_cwlk, 2000)) return;
    for (i = 0; i < NCW; i++) if (g_cw[i].used && g_cw[i].s == real) g_cw[i].done = 1;
    cw_to(real, 0);
    InterlockedExchange((LONG *)&g_cwlk, 0);
}
/* SO_ERROR after such a connect: Windows notes how the attempt was ended (WSAECONNABORTED), its own time-out leaves WSAETIMEDOUT */
static void cw_soerror(SOCKET real, char *v)
{
    int i;
    if (!g_ncwto || *(int *)v != WSAECONNABORTED || !kex_spin_try(&g_cwlk, 2000)) return;
    for (i = 0; i < NCW; i++) if (g_cwto[i] == real) *(int *)v = WSAETIMEDOUT;
    InterlockedExchange((LONG *)&g_cwlk, 0);
}
typedef int (WSAAPI *T_CON)(SOCKET, const struct sockaddr *, int);
int KEXAPI kex_connect(SOCKET s, const struct sockaddr *a, int l)
{
    FWD("connect", T_CON)
    {   SOCKET real = kex_sock_real(s); int k = cw_begin(real, a, l), r = cw_end(k, f(real, a, l)); own_note(real, 0); return r; }
}

/* ---------------------------------------------------------------- ConnectEx, DisconnectEx (Steam)
 * Steam's own network code connects with ConnectEx and takes every result from a completion port. It asks for both
 * functions at its start; Windows 98 refuses them (WSAEINVAL), and Steam ended with "PlatformSocketsInit failed ...
 * (10022)" before it had a window. The connection is made by a worker thread with connect() on the program's own socket. */
typedef struct { SOCKET s; struct sockaddr_in to; BYTE *sb; DWORD sl; LPOVERLAPPED ov; HANDLE uev, port; ULONG_PTR key; } CXJOB;
static void cx_finish(HANDLE port, ULONG_PTR key, LPOVERLAPPED ov, HANDLE uev, DWORD bytes, DWORD err)
{
    ov->Offset = KXAX; ov->OffsetHigh = err;             /* kex_WSAGetOverlappedResult answers from these */
    ov->InternalHigh = bytes; ov->Internal = err ? 0xC0000001UL : 0;
    if (port && !((ULONG_PTR)uev & 1)) kex_iocp_post_ref(port, key, ov, bytes, nt_err(err));   /* ov is the program's again */
    uev = (HANDLE)((ULONG_PTR)uev & ~(ULONG_PTR)1);
    if (uev) SetEvent(uev);
}
static DWORD WINAPI connect_worker(LPVOID arg)
{
    CXJOB *j = (CXJOB *)arg; static T_SEL sel; static T_GSO gso; static T_SND snd;
    int err = 0; DWORD bytes = 0;
    if (!sel) sel = (T_SEL)wsf("select");
    if (!gso) gso = (T_GSO)wsf("getsockopt");
    if (!snd) snd = (T_SND)wsf("send");
    if (kex_connect(j->s, (struct sockaddr *)&j->to, sizeof(j->to))) {
        err = wserr();
        if (err == WSAEWOULDBLOCK) {                     /* the program made the socket non-blocking */
            for (;;) {
                fd_set wr, ex; struct timeval tv; int r, so = 0, n = sizeof(so);
                wr.fd_count = ex.fd_count = 1; wr.fd_array[0] = ex.fd_array[0] = kex_sock_real(j->s); tv.tv_sec = 1; tv.tv_usec = 0;
                r = sel(0, NULL, &wr, &ex, &tv);
                if (!r) continue;
                if (r < 0) { err = wserr(); break; }
                if (wr.fd_count) { err = 0; break; }
                err = gso(kex_sock_real(j->s), SOL_SOCKET, SO_ERROR, (char *)&so, &n) ? wserr() : so ? so : WSAECONNREFUSED;
                break;
            }
        }
    }
    while (!err && bytes < j->sl) {
        int k = snd(kex_sock_real(j->s), (char *)j->sb + bytes, (int)(j->sl - bytes), 0);
        if (k > 0) { bytes += (DWORD)k; continue; }
        err = wserr();
        if (err == WSAEWOULDBLOCK) {
            fd_set wr; struct timeval tv; wr.fd_count = 1; wr.fd_array[0] = kex_sock_real(j->s); tv.tv_sec = 1; tv.tv_usec = 0;
            err = sel(0, NULL, &wr, NULL, &tv) < 0 ? wserr() : 0;
        }
    }
    kex_trace("sock ConnectEx done (socket, address, error, bytes)", (DWORD)j->s, j->to.sin_addr.s_addr, (DWORD)err, bytes);
    cx_finish(j->port, j->key, j->ov, j->uev, bytes, (DWORD)err);
    HeapFree(GetProcessHeap(), 0, j);
    return 0;
}
BOOL PASCAL kex_ConnectEx(SOCKET s, const struct sockaddr *a, int l, PVOID sb, DWORD sl, LPDWORD sent, LPOVERLAPPED ov)
{
    CXJOB *j; HANDLE th; DWORD id; struct sockaddr_in me; int n = sizeof(me); static T_GN gsn;
    if (!gsn) gsn = (T_GN)wsf("getsockname");
    if (!ov) { wsset(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!a || l < (int)sizeof(struct sockaddr_in) || a->sa_family != AF_INET) { wsset(a && l >= 2 ? WSAEAFNOSUPPORT : WSAEFAULT); return FALSE; }
    if (gsn(kex_sock_real(s), (struct sockaddr *)&me, &n)) return FALSE;   /* NT too: WSAEINVAL for a socket that is not bound */
    if (!(j = (CXJOB *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*j)))) { wsset(WSAENOBUFS); return FALSE; }
    j->s = s; memcpy(&j->to, a, sizeof(j->to)); j->sb = (BYTE *)sb; j->sl = sb ? sl : 0; j->ov = ov; j->uev = ov->hEvent;
    kex_iocp_ref((HANDLE)s, &j->port, &j->key);
    ov->Internal = 0x103; ov->InternalHigh = 0;          /* STATUS_PENDING */
    if (ov->Offset == KXAX) ov->Offset = 0;
    {   HANDLE e = (HANDLE)((ULONG_PTR)ov->hEvent & ~(ULONG_PTR)1); if (e) ResetEvent(e); }
    if (!(th = kex_service_thread(0, connect_worker, j, 0, &id))) { HeapFree(GetProcessHeap(), 0, j); wsset(WSAENOBUFS); return FALSE; }
    CloseHandle(th);
    if (sent) *sent = 0;
    wsset(WSA_IO_PENDING);
    return FALSE;
}
/* Ends the connection. A Windows 98 socket cannot be connected again afterwards, so TF_REUSE_SOCKET is refused. */
BOOL PASCAL kex_DisconnectEx(SOCKET s, LPOVERLAPPED ov, DWORD fl, DWORD rsv)
{
    HANDLE port = NULL; ULONG_PTR key = 0;
    kex_trace("sock DisconnectEx (socket, overlapped, flags)", (DWORD)s, (DWORD)(ULONG_PTR)ov, fl, 0);
    if (rsv) { wsset(WSAEINVAL); return FALSE; }
    if (fl & TF_REUSE_SOCKET) { wsset(WSAEOPNOTSUPP); return FALSE; }
    if (kex_shutdown(s, SD_SEND)) return FALSE;
    if (!ov) return TRUE;
    kex_iocp_ref((HANDLE)s, &port, &key);
    cx_finish(port, key, ov, ov->hEvent, 0, 0);
    wsset(WSA_IO_PENDING);
    return FALSE;
}

/* ---------------------------------------------------------------- GetExtendedTcpTable: connections with their owner
 * Windows 98's TCP table has no process ids. Steam asks for the owner of each connection to its local port and takes only those
 * of its own web helper ("WebUITransport: Connection rejected"), so an honest answer is needed: every program that runs with kexnt
 * notes its process id for the local TCP ports it uses, in memory all of them share; the connections are Windows 98's own.
 * A port kexnt knows nothing of (a Windows 98 program's, or its owner has ended) has owner 0. */
#define OWN_LISTEN 0x80000000UL
DWORD KEXAPI kex_GetCurrentProcessId(void);
static DWORD *own_map(void)
{
    static DWORD *m; static volatile LONG st;
    if (st == 2) return m;
    if (InterlockedCompareExchange((LONG *)&st, 1, 0) == 0) {
        HANDLE h = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 65536 * 4, "KexNG.TcpOwner");
        if (h) m = (DWORD *)MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 0);      /* kept for the life of the process */
        InterlockedExchange((LONG *)&st, 2);
    } else while (st != 2) Sleep(1);
    return m;
}
/* kind 0: bound or connecting, 1: listening, 2: about to be closed. The last error stays. */
static void own_note(SOCKET real, int kind)
{
    static T_GN gsn; static T_GSO gso; struct sockaddr_in a; int n = sizeof(a), t = 0, tl = sizeof(t), e = wserr(); DWORD *m, me, v; WORD p;
    if (!gsn) { gso = (T_GSO)wsf("getsockopt"); gsn = (T_GN)wsf("getsockname"); }
    if (gsn && gso && !gso(real, SOL_SOCKET, SO_TYPE, (char *)&t, &tl) && t == SOCK_STREAM &&
        !gsn(real, (struct sockaddr *)&a, &n) && a.sin_family == AF_INET && (p = ntohs_(a.sin_port)) != 0 && (m = own_map()) != NULL) {
        me = kex_GetCurrentProcessId() & ~OWN_LISTEN; v = m[p];
        if (kind == 1) m[p] = me | OWN_LISTEN;
        else if (kind == 0) { if ((v & ~OWN_LISTEN) != me) m[p] = me; }
        else if ((v & ~OWN_LISTEN) == me) {                  /* an accepted connection has its listener's port: that stays */
            int ac = 0; tl = sizeof(ac);
            if (!(v & OWN_LISTEN) || (!gso(real, SOL_SOCKET, SO_ACCEPTCONN, (char *)&ac, &tl) && ac)) m[p] = 0;
        }
    }
    wsset(e);
}
static DWORD own_of(WORD port)
{
    DWORD *m = own_map(), v = m ? m[port] & ~OWN_LISTEN : 0, x; HANDLE h;
    HANDLE KEXAPI kex_OpenProcess(DWORD, BOOL, DWORD);
    if (!v || v == (kex_GetCurrentProcessId() & ~OWN_LISTEN)) return v;
    if (!(h = kex_OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, v))) return 0;
    if (!GetExitCodeProcess(h, &x) || x != STILL_ACTIVE) v = 0;
    CloseHandle(h);
    return v;
}
DWORD KEXAPI kex_GetExtendedTcpTable(PVOID out, PDWORD size, BOOL order, ULONG af, int cls, ULONG res)
{
    typedef DWORD (WINAPI *T)(PMIB_TCPTABLE, PDWORD, BOOL); static T f; PMIB_TCPTABLE t = NULL; DWORD n = 0, i, k = 0, need, r, *w; int own = cls >= 3, want = cls % 3, tries;
    (void)res;
    if (!size) return ERROR_INVALID_PARAMETER;
    if (af != AF_INET || cls < 0 || cls > 5) return ERROR_NOT_SUPPORTED;      /* no IPv6 here; no module information */
    if (!f) f = (T)(void *)kex_sysproc("IPHLPAPI.DLL", "GetTcpTable");
    if (!f) return ERROR_NOT_SUPPORTED;
    for (tries = 0; ; tries++) {
        r = f(t, &n, order);
        if (r != ERROR_INSUFFICIENT_BUFFER || tries == 5) break;
        if (t) HeapFree(GetProcessHeap(), 0, t);
        n += 40 * sizeof(MIB_TCPROW);
        if (!(t = (PMIB_TCPTABLE)HeapAlloc(GetProcessHeap(), 0, n))) return ERROR_NOT_ENOUGH_MEMORY;
    }
    if (r == ERROR_NO_DATA) { if (t) { t->dwNumEntries = 0; r = NO_ERROR; } }
    if (r != NO_ERROR || !t) { if (t) HeapFree(GetProcessHeap(), 0, t); if (r) return r; }
#define ROW_IN(x) (want == 2 || ((x).dwState == MIB_TCP_STATE_LISTEN) == (want == 0))
    for (i = 0; t && i < t->dwNumEntries; i++) if (ROW_IN(t->table[i])) k++;
    need = 4 + k * (own ? 24 : 20);
    if (!out || *size < need) { *size = need; if (t) HeapFree(GetProcessHeap(), 0, t); return ERROR_INSUFFICIENT_BUFFER; }
    w = (DWORD *)out; *w++ = k; *size = need;
    for (i = 0; t && i < t->dwNumEntries; i++) {
        if (!ROW_IN(t->table[i])) continue;
        memcpy(w, &t->table[i], 20); w += 5;
        if (own) *w++ = own_of(ntohs_((WORD)t->table[i].dwLocalPort));
    }
    if (t) HeapFree(GetProcessHeap(), 0, t);
    return NO_ERROR;
}
