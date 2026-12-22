/* dnsapi.dll for Windows 98 SE: DnsQuery (build NEXT: SRV questions; build 128..: every question answered "no records").
 * Windows 98's Winsock resolves names to addresses only. Outlook 2010 finds the Autodiscover server of a mail domain through the SRV record
 * _autodiscover._tcp.<domain>. A SRV question is sent (RFC 1035 / 2782, UDP port 53) to the DNS servers IPHLPAPI knows. Everything else
 * still gets DNS_INFO_NO_RECORDS: browsers ask for address records here only to learn their lifetime.
 * The answer list is one LocalAlloc block: records and strings; DnsFree / DnsRecordListFree of the first record frees all. */
#include <windows.h>
#include <winsock.h>
#include <string.h>

#define T_SRV 33
#define E_TIMEOUT   1460            /* ERROR_TIMEOUT */
#define E_NAME      9003            /* DNS_ERROR_RCODE_NAME_ERROR */
#define E_SERVFAIL  9002
#define E_NONE      9501            /* DNS_INFO_NO_RECORDS */
#define E_BADPACKET 9502

typedef struct KREC { struct KREC *next; void *name; WORD type, len; DWORD flags, ttl, res; void *target; WORD prio, weight, port, pad; } KREC;

static struct {
    HMODULE ws;
    int (WINAPI *startup)(WORD, LPWSADATA); SOCKET (WINAPI *sock)(int, int, int); int (WINAPI *close)(SOCKET);
    int (WINAPI *sendto)(SOCKET, const char *, int, int, const struct sockaddr *, int);
    int (WINAPI *recvfrom)(SOCKET, char *, int, int, struct sockaddr *, int *);
    int (WINAPI *sel)(int, fd_set *, fd_set *, fd_set *, const struct timeval *); unsigned long (WINAPI *addr)(const char *);
} W;
static BOOL ws_init(void)
{
    WSADATA wd; HMODULE h;
    if (W.ws) return TRUE;
    if (!(h = LoadLibraryA("WSOCK32.DLL"))) return FALSE;
#define G(f, n) if (!(*(FARPROC *)(void *)&W.f = GetProcAddress(h, n))) return FALSE
    G(startup, "WSAStartup"); G(sock, "socket"); G(close, "closesocket"); G(sendto, "sendto"); G(recvfrom, "recvfrom"); G(sel, "select"); G(addr, "inet_addr");
#undef G
    if (W.startup(MAKEWORD(1, 1), &wd)) return FALSE;
    W.ws = h;                       /* one start-up for the life of the process: the caller has its own sockets */
    return TRUE;
}

typedef struct KIP { struct KIP *next; char ip[16], mask[16]; DWORD ctx; } KIP;
typedef struct { char host[132], dom[132]; KIP *cur; KIP list; UINT node; char scope[260]; UINT r, p, d; } KFIXED;   /* FIXED_INFO */
static int servers(DWORD *out, int max)
{
    typedef DWORD (WINAPI *T_GNP)(void *, DWORD *); static T_GNP f; DWORD n = 0; KFIXED *b; KIP *k; int c = 0;
    if (!f) { HMODULE h = LoadLibraryA("IPHLPAPI.DLL"); f = h ? (T_GNP)(void *)GetProcAddress(h, "GetNetworkParams") : NULL; }
    if (!f || (f(NULL, &n) != ERROR_BUFFER_OVERFLOW && !n) || !(b = (KFIXED *)LocalAlloc(LPTR, n + sizeof(KFIXED)))) return 0;
    n += sizeof(KFIXED);
    if (!f(b, &n)) for (k = &b->list; k && c < max; k = k->next) { DWORD a = W.addr(k->ip); if (a && a != 0xFFFFFFFF) out[c++] = a; }
    LocalFree(b);
    return c;
}

/* name at off -> dotted text; returns the offset after it, 0 = bad packet */
static int get_name(const BYTE *p, int n, int off, char *out)
{
    int end = 0, o = 0, hops = 0;
    for (;;) {
        int l;
        if (off >= n) return 0;
        l = p[off];
        if ((l & 0xC0) == 0xC0) { if (off + 1 >= n || ++hops > 32) return 0; if (!end) end = off + 2; off = (l & 0x3F) << 8 | p[off + 1]; continue; }
        if (l & 0xC0) return 0;
        off++;
        if (!l) break;
        if (off + l > n || o + l + 2 > 256) return 0;
        if (o) out[o++] = '.';
        memcpy(out + o, p + off, (size_t)l); o += l; off += l;
    }
    out[o] = 0;
    return end ? end : off;
}

static int ask(const char *name, BYTE *ans, int cb, int *got)
{
    BYTE q[300]; int i = 12, l, s, t, ns; DWORD srv[4]; const char *p = name; WORD id = (WORD)(GetTickCount() ^ (GetCurrentThreadId() >> 4));
    int res = E_TIMEOUT;
    if (!ws_init() || !(ns = servers(srv, 4))) return E_TIMEOUT;
    memset(q, 0, 12); q[0] = (BYTE)(id >> 8); q[1] = (BYTE)id; q[2] = 1; q[5] = 1;            /* recursion desired, one question */
    while (*p) {
        for (l = 0; p[l] && p[l] != '.'; l++) ;
        if (!l || l > 63 || i + l + 6 > (int)sizeof(q)) return 123;                              /* ERROR_INVALID_NAME */
        q[i++] = (BYTE)l; memcpy(q + i, p, (size_t)l); i += l; p += l; if (*p) p++;
    }
    q[i++] = 0; q[i++] = 0; q[i++] = T_SRV; q[i++] = 0; q[i++] = 1;
    for (t = 0; t < 2; t++) for (s = 0; s < ns; s++) {
        struct sockaddr_in a, from; int fl = sizeof(from), n; struct timeval tv; fd_set r; SOCKET k = W.sock(AF_INET, SOCK_DGRAM, 0);
        if (k == INVALID_SOCKET) return E_TIMEOUT;
        memset(&a, 0, sizeof(a)); a.sin_family = AF_INET; a.sin_port = 0x3500; a.sin_addr.s_addr = srv[s];     /* port 53 */
        if (W.sendto(k, (char *)q, i, 0, (struct sockaddr *)&a, sizeof(a)) == i)
            for (;;) {
                r.fd_count = 1; r.fd_array[0] = k; tv.tv_sec = 2 + t; tv.tv_usec = 0;
                if (W.sel(0, &r, NULL, NULL, &tv) != 1) break;
                n = W.recvfrom(k, (char *)ans, cb, 0, (struct sockaddr *)&from, &fl);
                if (n < i || ans[0] != q[0] || ans[1] != q[1] || !(ans[2] & 0x80) || from.sin_addr.s_addr != srv[s] || memcmp(ans + 12, q + 12, (size_t)(i - 12))) { if (n < 0) break; continue; }
                W.close(k); *got = n;
                if ((ans[3] & 15) == 3) return E_NAME;
                if (ans[3] & 15) { res = E_SERVFAIL; k = INVALID_SOCKET; break; }
                return 0;
            }
        if (k != INVALID_SOCKET) W.close(k);
    }
    return res;
}

static void put(void *dst, const char *s, int wide) { if (wide) { WCHAR *d = (WCHAR *)dst; do *d++ = (BYTE)*s; while (*s++); } else lstrcpyA((char *)dst, s); }

static LONG query(const char *name, WORD type, void **list, int wide)
{
    BYTE a[1500]; char nm[260]; int n = 0, off, i, an, r, cnt = 0, w = wide ? 2 : 1; KREC *first = NULL, *rec; BYTE *txt = NULL; int pass; DWORD bytes = 0;
    if (list) *list = NULL;
    if (type != T_SRV || !list) return E_NONE;
    if ((r = ask(name, a, sizeof(a), &n))) return r;
    an = a[6] << 8 | a[7];
    for (pass = 0; pass < 2; pass++) {
        if (!(off = get_name(a, n, 12, nm))) return E_BADPACKET;
        off += 4; cnt = 0;
        for (i = 0; i < an; i++) {
            char tgt[260]; int t, len, d; DWORD ttl;
            if (!(off = get_name(a, n, off, nm)) || off + 10 > n) break;
            t = a[off] << 8 | a[off + 1]; ttl = (DWORD)a[off + 4] << 24 | (DWORD)a[off + 5] << 16 | (DWORD)a[off + 6] << 8 | a[off + 7];
            len = a[off + 8] << 8 | a[off + 9]; d = off + 10; off = d + len;
            if (off > n) break;
            if (t != T_SRV || len < 7 || !get_name(a, n, d + 6, tgt)) continue;
            if (!pass) bytes += sizeof(KREC) + (DWORD)((lstrlenA(nm) + 1 + lstrlenA(tgt) + 1) * w) + 4;
            else {
                rec = first + cnt; if (cnt) rec[-1].next = rec;
                rec->name = txt; put(txt, nm, wide); txt += (lstrlenA(nm) + 1) * w;
                rec->target = txt; put(txt, tgt, wide); txt += (lstrlenA(tgt) + 1) * w;
                rec->type = T_SRV; rec->len = 12; rec->flags = 1 | (wide ? 8 : 0x18); rec->ttl = ttl;      /* section "answer"; character set 1 Unicode, 3 ANSI */
                rec->prio = (WORD)(a[d] << 8 | a[d + 1]); rec->weight = (WORD)(a[d + 2] << 8 | a[d + 3]); rec->port = (WORD)(a[d + 4] << 8 | a[d + 5]);
            }
            cnt++;
        }
        if (!cnt) return E_NONE;
        if (!pass) { if (!(first = (KREC *)LocalAlloc(LPTR, bytes))) return ERROR_NOT_ENOUGH_MEMORY; txt = (BYTE *)(first + cnt); }
    }
    *list = first;
    return 0;
}

LONG WINAPI DnsQuery_W(LPCWSTR name, WORD type, DWORD opt, void *extra, void **list, void **reserved);
LONG WINAPI DnsQuery_A(LPCSTR name, WORD type, DWORD opt, void *extra, void **list, void **reserved);
LONG WINAPI DnsQuery_UTF8(LPCSTR name, WORD type, DWORD opt, void *extra, void **list, void **reserved);
VOID WINAPI DnsFree(void *p, int type);
VOID WINAPI DnsRecordListFree(void *p, int type);
LONG WINAPI DnsQuery_W(LPCWSTR name, WORD type, DWORD opt, void *extra, void **list, void **reserved)
{
    char a[260]; int i = 0;
    if (!name) return ERROR_INVALID_PARAMETER;
    if (type != T_SRV) { if (list) *list = NULL; return E_NONE; }
    for (; name[i] && i < 255; i++) { if (name[i] > 0x7E) { if (list) *list = NULL; return E_NAME; } a[i] = (char)name[i]; }   /* ASCII names only */
    a[i] = 0; if (i && a[i - 1] == '.') a[i - 1] = 0;
    return query(a, type, list, 1);
}
LONG WINAPI DnsQuery_A(LPCSTR name, WORD type, DWORD opt, void *extra, void **list, void **reserved)
{
    char a[260]; int n;
    if (!name) return ERROR_INVALID_PARAMETER;
    lstrcpynA(a, name, 256); n = lstrlenA(a); if (n && a[n - 1] == '.') a[n - 1] = 0;
    return query(a, type, list, 0);
}
LONG WINAPI DnsQuery_UTF8(LPCSTR name, WORD type, DWORD opt, void *extra, void **list, void **reserved) { return DnsQuery_A(name, type, opt, extra, list, reserved); }
VOID WINAPI DnsFree(void *p, int type) { if (p) LocalFree(p); }
VOID WINAPI DnsRecordListFree(void *p, int type) { if (p) LocalFree(p); }
