/* WINHTTP.DLL for Windows 98 SE (KernelEx-NG, build 186) - written from Microsoft's public WinHTTP documentation;
 * no Microsoft code. Replaces the earlier stub that failed every call.
 *
 * Layered like Windows 7-11: HTTP/1.1 over Winsock, TLS through the SChannel interface of KEXSCHAN.DLL (TLS 1.2/1.3,
 * schannel/kexschan.c) - its InitSecurityInterfaceW table, the way Windows' WinHTTP uses SChannel.
 *
 * What it does: sessions / connections / requests (WinHttpOpen, Connect, OpenRequest, AddRequestHeaders, SendRequest,
 * WriteData, ReceiveResponse, QueryHeaders, QueryDataAvailable, ReadData, CloseHandle); synchronous and asynchronous
 * mode (WINHTTP_FLAG_ASYNC: each request has a worker thread, results arrive through WinHttpSetStatusCallback);
 * keep-alive connections shared per session; chunked and Content-Length bodies; automatic redirects (policy and limit
 * options); cookies per session; Basic authentication (WinHttpQueryAuthSchemes / WinHttpSetCredentials); proxies -
 * WINHTTP_ACCESS_TYPE_DEFAULT_PROXY / AUTOMATIC_PROXY use Internet Explorer's manual proxy settings (Windows 98 has no
 * WinHTTP proxy store), named proxies and WINHTTP_OPTION_PROXY, HTTPS through CONNECT tunnels; certificate errors
 * reported as WINHTTP_CALLBACK_STATUS_SECURE_FAILURE / ERROR_WINHTTP_SECURE_FAILURE and the SECURITY_FLAG_IGNORE_*
 * options; WinHttpCrackUrl / CreateUrl / TimeFromSystemTime / TimeToSystemTime; IE proxy configuration query.
 * Not done: NTLM/Negotiate/Digest authentication, proxy auto-configuration scripts (WPAD/PAC: reported as not found,
 * as Windows does on a network without one), HTTP/2, WebSockets, response decompression, client certificates. */
#define WIN32_LEAN_AND_MEAN
#define SECURITY_WIN32
#define _NO_KSECDD_IMPORT_
#include <winsock2.h>
#include <windows.h>
#include <wincrypt.h>
#include <sspi.h>
#include <schannel.h>
#define _WINHTTP_INTERNAL_     /* we are WinHTTP: no dllimport */
#include <winhttp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <wchar.h>
#include "../schannel/kexschan.h"

#ifndef WINHTTP_OPTION_SECURE_PROTOCOLS
#define WINHTTP_OPTION_SECURE_PROTOCOLS 84
#endif
#ifndef WINHTTP_OPTION_DECOMPRESSION
#define WINHTTP_OPTION_DECOMPRESSION 118
#endif
#ifndef WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL
#define WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL 133
#endif
#ifndef WINHTTP_OPTION_HTTP_PROTOCOL_USED
#define WINHTTP_OPTION_HTTP_PROTOCOL_USED 134
#endif
#define K_ACCESS_AUTOMATIC 4          /* WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY (Windows 8.1) */

/* ================================================================================================ utilities */
static CRITICAL_SECTION g_cs;
static int g_wsa;

static void *zalloc(size_t n) { void *p = malloc(n ? n : 1); if (p) memset(p, 0, n ? n : 1); return p; }
static char *sdup(const char *s) { char *d; size_t n; if (!s) return NULL; n = strlen(s) + 1; if ((d = (char *)malloc(n))) memcpy(d, s, n); return d; }
static char *sndup(const char *s, size_t n) { char *d = (char *)malloc(n + 1); if (d) { memcpy(d, s, n); d[n] = 0; } return d; }

/* UTF-16 -> UTF-8 (URLs) and Latin-1 (header text, as WinHTTP does with its default code page for headers) */
static char *w2u8(const WCHAR *w, int n)
{
    int i, o = 0; char *a;
    if (!w) return NULL;
    if (n < 0) n = (int)wcslen(w);
    if (!(a = (char *)malloc(n * 3 + 1))) return NULL;
    for (i = 0; i < n; i++) {
        unsigned c = w[i];
        if (c >= 0xD800 && c < 0xDC00 && i + 1 < n && w[i + 1] >= 0xDC00 && w[i + 1] < 0xE000) {
            unsigned cp = 0x10000 + ((c - 0xD800) << 10) + (w[i + 1] - 0xDC00); i++;
            a = (char *)realloc(a, n * 3 + 8); if (!a) return NULL;
            a[o++] = (char)(0xF0 | (cp >> 18)); a[o++] = (char)(0x80 | ((cp >> 12) & 63));
            a[o++] = (char)(0x80 | ((cp >> 6) & 63)); a[o++] = (char)(0x80 | (cp & 63));
        } else if (c < 0x80) a[o++] = (char)c;
        else if (c < 0x800) { a[o++] = (char)(0xC0 | (c >> 6)); a[o++] = (char)(0x80 | (c & 63)); }
        else { a[o++] = (char)(0xE0 | (c >> 12)); a[o++] = (char)(0x80 | ((c >> 6) & 63)); a[o++] = (char)(0x80 | (c & 63)); }
    }
    a[o] = 0;
    return a;
}
static char *w2l1(const WCHAR *w, int n)
{
    int i; char *a;
    if (!w) return NULL;
    if (n < 0) n = (int)wcslen(w);
    if (!(a = (char *)malloc(n + 1))) return NULL;
    for (i = 0; i < n; i++) a[i] = w[i] < 256 ? (char)w[i] : '?';
    a[n] = 0;
    return a;
}
static WCHAR *a2w(const char *a, int n)        /* Latin-1 / ASCII -> UTF-16 */
{
    int i; WCHAR *w;
    if (!a) return NULL;
    if (n < 0) n = (int)strlen(a);
    if (!(w = (WCHAR *)malloc((n + 1) * sizeof(WCHAR)))) return NULL;
    for (i = 0; i < n; i++) w[i] = (unsigned char)a[i];
    w[n] = 0;
    return w;
}
static WCHAR *u82w(const char *a)              /* UTF-8 -> UTF-16 (URLs we report) */
{
    size_t n = strlen(a), i = 0; int o = 0; WCHAR *w = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
    if (!w) return NULL;
    while (i < n) {
        unsigned char c = (unsigned char)a[i];
        if (c < 0x80) { w[o++] = c; i++; }
        else if ((c & 0xE0) == 0xC0 && i + 1 < n) { w[o++] = (WCHAR)(((c & 31) << 6) | (a[i + 1] & 63)); i += 2; }
        else if ((c & 0xF0) == 0xE0 && i + 2 < n) { w[o++] = (WCHAR)(((c & 15) << 12) | ((a[i + 1] & 63) << 6) | (a[i + 2] & 63)); i += 3; }
        else { w[o++] = '?'; i++; }
    }
    w[o] = 0;
    return w;
}
static int ieq(const char *a, const char *b) { return !lstrcmpiA(a, b); }
static int inieq(const char *a, const char *b, size_t n) { size_t i; for (i = 0; i < n; i++) { char x = a[i], y = b[i]; if (x >= 'A' && x <= 'Z') x += 32; if (y >= 'A' && y <= 'Z') y += 32; if (x != y) return 0; if (!x) return 1; } return 1; }

/* growing byte buffer */
typedef struct { char *p; size_t n, cap; } sbuf;
static int sb_add(sbuf *b, const char *s, size_t n)
{
    if (b->n + n + 1 > b->cap) {
        size_t c = b->cap ? b->cap * 2 : 1024; char *q;
        while (c < b->n + n + 1) c *= 2;
        if (!(q = (char *)realloc(b->p, c))) return 0;
        b->p = q; b->cap = c;
    }
    memcpy(b->p + b->n, s, n); b->n += n; b->p[b->n] = 0;
    return 1;
}
static int sb_str(sbuf *b, const char *s) { return sb_add(b, s, strlen(s)); }

/* ================================================================================================ logging */
static int g_log = -1;
static void hlog(const char *fmt, ...)
{
    char buf[1024], path[MAX_PATH], mod[MAX_PATH], *m; int n; va_list ap; HANDLE f; DWORD w; SYSTEMTIME st;
    if (g_log < 0) {
        HKEY k; DWORD v = 0, sz = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
            if (RegQueryValueExA(k, "WinHttpLog", NULL, NULL, (BYTE *)&v, &sz) != ERROR_SUCCESS) v = 0;
            RegCloseKey(k);
        }
        g_log = (int)v;
    }
    if (g_log <= 0) return;
    GetLocalTime(&st);
    GetModuleFileNameA(NULL, mod, sizeof(mod)); m = strrchr(mod, '\\'); m = m ? m + 1 : mod;
    n = _snprintf(buf, sizeof(buf) - 3, "%02d:%02d:%02d.%03d %s %lx: ", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, m,
                  (unsigned long)GetCurrentThreadId());
    va_start(ap, fmt);
    {   int k = _vsnprintf(buf + n, sizeof(buf) - 3 - n, fmt, ap); n = k < 0 ? (int)sizeof(buf) - 3 : n + k; }
    va_end(ap);
    buf[n++] = '\r'; buf[n++] = '\n';
    GetWindowsDirectoryA(path, MAX_PATH - 16); lstrcatA(path, "\\KEXHTTP.LOG");
    f = CreateFileA(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    SetFilePointer(f, 0, NULL, FILE_END); WriteFile(f, buf, n, &w, NULL); CloseHandle(f);
}

/* ================================================================================================ TLS (KEXSCHAN) */
typedef BOOL (WINAPI *T_VR)(PCtxtHandle, DWORD *);
static PSecurityFunctionTableW g_sec;
static T_VR g_verify;
static int sec_init(void)
{
    static LONG tried;
    if (g_sec) return 1;
    if (!InterlockedExchange(&tried, 1)) {
        char path[MAX_PATH]; HMODULE m;
        UINT n = GetSystemDirectoryA(path, MAX_PATH - 16);      /* SYSTEM's copy, never one beside the program */
        if (!n || n >= MAX_PATH - 16) lstrcpyA(path, "KEXSCHAN.DLL"); else lstrcatA(path, "\\KEXSCHAN.DLL");
        m = LoadLibraryA(path);
        INIT_SECURITY_INTERFACE_W f = m ? (INIT_SECURITY_INTERFACE_W)(void *)GetProcAddress(m, "InitSecurityInterfaceW") : NULL;
        g_verify = m ? (T_VR)(void *)GetProcAddress(m, "KexSchanVerifyResult") : NULL;
        g_sec = f ? f() : NULL;
        hlog("KEXSCHAN.DLL %p, SSPI table %p", (void *)m, (void *)g_sec);
    }
    return g_sec != NULL;
}

/* ================================================================================================ objects */
#define H_MAGIC 0x50544858u   /* 'XHTP' */
enum { T_SESSION = WINHTTP_HANDLE_TYPE_SESSION, T_CONNECT = WINHTTP_HANDLE_TYPE_CONNECT, T_REQUEST = WINHTTP_HANDLE_TYPE_REQUEST };

typedef struct conn {
    struct conn *next;
    SOCKET s;
    int secure, tunnel;
    char key[300];              /* host:port:secure:proxy - pool key */
    CredHandle cred; CtxtHandle ctx; int have_cred, have_ctx;
    SecPkgContext_StreamSizes ss;
    unsigned char *raw; size_t rawn, rawcap;     /* received, not yet decrypted (TLS) */
    unsigned char *pl; size_t plp, pln, plcap;    /* plaintext not yet consumed */
    DWORD idle_since;
    DWORD sec_flags, key_bits;
    struct sockaddr_in local, remote;
    int eof;
} conn;

typedef struct cookie { struct cookie *next; char *domain, *path, *name, *value; int secure, hostonly; } cookie;

typedef struct task task;

typedef struct obj {
    DWORD magic;
    int type;
    LONG refs;
    struct obj *parent;
    int closing;
    DWORD_PTR context;
    WINHTTP_STATUS_CALLBACK cb;
    DWORD cbflags;
    DWORD to_resolve, to_connect, to_send, to_recv;
    DWORD sec_protocols;
    DWORD redirect_policy, max_redirects;
    DWORD disable;              /* WINHTTP_DISABLE_* */
    DWORD enable;               /* WINHTTP_ENABLE_* */
    /* session */
    int async;
    char *agent;
    DWORD access;               /* resolved: NO_PROXY or NAMED_PROXY */
    char *proxy, *bypass;
    conn *pool;
    cookie *cookies;
    /* connect */
    char *host; INTERNET_PORT port;
    /* request */
    char *verb, *path, *referrer, *accept;
    char *version;
    DWORD flags;                /* WINHTTP_FLAG_SECURE ... */
    sbuf rqh;                   /* request headers "Name: value\r\n"... */
    DWORD sec_ignore;           /* SECURITY_FLAG_IGNORE_* */
    char *user, *pass, *puser, *ppass;
    /* effective target (after redirects) */
    char *t_host; INTERNET_PORT t_port; int t_secure; char *t_path; char *t_verb;
    conn *c;
    /* request body */
    void *opt; DWORD optlen; DWORD total; DWORD written;
    int sent;                   /* request line + headers sent */
    /* response */
    int have_resp;
    DWORD status; char *status_text, *resp_version;
    sbuf rawh;                  /* raw header block as received, CRLF lines, status line first */
    int body_mode;              /* 0 none, 1 length, 2 chunked, 3 until close */
    ULONGLONG body_left;        /* length mode / chunk data left */
    int chunk_state;            /* 0 size line, 1 data, 2 CRLF after data, 3 trailers, 4 done */
    int body_done, keepalive;
    DWORD last_sec_failure;
    char *url;                  /* current URL (WINHTTP_OPTION_URL) */
    /* async */
    HANDLE worker, wake; task *q, *qtail; int busy;
    volatile LONG cancel;
} obj;

struct task { task *next; int kind; void *buf; DWORD len; void *opt; DWORD optlen; DWORD total; DWORD_PTR ctx; };
enum { K_SEND = 1, K_RECV, K_QDA, K_READ, K_WRITE };

#define MAXH 4096
static obj *g_h[MAXH];

static obj *h_add(obj *o)
{
    int i;
    EnterCriticalSection(&g_cs);
    for (i = 0; i < MAXH; i++) if (!g_h[i]) { g_h[i] = o; break; }
    LeaveCriticalSection(&g_cs);
    return i < MAXH ? o : NULL;
}
static obj *h_get(HINTERNET h, int type)
{
    int i; obj *r = NULL;
    if (!h) return NULL;
    EnterCriticalSection(&g_cs);
    for (i = 0; i < MAXH; i++)
        if (g_h[i] == (obj *)h && g_h[i]->magic == H_MAGIC && !g_h[i]->closing) {
            if (!type || g_h[i]->type == type) { r = g_h[i]; InterlockedIncrement(&r->refs); }
            break;
        }
    LeaveCriticalSection(&g_cs);
    return r;
}
static obj *h_any(HINTERNET h)      /* valid handle of any type (no closing check) */
{
    int i; obj *r = NULL;
    EnterCriticalSection(&g_cs);
    for (i = 0; i < MAXH; i++) if (h && g_h[i] == (obj *)h && g_h[i]->magic == H_MAGIC) { r = g_h[i]; break; }
    LeaveCriticalSection(&g_cs);
    return r;
}
static void conn_free(conn *c);
static void obj_release(obj *o);
static void free_resp(obj *r)
{
    free(r->status_text); r->status_text = NULL; free(r->resp_version); r->resp_version = NULL;
    free(r->rawh.p); memset(&r->rawh, 0, sizeof(r->rawh));
    r->have_resp = 0; r->status = 0; r->body_mode = 0; r->body_done = 0;
}
static void obj_free(obj *o)
{
    int i;
    EnterCriticalSection(&g_cs);
    for (i = 0; i < MAXH; i++) if (g_h[i] == o) g_h[i] = NULL;
    LeaveCriticalSection(&g_cs);
    o->magic = 0;
    if (o->type == T_SESSION) {
        conn *c = o->pool, *n; cookie *k = o->cookies, *kn;
        for (; c; c = n) { n = c->next; conn_free(c); }
        for (; k; k = kn) { kn = k->next; free(k->domain); free(k->path); free(k->name); free(k->value); free(k); }
    }
    if (o->c) conn_free(o->c);
    free(o->agent); free(o->proxy); free(o->bypass); free(o->host); free(o->verb); free(o->path); free(o->referrer);
    free(o->accept); free(o->version); free(o->rqh.p); free(o->user); free(o->pass); free(o->puser); free(o->ppass);
    free(o->t_host); free(o->t_path); free(o->t_verb); free(o->opt); free(o->url);
    free_resp(o);
    if (o->wake) CloseHandle(o->wake);
    if (o->worker) CloseHandle(o->worker);
    if (o->parent) obj_release(o->parent);
    free(o);
}
static void obj_release(obj *o) { if (o && InterlockedDecrement(&o->refs) == 0) obj_free(o); }

static void notify(obj *o, DWORD status, void *info, DWORD len)
{
    if (o->cb && (o->cbflags & status)) o->cb((HINTERNET)o, o->context, status, info, len);
}

static obj *obj_new(int type, obj *parent)
{
    obj *o = (obj *)zalloc(sizeof(obj));
    if (!o) return NULL;
    o->magic = H_MAGIC; o->type = type; o->refs = 1;
    if (parent) {
        InterlockedIncrement(&parent->refs); o->parent = parent;
        o->cb = parent->cb; o->cbflags = parent->cbflags; o->context = parent->context;
        o->to_resolve = parent->to_resolve; o->to_connect = parent->to_connect; o->to_send = parent->to_send; o->to_recv = parent->to_recv;
        o->sec_protocols = parent->sec_protocols; o->redirect_policy = parent->redirect_policy; o->max_redirects = parent->max_redirects;
        o->disable = parent->disable; o->enable = parent->enable; o->async = parent->async;
    } else {
        o->to_resolve = 0; o->to_connect = 60000; o->to_send = 30000; o->to_recv = 30000;
        o->redirect_policy = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP; o->max_redirects = 10;
    }
    if (!h_add(o)) { free(o); SetLastError(ERROR_WINHTTP_OUT_OF_HANDLES); return NULL; }
    return o;
}
static obj *session_of(obj *o) { while (o && o->type != T_SESSION) o = o->parent; return o; }

/* ================================================================================================ sockets */
static int wait_sock(obj *r, SOCKET s, int wr, DWORD timeout)
{
    DWORD t0 = GetTickCount();
    for (;;) {
        fd_set f, e; struct timeval tv; DWORD el = GetTickCount() - t0, sl; int n;
        if (r && r->cancel) { SetLastError(ERROR_WINHTTP_OPERATION_CANCELLED); return -1; }
        if (timeout && el >= timeout) { SetLastError(ERROR_WINHTTP_TIMEOUT); return -1; }
        sl = 200; if (timeout && timeout - el < sl) sl = timeout - el;
        FD_ZERO(&f); FD_ZERO(&e); FD_SET(s, &f); FD_SET(s, &e);
        tv.tv_sec = 0; tv.tv_usec = sl * 1000;
        n = select(0, wr ? NULL : &f, wr ? &f : NULL, &e, &tv);
        if (n < 0) { SetLastError(ERROR_WINHTTP_CONNECTION_ERROR); return -1; }
        if (n > 0) return FD_ISSET(s, &e) && !FD_ISSET(s, &f) ? -2 : 1;
    }
}
static int net_send(obj *r, SOCKET s, const char *b, size_t n)
{
    while (n) {
        int k;
        if (wait_sock(r, s, 1, r ? r->to_send : 30000) <= 0) return -1;
        k = send(s, b, (int)(n > 65536 ? 65536 : n), 0);
        if (k < 0) { if (WSAGetLastError() == WSAEWOULDBLOCK) continue; SetLastError(ERROR_WINHTTP_CONNECTION_ERROR); return -1; }
        b += k; n -= k;
    }
    return 0;
}
static int net_recv(obj *r, SOCKET s, char *b, size_t n)
{
    for (;;) {
        int k, w = wait_sock(r, s, 0, r ? r->to_recv : 30000);
        if (w == -1) return -1;
        k = recv(s, b, (int)n, 0);
        if (k >= 0) return k;
        if (WSAGetLastError() == WSAEWOULDBLOCK) continue;
        if (WSAGetLastError() == WSAECONNRESET || WSAGetLastError() == WSAECONNABORTED) return 0;
        SetLastError(ERROR_WINHTTP_CONNECTION_ERROR);
        return -1;
    }
}

/* ================================================================================================ connections */
static void conn_free(conn *c)
{
    if (!c) return;
    if (c->have_ctx) {
        if (!c->eof && c->s != INVALID_SOCKET) {       /* polite close_notify */
            DWORD tok = SCHANNEL_SHUTDOWN; SecBuffer b; SecBufferDesc d; SecBuffer ob; SecBufferDesc od; ULONG a;
            b.BufferType = SECBUFFER_TOKEN; b.pvBuffer = &tok; b.cbBuffer = 4; d.ulVersion = SECBUFFER_VERSION; d.cBuffers = 1; d.pBuffers = &b;
            if (g_sec->ApplyControlToken(&c->ctx, &d) == SEC_E_OK) {
                ob.BufferType = SECBUFFER_TOKEN; ob.pvBuffer = NULL; ob.cbBuffer = 0; od.ulVersion = SECBUFFER_VERSION; od.cBuffers = 1; od.pBuffers = &ob;
                if (g_sec->InitializeSecurityContextW(&c->cred, &c->ctx, NULL, ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM | ISC_REQ_CONFIDENTIALITY,
                                                      0, 0, NULL, 0, NULL, &od, &a, NULL) == SEC_E_OK && ob.cbBuffer)
                    send(c->s, (const char *)ob.pvBuffer, ob.cbBuffer, 0);
                if (ob.pvBuffer) g_sec->FreeContextBuffer(ob.pvBuffer);
            }
        }
        g_sec->DeleteSecurityContext(&c->ctx);
    }
    if (c->have_cred) g_sec->FreeCredentialsHandle(&c->cred);
    if (c->s != INVALID_SOCKET) closesocket(c->s);
    free(c->raw); free(c->pl); free(c);
}

/* plaintext bytes available without reading the network */
static size_t conn_avail(conn *c) { return c->pln - c->plp; }

static int pl_reserve(conn *c, size_t more)
{
    if (c->plp && c->plp == c->pln) c->plp = c->pln = 0;
    if (c->plp > 65536 || (c->plp && c->pln + more > c->plcap)) { memmove(c->pl, c->pl + c->plp, c->pln - c->plp); c->pln -= c->plp; c->plp = 0; }
    if (c->pln + more > c->plcap) {
        size_t cap = c->plcap ? c->plcap : 32768; unsigned char *n;
        while (cap < c->pln + more) cap *= 2;
        if (!(n = (unsigned char *)realloc(c->pl, cap))) return 0;
        c->pl = n; c->plcap = cap;
    }
    return 1;
}

/* read more plaintext into the buffer: 1 = got some, 0 = EOF, -1 = error (last error set) */
static int conn_fill(obj *r, conn *c)
{
    if (c->eof) return 0;
    if (!c->secure) {
        int k;
        if (!pl_reserve(c, 16384)) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return -1; }
        k = net_recv(r, c->s, (char *)c->pl + c->pln, 16384);
        if (k < 0) return -1;
        if (k == 0) { c->eof = 1; return 0; }
        c->pln += k; return 1;
    }
    for (;;) {
        SecBuffer b[4]; SecBufferDesc d; SECURITY_STATUS st; int i, got = 0;
        if (c->rawn) {
            b[0].BufferType = SECBUFFER_DATA; b[0].pvBuffer = c->raw; b[0].cbBuffer = (ULONG)c->rawn;
            b[1].BufferType = b[2].BufferType = b[3].BufferType = SECBUFFER_EMPTY;
            b[1].pvBuffer = b[2].pvBuffer = b[3].pvBuffer = NULL; b[1].cbBuffer = b[2].cbBuffer = b[3].cbBuffer = 0;
            d.ulVersion = SECBUFFER_VERSION; d.cBuffers = 4; d.pBuffers = b;
            st = g_sec->DecryptMessage(&c->ctx, &d, 0, NULL);
            if (st == SEC_E_OK || st == SEC_I_CONTEXT_EXPIRED) {
                SecBuffer *x = NULL;
                for (i = 0; i < 4; i++) {
                    if (b[i].BufferType == SECBUFFER_DATA && b[i].cbBuffer) {
                        if (!pl_reserve(c, b[i].cbBuffer)) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return -1; }
                        memcpy(c->pl + c->pln, b[i].pvBuffer, b[i].cbBuffer); c->pln += b[i].cbBuffer; got = 1;
                    }
                    if (b[i].BufferType == SECBUFFER_EXTRA) x = &b[i];
                }
                if (x) { memmove(c->raw, c->raw + c->rawn - x->cbBuffer, x->cbBuffer); c->rawn = x->cbBuffer; } else c->rawn = 0;
                if (st == SEC_I_CONTEXT_EXPIRED) { c->eof = 1; return got ? 1 : 0; }
                if (got) return 1;
                continue;                       /* record without data: decrypt the next one */
            }
            if (st != SEC_E_INCOMPLETE_MESSAGE) { hlog("DecryptMessage %08lx", (unsigned long)st); SetLastError(ERROR_WINHTTP_SECURE_FAILURE); return -1; }
        }
        if (c->rawn + 16384 > c->rawcap) {
            size_t cap = c->rawcap ? c->rawcap * 2 : 32768; unsigned char *n;
            while (cap < c->rawn + 16384) cap *= 2;
            if (!(n = (unsigned char *)realloc(c->raw, cap))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return -1; }
            c->raw = n; c->rawcap = cap;
        }
        {   int k = net_recv(r, c->s, (char *)c->raw + c->rawn, c->rawcap - c->rawn);
            if (k < 0) return -1;
            if (k == 0) { c->eof = 1; return 0; }
            c->rawn += k; }
    }
}

static int conn_write(obj *r, conn *c, const char *p, size_t n)
{
    if (!c->secure) return net_send(r, c->s, p, n);
    while (n) {
        size_t k = n > c->ss.cbMaximumMessage ? c->ss.cbMaximumMessage : n;
        char *m = (char *)malloc(c->ss.cbHeader + k + c->ss.cbTrailer); SecBuffer b[4]; SecBufferDesc d; SECURITY_STATUS st;
        if (!m) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return -1; }
        memcpy(m + c->ss.cbHeader, p, k);
        b[0].BufferType = SECBUFFER_STREAM_HEADER; b[0].pvBuffer = m; b[0].cbBuffer = c->ss.cbHeader;
        b[1].BufferType = SECBUFFER_DATA; b[1].pvBuffer = m + c->ss.cbHeader; b[1].cbBuffer = (ULONG)k;
        b[2].BufferType = SECBUFFER_STREAM_TRAILER; b[2].pvBuffer = m + c->ss.cbHeader + k; b[2].cbBuffer = c->ss.cbTrailer;
        b[3].BufferType = SECBUFFER_EMPTY; b[3].pvBuffer = NULL; b[3].cbBuffer = 0;
        d.ulVersion = SECBUFFER_VERSION; d.cBuffers = 4; d.pBuffers = b;
        st = g_sec->EncryptMessage(&c->ctx, 0, &d, 0);
        if (st != SEC_E_OK) { free(m); hlog("EncryptMessage %08lx", (unsigned long)st); SetLastError(ERROR_WINHTTP_SECURE_FAILURE); return -1; }
        if (net_send(r, c->s, m, b[0].cbBuffer + b[1].cbBuffer + b[2].cbBuffer)) { free(m); return -1; }
        free(m); p += k; n -= k;
    }
    return 0;
}

static DWORD sec_failure_flags(obj *r, conn *c)
{
    DWORD v = 0, f = 0;
    if (!g_verify || !g_verify(&c->ctx, &v)) {
        hlog("KexSchanVerifyResult %p failed (ctx %lx:%lx)", (void *)g_verify, (unsigned long)c->ctx.dwLower, (unsigned long)c->ctx.dwUpper);
        return WINHTTP_CALLBACK_STATUS_FLAG_SECURITY_CHANNEL_ERROR;
    }
    if ((v & KEXSCHAN_CERT_UNKNOWN_CA) && !(r->sec_ignore & SECURITY_FLAG_IGNORE_UNKNOWN_CA)) f |= WINHTTP_CALLBACK_STATUS_FLAG_INVALID_CA;
    if ((v & KEXSCHAN_CERT_DATE) && !(r->sec_ignore & SECURITY_FLAG_IGNORE_CERT_DATE_INVALID)) f |= WINHTTP_CALLBACK_STATUS_FLAG_CERT_DATE_INVALID;
    if ((v & KEXSCHAN_CERT_NAME) && !(r->sec_ignore & SECURITY_FLAG_IGNORE_CERT_CN_INVALID)) f |= WINHTTP_CALLBACK_STATUS_FLAG_CERT_CN_INVALID;
    if ((v & KEXSCHAN_CERT_USAGE) && !(r->sec_ignore & SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE)) f |= WINHTTP_CALLBACK_STATUS_FLAG_INVALID_CERT;
    if (v & KEXSCHAN_CERT_REVOKED) f |= WINHTTP_CALLBACK_STATUS_FLAG_CERT_REVOKED;
    if ((v & KEXSCHAN_CERT_OTHER) && !(r->sec_ignore & SECURITY_FLAG_IGNORE_UNKNOWN_CA)) f |= WINHTTP_CALLBACK_STATUS_FLAG_INVALID_CERT;
    if (r->enable & WINHTTP_ENABLE_SSL_REVOCATION) f |= WINHTTP_CALLBACK_STATUS_FLAG_CERT_REV_FAILED;   /* no revocation check possible */
    return f;
}

static int tls_handshake(obj *r, conn *c, const char *host)
{
    SCHANNEL_CRED sc; SECURITY_STATUS st; TimeStamp ts; ULONG attr; WCHAR wh[256]; int i;
    ULONG req = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY | ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM;
    SecBuffer ib[2], ob[1]; SecBufferDesc id, od; unsigned char *buf = NULL; size_t have = 0, cap = 0; int first = 1;
    if (!sec_init()) { SetLastError(ERROR_WINHTTP_SECURE_FAILURE); return -1; }
    memset(&sc, 0, sizeof(sc));
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.grbitEnabledProtocols = r->sec_protocols & (SP_PROT_TLS1_0_CLIENT | SP_PROT_TLS1_1_CLIENT | SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_3_CLIENT);
    sc.dwFlags = SCH_CRED_NO_DEFAULT_CREDS | SCH_CRED_MANUAL_CRED_VALIDATION;
    st = g_sec->AcquireCredentialsHandleW(NULL, (SEC_WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, &c->cred, &ts);
    if (st != SEC_E_OK) { hlog("AcquireCredentialsHandle %08lx", (unsigned long)st); SetLastError(ERROR_WINHTTP_SECURE_FAILURE); return -1; }
    c->have_cred = 1;
    for (i = 0; host[i] && i < 255; i++) wh[i] = (unsigned char)host[i];
    wh[i] = 0;
    for (;;) {
        ob[0].BufferType = SECBUFFER_TOKEN; ob[0].pvBuffer = NULL; ob[0].cbBuffer = 0;
        od.ulVersion = SECBUFFER_VERSION; od.cBuffers = 1; od.pBuffers = ob;
        if (first) {
            st = g_sec->InitializeSecurityContextW(&c->cred, NULL, wh, req, 0, 0, NULL, 0, &c->ctx, &od, &attr, &ts);
            if (st == SEC_I_CONTINUE_NEEDED || st == SEC_E_OK) c->have_ctx = 1;
            first = 0;
        } else {
            ib[0].BufferType = SECBUFFER_TOKEN; ib[0].pvBuffer = buf; ib[0].cbBuffer = (ULONG)have;
            ib[1].BufferType = SECBUFFER_EMPTY; ib[1].pvBuffer = NULL; ib[1].cbBuffer = 0;
            id.ulVersion = SECBUFFER_VERSION; id.cBuffers = 2; id.pBuffers = ib;
            st = g_sec->InitializeSecurityContextW(&c->cred, &c->ctx, wh, req, 0, 0, &id, 0, NULL, &od, &attr, &ts);
        }
        if (ob[0].cbBuffer && ob[0].pvBuffer) {
            int e = net_send(r, c->s, (const char *)ob[0].pvBuffer, ob[0].cbBuffer);
            g_sec->FreeContextBuffer(ob[0].pvBuffer);
            if (e) { free(buf); return -1; }
        }
        if (st == SEC_E_OK) {
            if (!first && ib[1].BufferType == SECBUFFER_EXTRA && ib[1].cbBuffer) {   /* application data right behind the handshake */
                c->rawcap = ib[1].cbBuffer + 32768; c->raw = (unsigned char *)malloc(c->rawcap);
                if (c->raw) { memcpy(c->raw, buf + have - ib[1].cbBuffer, ib[1].cbBuffer); c->rawn = ib[1].cbBuffer; }
            }
            break;
        }
        if (st == SEC_I_CONTINUE_NEEDED) {
            if (have && ib[1].BufferType == SECBUFFER_EXTRA) { memmove(buf, buf + have - ib[1].cbBuffer, ib[1].cbBuffer); have = ib[1].cbBuffer; }
            else if (have) have = 0;
        } else if (st != SEC_E_INCOMPLETE_MESSAGE) {
            hlog("handshake with %s: InitializeSecurityContext %08lx", host, (unsigned long)st);
            free(buf); SetLastError(ERROR_WINHTTP_SECURE_FAILURE);
            r->last_sec_failure = WINHTTP_CALLBACK_STATUS_FLAG_SECURITY_CHANNEL_ERROR;
            notify(r, WINHTTP_CALLBACK_STATUS_SECURE_FAILURE, &r->last_sec_failure, sizeof(DWORD));
            return -1;
        }
        if (have + 16384 > cap) { cap = cap ? cap * 2 : 32768; buf = (unsigned char *)realloc(buf, cap); if (!buf) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return -1; } }
        {   int k = net_recv(r, c->s, (char *)buf + have, cap - have);
            if (k <= 0) { free(buf); if (!k) SetLastError(ERROR_WINHTTP_SECURE_FAILURE); return -1; }
            have += k; }
    }
    free(buf);
    g_sec->QueryContextAttributesW(&c->ctx, SECPKG_ATTR_STREAM_SIZES, &c->ss);
    {   SecPkgContext_ConnectionInfo ci;
        if (g_sec->QueryContextAttributesW(&c->ctx, SECPKG_ATTR_CONNECTION_INFO, &ci) == SEC_E_OK) c->key_bits = ci.dwCipherStrength; }
    {   DWORD f = sec_failure_flags(r, c);
        if (f) {
            hlog("certificate of %s not accepted: flags %lx (ignore %lx)", host, f, r->sec_ignore);
            r->last_sec_failure = f;
            notify(r, WINHTTP_CALLBACK_STATUS_SECURE_FAILURE, &r->last_sec_failure, sizeof(DWORD));
            SetLastError(ERROR_WINHTTP_SECURE_FAILURE);
            return -1;
        }
    }
    c->sec_flags = SECURITY_FLAG_SECURE | (c->key_bits >= 128 ? SECURITY_FLAG_STRENGTH_STRONG : 0) | r->sec_ignore;
    return 0;
}

/* ================================================================================================ proxy */
/* Internet Explorer's settings (Windows 98 keeps them in HKCU ...\Internet Settings). Returns 1 with *proxy and *bypass
 * (malloc'ed, maybe NULL) when a manual proxy is enabled. */
static int ie_proxy(char **proxy, char **bypass)
{
    HKEY k; DWORD en = 0, sz = sizeof(en), t; char buf[2048];
    *proxy = *bypass = NULL;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", 0, KEY_READ, &k) != ERROR_SUCCESS) return 0;
    if (RegQueryValueExA(k, "ProxyEnable", NULL, &t, (BYTE *)&en, &sz) == ERROR_SUCCESS && en) {
        sz = sizeof(buf) - 1;
        if (RegQueryValueExA(k, "ProxyServer", NULL, &t, (BYTE *)buf, &sz) == ERROR_SUCCESS && t == REG_SZ && sz > 1) { buf[sz] = 0; *proxy = sdup(buf); }
        sz = sizeof(buf) - 1;
        if (RegQueryValueExA(k, "ProxyOverride", NULL, &t, (BYTE *)buf, &sz) == ERROR_SUCCESS && t == REG_SZ && sz > 1) { buf[sz] = 0; *bypass = sdup(buf); }
    }
    RegCloseKey(k);
    return *proxy != NULL;
}

static int wild(const char *p, const char *s)       /* '*' wildcard, case-insensitive */
{
    for (; *p; p++, s++) {
        if (*p == '*') { for (p++; ; s++) { if (wild(p, s)) return 1; if (!*s) return 0; } }
        if (!*s) return 0;
        { char a = *p, b = *s; if (a >= 'A' && a <= 'Z') a += 32; if (b >= 'A' && b <= 'Z') b += 32; if (a != b) return 0; }
    }
    return !*s;
}
static int bypassed(const char *bypass, const char *host)
{
    const char *p = bypass; char item[256];
    if (!bypass) return 0;
    while (*p) {
        int n = 0;
        while (*p == ';' || *p == ' ' || *p == ',' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        while (*p && *p != ';' && *p != ' ' && *p != ',' && *p != '\t' && n < 255) item[n++] = *p++;
        item[n] = 0;
        if (!n) continue;
        if (ieq(item, "<local>")) { if (!strchr(host, '.')) return 1; continue; }
        { char *c = strchr(item, ':'); if (c && !strchr(c + 1, ':')) *c = 0; }   /* "host:port" entries: host part */
        if (strstr(item, "://")) memmove(item, strstr(item, "://") + 3, strlen(strstr(item, "://") + 3) + 1);
        if (wild(item, host)) return 1;
    }
    return 0;
}
/* "host:port", "http=host:port;https=host:port", "http://host:port" -> host and port for the scheme */
static int pick_proxy(const char *list, int secure, char *host, int hn, INTERNET_PORT *port)
{
    const char *p = list; char best[300] = "", any[300] = "";
    if (!list) return 0;
    while (*p) {
        char item[300]; int n = 0; const char *eq;
        while (*p == ';' || *p == ' ') p++;
        while (*p && *p != ';' && *p != ' ' && n < 299) item[n++] = *p++;
        item[n] = 0;
        if (!n) continue;
        if ((eq = strchr(item, '='))) {
            if ((secure && inieq(item, "https=", 6)) || (!secure && inieq(item, "http=", 5))) lstrcpynA(best, eq + 1, sizeof(best));
        } else if (!any[0]) lstrcpynA(any, item, sizeof(any));
    }
    if (!best[0]) lstrcpyA(best, any);
    if (!best[0]) return 0;
    {   char *h = best, *c;
        if (strstr(h, "://")) h = strstr(h, "://") + 3;
        if ((c = strchr(h, '/'))) *c = 0;
        *port = 80;
        if ((c = strrchr(h, ':'))) { *c = 0; *port = (INTERNET_PORT)atoi(c + 1); }
        lstrcpynA(host, h, hn); }
    return host[0] != 0;
}

/* ================================================================================================ connect */
static conn *conn_open(obj *r, const char *host, INTERNET_PORT port, int secure)
{
    obj *s = session_of(r); conn *c, **pp; char key[300], phost[256]; INTERNET_PORT pport = 0; int use_proxy = 0;
    const char *proxy = r->proxy ? r->proxy : s->proxy, *bypass = r->proxy ? r->bypass : s->bypass;
    DWORD access = r->access ? r->access : s->access;
    struct hostent *he; struct sockaddr_in sa; u_long nb = 1; WCHAR *wtmp;
    if (access == WINHTTP_ACCESS_TYPE_NAMED_PROXY && proxy && !bypassed(bypass, host) && pick_proxy(proxy, secure, phost, sizeof(phost), &pport))
        use_proxy = 1;
    _snprintf(key, sizeof(key), "%s:%u:%d:%s:%u", host, port, secure, use_proxy ? phost : "", pport);
    key[sizeof(key) - 1] = 0;
    /* a kept connection to the same place */
    EnterCriticalSection(&g_cs);
    for (pp = &s->pool; *pp; pp = &(*pp)->next)
        if (!strcmp((*pp)->key, key)) {
            fd_set f; struct timeval tv = {0, 0}; int dead;
            c = *pp; *pp = c->next; c->next = NULL;
            FD_ZERO(&f); FD_SET(c->s, &f);
            dead = GetTickCount() - c->idle_since > 60000 || (select(0, &f, NULL, NULL, &tv) > 0 && !conn_avail(c) && !c->rawn);
            LeaveCriticalSection(&g_cs);
            if (!dead) { hlog("reusing connection to %s", key); return c; }
            conn_free(c);
            EnterCriticalSection(&g_cs);
            pp = &s->pool;
            if (!*pp) break;
        }
    LeaveCriticalSection(&g_cs);
    if (!(c = (conn *)zalloc(sizeof(conn)))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    c->s = INVALID_SOCKET; c->secure = secure; lstrcpynA(c->key, key, sizeof(c->key));
    {   const char *rh = use_proxy ? phost : host;
        wtmp = a2w(rh, -1); notify(r, WINHTTP_CALLBACK_STATUS_RESOLVING_NAME, wtmp, wtmp ? (int)wcslen(wtmp) + 1 : 0); free(wtmp);
        memset(&sa, 0, sizeof(sa)); sa.sin_family = AF_INET; sa.sin_port = htons(use_proxy ? pport : port);
        if ((sa.sin_addr.s_addr = inet_addr(rh)) == INADDR_NONE) {
            if (!(he = gethostbyname(rh))) { hlog("resolve %s failed %d", rh, WSAGetLastError()); free(c); SetLastError(ERROR_WINHTTP_NAME_NOT_RESOLVED); return NULL; }
            memcpy(&sa.sin_addr, he->h_addr_list[0], 4);
        }
        wtmp = a2w(inet_ntoa(sa.sin_addr), -1);
        notify(r, WINHTTP_CALLBACK_STATUS_NAME_RESOLVED, wtmp, wtmp ? (int)wcslen(wtmp) + 1 : 0);
        notify(r, WINHTTP_CALLBACK_STATUS_CONNECTING_TO_SERVER, wtmp, wtmp ? (int)wcslen(wtmp) + 1 : 0); }
    c->s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (c->s == INVALID_SOCKET) { free(wtmp); free(c); SetLastError(ERROR_WINHTTP_CANNOT_CONNECT); return NULL; }
    ioctlsocket(c->s, FIONBIO, &nb);
    if (connect(c->s, (struct sockaddr *)&sa, sizeof(sa)) && WSAGetLastError() != WSAEWOULDBLOCK) {
        hlog("connect %s failed %d", key, WSAGetLastError()); free(wtmp); conn_free(c); SetLastError(ERROR_WINHTTP_CANNOT_CONNECT); return NULL;
    }
    {   int w = wait_sock(r, c->s, 1, r->to_connect), so = 0, sl = sizeof(so);
        if (w <= 0 || (getsockopt(c->s, SOL_SOCKET, SO_ERROR, (char *)&so, &sl) == 0 && so)) {
            hlog("connect %s failed (wait %d so_error %d)", key, w, so); free(wtmp); conn_free(c);
            if (w != -1 || GetLastError() == ERROR_WINHTTP_TIMEOUT) SetLastError(w == -1 ? ERROR_WINHTTP_TIMEOUT : ERROR_WINHTTP_CANNOT_CONNECT);
            return NULL;
        } }
    {   int l = sizeof(c->local); getsockname(c->s, (struct sockaddr *)&c->local, &l); c->remote = sa; }
    notify(r, WINHTTP_CALLBACK_STATUS_CONNECTED_TO_SERVER, wtmp, wtmp ? (int)wcslen(wtmp) + 1 : 0);
    free(wtmp);
    c->tunnel = use_proxy ? (secure ? 1 : -1) : 0;     /* 1 = CONNECT tunnel, -1 = plain HTTP through the proxy (absolute URI) */
    if (use_proxy && secure) {         /* CONNECT tunnel */
        char rq[600]; sbuf rs = {0}; int ok = 0;
        _snprintf(rq, sizeof(rq), "CONNECT %s:%u HTTP/1.1\r\nHost: %s:%u\r\n%s%s%s\r\n", host, port, host, port,
                  s->agent ? "User-Agent: " : "", s->agent ? s->agent : "", s->agent ? "\r\n" : "");
        rq[sizeof(rq) - 1] = 0;
        if (net_send(r, c->s, rq, strlen(rq)) == 0) {
            char b[1024];
            while (!rs.p || !strstr(rs.p, "\r\n\r\n")) { int k = net_recv(r, c->s, b, sizeof(b)); if (k <= 0 || !sb_add(&rs, b, k) || rs.n > 65536) break; }
            if (rs.p && strstr(rs.p, "\r\n\r\n")) { int code = 0; sscanf(rs.p, "HTTP/%*d.%*d %d", &code); ok = code == 200;
                hlog("CONNECT %s:%u via proxy -> %d", host, port, code); }
        }
        free(rs.p);
        if (!ok) { conn_free(c); SetLastError(ERROR_WINHTTP_CANNOT_CONNECT); return NULL; }
    }
    if (secure && tls_handshake(r, c, host)) { DWORD e = GetLastError(); conn_free(c); SetLastError(e); return NULL; }
    return c;
}
static void conn_keep(obj *r, conn *c)
{
    obj *s = session_of(r);
    if (!c) return;
    if (c->eof || (r->disable & WINHTTP_DISABLE_KEEP_ALIVE)) { conn_free(c); return; }
    c->idle_since = GetTickCount();
    EnterCriticalSection(&g_cs);
    c->next = s->pool; s->pool = c;
    LeaveCriticalSection(&g_cs);
}

/* ================================================================================================ cookies */
static void cookie_store(obj *s, const char *host, const char *path, const char *line)
{
    char name[256], *v, *semi; const char *p = line; cookie *k, **pp; char *domain = NULL, *cpath = NULL; int secure = 0, del = 0, n = 0;
    while (*p == ' ') p++;
    while (*p && *p != '=' && *p != ';' && n < 255) name[n++] = *p++;
    while (n && name[n - 1] == ' ') n--;
    name[n] = 0;
    if (*p != '=' || !n) return;
    p++;
    semi = strchr(p, ';');
    v = semi ? sndup(p, semi - p) : sdup(p);
    if (!v) return;
    while (semi) {
        const char *a = semi + 1; char *e;
        while (*a == ' ') a++;
        semi = strchr(a, ';');
        if (inieq(a, "domain=", 7)) { free(domain); domain = semi ? sndup(a + 7, semi - a - 7) : sdup(a + 7); if (domain && *domain == '.') memmove(domain, domain + 1, strlen(domain)); }
        else if (inieq(a, "path=", 5)) { free(cpath); cpath = semi ? sndup(a + 5, semi - a - 5) : sdup(a + 5); }
        else if (inieq(a, "secure", 6)) secure = 1;
        else if (inieq(a, "max-age=", 8)) { if (atol(a + 8) <= 0) del = 1; }
        else if (inieq(a, "expires=", 8)) {
            SYSTEMTIME st; WCHAR *w = a2w(a + 8, semi ? (int)(semi - a - 8) : -1);
            if (w && WinHttpTimeToSystemTime(w, &st)) { FILETIME ft, nt; GetSystemTimeAsFileTime(&nt); SystemTimeToFileTime(&st, &ft); if (CompareFileTime(&ft, &nt) < 0) del = 1; }
            free(w);
        }
        (void)e;
    }
    if (!cpath) { const char *q = strrchr(path, '/'); cpath = q && q != path ? sndup(path, q - path) : sdup("/"); }
    EnterCriticalSection(&g_cs);
    for (pp = &s->cookies; *pp; pp = &(*pp)->next)
        if (!strcmp((*pp)->name, name) && ieq((*pp)->domain, domain ? domain : host) && !strcmp((*pp)->path, cpath)) {
            k = *pp; *pp = k->next; free(k->domain); free(k->path); free(k->name); free(k->value); free(k); break;
        }
    if (!del && (k = (cookie *)zalloc(sizeof(cookie)))) {
        k->hostonly = domain == NULL; k->domain = domain ? domain : sdup(host); domain = NULL;
        k->path = cpath; cpath = NULL; k->name = sdup(name); k->value = v; v = NULL; k->secure = secure;
        k->next = s->cookies; s->cookies = k;
    }
    LeaveCriticalSection(&g_cs);
    free(v); free(domain); free(cpath);
}
static void cookie_header(obj *s, const char *host, const char *path, int secure, sbuf *out)
{
    cookie *k; int n = 0;
    EnterCriticalSection(&g_cs);
    for (k = s->cookies; k; k = k->next) {
        size_t hl = strlen(host), dl = strlen(k->domain);
        int dom = ieq(host, k->domain) || (!k->hostonly && hl > dl && host[hl - dl - 1] == '.' && ieq(host + hl - dl, k->domain));
        if (!dom || (k->secure && !secure) || strncmp(path, k->path, strlen(k->path))) continue;
        sb_str(out, n++ ? "; " : "Cookie: "); sb_str(out, k->name); sb_str(out, "="); sb_str(out, k->value);
    }
    LeaveCriticalSection(&g_cs);
    if (n) sb_str(out, "\r\n");
}

/* ================================================================================================ headers */
static const char *const g_hnames[] = {
    "Mime-Version", "Content-Type", "Content-Transfer-Encoding", "Content-ID", "Content-Description", "Content-Length",
    "Content-Language", "Allow", "Public", "Date", "Expires", "Last-Modified", "Message-ID", "URI", "Derived-From", "Cost",
    "Link", "Pragma", NULL /*version*/, NULL /*status code*/, NULL /*status text*/, NULL, NULL, "Connection", "Accept",
    "Accept-Charset", "Accept-Encoding", "Accept-Language", "Authorization", "Content-Encoding", "Forwarded", "From",
    "If-Modified-Since", "Location", "Orig-URI", "Referer", "Retry-After", "Server", "Title", "User-Agent",
    "WWW-Authenticate", "Proxy-Authenticate", "Accept-Ranges", "Set-Cookie", "Cookie", NULL /*request method*/, "Refresh",
    "Content-Disposition", "Age", "Cache-Control", "Content-Base", "Content-Location", "Content-MD5", "Content-Range", "ETag",
    "Host", "If-Match", "If-None-Match", "If-Range", "If-Unmodified-Since", "Max-Forwards", "Proxy-Authorization", "Range",
    "Transfer-Encoding", "Upgrade", "Vary", "Via", "Warning", "Expect", "Proxy-Connection", "Unless-Modified-Since",
    NULL, NULL, NULL, NULL, "Proxy-Support", "Authentication-Info", "PassportURLs", "PassportConfig"
};

/* find the idx-th header "name" in a CRLF block (first line skipped when skip_first); returns value (malloc) */
static char *hdr_find(const char *block, int skip_first, const char *name, DWORD idx)
{
    const char *p = block; size_t nl = strlen(name); DWORD seen = 0;
    if (!p) return NULL;
    if (skip_first) { p = strstr(p, "\r\n"); if (!p) return NULL; p += 2; }
    while (*p && !(p[0] == '\r' && p[1] == '\n')) {
        const char *e = strstr(p, "\r\n"); if (!e) e = p + strlen(p);
        if ((size_t)(e - p) > nl && p[nl] == ':' && inieq(p, name, nl)) {
            if (seen++ == idx) { const char *v = p + nl + 1; while (*v == ' ' || *v == '\t') v++; { const char *ve = e; while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t')) ve--; return sndup(v, ve - v); } }
        }
        p = *e ? e + 2 : e;
    }
    return NULL;
}
static int hdr_count(const char *block, int skip_first, const char *name) { int n = 0; char *v; while ((v = hdr_find(block, skip_first, name, n))) { free(v); n++; } return n; }

/* remove every "name:" line from a request header block */
static void hdr_remove(sbuf *b, const char *name)
{
    size_t nl = strlen(name); char *p = b->p;
    if (!p) return;
    while (*p) {
        char *e = strstr(p, "\r\n"); size_t ll = e ? (size_t)(e - p) + 2 : strlen(p);
        if (ll > nl && p[nl] == ':' && inieq(p, name, nl)) { memmove(p, p + ll, strlen(p + ll) + 1); b->n -= ll; }
        else p += ll;
    }
}

/* build 217: WinHttpSendRequest again on the same handle (after 401) with the same headers: a line that is there already is not added
 * a second time. Outlook 2010 asks an Autodiscover server five times and had "Content-Type: text/xml" five times in the last request. */
#define K_ADDREQ_ONCE 1u
static int hdr_has(const char *b, const char *name, const char *v, size_t vn)
{
    char *o; int i, r = 0;
    for (i = 0; !r && (o = hdr_find(b, 0, name, i)); i++) { r = strlen(o) == vn && !memcmp(o, v, vn); free(o); }
    return r;
}

/* WinHttpAddRequestHeaders semantics on one "Name: value" line */
static BOOL add_header_line(obj *r, const char *line, size_t n, DWORD mod)
{
    const char *colon = memchr(line, ':', n); char name[256]; const char *v; size_t vn, nn; char *old;
    if (!colon || colon == line) { SetLastError(ERROR_WINHTTP_INVALID_HEADER); return FALSE; }
    nn = colon - line; while (nn && line[nn - 1] == ' ') nn--;
    if (nn >= sizeof(name)) { SetLastError(ERROR_WINHTTP_INVALID_HEADER); return FALSE; }
    memcpy(name, line, nn); name[nn] = 0;
    v = colon + 1; while (v < line + n && (*v == ' ' || *v == '\t')) v++;
    vn = line + n - v;
    if ((mod & K_ADDREQ_ONCE) && hdr_has(r->rqh.p, name, v, vn)) return TRUE;
    old = hdr_find(r->rqh.p, 0, name, 0);
    if ((mod & WINHTTP_ADDREQ_FLAG_ADD_IF_NEW) && old) { free(old); SetLastError(ERROR_WINHTTP_HEADER_ALREADY_EXISTS); return FALSE; }
    if (mod & WINHTTP_ADDREQ_FLAG_REPLACE) {
        hdr_remove(&r->rqh, name);
        if (!vn) { free(old); return TRUE; }
    } else if ((mod & (WINHTTP_ADDREQ_FLAG_COALESCE_WITH_COMMA | WINHTTP_ADDREQ_FLAG_COALESCE_WITH_SEMICOLON)) && old) {
        char *nv = (char *)malloc(strlen(old) + vn + 3);
        hdr_remove(&r->rqh, name);
        if (nv) {
            sprintf(nv, "%s%s", old, (mod & WINHTTP_ADDREQ_FLAG_COALESCE_WITH_SEMICOLON) ? "; " : ", ");
            sb_str(&r->rqh, name); sb_str(&r->rqh, ": "); sb_str(&r->rqh, nv); sb_add(&r->rqh, v, vn); sb_str(&r->rqh, "\r\n"); free(nv);
        }
        free(old); return TRUE;
    }
    free(old);
    sb_str(&r->rqh, name); sb_str(&r->rqh, ": "); sb_add(&r->rqh, v, vn); sb_str(&r->rqh, "\r\n");
    return TRUE;
}
static BOOL add_headers(obj *r, const WCHAR *h, DWORD len, DWORD mod)
{
    char *a = w2l1(h, len == (DWORD)-1 ? -1 : (int)len), *p; BOOL ok = TRUE;
    if (!a) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    for (p = a; *p; ) {
        char *e = p; while (*e && *e != '\r' && *e != '\n') e++;
        if (e > p && !add_header_line(r, p, e - p, mod)) ok = FALSE;
        p = e; while (*p == '\r' || *p == '\n') p++;
    }
    free(a);
    return ok;
}

/* ================================================================================================ the request */
static void escape_path(sbuf *o, const char *p, int escape_disable)
{
    for (; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (!escape_disable && (c <= 0x20 || c >= 0x7F)) { char x[4]; sprintf(x, "%%%02X", c); sb_add(o, x, 3); }
        else sb_add(o, (const char *)p, 1);
    }
}

static const char *b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static void b64enc(sbuf *o, const unsigned char *d, size_t n)
{
    size_t i; char q[4];
    for (i = 0; i < n; i += 3) {
        unsigned v = d[i] << 16 | (i + 1 < n ? d[i + 1] << 8 : 0) | (i + 2 < n ? d[i + 2] : 0);
        q[0] = b64[v >> 18]; q[1] = b64[(v >> 12) & 63]; q[2] = i + 1 < n ? b64[(v >> 6) & 63] : '='; q[3] = i + 2 < n ? b64[v & 63] : '=';
        sb_add(o, q, 4);
    }
}

static int send_request(obj *r)
{
    obj *s = session_of(r); sbuf h = {0}; char tmp[64]; int e; DWORD len;
    free_resp(r);
    r->body_done = 0; r->written = 0;
    if (!r->c) {
        if (!(r->c = conn_open(r, r->t_host, r->t_port, r->t_secure))) return -1;
    }
    /* request line */
    sb_str(&h, r->t_verb); sb_str(&h, " ");
    if (r->c->tunnel == -1) {            /* plain HTTP through a proxy */
        sb_str(&h, "http://"); sb_str(&h, r->t_host);
        if (r->t_port != 80) { sprintf(tmp, ":%u", r->t_port); sb_str(&h, tmp); }
    }
    escape_path(&h, r->t_path, (r->flags & WINHTTP_FLAG_ESCAPE_DISABLE) != 0);
    sb_str(&h, " "); sb_str(&h, r->version ? r->version : "HTTP/1.1"); sb_str(&h, "\r\n");
    {   char *v;
        if (!(v = hdr_find(r->rqh.p, 0, "Host", 0))) {
            sb_str(&h, "Host: "); sb_str(&h, r->t_host);
            if (r->t_port != (r->t_secure ? 443 : 80)) { sprintf(tmp, ":%u", r->t_port); sb_str(&h, tmp); }
            sb_str(&h, "\r\n");
        } else free(v);
        if (s->agent && *s->agent && !(v = hdr_find(r->rqh.p, 0, "User-Agent", 0))) { sb_str(&h, "User-Agent: "); sb_str(&h, s->agent); sb_str(&h, "\r\n"); }
        else if (s->agent && *s->agent) free(v);
        if (r->accept && !(v = hdr_find(r->rqh.p, 0, "Accept", 0))) { sb_str(&h, "Accept: "); sb_str(&h, r->accept); sb_str(&h, "\r\n"); }
        else if (r->accept) free(v);
        if (r->referrer && !(v = hdr_find(r->rqh.p, 0, "Referer", 0))) { sb_str(&h, "Referer: "); sb_str(&h, r->referrer); sb_str(&h, "\r\n"); }
        else if (r->referrer) free(v);
        if (!(v = hdr_find(r->rqh.p, 0, "Content-Length", 0))) {
            if (r->total || (!ieq(r->t_verb, "GET") && !ieq(r->t_verb, "HEAD") && !ieq(r->t_verb, "OPTIONS") && !ieq(r->t_verb, "DELETE"))) {
                sprintf(tmp, "Content-Length: %lu\r\n", r->total); sb_str(&h, tmp); }
        } else free(v);
        if (!(v = hdr_find(r->rqh.p, 0, "Connection", 0))) sb_str(&h, (r->disable & WINHTTP_DISABLE_KEEP_ALIVE) ? "Connection: Close\r\n" : "Connection: Keep-Alive\r\n");
        else free(v);
        if (r->user && !(v = hdr_find(r->rqh.p, 0, "Authorization", 0))) {
            sbuf up = {0}; sb_str(&up, r->user); sb_str(&up, ":"); sb_str(&up, r->pass ? r->pass : "");
            sb_str(&h, "Authorization: Basic "); b64enc(&h, (const unsigned char *)up.p, up.n); sb_str(&h, "\r\n"); free(up.p);
        } else if (r->user) free(v);
        if (r->puser && r->c->tunnel == -1) {
            sbuf up = {0}; sb_str(&up, r->puser); sb_str(&up, ":"); sb_str(&up, r->ppass ? r->ppass : "");
            sb_str(&h, "Proxy-Authorization: Basic "); b64enc(&h, (const unsigned char *)up.p, up.n); sb_str(&h, "\r\n"); free(up.p);
        }
        if (!(r->disable & WINHTTP_DISABLE_COOKIES) && !(v = hdr_find(r->rqh.p, 0, "Cookie", 0))) cookie_header(s, r->t_host, r->t_path, r->t_secure, &h);
        else if (!(r->disable & WINHTTP_DISABLE_COOKIES)) free(v);
    }
    if (r->rqh.p) sb_str(&h, r->rqh.p);
    sb_str(&h, "\r\n");
    notify(r, WINHTTP_CALLBACK_STATUS_SENDING_REQUEST, NULL, 0);
    hlog("%s %s%s (%s:%u%s)", r->t_verb, r->t_secure ? "https://" : "http://", r->t_host, r->t_path, r->t_port, r->c->tunnel ? " via proxy" : "");
    e = conn_write(r, r->c, h.p, h.n);
    len = (DWORD)h.n;
    free(h.p);
    if (!e && r->opt && r->optlen) { e = conn_write(r, r->c, (const char *)r->opt, r->optlen); len += r->optlen; r->written = r->optlen; }
    if (e) return -1;
    r->sent = 1;
    notify(r, WINHTTP_CALLBACK_STATUS_REQUEST_SENT, &len, sizeof(len));
    return 0;
}

/* read the response header block (1xx skipped); 0 ok, -1 error */
static int read_headers(obj *r)
{
    conn *c = r->c;
    for (;;) {
        char *end = NULL;
        for (;;) {
            size_t i, n = conn_avail(c); const char *p = (const char *)c->pl + c->plp;
            for (i = 0; i + 3 < n; i++) if (p[i] == '\r' && p[i + 1] == '\n' && p[i + 2] == '\r' && p[i + 3] == '\n') { end = (char *)p + i + 4; break; }
            if (end) break;
            /* bare-LF servers */
            for (i = 0; i + 1 < n; i++) if (p[i] == '\n' && p[i + 1] == '\n') { end = (char *)p + i + 2; break; }
            if (end) break;
            if (n > 256 * 1024) { SetLastError(ERROR_WINHTTP_HEADER_SIZE_OVERFLOW); return -1; }
            {   int k = conn_fill(r, c); if (k < 0) return -1; if (k == 0) { SetLastError(n ? ERROR_WINHTTP_INVALID_SERVER_RESPONSE : ERROR_WINHTTP_CONNECTION_ERROR); c->eof = 2; return -1; } }
        }
        {   const char *p = (const char *)c->pl + c->plp; size_t n = end - p, i; DWORD code = 0; char ver[16] = "", *sp;
            free(r->rawh.p); memset(&r->rawh, 0, sizeof(r->rawh));
            for (i = 0; i < n; i++) {       /* normalise to CRLF, unfold continuation lines */
                if (p[i] == '\r') continue;
                if (p[i] == '\n') { if (i + 1 < n && (p[i + 1] == ' ' || p[i + 1] == '\t')) { sb_add(&r->rawh, " ", 1); while (i + 1 < n && (p[i + 1] == ' ' || p[i + 1] == '\t')) i++; continue; } sb_add(&r->rawh, "\r\n", 2); continue; }
                sb_add(&r->rawh, p + i, 1);
            }
            c->plp += n;
            if (!r->rawh.p || strncmp(r->rawh.p, "HTTP/", 5)) { SetLastError(ERROR_WINHTTP_INVALID_SERVER_RESPONSE); return -1; }
            sscanf(r->rawh.p, "%15s %lu", ver, &code);
            r->status = code;
            free(r->resp_version); r->resp_version = sdup(ver);
            free(r->status_text);
            sp = strchr(r->rawh.p, ' '); sp = sp ? strchr(sp + 1, ' ') : NULL;
            r->status_text = sp ? sndup(sp + 1, strstr(sp, "\r\n") - sp - 1) : sdup("");
            {   DWORD rl = (DWORD)n; notify(r, WINHTTP_CALLBACK_STATUS_RESPONSE_RECEIVED, &rl, sizeof(rl)); }
            if (code >= 100 && code < 200 && code != 101) { notify(r, WINHTTP_CALLBACK_STATUS_INTERMEDIATE_RESPONSE, &code, sizeof(code)); continue; }
            return 0;
        }
    }
}

static void setup_body(obj *r)
{
    char *te = hdr_find(r->rawh.p, 1, "Transfer-Encoding", 0), *cl = hdr_find(r->rawh.p, 1, "Content-Length", 0), *cn = hdr_find(r->rawh.p, 1, "Connection", 0);
    int http10 = r->resp_version && !strcmp(r->resp_version, "HTTP/1.0");
    r->keepalive = http10 ? (cn && ieq(cn, "keep-alive")) : !(cn && strstr(cn, "lose"));
    if (ieq(r->t_verb, "HEAD") || r->status == 204 || r->status == 304 || (r->status >= 100 && r->status < 200)) r->body_mode = 0;
    else if (te && strstr(te, "hunked")) { r->body_mode = 2; r->chunk_state = 0; }
    else if (cl) { r->body_mode = 1; r->body_left = _strtoui64(cl, NULL, 10); if (!r->body_left) r->body_mode = 0; }
    else { r->body_mode = 3; r->keepalive = 0; }
    r->body_done = r->body_mode == 0;
    free(te); free(cl); free(cn);
}

static void finish_body(obj *r)
{
    r->body_done = 1;
    if (r->c) {
        if (r->keepalive && !r->c->eof) conn_keep(r, r->c); else conn_free(r->c);
        r->c = NULL;
    }
}

/* make sure some body bytes are available in the connection buffer; returns how many can be taken now
 * (0 = end of body), -1 error */
static long long body_ready(obj *r, int block)
{
    conn *c = r->c;
    for (;;) {
        if (r->body_done || !c) return 0;
        if (r->body_mode == 1) {
            if (!r->body_left) { finish_body(r); return 0; }
            if (conn_avail(c)) return (long long)(conn_avail(c) < r->body_left ? conn_avail(c) : r->body_left);
        } else if (r->body_mode == 3) {
            if (conn_avail(c)) return (long long)conn_avail(c);
            if (c->eof) { finish_body(r); return 0; }
        } else if (r->body_mode == 2) {
            size_t n = conn_avail(c); const char *p = (const char *)c->pl + c->plp;
            if (r->chunk_state == 1) { if (!r->body_left) { r->chunk_state = 2; continue; } if (n) return (long long)(n < r->body_left ? n : r->body_left); }
            else {
                const char *e = memchr(p, '\n', n);
                if (e) {
                    size_t ll = e - p + 1;
                    if (r->chunk_state == 0) {
                        r->body_left = _strtoui64(p, NULL, 16); c->plp += ll;
                        r->chunk_state = r->body_left ? 1 : 3;
                    } else if (r->chunk_state == 2) { c->plp += ll; r->chunk_state = 0; }
                    else if (r->chunk_state == 3) { c->plp += ll; if (ll <= 2) { finish_body(r); return 0; } }
                    continue;
                }
                if (n > 8192) { SetLastError(ERROR_WINHTTP_CHUNKED_ENCODING_HEADER_SIZE_OVERFLOW); return -1; }
            }
        } else { finish_body(r); return 0; }
        if (!block) return -2;           /* nothing buffered */
        {   int k = conn_fill(r, c);
            if (k < 0) return -1;
            if (k == 0) {
                if (r->body_mode == 3) { finish_body(r); return 0; }
                SetLastError(ERROR_WINHTTP_CONNECTION_ERROR); return -1;
            } }
    }
}
static long read_body(obj *r, char *buf, DWORD n)
{
    DWORD got = 0;
    while (got < n) {
        long long a = body_ready(r, got == 0);
        size_t k;
        if (a == -2) break;
        if (a < 0) return got ? (long)got : -1;
        if (a == 0) break;
        k = (size_t)(a < (long long)(n - got) ? a : (long long)(n - got));
        memcpy(buf + got, r->c->pl + r->c->plp, k); r->c->plp += k; got += (DWORD)k;
        if (r->body_mode != 3) r->body_left -= k;
        if (r->body_mode == 1 && !r->body_left) { finish_body(r); break; }
    }
    return (long)got;
}

/* cookies, then redirect: 1 = redirected (request sent again), 0 = final, -1 error */
static int after_headers(obj *r, int *redirects)
{
    obj *s = session_of(r); char *loc; int n, i;
    if (!(r->disable & WINHTTP_DISABLE_COOKIES)) {
        n = hdr_count(r->rawh.p, 1, "Set-Cookie");
        for (i = 0; i < n; i++) { char *v = hdr_find(r->rawh.p, 1, "Set-Cookie", i); if (v) { cookie_store(s, r->t_host, r->t_path, v); free(v); } }
    }
    if (!(r->status == 301 || r->status == 302 || r->status == 303 || r->status == 307 || r->status == 308)) return 0;
    if ((r->disable & WINHTTP_DISABLE_REDIRECTS) || r->redirect_policy == WINHTTP_OPTION_REDIRECT_POLICY_NEVER) return 0;
    if (!(loc = hdr_find(r->rawh.p, 1, "Location", 0))) return 0;
    if ((DWORD)*redirects >= r->max_redirects) { free(loc); SetLastError(ERROR_WINHTTP_REDIRECT_FAILED); return -1; }
    {   char nhost[256]; INTERNET_PORT nport; int nsec; char *npath; sbuf u = {0}; WCHAR *wu;
        if (inieq(loc, "http://", 7) || inieq(loc, "https://", 8)) {
            const char *h = strstr(loc, "://") + 3, *pe = h; const char *col;
            nsec = inieq(loc, "https", 5);
            while (*pe && *pe != '/' && *pe != '?' && *pe != '#') pe++;
            lstrcpynA(nhost, h, (int)(pe - h + 1 < (int)sizeof(nhost) ? pe - h + 1 : sizeof(nhost)));
            nport = nsec ? 443 : 80;
            if ((col = strrchr(nhost, ':'))) { nport = (INTERNET_PORT)atoi(col + 1); nhost[col - nhost] = 0; }
            npath = sdup(*pe ? pe : "/");
        } else if (loc[0] == '/' && loc[1] == '/') {
            free(loc); SetLastError(ERROR_WINHTTP_REDIRECT_FAILED); return -1;
        } else {
            lstrcpynA(nhost, r->t_host, sizeof(nhost)); nport = r->t_port; nsec = r->t_secure;
            if (loc[0] == '/') npath = sdup(loc);
            else { const char *sl = strrchr(r->t_path, '/'); size_t bl = sl ? (size_t)(sl - r->t_path + 1) : 1; npath = (char *)malloc(bl + strlen(loc) + 1); if (npath) { memcpy(npath, r->t_path, bl); strcpy(npath + bl, loc); if (!sl) npath[0] = '/'; } }
        }
        free(loc);
        if (!npath) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return -1; }
        { char *hsh = strchr(npath, '#'); if (hsh) *hsh = 0; }
        if (r->t_secure && !nsec && r->redirect_policy == WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP) { free(npath); return 0; }
        sb_str(&u, nsec ? "https://" : "http://"); sb_str(&u, nhost);
        if (nport != (nsec ? 443 : 80)) { char t[12]; sprintf(t, ":%u", nport); sb_str(&u, t); }
        sb_str(&u, npath);
        hlog("redirect %lu -> %s", r->status, u.p);
        wu = u82w(u.p);
        notify(r, WINHTTP_CALLBACK_STATUS_REDIRECT, wu, wu ? (int)wcslen(wu) + 1 : 0);
        free(wu); free(r->url); r->url = u.p;
        /* drop the old body */
        {   char junk[4096]; long k; int guard = 0; while (!r->body_done && (k = read_body(r, junk, sizeof(junk))) > 0 && ++guard < 64) ; }
        if (!r->body_done && r->c) { conn_free(r->c); r->c = NULL; }
        if (r->c && (strcmp(nhost, r->t_host) || nport != r->t_port || nsec != r->t_secure)) { conn_keep(r, r->c); r->c = NULL; }
        if (r->status == 303 || ((r->status == 301 || r->status == 302) && ieq(r->t_verb, "POST"))) {
            free(r->t_verb); r->t_verb = sdup("GET"); free(r->opt); r->opt = NULL; r->optlen = 0; r->total = 0;
            hdr_remove(&r->rqh, "Content-Type"); hdr_remove(&r->rqh, "Content-Length");
        }
        if (strcmp(nhost, r->t_host)) { hdr_remove(&r->rqh, "Authorization"); free(r->user); r->user = NULL; }
        free(r->t_host); r->t_host = sdup(nhost); r->t_port = nport; r->t_secure = nsec; free(r->t_path); r->t_path = npath;
        (*redirects)++;
        if (send_request(r)) return -1;
        return 1;
    }
}

static int receive_response(obj *r)
{
    int redirects = 0, retried = 0;
    if (!r->sent) { SetLastError(ERROR_WINHTTP_INCORRECT_HANDLE_STATE); return -1; }
    if (r->total > r->written) { SetLastError(ERROR_WINHTTP_INCORRECT_HANDLE_STATE); return -1; }
    for (;;) {
        notify(r, WINHTTP_CALLBACK_STATUS_RECEIVING_RESPONSE, NULL, 0);
        if (read_headers(r)) {
            /* a kept connection the server had already closed: send once more on a new one */
            if (r->c && r->c->eof == 2 && !retried && r->optlen == r->total) {
                retried = 1; conn_free(r->c); r->c = NULL; hlog("kept connection was closed - sending again");
                if (send_request(r)) return -1;
                continue;
            }
            return -1;
        }
        setup_body(r);
        r->have_resp = 1;
        {   int k = after_headers(r, &redirects);
            if (k < 0) return -1;
            if (k == 0) break; }
    }
    if (r->body_done && r->c) finish_body(r);
    hlog("response %lu %s", r->status, r->status_text ? r->status_text : "");
    return 0;
}

/* ================================================================================================ async worker */
static void complete_error(obj *r, DWORD api, DWORD err)
{
    WINHTTP_ASYNC_RESULT ar; ar.dwResult = api; ar.dwError = err;
    notify(r, WINHTTP_CALLBACK_STATUS_REQUEST_ERROR, &ar, sizeof(ar));
}
static void run_task(obj *r, task *t)
{
    switch (t->kind) {
    case K_SEND:
        if (send_request(r)) complete_error(r, API_SEND_REQUEST, GetLastError());
        else notify(r, WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE, NULL, 0);
        break;
    case K_RECV:
        if (receive_response(r)) complete_error(r, API_RECEIVE_RESPONSE, GetLastError());
        else notify(r, WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE, NULL, 0);
        break;
    case K_QDA: {
        long long a = r->have_resp ? body_ready(r, 1) : -1; DWORD n;
        if (a < 0) complete_error(r, API_QUERY_DATA_AVAILABLE, r->have_resp ? GetLastError() : ERROR_WINHTTP_INCORRECT_HANDLE_STATE);
        else { n = a > 0x7FFFFFFF ? 0x7FFFFFFF : (DWORD)a; notify(r, WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE, &n, sizeof(n)); }
        break; }
    case K_READ: {
        long k = r->have_resp ? read_body(r, (char *)t->buf, t->len) : -1;
        if (k < 0) complete_error(r, API_READ_DATA, r->have_resp ? GetLastError() : ERROR_WINHTTP_INCORRECT_HANDLE_STATE);
        else notify(r, WINHTTP_CALLBACK_STATUS_READ_COMPLETE, t->buf, (DWORD)k);
        break; }
    case K_WRITE: {
        DWORD n = t->len;
        if (!r->c || conn_write(r, r->c, (const char *)t->buf, t->len)) complete_error(r, API_WRITE_DATA, r->c ? GetLastError() : ERROR_WINHTTP_INCORRECT_HANDLE_STATE);
        else { r->written += n; notify(r, WINHTTP_CALLBACK_STATUS_WRITE_COMPLETE, &n, sizeof(n)); }
        break; }
    }
}
static DWORD WINAPI worker(LPVOID p)
{
    obj *r = (obj *)p;
    for (;;) {
        task *t;
        WaitForSingleObject(r->wake, INFINITE);
        for (;;) {
            EnterCriticalSection(&g_cs);
            t = r->q; if (t) { r->q = t->next; if (!r->q) r->qtail = NULL; r->busy = 1; }
            LeaveCriticalSection(&g_cs);
            if (!t) break;
            if (!r->closing) run_task(r, t);
            else if (t->kind) complete_error(r, t->kind == K_SEND ? API_SEND_REQUEST : t->kind == K_RECV ? API_RECEIVE_RESPONSE :
                                             t->kind == K_QDA ? API_QUERY_DATA_AVAILABLE : t->kind == K_READ ? API_READ_DATA : API_WRITE_DATA,
                                             ERROR_WINHTTP_OPERATION_CANCELLED);
            free(t);
            EnterCriticalSection(&g_cs); r->busy = 0; LeaveCriticalSection(&g_cs);
        }
        if (r->closing) {
            HINTERNET h = (HINTERNET)r;
            notify(r, WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING, &h, sizeof(h));
            obj_release(r);         /* the worker's reference: frees the request */
            return 0;
        }
    }
}
static BOOL queue(obj *r, int kind, void *buf, DWORD len)
{
    task *t = (task *)zalloc(sizeof(task));
    if (!t) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    t->kind = kind; t->buf = buf; t->len = len;
    EnterCriticalSection(&g_cs);
    if (!r->worker) {
        DWORD tid;
        r->wake = CreateEventA(NULL, FALSE, FALSE, NULL);
        InterlockedIncrement(&r->refs);            /* held by the worker until HANDLE_CLOSING */
        r->worker = CreateThread(NULL, 0, worker, r, 0, &tid);
        if (!r->worker) { LeaveCriticalSection(&g_cs); InterlockedDecrement(&r->refs); free(t); SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    }
    if (r->qtail) r->qtail->next = t; else r->q = t;
    r->qtail = t;
    LeaveCriticalSection(&g_cs);
    SetEvent(r->wake);
    return TRUE;
}

/* ================================================================================================ API */
#define RET_FALSE(e) do { SetLastError(e); return FALSE; } while (0)

static int ensure_wsa(void)
{
    if (!g_wsa) { WSADATA wd; if (WSAStartup(0x202, &wd) == 0) g_wsa = 1; }
    return g_wsa;
}

HINTERNET WINAPI WinHttpOpen(LPCWSTR agent, DWORD access, LPCWSTR proxy, LPCWSTR bypass, DWORD flags)
{
    obj *s;
    if (!ensure_wsa()) { SetLastError(ERROR_WINHTTP_INTERNAL_ERROR); return NULL; }
    if (!(s = obj_new(T_SESSION, NULL))) return NULL;
    s->async = (flags & WINHTTP_FLAG_ASYNC) != 0;
    s->agent = w2l1(agent, -1);
    if (access == WINHTTP_ACCESS_TYPE_NAMED_PROXY) {
        s->access = WINHTTP_ACCESS_TYPE_NAMED_PROXY; s->proxy = w2l1(proxy, -1);
        s->bypass = (bypass && bypass != WINHTTP_NO_PROXY_BYPASS) ? w2l1(bypass, -1) : NULL;
        if (!s->proxy) s->access = WINHTTP_ACCESS_TYPE_NO_PROXY;
    } else if (access == WINHTTP_ACCESS_TYPE_NO_PROXY) s->access = WINHTTP_ACCESS_TYPE_NO_PROXY;
    else {      /* DEFAULT_PROXY / AUTOMATIC_PROXY: Internet Explorer's manual proxy (Windows 98 has no WinHTTP store) */
        s->access = ie_proxy(&s->proxy, &s->bypass) ? WINHTTP_ACCESS_TYPE_NAMED_PROXY : WINHTTP_ACCESS_TYPE_NO_PROXY;
    }
    hlog("WinHttpOpen agent \"%s\" access %lu -> %s %s, %s", s->agent ? s->agent : "", access,
         s->access == WINHTTP_ACCESS_TYPE_NAMED_PROXY ? "proxy" : "direct", s->proxy ? s->proxy : "", s->async ? "async" : "sync");
    return (HINTERNET)s;
}

HINTERNET WINAPI WinHttpConnect(HINTERNET hs, LPCWSTR server, INTERNET_PORT port, DWORD reserved)
{
    obj *s = h_get(hs, 0), *c; HINTERNET h;
    if (!s) { SetLastError(ERROR_INVALID_HANDLE); return NULL; }
    if (s->type != T_SESSION) { obj_release(s); SetLastError(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE); return NULL; }
    if (!server || !*server) { obj_release(s); SetLastError(ERROR_INVALID_PARAMETER); return NULL; }
    c = obj_new(T_CONNECT, s);
    obj_release(s);
    if (!c) return NULL;
    c->host = w2u8(server, -1); c->port = port;
    h = (HINTERNET)c;
    notify(c, WINHTTP_CALLBACK_STATUS_HANDLE_CREATED, &h, sizeof(h));
    (void)reserved;
    return h;
}

HINTERNET WINAPI WinHttpOpenRequest(HINTERNET hc, LPCWSTR verb, LPCWSTR object, LPCWSTR version, LPCWSTR referrer,
                                    LPCWSTR *accept, DWORD flags)
{
    obj *c = h_get(hc, 0), *r; HINTERNET h;
    if (!c) { SetLastError(ERROR_INVALID_HANDLE); return NULL; }
    if (c->type != T_CONNECT) { obj_release(c); SetLastError(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE); return NULL; }
    r = obj_new(T_REQUEST, c);
    if (!r) { obj_release(c); return NULL; }
    r->flags = flags;
    r->verb = (verb && *verb) ? w2l1(verb, -1) : sdup("GET");
    r->path = (object && *object) ? w2u8(object, -1) : sdup("/");
    if (r->path && r->path[0] != '/' && r->path[0] != '*' && !strstr(r->path, "://")) {
        char *p = (char *)malloc(strlen(r->path) + 2); if (p) { p[0] = '/'; strcpy(p + 1, r->path); free(r->path); r->path = p; } }
    r->version = (version && *version) ? w2l1(version, -1) : NULL;
    r->referrer = (referrer && referrer != WINHTTP_NO_REFERER) ? w2u8(referrer, -1) : NULL;
    if (accept && accept != WINHTTP_DEFAULT_ACCEPT_TYPES) {
        sbuf a = {0}; int i;
        for (i = 0; accept[i]; i++) { char *t = w2l1(accept[i], -1); if (t) { if (i) sb_str(&a, ", "); sb_str(&a, t); free(t); } }
        r->accept = a.p;
    }
    r->t_host = sdup(c->host); r->t_secure = (flags & WINHTTP_FLAG_SECURE) != 0;
    r->t_port = c->port ? c->port : (r->t_secure ? 443 : 80);
    r->t_path = sdup(r->path); r->t_verb = sdup(r->verb);
    {   sbuf u = {0}; char t[12];
        sb_str(&u, r->t_secure ? "https://" : "http://"); sb_str(&u, r->t_host);
        if (r->t_port != (r->t_secure ? 443 : 80)) { sprintf(t, ":%u", r->t_port); sb_str(&u, t); }
        sb_str(&u, r->t_path); r->url = u.p; }
    obj_release(c);
    if (!r->verb || !r->path || !r->t_host) { obj_release(r); SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    h = (HINTERNET)r;
    notify(r, WINHTTP_CALLBACK_STATUS_HANDLE_CREATED, &h, sizeof(h));
    return h;
}

BOOL WINAPI WinHttpCloseHandle(HINTERNET h)
{
    obj *o = h_any(h);
    if (!o) RET_FALSE(ERROR_INVALID_HANDLE);
    EnterCriticalSection(&g_cs);
    if (o->closing) { LeaveCriticalSection(&g_cs); RET_FALSE(ERROR_INVALID_HANDLE); }
    o->closing = 1; o->cancel = 1;
    LeaveCriticalSection(&g_cs);
    if (o->type == T_REQUEST && o->worker) { SetEvent(o->wake); obj_release(o); return TRUE; }   /* the worker says HANDLE_CLOSING */
    notify(o, WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING, &h, sizeof(h));
    obj_release(o);
    return TRUE;
}

BOOL WINAPI WinHttpAddRequestHeaders(HINTERNET h, LPCWSTR headers, DWORD len, DWORD mod)
{
    obj *r = h_get(h, T_REQUEST); BOOL ok;
    if (!r) RET_FALSE(h_any(h) ? ERROR_WINHTTP_INCORRECT_HANDLE_TYPE : ERROR_INVALID_HANDLE);
    if (!headers) { obj_release(r); RET_FALSE(ERROR_INVALID_PARAMETER); }
    EnterCriticalSection(&g_cs); ok = add_headers(r, headers, len, mod); LeaveCriticalSection(&g_cs);
    obj_release(r);
    return ok;
}

BOOL WINAPI WinHttpSendRequest(HINTERNET h, LPCWSTR headers, DWORD hlen, LPVOID opt, DWORD optlen, DWORD total, DWORD_PTR ctx)
{
    obj *r = h_get(h, T_REQUEST); BOOL ok = TRUE;
    if (!r) RET_FALSE(h_any(h) ? ERROR_WINHTTP_INCORRECT_HANDLE_TYPE : ERROR_INVALID_HANDLE);
    r->context = ctx;
    if (headers && hlen && !add_headers(r, headers, hlen, WINHTTP_ADDREQ_FLAG_ADD | (r->have_resp ? K_ADDREQ_ONCE : 0))) { obj_release(r); return FALSE; }
    free(r->opt); r->opt = NULL; r->optlen = 0;
    if (opt && optlen) { if (!(r->opt = malloc(optlen))) { obj_release(r); RET_FALSE(ERROR_NOT_ENOUGH_MEMORY); } memcpy(r->opt, opt, optlen); r->optlen = optlen; }
    r->total = total > optlen ? total : optlen;
    /* a new send on a used request handle: start over at the original URL? WinHTTP resends to the current target */
    if (r->c && !r->body_done && r->have_resp) { conn_free(r->c); r->c = NULL; }
    r->sent = 0;
    if (r->async) ok = queue(r, K_SEND, NULL, 0);
    else ok = send_request(r) == 0;
    obj_release(r);
    return ok;
}

BOOL WINAPI WinHttpWriteData(HINTERNET h, LPCVOID buf, DWORD n, LPDWORD written)
{
    obj *r = h_get(h, T_REQUEST); BOOL ok;
    if (!r) RET_FALSE(h_any(h) ? ERROR_WINHTTP_INCORRECT_HANDLE_TYPE : ERROR_INVALID_HANDLE);
    if (r->async) ok = queue(r, K_WRITE, (void *)buf, n);
    else {
        ok = r->c && r->sent && conn_write(r, r->c, (const char *)buf, n) == 0;
        if (ok) { r->written += n; if (written) *written = n; }
        else if (!r->c || !r->sent) SetLastError(ERROR_WINHTTP_INCORRECT_HANDLE_STATE);
    }
    obj_release(r);
    return ok;
}

BOOL WINAPI WinHttpReceiveResponse(HINTERNET h, LPVOID reserved)
{
    obj *r = h_get(h, T_REQUEST); BOOL ok;
    if (!r) RET_FALSE(h_any(h) ? ERROR_WINHTTP_INCORRECT_HANDLE_TYPE : ERROR_INVALID_HANDLE);
    if (r->async) ok = queue(r, K_RECV, NULL, 0);
    else ok = receive_response(r) == 0;
    obj_release(r);
    (void)reserved;
    return ok;
}

BOOL WINAPI WinHttpQueryDataAvailable(HINTERNET h, LPDWORD avail)
{
    obj *r = h_get(h, T_REQUEST); BOOL ok = TRUE;
    if (!r) RET_FALSE(h_any(h) ? ERROR_WINHTTP_INCORRECT_HANDLE_TYPE : ERROR_INVALID_HANDLE);
    if (r->async) ok = queue(r, K_QDA, NULL, 0);
    else if (!r->have_resp) { SetLastError(ERROR_WINHTTP_INCORRECT_HANDLE_STATE); ok = FALSE; }
    else {
        long long a = body_ready(r, 1);
        if (a < 0) ok = FALSE;
        else if (avail) *avail = a > 0x7FFFFFFF ? 0x7FFFFFFF : (DWORD)a;
    }
    obj_release(r);
    return ok;
}

BOOL WINAPI WinHttpReadData(HINTERNET h, LPVOID buf, DWORD n, LPDWORD got)
{
    obj *r = h_get(h, T_REQUEST); BOOL ok = TRUE;
    if (!r) RET_FALSE(h_any(h) ? ERROR_WINHTTP_INCORRECT_HANDLE_TYPE : ERROR_INVALID_HANDLE);
    if (r->async) { if (got) *got = 0; ok = queue(r, K_READ, buf, n); }
    else if (!r->have_resp) { SetLastError(ERROR_WINHTTP_INCORRECT_HANDLE_STATE); ok = FALSE; }
    else {
        long k = read_body(r, (char *)buf, n);
        if (k < 0) ok = FALSE; else if (got) *got = (DWORD)k;
    }
    obj_release(r);
    return ok;
}

/* ------------------------------------------------------------------------------------------- query headers */
static BOOL out_wstr(const char *s, int nlen_mode, LPVOID buf, LPDWORD len)
{
    WCHAR *w = a2w(s, -1); DWORD need;
    (void)nlen_mode;
    if (!w) RET_FALSE(ERROR_NOT_ENOUGH_MEMORY);
    need = (DWORD)(int)wcslen(w) * sizeof(WCHAR);
    if (!buf || *len < need + sizeof(WCHAR)) { *len = need + sizeof(WCHAR); free(w); RET_FALSE(ERROR_INSUFFICIENT_BUFFER); }
    memcpy(buf, w, need + sizeof(WCHAR)); *len = need;
    free(w);
    return TRUE;
}
static BOOL parse_http_date(const char *s, SYSTEMTIME *st)
{
    WCHAR *w = a2w(s, -1); BOOL ok = w && WinHttpTimeToSystemTime(w, st);
    free(w);
    return ok;
}
BOOL WINAPI WinHttpQueryHeaders(HINTERNET h, DWORD level, LPCWSTR name, LPVOID buf, LPDWORD len, LPDWORD index)
{
    obj *r = h_get(h, T_REQUEST); DWORD info = level & 0xFFFF, mods = level & 0xFFFF0000; char *val = NULL; BOOL ok = FALSE;
    int reqh = (mods & WINHTTP_QUERY_FLAG_REQUEST_HEADERS) != 0; const char *block; DWORD idx = index ? *index : 0;
    if (!r) RET_FALSE(h_any(h) ? ERROR_WINHTTP_INCORRECT_HANDLE_TYPE : ERROR_INVALID_HANDLE);
    if (!len) { obj_release(r); RET_FALSE(ERROR_INVALID_PARAMETER); }
    if (!reqh && !r->have_resp) { obj_release(r); RET_FALSE(ERROR_WINHTTP_INCORRECT_HANDLE_STATE); }
    block = reqh ? r->rqh.p : r->rawh.p;
    if (info == WINHTTP_QUERY_RAW_HEADERS_CRLF && !reqh) { ok = out_wstr(r->rawh.p ? r->rawh.p : "", 0, buf, len); obj_release(r); return ok; }
    if (info == WINHTTP_QUERY_RAW_HEADERS && !reqh) {
        size_t n = r->rawh.n, i; WCHAR *w; DWORD need; const char *p = r->rawh.p ? r->rawh.p : "";
        if (!(w = (WCHAR *)malloc((n + 2) * sizeof(WCHAR)))) { obj_release(r); RET_FALSE(ERROR_NOT_ENOUGH_MEMORY); }
        for (i = 0, need = 0; i < n; i++) { if (p[i] == '\r') continue; w[need++] = p[i] == '\n' ? 0 : (unsigned char)p[i]; }
        if (!need || w[need - 1]) w[need++] = 0;
        need *= sizeof(WCHAR);
        if (!buf || *len < need) { *len = need; free(w); obj_release(r); RET_FALSE(ERROR_INSUFFICIENT_BUFFER); }
        memcpy(buf, w, need); *len = need - sizeof(WCHAR); free(w); obj_release(r); return TRUE;
    }
    if (reqh && (info == WINHTTP_QUERY_RAW_HEADERS_CRLF || info == WINHTTP_QUERY_RAW_HEADERS)) {
        ok = out_wstr(r->rqh.p ? r->rqh.p : "", 0, buf, len); obj_release(r); return ok;
    }
    if (info == WINHTTP_QUERY_STATUS_CODE && !reqh) { char t[16]; sprintf(t, "%lu", r->status); val = idx ? NULL : sdup(t); }
    else if (info == WINHTTP_QUERY_STATUS_TEXT && !reqh) val = idx ? NULL : sdup(r->status_text ? r->status_text : "");
    else if (info == WINHTTP_QUERY_VERSION && !reqh) val = idx ? NULL : sdup(r->resp_version ? r->resp_version : "HTTP/1.1");
    else if (info == WINHTTP_QUERY_REQUEST_METHOD) val = idx ? NULL : sdup(r->t_verb);
    else {
        const char *hn = NULL; char *an = NULL;
        if (info == WINHTTP_QUERY_CUSTOM) { if (!name) { obj_release(r); RET_FALSE(ERROR_INVALID_PARAMETER); } hn = an = w2l1(name, -1); }
        else if (info < sizeof(g_hnames) / sizeof(g_hnames[0])) hn = g_hnames[info];
        if (!hn) { free(an); obj_release(r); RET_FALSE(ERROR_WINHTTP_INVALID_QUERY_REQUEST); }
        val = hdr_find(block, !reqh, hn, idx);
        free(an);
    }
    if (!val) { obj_release(r); RET_FALSE(ERROR_WINHTTP_HEADER_NOT_FOUND); }
    if (mods & WINHTTP_QUERY_FLAG_NUMBER) {
        if (!buf || *len < sizeof(DWORD)) { *len = sizeof(DWORD); free(val); obj_release(r); RET_FALSE(ERROR_INSUFFICIENT_BUFFER); }
        *(DWORD *)buf = strtoul(val, NULL, 10); *len = sizeof(DWORD); ok = TRUE;
    } else if (mods & WINHTTP_QUERY_FLAG_SYSTEMTIME) {
        if (!buf || *len < sizeof(SYSTEMTIME)) { *len = sizeof(SYSTEMTIME); free(val); obj_release(r); RET_FALSE(ERROR_INSUFFICIENT_BUFFER); }
        ok = parse_http_date(val, (SYSTEMTIME *)buf); if (ok) *len = sizeof(SYSTEMTIME); else SetLastError(ERROR_WINHTTP_INVALID_QUERY_REQUEST);
    } else ok = out_wstr(val, 0, buf, len);
    if (ok && index) (*index)++;
    free(val);
    obj_release(r);
    return ok;
}

BOOL WINAPI WinHttpQueryAuthSchemes(HINTERNET h, LPDWORD supported, LPDWORD first, LPDWORD target)
{
    obj *r = h_get(h, T_REQUEST); const char *hn; int i; DWORD sup = 0, fst = 0;
    if (!r) RET_FALSE(ERROR_INVALID_HANDLE);
    if (!r->have_resp || !supported || !first || !target) { obj_release(r); RET_FALSE(ERROR_INVALID_PARAMETER); }
    hn = r->status == 407 ? "Proxy-Authenticate" : "WWW-Authenticate";
    for (i = 0; ; i++) {
        char *v = hdr_find(r->rawh.p, 1, hn, i); DWORD s = 0;
        if (!v) break;
        if (inieq(v, "basic", 5)) s = WINHTTP_AUTH_SCHEME_BASIC; else if (inieq(v, "ntlm", 4)) s = WINHTTP_AUTH_SCHEME_NTLM;
        else if (inieq(v, "negotiate", 9)) s = WINHTTP_AUTH_SCHEME_NEGOTIATE; else if (inieq(v, "digest", 6)) s = WINHTTP_AUTH_SCHEME_DIGEST;
        else if (inieq(v, "passport", 8)) s = WINHTTP_AUTH_SCHEME_PASSPORT;
        sup |= s; if (!fst) fst = s;
        free(v);
    }
    *target = r->status == 407 ? WINHTTP_AUTH_TARGET_PROXY : WINHTTP_AUTH_TARGET_SERVER;
    obj_release(r);
    if (!sup) RET_FALSE(ERROR_INVALID_OPERATION);
    *supported = sup; *first = fst;
    return TRUE;
}

BOOL WINAPI WinHttpSetCredentials(HINTERNET h, DWORD target, DWORD scheme, LPCWSTR user, LPCWSTR pass, LPVOID params)
{
    obj *r = h_get(h, T_REQUEST);
    (void)params;
    if (!r) RET_FALSE(ERROR_INVALID_HANDLE);
    if (scheme != WINHTTP_AUTH_SCHEME_BASIC) { obj_release(r); hlog("SetCredentials: scheme %lu not supported (Basic only)", scheme); RET_FALSE(ERROR_INVALID_PARAMETER); }
    if (target == WINHTTP_AUTH_TARGET_PROXY) { free(r->puser); free(r->ppass); r->puser = w2u8(user, -1); r->ppass = w2u8(pass, -1); }
    else { free(r->user); free(r->pass); r->user = w2u8(user, -1); r->pass = w2u8(pass, -1); }
    obj_release(r);
    return TRUE;
}

/* ------------------------------------------------------------------------------------------- options */
static BOOL out_dword(DWORD v, LPVOID buf, LPDWORD len)
{
    if (!len) RET_FALSE(ERROR_INVALID_PARAMETER);
    if (!buf || *len < sizeof(DWORD)) { *len = sizeof(DWORD); RET_FALSE(ERROR_INSUFFICIENT_BUFFER); }
    *(DWORD *)buf = v; *len = sizeof(DWORD); return TRUE;
}
BOOL WINAPI WinHttpQueryOption(HINTERNET h, DWORD opt, LPVOID buf, LPDWORD len)
{
    obj *o = h_get(h, 0); BOOL ok = FALSE;
    if (!h) {       /* global options */
        if (opt == WINHTTP_OPTION_WORKER_THREAD_COUNT || opt == WINHTTP_OPTION_MAX_CONNS_PER_SERVER) return out_dword(opt == WINHTTP_OPTION_WORKER_THREAD_COUNT ? 1 : 2, buf, len);
        RET_FALSE(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE);
    }
    if (!o) RET_FALSE(ERROR_INVALID_HANDLE);
    switch (opt) {
    case WINHTTP_OPTION_CONTEXT_VALUE:
        if (!len) { SetLastError(ERROR_INVALID_PARAMETER); break; }
        if (!buf || *len < sizeof(DWORD_PTR)) { *len = sizeof(DWORD_PTR); SetLastError(ERROR_INSUFFICIENT_BUFFER); break; }
        *(DWORD_PTR *)buf = o->context; *len = sizeof(DWORD_PTR); ok = TRUE; break;
    case WINHTTP_OPTION_HANDLE_TYPE: ok = out_dword(o->type, buf, len); break;
    case WINHTTP_OPTION_PARENT_HANDLE:
        if (!len) { SetLastError(ERROR_INVALID_PARAMETER); break; }
        if (!buf || *len < sizeof(HINTERNET)) { *len = sizeof(HINTERNET); SetLastError(ERROR_INSUFFICIENT_BUFFER); break; }
        *(HINTERNET *)buf = (HINTERNET)o->parent; *len = sizeof(HINTERNET); ok = TRUE; break;
    case WINHTTP_OPTION_RESOLVE_TIMEOUT: ok = out_dword(o->to_resolve, buf, len); break;
    case WINHTTP_OPTION_CONNECT_TIMEOUT: ok = out_dword(o->to_connect, buf, len); break;
    case WINHTTP_OPTION_SEND_TIMEOUT: ok = out_dword(o->to_send, buf, len); break;
    case WINHTTP_OPTION_RECEIVE_TIMEOUT: ok = out_dword(o->to_recv, buf, len); break;
    case WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT: ok = out_dword(o->to_recv, buf, len); break;
    case WINHTTP_OPTION_CONNECT_RETRIES: ok = out_dword(5, buf, len); break;
    case WINHTTP_OPTION_REDIRECT_POLICY: ok = out_dword(o->redirect_policy, buf, len); break;
    case WINHTTP_OPTION_MAX_HTTP_AUTOMATIC_REDIRECTS: ok = out_dword(o->max_redirects, buf, len); break;
    case WINHTTP_OPTION_SECURE_PROTOCOLS: ok = out_dword(o->sec_protocols ? o->sec_protocols : WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | 0x2000, buf, len); break;
    case WINHTTP_OPTION_HTTP_PROTOCOL_USED: ok = out_dword(0, buf, len); break;
    case WINHTTP_OPTION_EXTENDED_ERROR: ok = out_dword(0, buf, len); break;
    case WINHTTP_OPTION_SECURITY_FLAGS:
        if (o->type != T_REQUEST) { SetLastError(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE); break; }
        ok = out_dword(o->t_secure ? (SECURITY_FLAG_SECURE | SECURITY_FLAG_STRENGTH_STRONG | o->sec_ignore) : o->sec_ignore, buf, len); break;
    case WINHTTP_OPTION_SECURITY_KEY_BITNESS: ok = out_dword(o->t_secure ? 256 : 0, buf, len); break;
    case WINHTTP_OPTION_URL: {
        if (o->type != T_REQUEST) { SetLastError(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE); break; }
        { WCHAR *w = u82w(o->url ? o->url : ""); DWORD need = w ? (DWORD)(int)wcslen(w) * 2 : 0;
          if (!len) SetLastError(ERROR_INVALID_PARAMETER);
          else if (!buf || *len < need + 2) { *len = need + 2; SetLastError(ERROR_INSUFFICIENT_BUFFER); }
          else { memcpy(buf, w, need + 2); *len = need; ok = TRUE; }
          free(w); }
        break; }
    case WINHTTP_OPTION_USER_AGENT: {
        obj *s = session_of(o); ok = out_wstr(s->agent ? s->agent : "", 0, buf, len); break; }
    case WINHTTP_OPTION_SERVER_CERT_CONTEXT: {
        conn *c = o->c; PCCERT_CONTEXT cc = NULL;
        if (o->type != T_REQUEST) { SetLastError(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE); break; }
        if (!len) { SetLastError(ERROR_INVALID_PARAMETER); break; }
        if (!buf || *len < sizeof(PCCERT_CONTEXT)) { *len = sizeof(PCCERT_CONTEXT); SetLastError(ERROR_INSUFFICIENT_BUFFER); break; }
        if (!c || !c->have_ctx || g_sec->QueryContextAttributesW(&c->ctx, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &cc) != SEC_E_OK) { SetLastError(ERROR_WINHTTP_INCORRECT_HANDLE_STATE); break; }
        *(PCCERT_CONTEXT *)buf = cc; *len = sizeof(PCCERT_CONTEXT); ok = TRUE; break; }
    case WINHTTP_OPTION_CONNECTION_INFO: {
        WINHTTP_CONNECTION_INFO *ci = (WINHTTP_CONNECTION_INFO *)buf;
        if (o->type != T_REQUEST || !o->c) { SetLastError(o->type != T_REQUEST ? ERROR_WINHTTP_INCORRECT_HANDLE_TYPE : ERROR_WINHTTP_INCORRECT_HANDLE_STATE); break; }
        if (!len) { SetLastError(ERROR_INVALID_PARAMETER); break; }
        if (!buf || *len < sizeof(*ci)) { *len = sizeof(*ci); SetLastError(ERROR_INSUFFICIENT_BUFFER); break; }
        memset(ci, 0, sizeof(*ci)); ci->cbSize = sizeof(*ci);
        memcpy(&ci->LocalAddress, &o->c->local, sizeof(o->c->local)); memcpy(&ci->RemoteAddress, &o->c->remote, sizeof(o->c->remote));
        *len = sizeof(*ci); ok = TRUE; break; }
    case WINHTTP_OPTION_HTTP_VERSION: {
        HTTP_VERSION_INFO *v = (HTTP_VERSION_INFO *)buf;
        if (!len) { SetLastError(ERROR_INVALID_PARAMETER); break; }
        if (!buf || *len < sizeof(*v)) { *len = sizeof(*v); SetLastError(ERROR_INSUFFICIENT_BUFFER); break; }
        v->dwMajorVersion = 1; v->dwMinorVersion = 1; *len = sizeof(*v); ok = TRUE; break; }
    default:
        hlog("QueryOption %lu not supported", opt);
        SetLastError(ERROR_WINHTTP_INVALID_OPTION);
    }
    obj_release(o);
    return ok;
}

BOOL WINAPI WinHttpSetOption(HINTERNET h, DWORD opt, LPVOID buf, DWORD len)
{
    obj *o; BOOL ok = TRUE; DWORD v = (buf && len >= sizeof(DWORD)) ? *(DWORD *)buf : 0;
    if (!h) {   /* process-wide options: accepted, defaults kept */
        hlog("SetOption(NULL, %lu)", opt);
        return TRUE;
    }
    if (!(o = h_get(h, 0))) RET_FALSE(ERROR_INVALID_HANDLE);
    switch (opt) {
    case WINHTTP_OPTION_CONTEXT_VALUE:
        if (!buf || len < sizeof(DWORD_PTR)) { ok = FALSE; SetLastError(ERROR_INVALID_PARAMETER); break; }
        o->context = *(DWORD_PTR *)buf; break;
    case WINHTTP_OPTION_RESOLVE_TIMEOUT: o->to_resolve = v; break;
    case WINHTTP_OPTION_CONNECT_TIMEOUT: o->to_connect = v; break;
    case WINHTTP_OPTION_SEND_TIMEOUT: o->to_send = v; break;
    case WINHTTP_OPTION_RECEIVE_TIMEOUT: case WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT: o->to_recv = v; break;
    case WINHTTP_OPTION_REDIRECT_POLICY: o->redirect_policy = v; break;
    case WINHTTP_OPTION_MAX_HTTP_AUTOMATIC_REDIRECTS: o->max_redirects = v; break;
    case WINHTTP_OPTION_SECURE_PROTOCOLS: o->sec_protocols = v; break;
    case WINHTTP_OPTION_DISABLE_FEATURE: o->disable |= v; break;
    case WINHTTP_OPTION_ENABLE_FEATURE: o->enable |= v; break;
    case WINHTTP_OPTION_SECURITY_FLAGS:
        if (o->type != T_REQUEST) { ok = FALSE; SetLastError(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE); break; }
        o->sec_ignore = v & (SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID | SECURITY_FLAG_IGNORE_CERT_CN_INVALID |
                             SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE);
        break;
    case WINHTTP_OPTION_USER_AGENT: { obj *s = session_of(o); free(s->agent); s->agent = w2l1((LPCWSTR)buf, len ? (int)len : -1); break; }
    case WINHTTP_OPTION_PROXY: {
        WINHTTP_PROXY_INFO *pi = (WINHTTP_PROXY_INFO *)buf;
        if (!pi || len < sizeof(*pi)) { ok = FALSE; SetLastError(ERROR_INVALID_PARAMETER); break; }
        free(o->proxy); free(o->bypass); o->proxy = o->bypass = NULL;
        if (pi->dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY && pi->lpszProxy) {
            o->access = WINHTTP_ACCESS_TYPE_NAMED_PROXY; o->proxy = w2l1(pi->lpszProxy, -1); o->bypass = pi->lpszProxyBypass ? w2l1(pi->lpszProxyBypass, -1) : NULL;
        } else if (pi->dwAccessType == WINHTTP_ACCESS_TYPE_NO_PROXY) o->access = WINHTTP_ACCESS_TYPE_NO_PROXY;
        else o->access = ie_proxy(&o->proxy, &o->bypass) ? WINHTTP_ACCESS_TYPE_NAMED_PROXY : WINHTTP_ACCESS_TYPE_NO_PROXY;
        break; }
    case WINHTTP_OPTION_USERNAME: free(o->user); o->user = w2u8((LPCWSTR)buf, len ? (int)len : -1); break;
    case WINHTTP_OPTION_PASSWORD: free(o->pass); o->pass = w2u8((LPCWSTR)buf, len ? (int)len : -1); break;
    case WINHTTP_OPTION_PROXY_USERNAME: free(o->puser); o->puser = w2u8((LPCWSTR)buf, len ? (int)len : -1); break;
    case WINHTTP_OPTION_PROXY_PASSWORD: free(o->ppass); o->ppass = w2u8((LPCWSTR)buf, len ? (int)len : -1); break;
    case WINHTTP_OPTION_CLIENT_CERT_CONTEXT:
        if (buf && len >= sizeof(void *) && *(void **)buf) hlog("client certificate set - not supported, ignored");
        break;
    /* accepted, nothing to do here */
    case WINHTTP_OPTION_CONNECT_RETRIES: case WINHTTP_OPTION_READ_BUFFER_SIZE: case WINHTTP_OPTION_WRITE_BUFFER_SIZE:
    case WINHTTP_OPTION_AUTOLOGON_POLICY: case WINHTTP_OPTION_MAX_CONNS_PER_SERVER: case WINHTTP_OPTION_MAX_CONNS_PER_1_0_SERVER:
    case WINHTTP_OPTION_CODEPAGE: case WINHTTP_OPTION_MAX_HTTP_STATUS_CONTINUE: case WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE:
    case WINHTTP_OPTION_MAX_RESPONSE_DRAIN_SIZE: case WINHTTP_OPTION_WORKER_THREAD_COUNT: case WINHTTP_OPTION_SPN:
    case WINHTTP_OPTION_REJECT_USERPWD_IN_URL: case WINHTTP_OPTION_USE_GLOBAL_SERVER_CREDENTIALS: case WINHTTP_OPTION_UNSAFE_HEADER_PARSING:
    case WINHTTP_OPTION_ASSURED_NON_BLOCKING_CALLBACKS: case WINHTTP_OPTION_DECOMPRESSION: case WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL:
    case WINHTTP_OPTION_REQUEST_PRIORITY: case WINHTTP_OPTION_ENABLETRACING: case WINHTTP_OPTION_RECEIVE_PROXY_CONNECT_RESPONSE:
        hlog("SetOption %lu = %lu accepted", opt, v);
        break;
    default:
        hlog("SetOption %lu not supported", opt);
        ok = FALSE; SetLastError(ERROR_WINHTTP_INVALID_OPTION);
    }
    obj_release(o);
    return ok;
}

BOOL WINAPI WinHttpSetTimeouts(HINTERNET h, int resolve, int conn_to, int send_to, int recv_to)
{
    obj *o = h_get(h, 0);
    if (!o) RET_FALSE(ERROR_INVALID_HANDLE);
    if (resolve < -1 || conn_to < -1 || send_to < -1 || recv_to < -1) { obj_release(o); RET_FALSE(ERROR_INVALID_PARAMETER); }
    o->to_resolve = resolve < 0 ? 0 : resolve; o->to_connect = conn_to < 0 ? 0 : conn_to;
    o->to_send = send_to < 0 ? 0 : send_to; o->to_recv = recv_to < 0 ? 0 : recv_to;
    obj_release(o);
    return TRUE;
}

WINHTTP_STATUS_CALLBACK WINAPI WinHttpSetStatusCallback(HINTERNET h, WINHTTP_STATUS_CALLBACK cb, DWORD flags, DWORD_PTR reserved)
{
    obj *o = h_get(h, 0); WINHTTP_STATUS_CALLBACK old;
    (void)reserved;
    if (!o) { SetLastError(ERROR_INVALID_HANDLE); return WINHTTP_INVALID_STATUS_CALLBACK; }
    old = o->cb; o->cb = cb; o->cbflags = flags;
    obj_release(o);
    return old;
}

/* ------------------------------------------------------------------------------------------- URLs */
static BOOL put_comp(LPWSTR *dst, DWORD *dlen, const WCHAR *src, DWORD n)
{
    if (!*dlen && !*dst) return TRUE;
    if (!*dst) { *dst = (LPWSTR)src; *dlen = n; return TRUE; }
    if (*dlen <= n) { *dlen = n + 1; SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(*dst, src, n * sizeof(WCHAR)); (*dst)[n] = 0; *dlen = n;
    return TRUE;
}
BOOL WINAPI WinHttpCrackUrl(LPCWSTR url, DWORD ulen, DWORD flags, LPURL_COMPONENTS uc)
{
    const WCHAR *p, *s, *e, *host, *he, *at, *colon; DWORD n; BOOL ok = TRUE; WCHAR *dec = NULL;
    if (!url || !uc || uc->dwStructSize != sizeof(URL_COMPONENTS)) RET_FALSE(ERROR_INVALID_PARAMETER);
    n = ulen ? ulen : (DWORD)(int)wcslen(url);
    if (flags & ICU_DECODE) {      /* %XX decoding of the whole URL first */
        DWORD i, o = 0; dec = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
        if (!dec) RET_FALSE(ERROR_NOT_ENOUGH_MEMORY);
        for (i = 0; i < n; i++) {
            if (url[i] == '%' && i + 2 < n && isxdigit(url[i + 1]) && isxdigit(url[i + 2])) {
                WCHAR t[3] = { url[i + 1], url[i + 2], 0 }; dec[o++] = (WCHAR)wcstoul(t, NULL, 16); i += 2;
            } else dec[o++] = url[i];
        }
        dec[o] = 0; url = dec; n = o;
    }
    e = url + n;
    for (s = url; s < e && *s != ':'; s++) ;
    if (s >= e || s + 2 >= e || s[1] != '/' || s[2] != '/') { free(dec); RET_FALSE(ERROR_WINHTTP_UNRECOGNIZED_SCHEME); }
    if (s - url == 4 && !_wcsnicmp(url, L"http", 4)) { uc->nScheme = INTERNET_SCHEME_HTTP; uc->nPort = INTERNET_DEFAULT_HTTP_PORT; }
    else if (s - url == 5 && !_wcsnicmp(url, L"https", 5)) { uc->nScheme = INTERNET_SCHEME_HTTPS; uc->nPort = INTERNET_DEFAULT_HTTPS_PORT; }
    else { free(dec); RET_FALSE(ERROR_WINHTTP_UNRECOGNIZED_SCHEME); }
    ok &= put_comp(&uc->lpszScheme, &uc->dwSchemeLength, url, (DWORD)(s - url));
    host = s + 3;
    for (he = host; he < e && *he != '/' && *he != '?' && *he != '#'; he++) ;
    for (at = he; at > host && at[-1] != '@'; at--) ;
    if (at > host) {           /* user:pass@ */
        const WCHAR *c2;
        for (c2 = host; c2 < at - 1 && *c2 != ':'; c2++) ;
        ok &= put_comp(&uc->lpszUserName, &uc->dwUserNameLength, host, (DWORD)(c2 - host));
        ok &= put_comp(&uc->lpszPassword, &uc->dwPasswordLength, c2 < at - 1 ? c2 + 1 : at - 1, (DWORD)(c2 < at - 1 ? at - 1 - c2 - 1 : 0));
        host = at;
    } else {
        ok &= put_comp(&uc->lpszUserName, &uc->dwUserNameLength, host, 0);
        ok &= put_comp(&uc->lpszPassword, &uc->dwPasswordLength, host, 0);
    }
    for (colon = he; colon > host && colon[-1] != ':' && colon[-1] != ']'; colon--) ;
    if (colon > host && colon[-1] == ':') {
        uc->nPort = (INTERNET_PORT)wcstoul(colon, NULL, 10);
        ok &= put_comp(&uc->lpszHostName, &uc->dwHostNameLength, host, (DWORD)(colon - 1 - host));
    } else ok &= put_comp(&uc->lpszHostName, &uc->dwHostNameLength, host, (DWORD)(he - host));
    p = he;
    {   const WCHAR *q = p; while (q < e && *q != '?' && *q != '#') q++;
        /* build NEXT: a caller that does not ask for the extra info gets it with the path, as on Windows (probes/crackq.c). Without this
         * Edge Update's request ".../names?action=batchupdates" went out without its query: "400, Action cannot be empty", 0x80042190 */
        if (!uc->lpszExtraInfo && !uc->dwExtraInfoLength) q = e;
        ok &= put_comp(&uc->lpszUrlPath, &uc->dwUrlPathLength, p, (DWORD)(q - p));
        ok &= put_comp(&uc->lpszExtraInfo, &uc->dwExtraInfoLength, q, (DWORD)(e - q)); }
    if (dec && ok) {          /* pointers into our decoded copy would dangle: only copies are safe */
        if ((uc->lpszHostName >= dec && uc->lpszHostName <= dec + n) || (uc->lpszUrlPath >= dec && uc->lpszUrlPath <= dec + n)) { /* keep the copy */ }
        else free(dec);
    } else free(dec);
    return ok;
}

BOOL WINAPI WinHttpCreateUrl(LPURL_COMPONENTS uc, DWORD flags, LPWSTR url, LPDWORD len)
{
    WCHAR port[12] = L""; DWORD need; const WCHAR *scheme; int dport;
    (void)flags;
    if (!uc || !len || uc->dwStructSize != sizeof(URL_COMPONENTS) || !uc->lpszHostName) RET_FALSE(ERROR_INVALID_PARAMETER);
    scheme = uc->nScheme == INTERNET_SCHEME_HTTPS ? L"https" : L"http"; dport = uc->nScheme == INTERNET_SCHEME_HTTPS ? 443 : 80;
    if (uc->nPort && uc->nPort != dport) _snwprintf(port, 11, L":%u", uc->nPort);
#define CL(p, l) ((p) ? ((l) ? (DWORD)(l) : (DWORD)(int)wcslen(p)) : 0)
    need = (int)wcslen(scheme) + 3 + CL(uc->lpszUserName, uc->dwUserNameLength) + (uc->lpszUserName ? 1 + (uc->lpszPassword ? 1 + CL(uc->lpszPassword, uc->dwPasswordLength) : 0) : 0)
         + CL(uc->lpszHostName, uc->dwHostNameLength) + (int)wcslen(port) + CL(uc->lpszUrlPath, uc->dwUrlPathLength) + CL(uc->lpszExtraInfo, uc->dwExtraInfoLength);
    if (!url || *len < need + 1) { *len = (need + 1) * sizeof(WCHAR); RET_FALSE(ERROR_INSUFFICIENT_BUFFER); }
    url[0] = 0; wcscat(url, scheme); wcscat(url, L"://");
#define CAT(p, l) do { if (p) { DWORD k_ = CL(p, l), z_ = (int)wcslen(url); memcpy(url + z_, p, k_ * 2); url[z_ + k_] = 0; } } while (0)
    if (uc->lpszUserName) { CAT(uc->lpszUserName, uc->dwUserNameLength); if (uc->lpszPassword) { wcscat(url, L":"); CAT(uc->lpszPassword, uc->dwPasswordLength); } wcscat(url, L"@"); }
    CAT(uc->lpszHostName, uc->dwHostNameLength); wcscat(url, port);
    CAT(uc->lpszUrlPath, uc->dwUrlPathLength); CAT(uc->lpszExtraInfo, uc->dwExtraInfoLength);
    *len = need;
    return TRUE;
}

/* ------------------------------------------------------------------------------------------- time */
static const char *const g_wd[] = { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
static const char *const g_mo[] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
BOOL WINAPI WinHttpTimeFromSystemTime(const SYSTEMTIME *st, LPWSTR out)
{
    char a[64]; int i;
    if (!st || !out || st->wMonth < 1 || st->wMonth > 12 || st->wDayOfWeek > 6) RET_FALSE(ERROR_INVALID_PARAMETER);
    sprintf(a, "%s, %02u %s %04u %02u:%02u:%02u GMT", g_wd[st->wDayOfWeek], st->wDay, g_mo[st->wMonth - 1], st->wYear, st->wHour, st->wMinute, st->wSecond);
    for (i = 0; a[i]; i++) out[i] = a[i];
    out[i] = 0;
    return TRUE;
}
BOOL WINAPI WinHttpTimeToSystemTime(LPCWSTR in, SYSTEMTIME *st)
{
    char a[64], mon[8] = ""; int i, d = 0, y = 0, hh = 0, mm = 0, ss = 0, m; FILETIME ft;
    if (!in || !st) RET_FALSE(ERROR_INVALID_PARAMETER);
    for (i = 0; in[i] && i < 63; i++) a[i] = (char)in[i];
    a[i] = 0;
    {   char *p = a; while (*p && (*p < '0' || *p > '9')) p++;       /* skip the weekday */
        if (sscanf(p, "%d %3s %d %d:%d:%d", &d, mon, &y, &hh, &mm, &ss) < 3 &&
            sscanf(p, "%d-%3s-%d %d:%d:%d", &d, mon, &y, &hh, &mm, &ss) < 3) {
            if (sscanf(a, "%*s %3s %d %d:%d:%d %d", mon, &d, &hh, &mm, &ss, &y) < 6) RET_FALSE(ERROR_INVALID_PARAMETER);   /* asctime */
        } }
    for (m = 0; m < 12; m++) if (!lstrcmpiA(mon, g_mo[m])) break;
    if (m == 12) RET_FALSE(ERROR_INVALID_PARAMETER);
    if (y < 100) y += y < 70 ? 2000 : 1900;
    memset(st, 0, sizeof(*st));
    st->wYear = (WORD)y; st->wMonth = (WORD)(m + 1); st->wDay = (WORD)d; st->wHour = (WORD)hh; st->wMinute = (WORD)mm; st->wSecond = (WORD)ss;
    if (SystemTimeToFileTime(st, &ft)) FileTimeToSystemTime(&ft, st);   /* fills wDayOfWeek */
    return TRUE;
}

/* ------------------------------------------------------------------------------------------- proxy config */
static LPWSTR gwdup(const char *a) { WCHAR *w = a2w(a, -1), *g; int n; if (!w) return NULL; n = ((int)wcslen(w) + 1) * 2; if ((g = (WCHAR *)GlobalAlloc(GMEM_FIXED, n))) memcpy(g, w, n); free(w); return g; }

BOOL WINAPI WinHttpGetIEProxyConfigForCurrentUser(WINHTTP_CURRENT_USER_IE_PROXY_CONFIG *cfg)
{
    HKEY k; DWORD en = 0, sz = sizeof(en), t; char buf[2048];
    if (!cfg) RET_FALSE(ERROR_INVALID_PARAMETER);
    memset(cfg, 0, sizeof(*cfg));
    if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", 0, KEY_READ, &k) != ERROR_SUCCESS)
        return TRUE;                                     /* no IE settings: direct */
    if (RegQueryValueExA(k, "ProxyEnable", NULL, &t, (BYTE *)&en, &sz) == ERROR_SUCCESS && en) {
        sz = sizeof(buf) - 1; if (RegQueryValueExA(k, "ProxyServer", NULL, &t, (BYTE *)buf, &sz) == ERROR_SUCCESS && t == REG_SZ && sz > 1) { buf[sz] = 0; cfg->lpszProxy = gwdup(buf); }
        sz = sizeof(buf) - 1; if (RegQueryValueExA(k, "ProxyOverride", NULL, &t, (BYTE *)buf, &sz) == ERROR_SUCCESS && t == REG_SZ && sz > 1) { buf[sz] = 0; cfg->lpszProxyBypass = gwdup(buf); }
    }
    sz = sizeof(buf) - 1;
    if (RegQueryValueExA(k, "AutoConfigURL", NULL, &t, (BYTE *)buf, &sz) == ERROR_SUCCESS && t == REG_SZ && sz > 1) { buf[sz] = 0; cfg->lpszAutoConfigUrl = gwdup(buf); }
    RegCloseKey(k);
    return TRUE;
}

BOOL WINAPI WinHttpGetDefaultProxyConfiguration(WINHTTP_PROXY_INFO *pi)
{
    char *p, *b;
    if (!pi) RET_FALSE(ERROR_INVALID_PARAMETER);
    memset(pi, 0, sizeof(*pi));
    if (ie_proxy(&p, &b)) { pi->dwAccessType = WINHTTP_ACCESS_TYPE_NAMED_PROXY; pi->lpszProxy = gwdup(p); pi->lpszProxyBypass = b ? gwdup(b) : NULL; free(p); free(b); }
    else pi->dwAccessType = WINHTTP_ACCESS_TYPE_NO_PROXY;
    return TRUE;
}
BOOL WINAPI WinHttpSetDefaultProxyConfiguration(WINHTTP_PROXY_INFO *pi) { (void)pi; return TRUE; }

/* proxy auto-configuration (WPAD / PAC): no script engine - answered like Windows on a network without one */
BOOL WINAPI WinHttpDetectAutoProxyConfigUrl(DWORD flags, LPWSTR *url) { (void)flags; if (url) *url = NULL; RET_FALSE(ERROR_WINHTTP_AUTODETECTION_FAILED); }
BOOL WINAPI WinHttpGetProxyForUrl(HINTERNET h, LPCWSTR url, WINHTTP_AUTOPROXY_OPTIONS *opt, WINHTTP_PROXY_INFO *pi)
{
    (void)h; (void)url;
    if (pi) memset(pi, 0, sizeof(*pi));
    if (opt && (opt->dwFlags & WINHTTP_AUTOPROXY_CONFIG_URL)) RET_FALSE(ERROR_WINHTTP_UNABLE_TO_DOWNLOAD_SCRIPT);
    RET_FALSE(ERROR_WINHTTP_AUTODETECTION_FAILED);
}
DWORD WINAPI WinHttpCreateProxyResolver(HINTERNET h, HINTERNET *res) { (void)h; if (res) *res = NULL; return ERROR_NOT_SUPPORTED; }
DWORD WINAPI WinHttpGetProxyForUrlEx(HINTERNET h, PCWSTR url, WINHTTP_AUTOPROXY_OPTIONS *o, DWORD_PTR ctx) { (void)h; (void)url; (void)o; (void)ctx; return ERROR_NOT_SUPPORTED; }
DWORD WINAPI WinHttpGetProxyResult(HINTERNET h, WINHTTP_PROXY_RESULT *r) { (void)h; (void)r; return ERROR_WINHTTP_INCORRECT_HANDLE_STATE; }
VOID WINAPI WinHttpFreeProxyResult(WINHTTP_PROXY_RESULT *r) { (void)r; }
BOOL WINAPI WinHttpCheckPlatform(void) { return TRUE; }

BOOL WINAPI DllMain(HINSTANCE h, DWORD why, LPVOID r)
{
    (void)r;
    if (why == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(h); InitializeCriticalSection(&g_cs); }
    return TRUE;
}
