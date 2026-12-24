/*
 * rpcasync_ext.c - KernelEx-NG build NEXT: asynchronous RPC, client side (Windows 2000's RpcAsync... and NdrAsyncClientCall).
 *
 * Windows 98's RPCRT4 has only synchronous calls; up to build 215 kexnt answered every asynchronous one with
 * RPC_S_SERVER_UNAVAILABLE. Outlook 2010 connects to an Exchange server with asynchronous calls only (EMSMDB32.DLL, seen with
 * a logging listener on TCP 135: no byte arrived, exception 1722 from the old stub; with Outlook's own "AsyncRPCBits" value at 0 its
 * synchronous path did send).
 *
 * A call in three parts, each where NT does it, so the program's memory is touched only when NT touches it:
 *   - NdrAsyncClientCall, on the caller's thread: the [in] parameters are marshalled into a buffer of ours (the caller may free them after
 *     the call returns) and the call is queued. Bad parameters raise an exception, as on NT. Nothing here waits for the network: connecting and
 *     binding (45 s for an address that does not answer, for ever with a server that accepts and stays silent) is the worker's business, and its errors
 *     arrive as the call's status. (But see context handles below.)
 *   - a worker thread: I_RpcGetBuffer (connects), I_RpcSendReceive, the reply copied into our memory and RPCRT4's buffer - and with it the
 *     connection - given back at once, then the notification the program asked for (event, APC, completion port, window message, callback).
 *   - RpcAsyncCompleteCall: the reply is unmarshalled into the program's [out] parameters. The arguments are kept in a copy.
 * The worker never uses the program's binding handle but one of ours (SHADOW), made from the string binding with the object UUID, the time-out and the
 * authentication the program has set (kex_rpc_auth_note keeps a copy, the program may free its identity). It is made again when one of them has
 * changed; calls made before keep theirs. So the program may change, reset or free its handle at any time and nothing waits. (Not
 * RpcBindingCopy: Windows 98's loses the object UUID of a local binding and reads the authentication identity again.) Over TCP its string has
 * a network option of our own, which TCP ignores: RPCRT4 keeps connections per string, so the workers' connections are never the program's own, and
 * each set of credentials has connections of its own (on shared ones a cancel and a change of credentials let one call in ten reach the server
 * without an identity). The price: a program that mixes both kinds of calls has two connections to the server instead of one.
 * A call on a context handle uses a copy of the context's binding; when that has an identity of the program's, which may be gone, the call gets
 * its buffer in NdrAsyncClientCall from the context's binding itself (the connection is there already as a rule).
 * Not more than YOUNG_MAX calls are started at once; a call stops counting YOUNG_MS after its start, so calls the server holds back (Exchange's and
 * other servers' long waits) never keep others from starting. Each running call has a thread; at THREADS_MAX, or when Windows has no thread
 * left, a call ends with RPC_S_OUT_OF_RESOURCES (1721). Calls on one binding reach the server in the order they were made, as NT's causal order
 * wants: the next one is sent when the one before is answered, but at the latest ORDER_MS after that was sent, so slow and parked calls do not
 * hold the others up (they start ORDER_MS apart). The order of calls that take longer than that is as good as the network's.
 * RpcAsyncCancelCall(abort) completes the call at once with RPC_S_CALL_CANCELLED (1818); what comes later is thrown away. Windows 98's
 * RpcCancelThread always fails (1764), but RPCRT4's TCP transport waits in Winsock 1.1's blocking calls, and those can be ended with
 * the documented means: the worker sets a blocking hook of its own (WSASetBlockingHook, per thread), and for a cancelled call the hook calls
 * WSACancelBlockingCall; RPCRT4 then closes that connection and the worker is free again. While the call still connects or binds that is done
 * at once, and also for a call that was sent. The server drops its context handles with the client's last connection of that association
 * (measured: error 6 afterwards), so calls with context handles have an association apart from the others, and there a cancelled call keeps its
 * connection as long as no other call holds one, at most CTX_MS: never more than one waits. A local (ncalrpc) call cannot be ended: its worker stays until
 * the server answers or ends. Without abort a call that was sent completes when the server answers, as on NT.
 * Who owns what: a call is finished once, by whoever sets `claim` first (the worker or a cancel); only that one writes the status and sends
 * the notification. The worker never reads the program's RPC_ASYNC_STATE, which may be gone after a cancel: what the notification
 * needs is copied when the call starts. The record is counted: one reference for the program's state, one for the queue and the worker,
 * one for each API call at work; its buffer and its claim on the SHADOW go with it.
 * The workers are kexnt's own threads (svcthread_ext.c). An unfinished call keeps the process alive until its notification is done
 * (kex_svc_hold), a worker without one does not.
 * The bytes on the wire are the same as a synchronous call's. The parameters are walked as the public documentation of MIDL's
 * -Oif procedure format strings describes; the types themselves are handled by RPCRT4's own exported Ndr... functions, with the NT 5
 * formats translated as for synchronous calls (ndr5_ext.c). Not supported: pipes, implicit handles, full pointers (the call
 * raises RPC_S_CANNOT_SUPPORT), server-side asynchronous procedures.
 * Test: probes/ndrasync.c.
 */
#include "kexnt_common.h"
#include <rpc.h>
#include <rpcndr.h>

FARPROC kex_prev_impl(const char *dll, const char *name);   /* gdiguard_ext.c */
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
BOOL kex_ndr_client_formats(const void *stub, const void *fmt, const void **nstub, const void **nfmt);   /* ndr5_ext.c */
void kex_svc_busy(BOOL on); void kex_svc_hold(BOOL on);     /* svcthread_ext.c */
BOOL KEXAPI kex_PostQueuedCompletionStatus(HANDLE, DWORD, ULONG_PTR, LPOVERLAPPED);                       /* iocp_ext.c */

typedef unsigned char u8;
#define A_SIGNATURE 0x43595341UL            /* "ASYC" */
#define A_PENDING   997                     /* RPC_S_ASYNC_CALL_PENDING */
#define A_INVALID   1914                    /* RPC_S_INVALID_ASYNC_HANDLE */
#define A_CANCELLED 1818                    /* RPC_S_CALL_CANCELLED */

typedef struct {                            /* RPC_ASYNC_STATE (x86) */
    unsigned int Size; unsigned long Signature; long Lock; unsigned long Flags;
    void *StubInfo, *UserInfo, *volatile RuntimeInfo; unsigned long Event, NotificationType;
    union {
        struct { void *routine; HANDLE thread; } apc;
        struct { HANDLE port; DWORD bytes; DWORD_PTR key; LPOVERLAPPED ov; } ioc;
        struct { HWND wnd; UINT msg; } hwnd;
        HANDLE event; void *routine;
    } u;
} ASTATE;

#define YOUNG_MAX   32
#define YOUNG_MS    250
#define THREADS_MAX 256
#define ORDER_MS    15
#define CTX_MS      120000
enum { Q_NEW, Q_WAIT, Q_START, Q_SENT, Q_OFF };             /* where a call is: not queued, queued, a worker connects, sent, gone (g_qlock) */

typedef struct acall {
    volatile LONG refs, claim, done, told;  /* claim: somebody finishes it; done: finished, status valid; told: the program's handle is not needed any more */
    long status; ASTATE *as;                /* as: handed to the notification, never read */
    ASTATE n;                               /* the notification asked for, as it was when the call started */
    RPC_MESSAGE rpc;                        /* Buffer: ours, the request and later the reply */
    void *mem;                              /* the allocation behind it */
    union { MIDL_STUB_MESSAGE m; u8 room[512]; } s;
    const u8 *params; unsigned nparams; const u8 *types;
    handle_t key, b;                        /* the program's binding handle, for the order of calls only; the one the call goes out on */
    struct shadow *sh; BOOL copy, ctx; DWORD assoc;         /* where b comes from: a shadow, a copy of our own, neither: a context's; context handles in use on this association */
    volatile LONG got;                      /* w is valid */
    RPC_MESSAGE w; long early;              /* RPCRT4's own buffer of the call; error of a buffer asked for by the caller */
    struct acall *next; int where; volatile LONG cut, conn; BOOL tcp; DWORD cut_tick, cut_no, start_tick, sent_tick;
    char ep[80];                            /* "ncalrpc:[name]" */
    HANDLE apc;                             /* our handle of the calling thread */
    u8 args[4];                             /* the program's arguments (StackTop) */
} ACALL;

/* ---------------------------------------------------------------------------------------------- RPCRT4's own functions */
static FARPROC rp(const char *name)
{
    FARPROC f = kex_prev_impl("RPCRT4.DLL", name);
    return f ? f : kex_sysproc("RPCRT4.DLL", name);
}
#define RP(type, name) static type f; if (!f) f = (type)(void *)rp(name)
static void a_raise(DWORD code) { ULONG_PTR a = code; RaiseException(code, EXCEPTION_NONCONTINUABLE, 1, &a); }

typedef void (WINAPI *T_SIZE)(MIDL_STUB_MESSAGE *, u8 *, const u8 *);
typedef u8 *(WINAPI *T_MARSH)(MIDL_STUB_MESSAGE *, u8 *, const u8 *);
typedef u8 *(WINAPI *T_UNM)(MIDL_STUB_MESSAGE *, u8 **, const u8 *, u8);

/* RPCRT4's name for a type format character: Ndr<name>BufferSize / Marshall / Unmarshall */
static const char *fc_name(u8 fc)
{
    switch (fc) {
    case 0x11: case 0x12: case 0x13: case 0x14: return "Pointer";
    case 0x15: case 0x16: return "SimpleStruct";
    case 0x17: case 0x18: return "ConformantStruct";
    case 0x19: return "ConformantVaryingStruct";
    case 0x1a: return "ComplexStruct";
    case 0x1b: return "ConformantArray";
    case 0x1c: return "ConformantVaryingArray";
    case 0x1d: case 0x1e: return "FixedArray";
    case 0x1f: case 0x20: return "VaryingArray";
    case 0x21: return "ComplexArray";
    case 0x22: case 0x23: case 0x24: case 0x25: return "ConformantString";
    case 0x26: case 0x27: case 0x28: case 0x29: return "NonConformantString";
    case 0x2a: return "EncapsulatedUnion";
    case 0x2b: return "NonEncapsulatedUnion";
    case 0x2c: return "ByteCountPointer";
    case 0x2d: case 0x2e: return "XmitOrRepAs";
    case 0x2f: return "InterfacePointer";
    case 0xb1: return "HardStruct";
    case 0xb4: return "UserMarshal";
    }
    return NULL;
}
static FARPROC fc_fn(u8 fc, const char *what)
{
    char n[64]; const char *t = fc_name(fc); FARPROC f = NULL;
    if (t) { lstrcpyA(n, "Ndr"); lstrcatA(n, t); lstrcatA(n, what); f = rp(n); }
    if (!f) { kex_crashnote("asynchronous RPC: a type that is not supported (format character, -, -, -)", fc, 0, 0, 0); a_raise(1764); }
    return f;
}
static unsigned base_size(u8 fc)            /* on the wire; 0: not a base type */
{
    switch (fc) {
    case 0x01: case 0x02: case 0x03: case 0x04: return 1;
    case 0x05: case 0x06: case 0x07: case 0x0d: return 2;       /* an enum of 16 bits takes 4 bytes in memory */
    case 0x08: case 0x09: case 0x0a: case 0x0e: case 0x10: case 0xb8: case 0xb9: return 4;
    case 0x0b: case 0x0c: return 8;
    }
    return 0;
}
#define ALIGN_P(p, n) ((u8 *)(((ULONG_PTR)(p) + (n) - 1) & ~(ULONG_PTR)((n) - 1)))

typedef struct { unsigned attr, off, type; } PARAM;
#define P_IN 0x08
#define P_OUT 0x10
#define P_RET 0x20
#define P_BASE 0x40
#define P_BYVAL 0x80
#define P_REF 0x100
static void get_param(const ACALL *c, unsigned k, PARAM *p)
{
    const u8 *x = c->params + k * 6;
    p->attr = x[0] | x[1] << 8; p->off = x[2] | x[3] << 8; p->type = x[4] | x[5] << 8;
}
/* where a parameter's data is */
static u8 *param_mem(ACALL *c, const PARAM *p)
{
    u8 *a = c->args + p->off;
    if (p->attr & P_BASE) return p->attr & P_REF ? *(u8 **)a : a;
    return p->attr & P_BYVAL ? a : *(u8 **)a;
}

/* [out] only: pointers inside must not hold garbage when the reply is unmarshalled (they would be taken for memory to use) */
static void clear_out(u8 *mem, const u8 *f)
{
    unsigned n;
    if (!mem) return;
    if (f[0] >= 0x11 && f[0] <= 0x14) {
        if (f[1] & 0x08) { n = base_size(f[2]); if (f[2] == 0x0d) n = 4; memset(mem, 0, n); return; }   /* pointer to a base type */
        if (f[1] & 0x10) { *(void **)mem = NULL; return; }                                                   /* pointer to a pointer */
        f += 2; f += *(const short *)f;
    }
    if (f[0] == 0x15 || f[0] == 0x16 || f[0] == 0x1a) memset(mem, 0, *(const unsigned short *)(f + 2));
    else if (f[0] == 0x30) *(void **)mem = NULL;
}

/* ---------------------------------------------------------------------------------------------- the worker */
static LONG g_state_lock;                   /* RuntimeInfo -> record and its count, against a completion on another thread */

/* What the program has set with RpcBindingSetAuthInfo...: the same contents are kept once. After a context handle was opened with it for good, because
 * RPCRT4's binding inside the context handle keeps the pointer to the identity. */
typedef struct { void *User; unsigned long UserLength; void *Domain; unsigned long DomainLength; void *Password; unsigned long PasswordLength, Flags; } IDENT;   /* SEC_WINNT_AUTH_IDENTITY */
typedef struct auth { struct auth *next; LONG refs; DWORD no; unsigned size; int kind; unsigned long lvl, svc, az; BOOL own; void *spn, *id, *qos; union { IDENT i; } i; DWORD q[4]; u8 data[4]; } AUTH;
typedef struct bauth { struct bauth *next; handle_t b; AUTH *a; } BAUTH;        /* which handle has which */
typedef struct shadow { struct shadow *next; LONG refs; handle_t key, h; AUTH *a; DWORD no; UUID obj; unsigned int tmo; BOOL ctx; char str[1]; } SHADOW;
static LONG g_bind_lock; static DWORD g_auth_no; static AUTH *g_auth; static BAUTH *g_bauth; static SHADOW *g_shadow;       /* g_bind_lock guards the lists; RPCRT4 is never called under it */
long kex_rpc_auth_apply(int kind, void *b, void *spn, unsigned long lvl, unsigned long svc, void *id, unsigned long az, void *qos);      /* rpc_ext.c */

static void auth_release(AUTH *a)
{
    AUTH **e; volatile u8 *p; unsigned n;
    if (!a) return;
    kex_spin_acquire(&g_bind_lock);
    if (--a->refs) a = NULL;
    else { for (e = &g_auth; *e && *e != a; e = &(*e)->next) ; if (*e) *e = a->next; }
    InterlockedExchange(&g_bind_lock, 0);
    if (!a) return;
    for (p = a->data, n = a->size; n; n--) *p++ = 0;                             /* a password was in it */
    HeapFree(GetProcessHeap(), 0, a);
}
static AUTH *auth_new(int kind, void *spn, unsigned long lvl, unsigned long svc, void *id, unsigned long az, void *qos)
{
    AUTH *a, *x; IDENT o; unsigned n, w = 0, ls; u8 *d;
    BOOL nt = svc == 9 || svc == 10 || svc == 16 || svc == 0xffffffffUL, wide = !(kind & 1);
    memset(&o, 0, sizeof(o));
    if (id && nt && !IsBadReadPtr(id, sizeof(o))) {
        o = *(IDENT *)id; w = o.Flags == 2 ? 2 : o.Flags == 1 ? 1 : 0;
        if (o.UserLength > 1024 || o.DomainLength > 1024 || o.PasswordLength > 1024) w = 0;
        if (!o.User) o.UserLength = 0; if (!o.Domain) o.DomainLength = 0; if (!o.Password) o.PasswordLength = 0;
        if (w && ((o.User && IsBadReadPtr(o.User, o.UserLength * w)) || (o.Domain && IsBadReadPtr(o.Domain, o.DomainLength * w)) || (o.Password && IsBadReadPtr(o.Password, o.PasswordLength * w)))) w = 0;
    }
    ls = !spn ? 0 : wide ? (lstrlenW((LPCWSTR)spn) + 1) * 2 : lstrlenA((LPCSTR)spn) + 1;
    n = ls + (w ? (o.UserLength + o.DomainLength + o.PasswordLength + 3) * w : 0) + 8;
    if (!(a = (AUTH *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*a) + n))) return NULL;
    a->refs = 1; a->size = n; a->kind = kind; a->lvl = lvl; a->svc = svc; a->az = az; a->own = !id || w; d = (u8 *)(((ULONG_PTR)a->data + 1) & ~(ULONG_PTR)1);
    if (spn) { a->spn = d; memcpy(d, spn, ls); d += ls; if (w == 2 && (ls & 1)) d++; }
    if (w) {
        a->i.i = o;
        if (o.User) { a->i.i.User = d; memcpy(d, o.User, o.UserLength * w); d += (o.UserLength + 1) * w; }
        if (o.Domain) { a->i.i.Domain = d; memcpy(d, o.Domain, o.DomainLength * w); d += (o.DomainLength + 1) * w; }
        if (o.Password) { a->i.i.Password = d; memcpy(d, o.Password, o.PasswordLength * w); }
        a->id = &a->i.i;
    } else a->id = id;
    if (qos && !IsBadReadPtr(qos, 16)) { memcpy(a->q, qos, 16); a->q[0] = 1; a->qos = a->q; }                    /* RPC_SECURITY_QOS, version 1 */
    kex_spin_acquire(&g_bind_lock);
    for (x = g_auth; x; x = x->next)
        if (x->size == n && x->kind == kind && x->lvl == lvl && x->svc == svc && x->az == az && !x->spn == !spn && !x->id == !id && x->own == a->own && !x->qos == !a->qos && !memcmp(x->q, a->q, 16)
            && (w ? x->i.i.UserLength == o.UserLength && x->i.i.DomainLength == o.DomainLength && x->i.i.PasswordLength == o.PasswordLength && x->i.i.Flags == o.Flags
                    && !x->i.i.User == !o.User && !x->i.i.Domain == !o.Domain && !x->i.i.Password == !o.Password : x->id == a->id)
            && !memcmp(x->data, a->data, n)) break;
    if (x) x->refs++; else { a->no = ++g_auth_no; a->next = g_auth; g_auth = a; }
    InterlockedExchange(&g_bind_lock, 0);
    if (!x) return a;
    memset(a->data, 0, n); HeapFree(GetProcessHeap(), 0, a);
    return x;
}
/* with a reference */
static AUTH *auth_of(handle_t b)
{
    BAUTH *x; AUTH *a = NULL;
    kex_spin_acquire(&g_bind_lock);
    for (x = g_bauth; x; x = x->next) if (x->b == b) { if ((a = x->a) != NULL) a->refs++; break; }
    InterlockedExchange(&g_bind_lock, 0);
    return a;
}
static void auth_put(handle_t b, AUTH *a)   /* takes the reference; NULL: none */
{
    BAUTH **e, *x, *n = a ? (BAUTH *)HeapAlloc(GetProcessHeap(), 0, sizeof(*n)) : NULL;
    if (a && !n) { auth_release(a); a = NULL; }
    kex_spin_acquire(&g_bind_lock);
    for (e = &g_bauth; *e && (*e)->b != b; e = &(*e)->next) ;
    if ((x = *e) != NULL) *e = x->next;
    if (n) { n->b = b; n->a = a; n->next = g_bauth; g_bauth = n; }
    InterlockedExchange(&g_bind_lock, 0);
    if (x) { auth_release(x->a); HeapFree(GetProcessHeap(), 0, x); }
}
/* rpc_ext.c: the program has set the authentication of a handle. kind: 0 ExW, 1 ExA, 2 W, 3 A */
void kex_rpc_auth_note(int kind, void *b, void *spn, unsigned long lvl, unsigned long svc, void *id, unsigned long az, void *qos)
{
    auth_put((handle_t)b, svc && lvl != 1 /* RPC_C_AUTHN_LEVEL_NONE */ ? auth_new(kind, spn, lvl, svc, id, az, qos) : NULL);
}
static void shadow_release(SHADOW *s)
{
    typedef long (WINAPI *T)(handle_t *); RP(T, "RpcBindingFree"); LONG n;
    if (!s) return;
    kex_spin_acquire(&g_bind_lock); n = --s->refs; InterlockedExchange(&g_bind_lock, 0);
    if (n) return;
    if (f && s->h) f(&s->h);
    auth_release(s->a);
    HeapFree(GetProcessHeap(), 0, s);
}
/* no new calls with the shadows of a handle (but the one in `keep`) */
static void shadow_drop(handle_t key, int ctx, const SHADOW *keep)
{
    SHADOW **e, *s;
    do {
        kex_spin_acquire(&g_bind_lock);
        for (e = &g_shadow; (s = *e) != NULL && !(s->key == key && s != keep && (ctx < 0 || s->ctx == ctx)); e = &s->next) ;
        if (s) *e = s->next;
        InterlockedExchange(&g_bind_lock, 0);
        shadow_release(s);
    } while (s);
}
static BOOL is_tcp(const char *s)
{
    return (s[0] | 32) == 'n' && (s[1] | 32) == 'c' && (s[2] | 32) == 'a' && (s[3] | 32) == 'c' && (s[4] | 32) == 'n' && s[5] == '_' && (s[6] | 32) == 'i';
}
/* A call was cancelled while it connected and logged in. RPCRT4 tries once more inside the same I_RpcGetBuffer, takes a connection another call has just
 * made for the same string and spoils its login (measured: an alter_context with an empty NTLM message, the next call without a user). So calls
 * made from now on with these credentials get connections of their own. */
static void auth_renew(AUTH *a)
{
    if (!a) return;
    kex_spin_acquire(&g_bind_lock); a->no = ++g_auth_no; InterlockedExchange(&g_bind_lock, 0);
}
/* the handle for a call on the program's handle `key` (str: its string without the object UUID), with a reference; NULL: it cannot be made */
static SHADOW *shadow_of(handle_t key, const char *str, BOOL ctx)
{
    typedef long (WINAPI *T_FROM)(const char *, handle_t *); typedef long (WINAPI *T_IO)(handle_t, UUID *); typedef long (WINAPI *T_IT)(handle_t, unsigned int *); typedef long (WINAPI *T_ST)(handle_t, unsigned int);
    static T_FROM from; static T_IO io, so; static T_IT it; static T_ST st; static const UUID nil; SHADOW *s, *n; UUID obj = nil; unsigned int tmo = 5 /* RPC_C_BINDING_DEFAULT_TIMEOUT */; AUTH *a; char *t; const char *e; int l = lstrlenA(str);
    if (!from) { io = (T_IO)(void *)rp("RpcBindingInqObject"); so = (T_IO)(void *)rp("RpcBindingSetObject"); it = (T_IT)(void *)rp("RpcMgmtInqComTimeout"); st = (T_ST)(void *)rp("RpcMgmtSetComTimeout"); from = (T_FROM)(void *)rp("RpcBindingFromStringBindingA"); }
    if (!from || !io || !so || !it || !st) return NULL;
    if (io(key, &obj)) obj = nil;
    if (it(key, &tmo)) tmo = 5;
    a = auth_of(key);
    kex_spin_acquire(&g_bind_lock);
    for (s = g_shadow; s; s = s->next) if (s->key == key && s->ctx == ctx && s->a == a && s->no == (a ? a->no : 0) && s->tmo == tmo && !memcmp(&s->obj, &obj, sizeof(obj)) && !lstrcmpA(s->str, str)) { s->refs++; break; }
    InterlockedExchange(&g_bind_lock, 0);
    if (s) { auth_release(a); return s; }
    if (a && !a->own) { auth_release(a); return NULL; }                          /* an identity of a kind not known here */
    if (!(n = (SHADOW *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*n) + l)) || !(t = (char *)HeapAlloc(GetProcessHeap(), 0, l + 64))) { if (n) HeapFree(GetProcessHeap(), 0, n); auth_release(a); return NULL; }
    n->refs = 2; n->key = key; n->a = a; n->no = a ? a->no : 0; n->obj = obj; n->tmo = tmo; n->ctx = ctx; lstrcpyA(n->str, str);
    lstrcpyA(t, str);
    if (is_tcp(str)) {
        e = l && t[l - 1] == ']' ? "" : "[";
        if (!*e) t[l - 1] = 0;
        lstrcatA(t, e); lstrcatA(t, ",kexnt=");
        {   char d[12]; int k = 11; DWORD v = n->no; d[11] = 0; do d[--k] = (char)('0' + v % 10); while (v /= 10); lstrcatA(t, d + k); }
        lstrcatA(t, ctx ? "c]" : "]");
    }
    if (from(t, &n->h)) n->h = NULL;
    HeapFree(GetProcessHeap(), 0, t);
    if (!n->h || (memcmp(&obj, &nil, sizeof(nil)) && so(n->h, &obj)) || (tmo != 5 && st(n->h, tmo))
        || (a && kex_rpc_auth_apply(a->kind, n->h, a->spn ? a->spn : a->svc == 10 ? (a->kind & 1 ? (void *)"server" : (void *)L"server") : NULL, a->lvl, a->svc, a->id, a->az, a->qos))) { n->refs = 1; shadow_release(n); return NULL; }
    shadow_drop(key, ctx, NULL);
    kex_spin_acquire(&g_bind_lock); n->next = g_shadow; g_shadow = n; InterlockedExchange(&g_bind_lock, 0);
    return n;
}
long KEXAPI kex_RpcBindingFree(handle_t *b)
{
    typedef long (WINAPI *T)(handle_t *); static T f; handle_t h = b ? *b : NULL; long r;
    if (!f && !(f = (T)(void *)kex_prev_impl("RPCRT4.DLL", "RpcBindingFree"))) return 1764;
    if (h && (g_shadow || g_bauth)) { shadow_drop(h, -1, NULL); auth_put(h, NULL); }         /* before: the value may be given out again */
    r = f(b);
    return r;
}
/* the end point is looked up again by the next call */
long KEXAPI kex_RpcBindingReset(handle_t b)
{
    typedef long (WINAPI *T)(handle_t); static T f;
    if (!f && !(f = (T)(void *)kex_prev_impl("RPCRT4.DLL", "RpcBindingReset"))) return 1764;
    if (g_shadow) shadow_drop(b, -1, NULL);
    return f(b);
}
long KEXAPI kex_RpcBindingCopy(handle_t b, handle_t *to)
{
    typedef long (WINAPI *T)(handle_t, handle_t *); static T f; long r;
    if (!f && !(f = (T)(void *)kex_prev_impl("RPCRT4.DLL", "RpcBindingCopy"))) return 1764;
    if (!(r = f(b, to)) && g_bauth) auth_put(*to, auth_of(b));
    return r;
}

static void call_release(ACALL *c)
{
    typedef long (WINAPI *T)(handle_t *); RP(T, "RpcBindingFree"); typedef long (WINAPI *T_FB)(RPC_MESSAGE *); static T_FB freeb;
    if (InterlockedDecrement(&c->refs)) return;
    if (c->got) { if (!freeb) freeb = (T_FB)(void *)rp("I_RpcFreeBuffer"); if (freeb) freeb(&c->w); }
    if (c->copy && f) f(&c->b);
    shadow_release(c->sh);
    if (c->apc) CloseHandle(c->apc);
    if (c->mem) HeapFree(GetProcessHeap(), 0, c->mem);
    HeapFree(GetProcessHeap(), 0, c);
}
/* the call's message buffer: 8-byte aligned, the types are aligned by address */
static BOOL buf_new(ACALL *c, unsigned n)
{
    void *p = HeapAlloc(GetProcessHeap(), 0, n + 16);
    if (!p) return FALSE;
    if (c->mem) HeapFree(GetProcessHeap(), 0, c->mem);
    c->mem = p; c->rpc.Buffer = ALIGN_P(p, 8); c->rpc.BufferLength = n;
    return TRUE;
}
typedef struct { void *routine; ASTATE *as; } APCJOB;
typedef void (WINAPI *T_NOTIFY)(ASTATE *, void *, unsigned);
static VOID CALLBACK apc_run(ULONG_PTR p)
{
    APCJOB j = *(APCJOB *)p;
    HeapFree(GetProcessHeap(), 0, (void *)p);
    ((T_NOTIFY)j.routine)(j.as, NULL, 0 /* RpcCallComplete */);
}
/* An exception on its way through one of our functions: give the call record back when the stack is unwound. */
typedef struct { void *next, *handler; ACALL *c; } CLEANUP;
static EXCEPTION_DISPOSITION __cdecl cleanup_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *ctx, void *disp)
{
    CLEANUP *g = (CLEANUP *)frame; ACALL *c = g->c;
    if ((r->ExceptionFlags & 6 /* unwinding */) && c) { g->c = NULL; call_release(c); }
    return ExceptionContinueSearch;
}
static __inline void cleanup_push(CLEANUP *g)
{
    void *old; __asm__ volatile("movl %%fs:0, %0" : "=r"(old));
    g->next = old; g->handler = (void *)cleanup_handler;
    __asm__ volatile("movl %0, %%fs:0" : : "r"(g) : "memory");
}
static __inline void cleanup_pop(CLEANUP *g) { __asm__ volatile("movl %0, %%fs:0" : : "r"(g->next) : "memory"); }

/* build NEXT: Windows 98's RPCRT4 raises some errors instead of returning them, where NT's functions of the same name return a status: error 6
 * for a local end point whose server was ended while another client was still connected to it. In a worker nobody could catch that, and the
 * whole program ended. rpc_guarded calls f(m) and returns such a status (a code below 0x10000); real faults go on as before. */
long __cdecl rpc_guarded(void *f, void *m);
void *rpc_unwind;                           /* KERNEL32's RtlUnwind; none: nothing is caught */
__asm__(".text\n.globl _rpc_guarded\n_rpc_guarded:\n"
    "pushl %ebp\nmovl %esp,%ebp\npushl %ebx\npushl %esi\npushl %edi\npushl $_rpc_guard_eh\npushl %fs:0\nmovl %esp,%fs:0\n"
    "pushl 12(%ebp)\ncall *8(%ebp)\n"
    "1: movl -20(%ebp),%ecx\nmovl %ecx,%fs:0\nleal -12(%ebp),%esp\npopl %edi\npopl %esi\npopl %ebx\npopl %ebp\nret\n"
    "_rpc_guard_eh:\n"                      /* cdecl (record, frame, context, dispatcher) */
    "movl 4(%esp),%eax\ntestl $6,4(%eax)\njnz 3f\ncmpl $0,(%eax)\nje 3f\ncmpl $0xffff,(%eax)\nja 3f\ncmpl $0,_rpc_unwind\nje 3f\n"
    "movl 8(%esp),%ebx\nmovl (%eax),%esi\npushl %esi\npushl %ebx\n"
    "pushl $0\npushl %eax\npushl $2f\npushl %ebx\ncall *_rpc_unwind\n"
    "2: popl %ebx\npopl %eax\norl $0x10000,%eax\nleal 20(%ebx),%ebp\njmp 1b\n"
    "3: movl $1,%eax\nret\n");               /* a raised status comes back with bit 16 set */
static long rpc_call(void *f, void *m, BOOL connecting)
{
    long r;
    if (!rpc_unwind) rpc_unwind = (void *)kex_sysproc("KERNEL32.DLL", "RtlUnwind");
    r = rpc_guarded(f, m);
    if ((r & 0xFFFF0000) != 0x10000) return r;
    r &= 0xFFFF;
    return r == 6 && connecting ? 1722 : r;     /* nothing sent yet, so not a server's "unknown context handle": that server is gone, RPC_S_SERVER_UNAVAILABLE as on NT */
}

/* The call is finished: FALSE when it was already. Once `done` is set another thread may complete the call and free the RPC_ASYNC_STATE and
 * the event or port; RpcAsyncCompleteCall waits for `told` first. A callback completes the call itself, so nothing waits for it. */
static BOOL call_finish(ACALL *c, long status)
{
    ASTATE *as = c->as; const ASTATE *n = &c->n;
    if (InterlockedExchange((LONG *)&c->claim, 1)) return FALSE;
    c->status = status;
    if (n->NotificationType != 1 && n->NotificationType != 3) c->told = 1;
    InterlockedExchange((LONG *)&c->done, 1);
    switch (n->NotificationType) {
    case 1: SetEvent(n->u.event); break;
    case 2: {
        APCJOB *j = (APCJOB *)HeapAlloc(GetProcessHeap(), 0, sizeof(*j));
        HANDLE t = n->u.apc.thread ? n->u.apc.thread : c->apc;
        if (j) { j->routine = n->u.apc.routine; j->as = as; if (!t || !QueueUserAPC(apc_run, t, (ULONG_PTR)j)) HeapFree(GetProcessHeap(), 0, j); }
        break; }
    case 3: kex_PostQueuedCompletionStatus(n->u.ioc.port, n->u.ioc.bytes, n->u.ioc.key, n->u.ioc.ov); break;
    case 4: {
        typedef BOOL (WINAPI *T)(HWND, UINT, WPARAM, LPARAM); T f = (T)(void *)kex_sysproc("USER32.DLL", "PostMessageA");
        if (f) f(n->u.hwnd.wnd, n->u.hwnd.msg, 0, (LPARAM)as);
        break; }
    case 5: if (n->u.routine) { kex_svc_busy(TRUE); kex_svc_hold(FALSE); ((T_NOTIFY)n->u.routine)(as, NULL, 0); kex_svc_busy(FALSE); return TRUE; } break;
    }
    InterlockedExchange((LONG *)&c->told, 1);
    kex_svc_hold(FALSE);                                        /* taken by NdrAsyncClientCall; for a callback the thread itself took over */
    return TRUE;
}
/* ---------------------------------------------------------------------------------------------- a local server that is not there */
/* NT says "server unavailable" at once for a local (ncalrpc) end point nobody listens on; Windows 98's RPCRT4 looks 15 times, 400 ms
 * apart (6 seconds, measured). .NET 4's WPF asks its font cache service that way, which cannot exist here. So an end point that
 * was not there last time is first asked whether a server listens (RpcMgmtIsServerListening, on another thread, for at most 1.5 s): one that has
 * been started meanwhile answers in milliseconds and gets the call. The first call to an end point, and every call to one that was there,
 * goes the full way, so a live server that is slow or busy is never taken for a missing one. */
typedef struct { volatile LONG refs, done; long r; handle_t h; HANDLE ev; } LISTENQ;
static char g_gone[8][80];                  /* end points whose last call ended with 1722 */
static LONG g_gone_lock, g_gone_next;
static BOOL gone(const char *ep, int set)   /* set: 1 it is, 0 it is not, -1 only ask */
{
    int i; BOOL r = FALSE;
    if (!ep[0]) return FALSE;
    kex_spin_acquire(&g_gone_lock);
    for (i = 0; i < 8; i++) if (!lstrcmpA(g_gone[i], ep)) { r = TRUE; if (!set) g_gone[i][0] = 0; }
    if (set == 1 && !r) lstrcpyA(g_gone[g_gone_next++ & 7], ep);
    InterlockedExchange(&g_gone_lock, 0);
    return r;
}
static void lq_release(LISTENQ *q)
{
    typedef long (WINAPI *T)(handle_t *); RP(T, "RpcBindingFree");
    if (InterlockedDecrement(&q->refs)) return;
    if (f && q->h) f(&q->h);
    if (q->ev) CloseHandle(q->ev);
    HeapFree(GetProcessHeap(), 0, q);
}
static DWORD WINAPI lq_thread(LPVOID a)
{
    typedef long (WINAPI *T)(handle_t); RP(T, "RpcMgmtIsServerListening"); LISTENQ *q = (LISTENQ *)a;
    q->r = f ? rpc_call((void *)f, q->h, TRUE) : 0;
    q->done = 1; SetEvent(q->ev);
    lq_release(q);
    return 0;
}
static BOOL still_gone(const char *ep)
{
    typedef long (WINAPI *T)(const char *, handle_t *); RP(T, "RpcBindingFromStringBindingA"); LISTENQ *q; HANDLE th; BOOL r;
    if (!f || !(q = (LISTENQ *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*q)))) return FALSE;
    q->refs = 2;
    if (f(ep, &q->h)) q->h = NULL;
    if (!q->h || !(q->ev = CreateEventA(NULL, TRUE, FALSE, NULL)) || !(th = kex_service_thread(0x10000, lq_thread, q, 0, NULL))) { q->refs = 1; lq_release(q); return FALSE; }
    CloseHandle(th);
    WaitForSingleObject(q->ev, 1500);
    r = !q->done || q->r == 1722;                                              /* RPC_S_SERVER_UNAVAILABLE */
    lq_release(q);
    return r;
}

/* ---------------------------------------------------------------------------------------------- the queue and the workers */
static LONG g_qlock;
static ACALL *g_q, *g_run;                  /* waiting, in order of the calls; at work */
static int g_threads, g_idle, g_coming, g_poll;             /* workers; those that wait, those on their way to the queue; those of the waiting that look again by themselves */
static HANDLE g_work;                       /* semaphore: wakes one that waits */
static struct { DWORD tid; ACALL *c; } g_me[THREADS_MAX];   /* a worker's call: written by that worker only, once it has its place */
static BOOL (WINAPI *g_ws_cancel)(void);
static void pump(void);
static int g_late;                          /* a thread looks after calls that wait although all workers are busy */
static DWORD WINAPI late(LPVOID p)
{
    BOOL on;
    (void)p;
    do {
        Sleep(YOUNG_MS / 2); pump();
        kex_spin_acquire(&g_qlock); if (!(on = g_q && g_threads >= THREADS_MAX)) g_late = 0; InterlockedExchange(&g_qlock, 0);
    } while (on);
    return 0;
}

/* under g_qlock: is there room for one more start? */
static BOOL room(int coming)
{
    const ACALL *x; int n = coming; DWORD now = GetTickCount();
    for (x = g_run; x && n < YOUNG_MAX; x = x->next) if (x->where != Q_OFF && now - x->start_tick < YOUNG_MS) n++;
    return n < YOUNG_MAX;
}
/* under g_qlock: may this one start? Not while one made before it on the same binding waits or is not sent yet */
static BOOL may_start(const ACALL *c)
{
    const ACALL *x;
    for (x = g_q; x && x != c; x = x->next) if (x->key == c->key) return FALSE;
    for (x = g_run; x; x = x->next) if (x->key == c->key && x->where == Q_START && !x->claim) return FALSE;
    return TRUE;
}
/* a call on the same binding was sent a moment ago and has no answer yet */
static BOOL before_us(const ACALL *c)
{
    const ACALL *x; BOOL r = FALSE;
    kex_spin_acquire(&g_qlock);
    for (x = g_run; x && !r; x = x->next) r = x != c && x->key == c->key && x->where == Q_SENT && !x->claim && GetTickCount() - x->sent_tick < ORDER_MS;
    InterlockedExchange(&g_qlock, 0);
    return r;
}
static void unlink_call(ACALL **list, ACALL *c)
{
    for (; *list; list = &(*list)->next) if (*list == c) { *list = c->next; c->next = NULL; return; }
}
static void set_sent(ACALL *c)
{
    kex_spin_acquire(&g_qlock);
    c->sent_tick = GetTickCount(); c->conn = 1;
    if (c->where == Q_START) c->where = Q_SENT;
    InterlockedExchange(&g_qlock, 0);
    pump();
}
/* does another call hold a connection of this association, so that this one's is not the last? Of several cancelled ones the newest stays */
static BOOL other_conn(const ACALL *c)
{
    const ACALL *x; BOOL r = FALSE;
    kex_spin_acquire(&g_qlock);
    for (x = g_run; x && !r; x = x->next) r = x != c && x->assoc == c->assoc && x->conn && (!x->cut || !c->conn || x->cut_no > c->cut_no);
    InterlockedExchange(&g_qlock, 0);
    return r;
}
/* Winsock 1.1 calls this every 5 ms while a blocking call of this thread waits, the first time after half a second (measured) */
static BOOL WINAPI ws_hook(void)
{
    DWORD me = GetCurrentThreadId(); int i; ACALL *c;
    for (i = 0; i < THREADS_MAX; i++) if (g_me[i].tid == me) {
        if (!(c = g_me[i].c)) break;
        if (c->cut && (!c->assoc || GetTickCount() - c->cut_tick >= CTX_MS || other_conn(c))) g_ws_cancel();
        break;
    }
    return FALSE;
}
static void ws_hook_set(void)
{
    static int (WINAPI *start)(WORD, void *); static FARPROC (WINAPI *set)(FARPROC); static LONG once; static int ok; static LONG lk; u8 data[600];
    HMODULE h;
    kex_spin_acquire(&lk);
    if (!once) {
        once = 1;
        if ((h = LoadLibraryA("WSOCK32.DLL")) != NULL) {
            *(FARPROC *)&start = GetProcAddress(h, (LPCSTR)115); *(FARPROC *)&set = GetProcAddress(h, (LPCSTR)109);   /* WSAStartup, WSASetBlockingHook */
            *(FARPROC *)&g_ws_cancel = GetProcAddress(h, (LPCSTR)113);                                                /* WSACancelBlockingCall */
            ok = start && set && g_ws_cancel && !start(0x101, data);
        }
    }
    InterlockedExchange(&lk, 0);
    if (ok) set((FARPROC)(void *)ws_hook);
}

/* RPCRT4's buffer for the request: this connects and binds */
static long get_buffer(ACALL *c)
{
    typedef long (WINAPI *T)(RPC_MESSAGE *); RP(T, "I_RpcGetBuffer"); long r;
    if (!f) return 1764;
    c->w = c->rpc; c->w.Handle = c->b; c->w.Buffer = NULL; c->w.ReservedForRuntime = NULL;
    if ((r = rpc_call((void *)f, &c->w, TRUE)) != 0) return r;
    memcpy(c->w.Buffer, c->rpc.Buffer, c->rpc.BufferLength); c->w.BufferLength = c->rpc.BufferLength;
    InterlockedExchange((LONG *)&c->got, 1);
    return 0;
}
static long call_run(ACALL *c)
{
    typedef long (WINAPI *T)(RPC_MESSAGE *); static T freeb; long r; RP(T, "I_RpcSendReceive");
    if (!freeb) freeb = (T)(void *)rp("I_RpcFreeBuffer");
    if (!f || !freeb) return 1764;
    if (c->early) return c->early;
    if (!c->got) {
        if (gone(c->ep, -1)) { if (still_gone(c->ep)) return 1722; gone(c->ep, 0); }
        if (c->claim) return A_CANCELLED;
        r = get_buffer(c);
    } else r = 0;
    if (!r) {
        if (c->claim) return A_CANCELLED;                       /* call_release gives the buffer back */
        while (before_us(c)) Sleep(1);
        set_sent(c);
        c->got = 0;                                             /* I_RpcSendReceive gives it back itself when it fails */
        r = rpc_call((void *)f, &c->w, FALSE);
        if (!r) {
            if (!c->claim) {
                if (buf_new(c, c->w.BufferLength)) { memcpy(c->rpc.Buffer, c->w.Buffer, c->w.BufferLength); c->rpc.DataRepresentation = c->w.DataRepresentation; }
                else r = 14;
            }
            freeb(&c->w);
        }
    }
    if (r == 1722) gone(c->ep, 1);
    return r == (long)0xC0000005 ? 998 : r;                    /* the server's fault, as RpcRaiseException reports it to a synchronous caller */
}
static DWORD WINAPI worker(LPVOID arg)
{
    DWORD me = GetCurrentThreadId(), since = 0; int i, at = -1, more; ACALL *c; long r; BOOL hook = FALSE, polls = FALSE;
    (void)arg;
    kex_spin_acquire(&g_qlock);
    for (i = 0; i < THREADS_MAX && at < 0; i++) if (!g_me[i].tid) { at = i; g_me[i].c = NULL; g_me[i].tid = me; }
    InterlockedExchange(&g_qlock, 0);
    for (;;) {
        kex_spin_acquire(&g_qlock);
        g_coming--;
        more = polls;
        if (polls) { polls = FALSE; g_poll--; }
        i = room(0);
        for (c = i ? g_q : NULL; c && !may_start(c); c = c->next) ;
        if (c) { unlink_call(&g_q, c); c->next = g_run; g_run = c; c->where = Q_START; c->start_tick = GetTickCount(); }
        else { g_idle++; if (g_q && !i) { polls = TRUE; g_poll++; } }           /* no room now: there is when the calls at work have become old */
        InterlockedExchange(&g_qlock, 0);
        if (!c) {
            if (!since) since = GetTickCount() | 1;
            if (WaitForSingleObject(g_work, polls ? 30 : 5000) == WAIT_OBJECT_0) continue;
            kex_spin_acquire(&g_qlock);
            if (g_idle <= 0) {                                   /* somebody has just counted on us */
                InterlockedExchange(&g_qlock, 0);
                WaitForSingleObject(g_work, INFINITE);
                continue;
            }
            g_idle--;
            if (GetTickCount() - since >= 5000 && !g_q) {
                if (polls) g_poll--;
                g_threads--; if (at >= 0) g_me[at].tid = 0;
                InterlockedExchange(&g_qlock, 0);
                return 0;
            }
            g_coming++;
            InterlockedExchange(&g_qlock, 0);
            continue;
        }
        since = 0;
        if (more) pump();                                        /* the next one that has waited for room */
        if (at >= 0) g_me[at].c = c;
        if (c->tcp && !hook) { ws_hook_set(); hook = TRUE; }
        r = call_run(c);
        if (c->sh && (r == 1722 || r == 1726 || r == 1727)) shadow_drop(c->sh->key, c->sh->ctx, NULL);      /* the server is gone: the next call looks for its end point again */
        if (at >= 0) g_me[at].c = NULL;
        kex_spin_acquire(&g_qlock);
        unlink_call(&g_run, c); c->where = Q_OFF;
        InterlockedExchange(&g_qlock, 0);
        if (c->n.NotificationType == 5) pump();                  /* its routine may take long: another worker for the next call */
        call_finish(c, r);
        call_release(c);
        kex_spin_acquire(&g_qlock);
        g_coming++;
        InterlockedExchange(&g_qlock, 0);
    }
}
/* enough workers for the calls that may start, and one that looks again when there is no room for them now */
static void pump(void)
{
    ACALL *c, *first; int n, make; HANDLE t;
    for (;;) {
        kex_spin_acquire(&g_qlock);
        for (n = 0, make = 0, first = NULL, c = g_q; c && n <= g_coming; c = c->next) if (may_start(c)) { n++; if (!first) first = c; }
        c = NULL;
        if (n > g_coming && (room(g_coming) || (!g_poll && !g_coming))) {
            if (g_idle) { g_idle--; g_coming++; make = 1; }
            else if (g_threads < THREADS_MAX) { g_threads++; g_coming++; make = 2; }
            else if (!g_coming && room(YOUNG_MAX - 1)) { c = first; unlink_call(&g_q, c); c->where = Q_OFF; }     /* every worker has long been waiting for a server */
            else if (!g_late) { g_late = 1; make = 3; }
        }
        InterlockedExchange(&g_qlock, 0);
        if (c) { call_finish(c, 1721); call_release(c); continue; }
        if (!make) return;
        if (make == 3) { if ((t = kex_service_thread(0x10000, late, NULL, 0, NULL)) != NULL) CloseHandle(t); else g_late = 0; return; }
        if (make == 1) { ReleaseSemaphore(g_work, 1, NULL); continue; }
        if ((t = kex_service_thread(0x10000, worker, NULL, 0, NULL)) != NULL) { CloseHandle(t); continue; }
        kex_spin_acquire(&g_qlock);
        g_threads--; g_coming--;
        if (!g_idle && !g_coming && (c = g_q) != NULL) { g_q = c->next; c->next = NULL; c->where = Q_OFF; }       /* no more threads: this call fails, not the program */
        InterlockedExchange(&g_qlock, 0);
        if (!c) return;
        call_finish(c, 1721); call_release(c);
    }
}
/* a cancelled call: out of the queue, or its worker gets free as soon as that is possible */
static void call_off(ACALL *c)
{
    BOOL waited, start;
    kex_spin_acquire(&g_qlock);
    waited = c->where == Q_WAIT; start = c->where == Q_START;
    if (waited) { unlink_call(&g_q, c); c->where = Q_OFF; }
    else if (c->where == Q_START || c->where == Q_SENT) { static DWORD no; c->cut_no = ++no; c->where = Q_OFF; c->cut_tick = GetTickCount(); c->cut = 1; }
    InterlockedExchange(&g_qlock, 0);
    if (start && c->sh) auth_renew(c->sh->a);
    if (waited) call_release(c);
    pump();
}

/* ---------------------------------------------------------------------------------------------- the API */
long KEXAPI kex_RpcAsyncInitializeHandle(void *async, unsigned int size)
{
    ASTATE *a = (ASTATE *)async;
    if (!a || size < 0x34 /* up to the end of the union */) return 1734;     /* RPC_S_INVALID_BOUND */
    a->Size = size; a->Signature = A_SIGNATURE; a->Lock = 0; a->Flags = 0;
    a->StubInfo = NULL; a->RuntimeInfo = NULL;
    return 0;
}
/* the call of a state, with a reference (call_release). take: a finished call leaves the state and brings the state's own reference along,
 * for one caller only; *pending: it is not finished, no reference */
static ACALL *call_of(void *async, BOOL take, BOOL *pending)
{
    ASTATE *a = (ASTATE *)async; ACALL *c;
    if (!a || IsBadReadPtr(a, sizeof(*a)) || a->Signature != A_SIGNATURE) return NULL;
    kex_spin_acquire(&g_state_lock);
    if ((c = (ACALL *)a->RuntimeInfo) != NULL) { if (!take) InterlockedIncrement(&c->refs); else if (c->done) a->RuntimeInfo = NULL; else { *pending = TRUE; c = NULL; } }
    InterlockedExchange(&g_state_lock, 0);
    return c;
}
long KEXAPI kex_RpcAsyncGetCallStatus(void *async)
{
    ACALL *c = call_of(async, FALSE, NULL); long r;
    if (!c) return A_INVALID;
    r = c->done ? c->status : A_PENDING;
    call_release(c);
    return r;
}
long KEXAPI kex_RpcAsyncCancelCall(void *async, int abort)
{
    ACALL *c = call_of(async, FALSE, NULL);
    if (!c) return A_INVALID;
    if ((abort || c->where == Q_WAIT) && call_finish(c, A_CANCELLED)) call_off(c);
    call_release(c);
    return 0;
}

/* The interface description lies in the stub's DLL, which may be unloaded after a cancel while a worker still connects: ours are kept for good,
 * one per interface. What only a server or a callback uses is left out. */
typedef struct ifc { struct ifc *next; RPC_CLIENT_INTERFACE i, key; RPC_PROTSEQ_ENDPOINT ep[4]; char text[256]; } IFC;
static IFC *g_ifc; static LONG g_ifc_lock;
static void *ifc_copy(void *info)
{
    const RPC_CLIENT_INTERFACE *o = (const RPC_CLIENT_INTERFACE *)info; RPC_CLIENT_INTERFACE k; IFC *x, *n; unsigned j; char *t;
    if (!o || o->Length != sizeof(*o) || o->RpcProtseqEndpointCount > 4) return info;
    k = *o; k.DispatchTable = NULL; k.InterpreterInfo = NULL; k.RpcProtseqEndpoint = NULL; k.Reserved = 0;
    if (!(n = (IFC *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*n)))) return info;
    n->key = n->i = k; t = n->text;
    for (j = 0; j < o->RpcProtseqEndpointCount; j++) {
        const char *a = (const char *)o->RpcProtseqEndpoint[j].RpcProtocolSequence, *b = (const char *)o->RpcProtseqEndpoint[j].Endpoint;
        if (!a || !b || t + lstrlenA(a) + lstrlenA(b) + 2 > n->text + sizeof(n->text)) { HeapFree(GetProcessHeap(), 0, n); return info; }
        n->ep[j].RpcProtocolSequence = (unsigned char *)t; lstrcpyA(t, a); t += lstrlenA(t) + 1;
        n->ep[j].Endpoint = (unsigned char *)t; lstrcpyA(t, b); t += lstrlenA(t) + 1;
    }
    if (j) n->i.RpcProtseqEndpoint = n->ep;
    kex_spin_acquire(&g_ifc_lock);
    for (x = g_ifc; x; x = x->next) if (!memcmp(&x->key, &k, sizeof(k)) && !memcmp(x->text, n->text, sizeof(n->text))) break;
    if (!x) { n->next = g_ifc; g_ifc = n; }
    InterlockedExchange(&g_ifc_lock, 0);
    if (!x) return &n->i;
    HeapFree(GetProcessHeap(), 0, n);
    return &x->i;
}
/* May RpcBindingCopy be used: no authentication, or an identity that is there for good? */
static BOOL copy_safe(handle_t h)
{
    typedef long (WINAPI *T)(handle_t, unsigned char **, unsigned long *, unsigned long *, void **, unsigned long *); RP(T, "RpcBindingInqAuthInfoA"); unsigned long l, v, z; void *id = NULL; AUTH *a; long r;
    if (!f || (r = f(h, NULL, &l, &v, &id, &z)) == 1746 /* RPC_S_BINDING_HAS_NO_AUTH */) return f != NULL;
    if (r || !id) return !r;
    kex_spin_acquire(&g_bind_lock);
    for (a = g_auth; a && a->id != id; a = a->next) ;
    InterlockedExchange(&g_bind_lock, 0);
    return a != NULL;
}
/* What kind of binding it is, and the handle the call goes out on. ctxpar: context handles among the parameters */
static long bind_take(ACALL *c, BOOL ctxpar)
{
    typedef long (WINAPI *T_TS)(handle_t, unsigned char **); typedef long (WINAPI *T_FS)(unsigned char **); typedef long (WINAPI *T_CP)(handle_t, handle_t *);
    unsigned char *s = NULL; const char *at, *p; long r; static T_TS ts; static T_FS fs; RP(T_CP, "RpcBindingCopy");
    if (!ts) { fs = (T_FS)(void *)rp("RpcStringFreeA"); ts = (T_TS)(void *)rp("RpcBindingToStringBindingA"); }
    if (!ts || !fs || !f) return 1764;
    if ((r = ts(c->key, &s)) != 0) return r;                    /* 1702: not a binding handle */
    c->b = c->key;
    if (!s) return 0;
    for (at = (const char *)s; *at && *at != '@' && *at != ':'; at++) ;
    at = *at == '@' ? at + 1 : (const char *)s;                                /* an object UUID may come first */
    lstrcpynA(c->ep, at, 9);
    if (!lstrcmpiA(c->ep, "ncalrpc:") && at[8] == '[' && lstrlenA(at) < (int)sizeof(c->ep)) lstrcpyA(c->ep, at); else c->ep[0] = 0;   /* no end point yet: not remembered */
    c->tcp = is_tcp(at);
    if (c->ctx) { if (copy_safe(c->key) && !f(c->key, &c->b)) c->copy = TRUE; else c->b = c->key; }
    else if ((c->sh = shadow_of(c->key, at, ctxpar)) != NULL) {
        c->b = c->sh->h;
        if (ctxpar && c->sh->a) { kex_spin_acquire(&g_bind_lock); c->sh->a->refs++; InterlockedExchange(&g_bind_lock, 0); }        /* never given back: the context handle's binding points to it */
    }
    fs(&s);
    if ((c->ctx || ctxpar) && c->tcp && !ts(c->b, &s) && s) {
        for (p = (const char *)s; *p && *p != '@' && *p != ':'; p++) ;
        for (p = *p == '@' ? p + 1 : (const char *)s, c->assoc = 5381; *p; p++) c->assoc = c->assoc * 33 + (u8)(*p | 32);
        c->assoc |= 1; fs(&s);
    }
    return 0;
}

void *__cdecl kex_c_NdrAsyncClientCall(void *stub, void *format, void *args)
{
    typedef void (WINAPI *T_INIT)(RPC_MESSAGE *, MIDL_STUB_MESSAGE *, PMIDL_STUB_DESC, unsigned);
    typedef handle_t (WINAPI *T_CBIND)(NDR_CCONTEXT); typedef void (WINAPI *T_CM)(MIDL_STUB_MESSAGE *, NDR_CCONTEXT, int);
    static T_INIT init; static T_CBIND cbind; static T_CM cmarsh;
    const void *vs, *vf; const u8 *p, *h, *bind = NULL; unsigned i, k, ss, procnum; DWORD flags = 0; ACALL *c; ASTATE *as; MIDL_STUB_MESSAGE *m; PARAM q; CLEANUP g; long r; HANDLE sem;
    if (!init) { cbind = (T_CBIND)(void *)rp("NDRCContextBinding");
                 cmarsh = (T_CM)(void *)rp("NdrClientContextMarshall"); init = (T_INIT)(void *)rp("NdrClientInitializeNew"); }
    if (!init || !cbind || !cmarsh || !kex_ndr_client_formats(stub, format, &vs, &vf)) { a_raise(1764); return NULL; }
    p = (const u8 *)vf;
    i = 2; if (p[1] & 0x08) { flags = *(const DWORD *)(p + i); i += 4; }
    procnum = *(const unsigned short *)(p + i); ss = *(const unsigned short *)(p + i + 2); i += 4;
    if (p[0] == 0) { bind = p + i; i += bind[0] == 0x32 ? 4 : 6; }
    if (!bind || (bind[0] != 0x32 && bind[0] != 0x30) || (p[1] & 0x01)) {      /* implicit/generic handle, full pointers */
        kex_crashnote("asynchronous RPC: a procedure that is not supported (handle type, flags, -, -)", bind ? bind[0] : p[0], p[1], 0, 0);
        a_raise(1764); return NULL;
    }
    as = *(ASTATE **)args;
    if (!as || as->Signature != A_SIGNATURE || as->RuntimeInfo) { a_raise(A_INVALID); return NULL; }
    if (!(c = (ACALL *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*c) + ss))) { a_raise(14); return NULL; }
    c->refs = 1; c->as = as; c->n = *as; memcpy(c->args, args, ss);
    g.c = c; cleanup_push(&g);                  /* any exception from here on, ours or RPCRT4's */
    c->nparams = p[i + 5]; c->params = p + i + 6;
    m = &c->s.m;
    init(&c->rpc, m, (PMIDL_STUB_DESC)vs, procnum);
    if (p[1] & 0x08) c->rpc.RpcFlags = flags;
    c->rpc.RpcInterfaceInformation = ifc_copy(c->rpc.RpcInterfaceInformation);
    c->types = ((PMIDL_STUB_DESC)vs)->pFormatTypes;
    m->StackTop = c->args;
    /* the binding: a handle, or a context handle that carries one */
    h = c->args + *(const unsigned short *)(bind + 2);
    if (bind[1] & 0x80) h = *(const u8 **)h;
    c->ctx = bind[0] == 0x30;
    c->key = c->ctx ? cbind(*(NDR_CCONTEXT *)h) : *(handle_t *)h;
    for (i = 0, k = 0; k < c->nparams; k++) { get_param(c, k, &q); if (!(q.attr & (P_RET | P_BASE)) && c->types[q.type] == 0x30) i = 1; }
    if ((r = bind_take(c, i)) != 0) { a_raise((DWORD)r); return NULL; }
    /* sizes */
    m->BufferLength = 0;
    for (k = 0; k < c->nparams; k++) {
        const u8 *t; u8 *mem;
        get_param(c, k, &q);
        if (q.attr & P_RET) continue;
        if (q.attr & P_BASE) { if (q.attr & P_IN) m->BufferLength = ((m->BufferLength + 7) & ~7u) + 8; continue; }
        t = c->types + q.type; mem = param_mem(c, &q);
        if (!(q.attr & P_IN)) { if (!(q.attr & P_BYVAL)) clear_out(mem, t); continue; }
        if (t[0] == 0x30) m->BufferLength = ((m->BufferLength + 3) & ~3u) + 20;
        else ((T_SIZE)(void *)fc_fn(t[0], "BufferSize"))(m, mem, t);
    }
    if (!buf_new(c, (unsigned)m->BufferLength)) { a_raise(14); return NULL; }
    m->Buffer = m->BufferStart = (u8 *)c->rpc.Buffer; m->BufferEnd = m->Buffer + m->BufferLength; m->fBufferValid = TRUE;   /* as NdrGetBuffer */
    m->SavedHandle = c->b; memset(m->Buffer, 0, m->BufferLength);
    /* the [in] parameters */
    for (k = 0; k < c->nparams; k++) {
        const u8 *t; u8 *mem; unsigned n;
        get_param(c, k, &q);
        if (!(q.attr & P_IN) || (q.attr & P_RET)) continue;
        mem = param_mem(c, &q);
        if (q.attr & P_BASE) {
            if ((n = base_size((u8)q.type)) != 0) { m->Buffer = ALIGN_P(m->Buffer, n); memcpy(m->Buffer, mem, n); m->Buffer += n; }
            continue;
        }
        t = c->types + q.type;
        if (t[0] == 0x30) cmarsh(m, t[1] & 0x80 ? *(NDR_CCONTEXT *)mem : (NDR_CCONTEXT)mem, FALSE);
        else ((T_MARSH)(void *)fc_fn(t[0], "Marshall"))(m, mem, t);
    }
    c->rpc.BufferLength = (unsigned)(m->Buffer - (u8 *)c->rpc.Buffer);
    if (c->n.NotificationType == 2 && !c->n.u.apc.thread)     /* APC to the calling thread: a real handle for the worker */
        DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &c->apc, 0, FALSE, DUPLICATE_SAME_ACCESS);
    if (!g_work) {
        if (!(sem = CreateSemaphoreA(NULL, 0, 0x7fffffff, NULL))) { a_raise(14); return NULL; }
        if (InterlockedCompareExchangePointer((PVOID *)&g_work, sem, NULL)) CloseHandle(sem);
    }
    if (c->b == c->key) c->early = get_buffer(c);               /* the program's handle or a context's own: it may be gone when the worker comes */
    cleanup_pop(&g);
    kex_svc_hold(TRUE);
    c->refs = 2;                                               /* the state, the queue */
    as->RuntimeInfo = c;                                       /* the call may be over before pump() returns: nothing after it touches c or as */
    kex_spin_acquire(&g_qlock);
    {   ACALL **e = &g_q; while (*e) e = &(*e)->next; *e = c; c->where = Q_WAIT; }
    InterlockedExchange(&g_qlock, 0);
    pump();
    return NULL;
}

long KEXAPI kex_RpcAsyncCompleteCall(void *async, void *reply)
{
    typedef void (WINAPI *T_CU)(MIDL_STUB_MESSAGE *, NDR_CCONTEXT *, handle_t); typedef void (WINAPI *T_CNV)(MIDL_STUB_MESSAGE *, const u8 *, long);
    static T_CU cunm; BOOL pending = FALSE; ACALL *c = call_of(async, TRUE, &pending); long r; MIDL_STUB_MESSAGE *m; unsigned k; PARAM q; CLEANUP g;
    if (!c) return pending ? A_PENDING : A_INVALID;
    for (k = 0; !c->told; k++) Sleep(k < 200 ? 0 : 1);         /* the program may close its event or port now */
    if ((r = c->status) != 0) { call_release(c); return r; }
    g.c = c; cleanup_push(&g);                   /* a bad reply raises an exception */
    m = &c->s.m;
    m->Buffer = m->BufferStart = (u8 *)c->rpc.Buffer; m->BufferEnd = m->Buffer + c->rpc.BufferLength; m->BufferLength = c->rpc.BufferLength;
    if ((c->rpc.DataRepresentation & 0xffff) != 0x10) {         /* big-endian or EBCDIC server */
        RP(T_CNV, "NdrConvert2");
        if (f) f(m, c->params, (long)c->nparams);
    }
    for (k = 0; k < c->nparams; k++) {
        const u8 *t; u8 *mem; unsigned n;
        get_param(c, k, &q);
        if (!(q.attr & P_OUT)) continue;
        if (q.attr & P_BASE) {
            mem = q.attr & P_RET ? (u8 *)reply : param_mem(c, &q);
            if (!(n = base_size((u8)q.type))) continue;
            m->Buffer = ALIGN_P(m->Buffer, n);
            if (m->Buffer + n > m->BufferEnd) { r = 1783; break; }   /* RPC_X_BAD_STUB_DATA */
            if (mem) { if ((u8)q.type == 0x0d) *(DWORD *)mem = *(WORD *)m->Buffer; else memcpy(mem, m->Buffer, n); }
            m->Buffer += n;
            continue;
        }
        t = c->types + q.type; mem = param_mem(c, &q);
        if (t[0] == 0x30) {
            if (!cunm) cunm = (T_CU)(void *)rp("NdrClientContextUnmarshall");
            if (cunm) cunm(m, (NDR_CCONTEXT *)mem, c->b);
        } else ((T_UNM)(void *)fc_fn(t[0], "Unmarshall"))(m, &mem, t, 0);
    }
    cleanup_pop(&g);
    call_release(c);
    return r;
}
