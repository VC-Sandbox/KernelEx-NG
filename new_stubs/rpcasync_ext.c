/*
 * rpcasync_ext.c - KernelEx-NG build NEXT: asynchronous RPC, client side (Windows 2000's RpcAsync... and NdrAsyncClientCall).
 *
 * Windows 98's RPCRT4 has only synchronous calls; up to build 215 kexnt answered every asynchronous one with
 * RPC_S_SERVER_UNAVAILABLE. Outlook 2010 connects to an Exchange server with asynchronous calls only (EMSMDB32.DLL, seen with
 * a logging listener on TCP 135: no byte arrived, exception 1722 from the old stub; with Outlook's own "AsyncRPCBits" value at 0 its
 * synchronous path did send).
 *
 * A call in three parts, each where NT does it, so the program's memory is touched only when NT touches it:
 *   - NdrAsyncClientCall, on the caller's thread: the [in] parameters are marshalled (the caller may free them after the call returns).
 *     Errors raise an exception, as on NT.
 *   - a worker thread per call: I_RpcSendReceive with the marshalled buffer, then the notification the program asked for (event,
 *     APC, completion port, window message, callback). Windows 98's own OLE32 sends a buffer from another thread too.
 *   - RpcAsyncCompleteCall: the reply is unmarshalled into the program's [out] parameters. The arguments are kept in a copy.
 * RpcAsyncCancelCall(abort) completes the call at once with RPC_S_CALL_CANCELLED (1818); the reply that comes later is thrown away. Without
 * abort the worker's thread gets RpcCancelThread, and the call completes when the server answers.
 * Who owns what: a call is finished once, by whoever sets `claim` first (the worker or a cancel); only that one writes the status and sends
 * the notification. The worker never reads the program's RPC_ASYNC_STATE, which may be gone after a cancel: what the notification
 * needs is copied when the call starts. The reply buffer belongs to RpcAsyncCompleteCall when the worker finished the call, else to the
 * worker. The record itself is counted: one reference for the program's state, one for the worker, one for each API call at work.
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

typedef struct {
    volatile LONG refs, claim, done, told;  /* claim: somebody finishes it; done: finished, status valid; told: the program's handle is not needed any more */
    long status; ASTATE *as;                /* as: handed to the notification, never read */
    ASTATE n;                               /* the notification asked for, as it was when the call started */
    RPC_MESSAGE rpc;
    union { MIDL_STUB_MESSAGE m; u8 room[512]; } s;
    const u8 *params; unsigned nparams; const u8 *types; handle_t binding;
    HANDLE thread, apc; DWORD tid;          /* apc: our handle of the calling thread */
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
static void call_release(ACALL *c)
{
    if (InterlockedDecrement(&c->refs)) return;
    if (c->thread) CloseHandle(c->thread);
    if (c->apc) CloseHandle(c->apc);
    HeapFree(GetProcessHeap(), 0, c);
}
static void reply_free(ACALL *c)
{
    typedef long (WINAPI *T)(RPC_MESSAGE *); RP(T, "I_RpcFreeBuffer");
    if (f) f(&c->rpc);
}
typedef struct { void *routine; ASTATE *as; } APCJOB;
typedef void (WINAPI *T_NOTIFY)(ASTATE *, void *, unsigned);
static VOID CALLBACK apc_run(ULONG_PTR p)
{
    APCJOB j = *(APCJOB *)p;
    HeapFree(GetProcessHeap(), 0, (void *)p);
    ((T_NOTIFY)j.routine)(j.as, NULL, 0 /* RpcCallComplete */);
}
/* An exception on its way through one of our functions: give the call record (and its RPC buffer) back when the stack is unwound. */
typedef struct { void *next, *handler; ACALL *c; BOOL buf; } CLEANUP;
static EXCEPTION_DISPOSITION __cdecl cleanup_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *ctx, void *disp)
{
    CLEANUP *g = (CLEANUP *)frame; ACALL *c = g->c;
    if ((r->ExceptionFlags & 6 /* unwinding */) && c) { g->c = NULL; if (g->buf) reply_free(c); call_release(c); }
    return ExceptionContinueSearch;
}
static __inline void cleanup_push(CLEANUP *g)
{
    void *old; __asm__ volatile("movl %%fs:0, %0" : "=r"(old));
    g->next = old; g->handler = (void *)cleanup_handler;
    __asm__ volatile("movl %0, %%fs:0" : : "r"(g) : "memory");
}
static __inline void cleanup_pop(CLEANUP *g) { __asm__ volatile("movl %0, %%fs:0" : : "r"(g->next) : "memory"); }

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
    case 5: if (n->u.routine) ((T_NOTIFY)n->u.routine)(as, NULL, 0); break;
    }
    InterlockedExchange((LONG *)&c->told, 1);
    return TRUE;
}
static DWORD WINAPI call_thread(LPVOID arg)
{
    typedef long (WINAPI *T)(RPC_MESSAGE *); RP(T, "I_RpcSendReceive");
    ACALL *c = (ACALL *)arg; long r = f ? f(&c->rpc) : 1764;
    if (!call_finish(c, r) && !r) reply_free(c);              /* cancelled meanwhile: nobody will read the reply */
    call_release(c);
    return 0;
}

/* ---------------------------------------------------------------------------------------------- a local server that is not there */
/* NT says "server unavailable" at once for a local (ncalrpc) end point nobody listens on; Windows 98's RPCRT4 looks 15 times, 400 ms
 * apart (6 seconds, measured), on the caller's thread. .NET 4's WPF asks its font cache service that way, which cannot exist here.
 * So a local end point is asked first (RpcMgmtIsServerListening, on another thread, for at most 1.5 s): a server that is there answers
 * in milliseconds. An end point found missing counts as missing for 30 s, one that answered is not asked again. */
typedef struct { volatile LONG refs, done; long r; handle_t h; HANDLE ev; } LISTENQ;
static struct { char name[80]; DWORD tick; int state; } g_lrpc[8];     /* state: 1 answered, 2 missing */
static LONG g_lrpc_lock, g_lrpc_next;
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
    q->r = f ? f(q->h) : 0;
    q->done = 1; SetEvent(q->ev);
    lq_release(q);
    return 0;
}
static BOOL local_server_missing(handle_t h)
{
    typedef long (WINAPI *T_TS)(handle_t, unsigned char **); typedef long (WINAPI *T_FS)(unsigned char **);
    typedef long (WINAPI *T_CP)(handle_t, handle_t *);
    unsigned char *s = NULL; const char *at; int i, state = 0; DWORD tid; HANDLE th; LISTENQ *q; char name[80];
    RP(T_TS, "RpcBindingToStringBindingA"); static T_FS fs; static T_CP cp;
    if (!cp) { fs = (T_FS)(void *)rp("RpcStringFreeA"); cp = (T_CP)(void *)rp("RpcBindingCopy"); }
    if (!f || !fs || !cp || f(h, &s) || !s) return FALSE;
    for (at = (const char *)s; *at && *at != '@' && *at != ':'; at++) ;
    at = *at == '@' ? at + 1 : (const char *)s;
    if ((i = lstrlenA(at)) < 11 || i >= (int)sizeof(name)) i = 0;             /* "ncalrpc:" alone has no end point yet */
    else { lstrcpynA(name, at, 9); i = !lstrcmpiA(name, "ncalrpc:") && at[8] == '['; }
    if (i) lstrcpyA(name, at);
    fs(&s);
    if (!i) return FALSE;
    kex_spin_acquire(&g_lrpc_lock);
    for (i = 0; i < 8; i++) if (g_lrpc[i].state && !lstrcmpA(g_lrpc[i].name, name)) {
        if (g_lrpc[i].state == 2 && GetTickCount() - g_lrpc[i].tick > 30000) g_lrpc[i].state = 0; else state = g_lrpc[i].state;
    }
    InterlockedExchange(&g_lrpc_lock, 0);
    if (state) return state == 2;
    if (!(q = (LISTENQ *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*q)))) return FALSE;
    q->refs = 2;
    if (cp(h, &q->h)) q->h = NULL;
    if (!q->h || !(q->ev = CreateEventA(NULL, TRUE, FALSE, NULL)) || !(th = CreateThread(NULL, 0x10000, lq_thread, q, 0, &tid))) { q->refs = 1; lq_release(q); return FALSE; }
    CloseHandle(th);
    WaitForSingleObject(q->ev, 1500);
    state = !q->done || q->r == 1722 ? 2 : 1;                                  /* RPC_S_SERVER_UNAVAILABLE */
    lq_release(q);
    kex_spin_acquire(&g_lrpc_lock);
    i = g_lrpc_next++ & 7; lstrcpyA(g_lrpc[i].name, name); g_lrpc[i].tick = GetTickCount(); g_lrpc[i].state = state;
    InterlockedExchange(&g_lrpc_lock, 0);
    return state == 2;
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
    ACALL *c = call_of(async, FALSE, NULL); typedef long (WINAPI *T)(HANDLE); RP(T, "RpcCancelThread");
    if (!c) return A_INVALID;
    if (!c->done) {
        if (abort) call_finish(c, A_CANCELLED);               /* first, so that the status does not depend on the worker */
        if (f && c->thread) f(c->thread);
    }
    call_release(c);
    return 0;
}

void *__cdecl kex_c_NdrAsyncClientCall(void *stub, void *format, void *args)
{
    typedef void (WINAPI *T_INIT)(RPC_MESSAGE *, MIDL_STUB_MESSAGE *, PMIDL_STUB_DESC, unsigned);
    typedef u8 *(WINAPI *T_GETB)(MIDL_STUB_MESSAGE *, unsigned long, handle_t);
    typedef handle_t (WINAPI *T_CBIND)(NDR_CCONTEXT); typedef void (WINAPI *T_CM)(MIDL_STUB_MESSAGE *, NDR_CCONTEXT, int);
    static T_INIT init; static T_GETB getb; static T_CBIND cbind; static T_CM cmarsh;
    const void *vs, *vf; const u8 *p, *h, *bind = NULL; unsigned i, k, ss, procnum; DWORD flags = 0; ACALL *c; ASTATE *as; MIDL_STUB_MESSAGE *m; PARAM q; CLEANUP g;
    if (!init) { getb = (T_GETB)(void *)rp("NdrGetBuffer"); cbind = (T_CBIND)(void *)rp("NDRCContextBinding");
                 cmarsh = (T_CM)(void *)rp("NdrClientContextMarshall"); init = (T_INIT)(void *)rp("NdrClientInitializeNew"); }
    if (!init || !getb || !cbind || !cmarsh || !kex_ndr_client_formats(stub, format, &vs, &vf)) { a_raise(1764); return NULL; }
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
    g.c = c; g.buf = FALSE; cleanup_push(&g);                  /* any exception from here on, ours or RPCRT4's */
    c->nparams = p[i + 5]; c->params = p + i + 6;
    m = &c->s.m;
    init(&c->rpc, m, (PMIDL_STUB_DESC)vs, procnum);
    if (p[1] & 0x08) c->rpc.RpcFlags = flags;
    c->types = ((PMIDL_STUB_DESC)vs)->pFormatTypes;
    m->StackTop = c->args;
    /* the binding: a handle, or a context handle that carries one */
    h = c->args + *(const unsigned short *)(bind + 2);
    if (bind[1] & 0x80) h = *(const u8 **)h;
    c->binding = bind[0] == 0x32 ? *(handle_t *)h : cbind(*(NDR_CCONTEXT *)h);
    if (bind[0] == 0x32 && local_server_missing(c->binding)) { a_raise(1722); return NULL; }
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
    getb(m, m->BufferLength, c->binding);
    g.buf = TRUE;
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
    c->thread = CreateThread(NULL, 0x10000, call_thread, c, CREATE_SUSPENDED, &c->tid);
    if (!c->thread) { a_raise(14); return NULL; }
    cleanup_pop(&g);
    c->refs = 3;                                               /* the state, the worker, and this thread until the worker runs */
    as->RuntimeInfo = c;
    ResumeThread(c->thread);
    call_release(c);
    return NULL;
}

long KEXAPI kex_RpcAsyncCompleteCall(void *async, void *reply)
{
    typedef void (WINAPI *T_CU)(MIDL_STUB_MESSAGE *, NDR_CCONTEXT *, handle_t); typedef void (WINAPI *T_CNV)(MIDL_STUB_MESSAGE *, const u8 *, long);
    static T_CU cunm; BOOL pending = FALSE; ACALL *c = call_of(async, TRUE, &pending); long r; MIDL_STUB_MESSAGE *m; unsigned k; PARAM q; CLEANUP g;
    if (!c) return pending ? A_PENDING : A_INVALID;
    for (k = 0; !c->told; k++) Sleep(k < 200 ? 0 : 1);         /* the program may close its event or port now */
    if ((r = c->status) != 0) { call_release(c); return r; }
    g.c = c; g.buf = TRUE; cleanup_push(&g);                   /* a bad reply raises an exception */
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
            if (cunm) cunm(m, (NDR_CCONTEXT *)mem, c->binding);
        } else ((T_UNM)(void *)fc_fn(t[0], "Unmarshall"))(m, &mem, t, 0);
    }
    cleanup_pop(&g);
    reply_free(c);
    call_release(c);
    return r;
}
