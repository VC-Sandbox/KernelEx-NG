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
 * The worker uses the program's own binding handle, so object UUID, authentication, connection and end point are the ones of a synchronous call.
 * The program may free or change the handle as soon as NdrAsyncClientCall has returned: RpcBindingFree waits in the record until the last call
 * that uses the handle is given back (kex_RpcBindingFree), and the functions that change a handle first let the calls made before be
 * sent (handle_settled), as if NdrAsyncClientCall had connected and sent itself. (Not RpcBindingCopy: Windows 98's loses the object UUID of
 * a local binding and reads the authentication identity again, which the program may have freed.) A call on a context handle gets its buffer in
 * NdrAsyncClientCall: the binding belongs to the context, which can go away without our seeing it, and the connection is there already.
 * Not more than YOUNG_MAX calls are started at once; a call stops counting YOUNG_MS after its start, so calls the server holds back (Exchange's and
 * other servers' long waits) never keep others from starting. Each running call has a thread; at THREADS_MAX, or when Windows has no thread
 * left, a call ends with RPC_S_OUT_OF_RESOURCES (1721). Calls on one binding reach the server in the order they were made, as NT's causal order
 * wants: the next one is sent when the one before is answered, but at the latest ORDER_MS after that was sent, so slow and parked calls do not
 * hold the others up (they start ORDER_MS apart). The order of calls that take longer than that is as good as the network's.
 * RpcAsyncCancelCall(abort) completes the call at once with RPC_S_CALL_CANCELLED (1818); what comes later is thrown away. Windows 98's
 * RpcCancelThread always fails (1764), but RPCRT4's TCP transport waits in Winsock 1.1's blocking calls, and those can be ended with
 * the documented means: the worker sets a blocking hook of its own (WSASetBlockingHook, per thread), and for a cancelled call the hook calls
 * WSACancelBlockingCall; RPCRT4 then closes that connection and the worker is free again. While the call still connects or binds that is done
 * at once. A call that was sent keeps its connection for CUT_MS: the server drops the program's context handles with the last connection (measured:
 * error 6 afterwards), and whether the program has any cannot be known here. A local (ncalrpc) call cannot be ended: its worker stays until
 * the server answers or ends. Without abort a call that was sent completes when the server answers, as on NT.
 * Who owns what: a call is finished once, by whoever sets `claim` first (the worker or a cancel); only that one writes the status and sends
 * the notification. The worker never reads the program's RPC_ASYNC_STATE, which may be gone after a cancel: what the notification
 * needs is copied when the call starts. The record is counted: one reference for the program's state, one for the queue and the worker,
 * one for each API call at work; its buffer and its claim on the binding go with it.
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
#define CUT_MS      120000
enum { Q_NEW, Q_WAIT, Q_START, Q_SENT, Q_OFF };             /* where a call is: not queued, queued, a worker connects, sent, gone (g_qlock) */

typedef struct acall {
    volatile LONG refs, claim, done, told;  /* claim: somebody finishes it; done: finished, status valid; told: the program's handle is not needed any more */
    long status; ASTATE *as;                /* as: handed to the notification, never read */
    ASTATE n;                               /* the notification asked for, as it was when the call started */
    RPC_MESSAGE rpc;                        /* Buffer: ours, the request and later the reply */
    void *mem;                              /* the allocation behind it */
    union { MIDL_STUB_MESSAGE m; u8 room[512]; } s;
    const u8 *params; unsigned nparams; const u8 *types;
    handle_t key;                           /* the program's binding handle */
    struct acall *live; BOOL ctx, freed; volatile LONG got, busy;     /* list of all records (g_live_lock); key belongs to a context handle; the program has freed key; w is valid; I_RpcSendReceive has it */
    RPC_MESSAGE w; long early;              /* RPCRT4's own buffer of the call; error of a buffer asked for by the caller */
    struct acall *next; int where; volatile LONG cut, sent; BOOL tcp; DWORD cut_tick, start_tick, sent_tick;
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
static LONG g_live_lock; static ACALL *g_live;                                  /* all records with a binding */
static void call_release(ACALL *c)
{
    typedef long (WINAPI *T)(handle_t *); RP(T, "RpcBindingFree"); typedef long (WINAPI *T_FB)(RPC_MESSAGE *); static T_FB freeb; ACALL **e, *x; BOOL last;
    if (InterlockedDecrement(&c->refs)) return;
    if (c->got) { if (!freeb) freeb = (T_FB)(void *)rp("I_RpcFreeBuffer"); if (freeb) freeb(&c->w); }
    kex_spin_acquire(&g_live_lock);
    for (e = &g_live; *e && *e != c; e = &(*e)->live) ;
    if (*e) *e = c->live;
    last = c->freed;
    for (x = g_live; x && last; x = x->live) if (x->freed && x->key == c->key) last = FALSE;
    InterlockedExchange(&g_live_lock, 0);
    if (last && f) f(&c->key);
    if (c->apc) CloseHandle(c->apc);
    if (c->mem) HeapFree(GetProcessHeap(), 0, c->mem);
    HeapFree(GetProcessHeap(), 0, c);
}
/* The program frees a binding handle: later, when calls still use it */
long KEXAPI kex_RpcBindingFree(handle_t *b)
{
    typedef long (WINAPI *T)(handle_t *); static T f; ACALL *x; BOOL used = FALSE;
    if (!f && !(f = (T)(void *)kex_prev_impl("RPCRT4.DLL", "RpcBindingFree"))) return 1764;
    if (g_live && b && *b) {
        kex_spin_acquire(&g_live_lock);
        for (x = g_live; x; x = x->live) if (x->key == *b && !x->ctx) x->freed = used = TRUE;
        InterlockedExchange(&g_live_lock, 0);
        if (used) { *b = NULL; return 0; }
    }
    return f(b);
}
/* The program changes a binding handle: the calls made before must not see it, so they are sent first (over TCP RPCRT4 reads the object UUID
 * only while it sends) */
void kex_rpc_handle_settled(void *b)
{
    ACALL *x; BOOL wait;
    while (g_live) {
        kex_spin_acquire(&g_live_lock);
        for (wait = FALSE, x = g_live; x && !wait; x = x->live) wait = x->key == b && !x->ctx && !x->claim && (!x->sent || (x->busy && GetTickCount() - x->sent_tick < ORDER_MS));
        InterlockedExchange(&g_live_lock, 0);
        if (!wait) return;
        Sleep(1);
    }
}
#define SETTLED(name, decl, args) long KEXAPI kex_##name decl { typedef long (WINAPI *T) decl; static T f; \
    if (!f && !(f = (T)(void *)kex_prev_impl("RPCRT4.DLL", #name))) return 1764; kex_rpc_handle_settled(b); return f args; }
SETTLED(RpcBindingSetObject, (handle_t b, void *uuid), (b, uuid))
SETTLED(RpcBindingReset, (handle_t b), (b))
SETTLED(RpcMgmtSetComTimeout, (handle_t b, unsigned int t), (b, t))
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
    c->sent_tick = GetTickCount();
    c->sent = 1;
    if (c->where == Q_START) c->where = Q_SENT;
    InterlockedExchange(&g_qlock, 0);
    pump();
}
/* Winsock 1.1 calls this every 5 ms while a blocking call of this thread waits, the first time after half a second (measured) */
static BOOL WINAPI ws_hook(void)
{
    DWORD me = GetCurrentThreadId(); int i; ACALL *c;
    for (i = 0; i < THREADS_MAX; i++) if (g_me[i].tid == me) {
        if (!(c = g_me[i].c)) break;
        if (c->cut && GetTickCount() - c->cut_tick >= (c->sent ? CUT_MS : 0)) g_ws_cancel();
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
    c->w = c->rpc; c->w.Handle = c->key; c->w.Buffer = NULL; c->w.ReservedForRuntime = NULL;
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
        c->busy = 1; set_sent(c);
        c->got = 0;                                             /* I_RpcSendReceive gives it back itself when it fails */
        r = rpc_call((void *)f, &c->w, FALSE); c->busy = 0;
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
        }
        InterlockedExchange(&g_qlock, 0);
        if (c) { call_finish(c, 1721); call_release(c); continue; }
        if (!make) return;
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
    BOOL waited;
    kex_spin_acquire(&g_qlock);
    waited = c->where == Q_WAIT;
    if (waited) { unlink_call(&g_q, c); c->where = Q_OFF; }
    else if (c->where == Q_START || c->where == Q_SENT) { c->where = Q_OFF; c->cut_tick = GetTickCount(); c->cut = 1; }
    InterlockedExchange(&g_qlock, 0);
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
/* what kind of binding it is; from now on the record holds it */
static long bind_take(ACALL *c)
{
    typedef long (WINAPI *T_TS)(handle_t, unsigned char **); typedef long (WINAPI *T_FS)(unsigned char **);
    unsigned char *s = NULL; const char *at; long r; static T_TS ts; static T_FS fs;
    if (!ts) { fs = (T_FS)(void *)rp("RpcStringFreeA"); ts = (T_TS)(void *)rp("RpcBindingToStringBindingA"); }
    if (!ts || !fs) return 1764;
    if ((r = ts(c->key, &s)) != 0) return r;                    /* 1702: not a binding handle */
    kex_spin_acquire(&g_live_lock);
    c->live = g_live; g_live = c;
    InterlockedExchange(&g_live_lock, 0);
    if (!s) return 0;
    for (at = (const char *)s; *at && *at != '@' && *at != ':'; at++) ;
    at = *at == '@' ? at + 1 : (const char *)s;                                /* an object UUID may come first */
    lstrcpynA(c->ep, at, 9);
    if (!lstrcmpiA(c->ep, "ncalrpc:") && at[8] == '[' && lstrlenA(at) < (int)sizeof(c->ep)) lstrcpyA(c->ep, at); else c->ep[0] = 0;   /* no end point yet: not remembered */
    c->tcp = (at[0] | 32) == 'n' && (at[1] | 32) == 'c' && (at[2] | 32) == 'a' && (at[3] | 32) == 'c' && (at[4] | 32) == 'n' && at[5] == '_' && (at[6] | 32) == 'i';
    fs(&s);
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
    if ((r = bind_take(c)) != 0) { a_raise((DWORD)r); return NULL; }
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
    m->SavedHandle = c->key; memset(m->Buffer, 0, m->BufferLength);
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
    if (c->ctx) c->early = get_buffer(c);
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
            if (cunm) cunm(m, (NDR_CCONTEXT *)mem, c->key);
        } else ((T_UNM)(void *)fc_fn(t[0], "Unmarshall"))(m, &mem, t, 0);
    }
    cleanup_pop(&g);
    call_release(c);
    return r;
}
