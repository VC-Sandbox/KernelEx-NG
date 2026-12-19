/*
 * rpc_ext.c - RPCRT4 functions Windows 98 lacks, for .NET Framework 4's WPF text DLL (build 144).
 *
 * WPF 4's PresentationCore loads Framework\v4.0.30319\WPF\wpftxt_v0400.dll ("dwrite.dll or wpftxt_v0400.dll"); Windows
 * 98 refused it with error 31 -> DllNotFoundException -> every WPF type failed (ModuleLoadException). Its imports were
 * checked with probes/gpa.c: the RPCRT4 ones missing on 98 are I_RpcExceptionFilter, NdrAsyncClientCall,
 * RpcAsyncInitializeHandle and RpcAsyncCompleteCall (asynchronous RPC to the WPF 4 font cache service, which is a
 * Windows NT service and cannot exist on Windows 98).
 *
 *   I_RpcExceptionFilter      as documented for RpcExceptionFilter: EXCEPTION_CONTINUE_SEARCH for the fatal exceptions
 *                             (access violation, stack overflow, breakpoint, ...), else EXCEPTION_EXECUTE_HANDLER
 *   RpcAsyncInitializeHandle  fills Size/Signature/Lock/Flags/StubInfo/RuntimeInfo as NT does
 *   NdrAsyncClientCall        no server can be reached: raises RPC_S_SERVER_UNAVAILABLE, what a client gets on NT when
 *                             the service is not running (callers guard RPC calls with RpcTryExcept)
 *   RpcAsyncCompleteCall      no call was started: RPC_S_INVALID_ASYNC_HANDLE
 *   RpcAsyncCancelCall        (build 205) the same
 */
#include "kexnt_common.h"

#define K_RPC_S_OK                    0
#define K_RPC_S_INVALID_BOUND         1734
#define K_RPC_S_SERVER_UNAVAILABLE    1722
#define K_RPC_S_INVALID_ASYNC_HANDLE  1898
#define K_ASYNC_SIGNATURE             0x43595341UL   /* "ASYC" */

typedef struct {
    unsigned int Size; unsigned long Signature; long Lock; unsigned long Flags;
    void *StubInfo, *UserInfo, *RuntimeInfo;
} K_RPC_ASYNC_HEAD;   /* the start of RPC_ASYNC_STATE (the rest belongs to the caller) */

int KEXAPI kex_I_RpcExceptionFilter(unsigned long code)
{
    switch (code) {
    case 0xC0000005UL:   /* STATUS_ACCESS_VIOLATION */
    case 0xC0000194UL:   /* STATUS_POSSIBLE_DEADLOCK */
    case 0xC00000AAUL:   /* STATUS_INSTRUCTION_MISALIGNMENT */
    case 0x80000002UL:   /* STATUS_DATATYPE_MISALIGNMENT */
    case 0xC0000096UL:   /* STATUS_PRIVILEGED_INSTRUCTION */
    case 0xC000001DUL:   /* STATUS_ILLEGAL_INSTRUCTION */
    case 0x80000003UL:   /* STATUS_BREAKPOINT */
    case 0xC00000FDUL:   /* STATUS_STACK_OVERFLOW */
    case 0xC0000235UL:   /* STATUS_HANDLE_NOT_CLOSABLE */
    case 0xC0000006UL:   /* STATUS_IN_PAGE_ERROR */
    case 0xC0000420UL:   /* STATUS_ASSERTION_FAILURE */
    case 0xC0000409UL:   /* STATUS_STACK_BUFFER_OVERRUN */
    case 0x80000001UL:   /* STATUS_GUARD_PAGE_VIOLATION */
        return 0;        /* EXCEPTION_CONTINUE_SEARCH */
    }
    return 1;            /* EXCEPTION_EXECUTE_HANDLER */
}

long KEXAPI kex_RpcAsyncInitializeHandle(void *async, unsigned int size)
{
    K_RPC_ASYNC_HEAD *a = (K_RPC_ASYNC_HEAD *)async;
    if (!a || size < sizeof(K_RPC_ASYNC_HEAD)) return K_RPC_S_INVALID_BOUND;
    a->Size = size; a->Signature = K_ASYNC_SIGNATURE; a->Lock = 0; a->Flags = 0;
    a->StubInfo = NULL; a->RuntimeInfo = NULL;
    return K_RPC_S_OK;
}

long KEXAPI kex_RpcAsyncCompleteCall(void *async, void *reply)
{
    (void)async; (void)reply;
    return K_RPC_S_INVALID_ASYNC_HANDLE;
}
/* build 205: Office 2010's licensing plugin OSPPOBJS.DLL imports it (would not load: error 31). As above, no
 * asynchronous call is ever started on Windows 98. */
long KEXAPI kex_RpcAsyncCancelCall(void *async, int abort)
{
    (void)async; (void)abort;
    return K_RPC_S_INVALID_ASYNC_HANDLE;
}

void *__cdecl kex_c_NdrAsyncClientCall(void *stub, void *format, ...)
{
    ULONG_PTR arg = K_RPC_S_SERVER_UNAVAILABLE;
    (void)stub; (void)format;
    RaiseException(K_RPC_S_SERVER_UNAVAILABLE, EXCEPTION_NONCONTINUABLE, 0, &arg);
    return NULL;
}

/* RpcImpersonateClient / RpcRevertToSelf: Windows 98's RPCRT4 answers RPC_S_CANNOT_SUPPORT (1764) for both, also
 * inside a server call (probes/ndr5.c Imp). Windows 98 runs everything in one security context, so impersonating the
 * local caller changes nothing: NT's answer for that, RPC_S_OK. Office 2007's OSE impersonates the setup program
 * for every "create download" call and gave up with 0x800706E4. Other errors pass through unchanged. While a thread
 * is impersonating, OpenThreadToken gives it a token (nttoken_ext.c), as on NT. */
#define K_RPC_S_CANNOT_SUPPORT 1764
FARPROC kex_prev_impl(const char *dll, const char *name);   /* gdiguard_ext.c */
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
void kex_rpc_impersonating(DWORD tid, BOOL on);             /* nttoken_ext.c */
long KEXAPI kex_RpcImpersonateClient(void *binding)
{
    typedef long (WINAPI *T)(void *); static T prev; long r;
    if (!prev && !(prev = (T)(void *)kex_prev_impl("RPCRT4.DLL", "RpcImpersonateClient"))) return K_RPC_S_OK;
    r = prev(binding);
    if (r == K_RPC_S_CANNOT_SUPPORT) r = K_RPC_S_OK;
    if (r == K_RPC_S_OK) kex_rpc_impersonating(GetCurrentThreadId(), TRUE);   /* nttoken_ext.c: OpenThreadToken */
    return r;
}
long KEXAPI kex_RpcRevertToSelf(void)
{
    typedef long (WINAPI *T)(void); static T prev; long r;
    kex_rpc_impersonating(GetCurrentThreadId(), FALSE);
    if (!prev && !(prev = (T)(void *)kex_prev_impl("RPCRT4.DLL", "RpcRevertToSelf"))) return K_RPC_S_OK;
    r = prev();
    return r == K_RPC_S_CANNOT_SUPPORT ? K_RPC_S_OK : r;
}
long KEXAPI kex_RpcRevertToSelfEx(void *binding)
{
    typedef long (WINAPI *T)(void *); static T prev; long r;
    kex_rpc_impersonating(GetCurrentThreadId(), FALSE);   /* (the calling thread: binding NULL is the usual case) */
    if (!prev && !(prev = (T)(void *)kex_prev_impl("RPCRT4.DLL", "RpcRevertToSelfEx"))) return K_RPC_S_OK;
    r = prev(binding);
    return r == K_RPC_S_CANNOT_SUPPORT ? K_RPC_S_OK : r;
}

/* build 206: CoImpersonateClient / CoRevertToSelf. Windows 98's OLE32 answers E_NOTIMPL (Windows 9x COM has no
 * impersonation). Measured: Google Chrome's updater service checks every COM caller (IsCOMCallerAdmin: CoImpersonateClient,
 * then the thread token's Administrators membership) and refused RegisterApp with "IsCOMCallerAdmin failed: 80004001" ->
 * setup error 0x124fb. As for RpcImpersonateClient above: Windows 98 runs everything as its one user, so the caller's
 * identity is the server's own - the thread impersonates itself (OpenThreadToken then gives it a token, as on NT) and
 * the call succeeds. Other answers pass through. KexNG\NoComImpersonate=1: Windows 98's answer (A/B). */
static int comimp_off(void)
{
    static LONG off = -1;
    if (off < 0) {
        HKEY hk; DWORD v = 0, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "NoComImpersonate", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 0;
            RegCloseKey(hk);
        }
        off = v != 0;
    }
    return (int)off;
}
BOOL KEXAPI kex_ImpersonateSelf(DWORD level); BOOL KEXAPI kex_RevertToSelf(void);   /* nttoken_ext.c */
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
HRESULT KEXAPI kex_CoImpersonateClient(void)
{
    typedef HRESULT (WINAPI *T)(void); static T prev; HRESULT hr;
    if (!prev && !(prev = (T)(void *)kex_prev_impl("OLE32.DLL", "CoImpersonateClient"))) hr = (HRESULT)0x80004001L;
    else hr = prev();
    if (hr != (HRESULT)0x80004001L /* E_NOTIMPL */ || comimp_off()) return hr;
    kex_rpc_impersonating(GetCurrentThreadId(), TRUE);
    kex_ImpersonateSelf(2 /* SecurityImpersonation */);
    {   static LONG n; if (InterlockedIncrement(&n) <= 5) kex_crashnote("CoImpersonateClient: Windows 98 has none - the thread impersonates itself (the one user)", 0, 0, 0, 0); }
    return S_OK;
}
HRESULT KEXAPI kex_CoRevertToSelf(void)
{
    typedef HRESULT (WINAPI *T)(void); static T prev; HRESULT hr;
    if (!prev && !(prev = (T)(void *)kex_prev_impl("OLE32.DLL", "CoRevertToSelf"))) hr = (HRESULT)0x80004001L;
    else hr = prev();
    if (hr != (HRESULT)0x80004001L || comimp_off()) return hr;
    kex_RevertToSelf();
    return S_OK;
}

/* build 206: CoGetCallContext(IID_IServerSecurity). Measured: Chromium's service host checks its COM callers with it
 * (chrome/windows_services/service_program/scoped_client_impersonation.cc: CoGetCallContext(IServerSecurity) ->
 * ImpersonateClient; the updater's IsCOMCallerAdmin). Windows 98's DCOM gives the call-security object, but its
 * ImpersonateClient answers E_NOTIMPL (9x COM has no impersonation): "IsCOMCallerAdmin failed: 80004001", every
 * RegisterApp2 refused with E_ACCESSDENIED, "Installation failed". The object is wrapped: QueryBlanket and
 * IsImpersonating go to Windows 98's object; ImpersonateClient / RevertToSelf answered E_NOTIMPL there become what
 * Windows 98 means - one user, so the caller's identity is the server's own: the thread impersonates itself (as
 * CoImpersonateClient above) and the call succeeds. Same switch: KexNG\NoComImpersonate=1. */
typedef struct KSS_OBJ { void **vt; LONG refs; void **real; BOOL self; } KSS_OBJ;   /* real: Windows 98's IServerSecurity */
typedef HRESULT (WINAPI *T_QI)(void *, const GUID *, void **);
typedef ULONG (WINAPI *T_AR)(void *);
typedef HRESULT (WINAPI *T_QB)(void *, DWORD *, DWORD *, WCHAR **, DWORD *, DWORD *, void **, DWORD *);
typedef HRESULT (WINAPI *T_V)(void *);
typedef BOOL (WINAPI *T_B)(void *);
#define REALF(o, i, T) ((T)((*(void ***)(o)->real)[i]))
static const GUID IID_IServerSecurity_ = { 0x0000013E, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID IID_IUnknown_r = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static int guid_eq(const GUID *a, const GUID *b) { return a && !memcmp(a, b, sizeof(GUID)); }
static HRESULT WINAPI ss_qi(KSS_OBJ *t, const GUID *r, void **o)
{
    if (!o) return E_POINTER;
    if (guid_eq(r, &IID_IUnknown_r) || guid_eq(r, &IID_IServerSecurity_)) { *o = t; InterlockedIncrement(&t->refs); return S_OK; }
    return REALF(t, 0, T_QI)(t->real, r, o);
}
static ULONG WINAPI ss_addref(KSS_OBJ *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI ss_release(KSS_OBJ *t)
{
    LONG n = InterlockedDecrement(&t->refs);
    if (!n) { REALF(t, 2, T_AR)(t->real); HeapFree(GetProcessHeap(), 0, t); }
    return (ULONG)n;
}
static HRESULT WINAPI ss_blanket(KSS_OBJ *t, DWORD *a, DWORD *z, WCHAR **p, DWORD *l, DWORD *i, void **v, DWORD *c)
{ return REALF(t, 3, T_QB)(t->real, a, z, p, l, i, v, c); }
static HRESULT WINAPI ss_imp(KSS_OBJ *t)
{
    HRESULT hr = REALF(t, 4, T_V)(t->real);
    if (hr != (HRESULT)0x80004001L) return hr;
    kex_rpc_impersonating(GetCurrentThreadId(), TRUE);
    kex_ImpersonateSelf(2 /* SecurityImpersonation */);
    t->self = TRUE;
    {   static LONG n; if (InterlockedIncrement(&n) <= 5) kex_crashnote("IServerSecurity::ImpersonateClient: Windows 98 has none - the thread impersonates itself (the one user)", 0, 0, 0, 0); }
    return S_OK;
}
static HRESULT WINAPI ss_revert(KSS_OBJ *t)
{
    HRESULT hr;
    if (t->self) { t->self = FALSE; kex_RevertToSelf(); return S_OK; }
    hr = REALF(t, 5, T_V)(t->real);
    return hr;
}
static BOOL WINAPI ss_isimp(KSS_OBJ *t) { return t->self || REALF(t, 6, T_B)(t->real); }
static void *g_ss_vt[7];
HRESULT KEXAPI kex_CoGetCallContext(const GUID *riid, void **out)
{
    typedef HRESULT (WINAPI *T)(const GUID *, void **); static T prev; HRESULT hr; KSS_OBJ *w;
    if (!prev && !(prev = (T)(void *)kex_prev_impl("OLE32.DLL", "CoGetCallContext"))) return (HRESULT)0x80004001L;
    hr = prev(riid, out);
    if (FAILED(hr) || !out || !*out || !guid_eq(riid, &IID_IServerSecurity_) || comimp_off()) return hr;
    if (!(w = (KSS_OBJ *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *w))) return hr;
    if (!g_ss_vt[0]) {
        g_ss_vt[1] = (void *)ss_addref; g_ss_vt[2] = (void *)ss_release; g_ss_vt[3] = (void *)ss_blanket;
        g_ss_vt[4] = (void *)ss_imp; g_ss_vt[5] = (void *)ss_revert; g_ss_vt[6] = (void *)ss_isimp;
        g_ss_vt[0] = (void *)ss_qi;
    }
    w->vt = g_ss_vt; w->refs = 1; w->real = (void **)*out;
    *out = w;
    return S_OK;
}

/* build 205: two RPC server queries of Windows Vista that Office 2010's licensing service OSPPSVC.EXE imports (it would
 * not load: "linked to missing export RPCRT4.DLL:I_RpcBindingInqLocalClientPID"). Windows 98's RPCRT4 serves local RPC
 * (ncalrpc - Office's Source Engine service answers setup over it), but cannot name the calling process.
 *   RpcServerInqCallAttributesW/A  V1/V2: a local (LRPC) call; authentication level and service from Windows 98's
 *                                  RpcBindingInqAuthClient (none when the call is not authenticated); no principal
 *                                  names (length 0); client process id 0 (unknown); call type "complete"
 *   I_RpcBindingInqLocalClientPID  RPC_S_CANNOT_SUPPORT, NT's answer where the transport has no process id */
#define K_RPC_S_INVALID_ARG 87
long KEXAPI kex_I_RpcBindingInqLocalClientPID(void *binding, unsigned long *pid)
{
    if (!pid) return K_RPC_S_INVALID_ARG;
    *pid = 0;
    return 1764 /* RPC_S_CANNOT_SUPPORT */;
}
static long inq_call_attributes(void *binding, ULONG *a)
{
    typedef long (WINAPI *T_AUTH)(void *, void **, void **, unsigned long *, unsigned long *, unsigned long *, unsigned long *);
    static T_AUTH auth; unsigned long lvl = 1 /* RPC_C_AUTHN_LEVEL_NONE */, svc = 0 /* RPC_C_AUTHN_NONE */;
    if (!a || (a[0] != 1 && a[0] != 2)) return K_RPC_S_INVALID_ARG;
    if (!auth) auth = (T_AUTH)(void *)kex_prev_impl("RPCRT4.DLL", "RpcBindingInqAuthClientA");
    if (auth) { unsigned long l = 0, s = 0, az = 0; if (auth(binding, NULL, NULL, &l, &s, &az, NULL) == 0) { lvl = l; svc = s; } }
    /* V1: Version, Flags, ServerPrincipalNameBufferLength, ServerPrincipalName, ClientPrincipalNameBufferLength,
     *     ClientPrincipalName, AuthenticationLevel, AuthenticationService, NullSession */
    if (a[1] & 2 /* RPC_QUERY_SERVER_PRINCIPAL_NAME */) a[2] = 0;
    if (a[1] & 4 /* RPC_QUERY_CLIENT_PRINCIPAL_NAME */) a[4] = 0;
    a[6] = lvl; a[7] = svc; a[8] = FALSE;
    if (a[0] == 2) {   /* V2: KernelModeCaller, ProtocolSequence, IsClientLocal, ClientPID, CallStatus, CallType,
                        *     CallLocalAddress, OpNum, InterfaceUuid */
        a[9] = FALSE; a[10] = 3 /* RPC_PROTSEQ_LRPC */; a[11] = 1 /* rcclLocal */; a[12] = 0; a[13] = 0;
        a[14] = 0 /* rctNormal */; if (a[1] & 8 /* RPC_QUERY_CALL_LOCAL_ADDRESS */) a[15] = 0;
    }
    return K_RPC_S_OK;
}
long KEXAPI kex_RpcServerInqCallAttributesW(void *binding, void *attrs) { return inq_call_attributes(binding, (ULONG *)attrs); }
long KEXAPI kex_RpcServerInqCallAttributesA(void *binding, void *attrs) { return inq_call_attributes(binding, (ULONG *)attrs); }

/* build 205: RpcBindingSetAuthInfo(Ex) with NTLM (RPC_C_AUTHN_WINNT) on a local (ncalrpc) binding. Windows 98's RPCRT4
 * has no NTLM for local RPC and answers RPC_S_UNKNOWN_AUTHN_SERVICE (1747): Office 2010 setup failed in
 * CAInstallSppPlugin ("Failed to open Token Store HResult: 0x800706d3" - osppc.dll binds to the licensing service
 * osppsvc with packet privacy + NTLM). A local call on Windows 98 never leaves the machine and there is one user, so on
 * an ncalrpc binding, and only after exactly that error, the binding is set without authentication (what Windows 98 can
 * do). Other transports keep the error. */
static int is_lrpc_binding(void *b)
{
    typedef long (WINAPI *T_TS)(void *, unsigned char **); typedef long (WINAPI *T_FS)(unsigned char **);
    static T_TS ts; static T_FS fs; unsigned char *s = NULL; int r = 0;
    if (!ts) ts = (T_TS)(void *)kex_prev_impl("RPCRT4.DLL", "RpcBindingToStringBindingA");
    if (!fs) fs = (T_FS)(void *)kex_prev_impl("RPCRT4.DLL", "RpcStringFreeA");
    if (!ts || ts(b, &s) != 0 || !s) return 0;
    {   const char *p = (const char *)s, *q = "ncalrpc:", *at;
        for (at = p; *at && *at != '@' && *at != ':'; at++) ;
        if (*at == '@') p = at + 1;                      /* an object UUID may come first: "uuid@ncalrpc:..." */
        for (r = 1; *q; q++, p++) { char x = *p; if (x >= 'A' && x <= 'Z') x += 32; if (x != *q) { r = 0; break; } }
    }
    if (fs) fs(&s);
    return r;
}
static void lrpc_note(unsigned long svc, unsigned long lvl)
{
    static volatile LONG n;
    if (InterlockedIncrement(&n) <= 3) kex_crashnote("RPC: local binding without the requested authentication (service, level, -, -)", svc, lvl, 0, 0);
}
#define AUTH_RETRY(r, b, svc, lvl, call_none) \
    if ((r) == 1747 /* RPC_S_UNKNOWN_AUTHN_SERVICE */ && (svc) != 0 && is_lrpc_binding(b)) { lrpc_note(svc, lvl); r = (call_none); }
long KEXAPI kex_RpcBindingSetAuthInfoExW(void *b, void *spn, unsigned long lvl, unsigned long svc, void *id, unsigned long az, void *qos)
{
    typedef long (WINAPI *T)(void *, void *, unsigned long, unsigned long, void *, unsigned long, void *); static T p; long r;
    if (!p && !(p = (T)(void *)kex_prev_impl("RPCRT4.DLL", "RpcBindingSetAuthInfoExW"))) return 1764;
    r = p(b, spn, lvl, svc, id, az, qos);
    AUTH_RETRY(r, b, svc, lvl, p(b, NULL, 1 /* RPC_C_AUTHN_LEVEL_NONE */, 0 /* RPC_C_AUTHN_NONE */, NULL, 0, NULL))
    return r;
}
long KEXAPI kex_RpcBindingSetAuthInfoExA(void *b, void *spn, unsigned long lvl, unsigned long svc, void *id, unsigned long az, void *qos)
{
    typedef long (WINAPI *T)(void *, void *, unsigned long, unsigned long, void *, unsigned long, void *); static T p; long r;
    if (!p && !(p = (T)(void *)kex_prev_impl("RPCRT4.DLL", "RpcBindingSetAuthInfoExA"))) return 1764;
    r = p(b, spn, lvl, svc, id, az, qos);
    AUTH_RETRY(r, b, svc, lvl, p(b, NULL, 1, 0, NULL, 0, NULL))
    return r;
}
long KEXAPI kex_RpcBindingSetAuthInfoW(void *b, void *spn, unsigned long lvl, unsigned long svc, void *id, unsigned long az)
{
    typedef long (WINAPI *T)(void *, void *, unsigned long, unsigned long, void *, unsigned long); static T p; long r;
    if (!p && !(p = (T)(void *)kex_prev_impl("RPCRT4.DLL", "RpcBindingSetAuthInfoW"))) return 1764;
    r = p(b, spn, lvl, svc, id, az);
    AUTH_RETRY(r, b, svc, lvl, p(b, NULL, 1, 0, NULL, 0))
    return r;
}
long KEXAPI kex_RpcBindingSetAuthInfoA(void *b, void *spn, unsigned long lvl, unsigned long svc, void *id, unsigned long az)
{
    typedef long (WINAPI *T)(void *, void *, unsigned long, unsigned long, void *, unsigned long); static T p; long r;
    if (!p && !(p = (T)(void *)kex_prev_impl("RPCRT4.DLL", "RpcBindingSetAuthInfoA"))) return 1764;
    r = p(b, spn, lvl, svc, id, az);
    AUTH_RETRY(r, b, svc, lvl, p(b, NULL, 1, 0, NULL, 0))
    return r;
}
