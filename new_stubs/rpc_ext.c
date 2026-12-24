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
 *   NdrAsyncClientCall, RpcAsync...  asynchronous calls: rpcasync_ext.c (build NEXT; before that every call failed)
 */
#include "kexnt_common.h"

#define K_RPC_S_OK                    0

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

/* RpcAsync..., NdrAsyncClientCall: rpcasync_ext.c (build NEXT) */

/* RpcImpersonateClient / RpcRevertToSelf: Windows 98's RPCRT4 answers RPC_S_CANNOT_SUPPORT (1764) for both, also
 * inside a server call (probes/ndr5.c Imp). Windows 98 runs everything in one security context, so impersonating the
 * local caller changes nothing: NT's answer for that, RPC_S_OK. Office 2007's OSE impersonates the setup program
 * for every "create download" call and gave up with 0x800706E4. Other errors pass through unchanged. While a thread
 * is impersonating, OpenThreadToken gives it a token (nttoken_ext.c), as on NT. */
#define K_RPC_S_CANNOT_SUPPORT 1764
FARPROC kex_prev_impl(const char *dll, const char *name);   /* gdiguard_ext.c */
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
void kex_rpc_impersonating(DWORD tid, BOOL on);             /* nttoken_ext.c */
BOOL kex_rpc_imp_active(DWORD tid); BOOL KEXAPI kex_ImpersonateSelf(DWORD level); BOOL KEXAPI kex_RevertToSelf(void);   /* nttoken_ext.c */
int kex_tok_on(void);                                       /* token_ext.c */
long KEXAPI kex_RpcImpersonateClient(void *binding)
{
    typedef long (WINAPI *T)(void *); static T prev; long r;
    if (!prev && !(prev = (T)(void *)kex_prev_impl("RPCRT4.DLL", "RpcImpersonateClient"))) return K_RPC_S_OK;
    r = prev(binding);
    if (r == K_RPC_S_CANNOT_SUPPORT) r = K_RPC_S_OK;
    if (r == K_RPC_S_OK) {
        kex_rpc_impersonating(GetCurrentThreadId(), TRUE);   /* nttoken_ext.c: OpenThreadToken */
        /* 2026-12-21: with the sandbox support on (KexNG\SandboxEnforce) OpenThreadToken answers from token_ext.c's thread
         * tokens, which knew nothing of this call: ERROR_NO_TOKEN, and Office 2007's setup ended when its Source Engine
         * (OSE) checked its caller ("Failed to create download ... 0x800703f0"). The thread takes the server's own token,
         * as kex_CoImpersonateClient does (Windows 98: one user; the transport cannot name the calling process). */
        if (kex_tok_on() && !kex_ImpersonateSelf(2 /* SecurityImpersonation */)) { kex_rpc_impersonating(GetCurrentThreadId(), FALSE); r = 5 /* RPC_S_ACCESS_DENIED */; }
    }
    return r;
}
/* the end of an RPC impersonation; only a thread RpcImpersonateClient marked gives its token back */
static void rpc_revert(void)
{
    if (kex_rpc_imp_active(GetCurrentThreadId())) kex_RevertToSelf();   /* also clears the mark */
}
long KEXAPI kex_RpcRevertToSelf(void)
{
    typedef long (WINAPI *T)(void); static T prev; long r;
    rpc_revert();
    if (!prev && !(prev = (T)(void *)kex_prev_impl("RPCRT4.DLL", "RpcRevertToSelf"))) return K_RPC_S_OK;
    r = prev();
    return r == K_RPC_S_CANNOT_SUPPORT ? K_RPC_S_OK : r;
}
long KEXAPI kex_RpcRevertToSelfEx(void *binding)
{
    typedef long (WINAPI *T)(void *); static T prev; long r;
    rpc_revert();   /* (the calling thread: binding NULL is the usual case) */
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
static int kex_rpc_in_seccb(void);
long KEXAPI kex_I_RpcBindingInqLocalClientPID(void *binding, unsigned long *pid)
{
    if (!pid) return K_RPC_S_INVALID_ARG;
    *pid = 0;
    return 1764 /* RPC_S_CANNOT_SUPPORT */;
}
static long inq_call_attributes(void *binding, ULONG *a)
{
    typedef long (WINAPI *T_AUTH)(void *, void **, void **, unsigned long *, unsigned long *, unsigned long *);   /* 6 arguments (stdcall @24) */
    static T_AUTH auth; unsigned long lvl = 1 /* RPC_C_AUTHN_LEVEL_NONE */, svc = 0 /* RPC_C_AUTHN_NONE */;
    if (!a || (a[0] != 1 && a[0] != 2)) return K_RPC_S_INVALID_ARG;
    if (!auth) auth = (T_AUTH)(void *)kex_prev_impl("RPCRT4.DLL", "RpcBindingInqAuthClientA");
    if (auth) { unsigned long l = 0, s = 0, az = 0; if (auth(binding, NULL, NULL, &l, &s, &az) == 0) { lvl = l; svc = s; } }
    if (lvl <= 1 && kex_rpc_in_seccb() == 2) { lvl = 6 /* RPC_C_AUTHN_LEVEL_PKT_PRIVACY */; svc = 10 /* RPC_C_AUTHN_WINNT */; }   /* see seccb_run */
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
/* build NEXT: decided before the call, no longer after error 1747: that error came from the wrong version number in kexnt's SSPI table
 * (kex_InitSecurityInterfaceA). With NTLM found, Windows 98 asks the local server for its principal name first and waits
 * without end when there is none ("Cannot start Microsoft Outlook"). */
#define LRPC_NOAUTH(b, svc, lvl, call_none) \
    if ((svc) != 0 && is_lrpc_binding(b)) { lrpc_note(svc, lvl); return (call_none); }
/* build NEXT: RPC_C_AUTHN_GSS_NEGOTIATE (9) on a network binding. Negotiate picks Kerberos in a domain and NTLM otherwise; Windows 98 has
 * NTLM for RPC but not Negotiate (1747), so Outlook 2010 never sent a byte to an Exchange server ("The connection to Microsoft
 * Exchange is unavailable"; it asks for Negotiate with packet privacy). After exactly that error NTLM is taken - an Exchange server accepts
 * both. NTLM does not use the principal name, but without one Windows 98 asks the server for it first and fails with
 * RPC_S_BINDING_INCOMPLETE (1819) on a binding whose end point is not known yet: the program's name is passed on, or "server". */
#define SPN_OR(t, spn, def) ((spn) && *(const t *)(spn) ? (spn) : (void *)(def))
#define NEGO_RETRY(r, b, svc, lvl, call_ntlm) \
    if ((r) == 1747 && (svc) == 9) { static volatile LONG kn; r = (call_ntlm); \
        if (InterlockedIncrement(&kn) <= 3) kex_crashnote("RPC: Negotiate asked for, NTLM used (level, result, -, -)", lvl, (DWORD)(r), 0, 0); }
void kex_rpc_auth_note(int kind, void *b, void *spn, unsigned long lvl, unsigned long svc, void *id, unsigned long az, void *qos);   /* rpcasync_ext.c: remembered for asynchronous calls */
static long auth_ExW(void *b, void *spn, unsigned long lvl, unsigned long svc, void *id, unsigned long az, void *qos)
{
    typedef long (WINAPI *T)(void *, void *, unsigned long, unsigned long, void *, unsigned long, void *); static T p; long r;
    if (!p && !(p = (T)(void *)kex_prev_impl("RPCRT4.DLL", "RpcBindingSetAuthInfoExW"))) return 1764;
    LRPC_NOAUTH(b, svc, lvl, p(b, NULL, 1 /* RPC_C_AUTHN_LEVEL_NONE */, 0 /* RPC_C_AUTHN_NONE */, NULL, 0, NULL))
    r = p(b, spn, lvl, svc, id, az, qos);
    NEGO_RETRY(r, b, svc, lvl, p(b, SPN_OR(WORD, spn, L"server"), lvl, 10, id, az, qos))
    return r;
}
static long auth_ExA(void *b, void *spn, unsigned long lvl, unsigned long svc, void *id, unsigned long az, void *qos)
{
    typedef long (WINAPI *T)(void *, void *, unsigned long, unsigned long, void *, unsigned long, void *); static T p; long r;
    if (!p && !(p = (T)(void *)kex_prev_impl("RPCRT4.DLL", "RpcBindingSetAuthInfoExA"))) return 1764;
    LRPC_NOAUTH(b, svc, lvl, p(b, NULL, 1, 0, NULL, 0, NULL))
    r = p(b, spn, lvl, svc, id, az, qos);
    NEGO_RETRY(r, b, svc, lvl, p(b, SPN_OR(char, spn, "server"), lvl, 10, id, az, qos))
    return r;
}
static long auth_W(void *b, void *spn, unsigned long lvl, unsigned long svc, void *id, unsigned long az)
{
    typedef long (WINAPI *T)(void *, void *, unsigned long, unsigned long, void *, unsigned long); static T p; long r;
    if (!p && !(p = (T)(void *)kex_prev_impl("RPCRT4.DLL", "RpcBindingSetAuthInfoW"))) return 1764;
    LRPC_NOAUTH(b, svc, lvl, p(b, NULL, 1, 0, NULL, 0))
    r = p(b, spn, lvl, svc, id, az);
    NEGO_RETRY(r, b, svc, lvl, p(b, SPN_OR(WORD, spn, L"server"), lvl, 10, id, az))
    return r;
}
static long auth_A(void *b, void *spn, unsigned long lvl, unsigned long svc, void *id, unsigned long az)
{
    typedef long (WINAPI *T)(void *, void *, unsigned long, unsigned long, void *, unsigned long); static T p; long r;
    if (!p && !(p = (T)(void *)kex_prev_impl("RPCRT4.DLL", "RpcBindingSetAuthInfoA"))) return 1764;
    LRPC_NOAUTH(b, svc, lvl, p(b, NULL, 1, 0, NULL, 0))
    r = p(b, spn, lvl, svc, id, az);
    NEGO_RETRY(r, b, svc, lvl, p(b, SPN_OR(char, spn, "server"), lvl, 10, id, az))
    return r;
}
long kex_rpc_auth_apply(int kind, void *b, void *spn, unsigned long lvl, unsigned long svc, void *id, unsigned long az, void *qos)
{
    return kind == 0 ? auth_ExW(b, spn, lvl, svc, id, az, qos) : kind == 1 ? auth_ExA(b, spn, lvl, svc, id, az, qos) : kind == 2 ? auth_W(b, spn, lvl, svc, id, az) : auth_A(b, spn, lvl, svc, id, az);
}
static long auth_set(int kind, void *b, void *spn, unsigned long lvl, unsigned long svc, void *id, unsigned long az, void *qos)
{
    long r = kex_rpc_auth_apply(kind, b, spn, lvl, svc, id, az, qos);
    if (!r) { DWORD e = GetLastError(); kex_rpc_auth_note(kind, b, spn, lvl, svc, id, az, qos); SetLastError(e); }
    return r;
}
long KEXAPI kex_RpcBindingSetAuthInfoExW(void *b, void *spn, unsigned long lvl, unsigned long svc, void *id, unsigned long az, void *qos) { return auth_set(0, b, spn, lvl, svc, id, az, qos); }
long KEXAPI kex_RpcBindingSetAuthInfoExA(void *b, void *spn, unsigned long lvl, unsigned long svc, void *id, unsigned long az, void *qos) { return auth_set(1, b, spn, lvl, svc, id, az, qos); }
long KEXAPI kex_RpcBindingSetAuthInfoW(void *b, void *spn, unsigned long lvl, unsigned long svc, void *id, unsigned long az) { return auth_set(2, b, spn, lvl, svc, id, az, NULL); }
long KEXAPI kex_RpcBindingSetAuthInfoA(void *b, void *spn, unsigned long lvl, unsigned long svc, void *id, unsigned long az) { return auth_set(3, b, spn, lvl, svc, id, az, NULL); }

/* Office 2010 (2026-12-20): interface security callbacks. NT's RPC runtime calls the callback given to
 * RpcServerRegisterIfEx before every call it dispatches to the interface and rejects the call (RPC_S_ACCESS_DENIED)
 * when it fails. Windows 98's RPCRT4 stores the callback but never called it for Office's licensing calls (a hardware
 * breakpoint on OSPPSVC's callback stayed silent while Outlook's calls were served). OSPPSVC loads its token store in
 * that callback, before the first call is handled; on Windows 98 the store was loaded only by a timer queue timer that
 * may run later, so a call that came first crashed in the service (EnterCriticalSection on a NULL lock -> 0x3e6 at the
 * client -> "Microsoft Office cannot verify the license for this product").
 * kexnt now registers a copy of such an interface whose dispatch table leads to kex_rpc_dispatch: it calls the
 * callback, then the program's own dispatch function for the procedure (read from the program's table at call time -
 * OSPPSVC fills its table while it runs, with RPCRT4's own NdrServerCall2). RpcServerUnregisterIf maps back to the copy.
 * A local (ncalrpc) call that Windows 98 left without authentication - kexnt drops the NTLM a local client asks for,
 * kex_RpcBindingSetAuthInfoExW above - is reported to the callback as authenticated with NTLM at packet privacy,
 * which is what that client asked for (on Windows 98 a local call never leaves the machine and there is one user).
 * Only inside the callback; the program's own procedures see the call as Windows 98 reports it.
 * KexNG\NoRpcSecCallback=1: callbacks are not called (as before). */
typedef long (WINAPI *T_IFCB)(void *iface, void *ctx);
typedef void (WINAPI *T_DISP)(void *msg);
typedef struct { unsigned int count; T_DISP *table; } KDISPTAB;        /* RPC_DISPATCH_TABLE */
typedef struct { void *iface, *copy; T_IFCB cb; } KIFCB;
#define NIFCB 32
static KIFCB g_ifcb[NIFCB];
static volatile LONG g_ifcb_n, g_ifcb_lock;
static DWORD g_seccb_tls = TLS_OUT_OF_INDEXES;
static int kex_rpc_in_seccb(void)
{
    return g_seccb_tls != TLS_OUT_OF_INDEXES ? (int)(ULONG_PTR)TlsGetValue(g_seccb_tls) : 0;
}
static int seccb_off(void)
{
    static LONG off = -1;
    if (off < 0) {
        HKEY hk; DWORD v = 0, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "NoRpcSecCallback", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 0;
            RegCloseKey(hk);
        }
        off = v != 0;
    }
    return (int)off;
}
/* by_copy: `p` is the interface a call came with. Windows 98's RPCRT4 keeps its own copy of a registered interface
 * and hands that to the dispatch function, so the record is found by the dispatch table pointer it copied from ours. */
static KIFCB *ifcb_find(void *p, int by_copy)
{
    LONG i, n = g_ifcb_n;
    void *dt = by_copy && p ? *(void **)((char *)p + 0x2c) : NULL;
    for (i = 0; i < n && i < NIFCB; i++)
        if (by_copy ? (g_ifcb[i].copy == p || (dt && *(void **)((char *)g_ifcb[i].copy + 0x2c) == dt)) : g_ifcb[i].iface == p)
            return &g_ifcb[i];
    return NULL;
}
/* every entry of a copied interface's dispatch table: RPC_MESSAGE Handle +0, ProcNum +0x10, RpcInterfaceInformation +0x18 */
static void WINAPI kex_rpc_dispatch(void *msg)
{
    void **pif = (void **)((char *)msg + 0x18), *h = *(void **)msg, *given = *pif; KIFCB *r = ifcb_find(given, 1);
    DWORD pn = *(DWORD *)((char *)msg + 0x10); const KDISPTAB *dt; T_DISP fn; long st;
    if (!r) {                                             /* cannot happen: only copies lead here */
        typedef void (WINAPI *T_RE)(long); T_RE re = (T_RE)(void *)kex_prev_impl("RPCRT4.DLL", "RpcRaiseException");
        kex_crashnote("RPC: call for an unknown interface copy (interface, procedure, -, -)", (DWORD)(ULONG_PTR)given, pn, 0, 0);
        if (re) re(1745 /* RPC_S_PROCNUM_OUT_OF_RANGE */);
        return;
    }
    TlsSetValue(g_seccb_tls, (void *)(ULONG_PTR)(is_lrpc_binding(h) ? 2 : 1));
    st = r->cb(r->iface, h);
    TlsSetValue(g_seccb_tls, NULL);
    {   static volatile LONG nn; if (InterlockedIncrement(&nn) <= 5 || st != K_RPC_S_OK)
            kex_crashnote("RPC: security callback before the call (interface, procedure, callback result, -)",
                          (DWORD)(ULONG_PTR)r->iface, pn, (DWORD)st, 0); }
    if (st != K_RPC_S_OK) {
        typedef void (WINAPI *T_RE)(long); static T_RE re;
        if (!re) re = (T_RE)(void *)kex_prev_impl("RPCRT4.DLL", "RpcRaiseException");
        if (re) re(5 /* RPC_S_ACCESS_DENIED */);
        return;
    }
    dt = *(const KDISPTAB **)((char *)r->iface + 0x2c);  /* the program's own table, as it is now */
    if (!dt || pn >= dt->count || !(fn = dt->table[pn])) return;
    *pif = r->iface;                                      /* the program's stubs see their own interface */
    fn(msg);
    *pif = given;
}
static void *iface_copy(void *iface)
{
    DWORD len = *(DWORD *)iface; const KDISPTAB *dt = *(const KDISPTAB **)((char *)iface + 0x2c);
    BYTE *c; KDISPTAB *nt; T_DISP *tab; unsigned k;
    if (len < 0x44 || len > 0x1000 || !dt || !dt->count || dt->count > 4096) return NULL;
    c = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, len + sizeof(KDISPTAB) + dt->count * sizeof(T_DISP));
    if (!c) return NULL;
    memcpy(c, iface, len);
    nt = (KDISPTAB *)(c + len); tab = (T_DISP *)(nt + 1);
    for (k = 0; k < dt->count; k++) tab[k] = kex_rpc_dispatch;
    nt->count = dt->count; nt->table = tab;
    *(KDISPTAB **)(c + 0x2c) = nt;
    return c;
}
/* a callback inside a DLL of the Windows system folder (Windows 98's own OLE32 registers its COM interfaces with one)
 * stays with Windows 98's RPCRT4: only a program's own interfaces are copied */
static int in_system_dll(const void *a)
{
    MEMORY_BASIC_INFORMATION m; char f[MAX_PATH], d[MAX_PATH]; UINT n;
    if (!VirtualQuery(a, &m, sizeof(m)) || !m.AllocationBase) return 1;
    if (!GetModuleFileNameA((HMODULE)m.AllocationBase, f, sizeof(f))) return 1;
    n = GetSystemDirectoryA(d, sizeof(d));
    if (!n || n >= sizeof(d) - 1) return 1;
    return CompareStringA(LOCALE_SYSTEM_DEFAULT, NORM_IGNORECASE, f, (int)n, d, (int)n) == CSTR_EQUAL && f[n] == '\\';
}
long KEXAPI kex_RpcServerRegisterIfEx(void *iface, void *mgrtype, void *epv, unsigned int flags, unsigned int maxcalls, void *cb)
{
    typedef long (WINAPI *T)(void *, void *, void *, unsigned int, unsigned int, void *); static T p; long r;
    void *copy = NULL; KIFCB *rec;
    if (!p && !(p = (T)(void *)kex_prev_impl("RPCRT4.DLL", "RpcServerRegisterIfEx"))) return 1764;
    if (cb && iface && !seccb_off() && !in_system_dll(cb)) {
        if (g_seccb_tls == TLS_OUT_OF_INDEXES) {
            DWORD t = TlsAlloc();
            if (t != TLS_OUT_OF_INDEXES && InterlockedCompareExchange((LONG *)&g_seccb_tls, (LONG)t, (LONG)TLS_OUT_OF_INDEXES) != (LONG)TLS_OUT_OF_INDEXES) TlsFree(t);
        }
        kex_spin_acquire(&g_ifcb_lock);
        if ((rec = ifcb_find(iface, 0)) != NULL) copy = rec->copy;
        else if (g_ifcb_n < NIFCB && g_seccb_tls != TLS_OUT_OF_INDEXES && (copy = iface_copy(iface)) != NULL) {
            g_ifcb[g_ifcb_n].iface = iface; g_ifcb[g_ifcb_n].copy = copy; g_ifcb[g_ifcb_n].cb = (T_IFCB)cb;
            InterlockedIncrement(&g_ifcb_n);
        }
        InterlockedExchange(&g_ifcb_lock, 0);
        kex_crashnote("RPC: interface registered with a security callback - kexnt calls it before each call (interface, callback, flags, copy)",
                      (DWORD)(ULONG_PTR)iface, (DWORD)(ULONG_PTR)cb, flags, (DWORD)(ULONG_PTR)copy);
    }
    r = p(copy ? copy : iface, mgrtype, epv, flags, maxcalls, cb);
    return r;
}
long KEXAPI kex_RpcServerUnregisterIf(void *iface, void *mgrtype, unsigned int wait)
{
    typedef long (WINAPI *T)(void *, void *, unsigned int); static T p; KIFCB *rec = iface ? ifcb_find(iface, 0) : NULL;
    if (!p && !(p = (T)(void *)kex_prev_impl("RPCRT4.DLL", "RpcServerUnregisterIf"))) return 1764;
    return p(rec ? rec->copy : iface, mgrtype, wait);
}
