/*
 * nt61_ext.c - small Windows Vista/7 functions the .NET Framework 4.8 runtime imports (build 144).
 *
 * Measured with probes/gpa.c over the imports of the 4.8 native DLLs (clr.dll, clrjit.dll, mscoreei.dll, WPF's
 * wpfgfx/wpftxt/PresentationNative, System.Data, the private VC++ runtime): missing on Windows 98 + KernelEx were
 *   AddAccessAllowedAceEx     the ACE is appended to the ACL (the layout Windows uses), with its inheritance flags
 *                             (AddAccessDeniedAceEx the same, build 149: Java 7's nio.dll)
 *   IsTokenRestricted         FALSE: Windows 98 has no restricted tokens
 *   GetNLSVersionEx           the sorting version of the one sorting table Windows 98 has (fixed values, no custom GUID)
 *   InterlockedCompareExchange64  CMPXCHG8B when the CPU has it (every Pentium), else a lock (cpu_ext.c)
 *   WerSetFlags, WerGetFlags  the flags are kept and given back; there is no Windows Error Reporting to configure
 * (QueryActCtxW: actctx_ext.c; GetAddrInfoW, FreeAddrInfoW, GetNameInfoW, WSAPoll: ws_ext.c.)
 */
#include "kexnt_common.h"
#include <objbase.h>

static DWORD sid_len_k(const BYTE *sid) { return 8 + 4 * (DWORD)sid[1]; }

static BOOL add_ace(BYTE type, PACL acl, DWORD rev, DWORD aceflags, DWORD mask, PSID sid)
{
    BYTE *a = (BYTE *)acl, *p; DWORD i, cnt, size, end, sl, as;
    if (!a || !sid || IsBadReadPtr(a, 8) || IsBadReadPtr(sid, 8) || ((BYTE *)sid)[0] != 1 || ((BYTE *)sid)[1] > 15 ||
        (aceflags & ~0x1FUL)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    size = *(WORD *)(a + 2); cnt = *(WORD *)(a + 4);
    for (p = a + 8, i = 0; i < cnt; i++) {
        if ((DWORD)(p - a) + 4 > size || *(WORD *)(p + 2) < 4) { SetLastError(ERROR_INVALID_ACL); return FALSE; }
        p += *(WORD *)(p + 2);
    }
    end = (DWORD)(p - a); sl = sid_len_k((BYTE *)sid); as = 8 + sl;
    if (end + as > size) { SetLastError(ERROR_ALLOTTED_SPACE_EXCEEDED); return FALSE; }
    p[0] = type; p[1] = (BYTE)aceflags; *(WORD *)(p + 2) = (WORD)as;
    *(DWORD *)(p + 4) = mask; memcpy(p + 8, sid, sl);
    *(WORD *)(a + 4) = (WORD)(cnt + 1);
    if (rev > a[0]) a[0] = (BYTE)rev;
    return TRUE;
}

BOOL KEXAPI kex_AddAccessAllowedAceEx(PACL acl, DWORD rev, DWORD aceflags, DWORD mask, PSID sid)
{ return add_ace(0 /* ACCESS_ALLOWED_ACE_TYPE */, acl, rev, aceflags, mask, sid); }
/* build 149: Java 7's nio.dll imports it (KEXIMP: the DLL could not load -> no java.nio.file, no time zones) */
BOOL KEXAPI kex_AddAccessDeniedAceEx(PACL acl, DWORD rev, DWORD aceflags, DWORD mask, PSID sid)
{ return add_ace(1 /* ACCESS_DENIED_ACE_TYPE */, acl, rev, aceflags, mask, sid); }

/* build 206: Office 2010's setup builds its COM server's DACL with AddAccessDeniedAce; Windows 98's ADVAPI32 has only a
 * stub (ERROR_CALL_NOT_IMPLEMENTED) -> "Failed to initialize the Security for the COM Server 0x80070078". Same as the
 * Ex forms without inheritance flags. */
BOOL KEXAPI kex_AddAccessDeniedAce(PACL acl, DWORD rev, DWORD mask, PSID sid)
{ return add_ace(1 /* ACCESS_DENIED_ACE_TYPE */, acl, rev, 0, mask, sid); }

/* build 216: KernelEx's AddAccessAllowedAce says TRUE and adds nothing: the list stays empty, which refuses everybody
 * (probes/appcont.c) */
BOOL KEXAPI kex_AddAccessAllowedAce(PACL acl, DWORD rev, DWORD mask, PSID sid)
{ return add_ace(0 /* ACCESS_ALLOWED_ACE_TYPE */, acl, rev, 0, mask, sid); }

BOOL KEXAPI kex_IsTokenRestricted(HANDLE token)
{
    int kex_tok_on(void); int kex_tok_is(HANDLE); BOOL kex_tok_is_restricted(HANDLE);   /* M5 S1 (token_ext.c) */
    if (kex_tok_on() && kex_tok_is(token)) return kex_tok_is_restricted(token);
    SetLastError(ERROR_SUCCESS); return FALSE;
}

typedef struct { DWORD size, nls, defined, effective; GUID custom; } K_NLSVERSIONINFOEX;
BOOL KEXAPI kex_GetNLSVersionEx(DWORD function, LPCWSTR locale, K_NLSVERSIONINFOEX *info)
{
    (void)locale;
    if (function != 1 /* COMPARE_STRING */ || !info) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (info->size < 12) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    info->nls = 0x00000410UL; info->defined = 0x00000410UL;     /* Windows 98 (4.10): one sorting table, never changed */
    if (info->size >= sizeof(K_NLSVERSIONINFOEX)) { info->effective = 0; memset(&info->custom, 0, sizeof(GUID)); }
    return TRUE;
}

KEX_BODY LONGLONG ice64_body(int p6, volatile LONGLONG *dest, LONGLONG exch, LONGLONG comp)
{
    return KEX_CAS64_F(p6, dest, exch, comp);         /* cmpxchg8b; process-wide lock on CPUs without it */
}
KEX_P6_CLONE(LONGLONG, ice64, (volatile LONGLONG *dest, LONGLONG exch, LONGLONG comp), , dest, exch, comp)
LONGLONG KEXAPI kex_InterlockedCompareExchange64(volatile LONGLONG *dest, LONGLONG exch, LONGLONG comp)
{
    return KEX_P6_CALL(ice64, (dest, exch, comp));
}

/* Nothing reports errors here, but the flags can be read back. Newer Go programs import both functions and call them at every
 * start: WerGetFlags(this process), then WerSetFlags(those | "no window") (probes/werflags.c). Another process's flags are given as 0:
 * reading its memory can hang on Windows 98 (ARCHITECTURE.md "Build 215"). */
static DWORD g_wer_flags;
HRESULT KEXAPI kex_WerSetFlags(DWORD flags) { g_wer_flags = flags; return S_OK; }
HRESULT KEXAPI kex_WerGetFlags(HANDLE process, DWORD *flags)
{
    DWORD kex_process_id(HANDLE); DWORD pid, le = GetLastError();
    if (!flags) return E_INVALIDARG;
    pid = process == GetCurrentProcess() ? GetCurrentProcessId() : kex_process_id(process);
    SetLastError(le);
    if (!pid) return HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE);
    *flags = pid == GetCurrentProcessId() ? g_wer_flags : 0;
    return S_OK;
}

/* ---- the .NET Framework 4.8 Setup.exe (and its SetupEngine.dll) imports, missing on Windows 98 (probe gpa.c):
 *   NtQuerySystemTime          (NTDLL) the system time as a FILETIME count, from GetSystemTimeAsFileTime
 *   UuidCreateSequential       (RPCRT4) a new UUID: kexnt's UuidCreate (no network card address is used on NT 5+ either
 *                              unless asked; callers only need uniqueness)
 *   _strtoui64                 (MSVCRT) unsigned 64-bit strtoul: base 0/2-36, leading blanks, sign, 0x / 0 prefixes */
LONG KEXAPI kex_NtQuerySystemTime(LARGE_INTEGER *t)
{
    FILETIME f;
    if (!t || IsBadWritePtr(t, sizeof(*t))) return (LONG)0xC0000005L;   /* STATUS_ACCESS_VIOLATION */
    GetSystemTimeAsFileTime(&f);
    t->LowPart = f.dwLowDateTime; t->HighPart = (LONG)f.dwHighDateTime;
    return 0;
}

LONG KEXAPI kex_UuidCreate(GUID *g);   /* sysdll_ext.c */
LONG KEXAPI kex_UuidCreateSequential(GUID *g) { return kex_UuidCreate(g); }

unsigned long long __cdecl kex_c__strtoui64(const char *s, char **end, int base)
{
    const char *p = s; unsigned long long v = 0; int neg = 0, any = 0, over = 0;
    if (!s || base < 0 || base == 1 || base > 36) { if (end) *end = (char *)s; return 0; }
    while (*p == ' ' || (*p >= '\t' && *p <= '\r')) p++;
    if (*p == '+' || *p == '-') neg = *p++ == '-';
    if ((base == 0 || base == 16) && p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) { p += 2; base = 16; }
    else if (base == 0) base = p[0] == '0' ? 8 : 10;
    for (;; p++) {
        int d = *p >= '0' && *p <= '9' ? *p - '0' : *p >= 'a' && *p <= 'z' ? *p - 'a' + 10 : *p >= 'A' && *p <= 'Z' ? *p - 'A' + 10 : 99;
        if (d >= base) break;
        if (v > (~0ULL - (unsigned)d) / (unsigned)base) over = 1;
        v = v * (unsigned)base + (unsigned)d; any = 1;
    }
    if (end) *end = (char *)(any ? p : s);
    if (over) return ~0ULL;   /* ERANGE: kexnt has no C runtime errno to set */
    return neg ? (unsigned long long)(-(long long)v) : v;
}

/* ---- COM functions the .NET Framework 4.8 runtime delay-loads from OLE32 (probe gpa.c over clr.dll's delay imports;
 * a missing delay-loaded function ends the process with exit code 127 - WPF's first window did, KEXCRASH: ExitProcess
 * 127 from CLR.DLL after UIAutomationCore loaded):
 *   CoGetObjectContext, CoGetContextToken  see the context objects below
 *   CLSIDFromProgIDEx        CLSIDFromProgID (the Ex version also activates a class from the class store, which 98 lacks)
 *   CoCreateInstanceFromApp  (Windows 8, packaged apps) CoCreateInstanceEx with the same arguments */
typedef HRESULT (WINAPI *T_CFP)(LPCOLESTR, LPCLSID);
typedef HRESULT (WINAPI *T_CCIEX)(REFCLSID, IUnknown *, DWORD, COSERVERINFO *, DWORD, MULTI_QI *);
/* Object contexts (build 144). Windows 98's COM has apartments but no COM+ contexts - one context per apartment. The .NET
 * 4.8 runtime records the context of every COM object it wraps (CoGetContextToken, CoGetObjectContext(IContextCallback))
 * and refused to wrap UI Automation's objects without one (InvalidCastException in InterfaceMarshaler.ConvertToManaged,
 * WPF's first window). Each apartment gets a context object: one for the multithreaded apartment, one per thread for
 * single-threaded ones; the token is its address (as on NT). IContextCallback::ContextCallback runs the callback on the
 * calling thread - inside one apartment that is what NT does too. IComThreadingInfo answers from CoGetApartmentType. */
typedef struct KCTX { const void *vtbl_cc; const void *vtbl_ti; DWORD tid; } KCTX;
static const GUID K_IID_IUnknown = {0x00000000,0,0,{0xC0,0,0,0,0,0,0,0x46}};
static const GUID K_IID_IContextCallback = {0x000001da,0,0,{0xC0,0,0,0,0,0,0,0x46}};
static const GUID K_IID_IComThreadingInfo = {0x000001ce,0,0,{0xC0,0,0,0,0,0,0,0x46}};
static int geq(REFIID a, const GUID *b) { return !memcmp(a, b, sizeof(GUID)); }
static HRESULT WINAPI cc_qi(void *self, REFIID riid, void **ppv);
static ULONG WINAPI cc_addref(void *self) { (void)self; return 2; }   /* kept for the life of the process */
static ULONG WINAPI cc_release(void *self) { (void)self; return 1; }
typedef HRESULT (WINAPI *PFNCTXCALL_K)(void *);
static HRESULT WINAPI cc_call(void *self, PFNCTXCALL_K fn, void *param, REFIID riid, int method, IUnknown *unk)
{ (void)self; (void)riid; (void)method; (void)unk; return fn ? fn(param) : E_POINTER; }
static HRESULT WINAPI ti_qi(void *self, REFIID riid, void **ppv) { return cc_qi((BYTE *)self - sizeof(void *), riid, ppv); }
HRESULT KEXAPI kex_CoGetApartmentType(int *type, int *qual);   /* sysdll_ext.c */
static HRESULT WINAPI ti_apt(void *self, int *apt) { int q; (void)self; return kex_CoGetApartmentType(apt, &q); }
static HRESULT WINAPI ti_thread(void *self, int *tt) { int a, q; (void)self; if (!tt) return E_POINTER; kex_CoGetApartmentType(&a, &q); *tt = a == 0 ? 1 /* THDTYPE_PROCESSMESSAGES */ : 0 /* THDTYPE_BLOCKMESSAGES */; return S_OK; }
static HRESULT WINAPI ti_getid(void *self, GUID *g) { (void)self; if (!g) return E_POINTER; memset(g, 0, sizeof *g); g->Data1 = GetCurrentThreadId(); return S_OK; }
static HRESULT WINAPI ti_setid(void *self, REFGUID g) { (void)self; (void)g; return S_OK; }
static const void *const g_cc_vtbl[] = { (void *)cc_qi, (void *)cc_addref, (void *)cc_release, (void *)cc_call };
static const void *const g_ti_vtbl[] = { (void *)ti_qi, (void *)cc_addref, (void *)cc_release, (void *)ti_apt, (void *)ti_thread, (void *)ti_getid, (void *)ti_setid };
static HRESULT WINAPI cc_qi(void *self, REFIID riid, void **ppv)
{
    KCTX *c = (KCTX *)self;
    if (!ppv) return E_POINTER;
    if (geq(riid, &K_IID_IUnknown) || geq(riid, &K_IID_IContextCallback)) { *ppv = &c->vtbl_cc; return S_OK; }
    if (geq(riid, &K_IID_IComThreadingInfo)) { *ppv = &c->vtbl_ti; return S_OK; }
    *ppv = NULL; return E_NOINTERFACE;
}
#define KCTX_N 128
static KCTX g_mta = { g_cc_vtbl, g_ti_vtbl, 0 };
static KCTX *g_sta[KCTX_N];
static volatile LONG g_ctxlk;
static KCTX *cur_ctx(void)
{
    int a = 1, q, i; DWORD me = GetCurrentThreadId(); KCTX *c = NULL;
    kex_CoGetApartmentType(&a, &q);
    if (a != 0 && a != 3) return &g_mta;              /* APTTYPE_STA / APTTYPE_MAINSTA have a context per thread */
    kex_spin_acquire(&g_ctxlk);
    for (i = 0; i < KCTX_N && g_sta[i]; i++) if (g_sta[i]->tid == me) { c = g_sta[i]; break; }
    if (!c && i < KCTX_N && (c = (KCTX *)HeapAlloc(GetProcessHeap(), 0, sizeof(KCTX)))) {
        c->vtbl_cc = g_cc_vtbl; c->vtbl_ti = g_ti_vtbl; c->tid = me; g_sta[i] = c;
    }
    InterlockedExchange((LONG *)&g_ctxlk, 0);
    return c ? c : &g_mta;
}
/* build 147: the stand-in for NT's TEB->ReservedForOle (veh_ext.c kex_ole_tls): +38h = this thread's context token */
static KCTX *ole_note(KCTX *c)
{
    DWORD kex_ole_tls(void); DWORD k = kex_ole_tls(); DWORD *b;
    if (k == TLS_OUT_OF_INDEXES || !c) return c;
    b = (DWORD *)TlsGetValue(k);
    if (!b && (b = (DWORD *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 0x100)) != NULL) TlsSetValue(k, b);
    if (b) b[0x38 / 4] = (DWORD)(ULONG_PTR)&c->vtbl_cc;
    return c;
}
HRESULT KEXAPI kex_CoGetObjectContext(REFIID riid, LPVOID *ppv) { return cc_qi(ole_note(cur_ctx()), riid, ppv); }
HRESULT KEXAPI kex_CoGetContextToken(ULONG_PTR *t) { if (!t) return E_POINTER; *t = (ULONG_PTR)&ole_note(cur_ctx())->vtbl_cc; return S_OK; }
HRESULT KEXAPI kex_CLSIDFromProgIDEx(LPCOLESTR progid, LPCLSID clsid)
{
    T_CFP f = (T_CFP)(void *)kex_sysproc("OLE32.DLL", "CLSIDFromProgID");
    return f ? f(progid, clsid) : E_NOTIMPL;
}
HRESULT KEXAPI kex_CoCreateInstanceFromApp(REFCLSID clsid, IUnknown *outer, DWORD ctx, PVOID reserved, DWORD n, MULTI_QI *res)
{
    T_CCIEX f = (T_CCIEX)(void *)kex_sysproc("OLE32.DLL", "CoCreateInstanceEx");
    (void)reserved;
    return f ? f(clsid, outer, ctx, NULL, n, res) : E_NOTIMPL;
}

/* ---- ACL / security descriptor functions that are stubs in Windows 98's ADVAPI32 (ERROR_CALL_NOT_IMPLEMENTED; probe
 * secapi.c). The .NET Framework 4.8 setup engine builds a descriptor with AddAce: its CAtlException(0x80070078) ended
 * Setup.exe with exit code 5100 before any log (KEXCRASH C++ throw lines, build 145). Layouts as documented:
 * ACL = revision, pad, AclSize, AceCount, pad, then ACEs (type, flags, AceSize, ...); a descriptor is revision, pad,
 * Control, then Owner, Group, Sacl, Dacl (offsets when SE_SELF_RELATIVE 0x8000, else pointers). */
static int acl_end(const BYTE *a, DWORD *end, DWORD idx, DWORD *at)
{
    DWORD size = *(const WORD *)(a + 2), cnt = *(const WORD *)(a + 4), i, off = 8;
    if (at) *at = (DWORD)-1;
    for (i = 0; i < cnt; i++) {
        if (at && i == idx) *at = off;
        if (off + 4 > size || *(const WORD *)(a + off + 2) < 4) return 0;
        off += *(const WORD *)(a + off + 2);
    }
    if (off > size) return 0;
    if (at && *at == (DWORD)-1) *at = off;
    *end = off; return 1;
}
BOOL KEXAPI kex_AddAce(PACL acl, DWORD rev, DWORD start, LPVOID list, DWORD len)
{
    BYTE *a = (BYTE *)acl, *l = (BYTE *)list; DWORD end, at, n = 0, off = 0;
    if (!a || !l || IsBadReadPtr(a, 8) || IsBadReadPtr(l, len) || !acl_end(a, &end, start, &at)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    while (off + 4 <= len) { WORD s = *(WORD *)(l + off + 2); if (s < 4 || off + s > len) break; off += s; n++; }
    if (off != len || !n) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (end + len > *(WORD *)(a + 2)) { SetLastError(ERROR_ALLOTTED_SPACE_EXCEEDED); return FALSE; }
    memmove(a + at + len, a + at, end - at);
    memcpy(a + at, l, len);
    *(WORD *)(a + 4) = (WORD)(*(WORD *)(a + 4) + n);
    if (rev > a[0]) a[0] = (BYTE)rev;
    return TRUE;
}
BOOL KEXAPI kex_GetAclInformation(PACL acl, LPVOID info, DWORD len, DWORD cls)
{
    BYTE *a = (BYTE *)acl; DWORD end;
    if (!a || !info || IsBadReadPtr(a, 8) || !acl_end(a, &end, 0, NULL)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (cls == 1 /* AclRevisionInformation */) {
        if (len < 4) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        *(DWORD *)info = a[0]; return TRUE;
    }
    if (cls == 2 /* AclSizeInformation */) {
        if (len < 12) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        ((DWORD *)info)[0] = *(WORD *)(a + 4); ((DWORD *)info)[1] = end; ((DWORD *)info)[2] = *(WORD *)(a + 2) - end;
        return TRUE;
    }
    SetLastError(ERROR_INVALID_PARAMETER); return FALSE;
}
BOOL KEXAPI kex_MakeAbsoluteSD(PSECURITY_DESCRIPTOR rel, PSECURITY_DESCRIPTOR abs, LPDWORD abssz, PACL dacl, LPDWORD daclsz,
                               PACL sacl, LPDWORD saclsz, PSID owner, LPDWORD ownersz, PSID group, LPDWORD groupsz)
{
    BYTE *r = (BYTE *)rel; WORD ctl; DWORD o, g, s, d, no, ng, ns, nd; BOOL small;
    if (!r || IsBadReadPtr(r, 20) || !abssz || !daclsz || !saclsz || !ownersz || !groupsz) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    ctl = *(WORD *)(r + 2);
    if (!(ctl & 0x8000)) { SetLastError(ERROR_BAD_DESCRIPTOR_FORMAT); return FALSE; }
    o = *(DWORD *)(r + 4); g = *(DWORD *)(r + 8); s = *(DWORD *)(r + 12); d = *(DWORD *)(r + 16);
    no = o ? 8 + 4 * r[o + 1] : 0; ng = g ? 8 + 4 * r[g + 1] : 0;
    ns = (s && (ctl & 0x0010)) ? *(WORD *)(r + s + 2) : 0; nd = (d && (ctl & 0x0004)) ? *(WORD *)(r + d + 2) : 0;
    small = *abssz < 20 || *ownersz < no || *groupsz < ng || *saclsz < ns || *daclsz < nd;
    if (small) { *abssz = 20; *ownersz = no; *groupsz = ng; *saclsz = ns; *daclsz = nd; SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    {   BYTE *b = (BYTE *)abs;
        b[0] = r[0]; b[1] = 0; *(WORD *)(b + 2) = (WORD)(ctl & ~0x8000);
        if (no) memcpy(owner, r + o, no);
        if (ng) memcpy(group, r + g, ng);
        if (ns) memcpy(sacl, r + s, ns);
        if (nd) memcpy(dacl, r + d, nd);
        *(DWORD *)(b + 4) = no ? (DWORD)(ULONG_PTR)owner : 0; *(DWORD *)(b + 8) = ng ? (DWORD)(ULONG_PTR)group : 0;
        *(DWORD *)(b + 12) = ns ? (DWORD)(ULONG_PTR)sacl : 0; *(DWORD *)(b + 16) = nd ? (DWORD)(ULONG_PTR)dacl : 0;
    }
    *abssz = 20; *ownersz = no; *groupsz = ng; *saclsz = ns; *daclsz = nd;
    return TRUE;
}
