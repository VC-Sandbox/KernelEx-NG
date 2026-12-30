/* nttoken_ext.c - NTDLL token functions and NtQuerySection for Windows 98 (2026-11-02).
 *
 * KernelEx 4.5.2's kexbases has ADVAPI32 OpenProcessToken / GetTokenInformation stubs (placeholder handle
 * 0xCAFE, see sec_ext.c) but no NTDLL Nt*Token entry points: programs that import them statically do not
 * start ("linked to missing export NTDLL.DLL:NtOpenProcessToken" - the Visual C++ 2010 redistributable's
 * setup, 2026-11-02). These are the documented native equivalents on top of the same placeholders:
 *   NtOpenProcessToken(Ex)       -> ADVAPI32 OpenProcessToken
 *   NtOpenThreadToken(Ex)        -> STATUS_NO_TOKEN (a thread that is not impersonating, as on NT)
 *   NtQueryInformationToken      -> ADVAPI32 GetTokenInformation, plus the Vista+ classes a full-rights
 *                                   Win98 user answers: elevation type default, elevated, high integrity,
 *                                   session 0, primary token, not an AppContainer
 *   NtAdjustPrivilegesToken / NtSetInformationToken -> success (Win98 has no privileges to deny)
 *   NtDuplicateToken             -> the placeholder again
 *   NtQuerySection               -> SectionBasicInformation: SEC_COMMIT, size of a mapped view.
 *     Chrome 159 looks it up with GetProcAddress (base/memory/platform_shared_memory_region_win.cc) and got
 *     a bogus pointer (7) from the 4.5.2 tables, then jumped there.
 * All Zw* aliases come from kexnt_alias.def. Behaviour from the documentation only. */
#include "kexnt_common.h"

#define KEXAPI WINAPI
typedef LONG NTSTATUS;
#define ST_OK                 ((NTSTATUS)0x00000000L)
#define ST_INFO_LENGTH        ((NTSTATUS)0xC0000004L)
#define ST_INVALID_INFO_CLASS ((NTSTATUS)0xC0000003L)
#define ST_INVALID_HANDLE     ((NTSTATUS)0xC0000008L)
#define ST_INVALID_PARAM      ((NTSTATUS)0xC000000DL)
#define ST_ACCESS_VIOLATION   ((NTSTATUS)0xC0000005L)
#define ST_BUFFER_TOO_SMALL   ((NTSTATUS)0xC0000023L)
#define ST_NO_TOKEN           ((NTSTATUS)0xC000007CL)
#define ST_NOT_IMAGE          ((NTSTATUS)0xC0000049L)
#define KEX_TOKEN_PLACEHOLDER ((HANDLE)(ULONG_PTR)0xCAFE)

FARPROC kex_prev_impl(const char *dll, const char *name);   /* gdiguard_ext.c */
BOOL WINAPI kex_GetTokenInformation(HANDLE, DWORD, LPVOID, DWORD, PDWORD);   /* secsid_ext.c */

static NTSTATUS from_error(DWORD e)
{
    switch (e) {
    case ERROR_INSUFFICIENT_BUFFER: return ST_BUFFER_TOO_SMALL;
    case ERROR_INVALID_HANDLE:      return ST_INVALID_HANDLE;
    case ERROR_NOACCESS:            return ST_ACCESS_VIOLATION;
    case ERROR_NOT_ENOUGH_MEMORY:   return ST_INVALID_PARAM;
    case ERROR_CALL_NOT_IMPLEMENTED:
    case ERROR_INVALID_PARAMETER:   return ST_INVALID_INFO_CLASS;
    default:                        return ST_INVALID_PARAM;
    }
}

/* ---- M5 S1: with KexNG\SandboxEnforce=1 the real tokens of token_ext.c answer */
int kex_tok_on(void); int kex_tok_is(HANDLE);
BOOL kex_tok_open_process(HANDLE, DWORD, PHANDLE); BOOL kex_tok_open_thread(HANDLE, DWORD, BOOL, PHANDLE);
BOOL kex_tok_get(HANDLE, DWORD, LPVOID, DWORD, PDWORD); BOOL kex_tok_set(HANDLE, DWORD, LPVOID, DWORD);
BOOL kex_tok_duplicate(HANDLE, DWORD, int, int, PHANDLE);
BOOL kex_tok_adjust_privs(HANDLE, BOOL, const TOKEN_PRIVILEGES *, DWORD, TOKEN_PRIVILEGES *, PDWORD);
BOOL kex_tok_set_thread(HANDLE, HANDLE); BOOL kex_tok_impersonate(HANDLE); BOOL kex_tok_impersonate_self(DWORD); BOOL kex_tok_revert(void);
static NTSTATUS tok_status(BOOL ok)
{
    if (ok) return ST_OK;
    switch (GetLastError()) {
    case ERROR_ACCESS_DENIED: return (NTSTATUS)0xC0000022L;
    case ERROR_NO_TOKEN: return ST_NO_TOKEN;
    case ERROR_PRIVILEGE_NOT_HELD: return (NTSTATUS)0xC0000061L;
    case ERROR_BAD_TOKEN_TYPE: return (NTSTATUS)0xC00000A8L;
    case ERROR_NOT_ALL_ASSIGNED: return (NTSTATUS)0x00000106L;
    }
    return from_error(GetLastError());
}

NTSTATUS KEXAPI kex_NtOpenProcessTokenEx(HANDLE process, ACCESS_MASK access, ULONG attrs, PHANDLE token)
{
    typedef BOOL (WINAPI *T_OPT)(HANDLE, DWORD, PHANDLE);
    static T_OPT opt;
    (void)attrs;
    if (!token || IsBadWritePtr(token, sizeof(*token))) return ST_ACCESS_VIOLATION;
    if (kex_tok_on()) return tok_status(kex_tok_open_process(process, access, token));
    if (!opt) opt = (T_OPT)(void *)kex_prev_impl("ADVAPI32.DLL", "OpenProcessToken");
    if (opt && opt(process, access, token)) return ST_OK;
    *token = KEX_TOKEN_PLACEHOLDER;                       /* no KernelEx stub: same placeholder */
    return ST_OK;
}
NTSTATUS KEXAPI kex_NtOpenProcessToken(HANDLE process, ACCESS_MASK access, PHANDLE token)
{ return kex_NtOpenProcessTokenEx(process, access, 0, token); }

NTSTATUS KEXAPI kex_NtOpenThreadTokenEx(HANDLE thread, ACCESS_MASK access, BOOLEAN self, ULONG attrs, PHANDLE token)
{
    (void)attrs;
    if (kex_tok_on()) { if (!token || IsBadWritePtr(token, sizeof(*token))) return ST_ACCESS_VIOLATION; return tok_status(kex_tok_open_thread(thread, access, self, token)); }
    if (token && !IsBadWritePtr(token, sizeof(*token))) {
        BOOL kex_rpc_imp_active(DWORD tid); DWORD KEXAPI kex_GetThreadId(HANDLE t);
        if (kex_rpc_imp_active(thread == GetCurrentThread() ? GetCurrentThreadId() : kex_GetThreadId(thread))) { *token = KEX_TOKEN_PLACEHOLDER; return ST_OK; }   /* build 216 */
        *token = NULL;
    }
    return ST_NO_TOKEN;
}
NTSTATUS KEXAPI kex_NtOpenThreadToken(HANDLE thread, ACCESS_MASK access, BOOLEAN self, PHANDLE token)
{ return kex_NtOpenThreadTokenEx(thread, access, self, 0, token); }
/* Firefox 162's sandbox hooks this one in every child process and stops the browser when NTDLL does not have it (service_resolver.cc NOTREACHED). There is
 * no anonymous token here: refused, like ADVAPI32's ImpersonateAnonymousToken (sysdll_ext.c). */
NTSTATUS KEXAPI kex_NtImpersonateAnonymousToken(HANDLE thread) { (void)thread; return (NTSTATUS)0xC0000002L; /* STATUS_NOT_IMPLEMENTED */ }

static NTSTATUS put(PVOID buf, ULONG len, PULONG ret, const void *src, ULONG n)
{
    if (ret) *ret = n;
    if (len < n) return ST_BUFFER_TOO_SMALL;
    if (!buf || IsBadWritePtr(buf, n)) return ST_ACCESS_VIOLATION;
    memcpy(buf, src, n);
    return ST_OK;
}

NTSTATUS KEXAPI kex_NtQueryInformationToken(HANDLE token, ULONG cls, PVOID buf, ULONG len, PULONG ret)
{
    DWORD v, got = 0;
    if (!token) return ST_INVALID_HANDLE;
    if (kex_tok_on() && kex_tok_is(token)) { BOOL ok = kex_tok_get(token, cls, buf, len, &got); if (ret) *ret = got; return tok_status(ok); }
    switch (cls) {
    case 8:  v = 1; return put(buf, len, ret, &v, 4);     /* TokenType: TokenPrimary */
    case 12: v = 0; return put(buf, len, ret, &v, 4);     /* TokenSessionId */
    case 18: v = 1; return put(buf, len, ret, &v, 4);     /* TokenElevationType: TokenElevationTypeDefault */
    case 20: v = 1; return put(buf, len, ret, &v, 4);     /* TokenElevation: elevated */
    case 29: v = 0; return put(buf, len, ret, &v, 4);     /* TokenIsAppContainer */
    case 25: {                                            /* TokenIntegrityLevel: S-1-16-12288 (high) */
        BYTE b[8 + 12];
        DWORD *p = (DWORD *)b;
        p[0] = 0; p[1] = 0x60;                            /* SID_AND_ATTRIBUTES: Sid set below, SE_GROUP_INTEGRITY(_ENABLED) */
        b[8] = 1; b[9] = 1; memset(b + 10, 0, 5); b[15] = 16; /* revision 1, 1 sub-authority, authority 16 */
        *(DWORD *)(b + 16) = 0x3000;
        if (ret) *ret = sizeof(b);
        if (len < sizeof(b)) return ST_BUFFER_TOO_SMALL;
        if (!buf || IsBadWritePtr(buf, sizeof(b))) return ST_ACCESS_VIOLATION;
        memcpy(buf, b, sizeof(b));
        ((DWORD *)buf)[0] = (DWORD)(ULONG_PTR)((BYTE *)buf + 8);
        return ST_OK;
    }
    }
    if (kex_GetTokenInformation(token, cls, buf, len, &got)) { if (ret) *ret = got; return ST_OK; }
    if (ret) *ret = got;
    return from_error(GetLastError());
}

NTSTATUS KEXAPI kex_NtAdjustPrivilegesToken(HANDLE token, BOOLEAN disable_all, PVOID newst, ULONG len, PVOID prev, PULONG retlen)
{
    if (kex_tok_on() && kex_tok_is(token)) {
        DWORD r = 0; BOOL ok = kex_tok_adjust_privs(token, disable_all, (const TOKEN_PRIVILEGES *)newst, len, (TOKEN_PRIVILEGES *)prev, &r);
        if (retlen) *retlen = r;
        return ok && GetLastError() == ERROR_NOT_ALL_ASSIGNED ? (NTSTATUS)0x00000106L : tok_status(ok);
    }
    (void)token; (void)disable_all; (void)newst;
    if (prev && len >= 4 && !IsBadWritePtr(prev, 4)) *(DWORD *)prev = 0;   /* no previous privileges */
    if (retlen) *retlen = 4;
    return ST_OK;
}
NTSTATUS KEXAPI kex_NtSetInformationToken(HANDLE token, ULONG cls, PVOID buf, ULONG len)
{
    if (kex_tok_on() && kex_tok_is(token)) return tok_status(kex_tok_set(token, cls, buf, len));
    (void)token; (void)cls; (void)buf; (void)len; return ST_OK;
}
NTSTATUS KEXAPI kex_NtDuplicateToken(HANDLE token, ACCESS_MASK access, PVOID oa, BOOLEAN eff, ULONG type, PHANDLE out)
{
    (void)oa; (void)eff;
    if (!out || IsBadWritePtr(out, sizeof(*out))) return ST_ACCESS_VIOLATION;
    if (kex_tok_on() && kex_tok_is(token)) {   /* OBJECT_ATTRIBUTES.SecurityQualityOfService carries the level; default impersonation */
        int lvl = 2;
        if (oa) { DWORD *o = (DWORD *)oa; DWORD *qos = (DWORD *)(ULONG_PTR)o[5]; if (qos && !IsBadReadPtr(qos, 8)) lvl = (int)qos[1]; }
        return tok_status(kex_tok_duplicate(token, access, lvl, (int)type, out));
    }
    *out = KEX_TOKEN_PLACEHOLDER;
    return ST_OK;
}

/* SECTION_BASIC_INFORMATION { PVOID BaseAddress; ULONG AllocationAttributes; LARGE_INTEGER MaximumSize; } */
NTSTATUS KEXAPI kex_NtQuerySection(HANDLE section, ULONG cls, PVOID buf, SIZE_T len, PSIZE_T ret)
{
    DWORD b[4]; void *view; MEMORY_BASIC_INFORMATION mbi;
    if (!section) return ST_INVALID_HANDLE;
    if (cls == 1) return ST_NOT_IMAGE;                    /* SectionImageInformation: Win98 has no image sections */
    if (cls != 0) return ST_INVALID_INFO_CLASS;
    if (ret) *ret = sizeof(b);
    if (len < sizeof(b)) return ST_INFO_LENGTH;
    if (!buf || IsBadWritePtr(buf, sizeof(b))) return ST_ACCESS_VIOLATION;
    b[0] = 0; b[1] = SEC_COMMIT; b[2] = 0; b[3] = 0;
    view = MapViewOfFile(section, FILE_MAP_READ, 0, 0, 0);
    if (!view) view = MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, 0);
    if (!view && GetLastError() == ERROR_INVALID_HANDLE) return ST_INVALID_HANDLE;
    if (view) {
        if (VirtualQuery(view, &mbi, sizeof(mbi))) b[2] = (DWORD)mbi.RegionSize;
        UnmapViewOfFile(view);
    }
    memcpy(buf, b, sizeof(b));
    return ST_OK;
}

/* ---- ADVAPI32 impersonation (build 132) ----
 * .NET 4's configuration system (System.Configuration.BaseConfigurationRecord.InitConfigFromFile) drops any
 * impersonation while it reads machine.config and restores it with WindowsImpersonationContext.Undo() -> RevertToSelf /
 * SetThreadToken. Windows 98's ADVAPI32 has only stubs that fail with ERROR_CALL_NOT_IMPLEMENTED ("This function is only
 * valid in Win32 mode", measured: SecurityException -> ConfigurationErrorsException "Configuration system failed to
 * initialize" for every WebClient / WinForms program). A Windows 98 thread never impersonates - it always runs as the
 * one local user - so these answer as NT does for a thread that is not impersonating: reverting and "impersonating"
 * succeed (nothing changes), and OpenThreadToken reports ERROR_NO_TOKEN (as NtOpenThreadToken above). */
/* build 187: a thread inside RpcImpersonateClient (rpc_ext.c) is impersonating as far as the program can tell, so
 * OpenThreadToken gives it the placeholder token, as NT gives an impersonating thread its token (Office 2007's OSE:
 * RpcImpersonateClient, then OpenThreadToken + DuplicateToken; ERROR_NO_TOKEN -> "create download" 0x800703F0).
 * Reverting (RpcRevertToSelf, RevertToSelf, SetThreadToken(NULL)) ends it. Up to 64 threads at a time.
 * Build 216: ImpersonateSelf, ImpersonateLoggedOnUser and SetThreadToken(token) count too. They said "done" while
 * OpenThreadToken went on saying ERROR_NO_TOKEN; Microsoft Edge Update calls the two in a row to get its own token and
 * stopped with 0x80004005 "There was a problem installing" (probes/impself.c). A thread's mark goes when it ends. */
DWORD KEXAPI kex_GetThreadId(HANDLE thread);
static volatile LONG g_imp_lock;
static DWORD g_imp_tid[64];
void kex_rpc_impersonating(DWORD tid, BOOL on)
{
    int i, free_slot = -1;
    kex_spin_acquire(&g_imp_lock);
    for (i = 0; i < 64; i++) {
        if (g_imp_tid[i] == tid) { if (!on) g_imp_tid[i] = 0; free_slot = -2; break; }
        if (!g_imp_tid[i] && free_slot == -1) free_slot = i;
    }
    if (on && free_slot >= 0) g_imp_tid[free_slot] = tid;
    InterlockedExchange(&g_imp_lock, 0);
}
static BOOL imp_active(DWORD tid)
{
    int i; BOOL r = FALSE;
    if (!tid) return FALSE;
    kex_spin_acquire(&g_imp_lock);
    for (i = 0; i < 64; i++) if (g_imp_tid[i] == tid) { r = TRUE; break; }
    InterlockedExchange(&g_imp_lock, 0);
    return r;
}
BOOL kex_rpc_imp_active(DWORD tid) { return imp_active(tid); }   /* rpc_ext.c IServerSecurity::IsImpersonating (build 206) */
BOOL KEXAPI kex_RevertToSelf(void) { kex_rpc_impersonating(GetCurrentThreadId(), FALSE); if (kex_tok_on()) return kex_tok_revert(); SetLastError(ERROR_SUCCESS); return TRUE; }
BOOL KEXAPI kex_SetThreadToken(PHANDLE thread, HANDLE token)
{
    if (!token && (!thread || !*thread || *thread == GetCurrentThread())) kex_rpc_impersonating(GetCurrentThreadId(), FALSE);
    if (kex_tok_on()) return kex_tok_set_thread(thread ? *thread : NULL, token);   /* M5 S1 */
    if (token) kex_rpc_impersonating(!thread || !*thread || *thread == GetCurrentThread() ? GetCurrentThreadId() : kex_GetThreadId(*thread), TRUE);
    else if (thread && *thread && *thread != GetCurrentThread()) kex_rpc_impersonating(kex_GetThreadId(*thread), FALSE);
    SetLastError(ERROR_SUCCESS); return TRUE;
}
BOOL KEXAPI kex_ImpersonateSelf(DWORD level) { if (kex_tok_on()) return kex_tok_impersonate_self(level); kex_rpc_impersonating(GetCurrentThreadId(), TRUE); SetLastError(ERROR_SUCCESS); return TRUE; }
BOOL KEXAPI kex_ImpersonateLoggedOnUser(HANDLE token)
{
    if (kex_tok_on() && kex_tok_is(token)) return kex_tok_impersonate(token);
    (void)token; kex_rpc_impersonating(GetCurrentThreadId(), TRUE); SetLastError(ERROR_SUCCESS); return TRUE;
}
BOOL KEXAPI kex_OpenThreadToken(HANDLE thread, DWORD access, BOOL as_self, PHANDLE token)
{
    DWORD KEXAPI kex_GetThreadId(HANDLE thread);
    int kex_ntroute_open_token(int thread, HANDLE obj, DWORD access, BOOL self, PHANDLE out, BOOL *ok);   /* ntroute_ext.c (M5 S2) */
    BOOL ok;
    if (kex_tok_on()) { if (kex_ntroute_open_token(1, thread, access, as_self, token, &ok)) return ok; return kex_tok_open_thread(thread, access, as_self, token); }
    (void)access; (void)as_self;
    if (token && imp_active(thread == GetCurrentThread() ? GetCurrentThreadId() : kex_GetThreadId(thread))) {
        *token = (HANDLE)(ULONG_PTR)0xCAFE;   /* sec_ext.c KEX_TOKEN_PLACEHOLDER */
        SetLastError(ERROR_SUCCESS); return TRUE;
    }
    if (token) *token = NULL;
    SetLastError(ERROR_NO_TOKEN); return FALSE;
}

/* build 145: Software Restriction Policies (SAFER). The .NET 4.8 clr.dll as the 4.8 setup patches it (netfx_Patch_x86.msp)
 * imports SaferCreateLevel / SaferComputeTokenFromLevel / SaferCloseLevel statically - without them clr.dll does not
 * load (LoadLibrary error 31, "linked to missing export ADVAPI32.DLL:SaferCloseLevel"; KEXIMP). Windows 98 has no
 * tokens: every level computes to what the caller already has - with SAFER_TOKEN_NULL_IF_EQUAL (1) a NULL token
 * ("same as yours"), otherwise the placeholder token the other token functions give. A level is a small tagged block. */
#define KSAFER_TAG 0x4B534146UL   /* 'KSAF' */
typedef struct { DWORD tag, scope, level; } KSAFER;
BOOL KEXAPI kex_SaferCreateLevel(DWORD scope, DWORD level, DWORD flags, HANDLE *out, PVOID reserved)
{
    KSAFER *l;
    (void)flags; (void)reserved;
    if (!out || IsBadWritePtr(out, sizeof(*out))) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!(l = (KSAFER *)LocalAlloc(LMEM_FIXED, sizeof(*l)))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    l->tag = KSAFER_TAG; l->scope = scope; l->level = level;
    *out = (HANDLE)l;
    return TRUE;
}
static BOOL safer_ok(HANDLE h) { KSAFER *l = (KSAFER *)h; return l && !IsBadReadPtr(l, sizeof(*l)) && l->tag == KSAFER_TAG; }
BOOL KEXAPI kex_SaferComputeTokenFromLevel(HANDLE level, HANDLE in, PHANDLE out, DWORD flags, PVOID reserved)
{
    (void)in; (void)reserved;
    if (!safer_ok(level)) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    if (!out || IsBadWritePtr(out, sizeof(*out))) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    *out = (flags & 1) ? NULL : KEX_TOKEN_PLACEHOLDER;
    return TRUE;
}
BOOL KEXAPI kex_SaferCloseLevel(HANDLE level)
{
    if (!safer_ok(level)) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    ((KSAFER *)level)->tag = 0; LocalFree(level);
    return TRUE;
}
