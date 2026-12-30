/*
 * sysdll_ext.c - NT6+/NT10 functions of Windows DLLs that exist on Windows 98 SE but lack them
 * (ADVAPI32, CRYPT32, OLE32, SHELL32, WS2_32, USER32, GDI32, IPHLPAPI, NETAPI32, SECUR32, PDH,
 * USERENV, SETUPAPI, CFGMGR32, WINTRUST), plus the WinRT string/activation basics, shcore DPI
 * scaling and power-setting api sets. KernelEx publishes each one under its DLL (kexnt_targets.txt).
 *
 * kexnt.dll may import only KERNEL32/ADVAPI32 (it is a KernelEx api library), so everything else is
 * reached with kex_sysproc() at call time.
 * Where Win98 has the data the function works (RegGetValue, known folders, DPI, inet_ntop/pton,
 * HSTRINGs, random numbers); otherwise it fails with the code NT returns when the feature is absent.
 */
#include "kexnt_common.h"
int kex_wcmp(const WCHAR *a, const WCHAR *b, int nocase);   /* sysdll_ext.c; lstrcmpW / lstrcmpiW are stubs on Windows 98 */
#include <string.h>
#include <shlobj.h>
#ifdef __clang__
#pragma clang diagnostic ignored "-Wcast-function-type-mismatch"   /* GetProcAddress results */
#endif

#define HR_NOTIMPL      ((HRESULT)0x80004001L)
#define HR_FAIL         ((HRESULT)0x80004005L)
#define HR_INVALIDARG   ((HRESULT)0x80070057L)
#define HR_OUTOFMEMORY  ((HRESULT)0x8007000EL)
#define HR_W32(e)       ((HRESULT)(((e) & 0xFFFF) | 0x80070000L))
#define REGDB_CLASSNOTREG ((HRESULT)0x80040154L)
#define CO_NOTINIT      ((HRESULT)0x800401F0L)

typedef void *(WINAPI *TASKALLOC)(SIZE_T);
static void *co_alloc(SIZE_T n)
{
    TASKALLOC f = (TASKALLOC)kex_sysproc("OLE32.DLL", "CoTaskMemAlloc");
    return f ? f(n) : NULL;
}

static char *w2a_heap(LPCWSTR w)                    /* NULL -> NULL; caller HeapFree()s */
{
    int n; char *a;
    if (!w) return NULL;
    n = WideCharToMultiByte(CP_ACP, 0, w, -1, NULL, 0, NULL, NULL);
    if (!n || !(a = HeapAlloc(GetProcessHeap(), 0, n))) return NULL;
    WideCharToMultiByte(CP_ACP, 0, w, -1, a, n, NULL, NULL);
    return a;
}
static void hfree(void *p) { if (p) HeapFree(GetProcessHeap(), 0, p); }

/* =========================================== random numbers ===========================================
 * ChaCha20 keystream generator, seeded from CryptoAPI's CryptGenRandom (Win98 SE has the base RSA
 * provider) mixed with timer/cpu counters, re-keyed every 1 MB and from its own output (forward secrecy).
 * Exported as KexGenRandom (used by our bcryptprimitives/bcrypt) and ADVAPI32!SystemFunction036
 * (RtlGenRandom). */
#define ROTL(a, b) (((a) << (b)) | ((a) >> (32 - (b))))
#define QR(a, b, c, d) (a += b, d ^= a, d = ROTL(d, 16), c += d, b ^= c, b = ROTL(b, 12), \
                        a += b, d ^= a, d = ROTL(d, 8),  c += d, b ^= c, b = ROTL(b, 7))
static void chacha_block(const DWORD in[16], DWORD out[16])
{
    DWORD x[16]; int i;
    for (i = 0; i < 16; i++) x[i] = in[i];
    for (i = 0; i < 10; i++) {
        QR(x[0], x[4], x[8], x[12]); QR(x[1], x[5], x[9], x[13]); QR(x[2], x[6], x[10], x[14]); QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]); QR(x[1], x[6], x[11], x[12]); QR(x[2], x[7], x[8], x[13]); QR(x[3], x[4], x[9], x[14]);
    }
    for (i = 0; i < 16; i++) out[i] = x[i] + in[i];
}

static DWORD g_rng[16]; static DWORD g_rng_used; static BOOL g_rng_seeded; static DWORD g_rng_pid;
static volatile LONG g_rng_lock;

typedef BOOL (WINAPI *CACQ)(ULONG_PTR *, LPCSTR, LPCSTR, DWORD, DWORD);
typedef BOOL (WINAPI *CGEN)(ULONG_PTR, DWORD, BYTE *);
typedef BOOL (WINAPI *CREL)(ULONG_PTR, DWORD);

void kex_trace(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
static void rng_seed(void)
{
    DWORD seed[16]; LARGE_INTEGER q; ULONG_PTR prov = 0; int i;
    CACQ acq; CGEN gen; CREL rel;
    kex_trace("rng seed: looking up CryptoAPI", 0, 0, 0, 0);
    acq = (CACQ)kex_sysproc("ADVAPI32.DLL", "CryptAcquireContextA");
    gen = (CGEN)kex_sysproc("ADVAPI32.DLL", "CryptGenRandom");
    rel = (CREL)kex_sysproc("ADVAPI32.DLL", "CryptReleaseContext");
    memset(seed, 0, sizeof(seed));
    kex_trace("rng seed: CryptAcquireContextA", (DWORD)(ULONG_PTR)acq, (DWORD)(ULONG_PTR)gen, 0, 0);
    if (acq && gen && acq(&prov, NULL, NULL, 1 /*PROV_RSA_FULL*/, 0xF0000000 /*CRYPT_VERIFYCONTEXT*/)) {
        gen(prov, sizeof(seed), (BYTE *)seed);
        if (rel) rel(prov, 0);
    }
    /* mix in what differs per boot / process / moment even if CryptoAPI is missing */
    QueryPerformanceCounter(&q);
    seed[0] ^= q.LowPart; seed[1] ^= q.HighPart; seed[2] ^= GetTickCount(); seed[3] ^= GetCurrentProcessId();
    seed[4] ^= GetCurrentThreadId(); seed[5] ^= (DWORD)(ULONG_PTR)&q;
    kex_trace("rng seed: CryptoAPI done", (DWORD)prov, 0, 0, 0);
    { unsigned long long t = kex_rdtsc(); seed[6] ^= (DWORD)t; seed[7] ^= (DWORD)(t >> 32); }   /* TSC, QPC on a 486 */
    { MEMORYSTATUS ms; ms.dwLength = sizeof(ms); GlobalMemoryStatus(&ms); seed[8] ^= (DWORD)ms.dwAvailPhys; seed[9] ^= (DWORD)ms.dwAvailPageFile; }
    { FILETIME ft; GetSystemTimeAsFileTime(&ft); seed[10] ^= ft.dwLowDateTime; seed[11] ^= ft.dwHighDateTime; }
    g_rng[0] = 0x61707865; g_rng[1] = 0x3320646e; g_rng[2] = 0x79622d32; g_rng[3] = 0x6b206574;
    for (i = 0; i < 8; i++) g_rng[4 + i] ^= seed[i] ^ seed[8 + (i & 3)];
    g_rng[12] = 0; g_rng[13] = 0; g_rng[14] ^= seed[12] ^ seed[14]; g_rng[15] ^= seed[13] ^ seed[15];
    memset(seed, 0, sizeof(seed));
    g_rng_used = 0; g_rng_seeded = TRUE; g_rng_pid = GetCurrentProcessId();
}

BOOL KEXAPI kex_KexGenRandom(PVOID buf, SIZE_T len)
{
    BYTE *p = buf; DWORD blk[16]; int i;
    static volatile LONG calls;
    if (InterlockedIncrement((LONG *)&calls) <= 3)              /* breadcrumb: Chrome 2026-11-01 blue screen hunt */
        kex_trace("KexGenRandom", (DWORD)(ULONG_PTR)buf, (DWORD)len, (DWORD)(ULONG_PTR)__builtin_return_address(0), g_rng_seeded);
    kex_spin_acquire((volatile LONG *)&g_rng_lock);
    if (!g_rng_seeded || g_rng_pid != GetCurrentProcessId() || g_rng_used > (1UL << 20)) rng_seed();
    while (len) {
        SIZE_T n = len < 64 ? len : 64;
        chacha_block(g_rng, blk);
        if (!++g_rng[12]) g_rng[13]++;
        memcpy(p, blk, n); p += n; len -= n; g_rng_used += 64;
    }
    chacha_block(g_rng, blk);                                   /* re-key from fresh output */
    for (i = 0; i < 8; i++) g_rng[4 + i] = blk[i];
    if (!++g_rng[12]) g_rng[13]++;
    memset(blk, 0, sizeof(blk));
    InterlockedExchange((LONG *)&g_rng_lock, 0);
    return TRUE;
}

BOOLEAN KEXAPI kex_SystemFunction036(PVOID buf, ULONG len) { return (BOOLEAN)kex_KexGenRandom(buf, len); }

/* ============================================== ADVAPI32 ============================================== */
/* Event Tracing for Windows: there is no ETW on 9x. Providers register successfully (so callers keep
 * running) and are simply never enabled; writes are accepted and dropped. */
static volatile LONG g_etw_next;

ULONG KEXAPI kex_EventRegister(const GUID *id, PVOID cb, PVOID ctx, PULONGLONG handle)
{
    if (!handle) return ERROR_INVALID_PARAMETER;
    *handle = (ULONGLONG)(InterlockedIncrement((LONG *)&g_etw_next)) | 0x4B580000ULL;
    return ERROR_SUCCESS;
}
ULONG KEXAPI kex_EventUnregister(ULONGLONG h) { return ERROR_SUCCESS; }
ULONG KEXAPI kex_EventWrite(ULONGLONG h, PVOID desc, ULONG n, PVOID data) { return ERROR_SUCCESS; }
ULONG KEXAPI kex_EventWriteTransfer(ULONGLONG h, PVOID desc, const GUID *act, const GUID *rel, ULONG n, PVOID data) { return ERROR_SUCCESS; }
ULONG KEXAPI kex_EventWriteEx(ULONGLONG h, PVOID desc, ULONG64 filter, ULONG flags, const GUID *act, const GUID *rel, ULONG n, PVOID data) { return ERROR_SUCCESS; }
ULONG KEXAPI kex_EventWriteString(ULONGLONG h, UCHAR level, ULONGLONG kw, PCWSTR s) { return ERROR_SUCCESS; }
ULONG KEXAPI kex_EventSetInformation(ULONGLONG h, int cls, PVOID info, ULONG len) { return ERROR_SUCCESS; }
BOOLEAN KEXAPI kex_EventEnabled(ULONGLONG h, PVOID desc) { return FALSE; }
BOOLEAN KEXAPI kex_EventProviderEnabled(ULONGLONG h, UCHAR level, ULONGLONG kw) { return FALSE; }
ULONG KEXAPI kex_EventActivityIdControl(ULONG code, GUID *id)
{
    if (id && (code == 3 /*CREATE_ID*/ || code == 4 /*GET_SET_ID*/ || code == 5 /*CREATE_SET_ID*/)) kex_KexGenRandom(id, sizeof(*id));
    return ERROR_SUCCESS;
}
ULONG KEXAPI kex_RegisterTraceGuidsW(PVOID cb, PVOID ctx, const GUID *g, ULONG n, PVOID reg, LPCWSTR mof, LPCWSTR res, PULONGLONG h)
{
    if (!h) return ERROR_INVALID_PARAMETER;
    *h = (ULONGLONG)(InterlockedIncrement((LONG *)&g_etw_next)) | 0x4B580000ULL;
    return ERROR_SUCCESS;
}
ULONG KEXAPI kex_RegisterTraceGuidsA(PVOID cb, PVOID ctx, const GUID *g, ULONG n, PVOID reg, LPCSTR mof, LPCSTR res, PULONGLONG h)
{
    return kex_RegisterTraceGuidsW(cb, ctx, g, n, reg, NULL, NULL, h);
}
ULONG KEXAPI kex_UnregisterTraceGuids(ULONGLONG h) { return ERROR_SUCCESS; }
ULONG KEXAPI kex_TraceEvent(ULONGLONG h, PVOID hdr) { return ERROR_INVALID_HANDLE; }
ULONG KEXAPI kex_GetTraceEnableFlags(ULONGLONG h) { return 0; }
UCHAR KEXAPI kex_GetTraceEnableLevel(ULONGLONG h) { return 0; }
ULONGLONG KEXAPI kex_GetTraceLoggerHandle(PVOID buf) { SetLastError(ERROR_INVALID_HANDLE); return (ULONGLONG)-1; }

BOOL KEXAPI kex_CreateProcessWithTokenW(HANDLE tok, DWORD logon, LPCWSTR app, LPWSTR cmd, DWORD flags,
                                       LPVOID env, LPCWSTR dir, LPVOID si, LPVOID pi)
{
    /* build 131: no tokens on 9x - started like any program (see procspawn_ext.c kex_CreateProcessAsUserW) */
    BOOL KEXAPI kex_CreateProcessW(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID,
                                   LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
    (void)tok; (void)logon;
    return kex_CreateProcessW(app, cmd, NULL, NULL, FALSE, flags, env, dir, (LPSTARTUPINFOW)si, (LPPROCESS_INFORMATION)pi);
}
BOOL KEXAPI kex_AddConditionalAce(PACL acl, DWORD rev, DWORD flags, UCHAR type, DWORD mask, PSID sid, PWCHAR cond, DWORD *ret)
{ SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
/* M5 S5a: AddMandatoryAce, as documented - appends a SYSTEM_MANDATORY_LABEL_ACE (type 0x11: header, policy mask, label
 * SID S-1-16-RID) after the ACL's ACEs. Chromium's broker labels the alternate desktop with the target's integrity level
 * (sandbox::SetObjectIntegrityLabel -> base::win::SecurityDescriptor::SetMandatoryLabel) and refuses to start a sandboxed
 * process when this fails (ResultCode 50). With KexNG\SandboxEnforce=0 the previous answer (not implemented) stays. */
BOOL KEXAPI kex_AddMandatoryAce(PACL acl, DWORD rev, DWORD flags, DWORD policy, PSID sid)
{
    int kex_tok_on(void);
    BYTE *a = (BYTE *)acl, *p, *s = (BYTE *)sid; WORD i, n; DWORD sl, need;
    if (!kex_tok_on()) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (!a || IsBadReadPtr(a, 8) || (a[0] != 2 && a[0] != 4) || *(WORD *)(a + 2) < 8 || IsBadWritePtr(a, *(WORD *)(a + 2))) { SetLastError(ERROR_INVALID_ACL); return FALSE; }
    if (rev != 2 && rev != 4) { SetLastError(ERROR_REVISION_MISMATCH); return FALSE; }
    if ((flags & ~0x1FUL) || (policy & ~7UL)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!s || IsBadReadPtr(s, 8) || s[0] != 1 || s[1] < 1 || s[1] > 15 || IsBadReadPtr(s, 8 + 4 * s[1]) ||
        s[2] || s[3] || s[4] || s[5] || s[6] || s[7] != 16) { SetLastError(ERROR_INVALID_SID); return FALSE; }   /* a label SID: authority 16 */
    sl = 8 + 4 * s[1]; need = 8 + sl;
    n = *(WORD *)(a + 4); p = a + 8;
    for (i = 0; i < n; i++) {
        WORD sz = *(WORD *)(p + 2);
        if (sz < 8 || p + sz > a + *(WORD *)(a + 2)) { SetLastError(ERROR_INVALID_ACL); return FALSE; }
        p += sz;
    }
    if ((DWORD)(p - a) + need > *(WORD *)(a + 2)) { SetLastError(ERROR_ALLOTTED_SPACE_EXCEEDED); return FALSE; }
    p[0] = 0x11; p[1] = (BYTE)flags; *(WORD *)(p + 2) = (WORD)need; *(DWORD *)(p + 4) = policy;
    memcpy(p + 8, s, sl);
    *(WORD *)(a + 4) = (WORD)(n + 1);
    if (a[0] < rev) a[0] = (BYTE)rev;
    SetLastError(ERROR_SUCCESS);
    return TRUE;
}
BOOL KEXAPI kex_ImpersonateAnonymousToken(HANDLE thread) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
NTSTATUS KEXAPI kex_LsaAddAccountRights(HANDLE pol, PSID sid, PVOID rights, ULONG n) { return STATUS_NOT_IMPLEMENTED; }
NTSTATUS KEXAPI kex_LsaRemoveAccountRights(HANDLE pol, PSID sid, BOOLEAN all, PVOID rights, ULONG n) { return STATUS_NOT_IMPLEMENTED; }   /* build 145 */

/* RegDeleteKeyExA/W: ntreg_ext.c (NT semantics: a key with subkeys is refused) */

/* RegGetValue: RRF_RT_* type filter, REG_EXPAND_SZ expansion, guaranteed string termination. */
#define RRF_NOEXPAND       0x10000000
#define RRF_ZEROONFAILURE  0x20000000
static DWORD rrf_bit(DWORD type)
{
    switch (type) {
    case REG_NONE: return 0x01; case REG_SZ: return 0x02; case REG_EXPAND_SZ: return 0x04;
    case REG_BINARY: return 0x08; case REG_DWORD: return 0x10; case REG_MULTI_SZ: return 0x20;
    case 11 /*REG_QWORD*/: return 0x40; default: return 0;
    }
}
static BOOL is_str(DWORD t) { return t == REG_SZ || t == REG_EXPAND_SZ || t == REG_MULTI_SZ; }

static LONG reg_get(HKEY key, LPCSTR sub, LPCSTR val, DWORD flags, LPDWORD ptype, PVOID data, LPDWORD pcb, BOOL wide)
{
    HKEY k = key; LONG r; DWORD type = 0, asz = 0, need, cap = pcb ? *pcb : 0;
    BYTE *a = NULL; WCHAR *w = NULL; BYTE *out; DWORD outsz;
    if ((data && !pcb) || !(flags & 0xFFFF)) return ERROR_INVALID_PARAMETER;
    if (sub && *sub && (r = RegOpenKeyExA(key, sub, 0, KEY_QUERY_VALUE, &k)) != ERROR_SUCCESS) goto fail;
    r = RegQueryValueExA(k, val, NULL, &type, NULL, &asz);
    if (r != ERROR_SUCCESS) goto out;
    if (!(a = HeapAlloc(GetProcessHeap(), 0, asz + 2))) { r = ERROR_NOT_ENOUGH_MEMORY; goto out; }
    if ((r = RegQueryValueExA(k, val, NULL, &type, a, &asz)) != ERROR_SUCCESS) goto out;
    a[asz] = a[asz + 1] = 0;
    if (type == REG_EXPAND_SZ && !(flags & RRF_NOEXPAND)) {     /* expand, report REG_SZ */
        DWORD n = ExpandEnvironmentStringsA((char *)a, NULL, 0);
        BYTE *e = n ? HeapAlloc(GetProcessHeap(), 0, n + 2) : NULL;
        if (!e) { r = ERROR_NOT_ENOUGH_MEMORY; goto out; }
        ExpandEnvironmentStringsA((char *)a, (char *)e, n);
        hfree(a); a = e; asz = n; type = REG_SZ;
        if (!(flags & 0x02) && !(flags & 0x04)) { r = ERROR_UNSUPPORTED_TYPE; goto out; }
    } else if (!(rrf_bit(type) & flags)) { r = ERROR_UNSUPPORTED_TYPE; goto out; }
    if (type == REG_DWORD && asz != 4) { r = ERROR_DATATYPE_MISMATCH; goto out; }
    if (type == 11 && asz != 8) { r = ERROR_DATATYPE_MISMATCH; goto out; }
    out = a; outsz = asz;
    if (is_str(type)) {
        /* make sure the ANSI data ends with the terminator(s) the type needs, then convert */
        DWORD alen = asz;
        while (alen && !a[alen - 1]) alen--;
        a[alen] = 0; a[alen + 1] = 0;
        alen += (type == REG_MULTI_SZ) ? 2 : 1;
        if (wide) {
            int n = MultiByteToWideChar(CP_ACP, 0, (char *)a, (int)alen, NULL, 0);
            if (!(w = HeapAlloc(GetProcessHeap(), 0, (n + 1) * sizeof(WCHAR)))) { r = ERROR_NOT_ENOUGH_MEMORY; goto out; }
            MultiByteToWideChar(CP_ACP, 0, (char *)a, (int)alen, w, n);
            out = (BYTE *)w; outsz = n * sizeof(WCHAR);
        } else outsz = alen;
    }
    need = outsz;
    if (ptype) *ptype = type;
    if (pcb) *pcb = need;
    if (data) {
        if (cap < need) { r = ERROR_MORE_DATA; goto out; }
        memcpy(data, out, need);
    }
    r = ERROR_SUCCESS;
out:
    if (k != key) RegCloseKey(k);
fail:
    if (r != ERROR_SUCCESS && r != ERROR_MORE_DATA && (flags & RRF_ZEROONFAILURE) && data && cap) memset(data, 0, cap);
    hfree(a); hfree(w);
    return r;
}

LONG KEXAPI kex_RegGetValueA(HKEY key, LPCSTR sub, LPCSTR val, DWORD flags, LPDWORD type, PVOID data, LPDWORD cb)
{
    return reg_get(key, sub, val, flags, type, data, cb, FALSE);
}
LONG KEXAPI kex_RegGetValueW(HKEY key, LPCWSTR sub, LPCWSTR val, DWORD flags, LPDWORD type, PVOID data, LPDWORD cb)
{
    char *s = w2a_heap(sub), *v = w2a_heap(val); LONG r;
    if ((sub && !s) || (val && !v)) r = ERROR_NOT_ENOUGH_MEMORY;
    else r = reg_get(key, s, v, flags, type, data, cb, TRUE);
    hfree(s); hfree(v); return r;
}

/* ============================================== CRYPT32 =============================================== */
/* CryptProtectMemory: in-place, symmetric. SAME_PROCESS uses a per-process random key; CROSS_PROCESS /
 * SAME_LOGON use a key derived from this machine (9x has one user session). This is obfuscation of
 * memory contents, as on NT; it is not a protection boundary on 9x. */
static DWORD g_cpm_key[8]; static DWORD g_cpm_pid;
static void cpm_xor(BYTE *p, DWORD n, DWORD flags)
{
    DWORD st[16], blk[16], i, j;
    if (flags == 0 && g_cpm_pid != GetCurrentProcessId()) { kex_KexGenRandom(g_cpm_key, sizeof(g_cpm_key)); g_cpm_pid = GetCurrentProcessId(); }
    st[0] = 0x61707865; st[1] = 0x3320646e; st[2] = 0x79622d32; st[3] = 0x6b206574;
    for (i = 0; i < 8; i++) st[4 + i] = flags == 0 ? g_cpm_key[i] : 0x4B584D50UL * (i + 1);
    if (flags != 0) {
        DWORD serial = 0; GetVolumeInformationA("C:\\", NULL, 0, &serial, NULL, NULL, NULL, 0);
        st[4] ^= serial; st[5] ^= flags;
    }
    st[12] = 0; st[13] = 0; st[14] = 0x43505254; st[15] = flags;
    for (i = 0; i < n; i += 64, st[12]++) {
        chacha_block(st, blk);
        for (j = 0; j < 64 && i + j < n; j++) p[i + j] ^= ((BYTE *)blk)[j];
    }
}
BOOL KEXAPI kex_CryptProtectMemory(LPVOID p, DWORD n, DWORD flags)
{
    if (!p || (n & 15) || flags > 2) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    cpm_xor(p, n, flags); return TRUE;
}
BOOL KEXAPI kex_CryptUnprotectMemory(LPVOID p, DWORD n, DWORD flags) { return kex_CryptProtectMemory(p, n, flags); }

BOOL KEXAPI kex_CryptVerifyCertificateSignatureEx(ULONG_PTR prov, DWORD enc, DWORD stype, void *subj,
                                                  DWORD itype, void *issuer, DWORD flags, void *extra)
{
    SetLastError(0x80090006 /*NTE_BAD_SIGNATURE*/); return FALSE;
}

/* =============================================== OLE32 ================================================ */
HRESULT KEXAPI kex_CoRegisterInitializeSpy(void *spy, ULARGE_INTEGER *cookie)
{
    static volatile LONG next;
    if (!spy || !cookie) return HR_INVALIDARG;
    cookie->QuadPart = (ULONGLONG)InterlockedIncrement((LONG *)&next);   /* spies are never called */
    return S_OK;
}
HRESULT KEXAPI kex_CoRevokeInitializeSpy(ULARGE_INTEGER cookie) { return S_OK; }
HRESULT KEXAPI kex_CoAllowSetForegroundWindow(void *unk, void *res) { return S_OK; }
/* GUIDs. Win98's CoCreateGuid / UuidCreate build time+MAC UUIDs from the network card through NetBIOS; with no
 * card (most VMs) UuidCreate returns RPC_S_UUID_NO_ADDRESS and CoCreateGuid fails - Mypal's null principal
 * (caps/nsNullPrincipalURI.cpp, CoCreateGuid) then aborted the browser (2026-11-01). Windows 2000+ make random
 * version-4 UUIDs; so do these, from KexGenRandom. */
static void random_uuid(BYTE *g)
{
    kex_KexGenRandom(g, 16);
    g[7] = (BYTE)((g[7] & 0x0F) | 0x40);        /* Data3 high nibble (little-endian WORD at 6..7): version 4 */
    g[8] = (BYTE)((g[8] & 0x3F) | 0x80);        /* Data4[0]: RFC 4122 variant */
}
HRESULT KEXAPI kex_CoCreateGuid(GUID *g)
{
    if (!g) return E_INVALIDARG;
    random_uuid((BYTE *)g);
    return S_OK;
}
LONG KEXAPI kex_UuidCreate(GUID *g)
{
    if (!g) return 1783;                         /* RPC_S_INVALID_ARG... (callers never pass NULL) */
    random_uuid((BYTE *)g);
    return 0;                                    /* RPC_S_OK */
}

HRESULT KEXAPI kex_CoGetApartmentType(int *type, int *qual)
{
    /* build 131: found out with CoInitializeEx(MULTITHREADED), undone at once. Firefox 115 MOZ_CRASHes when this
     * fails (mscom apartment assertion, XUL.DLL+245af99). A thread without COM gets what Windows reports when the
     * process has an MTA: MTA, APTTYPEQUALIFIER_IMPLICIT_MTA. */
    typedef HRESULT (WINAPI *T_CIE)(LPVOID, DWORD); typedef void (WINAPI *T_CU)(void);
    static T_CIE cie; static T_CU cu; HRESULT h;
    if (!type || !qual) return HR_INVALIDARG;
    if (!cie) { cu = (T_CU)(void *)kex_sysproc("OLE32.DLL", "CoUninitialize"); cie = (T_CIE)(void *)kex_sysproc("OLE32.DLL", "CoInitializeEx"); }
    *type = 1; *qual = 0;
    if (!cie || !cu) { *qual = 1; return S_OK; }
    h = cie(NULL, 0 /* COINIT_MULTITHREADED */);
    if (h == (HRESULT)0x80010106L) { *type = 0; return S_OK; }   /* RPC_E_CHANGED_MODE: a single-threaded apartment */
    if (h == S_OK) *qual = 1;                                    /* COM was not initialized on this thread */
    if (SUCCEEDED(h)) cu();
    return S_OK;
}
/* build 189: CoIncrementMTAUsage / CoDecrementMTAUsage (Windows 8+). Google Chrome's updater (updater.exe from
 * ChromeStandaloneSetup) imports CoIncrementMTAUsage statically: without it Windows 98 could not start it
 * (CreateProcess error 31, "RUN_SETUP_FAILED_COULD_NOT_CREATE_PROCESS"; KEXIMP: ole32.dll!CoIncrementMTAUsage missing).
 * As on Windows 8, the multithreaded apartment is kept alive while any cookie is out: one helper thread holds
 * CoInitializeEx(MULTITHREADED) until the last cookie is given back. */
static volatile LONG g_mta_users, g_mta_lock;
static HANDLE g_mta_stop, g_mta_thread;
static DWORD WINAPI mta_keeper(LPVOID ready)
{
    typedef HRESULT (WINAPI *T_CIE)(LPVOID, DWORD); typedef void (WINAPI *T_CU)(void);
    T_CIE cie = (T_CIE)(void *)kex_sysproc("OLE32.DLL", "CoInitializeEx");
    T_CU cu = (T_CU)(void *)kex_sysproc("OLE32.DLL", "CoUninitialize");
    HRESULT h = cie ? cie(NULL, 0 /* COINIT_MULTITHREADED */) : HR_FAIL;
    SetEvent((HANDLE)ready);
    WaitForSingleObject(g_mta_stop, INFINITE);
    if (SUCCEEDED(h) && cu) cu();
    return 0;
}
HRESULT KEXAPI kex_CoIncrementMTAUsage(void **cookie)
{
    HRESULT hr = S_OK;
    if (!cookie) return HR_INVALIDARG;
    *cookie = NULL;
    kex_spin_acquire(&g_mta_lock);
    if (g_mta_users == 0) {
        HANDLE ready = CreateEventA(NULL, TRUE, FALSE, NULL); DWORD tid;
        if (!g_mta_stop) g_mta_stop = CreateEventA(NULL, TRUE, FALSE, NULL);
        else ResetEvent(g_mta_stop);
        g_mta_thread = (ready && g_mta_stop) ? kex_service_thread(0, mta_keeper, ready, 0, &tid) : NULL;   /* 98: tid must not be NULL */
        if (g_mta_thread) WaitForSingleObject(ready, 10000);
        else hr = HR_OUTOFMEMORY;
        if (ready) CloseHandle(ready);
    }
    if (hr == S_OK) { g_mta_users++; *cookie = (void *)(ULONG_PTR)(0x4D544100UL | (g_mta_users & 0xFF)); }   /* any non-NULL token */
    InterlockedExchange(&g_mta_lock, 0);
    return hr;
}
HRESULT KEXAPI kex_CoDecrementMTAUsage(void *cookie)
{
    HANDLE t = NULL;
    if (!cookie) return HR_INVALIDARG;
    kex_spin_acquire(&g_mta_lock);
    if (g_mta_users > 0 && --g_mta_users == 0) { t = g_mta_thread; g_mta_thread = NULL; SetEvent(g_mta_stop); }
    InterlockedExchange(&g_mta_lock, 0);
    if (t) CloseHandle(t);                       /* not waited for: the caller may hold the loader lock */
    return S_OK;
}
/* build 189: URLMON CreateURLMonikerEx (IE 7+). Google Chrome's setup.exe imports it statically: Windows 98 (IE 6 urlmon)
 * could not start it (CreateProcess error 31, KEXIMP: urlmon.dll!CreateURLMonikerEx missing). The flags only pick
 * IE 7's URI parsing (URL_MK_LEGACY / URL_MK_UNIFORM); IE 6's CreateURLMoniker has the one parser there is. */
HRESULT KEXAPI kex_CreateURLMonikerEx(void *ctx, LPCWSTR url, void **out, DWORD flags)
{
    typedef HRESULT (WINAPI *T_CUM)(void *, LPCWSTR, void **);
    static T_CUM cum;
    (void)flags;
    if (!cum) cum = (T_CUM)(void *)kex_sysproc("URLMON.DLL", "CreateURLMoniker");
    if (!cum) { if (out) *out = NULL; return HR_NOTIMPL; }
    return cum(ctx, url, out);
}
HRESULT KEXAPI kex_RoGetAgileReference(int opts, REFIID riid, void *unk, void **out)
{
    if (out) *out = NULL;
    return HR_NOTIMPL;
}

/* ============================================== SHELL32 =============================================== */
static const struct { GUID id; int csidl; int fallback; const char *sub; } g_kf[] = {
    { {0x3EB685DB,0x65F9,0x4CF6,{0xA0,0x3A,0xE3,0xEF,0x65,0x72,0x9F,0x3D}}, 0x1A, -1, NULL },      /* RoamingAppData */
    { {0xF1B32785,0x6FBA,0x4FCF,{0x9D,0x55,0x7B,0x8E,0x7F,0x15,0x70,0x91}}, 0x1C, 0x1A, NULL },    /* LocalAppData */
    { {0xA520A1A4,0x1780,0x4FF6,{0xBD,0x18,0x16,0x73,0x43,0xC5,0xAF,0x16}}, 0x1C, 0x1A, NULL },    /* LocalAppDataLow */
    { {0x62AB5D82,0xFDC1,0x4DC3,{0xA9,0xDD,0x07,0x0D,0x1D,0x49,0x5D,0x97}}, 0x23, 0x1A, NULL },    /* ProgramData */
    { {0xB4BFCC3A,0xDB2C,0x424C,{0xB0,0x29,0x7F,0xE9,0x9A,0x87,0xC6,0x41}}, 0x10, -1, NULL },      /* Desktop */
    { {0xFDD39AD0,0x238F,0x46AF,{0xAD,0xB4,0x6C,0x85,0x48,0x03,0x69,0xC7}}, 0x05, -1, NULL },      /* Documents */
    { {0x374DE290,0x123F,0x4565,{0x91,0x64,0x39,0xC4,0x92,0x5E,0x46,0x7B}}, 0x05, -1, "Downloads" },/* Downloads */
    { {0x33E28130,0x4E1E,0x4676,{0x83,0x5A,0x98,0x39,0x5C,0x3B,0xC3,0xBB}}, 0x27, 0x05, NULL },    /* Pictures */
    { {0x4BD8D571,0x6D19,0x48D3,{0xBE,0x97,0x42,0x22,0x20,0x08,0x0E,0x43}}, 0x0D, 0x05, NULL },    /* Music */
    { {0x18989B1D,0x99B5,0x455B,{0x84,0x1C,0xAB,0x7C,0x74,0xE4,0xDD,0xFC}}, 0x0E, 0x05, NULL },    /* Videos */
    { {0x1777F761,0x68AD,0x4D8A,{0x87,0xBD,0x30,0xB7,0x59,0xFA,0x33,0xDD}}, 0x06, -1, NULL },      /* Favorites */
    { {0xFD228CB7,0xAE11,0x4AE3,{0x86,0x4C,0x16,0xF3,0x91,0x0A,0xB8,0xFE}}, 0x14, -1, NULL },      /* Fonts */
    { {0xA77F5D77,0x2E2B,0x44C3,{0xA6,0xA2,0xAB,0xA6,0x01,0x05,0x4A,0x51}}, 0x02, -1, NULL },      /* Programs */
    { {0x625B53C3,0xAB48,0x4EC1,{0xBA,0x1F,0xA1,0xEF,0x41,0x46,0xFC,0x19}}, 0x0B, -1, NULL },      /* StartMenu */
    { {0xB97D20BB,0xF46A,0x4C97,{0xBA,0x10,0x5E,0x36,0x08,0x43,0x08,0x54}}, 0x07, -1, NULL },      /* Startup */
    { {0x0139D44E,0x6AFE,0x49F2,{0x86,0x90,0x3D,0xAF,0xCA,0xE6,0xFF,0xB8}}, 0x17, 0x02, NULL },    /* CommonPrograms */
    { {0xA4115719,0xD62E,0x491D,{0xAA,0x7C,0xE7,0x4B,0x8B,0xE3,0xB0,0x67}}, 0x16, 0x0B, NULL },    /* CommonStartMenu */
    { {0xC4AA340D,0xF20F,0x4863,{0xAF,0xEF,0xF8,0x7E,0xF2,0xE6,0xBA,0x25}}, 0x19, 0x10, NULL },    /* PublicDesktop */
    { {0x352481E8,0x33BE,0x4251,{0xBA,0x85,0x60,0x07,0xCA,0xED,0xCF,0x9D}}, 0x20, -1, NULL },      /* InternetCache */
    { {0x2B0F765D,0xC0E9,0x4171,{0x90,0x8E,0x08,0xA6,0x11,0xB8,0x4F,0xF6}}, 0x21, -1, NULL },      /* Cookies */
    { {0xD9DC8A3B,0xB784,0x432E,{0xA7,0x81,0x5A,0x11,0x30,0xA7,0x59,0x63}}, 0x22, -1, NULL },      /* History */
    { {0xA63293E8,0x664E,0x48DB,{0xA0,0x79,0xDF,0x75,0x9E,0x05,0x09,0xF7}}, 0x15, -1, NULL },      /* Templates */
    { {0x8983036C,0x27C0,0x404B,{0x8F,0x08,0x10,0x2D,0x10,0xDC,0xFD,0x74}}, 0x09, -1, NULL },      /* SendTo */
    { {0xAE50C081,0xEBD2,0x438A,{0x86,0x55,0x8A,0x09,0x2E,0x34,0x98,0x7A}}, 0x08, -1, NULL },      /* Recent */
    { {0x52A4F021,0x7B75,0x48A9,{0x9F,0x6B,0x4B,0x87,0xA2,0x10,0xBC,0x8F}}, 0x1A, -1, "Microsoft\\Internet Explorer\\Quick Launch" },
    { {0x905E63B6,0xC1BF,0x494E,{0xB2,0x9C,0x65,0xB7,0x32,0xD3,0xD2,0x1A}}, 0x26, -2, NULL },      /* ProgramFiles */
    { {0x7C5A40EF,0xA0FB,0x4BFC,{0x87,0x4A,0xC0,0xF2,0xE0,0xB9,0xFA,0x8E}}, 0x26, -2, NULL },      /* ProgramFilesX86 */
    { {0x6D809377,0x6AF0,0x444B,{0x89,0x57,0xA3,0x77,0x3F,0x02,0x20,0x0E}}, 0x26, -2, NULL },      /* ProgramFilesX64 */
    { {0xF7F1ED05,0x9F6D,0x47A2,{0xAA,0xAE,0x29,0xD3,0x17,0xC6,0xF0,0x66}}, -2, -2, "Common Files" },   /* ProgramFilesCommon */
    { {0xF38BF404,0x1D43,0x42F2,{0x93,0x05,0x67,0xDE,0x0B,0x28,0xFC,0x23}}, -3, -3, NULL },        /* Windows */
    { {0x1AC14E77,0x02E7,0x4E5D,{0xB7,0x44,0x2E,0xB1,0xAE,0x51,0x98,0xB7}}, -4, -4, NULL },        /* System */
    { {0xD65231B0,0xB2F1,0x4857,{0xA4,0xCE,0xA8,0xE7,0xC6,0xEA,0x7D,0x27}}, -4, -4, NULL },        /* SystemX86 */
    { {0x5E6C858F,0x0E22,0x4760,{0x9A,0xFE,0xEA,0x33,0x17,0xB6,0x71,0x73}}, -5, -5, NULL },        /* Profile */
};

typedef BOOL (WINAPI *SHSPECIAL)(HWND, LPSTR, int, BOOL);

static BOOL special_path(int csidl, char *out, BOOL create)
{
    SHSPECIAL f;
    if (csidl == -3) return GetWindowsDirectoryA(out, MAX_PATH) != 0;
    if (csidl == -4) return GetSystemDirectoryA(out, MAX_PATH) != 0;
    if (csidl == -5) {
        DWORD n = GetEnvironmentVariableA("USERPROFILE", out, MAX_PATH);
        return (n && n < MAX_PATH) || GetWindowsDirectoryA(out, MAX_PATH);
    }
    if (csidl == -2) {                                          /* Program Files from the registry */
        HKEY k; DWORD sz = MAX_PATH, t; BOOL ok = FALSE;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion", 0, KEY_READ, &k) == ERROR_SUCCESS) {
            ok = RegQueryValueExA(k, "ProgramFilesDir", NULL, &t, (BYTE *)out, &sz) == ERROR_SUCCESS;
            RegCloseKey(k);
        }
        if (!ok) { lstrcpyA(out, "C:\\Program Files"); ok = TRUE; }
        return ok;
    }
    f = (SHSPECIAL)kex_sysproc("SHELL32.DLL", "SHGetSpecialFolderPathA");
    if (!f) return FALSE;
    out[0] = 0;
    return f(NULL, out, csidl, create) && out[0];
}

HRESULT KEXAPI kex_SHGetKnownFolderPath(const GUID *id, DWORD flags, HANDLE token, PWSTR *path)
{
    char p[MAX_PATH + 64]; unsigned i; int n; PWSTR w; BOOL create = (flags & 0x8000) != 0;
    if (!path) return HR_INVALIDARG;
    *path = NULL;
    if (!id) return HR_INVALIDARG;
    for (i = 0; i < sizeof(g_kf) / sizeof(g_kf[0]); i++)
        if (!memcmp(&g_kf[i].id, id, sizeof(GUID))) break;
    if (i == sizeof(g_kf) / sizeof(g_kf[0])) return HR_W32(ERROR_FILE_NOT_FOUND);
    if (!special_path(g_kf[i].csidl, p, create)) {
        if (g_kf[i].fallback == -1 || !special_path(g_kf[i].fallback, p, create)) {
            /* last resort for application data: <Windows>\Application Data */
            if (g_kf[i].csidl != 0x1A && g_kf[i].fallback != 0x1A) return HR_W32(ERROR_FILE_NOT_FOUND);
            GetWindowsDirectoryA(p, MAX_PATH); lstrcatA(p, "\\Application Data");
            if (create) CreateDirectoryA(p, NULL);
        }
    }
    if (g_kf[i].sub) {
        if (lstrlenA(p) + lstrlenA(g_kf[i].sub) + 2 > (int)sizeof(p)) return HR_W32(ERROR_FILENAME_EXCED_RANGE);
        lstrcatA(p, "\\"); lstrcatA(p, g_kf[i].sub);
        if (create) CreateDirectoryA(p, NULL);
    }
    n = lstrlenA(p);
    if (n > 3 && p[n - 1] == '\\') p[--n] = 0;
    if (!(w = co_alloc((n + 1) * sizeof(WCHAR)))) return HR_OUTOFMEMORY;
    MultiByteToWideChar(CP_ACP, 0, p, -1, w, n + 1);
    *path = w;
    return S_OK;
}

/* build 217: an address we hand out and keep must stay valid. Up to build 215 a DLL that was already there was used without a
 * reference of our own (GetModuleHandle). Clip Organizer 2010 does LoadLibrary("shfolder.dll"), GetProcAddress, call,
 * FreeLibrary each time it wants a folder: the first call left SHFOLDER's SHGetFolderPathW in kex_SHGetFolderPathW, the next
 * one jumped into the freed DLL (crash at File, Add Clips to Organizer, On My Own). One reference per DLL and process now;
 * the four DLLs of the shared arena never leave. */
FARPROC kex_sysproc(const char *dll, const char *name)
{
    static HMODULE kept[64]; static volatile LONG n;        /* a kept DLL is never unloaded, so its handle stays its own */
    HMODULE h = GetModuleHandleA(dll); FARPROC f; LONG i; BOOL own = FALSE;
    if (!h) { h = LoadLibraryA(dll); own = TRUE; }
    if (!h || !(f = GetProcAddress(h, name))) return NULL;
    if ((DWORD_PTR)h >= 0x80000000u) return f;
    for (i = 0; i < n && i < 64; i++) if (kept[i] == h) return f;
    if (!own) LoadLibraryA(dll);
    i = InterlockedIncrement((LONG *)&n) - 1;
    if (i < 64) kept[i] = h; else n = 64;
    return f;
}

/* build 131: Windows 98's SHELL32/SHFOLDER do not know the Windows 2000+ folder ids for Program Files:
 * CSIDL_PROGRAM_FILES (0x26) is refused by SHELL32 (E_INVALIDARG), CSIDL_PROGRAM_FILESX86 (0x2A) and
 * CSIDL_PROGRAM_FILES_COMMONX86 (0x2C) also by SHFOLDER. On 32-bit Windows the X86 ids mean the same folders.
 * Firefox 115's NSIS setup takes $PROGRAMFILES32 from CSIDL 0x2A (registry fallback "ProgramFilesDir (x86)",
 * absent on 98) and offered "\Mozilla Firefox\" as the install folder. */
static int pf_path(int csidl, char *out)
{
    int c = csidl & 0xFF;
    if (c == 0x26 || c == 0x2A) return special_path(-2, out, FALSE);
    if (c == 0x2B || c == 0x2C) {
        HKEY k; DWORD sz = MAX_PATH, t; BOOL ok = FALSE;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion", 0, KEY_READ, &k) == ERROR_SUCCESS) {
            ok = RegQueryValueExA(k, "CommonFilesDir", NULL, &t, (BYTE *)out, &sz) == ERROR_SUCCESS && out[0];
            RegCloseKey(k);
        }
        if (!ok) { special_path(-2, out, FALSE); if (lstrlenA(out) + 14 < MAX_PATH) lstrcatA(out, "\\Common Files"); }
        return 1;
    }
    if (c == 0x29) return GetSystemDirectoryA(out, MAX_PATH) != 0;      /* CSIDL_SYSTEMX86 */
    return 0;
}
BOOL kex_gate_modern(void); FARPROC kex_prev_impl(const char *dll, const char *name);
/* build 149: a Windows 9x program gets only the folders Windows 98 does not know (x86 variants) from here */
static int only_new_or_modern(int csidl) { int c = csidl & 0xFF; return kex_gate_modern() || c == 0x29 || c == 0x2A || c == 0x2C; }
typedef HRESULT (WINAPI *T_SGFPW)(HWND, int, HANDLE, DWORD, LPWSTR);
typedef HRESULT (WINAPI *T_SGFPA)(HWND, int, HANDLE, DWORD, LPSTR);
typedef BOOL (WINAPI *T_SGSPW)(HWND, LPWSTR, int, BOOL);
/* build 206: the all-users folders Windows 98's shell keeps in HKLM\...\Explorer\Shell Folders ("Common Desktop",
 * "Common Programs", ...). Its SHGetFolderPathW and SHGetSpecialFolderPathA refuse CSIDL_COMMON_DESKTOPDIRECTORY
 * (E_INVALIDARG / FALSE, probes/lnkprobe.c) although the shell writes the value and shows that folder's items on the
 * desktop. Answered from the value when it exists. */
static int common_folder(int csidl, char *out)
{
    static const struct { int c; const char *v; } m[] = { { 0x19, "Common Desktop" }, { 0x16, "Common Start Menu" },
        { 0x17, "Common Programs" }, { 0x18, "Common Startup" }, { 0x23, "Common AppData" }, { 0x2E, "Common Documents" },
        { 0x1F, "Common Favorites" }, { 0x2D, "Common Templates" } };
    int i; HKEY k; DWORD t, n = MAX_PATH; LONG e;
    for (i = 0; i < (int)(sizeof m / sizeof m[0]) && m[i].c != (csidl & 0xFF); i++) ;
    if (i == (int)(sizeof m / sizeof m[0])) return 0;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders", 0, KEY_READ, &k) != ERROR_SUCCESS) return 0;
    e = RegQueryValueExA(k, m[i].v, NULL, &t, (BYTE *)out, &n); RegCloseKey(k);
    if (e != ERROR_SUCCESS || t != REG_SZ || !out[0]) return 0;
    if ((csidl & 0x8000) && GetFileAttributesA(out) == 0xFFFFFFFF) CreateDirectoryA(out, NULL);
    return 1;
}
HRESULT KEXAPI kex_SHGetFolderPathW(HWND w, int csidl, HANDLE tok, DWORD flags, LPWSTR path)
{
    char p[MAX_PATH]; static T_SGFPW f;
    if (only_new_or_modern(csidl) && pf_path(csidl, p)) {
        if (!path) return HR_INVALIDARG;
        if ((csidl & 0x8000) && GetFileAttributesA(p) == 0xFFFFFFFF) CreateDirectoryA(p, NULL);
        MultiByteToWideChar(CP_ACP, 0, p, -1, path, MAX_PATH);
        return S_OK;
    }
    if (!kex_gate_modern()) {   /* build 149: a Windows 9x program (gate_ext.c g_always) - everything else as before */
        static T_SGFPW pv; if (!pv) pv = (T_SGFPW)(void *)kex_prev_impl("SHELL32.DLL", "SHGetFolderPathW");
        if (pv) return pv(w, csidl, tok, flags, path);
    }
    if (!f) f = (T_SGFPW)(void *)kex_sysproc("SHELL32.DLL", "SHGetFolderPathW");
    if (!f) f = (T_SGFPW)(void *)kex_sysproc("SHFOLDER.DLL", "SHGetFolderPathW");
    {   HRESULT hr = f ? f(w, csidl, tok, flags, path) : HR_NOTIMPL;
        /* build 206: Windows 98's SHGetFolderPathW refuses CSIDL_COMMON_DESKTOPDIRECTORY (E_INVALIDARG, probes/lnkprobe.c)
         * although its shell keeps and shows the all-users desktop (<Windows>\All Users\Desktop - items there appear on
         * the desktop, and NSIS installers put shortcuts there through SHGetSpecialFolderPath). Google Chrome's setup
         * could not make its all-users Desktop shortcut. On E_INVALIDARG the shell's own SHGetSpecialFolderPathA is asked. */
        if (hr == HR_INVALIDARG && path && !tok && !(flags & 1 /* SHGFP_TYPE_DEFAULT */) && (special_path(csidl & 0xFF, p, (csidl & 0x8000) != 0) || common_folder(csidl, p))) {
            MultiByteToWideChar(CP_ACP, 0, p, -1, path, MAX_PATH);
            return S_OK;
        }
        return hr;
    }
}
HRESULT KEXAPI kex_SHGetFolderPathA(HWND w, int csidl, HANDLE tok, DWORD flags, LPSTR path)
{
    static T_SGFPA f;
    if (path && only_new_or_modern(csidl) && pf_path(csidl, path)) {
        if ((csidl & 0x8000) && GetFileAttributesA(path) == 0xFFFFFFFF) CreateDirectoryA(path, NULL);
        return S_OK;
    }
    if (!kex_gate_modern()) {   /* build 149: a Windows 9x program - everything else as before */
        static T_SGFPA pv; if (!pv) pv = (T_SGFPA)(void *)kex_prev_impl("SHELL32.DLL", "SHGetFolderPathA");
        if (pv) return pv(w, csidl, tok, flags, path);
    }
    if (!f) f = (T_SGFPA)(void *)kex_sysproc("SHELL32.DLL", "SHGetFolderPathA");
    if (!f) f = (T_SGFPA)(void *)kex_sysproc("SHFOLDER.DLL", "SHGetFolderPathA");
    {   HRESULT hr = f ? f(w, csidl, tok, flags, path) : HR_NOTIMPL;   /* build 206: see kex_SHGetFolderPathW */
        if (hr == HR_INVALIDARG && path && !tok && !(flags & 1) && (special_path(csidl & 0xFF, path, (csidl & 0x8000) != 0) || common_folder(csidl, path))) return S_OK;
        return hr;
    }
}
BOOL KEXAPI kex_SHGetSpecialFolderPathW(HWND w, LPWSTR path, int csidl, BOOL create)
{
    char p[MAX_PATH]; static T_SGSPW f;
    if (path && pf_path(csidl, p)) {
        if (create && GetFileAttributesA(p) == 0xFFFFFFFF) CreateDirectoryA(p, NULL);
        MultiByteToWideChar(CP_ACP, 0, p, -1, path, MAX_PATH);
        return TRUE;
    }
    if (!f) f = (T_SGSPW)(void *)kex_sysproc("SHELL32.DLL", "SHGetSpecialFolderPathW");
    if (f && f(w, path, csidl, create)) return TRUE;
    /* folders Windows 98's shell does not know (CSIDL_LOCAL_APPDATA, the common ones) but SHGetFolderPath answers (SHFOLDER.DLL): Mozilla's setup */
    return path && kex_gate_modern() && kex_SHGetFolderPathW(w, create ? csidl | 0x8000 : csidl, NULL, 0, path) == S_OK && path[0];
}
BOOL KEXAPI kex_SHGetSpecialFolderPathA(HWND w, LPSTR path, int csidl, BOOL create)
{
    SHSPECIAL f = (SHSPECIAL)kex_sysproc("SHELL32.DLL", "SHGetSpecialFolderPathA");
    if (path && pf_path(csidl, path)) {
        if (create && GetFileAttributesA(path) == 0xFFFFFFFF) CreateDirectoryA(path, NULL);
        return TRUE;
    }
    if (f && f(w, path, csidl, create)) return TRUE;
    return path && kex_gate_modern() && kex_SHGetFolderPathA(w, create ? csidl | 0x8000 : csidl, NULL, 0, path) == S_OK && path[0];
}

/* SHFileOperation: "folder\\*" (or several files) copied or moved into a folder that does not exist yet, with FOF_NOCONFIRMMKDIR. NT makes the folder; Windows 98
 * answers 0x75 (cancelled) and copies nothing (probes/shfileop.c) - Supermium's setup: "Error. Win32 error code is 0". The folder is made first. Packed as in shellapi.h. */
typedef struct { HWND w; UINT func; LPCVOID from, to; WORD flags; BOOL aborted; LPVOID maps; LPCVOID title; } __attribute__((packed)) K_FILEOP;
#define FO_MOVE_ 1
#define FO_COPY_ 2
static void make_dirs(const char *dir)
{
    char p[MAX_PATH]; int i;
    if (lstrlenA(dir) >= MAX_PATH) return;
    lstrcpyA(p, dir);
    for (i = p[1] == ':' ? 3 : 1; i > 0; i++) {
        char c = p[i];
        if (c && c != '\\' && c != '/') { if (IsDBCSLeadByte((BYTE)c) && p[i + 1]) i++; continue; }
        p[i] = 0;
        if (GetFileAttributesA(p) == 0xFFFFFFFF) CreateDirectoryA(p, NULL);
        if (!c || !dir[i + 1]) break;
        p[i] = c;
    }
}
static void fileop_target(const K_FILEOP *o, int wide)
{
    char from[MAX_PATH], to[MAX_PATH]; const char *q; int many;
    if (!kex_gate_modern() || !o || IsBadReadPtr(o, sizeof(*o)) || (o->func != FO_COPY_ && o->func != FO_MOVE_) || !(o->flags & 0x200 /* NOCONFIRMMKDIR */) || (o->flags & 1 /* MULTIDESTFILES */) || !o->from || !o->to) return;
    if (wide) {
        LPCWSTR f = (LPCWSTR)o->from;
        if (IsBadStringPtrW(f, MAX_PATH) || IsBadStringPtrW((LPCWSTR)o->to, MAX_PATH)) return;
        if (!WideCharToMultiByte(CP_ACP, 0, f, -1, from, MAX_PATH, NULL, NULL) || !WideCharToMultiByte(CP_ACP, 0, (LPCWSTR)o->to, -1, to, MAX_PATH, NULL, NULL)) return;
        many = f[lstrlenW(f) + 1] != 0;
    } else {
        LPCSTR f = (LPCSTR)o->from;
        if (IsBadStringPtrA(f, MAX_PATH) || IsBadStringPtrA((LPCSTR)o->to, MAX_PATH) || lstrlenA(f) >= MAX_PATH || lstrlenA((LPCSTR)o->to) >= MAX_PATH) return;
        lstrcpyA(from, f); lstrcpyA(to, (LPCSTR)o->to); many = f[lstrlenA(f) + 1] != 0;
    }
    for (q = from; *q && !many; q++) if (*q == '*' || *q == '?') many = 1;
    if (many && ((to[0] && to[1] == ':' && to[2]) || (to[0] == '\\' && to[1] == '\\')) && GetFileAttributesA(to) == 0xFFFFFFFF) make_dirs(to);
}
int KEXAPI kex_SHFileOperationW(LPVOID op)
{
    static int (WINAPI *p)(LPVOID); if (!p) p = (int (WINAPI *)(LPVOID))(void *)kex_prev_impl("SHELL32.DLL", "SHFileOperationW");
    if (!p) return ERROR_CALL_NOT_IMPLEMENTED;
    fileop_target((const K_FILEOP *)op, 1); return p(op);
}
int KEXAPI kex_SHFileOperationA(LPVOID op)
{
    static int (WINAPI *p)(LPVOID); if (!p) p = (int (WINAPI *)(LPVOID))(void *)kex_prev_impl("SHELL32.DLL", "SHFileOperationA");
    if (!p) return ERROR_CALL_NOT_IMPLEMENTED;
    fileop_target((const K_FILEOP *)op, 0); return p(op);
}

HRESULT KEXAPI kex_SHCreateAssociationRegistration(REFIID riid, void **out) { if (out) *out = NULL; return HR_NOTIMPL; }
HRESULT KEXAPI kex_SHGetStockIconInfo(int id, UINT flags, void *info) { return HR_NOTIMPL; }
HRESULT KEXAPI kex_SHOpenWithDialog(HWND h, const void *info) { return HR_NOTIMPL; }
HRESULT KEXAPI kex_SHQueryUserNotificationState(int *state) { if (!state) return HR_INVALIDARG; *state = 5; /* QUNS_ACCEPTS_NOTIFICATIONS */ return S_OK; }
HRESULT KEXAPI kex_SetCurrentProcessExplicitAppUserModelID(PCWSTR id) { return S_OK; }
HRESULT KEXAPI kex_GetCurrentProcessExplicitAppUserModelID(PWSTR *id) { if (id) *id = NULL; return HR_FAIL; }

/* =============================================== WS2_32 =============================================== */
#define K_AF_INET 2
#define K_AF_INET6 23
#define K_WSAEAFNOSUPPORT 10047
#define K_WSAEINVAL 10022
#define K_WSAEOPNOTSUPP 10045
#define K_ENOSPC 28

typedef void (WINAPI *WSASETERR)(int);
static void wsa_err(int e)
{
    WSASETERR f = (WSASETERR)kex_sysproc("WS2_32.DLL", "WSASetLastError");
    if (f) f(e); else SetLastError(e);
}


/* kexnt may not import USER32 (no wsprintf): tiny number formatters */
static int kx_utoa(char *s, unsigned long v, unsigned base)
{
    char t[12]; int n = 0, i;
    do { unsigned d = (unsigned)(v % base); t[n++] = (char)(d < 10 ? '0' + d : 'a' + d - 10); v /= base; } while (v);
    for (i = 0; i < n; i++) s[i] = t[n - 1 - i];
    s[n] = 0; return n;
}

static int fmt_ntop(int af, const BYTE *a, char *s)
{
    if (af == K_AF_INET) {
        int i, n = 0;
        for (i = 0; i < 4; i++) { n += kx_utoa(s + n, a[i], 10); if (i < 3) s[n++] = '.'; }
        s[n] = 0; return n;
    }
    if (af == K_AF_INET6) {
        WORD w[8]; int i, best = -1, bestlen = 0, cur = -1, curlen = 0; char *p = s;
        for (i = 0; i < 8; i++) w[i] = (WORD)((a[2 * i] << 8) | a[2 * i + 1]);
        for (i = 0; i < 8; i++) {                                 /* longest run of zero words (>= 2) */
            if (!w[i]) { if (cur < 0) { cur = i; curlen = 1; } else curlen++;
                         if (curlen > bestlen) { best = cur; bestlen = curlen; } }
            else cur = -1;
        }
        if (bestlen < 2) best = -1;
        for (i = 0; i < 8; i++) {
            if (i == best) { *p++ = ':'; if (i == 0) *p++ = ':'; i += bestlen - 1; continue; }
            if (i == 6 && best == 0 && (bestlen == 6 || (bestlen == 5 && w[5] == 0xFFFF))) {
                p += fmt_ntop(K_AF_INET, a + 12, p); break;              /* v4-mapped */
            }
            p += kx_utoa(p, w[i], 16);
            if (i < 7) *p++ = ':';
        }
        *p = 0;
        return (int)(p - s);
    }
    return -1;
}

PCSTR KEXAPI kex_inet_ntop(INT af, const void *addr, PSTR buf, SIZE_T size)
{
    char tmp[64]; int n;
    if (!addr || !buf) { wsa_err(K_WSAEINVAL); return NULL; }
    if ((n = fmt_ntop(af, addr, tmp)) < 0) { wsa_err(K_WSAEAFNOSUPPORT); return NULL; }
    if ((SIZE_T)n + 1 > size) { wsa_err(K_WSAEINVAL); SetLastError(ERROR_INVALID_PARAMETER); return NULL; }
    lstrcpyA(buf, tmp); return buf;
}

PCWSTR KEXAPI kex_InetNtopW(INT af, const void *addr, PWSTR buf, SIZE_T size)
{
    char tmp[64]; int n, i;
    if (!addr || !buf) { wsa_err(K_WSAEINVAL); return NULL; }
    if ((n = fmt_ntop(af, addr, tmp)) < 0) { wsa_err(K_WSAEAFNOSUPPORT); return NULL; }
    if ((SIZE_T)n + 1 > size) { wsa_err(K_WSAEINVAL); return NULL; }
    for (i = 0; i <= n; i++) buf[i] = (WCHAR)tmp[i];
    return buf;
}

static int hexv(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }
static int pton4(const char *s, BYTE *out)
{
    int i; for (i = 0; i < 4; i++) {
        int v = 0, d = 0;
        while (*s >= '0' && *s <= '9') { v = v * 10 + (*s++ - '0'); if (++d > 3 || v > 255) return 0; }
        if (!d) return 0;
        out[i] = (BYTE)v;
        if (i < 3) { if (*s++ != '.') return 0; }
    }
    return *s == 0;
}
static int pton6(const char *s, BYTE *out)
{
    WORD w[8]; int n = 0, gap = -1, i;
    if (s[0] == ':') { if (s[1] != ':') return 0; s += 2; gap = 0; if (!*s) goto done; }
    for (;;) {
        int v = 0, d = 0; const char *start = s;
        while (hexv(*s) >= 0) { v = v * 16 + hexv(*s++); if (++d > 4) return 0; }
        if (*s == '.' && n <= 6) {                              /* trailing dotted IPv4 */
            BYTE v4[4]; if (!pton4(start, v4)) return 0;
            w[n++] = (WORD)(v4[0] << 8 | v4[1]); w[n++] = (WORD)(v4[2] << 8 | v4[3]); break;
        }
        if (!d) return 0;
        if (n == 8) return 0;
        w[n++] = (WORD)v;
        if (!*s) break;
        if (*s++ != ':') return 0;
        if (*s == ':') { if (gap >= 0) return 0; gap = n; s++; if (!*s) break; }
    }
done:
    if (gap < 0 ? n != 8 : n > 7) return 0;
    memset(out, 0, 16);
    if (gap < 0) gap = n;
    for (i = 0; i < gap; i++) { out[2 * i] = (BYTE)(w[i] >> 8); out[2 * i + 1] = (BYTE)w[i]; }
    for (i = gap; i < n; i++) { int j = 8 - (n - i); out[2 * j] = (BYTE)(w[i] >> 8); out[2 * j + 1] = (BYTE)w[i]; }
    return 1;
}

INT KEXAPI kex_inet_pton(INT af, PCSTR s, PVOID out)
{
    if (!s || !out) { wsa_err(K_WSAEINVAL); return -1; }
    if (af == K_AF_INET) return pton4(s, out);
    if (af == K_AF_INET6) return pton6(s, out);
    wsa_err(K_WSAEAFNOSUPPORT); return -1;
}
INT KEXAPI kex_InetPtonW(INT af, PCWSTR s, PVOID out)
{
    char a[64]; int i;
    if (!s || !out) { wsa_err(K_WSAEINVAL); return -1; }
    for (i = 0; i < 63 && s[i]; i++) { if (s[i] > 127) return 0; a[i] = (char)s[i]; }
    if (s[i]) return 0;
    a[i] = 0; return kex_inet_pton(af, a, out);
}

/* GetAddrInfoExW (asynchronous resolver, Win8+): not available; callers fall back to getaddrinfo. */
INT KEXAPI kex_GetAddrInfoExW(PCWSTR name, PCWSTR svc, DWORD ns, LPGUID nsid, const void *hints, void **result,
                              void *timeout, LPOVERLAPPED ov, PVOID done, LPHANDLE cancel)
{
    if (result) *result = NULL;
    if (cancel) *cancel = NULL;
    wsa_err(K_WSAEOPNOTSUPP); return K_WSAEOPNOTSUPP;
}
INT KEXAPI kex_GetAddrInfoExA(PCSTR name, PCSTR svc, DWORD ns, LPGUID nsid, const void *hints, void **result,
                              void *timeout, LPOVERLAPPED ov, PVOID done, LPHANDLE cancel)
{
    return kex_GetAddrInfoExW(NULL, NULL, ns, nsid, hints, result, timeout, ov, done, cancel);
}
INT KEXAPI kex_GetAddrInfoExCancel(LPHANDLE h) { return 6 /* WSA_INVALID_HANDLE */; }
VOID KEXAPI kex_FreeAddrInfoExW(void *p) { }
VOID KEXAPI kex_FreeAddrInfoEx(void *p) { }

/* ================================================= PDH ================================================ */
LONG KEXAPI kex_PdhAddEnglishCounterW(HANDLE q, LPCWSTR path, DWORD_PTR user, HANDLE *ctr) { if (ctr) *ctr = NULL; return (LONG)0xC0000BB8; /* PDH_CSTATUS_NO_OBJECT */ }
LONG KEXAPI kex_PdhAddEnglishCounterA(HANDLE q, LPCSTR path, DWORD_PTR user, HANDLE *ctr) { if (ctr) *ctr = NULL; return (LONG)0xC0000BB8; }

/* ============================================== USER32 ================================================ */
BOOL KEXAPI kex_SetProcessDPIAware(void) { return TRUE; }
/* build 144: .NET 4.8 WPF asks while creating its first window (HwndTarget.GetProcessDpiAwareness). Windows 98 never
 * scales a program's coordinates for DPI, so every program sees the real DPI - what NT calls DPI-aware. */
BOOL KEXAPI kex_IsProcessDPIAware(void) { return TRUE; }
/* build 144: UIAutomationCore.dll (.NET 3.0's copy in SYSTEM, which WPF 4.8 loads for its automation peers) imports it;
 * Windows 98 has WinEvent hooks (SetWinEventHook, NotifyWinEvent) but not this query. TRUE = "a hook may be listening":
 * the caller then raises the event with NotifyWinEvent, which Windows 98 handles. */
BOOL KEXAPI kex_IsWinEventHookInstalled(DWORD event) { (void)event; return TRUE; }
BOOL KEXAPI kex_AddClipboardFormatListener(HWND h) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
BOOL KEXAPI kex_RemoveClipboardFormatListener(HWND h) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
BOOL KEXAPI kex_CloseTouchInputHandle(HANDLE h) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
LONG KEXAPI kex_DisplayConfigGetDeviceInfo(void *hdr) { return ERROR_NOT_SUPPORTED; }
LONG KEXAPI kex_GetDisplayConfigBufferSizes(UINT32 flags, UINT32 *np, UINT32 *nm)
{
    if (np) *np = 0;
    if (nm) *nm = 0;
    return ERROR_NOT_SUPPORTED;
}
LONG KEXAPI kex_QueryDisplayConfig(UINT32 flags, UINT32 *np, void *paths, UINT32 *nm, void *modes, void *topo) { return ERROR_NOT_SUPPORTED; }
BOOL KEXAPI kex_GetLayeredWindowAttributes(HWND h, COLORREF *key, BYTE *alpha, DWORD *flags) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
BOOL KEXAPI kex_GetPointerDevice(HANDLE dev, void *info) { SetLastError(ERROR_NOT_SUPPORTED); return FALSE; }
BOOL KEXAPI kex_GetPointerDevices(UINT32 *count, void *devs) { if (count) *count = 0; return TRUE; }
BOOL KEXAPI kex_GetPointerPenInfo(UINT32 id, void *info) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
BOOL KEXAPI kex_GetPointerType(UINT32 id, int *type) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
BOOL KEXAPI kex_GetPointerInfo(UINT32 id, void *info) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
BOOL KEXAPI kex_GetPointerTouchInfo(UINT32 id, void *info) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
BOOL KEXAPI kex_GetPointerFrameInfo(UINT32 id, UINT32 *n, void *info) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
BOOL KEXAPI kex_RegisterPointerDeviceNotifications(HWND h, BOOL range) { SetLastError(ERROR_NOT_SUPPORTED); return FALSE; }
BOOL KEXAPI kex_EnableMouseInPointer(BOOL e) { SetLastError(ERROR_NOT_SUPPORTED); return FALSE; }
BOOL KEXAPI kex_IsMouseInPointerEnabled(void) { return FALSE; }
BOOL KEXAPI kex_GetWindowDisplayAffinity(HWND h, DWORD *a) { if (!a) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; } *a = 0; return TRUE; }
BOOL KEXAPI kex_SetWindowDisplayAffinity(HWND h, DWORD a) { if (a == 0) return TRUE; SetLastError(ERROR_NOT_SUPPORTED); return FALSE; }
BOOL KEXAPI kex_IsWindowArranged(HWND h) { return FALSE; }
HANDLE KEXAPI kex_RegisterPowerSettingNotification(HANDLE recipient, const GUID *g, DWORD flags) { return (HANDLE)(ULONG_PTR)0x4B500001; }
BOOL KEXAPI kex_UnregisterPowerSettingNotification(HANDLE h) { return TRUE; }
HANDLE KEXAPI kex_RegisterSuspendResumeNotification(HANDLE recipient, DWORD flags) { return (HANDLE)(ULONG_PTR)0x4B500002; }
BOOL KEXAPI kex_UnregisterSuspendResumeNotification(HANDLE h) { return TRUE; }

typedef HRGN (WINAPI *CRR)(int, int, int, int);
typedef int (WINAPI *GWR)(HWND, HRGN);
typedef int (WINAPI *GRB)(HRGN, LPRECT);
typedef BOOL (WINAPI *DOB)(HGDIOBJ);
int KEXAPI kex_GetWindowRgnBox(HWND h, LPRECT rc)
{
    CRR crr = (CRR)kex_sysproc("GDI32.DLL", "CreateRectRgn");
    GWR gwr = (GWR)kex_sysproc("USER32.DLL", "GetWindowRgn");
    GRB grb = (GRB)kex_sysproc("GDI32.DLL", "GetRgnBox");
    DOB dob = (DOB)kex_sysproc("GDI32.DLL", "DeleteObject");
    HRGN r; int t = 0 /* ERROR */;
    if (!rc || !crr || !gwr || !grb || !dob || !(r = crr(0, 0, 0, 0))) return 0;
    if (gwr(h, r) != 0) t = grb(r, rc);
    dob(r);
    return t;
}

/* ================================================ GDI32 =============================================== */
typedef BOOL (WINAPI *ALPHABLEND)(HDC, int, int, int, int, HDC, int, int, int, int, DWORD);
/* build 217: three questions of Windows XP's GDI32 that Windows 98 does not have. Office 2007's own GDI+ (OGL.DLL) asks for
 * GdiIsMetaPrintDC with GetProcAddress and calls the answer unchecked when it draws a shape for a printer: charts and shapes hung in
 * "Printing". A "metafile print DC" records a page as an EMF that is printed afterwards. Windows 98 does this for drivers like the
 * LaserJet's: between StartPage and EndPage the printer's DC is of type OBJ_ENHMETADC (probes/metaprn.c); PostScript stays OBJ_DC.
 * With FALSE for such a page OGL.DLL left the bars out of a chart. A metafile the program made itself is not one. */
int kex_own_emf(HDC dc);   /* gdiguard_ext.c */
static DWORD dc_type(HDC dc) { typedef DWORD (WINAPI *T)(HGDIOBJ); static T f; if (!f) f = (T)(void *)kex_sysproc("GDI32.DLL", "GetObjectType"); return f ? f(dc) : 0; }
BOOL KEXAPI kex_GdiIsMetaPrintDC(HDC dc)
{
    typedef int (WINAPI *T)(HDC, int); static T f;
    if (dc_type(dc) != OBJ_ENHMETADC || kex_own_emf(dc)) return FALSE;
    if (!f) f = (T)(void *)kex_sysproc("GDI32.DLL", "GetDeviceCaps");
    return f && f(dc, TECHNOLOGY) == DT_RASPRINTER;
}
BOOL KEXAPI kex_GdiIsPlayMetafileDC(HDC dc) { (void)dc; return FALSE; }       /* nobody can see from outside whether a DC is being played into */
BOOL KEXAPI kex_GdiIsMetaFileDC(HDC dc) { DWORD t = dc_type(dc); return t == OBJ_METADC || (t == OBJ_ENHMETADC && !kex_GdiIsMetaPrintDC(dc)); }
BOOL KEXAPI kex_GdiAlphaBlend(HDC d, int x, int y, int w, int h, HDC s, int sx, int sy, int sw, int sh, DWORD bf)
{
    ALPHABLEND f = (ALPHABLEND)kex_sysproc("MSIMG32.DLL", "AlphaBlend");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    return f(d, x, y, w, h, s, sx, sy, sw, sh, bf);
}
typedef BOOL (WINAPI *GRADFILL)(HDC, void *, ULONG, void *, ULONG, ULONG);
BOOL KEXAPI kex_GdiGradientFill(HDC d, void *v, ULONG nv, void *m, ULONG nm, ULONG mode)
{
    GRADFILL f = (GRADFILL)kex_sysproc("MSIMG32.DLL", "GradientFill");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    return f(d, v, nv, m, nm, mode);
}
typedef BOOL (WINAPI *TRANSBLT)(HDC, int, int, int, int, HDC, int, int, int, int, UINT);
BOOL KEXAPI kex_GdiTransparentBlt(HDC d, int x, int y, int w, int h, HDC s, int sx, int sy, int sw, int sh, UINT c)
{
    TRANSBLT f = (TRANSBLT)kex_sysproc("MSIMG32.DLL", "TransparentBlt");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    return f(d, x, y, w, h, s, sx, sy, sw, sh, c);
}

/* =============================================== IPHLPAPI ============================================= */
/* GetAdaptersAddresses, if_indextoname, if_nametoindex: net_ext.c (build 128) */
VOID KEXAPI kex_FreeMibTable(PVOID p) { }
DWORD KEXAPI kex_GetIfTable2(PVOID *t) { if (t) *t = NULL; return ERROR_NOT_SUPPORTED; }
DWORD KEXAPI kex_GetIfTable2Ex(int level, PVOID *t) { if (t) *t = NULL; return ERROR_NOT_SUPPORTED; }
DWORD KEXAPI kex_GetIfEntry2(PVOID row) { return ERROR_NOT_SUPPORTED; }
BOOL KEXAPI kex_CancelIPChangeNotify(LPOVERLAPPED ov) { SetLastError(ERROR_NOT_FOUND); return FALSE; }
DWORD KEXAPI kex_NotifyIpInterfaceChange(USHORT fam, PVOID cb, PVOID ctx, BOOLEAN init, HANDLE *h) { if (h) *h = NULL; return ERROR_NOT_SUPPORTED; }
DWORD KEXAPI kex_CancelMibChangeNotify2(HANDLE h) { return ERROR_SUCCESS; }

/* =============================================== SHELL32 ============================================== */
/* SHParseDisplayName (XP+): parse a path or shell name into an absolute PIDL through the desktop folder's
 * IShellFolder::ParseDisplayName (Windows 98's shell has that, with a wide-character name). */
typedef HRESULT (WINAPI *SHGETDESK)(IShellFolder **);
HRESULT KEXAPI kex_SHParseDisplayName(PCWSTR name, IBindCtx *bc, LPITEMIDLIST *pidl, ULONG sfgaoIn, ULONG *sfgaoOut)
{
    SHGETDESK gd = (SHGETDESK)kex_sysproc("SHELL32.DLL", "SHGetDesktopFolder");
    IShellFolder *desk = NULL; ULONG attrs = sfgaoIn, eaten = 0; HRESULT hr;
    if (pidl) *pidl = NULL;
    if (sfgaoOut) *sfgaoOut = 0;
    if (!name || !pidl) return HR_INVALIDARG;
    if (!gd) return HR_NOTIMPL;
    if (FAILED(hr = gd(&desk)) || !desk) return FAILED(hr) ? hr : HR_FAIL;
    hr = desk->lpVtbl->ParseDisplayName(desk, NULL, bc, (LPWSTR)name, &eaten, pidl, sfgaoOut ? &attrs : NULL);
    desk->lpVtbl->Release(desk);
    if (SUCCEEDED(hr) && sfgaoOut) *sfgaoOut = attrs & sfgaoIn;
    return hr;
}

/* SHOpenFolderAndSelectItems (XP+): Chrome's "Show in folder" for a download. KernelEx 4.5 only had a stub that
 * fails, so nothing opened (build 74 user report). Windows 98's Explorer knows "explorer /select,<file>" (opens the
 * folder with the file highlighted); without a usable item we open the folder itself. Chromium passes the folder
 * PIDL and the file's PIDL(s) from SHParseDisplayName (absolute). */
typedef BOOL (WINAPI *SHGPFIDL)(LPCITEMIDLIST, LPSTR);
void kex_crashlog_text(const char *s);
HRESULT KEXAPI kex_SHOpenFolderAndSelectItems(LPCITEMIDLIST folder, UINT n, LPCITEMIDLIST *items, DWORD flags)
{
    SHGPFIDL gp = (SHGPFIDL)kex_sysproc("SHELL32.DLL", "SHGetPathFromIDListA");
    char path[MAX_PATH], cmd[MAX_PATH + 40], l[MAX_PATH + 80]; UINT r;
    if (!gp) return HR_NOTIMPL;
    path[0] = 0;
    if (n && items && items[0] && gp(items[0], path) && path[0] && GetFileAttributesA(path) != 0xFFFFFFFF) {
        lstrcpyA(cmd, "explorer.exe /select,\""); lstrcatA(cmd, path); lstrcatA(cmd, "\"");
    } else {
        path[0] = 0;
        if (!folder || !gp(folder, path) || !path[0]) return HR_INVALIDARG;
        lstrcpyA(cmd, "explorer.exe \""); lstrcatA(cmd, path); lstrcatA(cmd, "\"");
    }
    r = WinExec(cmd, SW_SHOWNORMAL);
    lstrcpyA(l, r > 31 ? "--- show in folder: " : "--- show in folder FAILED: "); lstrcatA(l, cmd);
    kex_crashlog_text(l);
    return r > 31 ? S_OK : HR_FAIL;
}

/* build 79: CertControlStore - Windows 98's CRYPT32 answers ERROR_CALL_NOT_IMPLEMENTED (0x78) for
 * CERT_STORE_CTRL_AUTO_RESYNC (4) / CERT_STORE_CTRL_CANCEL_NOTIFY (5). Chromium (trust_store_win.cc:430) logs an
 * ERROR for each store it opens - 776 lines in 20 minutes, two per certificate check. Neither has anything to do
 * on Windows 98 (stores are read fresh when opened), so those two succeed; everything else is Windows' answer. */
typedef BOOL (WINAPI *CCS)(void *, DWORD, DWORD, const void *);
BOOL KEXAPI kex_CertControlStore(void *store, DWORD flags, DWORD ctrl, const void *para)
{
    CCS real = (CCS)kex_sysproc("CRYPT32.DLL", "CertControlStore");
    {   /* build 121: Discord's scripts failed with ERR_CERT_DATABASE_CHANGED (246 requests at two moments) - which
         * certificate-store controls does Chrome use, and what does Windows 98 answer? */
        static LONG k; void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
        if (InterlockedIncrement(&k) <= 12) {
            BOOL r = real ? real(store, flags, ctrl, para) : FALSE; DWORD le = GetLastError();
            kex_crashnote("CertControlStore (control, flags, Windows 98 ok, error)", ctrl, flags, (DWORD)r, r ? 0 : le);
            if (r) return TRUE;
            if (ctrl == 4 || ctrl == 5) { SetLastError(0); return TRUE; }
            SetLastError(real ? le : ERROR_CALL_NOT_IMPLEMENTED); return FALSE;
        }
    }
    if (real && real(store, flags, ctrl, para)) return TRUE;
    if (ctrl == 4 || ctrl == 5) { SetLastError(0); return TRUE; }
    if (!real) SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

/* =============================================== NETAPI32 ============================================= */
DWORD KEXAPI kex_NetGetJoinInformation(LPCWSTR server, LPWSTR *name, int *status)
{
    if (name) *name = NULL;
    if (status) *status = 0;                                      /* NetSetupUnknownStatus */
    return ERROR_NOT_SUPPORTED;
}
/* buffers we hand out (NetServerGetInfo, build 145) carry a tag in front; anything else is not ours */
#define KNET_TAG 0x4B584E42UL   /* 'KXNB' */
static LPBYTE knet_alloc(DWORD n)
{
    DWORD *b = (DWORD *)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, n + 8);
    if (!b) return NULL;
    b[0] = KNET_TAG; b[1] = n; return (LPBYTE)(b + 2);
}
DWORD KEXAPI kex_NetApiBufferFree(PVOID p)
{
    DWORD *b = (DWORD *)p - 2;
    if (p && !IsBadReadPtr(b, 8) && b[0] == KNET_TAG) { b[0] = 0; LocalFree(b); }
    return 0;
}
DWORD KEXAPI kex_DsRoleGetPrimaryDomainInformation(LPCWSTR server, int level, PBYTE *buf) { if (buf) *buf = NULL; return ERROR_NOT_SUPPORTED; }
VOID KEXAPI kex_DsRoleFreeMemory(PVOID p) { }
HRESULT KEXAPI kex_NetGetAadJoinInformation(LPCWSTR tenant, PVOID *info) { if (info) *info = NULL; return S_OK; }   /* not joined */
VOID KEXAPI kex_NetFreeAadJoinInformation(PVOID info) { }
DWORD KEXAPI kex_NetUserGetInfo(LPCWSTR server, LPCWSTR user, DWORD level, LPBYTE *buf) { if (buf) *buf = NULL; return ERROR_NOT_SUPPORTED; }
DWORD KEXAPI kex_NetWkstaGetInfo(LPWSTR server, DWORD level, LPBYTE *buf) { if (buf) *buf = NULL; return ERROR_NOT_SUPPORTED; }
/* build 183: no shared folders to list (Qt5Core imports it for UNC paths; Windows 98's NETAPI32 lacks it) */
DWORD KEXAPI kex_NetShareEnum(LPWSTR server, DWORD level, LPBYTE *buf, DWORD pref, LPDWORD read, LPDWORD total, LPDWORD resume)
{ (void)server; (void)level; (void)pref; (void)resume; if (buf) *buf = NULL; if (read) *read = 0; if (total) *total = 0; return ERROR_NOT_SUPPORTED; }
/* build 189: OneNote 2007's ONMAIN.DLL imports NetShareDel statically (ONENOTE.EXE: CreateProcess error 31); no shares here */
DWORD KEXAPI kex_NetShareDel(LPWSTR server, LPWSTR share, DWORD reserved) { (void)server; (void)share; (void)reserved; return ERROR_NOT_SUPPORTED; }
/* build 189: functions Outlook 2007's OLMAPI32.DLL delay-loads (a missing one ends the program with c06d007f when first
 * used). Windows 98 has none of these services; each answers as NT does when the feature is absent. */
/* GetBestInterfaceEx: net_ext.c (build 217) */
int KEXAPI kex_WSANSPIoctl(HANDLE lookup, DWORD code, PVOID in, DWORD nin, PVOID out, DWORD nout, LPDWORD ret, PVOID compl)
{ (void)lookup; (void)code; (void)in; (void)nin; (void)out; (void)nout; (void)compl; if (ret) *ret = 0; SetLastError(10045 /* WSAEOPNOTSUPP */); return -1; }
DWORD KEXAPI kex_RasGetEntryPropertiesW(LPCWSTR book, LPCWSTR entry, PVOID ras, LPDWORD size, LPBYTE dev, LPDWORD devsize)
{ (void)book; (void)entry; (void)ras; (void)size; (void)dev; (void)devsize; return 623; /* ERROR_CANNOT_FIND_PHONEBOOK_ENTRY */ }
DWORD KEXAPI kex_DsGetSiteNameW(LPCWSTR computer, LPWSTR *site) { (void)computer; if (site) *site = NULL; return 1919; /* ERROR_NO_SITENAME */ }
/* build 145: the account functions ASP.NET's webengine4.dll delay-loads (aspnet_regiis: NetUserModalsGet c06d007f in its
 * worker thread left the tool waiting forever). Windows 98 has no NT account database: not supported, no buffer. */
DWORD KEXAPI kex_NetUserModalsGet(LPCWSTR server, DWORD level, LPBYTE *buf) { if (buf) *buf = NULL; return ERROR_NOT_SUPPORTED; }
DWORD KEXAPI kex_NetUserAdd(LPCWSTR server, DWORD level, LPBYTE buf, LPDWORD err) { if (err) *err = 0; return ERROR_NOT_SUPPORTED; }
DWORD KEXAPI kex_NetUserDel(LPCWSTR server, LPCWSTR user) { return ERROR_NOT_SUPPORTED; }
DWORD KEXAPI kex_NetUserSetInfo(LPCWSTR server, LPCWSTR user, DWORD level, LPBYTE buf, LPDWORD err) { if (err) *err = 0; return ERROR_NOT_SUPPORTED; }
DWORD KEXAPI kex_NetUserChangePassword(LPCWSTR domain, LPCWSTR user, LPCWSTR oldp, LPCWSTR newp) { return ERROR_NOT_SUPPORTED; }
DWORD KEXAPI kex_NetLocalGroupAddMembers(LPCWSTR server, LPCWSTR group, DWORD level, LPBYTE buf, DWORD n) { return ERROR_NOT_SUPPORTED; }
DWORD KEXAPI kex_NetLocalGroupDelMembers(LPCWSTR server, LPCWSTR group, DWORD level, LPBYTE buf, DWORD n) { return ERROR_NOT_SUPPORTED; }
DWORD KEXAPI kex_DsEnumerateDomainTrustsW(LPWSTR server, ULONG flags, PVOID *domains, PULONG count)
{ if (domains) *domains = NULL; if (count) *count = 0; return ERROR_NOT_SUPPORTED; }
/* build 145: ASP.NET's webengine4.dll (aspnet_regiis, run by the .NET 4.8 setup) delay-loads NetServerGetInfo; Windows 98's
 * NETAPI32 has no such export (c06d007f, proven by the crash log's delay-load line). This computer, level 100/101:
 * SERVER_INFO_101 { platform_id, name, version_major, version_minor, type, comment } - a workstation, NT platform id
 * (the Unicode API family), no domain controller. Remote servers are not reachable this way: ERROR_NOT_SUPPORTED. */
DWORD KEXAPI kex_NetServerGetInfo(LPWSTR server, DWORD level, LPBYTE *buf)
{
    char an[MAX_COMPUTERNAME_LENGTH + 1]; DWORD an_len = sizeof(an), *o; WCHAR *w; int nl;
    if (!buf) return ERROR_INVALID_PARAMETER;
    *buf = NULL;
    if (server && *server) {
        const WCHAR *s = server; while (*s == L'\\') s++;
        if (!GetComputerNameA(an, &an_len) || !*s) return ERROR_NOT_SUPPORTED;
        {   WCHAR wn[MAX_COMPUTERNAME_LENGTH + 1];
            MultiByteToWideChar(CP_ACP, 0, an, -1, wn, MAX_COMPUTERNAME_LENGTH + 1);
            if (kex_wcmp(s, wn, 1)) return ERROR_NOT_SUPPORTED; }
        an_len = sizeof(an);
    }
    if (level != 100 && level != 101) return ERROR_INVALID_LEVEL;
    if (!GetComputerNameA(an, &an_len)) lstrcpyA(an, "WIN98");
    nl = lstrlenA(an) + 1;
    if (!(o = (DWORD *)knet_alloc(24 + nl * 2 + 2))) return ERROR_NOT_ENOUGH_MEMORY;
    w = (WCHAR *)((LPBYTE)o + 24);
    MultiByteToWideChar(CP_ACP, 0, an, -1, w, nl);
    o[0] = 500;                                   /* PLATFORM_ID_NT */
    o[1] = (DWORD)(ULONG_PTR)w;
    if (level == 101) {
        o[2] = 4; o[3] = 10;                      /* version 4.10 */
        o[4] = 0x00000001 | 0x00001000;           /* SV_TYPE_WORKSTATION | SV_TYPE_NT */
        o[5] = (DWORD)(ULONG_PTR)(w + nl);        /* empty comment */
    }
    *buf = (LPBYTE)o;
    return 0;
}

/* =============================================== SECUR32 ============================================== */
#define K_SEC_NOPKG  ((LONG)0x80090305L)   /* SEC_E_SECPKG_NOT_FOUND */
#define K_SEC_BADH   ((LONG)0x80090301L)   /* SEC_E_INVALID_HANDLE */
/* SSPI (AcquireCredentialsHandle, InitSecurityInterface, ...): sspi_ext.c (build 184) */
/* build 190: GetUserNameEx as on a Windows XP computer outside a domain: only NameSamCompatible (2) answers,
 * "COMPUTER\user" (computer name + the Windows 98 logon name); every other format fails with ERROR_NONE_MAPPED, as
 * there. Office 2007's Setup Controller ("Enter a Product Key") stopped with "Failed to get current username. 1332"
 * (return code 30015) when every format failed. No logon name (nobody logged on): ERROR_NONE_MAPPED as before. */
static int sam_name(char *out, int cap)
{
    char c[MAX_COMPUTERNAME_LENGTH + 2], u[260]; DWORD nc = sizeof(c), nu = sizeof(u);
    if (!GetComputerNameA(c, &nc) || !GetUserNameA(u, &nu) || !u[0]) return 0;
    if (lstrlenA(c) + lstrlenA(u) + 2 > cap) return -1;
    lstrcpyA(out, c); lstrcatA(out, "\\"); lstrcatA(out, u);
    return lstrlenA(out);
}
BOOLEAN KEXAPI kex_GetUserNameExA(int fmt, LPSTR name, PULONG size)
{
    char b[600]; int n;
    if (!size) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (fmt != 2 /* NameSamCompatible */ || (n = sam_name(b, sizeof(b))) <= 0) { SetLastError(1332 /*ERROR_NONE_MAPPED*/); return FALSE; }
    if (!name || *size < (ULONG)n + 1) { *size = n + 1; SetLastError(ERROR_MORE_DATA); return FALSE; }
    lstrcpyA(name, b); *size = n;
    return TRUE;
}
BOOLEAN KEXAPI kex_GetUserNameExW(int fmt, LPWSTR name, PULONG size)
{
    char b[600]; int n, w;
    if (!size) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (fmt != 2 || (n = sam_name(b, sizeof(b))) <= 0) { SetLastError(1332); return FALSE; }
    w = MultiByteToWideChar(CP_ACP, 0, b, -1, NULL, 0);
    if (!name || *size < (ULONG)w) { *size = w; SetLastError(ERROR_MORE_DATA); return FALSE; }
    MultiByteToWideChar(CP_ACP, 0, b, -1, name, w); *size = w - 1;
    return TRUE;
}
NTSTATUS KEXAPI kex_LsaConnectUntrusted(PHANDLE h) { if (h) *h = NULL; return STATUS_NOT_IMPLEMENTED; }
NTSTATUS KEXAPI kex_LsaDeregisterLogonProcess(HANDLE h) { return STATUS_SUCCESS; }
NTSTATUS KEXAPI kex_LsaFreeReturnBuffer(PVOID p) { if (p) LocalFree(p); return STATUS_SUCCESS; }   /* build 138: LsaGetLogonSessionData blocks */
NTSTATUS KEXAPI kex_LsaLogonUser(HANDLE h, PVOID origin, int type, ULONG pkg, PVOID auth, ULONG authlen, PVOID groups,
                                 PVOID src, PVOID *prof, PULONG proflen, PVOID luid, PHANDLE tok, PVOID quotas, NTSTATUS *sub)
{ return STATUS_NOT_IMPLEMENTED; }

/* =========================================== USERENV / SETUPAPI / CFGMGR32 / WINTRUST ================== */
HANDLE KEXAPI kex_EnterCriticalPolicySection(BOOL machine) { SetLastError(ERROR_NOT_SUPPORTED); return NULL; }
BOOL KEXAPI kex_LeaveCriticalPolicySection(HANDLE h) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
BOOL KEXAPI kex_SetupDiGetDevicePropertyW(PVOID set, PVOID data, const void *key, PULONG type, PBYTE buf, DWORD size, PDWORD req, DWORD flags)
{ SetLastError(ERROR_NOT_FOUND); return FALSE; }
/* SETUPAPI on NT exports the CM_* functions (Mozilla's xul.dll imports CM_Get_Device_IDW from there);
 * Win98 has them in CFGMGR32 as ANSI: forward to CM_Get_Device_IDA and widen. */
typedef DWORD (WINAPI *CMGETIDA)(DWORD, PSTR, ULONG, ULONG);
DWORD KEXAPI kex_CM_Get_Device_IDW(DWORD dev, PWSTR buf, ULONG len, ULONG flags)
{
    char a[512]; DWORD cr;
    CMGETIDA f = (CMGETIDA)kex_sysproc("CFGMGR32.DLL", "CM_Get_Device_IDA");
    if (!buf || !len) return 0x03;                                   /* CR_INVALID_POINTER */
    if (!f) return 0x13;                                             /* CR_FAILURE */
    if ((cr = f(dev, a, sizeof(a), flags)) != 0) return cr;
    if (!MultiByteToWideChar(CP_ACP, 0, a, -1, buf, (int)len)) return 0x1A;   /* CR_BUFFER_SMALL */
    return 0;
}
/* For an empty command line KernelEx's CommandLineToArgvW gives the program's path (cut after 6 characters) as one argument but the count 2:
 * the second "pointer" is the text of the path. Steam makes this call when it starts a game and crashed reading 003a0043 = "C:" (probes/argvw.c). */
LPWSTR *KEXAPI kex_CommandLineToArgvW(LPCWSTR cmd, int *n)
{
    typedef LPWSTR *(WINAPI *T)(LPCWSTR, int *); static T prev; char a[MAX_PATH]; LPWSTR *v; DWORD l; int w;
    if (!cmd || !n) { SetLastError(ERROR_INVALID_PARAMETER); return NULL; }
    if (*cmd) {
        if (!prev) prev = (T)(void *)kex_prev_impl("SHELL32.DLL", "CommandLineToArgvW");
        if (!prev) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return NULL; }
        return prev(cmd, n);
    }
    l = GetModuleFileNameA(NULL, a, MAX_PATH);
    if (!l || l >= MAX_PATH || !(w = MultiByteToWideChar(CP_ACP, 0, a, -1, NULL, 0)) || !(v = (LPWSTR *)LocalAlloc(LMEM_FIXED, 2 * sizeof(*v) + w * sizeof(WCHAR)))) return NULL;
    v[0] = (LPWSTR)(v + 2); v[1] = NULL; MultiByteToWideChar(CP_ACP, 0, a, -1, v[0], w); *n = 1;
    return v;
}
/* Windows 98 has it in CFGMGR32 only, NT in SETUPAPI too (Steam's SteamUI.dll) */
DWORD KEXAPI kex_CM_Get_DevNode_Status(PULONG st, PULONG prob, DWORD dev, ULONG flags)
{
    typedef DWORD (WINAPI *T)(PULONG, PULONG, DWORD, ULONG); static T f;
    if (!f) f = (T)(void *)kex_sysproc("CFGMGR32.DLL", "CM_Get_DevNode_Status");
    return f ? f(st, prob, dev, flags) : 0x34;           /* CR_CALL_NOT_IMPLEMENTED */
}
/* the same for SDL2.dll in Half-Life (game controllers): "linked to missing export SETUPAPI.DLL:CM_Get_Device_IDA" */
DWORD KEXAPI kex_CM_Get_Device_IDA(DWORD dev, PSTR buf, ULONG len, ULONG flags)
{
    typedef DWORD (WINAPI *T)(DWORD, PSTR, ULONG, ULONG); static T f;
    if (!f) f = (T)(void *)kex_sysproc("CFGMGR32.DLL", "CM_Get_Device_IDA");
    return f ? f(dev, buf, len, flags) : 0x34;
}
DWORD KEXAPI kex_CM_Get_Parent(DWORD *parent, DWORD dev, ULONG flags)
{
    typedef DWORD (WINAPI *T)(DWORD *, DWORD, ULONG); static T f;
    if (!f) f = (T)(void *)kex_sysproc("CFGMGR32.DLL", "CM_Get_Parent");
    return f ? f(parent, dev, flags) : 0x34;
}
DWORD KEXAPI kex_CM_Locate_DevNodeA(DWORD *dev, PSTR id, ULONG flags)
{
    typedef DWORD (WINAPI *T)(DWORD *, PSTR, ULONG); static T f;
    if (!f) f = (T)(void *)kex_sysproc("CFGMGR32.DLL", "CM_Locate_DevNodeA");
    return f ? f(dev, id, flags) : 0x34;
}
DWORD KEXAPI kex_CM_Get_DevNode_PropertyW(DWORD dev, const void *key, PULONG type, PBYTE buf, PULONG size, ULONG flags) { return 0x25; /* CR_NO_SUCH_VALUE */ }
/* the other CryptCAT* functions call Windows 98's MSCAT32 (wintrust_ext.c, build 152); the ...2 forms have no 98 equivalent */
BOOL KEXAPI kex_CryptCATAdminAcquireContext2(HANDLE *h, const GUID *sub, PCWSTR alg, const void *pol, DWORD flags) { if (h) *h = NULL; SetLastError(ERROR_NOT_SUPPORTED); return FALSE; }
BOOL KEXAPI kex_CryptCATAdminCalcHashFromFileHandle2(HANDLE a, HANDLE f, DWORD *n, BYTE *hash, DWORD flags) { SetLastError(ERROR_NOT_SUPPORTED); return FALSE; }

/* ================================================ WinRT ===============================================
 * HSTRING: our header {flags, length, refcount, buffer, reserved} fits the caller-provided
 * HSTRING_HEADER (5 pointers) used by fast-pass references. */
typedef struct { DWORD flags; UINT32 len; LONG ref; const WCHAR *buf; DWORD pad; } KHSTR;
#define HS_REF 1
static const WCHAR g_empty[1] = { 0 };

HRESULT KEXAPI kex_WindowsCreateString(const WCHAR *src, UINT32 len, KHSTR **out)
{
    KHSTR *h; WCHAR *b;
    if (!out) return HR_INVALIDARG;
    *out = NULL;
    if (!len) return S_OK;                                         /* NULL HSTRING == empty string */
    if (!src) return HR_INVALIDARG;
    if (len > 0x7FFFFFF0 / 2 || !(h = HeapAlloc(GetProcessHeap(), 0, sizeof(*h) + (len + 1) * sizeof(WCHAR)))) return HR_OUTOFMEMORY;
    b = (WCHAR *)(h + 1);
    memcpy(b, src, len * sizeof(WCHAR)); b[len] = 0;
    h->flags = 0; h->len = len; h->ref = 1; h->buf = b; h->pad = 0;
    *out = h; return S_OK;
}
HRESULT KEXAPI kex_WindowsCreateStringReference(const WCHAR *src, UINT32 len, KHSTR *hdr, KHSTR **out)
{
    if (!out || !hdr) return HR_INVALIDARG;
    *out = NULL;
    if (!len) return S_OK;
    if (!src || src[len] != 0) return HR_INVALIDARG;               /* must be NUL terminated at len */
    hdr->flags = HS_REF; hdr->len = len; hdr->ref = 0; hdr->buf = src; hdr->pad = 0;
    *out = hdr; return S_OK;
}
HRESULT KEXAPI kex_WindowsDeleteString(KHSTR *h)
{
    if (h && !(h->flags & HS_REF) && InterlockedDecrement(&h->ref) == 0) HeapFree(GetProcessHeap(), 0, h);
    return S_OK;
}
HRESULT KEXAPI kex_WindowsDuplicateString(KHSTR *h, KHSTR **out)
{
    if (!out) return HR_INVALIDARG;
    if (!h) { *out = NULL; return S_OK; }
    if (h->flags & HS_REF) return kex_WindowsCreateString(h->buf, h->len, out);
    InterlockedIncrement(&h->ref); *out = h; return S_OK;
}
PCWSTR KEXAPI kex_WindowsGetStringRawBuffer(KHSTR *h, UINT32 *len)
{
    if (len) *len = h ? h->len : 0;
    return h ? h->buf : g_empty;
}
UINT32 KEXAPI kex_WindowsGetStringLen(KHSTR *h) { return h ? h->len : 0; }
BOOL KEXAPI kex_WindowsIsStringEmpty(KHSTR *h) { return !h || !h->len; }
HRESULT KEXAPI kex_WindowsCompareStringOrdinal(KHSTR *a, KHSTR *b, INT32 *res)
{
    UINT32 la = a ? a->len : 0, lb = b ? b->len : 0, i, n = la < lb ? la : lb;
    if (!res) return HR_INVALIDARG;
    for (i = 0; i < n; i++) if (a->buf[i] != b->buf[i]) { *res = a->buf[i] < b->buf[i] ? -1 : 1; return S_OK; }
    *res = la == lb ? 0 : la < lb ? -1 : 1; return S_OK;
}

typedef HRESULT (WINAPI *COINITEX)(LPVOID, DWORD);
typedef HRESULT (WINAPI *K_COINITFN)(LPVOID);
typedef void (WINAPI *COUNINIT)(void);
HRESULT KEXAPI kex_RoInitialize(int type)
{
    COINITEX ex = (COINITEX)kex_sysproc("OLE32.DLL", "CoInitializeEx");
    K_COINITFN in = (K_COINITFN)kex_sysproc("OLE32.DLL", "CoInitialize");
    if (ex) return ex(NULL, type == 1 ? 0 /*COINIT_MULTITHREADED*/ : 2 /*APARTMENTTHREADED*/);
    return in ? in(NULL) : HR_NOTIMPL;
}
VOID KEXAPI kex_RoUninitialize(void)
{
    COUNINIT f = (COUNINIT)kex_sysproc("OLE32.DLL", "CoUninitialize");
    if (f) f();
}
BOOL kex_winrt_pkg(PCWSTR cls, const GUID *iid, void **out, int activate, HRESULT *hr);     /* winrtpkg_ext.c (build 216) */
HRESULT KEXAPI kex_RoActivateInstance(KHSTR *cls, void **out)
{
    HRESULT hr;
    if (out) *out = NULL;
    return out && cls && kex_winrt_pkg(cls->buf, NULL, out, 1, &hr) ? hr : REGDB_CLASSNOTREG;
}
HRESULT KEXAPI kex_RoGetActivationFactory(KHSTR *cls, REFIID iid, void **out)
{
    HRESULT hr;
    if (out) *out = NULL;
    return out && cls && kex_winrt_pkg(cls->buf, (const GUID *)iid, out, 0, &hr) ? hr : REGDB_CLASSNOTREG;
}
HRESULT KEXAPI kex_RoOriginateLanguageException(HRESULT e, KHSTR *msg, void *unk) { return FALSE; }
BOOL KEXAPI kex_RoOriginateErrorW(HRESULT e, UINT len, PCWSTR msg) { return FALSE; }

/* ============================================ shcore scaling ========================================== */
typedef HDC (WINAPI *GETDC)(HWND);
typedef int (WINAPI *RELDC)(HWND, HDC);
typedef int (WINAPI *GDC)(HDC, int);
/* build 81: the browser main thread died executing the stack (c000001d at 0160e2e4, EBP = KEXNT+19603 = the
 * return address into kex_GetDpiForMonitor): screen_dpi's stack came back one DWORD off from one of the GetDC /
 * GetDeviceCaps / ReleaseDC calls (Chromium's screen_win.cc calls GetDpiForMonitor for every window/monitor
 * update - thousands of times; it failed once after 5 minutes). Windows 98 cannot change the DPI without a
 * restart, so it is read once and kept: those calls happen once per process. */
static volatile LONG g_dpi;
static UINT screen_dpi_read(void);
static UINT screen_dpi(void)
{
    LONG d = g_dpi;
    if (d > 0) return (UINT)d;
    d = (LONG)screen_dpi_read();
    InterlockedExchange(&g_dpi, d);
    return (UINT)d;
}
static UINT screen_dpi_read(void)
{
    GETDC gdc = (GETDC)kex_sysproc("USER32.DLL", "GetDC");
    RELDC rdc = (RELDC)kex_sysproc("USER32.DLL", "ReleaseDC");
    GDC caps = (GDC)kex_sysproc("GDI32.DLL", "GetDeviceCaps");
    UINT dpi = 96; HDC dc;
    if (gdc && rdc && caps && (dc = gdc(NULL))) { int v = caps(dc, 88 /*LOGPIXELSX*/); if (v > 0) dpi = (UINT)v; rdc(NULL, dc); }
    return dpi;
}
HRESULT KEXAPI kex_GetDpiForMonitor(HANDLE mon, int type, UINT *x, UINT *y)
{
    UINT d;
    if (!x || !y || type < 0 || type > 2) return HR_INVALIDARG;
    d = screen_dpi(); *x = *y = d; return S_OK;
}
HRESULT KEXAPI kex_GetScaleFactorForMonitor(HANDLE mon, int *scale)
{
    UINT d, pct;
    if (!scale) return HR_INVALIDARG;
    d = screen_dpi(); pct = d * 100 / 96;
    *scale = pct >= 450 ? 500 : pct >= 375 ? 400 : pct >= 330 ? 350 : pct >= 290 ? 300 : pct >= 230 ? 250 :
             pct >= 190 ? 200 : pct >= 170 ? 180 : pct >= 155 ? 160 : pct >= 145 ? 150 : pct >= 130 ? 140 :
             pct >= 122 ? 125 : pct >= 110 ? 120 : 100;
    return S_OK;
}
HRESULT KEXAPI kex_SetProcessDpiAwareness(int v) { return (v < 0 || v > 2) ? HR_INVALIDARG : S_OK; }
HRESULT KEXAPI kex_GetProcessDpiAwareness(HANDLE p, int *v) { if (!v) return HR_INVALIDARG; *v = 0; return S_OK; }

/* ================================================ power =============================================== */
NTSTATUS KEXAPI kex_CallNtPowerInformation(int level, PVOID in, ULONG inlen, PVOID out, ULONG outlen) { return STATUS_NOT_IMPLEMENTED; }
DWORD KEXAPI kex_PowerDeterminePlatformRoleEx(ULONG ver) { return 1; /* PlatformRoleDesktop */ }
DWORD KEXAPI kex_PowerDeterminePlatformRole(void) { return 1; }
DWORD KEXAPI kex_PowerGetActiveScheme(HKEY root, GUID **scheme) { if (scheme) *scheme = NULL; return ERROR_NOT_SUPPORTED; }
DWORD KEXAPI kex_PowerReadACValue(HKEY root, const GUID *s, const GUID *sub, const GUID *set, PULONG type, LPBYTE buf, LPDWORD size) { return ERROR_NOT_SUPPORTED; }
DWORD KEXAPI kex_PowerReadDCValue(HKEY root, const GUID *s, const GUID *sub, const GUID *set, PULONG type, LPBYTE buf, LPDWORD size) { return ERROR_NOT_SUPPORTED; }
DWORD KEXAPI kex_PowerReadACValueIndex(HKEY root, const GUID *s, const GUID *sub, const GUID *set, LPDWORD idx) { return ERROR_NOT_SUPPORTED; }
DWORD KEXAPI kex_PowerReadDCValueIndex(HKEY root, const GUID *s, const GUID *sub, const GUID *set, LPDWORD idx) { return ERROR_NOT_SUPPORTED; }
DWORD KEXAPI kex_PowerRegisterSuspendResumeNotification(DWORD flags, HANDLE recipient, PVOID *reg) { if (reg) *reg = NULL; return ERROR_NOT_SUPPORTED; }
DWORD KEXAPI kex_PowerUnregisterSuspendResumeNotification(PVOID reg) { return ERROR_SUCCESS; }

/* QueryInterruptTime (api-ms-win-core-realtime-l1-1-1): 100 ns units since boot. */
BOOL KEXAPI kex_QueryUnbiasedInterruptTime(PULONGLONG t);
VOID KEXAPI kex_QueryInterruptTime(PULONGLONG t) { if (t) kex_QueryUnbiasedInterruptTime(t); }

/* ======================================== DHCPCSVC / CRYPTUI ========================================= */
DWORD KEXAPI kex_DhcpCApiInitialize(LPDWORD version) { if (version) *version = 2; return ERROR_NOT_SUPPORTED; }
VOID KEXAPI kex_DhcpCApiCleanup(void) { }
DWORD KEXAPI kex_DhcpRequestParams(DWORD flags, LPVOID res, LPWSTR adapter, LPVOID cid, LPVOID send, LPVOID recd,
                                   LPBYTE buf, LPDWORD size, LPWSTR tag, DWORD a, DWORD b)
{ return ERROR_NOT_SUPPORTED; }
BOOL KEXAPI kex_CryptUIDlgCertMgr(const void *info) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
BOOL KEXAPI kex_CryptUIDlgViewCertificateW(const void *info, BOOL *changed) { if (changed) *changed = FALSE; SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
BOOL KEXAPI kex_RoOriginateError(HRESULT e, void *msg) { return FALSE; }   /* no error reporting service */


/* ---------------------------------------------------------------- build 141: HICON user marshalers (OLE32)
 * windowscodecs.dll (WIC 1.0) imports HICON_UserSize/Marshal/Unmarshal/Free; Windows 98's OLE32 has none (KEXIMP).
 * The in-process wire form: a 4-byte context tag (WDT_INPROC_CALL) and the handle, 4-byte aligned. On Windows 98 an icon
 * handle is valid in every process, so that form serves the other contexts as well. */
#define K_WDT_INPROC 0x48746457UL
ULONG KEXAPI kex_HICON_UserSize(ULONG *flags, ULONG start, HICON *h) { (void)flags; (void)h; return ((start + 3) & ~3UL) + 8; }
UCHAR *KEXAPI kex_HICON_UserMarshal(ULONG *flags, UCHAR *buf, HICON *h)
{
    (void)flags; buf = (UCHAR *)(((ULONG_PTR)buf + 3) & ~(ULONG_PTR)3);
    ((ULONG *)buf)[0] = K_WDT_INPROC; ((ULONG *)buf)[1] = (ULONG)(ULONG_PTR)(h ? *h : NULL);
    return buf + 8;
}
UCHAR *KEXAPI kex_HICON_UserUnmarshal(ULONG *flags, UCHAR *buf, HICON *h)
{
    (void)flags; buf = (UCHAR *)(((ULONG_PTR)buf + 3) & ~(ULONG_PTR)3);
    if (h) *h = (HICON)(ULONG_PTR)((ULONG *)buf)[1];
    return buf + 8;
}
VOID KEXAPI kex_HICON_UserFree(ULONG *flags, HICON *h) { (void)flags; (void)h; }

/* build 207: DNSAPI.DnsFree (Windows XP) for a Windows 2000 DNSAPI.DLL. The Active Directory Client Extensions for
 * Windows 9x install Windows 2000's DNS client (DNSAPI.DLL 5.00.2181.1) into SYSTEM; it has DnsQuery_A and
 * DnsRecordListFree but no DnsFree. Mozilla's DNS service (UXP: Basilisk, Mypal, Pale Moon) loads Dnsapi.dll and needs
 * both DnsQuery_A and DnsFree; without DnsFree its start-up failed and the browser stopped at once with
 * "MOZ_CRASH(ssManager->Init() failed)" (a real Windows 98 SE PC, 2026-12-18; reproduced in the VM with that DLL). KEXSETUP keeps
 * an existing DNSAPI.DLL, so KernelEx-NG's own stub (stubs.txt) is not installed there. On Windows XP DnsFree and
 * DnsRecordListFree are the same function; this passes the call to the loaded DLL's DnsRecordListFree. */
VOID KEXAPI kex_DnsFree(PVOID data, int type)
{
    typedef VOID (WINAPI *T_DRLF)(PVOID, int);
    HMODULE h; T_DRLF f;
    if (!data) return;
    h = GetModuleHandleA("DNSAPI.DLL");
    f = h ? (T_DRLF)(void *)GetProcAddress(h, "DnsRecordListFree") : NULL;
    if (f) f(data, type);
    else LocalFree(data);
}

/* build 216: Windows 98's lstrcmpW, lstrcmpiW and lstrcpynW are stubs (KERNEL32.DLL 4.10.2222: "xor eax,eax", then the
 * not-implemented exit), so kexnt compares and copies by itself (measured: RoActivateInstance gave every class the PackageManager object, Edge called it and crashed). Code
 * unit order; nocase folds ASCII and Latin-1 letters. */
int kex_wcmp(const WCHAR *a, const WCHAR *b, int nocase)
{
    for (;; a++, b++) {
        unsigned x = *a, y = *b;
        if (nocase) {
            if ((x >= 'a' && x <= 'z') || (x >= 0xE0 && x <= 0xFE && x != 0xF7)) x -= 32;
            if ((y >= 'a' && y <= 'z') || (y >= 0xE0 && y <= 0xFE && y != 0xF7)) y -= 32;
        }
        if (x != y) return x < y ? -1 : 1;
        if (!x) return 0;
    }
}
WCHAR *kex_wcpyn(WCHAR *d, const WCHAR *s, int n)          /* lstrcpynW */
{
    int i = 0;
    if (n <= 0) return d;
    for (; i < n - 1 && s[i]; i++) d[i] = s[i];
    d[i] = 0;
    return d;
}
