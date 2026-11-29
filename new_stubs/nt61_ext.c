/*
 * nt61_ext.c - small Windows Vista/7 functions the .NET Framework 4.8 runtime imports (build 144).
 *
 * Measured with probes/gpa.c over the imports of the 4.8 native DLLs (clr.dll, clrjit.dll, mscoreei.dll, WPF's
 * wpfgfx/wpftxt/PresentationNative, System.Data, the private VC++ runtime): missing on Windows 98 + KernelEx were
 *   AddAccessAllowedAceEx     the ACE is appended to the ACL (the layout Windows uses), with its inheritance flags
 *   IsTokenRestricted         FALSE: Windows 98 has no restricted tokens
 *   GetNLSVersionEx           the sorting version of the one sorting table Windows 98 has (fixed values, no custom GUID)
 *   InterlockedCompareExchange64  CMPXCHG8B (every Pentium has it; no SSE)
 *   WerSetFlags               S_OK: there is no Windows Error Reporting to configure
 * (QueryActCtxW: actctx_ext.c; GetAddrInfoW, FreeAddrInfoW, GetNameInfoW, WSAPoll: ws_ext.c.)
 */
#include "kexnt_common.h"

static DWORD sid_len_k(const BYTE *sid) { return 8 + 4 * (DWORD)sid[1]; }

BOOL KEXAPI kex_AddAccessAllowedAceEx(PACL acl, DWORD rev, DWORD aceflags, DWORD mask, PSID sid)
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
    p[0] = 0 /* ACCESS_ALLOWED_ACE_TYPE */; p[1] = (BYTE)aceflags; *(WORD *)(p + 2) = (WORD)as;
    *(DWORD *)(p + 4) = mask; memcpy(p + 8, sid, sl);
    *(WORD *)(a + 4) = (WORD)(cnt + 1);
    if (rev > a[0]) a[0] = (BYTE)rev;
    return TRUE;
}

BOOL KEXAPI kex_IsTokenRestricted(HANDLE token) { (void)token; SetLastError(ERROR_SUCCESS); return FALSE; }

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

LONGLONG KEXAPI kex_InterlockedCompareExchange64(volatile LONGLONG *dest, LONGLONG exch, LONGLONG comp)
{
    return __sync_val_compare_and_swap(dest, comp, exch);
}

HRESULT KEXAPI kex_WerSetFlags(DWORD flags) { (void)flags; return S_OK; }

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
