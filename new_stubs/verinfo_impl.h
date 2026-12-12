/* verinfo_impl.h - VerifyVersionInfo semantics shared by kexver.c (version profiles) and kexnt (build 182: the real
 * Windows 98 in Default mode). Static functions: include it in one source file per module. */
#ifndef KEX_VERINFO_IMPL_H
#define KEX_VERINFO_IMPL_H
#define STATUS_REVISION_MISMATCH_K ((NTSTATUS)0xC0000059L)

typedef struct {
    DWORD major, minor, build;
    WORD  sp_major, sp_minor;
    BYTE  product_type;              /* VER_NT_WORKSTATION 1 / VER_NT_SERVER 3 */
    WORD  suite;
    DWORD product_info;              /* GetProductInfo */
    const char *csd;
} kex_profile;

static int cmp_values(DWORD left, DWORD right, BYTE cond)
{
    switch (cond) {
    case VER_EQUAL:         return left == right;
    case VER_GREATER:       return left > right;
    case VER_GREATER_EQUAL: return left >= right;
    case VER_LESS:          return left < right;
    case VER_LESS_EQUAL:    return left <= right;
    }
    return -1;                                   /* invalid condition */
}

static BYTE field_cond(ULONGLONG mask, DWORD type_bit)
{
    int i = 0;
    while (!(type_bit & 1)) { type_bit >>= 1; i++; }
    return (BYTE)((mask >> (i * 3)) & 7);
}

/* RtlVerifyVersionInfo semantics (as documented and as implemented by Wine/ReactOS). Input fields are
 * the common prefix of OSVERSIONINFOEXA/W (dwMajor..dwPlatformId, then wSP*, wSuite, wProductType). */
static NTSTATUS verify_version(const kex_profile *p, DWORD major, DWORD minor, DWORD build, DWORD platform,
                               WORD spmaj, WORD spmin, WORD suite, BYTE ptype, DWORD type, ULONGLONG mask)
{
    BYTE c;
    if (!type || !mask) return STATUS_INVALID_PARAMETER;
    if (type & VER_PRODUCT_TYPE) {
        c = field_cond(mask, VER_PRODUCT_TYPE);
        if (cmp_values(p->product_type, ptype, c) <= 0) return STATUS_REVISION_MISMATCH_K;
    }
    if (type & VER_SUITENAME) {
        c = field_cond(mask, VER_SUITENAME);
        if (c == VER_AND) { if ((p->suite & suite) != suite) return STATUS_REVISION_MISMATCH_K; }
        else if (c == VER_OR) { if (!(p->suite & suite) && suite) return STATUS_REVISION_MISMATCH_K; }
        else return STATUS_INVALID_PARAMETER;
    }
    if (type & VER_PLATFORMID) {
        c = field_cond(mask, VER_PLATFORMID);
        if (cmp_values(p->product_type ? VER_PLATFORM_WIN32_NT : VER_PLATFORM_WIN32_WINDOWS, platform, c) <= 0)
            return STATUS_REVISION_MISMATCH_K;   /* product type 0 = the real Windows 98 (profile 16) */
    }
    if (type & VER_BUILDNUMBER) {
        c = field_cond(mask, VER_BUILDNUMBER);
        if (cmp_values(p->build, build, c) <= 0) return STATUS_REVISION_MISMATCH_K;
    }
    if (type & (VER_MAJORVERSION | VER_MINORVERSION | VER_SERVICEPACKMAJOR | VER_SERVICEPACKMINOR)) {
        /* hierarchical: major, then minor, then SP major, then SP minor; each with its own condition
         * (a field without one uses the previous field's), stop at the first field that differs */
        static const DWORD bits[4] = { VER_MAJORVERSION, VER_MINORVERSION, VER_SERVICEPACKMAJOR, VER_SERVICEPACKMINOR };
        DWORD sysv[4], reqv[4];
        BYTE last = 0;
        int i, r;
        sysv[0] = p->major; sysv[1] = p->minor; sysv[2] = p->sp_major; sysv[3] = p->sp_minor;
        reqv[0] = major; reqv[1] = minor; reqv[2] = spmaj; reqv[3] = spmin;
        for (i = 0; i < 4; i++) {
            if (!(type & bits[i])) continue;
            c = field_cond(mask, bits[i]);
            if (!c) c = last;
            last = c;
            r = cmp_values(sysv[i], reqv[i], c);
            if (r < 0) return STATUS_INVALID_PARAMETER;
            if (!r) return STATUS_REVISION_MISMATCH_K;
            if (sysv[i] != reqv[i] || c == VER_GREATER || c == VER_LESS) break;   /* decided at this level */
        }
    }
    return STATUS_SUCCESS;
}

static BOOL verify_version_ex(const kex_profile *p, const void *vi, BOOL wide, DWORD type, ULONGLONG mask)
{
    NTSTATUS s;
    if (!vi) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (wide) {
        const OSVERSIONINFOEXW *v = (const OSVERSIONINFOEXW *)vi;
        s = verify_version(p, v->dwMajorVersion, v->dwMinorVersion, v->dwBuildNumber, v->dwPlatformId,
                           v->wServicePackMajor, v->wServicePackMinor, v->wSuiteMask, v->wProductType, type, mask);
    } else {
        const OSVERSIONINFOEXA *v = (const OSVERSIONINFOEXA *)vi;
        s = verify_version(p, v->dwMajorVersion, v->dwMinorVersion, v->dwBuildNumber, v->dwPlatformId,
                           v->wServicePackMajor, v->wServicePackMinor, v->wSuiteMask, v->wProductType, type, mask);
    }
    if (s == STATUS_SUCCESS) return TRUE;
    SetLastError(s == STATUS_REVISION_MISMATCH_K ? ERROR_OLD_WIN_VERSION : ERROR_BAD_ARGUMENTS);
    return FALSE;
}

#endif
