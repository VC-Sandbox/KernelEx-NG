/* secsid_ext.c - the current user's identity for Windows 98 (2026-11-02).
 *
 * Windows 98 has no accounts or tokens. KernelEx 4.5.2 hands out a placeholder token (0xCAFE, sec_ext.c), its
 * GetTokenInformation answers a few classes with odd SIDs (TokenUser = S-1-5-4), and ConvertSidToStringSidA/W /
 * ConvertStringSidToSidA/W are stubs that always fail. Chrome 159 builds its per-user registry suffix from
 * the user SID string (base::win::GetUserSidString) and stops when that fails
 * (NOTREACHED, chrome/installer/util/shell_util.cc:179).
 *
 * One consistent identity, the same SID ntreg_ext.c maps \Registry\User\<sid> to HKEY_CURRENT_USER for:
 *   user          S-1-5-21-0-0-0-1000           primary group S-1-5-21-0-0-0-513
 *   groups        Everyone, Administrators (owner), Users, Interactive, Authenticated Users, logon S-1-5-5-0-1000
 *   no privileges, primary token, session 0, elevated (default type), high integrity, no AppContainer.
 * GetTokenInformation answers every token handle this way (there is only one user). SID <-> string follows
 * the documented SDDL form, including the two-letter well-known aliases. */
#include <windows.h>

#define KEXAPI WINAPI

/* ---------------------------------------------------------------- SIDs */
typedef struct { BYTE rev, n, auth[6]; DWORD sub[15]; } KSID;
static DWORD sid_len(const KSID *s) { return 8 + 4 * s->n; }
static void mk(KSID *s, DWORD auth, int n, DWORD a, DWORD b, DWORD c, DWORD d, DWORD e)
{
    s->rev = 1; s->n = (BYTE)n; memset(s->auth, 0, 6); s->auth[5] = (BYTE)auth;
    s->sub[0] = a; s->sub[1] = b; s->sub[2] = c; s->sub[3] = d; s->sub[4] = e;
}
static BOOL sid_ok(const void *p)
{
    const KSID *s = (const KSID *)p;
    return p && !IsBadReadPtr(p, 8) && s->rev == 1 && s->n <= 15 && !IsBadReadPtr(p, 8 + 4 * s->n);
}

/* ---------------------------------------------------------------- GetTokenInformation */
#define NGROUPS 6
static void group_sid(int i, KSID *s)
{
    switch (i) {
    case 0: mk(s, 1, 1, 0, 0, 0, 0, 0); break;                 /* Everyone */
    case 1: mk(s, 5, 2, 32, 544, 0, 0, 0); break;              /* BUILTIN\Administrators */
    case 2: mk(s, 5, 2, 32, 545, 0, 0, 0); break;              /* BUILTIN\Users */
    case 3: mk(s, 5, 1, 4, 0, 0, 0, 0); break;                 /* INTERACTIVE */
    case 4: mk(s, 5, 1, 11, 0, 0, 0, 0); break;                /* Authenticated Users */
    default: mk(s, 5, 3, 5, 0, 1000, 0, 0); break;             /* logon session */
    }
}
static const DWORD group_attr[NGROUPS] = { 7, 0xF, 7, 7, 7, 0xC0000007 };

static BOOL out_need(DWORD need, DWORD len, PDWORD ret, void *buf)
{
    if (ret) *ret = need;
    if (len < need || !buf) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (IsBadWritePtr(buf, need)) { SetLastError(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static BOOL put_dw(DWORD v, void *buf, DWORD len, PDWORD ret)
{ if (!out_need(4, len, ret, buf)) return FALSE; *(DWORD *)buf = v; return TRUE; }

/* one SID behind a header of hdr bytes whose first DWORD points to it (TOKEN_USER/OWNER/PRIMARY_GROUP/...) */
static BOOL put_sid_struct(const KSID *s, DWORD hdr, DWORD attr, void *buf, DWORD len, PDWORD ret)
{
    DWORD need = hdr + sid_len(s);
    if (!out_need(need, len, ret, buf)) return FALSE;
    memset(buf, 0, hdr);
    memcpy((BYTE *)buf + hdr, s, sid_len(s));
    ((DWORD *)buf)[0] = (DWORD)(ULONG_PTR)((BYTE *)buf + hdr);
    if (hdr >= 8) ((DWORD *)buf)[1] = attr;
    return TRUE;
}
/* TOKEN_GROUPS: count, then SID_AND_ATTRIBUTES[], then the SIDs */
static BOOL put_groups(int first, int count, void *buf, DWORD len, PDWORD ret)
{
    KSID s; DWORD need = 4 + 8 * count, off; int i;
    for (i = 0; i < count; i++) { group_sid(first + i, &s); need += sid_len(&s); }
    if (!out_need(need, len, ret, buf)) return FALSE;
    ((DWORD *)buf)[0] = count;
    off = 4 + 8 * count;
    for (i = 0; i < count; i++) {
        group_sid(first + i, &s);
        memcpy((BYTE *)buf + off, &s, sid_len(&s));
        ((DWORD *)buf)[1 + 2 * i] = (DWORD)(ULONG_PTR)((BYTE *)buf + off);
        ((DWORD *)buf)[2 + 2 * i] = group_attr[first + i];
        off += sid_len(&s);
    }
    return TRUE;
}

/* build NEXT: TokenDefaultDacl. Every token Windows NT makes has a default DACL: the user and SYSTEM, full access. "None" (a NULL
 * pointer) was answered here; Office 2010 copies that list to add its own entry when it starts a program for Protected View
 * (a file from the Internet cache, an attachment), reads through the pointer and crashed (MSO.DLL+fbdde2). token_ext.c treats a
 * token without one of its own by the same two entries. */
BOOL kex_default_dacl(void *buf, DWORD len, PDWORD ret)
{
    KSID s[2]; DWORD n = 8; BYTE *b, *p; int i;
    mk(&s[0], 5, 5, 21, 0, 0, 0, 1000); mk(&s[1], 5, 1, 18, 0, 0, 0, 0);
    for (i = 0; i < 2; i++) n += 8 + sid_len(&s[i]);
    if (!out_need(4 + n, len, ret, buf)) return FALSE;
    b = (BYTE *)buf + 4; *(DWORD *)buf = (DWORD)(ULONG_PTR)b;
    *(DWORD *)b = 2 | (n << 16); *(DWORD *)(b + 4) = 2;            /* ACL: revision 2, size; two entries */
    for (p = b + 8, i = 0; i < 2; i++) {
        DWORD l = 8 + sid_len(&s[i]);
        *(DWORD *)p = l << 16; *(DWORD *)(p + 4) = GENERIC_ALL; memcpy(p + 8, &s[i], l - 8); p += l;   /* ACCESS_ALLOWED_ACE */
    }
    return TRUE;
}

/* Build 131: GetKernelObjectSecurity / SetKernelObjectSecurity. Windows 98 has no security on objects, so every object
 * describes itself as NT would describe one nobody restricts: owner = the user, group = its primary group, DACL NULL
 * (everyone), and - asked for its LABEL (Vista+) - a SACL with one medium-integrity mandatory label (no write up).
 * Setting it is accepted. Chromium's sandbox children harden their token's label this way before they lower it
 * (restricted_token_utils.cc HardenTokenIntegrityLevelPolicy); Windows 98's own exports fail (120), the child quit
 * (SBOX_FATAL_MITIGATION). */
int kex_gate_is_clr(void);   /* gate_ext.c */
BOOL KEXAPI kex_GetKernelObjectSecurity(HANDLE h, DWORD info, PSECURITY_DESCRIPTOR out, DWORD len, LPDWORD need)
{
    BYTE b[256]; DWORD n = 20; KSID own, grp, il;
    if (!h) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    memset(b, 0, sizeof(b));
    b[0] = 1;                                                     /* Revision */
    *(WORD *)(b + 2) = 0x8000 | 0x0004;                          /* SE_SELF_RELATIVE | SE_DACL_PRESENT (NULL DACL) */
    mk(&own, 5, 5, 21, 0, 0, 0, 1000); mk(&grp, 5, 5, 21, 0, 0, 0, 513);
    if (info & OWNER_SECURITY_INFORMATION) { *(DWORD *)(b + 4) = n; memcpy(b + n, &own, sid_len(&own)); n += sid_len(&own); }
    if (info & GROUP_SECURITY_INFORMATION) { *(DWORD *)(b + 8) = n; memcpy(b + n, &grp, sid_len(&grp)); n += sid_len(&grp); }
    if (info & 0x10 /* LABEL_SECURITY_INFORMATION */) {
        DWORD acl = n, ace = n + 8, ln;
        mk(&il, 16, 1, 0x2000, 0, 0, 0, 0);                      /* S-1-16-8192 medium */
        ln = 8 + sid_len(&il);
        b[acl] = 2; *(WORD *)(b + acl + 2) = (WORD)(8 + ln); *(WORD *)(b + acl + 4) = 1;   /* ACL: rev 2, size, 1 ACE */
        b[ace] = 0x11; b[ace + 1] = 0; *(WORD *)(b + ace + 2) = (WORD)ln;                /* SYSTEM_MANDATORY_LABEL_ACE */
        *(DWORD *)(b + ace + 4) = 1;                                                     /* NO_WRITE_UP */
        memcpy(b + ace + 8, &il, sid_len(&il));
        *(DWORD *)(b + 12) = acl; *(WORD *)(b + 2) |= 0x0010;                            /* SE_SACL_PRESENT */
        n += 8 + ln;
    }
    /* build 142: the DACL as an ACL that grants Everyone everything - the same "nobody is restricted" as the NULL DACL,
     * in the form NT gives for a process. WF's DebugController (InitializeProcessSecurity) parses the process DACL with
     * RawSecurityDescriptor and adds an entry to it; with the NULL DACL DiscretionaryAcl is null and every
     * WorkflowRuntime threw NullReferenceException (probe dotnet/dacl.cs). .NET processes only. */
    if ((info & DACL_SECURITY_INFORMATION) && kex_gate_is_clr()) {
        DWORD acl = (n + 3) & ~3UL, ace = acl + 8, ln; KSID w;
        mk(&w, 1, 1, 0, 0, 0, 0, 0);                              /* S-1-1-0 Everyone */
        ln = 8 + sid_len(&w);
        b[acl] = 2; *(WORD *)(b + acl + 2) = (WORD)(8 + ln); *(WORD *)(b + acl + 4) = 1;   /* ACL: rev 2, size, 1 ACE */
        b[ace] = 0; b[ace + 1] = 0; *(WORD *)(b + ace + 2) = (WORD)ln;                     /* ACCESS_ALLOWED_ACE */
        *(DWORD *)(b + ace + 4) = 0x001FFFFFUL;                                            /* all standard + specific rights */
        memcpy(b + ace + 8, &w, sid_len(&w));
        *(DWORD *)(b + 16) = acl;                                                          /* Dacl offset */
        n = ace + ln;
    }
    if (need) *need = n;
    if (!out || len < n) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(out, b, n);
    return TRUE;
}
BOOL KEXAPI kex_SetKernelObjectSecurity(HANDLE h, DWORD info, PSECURITY_DESCRIPTOR sd)
{
    (void)info;
    if (!h) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    if (!sd) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}

/* Build 131: SetTokenInformation. Windows 98 has no tokens (kexnt's tokens are a placeholder) and no security on
 * objects, so the settings a program makes on its token change nothing on 98 - accepted, as NT accepts them for the
 * process's own token. Chromium's sandbox (Firefox 115's content processes) sets the default DACL and the integrity
 * level of the restricted token it starts children with; Windows 98's own export fails (120) and the broker gave up
 * (SBOX_ERROR_CANNOT_CREATE_RESTRICTED_TOKEN). */
int kex_tok_on(void); int kex_tok_is(HANDLE);                        /* token_ext.c (M5 S1) */
BOOL kex_tok_get(HANDLE, DWORD, LPVOID, DWORD, PDWORD); BOOL kex_tok_set(HANDLE, DWORD, LPVOID, DWORD);
BOOL KEXAPI kex_SetTokenInformation(HANDLE token, DWORD cls, LPVOID buf, DWORD len)
{
    if (kex_tok_on() && kex_tok_is(token)) return kex_tok_set(token, cls, buf, len);
    if (!token) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    if (cls < 1 || cls > 48) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (len && (!buf || IsBadReadPtr(buf, len))) { SetLastError(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

BOOL KEXAPI kex_GetTokenInformation(HANDLE token, DWORD cls, LPVOID buf, DWORD len, PDWORD ret)
{
    KSID s;
    if (kex_tok_on() && kex_tok_is(token)) return kex_tok_get(token, cls, buf, len, ret);
    if (!token) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    switch (cls) {
    case 1:  mk(&s, 5, 5, 21, 0, 0, 0, 1000); return put_sid_struct(&s, 8, 0, buf, len, ret);    /* TokenUser */
    case 2:  return put_groups(0, NGROUPS, buf, len, ret);                                       /* TokenGroups */
    case 3:  return put_dw(0, buf, len, ret);                                                    /* TokenPrivileges: none */
    case 4:  mk(&s, 5, 5, 21, 0, 0, 0, 1000); return put_sid_struct(&s, 4, 0, buf, len, ret);    /* TokenOwner */
    case 5:  mk(&s, 5, 5, 21, 0, 0, 0, 513); return put_sid_struct(&s, 4, 0, buf, len, ret);     /* TokenPrimaryGroup */
    case 6:  return kex_default_dacl(buf, len, ret);                                             /* TokenDefaultDacl */
    case 7:                                                                                      /* TokenSource */
        if (!out_need(16, len, ret, buf)) return FALSE;
        memcpy(buf, "User32  ", 8); memset((BYTE *)buf + 8, 0, 8); ((DWORD *)buf)[2] = 1000;
        return TRUE;
    case 8:  return put_dw(1, buf, len, ret);                                                    /* TokenType: primary */
    case 9:  return put_dw(2, buf, len, ret);                                                    /* ImpersonationLevel */
    case 10: {                                                                                   /* TokenStatistics */
        DWORD *d;
        if (!out_need(56, len, ret, buf)) return FALSE;
        d = (DWORD *)buf; memset(d, 0, 56);
        d[0] = 0x1001;                      /* TokenId */
        d[2] = 1000;                        /* AuthenticationId (logon session) */
        d[4] = 0xFFFFFFFF; d[5] = 0x7FFFFFFF;   /* ExpirationTime: never */
        d[6] = 1;                           /* TokenType */
        d[10] = NGROUPS;                    /* GroupCount */
        d[12] = 0x1002;                     /* ModifiedId */
        return TRUE;
    }
    case 11: return put_dw(0, buf, len, ret);                                                    /* TokenRestrictedSids */
    case 12: return put_dw(0, buf, len, ret);                                                    /* TokenSessionId */
    case 18: return put_dw(1, buf, len, ret);                                                    /* TokenElevationType */
    case 20: return put_dw(1, buf, len, ret);                                                    /* TokenElevation */
    case 21: return put_dw(0, buf, len, ret);                                                    /* TokenHasRestrictions */
    case 23: case 24: case 26: return put_dw(0, buf, len, ret);                                  /* virtualization, UIAccess */
    case 25: mk(&s, 16, 1, 0x3000, 0, 0, 0, 0); return put_sid_struct(&s, 8, 0x60, buf, len, ret); /* IntegrityLevel: high */
    case 27: return put_dw(1, buf, len, ret);                                                    /* MandatoryPolicy: NO_WRITE_UP */
    case 28: return put_groups(NGROUPS - 1, 1, buf, len, ret);                                   /* TokenLogonSid */
    case 29: return put_dw(0, buf, len, ret);                                                    /* TokenIsAppContainer */
    case 30: return put_dw(0, buf, len, ret);                                                    /* TokenCapabilities: none */
    case 31: return put_dw(0, buf, len, ret);                                                    /* TokenAppContainerSid: NULL */
    case 32: return put_dw(0, buf, len, ret);                                                    /* TokenAppContainerNumber */
    }
    SetLastError(ERROR_INVALID_PARAMETER);
    return FALSE;
}

/* ---------------------------------------------------------------- SID <-> string */
static int put_u(char *p, DWORD v)
{
    char t[12]; int n = 0, i;
    do { t[n++] = (char)('0' + v % 10); v /= 10; } while (v);
    for (i = 0; i < n; i++) p[i] = t[n - 1 - i];
    return n;
}
static int sid_text(const KSID *s, char *o)            /* o: at least 8 + 11*16 + 16 bytes */
{
    static const char hx[] = "0123456789ABCDEF";
    int n = 0, i;
    o[n++] = 'S'; o[n++] = '-'; n += put_u(o + n, s->rev); o[n++] = '-';
    if (s->auth[0] || s->auth[1]) {
        o[n++] = '0'; o[n++] = 'x';
        for (i = 0; i < 6; i++) { o[n++] = hx[s->auth[i] >> 4]; o[n++] = hx[s->auth[i] & 15]; }
    } else
        n += put_u(o + n, ((DWORD)s->auth[2] << 24) | ((DWORD)s->auth[3] << 16) | ((DWORD)s->auth[4] << 8) | s->auth[5]);
    for (i = 0; i < s->n; i++) { o[n++] = '-'; n += put_u(o + n, s->sub[i]); }
    o[n] = 0;
    return n;
}
BOOL KEXAPI kex_ConvertSidToStringSidA(PSID sid, LPSTR *out)
{
    char t[256]; int n; LPSTR p;
    if (!out || !sid_ok(sid)) { SetLastError(ERROR_INVALID_SID); return FALSE; }
    n = sid_text((const KSID *)sid, t);
    if (!(p = (LPSTR)LocalAlloc(LMEM_FIXED, n + 1))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    memcpy(p, t, n + 1); *out = p;
    return TRUE;
}
BOOL KEXAPI kex_ConvertSidToStringSidW(PSID sid, LPWSTR *out)
{
    char t[256]; int n, i; LPWSTR p;
    if (!out || !sid_ok(sid)) { SetLastError(ERROR_INVALID_SID); return FALSE; }
    n = sid_text((const KSID *)sid, t);
    if (!(p = (LPWSTR)LocalAlloc(LMEM_FIXED, 2 * (n + 1)))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    for (i = 0; i <= n; i++) p[i] = (WCHAR)(unsigned char)t[i];
    *out = p;
    return TRUE;
}

static const struct { char a[3]; const char *s; } ALIAS[] = {
    { "WD", "S-1-1-0" }, { "CO", "S-1-3-0" }, { "CG", "S-1-3-1" }, { "OW", "S-1-3-4" },
    { "NU", "S-1-5-2" }, { "IU", "S-1-5-4" }, { "SU", "S-1-5-6" }, { "AN", "S-1-5-7" },
    { "ED", "S-1-5-9" }, { "PS", "S-1-5-10" }, { "AU", "S-1-5-11" }, { "RC", "S-1-5-12" },
    { "SY", "S-1-5-18" }, { "LS", "S-1-5-19" }, { "NS", "S-1-5-20" },
    { "BA", "S-1-5-32-544" }, { "BU", "S-1-5-32-545" }, { "BG", "S-1-5-32-546" }, { "PU", "S-1-5-32-547" },
    { "AO", "S-1-5-32-548" }, { "SO", "S-1-5-32-549" }, { "PO", "S-1-5-32-550" }, { "BO", "S-1-5-32-551" },
    { "RE", "S-1-5-32-552" }, { "RU", "S-1-5-32-554" }, { "RD", "S-1-5-32-555" }, { "NO", "S-1-5-32-556" },
    { "AC", "S-1-15-2-1" }, { "LW", "S-1-16-4096" }, { "ME", "S-1-16-8192" }, { "HI", "S-1-16-12288" },
    { "SI", "S-1-16-16384" },
};
static BOOL parse_sid(const char *t, KSID *s)
{
    unsigned long long v; int i;
    if (t[0] && t[1] && !t[2]) {
        for (i = 0; i < (int)(sizeof(ALIAS) / sizeof(ALIAS[0])); i++)
            if ((t[0] & ~32) == ALIAS[i].a[0] && (t[1] & ~32) == ALIAS[i].a[1]) { t = ALIAS[i].s; break; }
    }
    if ((t[0] != 'S' && t[0] != 's') || t[1] != '-') return FALSE;
    t += 2;
    for (v = 0; *t >= '0' && *t <= '9'; t++) v = v * 10 + (*t - '0');
    if (v != 1 || *t != '-') return FALSE;
    t++;
    v = 0;
    if (t[0] == '0' && (t[1] == 'x' || t[1] == 'X')) {
        for (t += 2; ; t++) {
            int d = (*t >= '0' && *t <= '9') ? *t - '0' : (*t >= 'a' && *t <= 'f') ? *t - 'a' + 10 : (*t >= 'A' && *t <= 'F') ? *t - 'A' + 10 : -1;
            if (d < 0) break;
            v = v * 16 + d;
        }
    } else {
        if (*t < '0' || *t > '9') return FALSE;
        for (; *t >= '0' && *t <= '9'; t++) v = v * 10 + (*t - '0');
    }
    if (v >> 48) return FALSE;
    s->rev = 1; s->n = 0;
    for (i = 0; i < 6; i++) s->auth[i] = (BYTE)(v >> (8 * (5 - i)));
    while (*t == '-') {
        unsigned long long x = 0; t++;
        if (*t < '0' || *t > '9' || s->n >= 15) return FALSE;
        for (; *t >= '0' && *t <= '9'; t++) { x = x * 10 + (*t - '0'); if (x > 0xFFFFFFFFULL) return FALSE; }
        s->sub[s->n++] = (DWORD)x;
    }
    return *t == 0;
}
static BOOL string_to_sid(const char *t, PSID *out)
{
    KSID s; void *p;
    if (!t || !out) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!parse_sid(t, &s)) { SetLastError(ERROR_INVALID_SID); return FALSE; }
    if (!(p = LocalAlloc(LMEM_FIXED, sid_len(&s)))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    memcpy(p, &s, sid_len(&s)); *out = p;
    return TRUE;
}
BOOL KEXAPI kex_ConvertStringSidToSidA(LPCSTR str, PSID *out)
{
    char t[256]; int i;
    if (!str || IsBadStringPtrA(str, 256)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    for (i = 0; i < 255 && str[i]; i++) t[i] = str[i];
    t[i] = 0;
    return string_to_sid(t, out);
}
BOOL KEXAPI kex_ConvertStringSidToSidW(LPCWSTR str, PSID *out)
{
    char t[256]; int i;
    if (!str || IsBadReadPtr(str, 2)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    for (i = 0; i < 255 && str[i]; i++) { if (str[i] > 127) { SetLastError(ERROR_INVALID_SID); return FALSE; } t[i] = (char)str[i]; }
    t[i] = 0;
    return string_to_sid(t, out);
}

/* Build 190: CreatePrivateObjectSecurity / DestroyPrivateObjectSecurity. Windows 98's ADVAPI32 exports both as stubs
 * (FALSE, error 120). Outlook 2007's connection manager (OLMAPI32!HrCreateConnectionManager) builds the security
 * descriptor of its object with CreatePrivateObjectSecurity(NULL, NULL, &sd, FALSE, token, mapping) and gives up on
 * failure: HRESULT 0x80070078 up the chain, "Cannot start Microsoft Office Outlook. Cannot open the Outlook window."
 * (found with a gdbstub step-over trace of HrCreateConnectionManager: the ADVAPI32 call, then GetLastError = 120).
 * As on NT: a new self-relative descriptor from the process heap; owner, group and DACL from the creator descriptor
 * where it has them, otherwise from the token (kexnt's token: owner S-1-5-21-0-0-0-1000, group ...-513, no default
 * DACL); no DACL at all then gives Everyone full access (GenericAll through the mapping) - Windows 98 checks nothing
 * against it anyway (AccessCheck grants what is asked). No SACL, no inheritance from the parent (none is used). */
/* parsed by hand: Windows 98's ADVAPI32 SID / descriptor helpers are stubs. which: 0 owner, 1 group, 2 DACL */
static BOOL sd_part(PSECURITY_DESCRIPTOR sd, int which, PVOID *out)
{
    const BYTE *b = (const BYTE *)sd; WORD ctl; DWORD v;
    *out = NULL;
    if (!b || IsBadReadPtr(b, 20) || b[0] != SECURITY_DESCRIPTOR_REVISION) return FALSE;
    ctl = *(const WORD *)(b + 2);
    if (which == 2 && !(ctl & SE_DACL_PRESENT)) return FALSE;
    if (ctl & SE_SELF_RELATIVE) {
        v = *(const DWORD *)(b + (which == 0 ? 4 : which == 1 ? 8 : 16));
        if (!v) return FALSE;
        *out = (PVOID)(b + v);
    } else {
        v = *(const DWORD *)(b + (which == 0 ? 4 : which == 1 ? 8 : 16));   /* SECURITY_DESCRIPTOR: pointers */
        if (!v) return FALSE;
        *out = (PVOID)(ULONG_PTR)v;
    }
    return TRUE;
}
static DWORD psec_sid_len(PSID sid)
{
    const BYTE *b = (const BYTE *)sid;
    if (!b || IsBadReadPtr(b, 8) || b[0] != 1 || b[1] > 15) return 0;
    return 8 + 4u * b[1];
}
BOOL KEXAPI kex_CreatePrivateObjectSecurity(PSECURITY_DESCRIPTOR parent, PSECURITY_DESCRIPTOR creator, PSECURITY_DESCRIPTOR *out,
                                            BOOL isdir, HANDLE token, PGENERIC_MAPPING map)
{
    BYTE ownbuf[64], grpbuf[64], aclbuf[64]; PSID owner = NULL, group = NULL; PACL dacl = NULL; DWORD got, lo, lg, la, n;
    BYTE *p;
    (void)parent; (void)isdir;
    if (!out) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    *out = NULL;
    if (!sd_part(creator, 0, (PVOID *)&owner)) {
        if (!kex_GetTokenInformation(token ? token : (HANDLE)1, 4 /* TokenOwner */, ownbuf, sizeof(ownbuf), &got)) return FALSE;
        owner = *(PSID *)ownbuf;
    }
    if (!sd_part(creator, 1, (PVOID *)&group)) {
        if (!kex_GetTokenInformation(token ? token : (HANDLE)1, 5 /* TokenPrimaryGroup */, grpbuf, sizeof(grpbuf), &got)) return FALSE;
        group = *(PSID *)grpbuf;
    }
    if (!sd_part(creator, 2, (PVOID *)&dacl)) {
        /* Everyone (S-1-1-0): GENERIC_ALL mapped through the object's mapping */
        static const BYTE everyone[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
        DWORD mask = map ? map->GenericAll : GENERIC_ALL;
        ACL *a = (ACL *)aclbuf; BYTE *ace = aclbuf + sizeof(ACL);
        a->AclRevision = ACL_REVISION; a->Sbz1 = 0; a->AclSize = (WORD)(sizeof(ACL) + 8 + 12); a->AceCount = 1; a->Sbz2 = 0;
        ace[0] = ACCESS_ALLOWED_ACE_TYPE; ace[1] = 0; *(WORD *)(ace + 2) = 8 + 12; *(DWORD *)(ace + 4) = mask;
        memcpy(ace + 8, everyone, 12);
        dacl = a;
    }
    lo = psec_sid_len(owner); lg = psec_sid_len(group); la = dacl->AclSize;
    if (!lo || !lg || la < sizeof(ACL)) { SetLastError(ERROR_INVALID_SID); return FALSE; }
    n = 20 + lo + lg + la;
    p = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n);
    if (!p) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    p[0] = SECURITY_DESCRIPTOR_REVISION;
    *(WORD *)(p + 2) = SE_SELF_RELATIVE | SE_DACL_PRESENT;
    *(DWORD *)(p + 4) = 20;                       /* owner */
    *(DWORD *)(p + 8) = 20 + lo;                  /* group */
    *(DWORD *)(p + 12) = 0;                       /* no SACL */
    *(DWORD *)(p + 16) = 20 + lo + lg;            /* DACL */
    memcpy(p + 20, owner, lo); memcpy(p + 20 + lo, group, lg); memcpy(p + 20 + lo + lg, dacl, la);
    *out = (PSECURITY_DESCRIPTOR)p;
    SetLastError(0);
    return TRUE;
}
BOOL KEXAPI kex_DestroyPrivateObjectSecurity(PSECURITY_DESCRIPTOR *sd)
{
    if (!sd) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (*sd) HeapFree(GetProcessHeap(), 0, *sd);
    *sd = NULL;
    return TRUE;
}

/* Build 190: AccessCheck. Base KernelEx's version (kexbases, from Wine's stub) sets *AccessStatus = TRUE but never
 * writes *GrantedAccess. Outlook 2007's OLMAPI32 checks the write access it needs on its mail store (desired
 * 0x120116 = FILE_GENERIC_WRITE) and got GrantedAccess 0 (left as initialised; gdbstub breakpoint after the call):
 * the store counted as read-only and every "New" command (mail, folder, appointment ...) stayed disabled.
 * Windows 98 has no object security, so everything asked for is granted: generic rights mapped through the
 * caller's mapping, MAXIMUM_ALLOWED as the mapping's GenericAll. No privileges used (PrivilegeCount 0). */
/* M5: the export is token_ext.c's kex_AccessCheck (NT's check for kexnt's real tokens); this is its answer for any other token */
BOOL KEXAPI kexb_AccessCheck(PSECURITY_DESCRIPTOR sd, HANDLE token, DWORD desired, PGENERIC_MAPPING map,
                            PPRIVILEGE_SET privs, LPDWORD privlen, LPDWORD granted, LPBOOL status)
{
    DWORD g = desired;
    if (!sd || !granted || !status) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!token) { SetLastError(ERROR_NO_IMPERSONATION_TOKEN); return FALSE; }
    if (map) {
        if (g & GENERIC_READ) g |= map->GenericRead;
        if (g & GENERIC_WRITE) g |= map->GenericWrite;
        if (g & GENERIC_EXECUTE) g |= map->GenericExecute;
        if (g & GENERIC_ALL) g |= map->GenericAll;
        if (g & MAXIMUM_ALLOWED) g |= map->GenericAll;
    } else if (g & MAXIMUM_ALLOWED) g |= 0x001F0FFF;
    g &= ~(GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL | MAXIMUM_ALLOWED);
    if (privlen) {
        if (*privlen >= sizeof(DWORD) * 2 && privs && !IsBadWritePtr(privs, 8)) { privs->PrivilegeCount = 0; privs->Control = 0; }
    }
    *granted = g;
    *status = TRUE;
    SetLastError(0);
    return TRUE;
}

/* Build 190: LookupAccountNameA/W. Windows 98's ADVAPI32 exports stubs (FALSE, 120). Office 2007's Setup Controller
 * ("Enter a Product Key") looks up the SID of the current user ("COMPUTER\user" from GetUserNameEx) and stopped with
 * return code 30015. Names answered: the logged-on user, bare or as COMPUTER\user (the SID kexnt's token reports,
 * S-1-5-21-0-0-0-1000, domain = computer name, SidTypeUser) and Everyone (S-1-1-0, no domain, SidTypeWellKnownGroup);
 * anything else ERROR_NONE_MAPPED, as for an unknown name on Windows XP. System names other than this computer:
 * ERROR_NONE_MAPPED too (no network accounts). */
static BOOL lan_put(const BYTE *sid, DWORD sl, const char *dom, BOOL wide, PSID out, LPDWORD cbsid, LPVOID domout,
                    LPDWORD cchdom, PSID_NAME_USE use, SID_NAME_USE u)
{
    DWORD dl = (DWORD)lstrlenA(dom), need_d = wide ? (DWORD)MultiByteToWideChar(CP_ACP, 0, dom, -1, NULL, 0) : dl + 1;
    if (!cbsid || !cchdom) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (*cbsid < sl || *cchdom < need_d || !out || (!domout && need_d > 1)) {
        *cbsid = sl; *cchdom = need_d; SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE;
    }
    memcpy(out, sid, sl); *cbsid = sl;
    if (domout) { if (wide) MultiByteToWideChar(CP_ACP, 0, dom, -1, (LPWSTR)domout, need_d); else lstrcpyA((LPSTR)domout, dom); }
    *cchdom = need_d - 1;
    if (use) *use = u;
    SetLastError(0);
    return TRUE;
}
static BOOL lan_core(const char *sys, const char *acct, BOOL wide, PSID out, LPDWORD cbsid, LPVOID dom, LPDWORD cchdom, PSID_NAME_USE use)
{
    static const BYTE user[28] = { 1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xe8, 3, 0, 0 };
    static const BYTE everyone[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
    char comp[MAX_COMPUTERNAME_LENGTH + 2], me[260]; DWORD nc = sizeof(comp), nu = sizeof(me); const char *bs, *nm = acct;
    if (!acct) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    comp[0] = 0; GetComputerNameA(comp, &nc);
    if (sys && sys[0]) { const char *s = sys; while (*s == '\\') s++; if (lstrcmpiA(s, comp)) { SetLastError(1332); return FALSE; } }
    for (bs = acct; *bs && *bs != '\\'; bs++) ;
    if (!*bs) bs = NULL;
    if (bs) {
        char d[260]; int l = (int)(bs - acct);
        if (l >= (int)sizeof(d)) { SetLastError(1332); return FALSE; }
        memcpy(d, acct, l); d[l] = 0; nm = bs + 1;
        if (lstrcmpiA(d, comp) && lstrcmpiA(d, "NT AUTHORITY") && lstrcmpiA(d, "BUILTIN") && lstrcmpiA(d, "Mandatory Label")) { SetLastError(1332); return FALSE; }
    }
    if (!lstrcmpiA(nm, "Everyone")) return lan_put(everyone, 12, "", wide, out, cbsid, dom, cchdom, use, SidTypeWellKnownGroup);
    {   /* build 206: every name LookupAccountSid gives (Office 2010 setup turns NETWORK / SYSTEM / BUILTIN\Administrators ... back into SIDs) */
        BOOL las_name_to_sid(const char *dom, const char *nm, BYTE *sid, DWORD *sl, const char **dmout, SID_NAME_USE *u);
        BYTE ws[16]; DWORD wl; const char *wd; SID_NAME_USE wu; char d[260]; d[0] = 0;
        if (bs) { int l = (int)(bs - acct); if (l < (int)sizeof(d)) { memcpy(d, acct, l); d[l] = 0; } }
        if (las_name_to_sid(bs ? d : NULL, nm, ws, &wl, &wd, &wu)) return lan_put(ws, wl, wd, wide, out, cbsid, dom, cchdom, use, wu);
    }
    if (GetUserNameA(me, &nu) && me[0] && !lstrcmpiA(nm, me)) return lan_put(user, 28, comp, wide, out, cbsid, dom, cchdom, use, SidTypeUser);
    SetLastError(1332 /* ERROR_NONE_MAPPED */);
    return FALSE;
}
BOOL KEXAPI kex_LookupAccountNameA(LPCSTR sys, LPCSTR acct, PSID sid, LPDWORD cbsid, LPSTR dom, LPDWORD cchdom, PSID_NAME_USE use)
{
    return lan_core(sys, acct, FALSE, sid, cbsid, dom, cchdom, use);
}
BOOL KEXAPI kex_LookupAccountNameW(LPCWSTR sys, LPCWSTR acct, PSID sid, LPDWORD cbsid, LPWSTR dom, LPDWORD cchdom, PSID_NAME_USE use)
{
    char s[260], a[600];
    s[0] = 0; if (sys) WideCharToMultiByte(CP_ACP, 0, sys, -1, s, sizeof(s), NULL, NULL);
    if (!acct) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!WideCharToMultiByte(CP_ACP, 0, acct, -1, a, sizeof(a), NULL, NULL)) { SetLastError(1332); return FALSE; }
    return lan_core(sys ? s : NULL, a, TRUE, sid, cbsid, dom, cchdom, use);
}

/* ---------------------------------------------------------------- LookupAccountSidA/W (build 206)
 * KernelEx 4.5's version is a semi-stub: TRUE for every SID with "Administrator" / "DOMAIN", and TRUE also for a size
 * query. Office 2010's setup asks for the size first and expects FALSE + ERROR_INSUFFICIENT_BUFFER (NT behaviour); on
 * TRUE it stopped: "::LookupAccountSid failed for the sid type 9 ErrorCode: 0" (return code 30015). Here as on Windows
 * XP (English names): the documented well-known SIDs, the BUILTIN aliases, the one Windows 98 user (S-1-5-21-0-0-0-1000,
 * as GetTokenInformation reports it) and its primary group "None", the mandatory labels; anything else
 * ERROR_NONE_MAPPED. A buffer that is too small (or a size query): FALSE, ERROR_INSUFFICIENT_BUFFER and both lengths
 * including the terminator; on success the lengths without it. */
typedef struct { BYTE auth, n; DWORD sub0, sub1; const char *name, *dom; BYTE use; } KLAS;
static const KLAS g_las[] = {
    { 1, 1, 0, 0, "Everyone", "", SidTypeWellKnownGroup }, { 2, 1, 0, 0, "LOCAL", "", SidTypeWellKnownGroup },
    { 3, 1, 0, 0, "CREATOR OWNER", "", SidTypeWellKnownGroup }, { 3, 1, 1, 0, "CREATOR GROUP", "", SidTypeWellKnownGroup },
    { 5, 1, 1, 0, "DIALUP", "NT AUTHORITY", SidTypeWellKnownGroup }, { 5, 1, 2, 0, "NETWORK", "NT AUTHORITY", SidTypeWellKnownGroup },
    { 5, 1, 3, 0, "BATCH", "NT AUTHORITY", SidTypeWellKnownGroup }, { 5, 1, 4, 0, "INTERACTIVE", "NT AUTHORITY", SidTypeWellKnownGroup },
    { 5, 1, 6, 0, "SERVICE", "NT AUTHORITY", SidTypeWellKnownGroup }, { 5, 1, 7, 0, "ANONYMOUS LOGON", "NT AUTHORITY", SidTypeWellKnownGroup },
    { 5, 1, 9, 0, "ENTERPRISE DOMAIN CONTROLLERS", "NT AUTHORITY", SidTypeWellKnownGroup },
    { 5, 1, 10, 0, "SELF", "NT AUTHORITY", SidTypeWellKnownGroup }, { 5, 1, 11, 0, "Authenticated Users", "NT AUTHORITY", SidTypeWellKnownGroup },
    { 5, 1, 12, 0, "RESTRICTED", "NT AUTHORITY", SidTypeWellKnownGroup }, { 5, 1, 13, 0, "TERMINAL SERVER USER", "NT AUTHORITY", SidTypeWellKnownGroup },
    { 5, 1, 14, 0, "REMOTE INTERACTIVE LOGON", "NT AUTHORITY", SidTypeWellKnownGroup },
    { 5, 1, 18, 0, "SYSTEM", "NT AUTHORITY", SidTypeWellKnownGroup }, { 5, 1, 19, 0, "LOCAL SERVICE", "NT AUTHORITY", SidTypeWellKnownGroup },
    { 5, 1, 20, 0, "NETWORK SERVICE", "NT AUTHORITY", SidTypeWellKnownGroup },
    { 5, 1, 32, 0, "BUILTIN", "BUILTIN", SidTypeDomain },
    { 5, 2, 32, 544, "Administrators", "BUILTIN", SidTypeAlias }, { 5, 2, 32, 545, "Users", "BUILTIN", SidTypeAlias },
    { 5, 2, 32, 546, "Guests", "BUILTIN", SidTypeAlias }, { 5, 2, 32, 547, "Power Users", "BUILTIN", SidTypeAlias },
    { 5, 2, 32, 548, "Account Operators", "BUILTIN", SidTypeAlias }, { 5, 2, 32, 549, "Server Operators", "BUILTIN", SidTypeAlias },
    { 5, 2, 32, 550, "Print Operators", "BUILTIN", SidTypeAlias }, { 5, 2, 32, 551, "Backup Operators", "BUILTIN", SidTypeAlias },
    { 5, 2, 32, 552, "Replicator", "BUILTIN", SidTypeAlias }, { 5, 2, 32, 555, "Remote Desktop Users", "BUILTIN", SidTypeAlias },
    { 5, 2, 32, 556, "Network Configuration Operators", "BUILTIN", SidTypeAlias },
    { 16, 1, 0, 0, "Untrusted Mandatory Level", "Mandatory Label", 10 }, { 16, 1, 4096, 0, "Low Mandatory Level", "Mandatory Label", 10 },
    { 16, 1, 8192, 0, "Medium Mandatory Level", "Mandatory Label", 10 }, { 16, 1, 12288, 0, "High Mandatory Level", "Mandatory Label", 10 },
    { 16, 1, 16384, 0, "System Mandatory Level", "Mandatory Label", 10 },
};
static BOOL las_core(const char *sys, PSID psid, BOOL wide, LPVOID name, LPDWORD cchname, LPVOID dom, LPDWORD cchdom, PSID_NAME_USE use)
{
    const BYTE *s = (const BYTE *)psid; const DWORD *sub; char comp[MAX_COMPUTERNAME_LENGTH + 2], me[260]; DWORD nc = sizeof(comp), nu = sizeof(me);
    const char *nm = NULL, *dm = NULL; SID_NAME_USE u = SidTypeUnknown; DWORD nn, nd; unsigned i;
    if (!psid || IsBadReadPtr(psid, 8) || s[0] != 1 || s[1] > 15 || IsBadReadPtr(psid, 8 + 4 * s[1]) || !cchname || !cchdom) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    comp[0] = 0; GetComputerNameA(comp, &nc);
    if (sys && sys[0]) { const char *p = sys; while (*p == '\\') p++; if (lstrcmpiA(p, comp)) { SetLastError(1332); return FALSE; } }
    sub = (const DWORD *)(s + 8);
    if (!s[2] && !s[3] && !s[4] && !s[5] && !s[6]) {
        for (i = 0; i < sizeof(g_las) / sizeof(g_las[0]); i++)
            if (g_las[i].auth == s[7] && g_las[i].n == s[1] && sub[0] == g_las[i].sub0 && (s[1] < 2 || sub[1] == g_las[i].sub1)) { nm = g_las[i].name; dm = g_las[i].dom; u = (SID_NAME_USE)g_las[i].use; break; }
        if (!nm && s[7] == 5 && s[1] == 5 && sub[0] == 21 && !sub[1] && !sub[2] && !sub[3]) {
            if (sub[4] == 1000 && GetUserNameA(me, &nu) && me[0]) { nm = me; dm = comp; u = SidTypeUser; }
            else if (sub[4] == 513) { nm = "None"; dm = comp; u = SidTypeGroup; }
        }
    }
    if (!nm) { SetLastError(1332 /* ERROR_NONE_MAPPED */); return FALSE; }
    nn = wide ? (DWORD)MultiByteToWideChar(CP_ACP, 0, nm, -1, NULL, 0) : (DWORD)lstrlenA(nm) + 1;
    nd = wide ? (DWORD)MultiByteToWideChar(CP_ACP, 0, dm, -1, NULL, 0) : (DWORD)lstrlenA(dm) + 1;
    if (!name || !dom || *cchname < nn || *cchdom < nd) { *cchname = nn; *cchdom = nd; SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (wide) { MultiByteToWideChar(CP_ACP, 0, nm, -1, (LPWSTR)name, nn); MultiByteToWideChar(CP_ACP, 0, dm, -1, (LPWSTR)dom, nd); }
    else { lstrcpyA((LPSTR)name, nm); lstrcpyA((LPSTR)dom, dm); }
    *cchname = nn - 1; *cchdom = nd - 1;
    if (use) *use = u;
    SetLastError(0);
    return TRUE;
}
BOOL KEXAPI kex_LookupAccountSidA(LPCSTR sys, PSID sid, LPSTR name, LPDWORD cchname, LPSTR dom, LPDWORD cchdom, PSID_NAME_USE use)
{ return las_core(sys, sid, FALSE, name, cchname, dom, cchdom, use); }
BOOL KEXAPI kex_LookupAccountSidW(LPCWSTR sys, PSID sid, LPWSTR name, LPDWORD cchname, LPWSTR dom, LPDWORD cchdom, PSID_NAME_USE use)
{
    char s[260]; s[0] = 0;
    if (sys) WideCharToMultiByte(CP_ACP, 0, sys, -1, s, sizeof(s), NULL, NULL);
    return las_core(sys ? s : NULL, sid, TRUE, name, cchname, dom, cchdom, use);
}

/* name (and optional domain) -> SID from the same table as LookupAccountSid (build 206) */
BOOL las_name_to_sid(const char *dom, const char *nm, BYTE *sid, DWORD *sl, const char **dmout, SID_NAME_USE *u)
{
    unsigned i;
    for (i = 0; i < sizeof(g_las) / sizeof(g_las[0]); i++) {
        if (lstrcmpiA(nm, g_las[i].name)) continue;
        if (dom && dom[0] && lstrcmpiA(dom, g_las[i].dom)) continue;
        memset(sid, 0, 16); sid[0] = 1; sid[1] = g_las[i].n; sid[7] = g_las[i].auth;
        ((DWORD *)(sid + 8))[0] = g_las[i].sub0; if (g_las[i].n > 1) ((DWORD *)(sid + 8))[1] = g_las[i].sub1;
        *sl = 8 + 4 * g_las[i].n; *dmout = g_las[i].dom; *u = (SID_NAME_USE)g_las[i].use;
        return TRUE;
    }
    return FALSE;
}

/* build 205: GetCurrentHwProfileA/W. Windows 98's are stubs (FALSE, error 120; measured). Office 2010's licensing service
 * reads the hardware profile for its machine binding. NT keeps a GUID per profile (IDConfigDB\Hardware Profiles\000N\
 * HwProfileGuid); Windows 98 has the profiles (IDConfigDB CurrentConfig / FriendlyName000N) but no GUID, so one is made
 * once per machine and kept in HKLM\Software\KernelEx\KexNG "HwProfileGuid". Dock state: undocked (a desktop). */
long KEXAPI kex_UuidCreate(GUID *u);
static BOOL hw_profile(char *guid, char *name)       /* guid: 39 chars, name: 80 chars */
{
    HKEY k; DWORD t, n; char cur[16] = "0001", v[32];
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_ALL_ACCESS, &k) != ERROR_SUCCESS &&
        RegCreateKeyA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", &k) != ERROR_SUCCESS) return FALSE;
    n = 39;
    if (RegQueryValueExA(k, "HwProfileGuid", NULL, &t, (BYTE *)guid, &n) != ERROR_SUCCESS || t != REG_SZ || n < 38) {
        GUID g; static const char hx[] = "0123456789abcdef"; int i, p = 0; BYTE *b = (BYTE *)&g;
        if (kex_UuidCreate(&g) != 0) { RegCloseKey(k); return FALSE; }
        /* {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx} */
        guid[p++] = '{';
        for (i = 3; i >= 0; i--) { guid[p++] = hx[b[i] >> 4]; guid[p++] = hx[b[i] & 15]; } guid[p++] = '-';
        for (i = 5; i >= 4; i--) { guid[p++] = hx[b[i] >> 4]; guid[p++] = hx[b[i] & 15]; } guid[p++] = '-';
        for (i = 7; i >= 6; i--) { guid[p++] = hx[b[i] >> 4]; guid[p++] = hx[b[i] & 15]; } guid[p++] = '-';
        for (i = 8; i < 10; i++) { guid[p++] = hx[b[i] >> 4]; guid[p++] = hx[b[i] & 15]; } guid[p++] = '-';
        for (i = 10; i < 16; i++) { guid[p++] = hx[b[i] >> 4]; guid[p++] = hx[b[i] & 15]; }
        guid[p++] = '}'; guid[p] = 0;
        RegSetValueExA(k, "HwProfileGuid", 0, REG_SZ, (const BYTE *)guid, (DWORD)p + 1);
    }
    guid[38] = 0;
    RegCloseKey(k);
    lstrcpyA(name, "Profile 1");
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "System\\CurrentControlSet\\Control\\IDConfigDB", 0, KEY_READ, &k) == ERROR_SUCCESS) {
        n = sizeof cur; if (RegQueryValueExA(k, "CurrentConfig", NULL, &t, (BYTE *)cur, &n) != ERROR_SUCCESS || t != REG_SZ) lstrcpyA(cur, "0001");
        cur[sizeof cur - 1] = 0; lstrcpyA(v, "FriendlyName"); lstrcatA(v, cur);
        n = 80; if (RegQueryValueExA(k, v, NULL, &t, (BYTE *)name, &n) != ERROR_SUCCESS || t != REG_SZ) lstrcpyA(name, "Profile 1");
        name[79] = 0; RegCloseKey(k);
    }
    return TRUE;
}
BOOL KEXAPI kex_GetCurrentHwProfileA(void *p)        /* HW_PROFILE_INFOA: DWORD dock; char guid[39]; char name[80] */
{
    BYTE *b = (BYTE *)p; char g[40], n[80];
    if (!p) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!hw_profile(g, n)) { SetLastError(ERROR_INTERNAL_ERROR); return FALSE; }
    *(DWORD *)b = 1 /* DOCKINFO_UNDOCKED */; lstrcpynA((char *)b + 4, g, 39); lstrcpynA((char *)b + 43, n, 80);
    return TRUE;
}
BOOL KEXAPI kex_GetCurrentHwProfileW(void *p)        /* HW_PROFILE_INFOW: DWORD dock; WCHAR guid[39]; WCHAR name[80] */
{
    BYTE *b = (BYTE *)p; char g[40], n[80];
    if (!p) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!hw_profile(g, n)) { SetLastError(ERROR_INTERNAL_ERROR); return FALSE; }
    *(DWORD *)b = 1;
    MultiByteToWideChar(CP_ACP, 0, g, -1, (WCHAR *)(b + 4), 39);
    MultiByteToWideChar(CP_ACP, 0, n, -1, (WCHAR *)(b + 4 + 78), 80);
    return TRUE;
}
