/* tokcheck.c: M5 / S1 test vectors for kexnt's tokens and AccessCheck (KexNG\SandboxEnforce=1).
 * Each case states the result NT's documented rules give (AccessCheck, "How DACLs Control Access to an Object",
 * "Restricted Tokens", "Mandatory Integrity Control"); the probe prints PASS/FAIL per case and a total.
 * Security descriptors are built by hand here (no dependency on kexnt's SDDL or ACL helpers).
 * Subsystem 6.0. usage: TOKCHECK <log> */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static FILE *lg; static int pass, failn;
static void check_(const char *what, int ok, DWORD a, DWORD b)
{ fprintf(lg, "%s %-70s (%08lx %08lx)\n", ok ? "PASS" : "FAIL", what, a, b); if (ok) pass++; else failn++; fflush(lg); }

/* SIDs */
typedef struct { BYTE rev, n, auth[6]; DWORD sub[4]; } S;
static S mk(int auth, int n, DWORD a, DWORD b, DWORD c, DWORD d, DWORD e)
{ S s; memset(&s, 0, sizeof(s)); s.rev = 1; s.n = (BYTE)n; s.auth[5] = (BYTE)auth; s.sub[0] = a; s.sub[1] = b; s.sub[2] = c; s.sub[3] = d; (void)e; return s; }
static DWORD slen(const S *s) { return 8 + 4 * s->n; }
/* evaluate the case first, then print what it left (argument order is unspecified in C) */
#define check(what, expr, a, b) do { int ok_ = (expr); check_(what, ok_, (DWORD)(a), (DWORD)(b)); } while (0)
static S SYSTEMSID, USERS, EVERYONE, NULLSID, ADMINS, OWNERRIGHTS, IL_LOW, IL_MED, IL_UNTR;
static void sids(void)
{
    SYSTEMSID = mk(5, 1, 18, 0, 0, 0, 0);
    USERS = mk(5, 2, 32, 545, 0, 0, 0); ADMINS = mk(5, 2, 32, 544, 0, 0, 0); EVERYONE = mk(1, 1, 0, 0, 0, 0, 0);
    NULLSID = mk(0, 1, 0, 0, 0, 0, 0); OWNERRIGHTS = mk(3, 1, 4, 0, 0, 0, 0);
    IL_LOW = mk(16, 1, 0x1000, 0, 0, 0, 0); IL_MED = mk(16, 1, 0x2000, 0, 0, 0, 0); IL_UNTR = mk(16, 1, 0, 0, 0, 0, 0);
}
/* S-1-5-21-0-0-0-1000 needs 5 sub-authorities: build it separately */
static BYTE g_me[8 + 20];
static void mk_me(void) { DWORD *d; memset(g_me, 0, sizeof(g_me)); g_me[0] = 1; g_me[1] = 5; g_me[7] = 5; d = (DWORD *)(g_me + 8); d[0] = 21; d[1] = 0; d[2] = 0; d[3] = 0; d[4] = 1000; }

/* ACL builder */
typedef struct { BYTE buf[512]; WORD n; BYTE *p; } ACLB;
static void acl_init(ACLB *a) { memset(a, 0, sizeof(*a)); a->p = a->buf + 8; }
static void ace(ACLB *a, BYTE type, BYTE flags, DWORD mask, const void *sid)
{
    DWORD l = 8 + 4 * ((const BYTE *)sid)[1];
    a->p[0] = type; a->p[1] = flags; *(WORD *)(a->p + 2) = (WORD)(8 + l); *(DWORD *)(a->p + 4) = mask; memcpy(a->p + 8, sid, l);
    a->p += 8 + l; a->n++;
}
static BYTE *acl_done(ACLB *a) { a->buf[0] = 2; *(WORD *)(a->buf + 2) = (WORD)(a->p - a->buf); *(WORD *)(a->buf + 4) = a->n; return a->buf; }
/* absolute SD */
typedef struct { BYTE rev, sbz; WORD ctl; void *owner, *group, *sacl, *dacl; } ASD;
static ASD sd_make(const void *owner, BYTE *dacl, int dacl_present, BYTE *sacl)
{ ASD s; memset(&s, 0, sizeof(s)); s.rev = 1; s.owner = (void *)owner; s.dacl = dacl; s.sacl = sacl; s.ctl = (dacl_present ? 4 : 0) | (sacl ? 0x10 : 0); return s; }

static GENERIC_MAPPING FM = { 0x120089, 0x120116, 0x1200A0, 0x1F01FF };
#define FR 0x120089UL
#define FW 0x120116UL

static HANDLE imp_of(HANDLE primary) { HANDLE h = NULL; if (!DuplicateTokenEx(primary, MAXIMUM_ALLOWED, NULL, SecurityImpersonation, TokenImpersonation, &h)) return NULL; return h; }
static int ac(HANDLE imp, ASD *sd, DWORD want, DWORD *got, DWORD *err)
{
    BYTE ps[64]; DWORD psl = sizeof(ps); BOOL st = FALSE; DWORD g = 0;
    BOOL r = AccessCheck(sd, imp, want, &FM, (PPRIVILEGE_SET)ps, &psl, &g, &st);
    *err = r ? (st ? 0 : GetLastError()) : GetLastError(); if (got) *got = g;
    return r && st;
}

int main(int argc, char **argv)
{
    HANDLE me = NULL, full = NULL, rnull = NULL, rusers = NULL, wr = NULL, deny = NULL, low = NULL; DWORD got = 0, err = 0; int ok; BOOL b = FALSE;
    ACLB a; ASD sd; SID_AND_ATTRIBUTES sa1;
    if (argc < 2 || !(lg = fopen(argv[1], "w"))) return 1;
    sids(); mk_me();
    fprintf(lg, "tokcheck: M5 S1 test vectors\n");
    ok = OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &me);
    check("OpenProcessToken", ok, (DWORD)me, GetLastError());
    full = imp_of(me);
    check("DuplicateTokenEx -> impersonation token", full != NULL, (DWORD)full, GetLastError());
    sa1.Sid = &NULLSID; sa1.Attributes = 0;
    ok = CreateRestrictedToken(me, 0, 0, NULL, 0, NULL, 1, &sa1, &rnull);
    check("CreateRestrictedToken(restricting SID = NULL SID)", ok, (DWORD)rnull, GetLastError());
    check("IsTokenRestricted(restricted) = TRUE", IsTokenRestricted(rnull), 0, 0);
    check("IsTokenRestricted(process token) = FALSE", !IsTokenRestricted(me), 0, 0);
    {   BYTE buf[256]; DWORD n = 0; ok = GetTokenInformation(rnull, TokenRestrictedSids, buf, sizeof(buf), &n);
        check("TokenRestrictedSids: one SID, the NULL SID", ok && *(DWORD *)buf == 1 && EqualSid(*(PSID *)(buf + 4), &NULLSID), ok, *(DWORD *)buf); }
    sa1.Sid = &USERS; ok = CreateRestrictedToken(me, 0, 0, NULL, 0, NULL, 1, &sa1, &rusers);
    check("CreateRestrictedToken(restricting SID = Users)", ok, 0, GetLastError());
    sa1.Sid = &NULLSID; ok = CreateRestrictedToken(me, WRITE_RESTRICTED, 0, NULL, 0, NULL, 1, &sa1, &wr);
    check("CreateRestrictedToken(WRITE_RESTRICTED, NULL SID)", ok, 0, GetLastError());
    sa1.Sid = &USERS; ok = CreateRestrictedToken(me, 0, 1, &sa1, 0, NULL, 0, NULL, &deny);
    check("CreateRestrictedToken(Users disabled = deny-only)", ok, 0, GetLastError());
    {   HANDLE t = NULL; ok = DuplicateTokenEx(me, MAXIMUM_ALLOWED, NULL, SecurityImpersonation, TokenPrimary, &t);
        TOKEN_MANDATORY_LABEL tml; tml.Label.Sid = &IL_LOW; tml.Label.Attributes = SE_GROUP_INTEGRITY;
        ok = ok && SetTokenInformation(t, TokenIntegrityLevel, &tml, sizeof(tml) + slen(&IL_LOW));
        check("SetTokenInformation(IntegrityLevel = low) on a copy", ok, 0, GetLastError());
        tml.Label.Sid = &IL_MED;
        check("SetTokenInformation(raise to medium) refused, 1314", !SetTokenInformation(t, TokenIntegrityLevel, &tml, sizeof(tml) + slen(&IL_MED)) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD, 0, GetLastError());
        {   BYTE buf[64]; DWORD n; ok = GetTokenInformation(t, TokenIntegrityLevel, buf, sizeof(buf), &n);
            check("TokenIntegrityLevel reads back low", ok && EqualSid(*(PSID *)buf, &IL_LOW), 0, 0); }
        low = imp_of(t); CloseHandle(t);
    }
    {   HANDLE i1 = imp_of(rnull), i2 = imp_of(rusers), i3 = imp_of(wr), i4 = imp_of(deny);
        CloseHandle(rnull); CloseHandle(rusers); CloseHandle(wr); CloseHandle(deny); rnull = i1; rusers = i2; wr = i3; deny = i4; }

    /* --- privileges: an administrator token; DISABLE_MAX_PRIVILEGE keeps only SeChangeNotifyPrivilege --- */
    {   BYTE buf[600]; DWORD n = 0; TOKEN_PRIVILEGES *tp = (TOKEN_PRIVILEGES *)buf; HANDLE dm = NULL; DWORD i, cn = 0;
        ok = GetTokenInformation(me, TokenPrivileges, buf, sizeof(buf), &n);
        for (i = 0; ok && i < tp->PrivilegeCount; i++) if (tp->Privileges[i].Luid.LowPart == 23 && (tp->Privileges[i].Attributes & 2)) cn = 1;
        check("process token: administrator privileges, SeChangeNotify enabled", ok && tp->PrivilegeCount >= 20 && cn, ok ? tp->PrivilegeCount : 0, n);
        ok = CreateRestrictedToken(me, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &dm);
        ok = ok && GetTokenInformation(dm, TokenPrivileges, buf, sizeof(buf), &n);
        check("DISABLE_MAX_PRIVILEGE: only SeChangeNotifyPrivilege left", ok && tp->PrivilegeCount == 1 && tp->Privileges[0].Luid.LowPart == 23, ok ? tp->PrivilegeCount : 0, 0);
        {   TOKEN_PRIVILEGES nw; nw.PrivilegeCount = 1; nw.Privileges[0].Luid.LowPart = 20; nw.Privileges[0].Luid.HighPart = 0; nw.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            SetLastError(0); ok = AdjustTokenPrivileges(dm, FALSE, &nw, 0, NULL, NULL);
            check("AdjustTokenPrivileges(SeDebug) on it: ERROR_NOT_ALL_ASSIGNED", ok && GetLastError() == ERROR_NOT_ALL_ASSIGNED, ok, GetLastError()); }
        if (dm) CloseHandle(dm);
    }
    /* --- AddMandatoryAce (documented layout: type 0x11, policy mask, label SID) --- */
    {   BYTE acl[64]; typedef BOOL (WINAPI *T_AMA)(PACL, DWORD, DWORD, DWORD, PSID);
        T_AMA ama = (T_AMA)GetProcAddress(GetModuleHandleA("advapi32.dll"), "AddMandatoryAce");
        ok = InitializeAcl((PACL)acl, sizeof(acl), ACL_REVISION) && ama && ama((PACL)acl, ACL_REVISION, 0, 1, &IL_LOW);
        check("AddMandatoryAce(low, no-write-up): one ACE of type 0x11", ok && ((ACL *)acl)->AceCount == 1 && acl[8] == 0x11 && *(DWORD *)(acl + 12) == 1, ok, GetLastError());
        check("AddMandatoryAce with a non-label SID: ERROR_INVALID_SID", ama && !ama((PACL)acl, ACL_REVISION, 0, 1, &USERS) && GetLastError() == ERROR_INVALID_SID, 0, GetLastError());
    }
    /* --- AccessCheck rules --- */
    sd = sd_make(g_me, NULL, 1, NULL);
    check("NULL DACL: full token gets write", ac(full, &sd, FW, &got, &err), got, err);
    check("NULL DACL: NULL-SID restricted token also gets write", ac(rnull, &sd, FW, &got, &err), got, err);
    acl_init(&a); sd = sd_make(g_me, acl_done(&a), 1, NULL);
    check("empty DACL: read denied", !ac(full, &sd, FR, &got, &err) && err == ERROR_ACCESS_DENIED, got, err);
    check("empty DACL: owner still gets READ_CONTROL|WRITE_DAC", ac(full, &sd, READ_CONTROL | WRITE_DAC, &got, &err), got, err);
    acl_init(&a); ace(&a, 0, 0, READ_CONTROL, &OWNERRIGHTS); sd = sd_make(g_me, acl_done(&a), 1, NULL);
    check("OWNER RIGHTS ACE: owner loses implicit WRITE_DAC", !ac(full, &sd, WRITE_DAC, &got, &err), got, err);
    acl_init(&a); ace(&a, 0, 0, FR, &USERS); sd = sd_make(&ADMINS, acl_done(&a), 1, NULL);
    check("allow Users read: read granted", ac(full, &sd, FR, &got, &err), got, err);
    check("allow Users read: write denied", !ac(full, &sd, FW, &got, &err), got, err);
    check("owner Administrators (in the token): MAXIMUM_ALLOWED = read + owner's WRITE_DAC", ac(full, &sd, MAXIMUM_ALLOWED, &got, &err) && got == (FR | WRITE_DAC), got, err);
    sd = sd_make(&SYSTEMSID, a.buf, 1, NULL);
    check("owner SYSTEM (not in the token): MAXIMUM_ALLOWED = read rights only", ac(full, &sd, MAXIMUM_ALLOWED, &got, &err) && got == FR, got, err);
    acl_init(&a); ace(&a, 1, 0, FILE_WRITE_DATA, &EVERYONE); ace(&a, 0, 0, 0x1F01FF, &USERS); sd = sd_make(&ADMINS, acl_done(&a), 1, NULL);
    check("deny Everyone write, then allow Users all: write denied", !ac(full, &sd, FW, &got, &err), got, err);
    check("deny Everyone write, then allow Users all: read granted", ac(full, &sd, FR, &got, &err), got, err);
    acl_init(&a); ace(&a, 0, 0, 0x1F01FF, &USERS); ace(&a, 1, 0, FILE_WRITE_DATA, &EVERYONE); sd = sd_make(&ADMINS, acl_done(&a), 1, NULL);
    check("allow Users all, then deny Everyone write: write granted (order)", ac(full, &sd, FW, &got, &err), got, err);
    acl_init(&a); ace(&a, 0, 0x08, 0x1F01FF, &USERS); sd = sd_make(&ADMINS, acl_done(&a), 1, NULL);
    check("INHERIT_ONLY ACE does not grant", !ac(full, &sd, FR, &got, &err), got, err);
    acl_init(&a); ace(&a, 0, 0, 0x1F01FF, g_me); ace(&a, 0, 0, FR, &USERS); sd = sd_make(&ADMINS, acl_done(&a), 1, NULL);
    check("restricted (Users): read granted (both passes)", ac(rusers, &sd, FR, &got, &err), got, err);
    check("restricted (Users): write denied (second pass only read)", !ac(rusers, &sd, FW, &got, &err), got, err);
    check("restricted (NULL SID): read denied", !ac(rnull, &sd, FR, &got, &err), got, err);
    check("WRITE_RESTRICTED (NULL SID): read granted", ac(wr, &sd, FR, &got, &err), got, err);
    check("WRITE_RESTRICTED (NULL SID): write denied", !ac(wr, &sd, FW, &got, &err), got, err);
    acl_init(&a); ace(&a, 0, 0, FR, &USERS); sd = sd_make(&ADMINS, acl_done(&a), 1, NULL);
    check("deny-only Users: allow-Users ACE ignored", !ac(deny, &sd, FR, &got, &err), got, err);
    acl_init(&a); ace(&a, 1, 0, FR, &USERS); ace(&a, 0, 0, FR, &EVERYONE); sd = sd_make(&ADMINS, acl_done(&a), 1, NULL);
    check("deny-only Users: deny-Users ACE still applies", !ac(deny, &sd, FR, &got, &err), got, err);
    {   ACLB s; BYTE *sacl; acl_init(&a); ace(&a, 0, 0, 0x1F01FF, &EVERYONE);
        sd = sd_make(&ADMINS, acl_done(&a), 1, NULL);
        check("low token, no label (medium): read granted", ac(low, &sd, FR, &got, &err), got, err);
        check("low token, no label (medium): write denied (no write up)", !ac(low, &sd, FW, &got, &err), got, err);
        acl_init(&s); ace(&s, 0x11, 0, 1, &IL_LOW); sacl = acl_done(&s);
        sd = sd_make(&ADMINS, a.buf, 1, sacl);
        check("low token, low label: write granted", ac(low, &sd, FW, &got, &err), got, err);
        acl_init(&s); ace(&s, 0x11, 0, 3, &IL_MED); sacl = acl_done(&s);
        sd = sd_make(&ADMINS, a.buf, 1, sacl);
        check("low token, medium label no-read-up: read denied", !ac(low, &sd, FR, &got, &err), got, err);
    }
    {   BYTE ps[64]; DWORD psl = sizeof(ps), g; BOOL st;
        acl_init(&a); ace(&a, 0, 0, FR, &USERS); sd = sd_make(&ADMINS, acl_done(&a), 1, NULL);
        check("AccessCheck with a primary token: 1309", !AccessCheck(&sd, me, FR, &FM, (PPRIVILEGE_SET)ps, &psl, &g, &st) && GetLastError() == ERROR_NO_IMPERSONATION_TOKEN, 0, GetLastError());
        check("AccessCheck with GENERIC_READ unmapped: 1798", !AccessCheck(&sd, full, GENERIC_READ, &FM, (PPRIVILEGE_SET)ps, &psl, &g, &st) && GetLastError() == ERROR_GENERIC_NOT_MAPPED, 0, GetLastError());
    }
    /* --- membership --- */
    check("CheckTokenMembership(full, Users) = TRUE", CheckTokenMembership(full, &USERS, &b) && b, 0, 0);
    check("CheckTokenMembership(restricted NULL SID, Users) = FALSE", CheckTokenMembership(rnull, &USERS, &b) && !b, 0, 0);
    check("CheckTokenMembership(deny-only Users, Users) = FALSE", CheckTokenMembership(deny, &USERS, &b) && !b, 0, 0);
    /* --- impersonation changes what this thread may do --- */
    {   HANDLE f, t = NULL;
        check("ImpersonateLoggedOnUser(restricted NULL SID)", ImpersonateLoggedOnUser(rnull), 0, GetLastError());
        f = CreateFileA("C:\\WINDOWS\\WIN.INI", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        check("  impersonating: CreateFile(WIN.INI) denied with 5", f == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED, (DWORD)f, GetLastError());
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
        check("  impersonating: OpenThreadToken gives a token", OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t), 0, GetLastError());
        if (t) CloseHandle(t);
        check("RevertToSelf", RevertToSelf(), 0, GetLastError());
        f = CreateFileA("C:\\WINDOWS\\WIN.INI", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        check("  reverted: CreateFile(WIN.INI) works again", f != INVALID_HANDLE_VALUE, (DWORD)f, GetLastError());
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
        t = NULL;
        check("  reverted: OpenThreadToken = ERROR_NO_TOKEN", !OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t) && GetLastError() == ERROR_NO_TOKEN, 0, GetLastError());
    }
    fprintf(lg, "== %d passed, %d failed\n", pass, failn);
    fclose(lg);
    return failn;
}
