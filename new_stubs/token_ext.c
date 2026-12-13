/*
 * token_ext.c - M5 / S1: real access tokens and NT's access check for Windows 98 (KexNG\SandboxEnforce=1).
 *
 * Windows 98 has one user and no security: until now kexnt answered every token call with a placeholder
 * (0xCAFE) and "success", so CreateRestrictedToken, SetTokenInformation(integrity) or CreateProcessAsUser said
 * they worked while the child ran with every right (probes/sbxprobe.c, M5 S0). With HKLM\Software\KernelEx\KexNG
 * SandboxEnforce=1 this file makes them real:
 *   - A token is a kexnt object behind a real kernel handle (an unnamed event, so CloseHandle / DuplicateHandle /
 *     inheritance work). Its contents live in a small shared table (all processes see the same token): user and
 *     group attributes (enabled / deny-only), restricting SIDs, privileges, integrity level, default DACL, type.
 *   - Each process has a primary token (the one user's full token unless CreateProcessAsUser gave it another, or
 *     it was started by a process that had one), each thread may impersonate (SetThreadToken,
 *     ImpersonateLoggedOnUser, RevertToSelf) - also from another process, as Chromium's broker does for the
 *     suspended main thread of a target.
 *   - kex_ac_check() is NT's access check as documented (AccessCheck, "How DACLs Control Access to an Object",
 *     mandatory integrity control): generic mapping, owner rights, ordered allow/deny ACEs with deny-only SIDs, a
 *     second pass over the restricting SIDs (write access only for WRITE_RESTRICTED tokens), the object's mandatory
 *     label (default medium, no-write-up) and MAXIMUM_ALLOWED.
 *   - Objects: named kernel objects keep the security descriptor their creator gave (or the creator's default
 *     DACL); processes are protected by the default DACL and integrity level of their own token. Files and the
 *     registry have no ACLs on Windows 98 (FAT, 98 registry): they get ONE fixed descriptor (SYSTEM,
 *     Administrators and Users full access, medium label) - exactly what the single 98 user can do anyway, so a
 *     normal token is unaffected and a restricted or low-integrity token is refused as on NT. Network access is
 *     checked against Everyone read/write (NT's \Device\Afd).
 * Checks run only in processes whose primary or impersonation token is not the full default token (a sandboxed
 * process). Everything else - Windows 9x programs, modern programs without a sandbox - takes the old path; with
 * SandboxEnforce=0 (the default) nothing here runs at all and the old placeholder answers stay.
 * The shared table is writable by every process: KXSBX.VXD (M5 S3) protects it later; until then this layer is
 * enforcement against well-behaved and generic code, not an isolation boundary.
 * Written from the documentation only.
 */
#include "kexnt_common.h"

void *kex_handle_obj(HANDLE h);                         /* procspawn_ext.c */
DWORD KEXAPI kex_GetThreadId(HANDLE thread);            /* chrome_ext.c: raw Windows 98 thread id */
DWORD KEXAPI kex_GetProcessIdOfThread(HANDLE thread);   /* chrome_ext.c: NT-style id */
DWORD kex_process_id(HANDLE process);                   /* chrome_ext.c: raw Windows 98 process id */
DWORD kex_pid_real(DWORD id);                           /* pid_ext.c */
FARPROC kex_prev_impl(const char *dll, const char *name);
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);

/* ---------------------------------------------------------------- switch */
static LONG g_on = -1;
int kex_tok_on(void)
{
    if (g_on < 0) {
        HKEY k; DWORD v = 0, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
            if (RegQueryValueExA(k, "SandboxEnforce", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 0;
            RegCloseKey(k);
        }
        g_on = v != 0 && kex_is_win9x();
    }
    return (int)g_on;
}

/* ---------------------------------------------------------------- SIDs (the one user, as secsid_ext.c) */
#define SIDMAX 68
typedef struct { BYTE rev, n, auth[6]; DWORD sub[15]; } TSID;
static DWORD tsid_len(const void *p) { return 8 + 4 * ((const BYTE *)p)[1]; }
static BOOL tsid_ok(const void *p)
{
    const BYTE *s = (const BYTE *)p;
    return p && !IsBadReadPtr(p, 8) && s[0] == 1 && s[1] <= 15 && !IsBadReadPtr(p, 8 + 4 * s[1]);
}
static BOOL tsid_eq(const void *a, const void *b) { return a && b && tsid_len(a) == tsid_len(b) && !memcmp(a, b, tsid_len(a)); }
static void tsid_mk(TSID *s, DWORD auth, int n, DWORD a, DWORD b, DWORD c, DWORD d, DWORD e)
{
    s->rev = 1; s->n = (BYTE)n; memset(s->auth, 0, 6); s->auth[5] = (BYTE)auth;
    s->sub[0] = a; s->sub[1] = b; s->sub[2] = c; s->sub[3] = d; s->sub[4] = e;
}
#define NG 6
static void sid_user(TSID *s) { tsid_mk(s, 5, 5, 21, 0, 0, 0, 1000); }
static void sid_group(int i, TSID *s)
{
    switch (i) {
    case 0: tsid_mk(s, 1, 1, 0, 0, 0, 0, 0); break;                 /* Everyone */
    case 1: tsid_mk(s, 5, 2, 32, 544, 0, 0, 0); break;              /* BUILTIN\Administrators */
    case 2: tsid_mk(s, 5, 2, 32, 545, 0, 0, 0); break;              /* BUILTIN\Users */
    case 3: tsid_mk(s, 5, 1, 4, 0, 0, 0, 0); break;                 /* INTERACTIVE */
    case 4: tsid_mk(s, 5, 1, 11, 0, 0, 0, 0); break;                /* Authenticated Users */
    default: tsid_mk(s, 5, 3, 5, 0, 1000, 0, 0); break;             /* logon session */
    }
}
static const DWORD g_gattr_default[NG] = { 7, 0xF, 7, 7, 7, 0xC0000007 };
#define G_ENABLED   0x00000004UL
#define G_DENYONLY  0x00000010UL

/* ---------------------------------------------------------------- token contents (shared) */
#define TMAX_RS   8
#define TMAX_PRIV 8
#define TDACL     448
#define TF_WRITE_RESTRICTED 1
#define TF_SANDBOX_INERT    2
#define IL_UNTRUSTED 0x0000
#define IL_LOW       0x1000
#define IL_MEDIUM    0x2000
#define IL_HIGH      0x3000
#define IL_SYSTEM    0x4000
typedef struct {
    LONG  refs;                       /* handle map entries + process entries + thread entries */
    DWORD id, modid;
    DWORD type;                       /* 1 primary, 2 impersonation */
    DWORD implevel;                   /* SECURITY_IMPERSONATION_LEVEL */
    DWORD flags;
    DWORD il, mpolicy;                /* integrity RID, TOKEN_MANDATORY_POLICY */
    DWORD user_attr;
    DWORD gattr[NG];
    DWORD nrs; BYTE rs[TMAX_RS][SIDMAX];
    DWORD npriv; LUID_AND_ATTRIBUTES priv[TMAX_PRIV];
    DWORD dacl_len; BYTE dacl[TDACL]; /* default DACL; 0 = none */
} TOK;

typedef struct { DWORD pid; LONG slot; DWORD restricted; } TPROC;   /* primary token of a process */
typedef struct { DWORD tid, pid; LONG slot; } TTHR;                  /* impersonation token of a thread */
typedef struct { void *obj; LONG slot; } THND;                       /* token handle (kernel object) -> token */
#define OSD_DACL 192
typedef struct { void *obj; DWORD type, il, ilpol, dacl_len; BYTE dacl[OSD_DACL]; } TOSD;   /* named object -> its DACL */

#define NSLOT 48
#define NPROC 128
#define NTHR  192
#define NHND  384
#define NOSD  96
typedef struct {
    DWORD magic, gen, next_id;
    TOK   slot[NSLOT];
    TPROC proc[NPROC];
    TTHR  thr[NTHR];
    THND  hnd[NHND];
    TOSD  osd[NOSD];
} TTAB;
#define TTAB_MAGIC 0x4B58544BUL       /* 'KXTK' */

static TTAB *g_t; static HANDLE g_tmtx; static LONG g_tinit;
static TTAB *tab(void)
{
    if (g_t) return g_t;
    if (!kex_tok_on()) return NULL;
    if (InterlockedCompareExchange(&g_tinit, 1, 0) == 0) {
        HANDLE m;
        g_tmtx = CreateMutexA(NULL, FALSE, "KXTOKEN_LOCK");
        m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(TTAB), "KXTOKEN_TABLE");
        if (m && g_tmtx) {
            TTAB *t = (TTAB *)MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0);   /* mapping kept for the process's life */
            if (t) {
                WaitForSingleObject(g_tmtx, INFINITE);
                if (t->magic != TTAB_MAGIC) { memset(t, 0, sizeof(*t)); t->magic = TTAB_MAGIC; t->next_id = 0x1000; }
                ReleaseMutex(g_tmtx);
                g_t = t;
            }
        }
        InterlockedExchange(&g_tinit, 2);
    } else while (g_tinit == 1) Sleep(0);
    return g_t;
}
static void tlock(void) { WaitForSingleObject(g_tmtx, INFINITE); }
static void tunlock(void) { ReleaseMutex(g_tmtx); }
static void bump(void) { g_t->gen++; }   /* process/thread token entries changed: processes recheck whether they are restricted */

static void tok_default(TOK *k)
{
    int i;
    memset(k, 0, sizeof(*k));
    k->type = 1; k->implevel = 2; k->il = IL_HIGH; k->mpolicy = 1; k->user_attr = 0;
    for (i = 0; i < NG; i++) k->gattr[i] = g_gattr_default[i];
}
/* the full default token: nothing to enforce */
static BOOL tok_full(const TOK *k)
{
    int i;
    if (k->nrs || k->il < IL_HIGH || (k->user_attr & G_DENYONLY)) return FALSE;
    for (i = 0; i < NG; i++) if ((k->gattr[i] & G_DENYONLY) || !(k->gattr[i] & G_ENABLED)) return FALSE;
    return TRUE;
}

/* lock held for all of these */
static LONG slot_new(const TOK *from)
{
    LONG i;
    for (i = 0; i < NSLOT; i++) if (g_t->slot[i].refs <= 0) {
        if (from) g_t->slot[i] = *from; else tok_default(&g_t->slot[i]);
        g_t->slot[i].refs = 0; g_t->slot[i].id = g_t->next_id++; g_t->slot[i].modid = g_t->slot[i].id;
        return i;
    }
    return -1;
}
static void slot_ref(LONG s) { if (s >= 0) g_t->slot[s].refs++; }
static void slot_unref(LONG s) { if (s >= 0 && g_t->slot[s].refs > 0) g_t->slot[s].refs--; }
static TPROC *proc_find(DWORD pid) { int i; for (i = 0; i < NPROC; i++) if (g_t->proc[i].pid == pid) return &g_t->proc[i]; return NULL; }
static TTHR *thr_find(DWORD tid) { int i; for (i = 0; i < NTHR; i++) if (g_t->thr[i].tid == tid) return &g_t->thr[i]; return NULL; }
static THND *hnd_find(void *o) { int i; for (i = 0; i < NHND; i++) if (g_t->hnd[i].obj == o) return &g_t->hnd[i]; return NULL; }   /* o = NULL: a free entry */
static BOOL pid_alive(DWORD pid)
{
    HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, pid); DWORD w;
    if (!h) return FALSE;
    w = WaitForSingleObject(h, 0); CloseHandle(h);
    return w != WAIT_OBJECT_0;
}
/* table full: drop entries of processes that are gone (ended without kexnt's detach: crash box, End Task) */
static void gc(void)
{
    int i;
    for (i = 0; i < NPROC; i++) if (g_t->proc[i].pid && !pid_alive(g_t->proc[i].pid)) { slot_unref(g_t->proc[i].slot); memset(&g_t->proc[i], 0, sizeof(TPROC)); }
    for (i = 0; i < NTHR; i++) if (g_t->thr[i].tid && !pid_alive(g_t->thr[i].pid)) { slot_unref(g_t->thr[i].slot); memset(&g_t->thr[i], 0, sizeof(TTHR)); }
    for (i = 0; i < NHND; i++) {
        BYTE *o = (BYTE *)g_t->hnd[i].obj;
        if (o && (IsBadReadPtr(o, 4) || o[0] != 2 || *(WORD *)(o + 2) == 0)) { slot_unref(g_t->hnd[i].slot); memset(&g_t->hnd[i], 0, sizeof(THND)); }
    }
    bump();
}
static TPROC *proc_add(DWORD pid, LONG slot)
{
    TPROC *p = proc_find(pid);
    if (!p) { p = proc_find(0); if (!p) { gc(); p = proc_find(0); } }
    if (!p) return NULL;
    if (p->pid) slot_unref(p->slot);
    p->pid = pid; p->slot = slot; slot_ref(slot);
    p->restricted = !tok_full(&g_t->slot[slot]);
    bump();
    return p;
}
static void proc_refresh(LONG slot)   /* a token changed: processes using it may now be restricted */
{
    int i; BOOL r = !tok_full(&g_t->slot[slot]);
    for (i = 0; i < NPROC; i++) if (g_t->proc[i].pid && g_t->proc[i].slot == slot) g_t->proc[i].restricted = r;
    bump();
}

/* ---------------------------------------------------------------- token handles */
static HANDLE hnd_new(LONG slot)     /* lock held */
{
    HANDLE h; void *o; THND *e;
    if (slot < 0) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    if (!(e = hnd_find(NULL))) { gc(); e = hnd_find(NULL); }
    if (!e) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    if (!(h = CreateEventA(NULL, TRUE, FALSE, NULL))) return NULL;
    if (!(o = kex_handle_obj(h))) { CloseHandle(h); SetLastError(ERROR_INVALID_HANDLE); return NULL; }
    e->obj = o; e->slot = slot; slot_ref(slot);
    return h;
}
static LONG proc_slot_or_new(DWORD pid)   /* lock held: the process's token, created (full) if it has none */
{
    TPROC *p = proc_find(pid); LONG s;
    if (p) return p->slot;
    if ((s = slot_new(NULL)) < 0) { gc(); s = slot_new(NULL); }
    if (s < 0) return -1;
    if (!proc_add(pid, s)) return -1;
    return s;
}
/* pseudo handles: GetCurrentProcessToken (-4), GetCurrentThreadToken (-5), GetCurrentThreadEffectiveToken (-6) */
static LONG slot_of(HANDLE h)       /* lock held; -1 = not a kexnt token */
{
    THND *e; TTHR *t;
    if (h == (HANDLE)(LONG_PTR)-4) return proc_slot_or_new(GetCurrentProcessId());
    if (h == (HANDLE)(LONG_PTR)-5) { t = thr_find(GetCurrentThreadId()); return t ? t->slot : -1; }
    if (h == (HANDLE)(LONG_PTR)-6) { t = thr_find(GetCurrentThreadId()); return t ? t->slot : proc_slot_or_new(GetCurrentProcessId()); }
    if (!h || h == INVALID_HANDLE_VALUE) return -1;
    {   void *o = kex_handle_obj(h); if (!o) return -1; e = hnd_find(o); }
    return e ? e->slot : -1;
}
/* is h a kexnt token handle? (callers use the old placeholder path otherwise) */
int kex_tok_is(HANDLE h)
{
    LONG s;
    if (!tab()) return 0;
    tlock(); s = slot_of(h); tunlock();
    return s >= 0;
}
/* CloseHandle (sec_ext.c): the last handle of a token object is going away */
void kex_tok_close(HANDLE h)
{
    BYTE *o; THND *e;
    if (!g_t) return;
    if (!(o = (BYTE *)kex_handle_obj(h)) || IsBadReadPtr(o, 4) || *(WORD *)(o + 2) > 1) return;
    tlock();
    if ((e = hnd_find(o)) != NULL) { slot_unref(e->slot); memset(e, 0, sizeof(*e)); }
    {   int i; for (i = 0; i < NOSD; i++) if (g_t->osd[i].obj == o) memset(&g_t->osd[i], 0, sizeof(TOSD)); }
    tunlock();
}
void kex_tok_close_obj(void *o)   /* a named object's last handle: forget its descriptor */
{
    int i;
    if (!g_t || !o) return;
    tlock(); for (i = 0; i < NOSD; i++) if (g_t->osd[i].obj == o) memset(&g_t->osd[i], 0, sizeof(TOSD)); tunlock();
}

/* ---------------------------------------------------------------- effective token of the calling thread */
static DWORD g_seen_gen = 0xFFFFFFFF; static int g_active;
/* 1 = this thread runs with a token that is not the full default one: checks apply */
int kex_tok_active(void)
{
    TTHR *t; TPROC *p; int a;
    if (!tab()) return 0;
    if (g_t->gen == g_seen_gen && !g_active) return 0;          /* unchanged table, this process unrestricted */
    tlock();
    p = proc_find(GetCurrentProcessId());
    a = p && p->restricted;
    if (!a) { int i; DWORD me = GetCurrentProcessId(); for (i = 0; i < NTHR; i++) if (g_t->thr[i].tid && g_t->thr[i].pid == me) { a = 1; break; } }
    g_active = a; g_seen_gen = g_t->gen;
    if (a) {
        t = thr_find(GetCurrentThreadId());
        a = t ? !tok_full(&g_t->slot[t->slot]) : (p && p->restricted);
    }
    tunlock();
    return a;
}
static void effective(TOK *out)
{
    TTHR *t; TPROC *p;
    tlock();
    if ((t = thr_find(GetCurrentThreadId())) != NULL) *out = g_t->slot[t->slot];
    else if ((p = proc_find(GetCurrentProcessId())) != NULL) *out = g_t->slot[p->slot];
    else tok_default(out);
    tunlock();
}

/* ---------------------------------------------------------------- security descriptors */
typedef struct { BYTE rev, sbz; WORD ctl; void *owner, *group, *sacl, *dacl; } ASD;   /* absolute */
typedef struct { BYTE rev, sbz; WORD ctl; DWORD owner, group, sacl, dacl; } RSD;      /* self-relative */
#define SE_DACL_PRESENT_K  0x0004
#define SE_SACL_PRESENT_K  0x0010
#define SE_SELF_RELATIVE_K 0x8000
static BOOL sd_parts(const void *sd, const BYTE **owner, const BYTE **dacl, BOOL *dpresent, const BYTE **sacl)
{
    const ASD *a = (const ASD *)sd; const RSD *r = (const RSD *)sd;
    *owner = NULL; *dacl = NULL; *sacl = NULL; *dpresent = FALSE;
    if (!sd || IsBadReadPtr(sd, 20) || a->rev != 1) return FALSE;
    if (a->ctl & SE_SELF_RELATIVE_K) {
        if (r->owner) *owner = (const BYTE *)sd + r->owner;
        if ((a->ctl & SE_DACL_PRESENT_K) && r->dacl) *dacl = (const BYTE *)sd + r->dacl;
        if ((a->ctl & SE_SACL_PRESENT_K) && r->sacl) *sacl = (const BYTE *)sd + r->sacl;
    } else {
        *owner = (const BYTE *)a->owner;
        if (a->ctl & SE_DACL_PRESENT_K) *dacl = (const BYTE *)a->dacl;
        if (a->ctl & SE_SACL_PRESENT_K) *sacl = (const BYTE *)a->sacl;
    }
    *dpresent = (a->ctl & SE_DACL_PRESENT_K) != 0;
    if (*owner && !tsid_ok(*owner)) *owner = NULL;
    if (*dacl && (IsBadReadPtr(*dacl, 8) || IsBadReadPtr(*dacl, *(const WORD *)(*dacl + 2)))) return FALSE;
    if (*sacl && (IsBadReadPtr(*sacl, 8) || IsBadReadPtr(*sacl, *(const WORD *)(*sacl + 2)))) *sacl = NULL;
    return TRUE;
}
static DWORD acl_size(const BYTE *acl) { return acl ? *(const WORD *)(acl + 2) : 0; }

/* the object's mandatory label: (RID, policy); none = medium, no-write-up */
static void label_of(const BYTE *sacl, DWORD *il, DWORD *pol)
{
    WORD n, i; const BYTE *ace;
    *il = IL_MEDIUM; *pol = 1;
    if (!sacl) return;
    n = *(const WORD *)(sacl + 4); ace = sacl + 8;
    for (i = 0; i < n; i++) {
        WORD sz = *(const WORD *)(ace + 2);
        if (sz < 8 || ace + sz > sacl + acl_size(sacl)) return;
        if (ace[0] == 0x11 && sz >= 8 + 12) {                     /* SYSTEM_MANDATORY_LABEL_ACE */
            const BYTE *sid = ace + 8;
            if (sid[1] >= 1) { *il = *(const DWORD *)(sid + 8 + 4 * (sid[1] - 1)); *pol = *(const DWORD *)(ace + 4) & 7; }
            return;
        }
        ace += sz;
    }
}

typedef struct { DWORD r, w, x, a; } MAPPING;
static DWORD map_generic(DWORD m, const MAPPING *g)
{
    if (m & GENERIC_READ) m |= g->r;
    if (m & GENERIC_WRITE) m |= g->w;
    if (m & GENERIC_EXECUTE) m |= g->x;
    if (m & GENERIC_ALL) m |= g->a;
    return m & ~(GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL);
}

/* one pass over the DACL for a set of SIDs. normal pass: user + groups with their attributes; restricted pass: the
 * restricting SIDs, all enabled. Returns the rights granted (of 'want', or all grantable for MAXIMUM_ALLOWED). */
static BOOL sid_in(const TOK *k, int restricted_pass, const BYTE *sid, BOOL for_deny)
{
    TSID s; int i;
    if (restricted_pass) {
        for (i = 0; i < (int)k->nrs; i++) if (tsid_eq(k->rs[i], sid)) return TRUE;
        return FALSE;
    }
    sid_user(&s);
    if (tsid_eq(&s, sid)) return for_deny || !(k->user_attr & G_DENYONLY);
    for (i = 0; i < NG; i++) {
        sid_group(i, &s);
        if (!tsid_eq(&s, sid)) continue;
        if (for_deny) return (k->gattr[i] & (G_ENABLED | G_DENYONLY)) != 0;
        return (k->gattr[i] & G_ENABLED) && !(k->gattr[i] & G_DENYONLY);
    }
    return FALSE;
}
static DWORD dacl_pass(const TOK *k, int rp, const BYTE *owner, const BYTE *dacl, BOOL dpresent, DWORD want, BOOL maxall, const MAPPING *g)
{
    DWORD granted = 0, denied = 0, remaining = want; WORD n, i; const BYTE *ace; BOOL owner_rights_ace = FALSE;
    TSID ownr; tsid_mk(&ownr, 3, 1, 4, 0, 0, 0, 0);               /* OWNER RIGHTS */
    if (!dpresent || !dacl) return maxall ? g->a | ACCESS_SYSTEM_SECURITY | MAXIMUM_ALLOWED : want;   /* NULL DACL: all */
    n = *(const WORD *)(dacl + 4);
    for (ace = dacl + 8, i = 0; i < n; i++) {                      /* is there an OWNER RIGHTS ACE? */
        WORD sz = *(const WORD *)(ace + 2);
        if (sz < 8 || ace + sz > dacl + acl_size(dacl)) break;
        if ((ace[0] == 0 || ace[0] == 1) && sz >= 8 + 12 && tsid_eq(ace + 8, &ownr)) owner_rights_ace = TRUE;
        ace += sz;
    }
    if (owner && !owner_rights_ace && sid_in(k, rp, owner, TRUE)) {
        DWORD o = READ_CONTROL | WRITE_DAC;
        granted |= o; remaining &= ~o;
    }
    for (ace = dacl + 8, i = 0; i < n; i++) {
        WORD sz = *(const WORD *)(ace + 2); DWORD mask; const BYTE *sid;
        if (sz < 8 || ace + sz > dacl + acl_size(dacl)) break;
        if (ace[1] & 0x08) { ace += sz; continue; }                /* INHERIT_ONLY_ACE */
        mask = map_generic(*(const DWORD *)(ace + 4), g);
        switch (ace[0]) {
        case 0: case 1: sid = ace + 8; break;                      /* ACCESS_ALLOWED / ACCESS_DENIED */
        case 5: case 6: {                                          /* object ACEs: SID after the GUIDs */
            DWORD f = *(const DWORD *)(ace + 8); sid = ace + 12 + ((f & 1) ? 16 : 0) + ((f & 2) ? 16 : 0); break; }
        default: ace += sz; continue;                              /* callback, audit, label, ...: not access */
        }
        if (sid + 8 > ace + sz) { ace += sz; continue; }
        if (ace[0] == 0 || ace[0] == 5) {
            if (sid_in(k, rp, sid, FALSE)) {
                if (maxall) granted |= mask & ~denied;
                else { granted |= mask & remaining; remaining &= ~mask; }
            }
        } else if (sid_in(k, rp, sid, TRUE)) {
            if (maxall) denied |= mask & ~granted;
            else if (mask & remaining) return granted & ~mask;     /* a deny before the rights were granted */
        }
        if (!maxall && !remaining) break;
        ace += sz;
    }
    return granted;
}

/* NT's access check. sd may be NULL (= nobody restricts it). Returns the granted rights; *ok = access granted. */
static DWORD ac_check(const TOK *k, const void *sd, DWORD desired, const MAPPING *g, BOOL *ok)
{
    const BYTE *owner, *dacl, *sacl; BOOL dpresent, maxall; DWORD want, got, il, pol, rest_mask;
    *ok = FALSE;
    want = map_generic(desired, g);
    maxall = (want & MAXIMUM_ALLOWED) != 0; want &= ~MAXIMUM_ALLOWED;
    if (want & ACCESS_SYSTEM_SECURITY) return 0;                   /* needs SeSecurityPrivilege: no token here has it */
    if (sd) { if (!sd_parts(sd, &owner, &dacl, &dpresent, &sacl)) return 0; }
    else { owner = dacl = sacl = NULL; dpresent = FALSE; }
    got = dacl_pass(k, 0, owner, dacl, dpresent, maxall ? 0 : want, maxall, g);
    if (k->nrs) {                                                  /* restricted token: second pass */
        DWORD r2 = dacl_pass(k, 1, owner, dacl, dpresent, maxall ? 0 : want, maxall, g);
        if (k->flags & TF_WRITE_RESTRICTED) {                      /* only the write rights are restricted */
            rest_mask = g->w | WRITE_DAC | WRITE_OWNER | DELETE;
            rest_mask &= ~(READ_CONTROL | SYNCHRONIZE);
            got = (got & ~rest_mask) | (got & r2 & rest_mask);
        } else got &= r2;
    }
    label_of(sacl, &il, &pol);                                     /* mandatory integrity */
    if ((k->mpolicy & 1) && k->il < il) {
        DWORD deny = 0;
        if (pol & 1) deny |= g->w | WRITE_DAC | WRITE_OWNER | DELETE;
        if (pol & 2) deny |= g->r;
        if (pol & 4) deny |= g->x;
        deny &= ~(READ_CONTROL | SYNCHRONIZE);
        got &= ~deny;
    }
    if (maxall) { *ok = got != 0 && (got & want) == want; return got; }
    *ok = (got & want) == want;
    return got & want;
}

/* ---------------------------------------------------------------- fixed descriptors and mappings */
static const MAPPING M_FILE = { 0x120089, 0x120116, 0x1200A0, 0x1F01FF };
static const MAPPING M_KEY  = { 0x20019, 0x20006, 0x20019, 0xF003F };
static const MAPPING M_PROC = { 0x20410, 0x20BEA, 0x121001, 0x1FFFFF };
static const MAPPING M_EVT  = { 0x20001, 0x20002, 0x100000, 0x1F0003 };
static const MAPPING M_MUT  = { 0x20001, 0x20000, 0x100000, 0x1F0001 };
static const MAPPING M_SEM  = { 0x20001, 0x20002, 0x100000, 0x1F0003 };
static const MAPPING M_SEC  = { 0x20005, 0x20002, 0x20008, 0xF001F };
static const MAPPING *mapping_of(int kind)
{
    switch (kind) {
    case 1: return &M_EVT; case 2: return &M_MUT; case 3: return &M_SEM; case 4: return &M_SEC;
    case 5: return &M_PROC; case 6: return &M_FILE; case 7: return &M_KEY;
    }
    return &M_FILE;
}

/* build an absolute SD with an ACL of (sid, mask) allow entries into buf (>= 300 bytes) */
static void *sd_build(BYTE *buf, const TSID *const *sids, const DWORD *masks, int n, const BYTE *dacl_override)
{
    ASD *sd = (ASD *)buf; BYTE *acl = buf + sizeof(ASD), *p; int i; WORD cnt = 0;
    memset(sd, 0, sizeof(*sd)); sd->rev = 1; sd->ctl = SE_DACL_PRESENT_K;
    if (dacl_override) { sd->dacl = (void *)dacl_override; return sd; }
    p = acl + 8;
    for (i = 0; i < n; i++) {
        DWORD l = tsid_len(sids[i]);
        p[0] = 0; p[1] = 0; *(WORD *)(p + 2) = (WORD)(8 + l); *(DWORD *)(p + 4) = masks[i]; memcpy(p + 8, sids[i], l);
        p += 8 + l; cnt++;
    }
    acl[0] = 2; acl[1] = 0; *(WORD *)(acl + 2) = (WORD)(p - acl); *(WORD *)(acl + 4) = cnt; *(WORD *)(acl + 6) = 0;
    sd->dacl = acl;
    return sd;
}
/* files, registry: SYSTEM, Administrators and Users full access (the one 98 user may do everything) */
static void *sd_fixed(BYTE *buf, int kind)
{
    TSID sys, adm, usr, evr; const TSID *s[3]; DWORD m[3];
    tsid_mk(&sys, 5, 1, 18, 0, 0, 0, 0); sid_group(1, &adm); sid_group(2, &usr); sid_group(0, &evr);
    if (kind == 8) { s[0] = &evr; m[0] = GENERIC_READ | GENERIC_WRITE; return sd_build(buf, s, m, 1, NULL); }   /* network (AFD) */
    s[0] = &sys; s[1] = &adm; s[2] = &usr; m[0] = m[1] = m[2] = GENERIC_ALL;
    return sd_build(buf, s, m, 3, NULL);
}
/* default DACL of a token without one: the user and SYSTEM full access */
static void *sd_default(BYTE *buf, const TOK *creator)
{
    TSID u, sys; const TSID *s[2]; DWORD m[2];
    if (creator && creator->dacl_len) return sd_build(buf, NULL, NULL, 0, creator->dacl);
    sid_user(&u); tsid_mk(&sys, 5, 1, 18, 0, 0, 0, 0); s[0] = &u; s[1] = &sys; m[0] = m[1] = GENERIC_ALL;
    return sd_build(buf, s, m, 2, NULL);
}

static void deny_note(const char *what, DWORD kind, DWORD desired, DWORD got)
{
    static LONG n;
    if (InterlockedIncrement(&n) <= 40) kex_crashnote(what, kind, desired, got, GetCurrentThreadId());
}

/* ---------------------------------------------------------------- checks used by the wrappers
 * kind: 6 file, 7 registry key, 8 network. Returns TRUE = allowed (sets ERROR_ACCESS_DENIED otherwise). */
BOOL kex_tok_check_fixed(int kind, DWORD desired)
{
    TOK k; BYTE b[320]; BOOL ok; DWORD got;
    if (!kex_tok_active()) return TRUE;
    effective(&k);
    got = ac_check(&k, sd_fixed(b, kind), desired ? desired : MAXIMUM_ALLOWED, mapping_of(kind == 8 ? 6 : kind), &ok);
    if (!ok) { deny_note("--- sandbox: access denied (object kind 6 file/7 key/8 net, desired, granted, thread)", kind, desired, got); SetLastError(ERROR_ACCESS_DENIED); }
    return ok;
}
/* a process: its own token's default DACL and integrity label protect it */
BOOL kex_tok_check_process(DWORD real_pid, DWORD desired)
{
    TOK k, tk; BYTE b[TDACL + 64]; BOOL ok; DWORD got; TPROC *p; const MAPPING *g = &M_PROC;
    if (!kex_tok_active()) return TRUE;
    effective(&k);
    tlock();
    p = proc_find(real_pid);
    if (p) tk = g_t->slot[p->slot]; else tok_default(&tk);
    tunlock();
    {   /* the target's label: its own integrity level, no write up and no read up */
        BYTE *sd = (BYTE *)sd_default(b, &tk), sacl[8 + 8 + 12];
        ASD *a = (ASD *)sd;
        sacl[0] = 2; sacl[1] = 0; *(WORD *)(sacl + 2) = sizeof(sacl); *(WORD *)(sacl + 4) = 1; *(WORD *)(sacl + 6) = 0;
        sacl[8] = 0x11; sacl[9] = 0; *(WORD *)(sacl + 10) = 8 + 12; *(DWORD *)(sacl + 12) = 3;
        { TSID l; tsid_mk(&l, 16, 1, tk.il, 0, 0, 0, 0); memcpy(sacl + 16, &l, 12); }
        a->sacl = sacl; a->ctl |= SE_SACL_PRESENT_K;
        got = ac_check(&k, sd, desired, g, &ok);
    }
    if (!ok) { deny_note("--- sandbox: OpenProcess denied (pid, desired, granted, thread)", real_pid, desired, got); SetLastError(ERROR_ACCESS_DENIED); }
    return ok;
}
/* named kernel objects. kind 1 event, 2 mutex, 3 semaphore, 4 section. */
static TOSD *osd_find(void *o) { int i; for (i = 0; i < NOSD; i++) if (g_t->osd[i].obj == o) return &g_t->osd[i]; return NULL; }   /* o = NULL: a free entry */
/* creation of a NEW named object: remember the descriptor its creator gave, or the creator's default DACL */
void kex_tok_object_created(HANDLE h, int kind, LPSECURITY_ATTRIBUTES sa)
{
    void *o; TOSD *e; TOK k; const BYTE *owner, *dacl, *sacl; BOOL dp; BOOL any;
    if (!h || !tab()) return;
    any = sa && sa->lpSecurityDescriptor;
    if (!any && !kex_tok_active()) return;                         /* default descriptor of the full token: nothing to keep */
    if (!(o = kex_handle_obj(h))) return;
    effective(&k);
    tlock();
    if (!(e = osd_find(o)) && !(e = osd_find(NULL))) { tunlock(); return; }
    memset(e, 0, sizeof(*e)); e->obj = o; e->type = (DWORD)kind; e->il = k.il < IL_MEDIUM ? k.il : IL_MEDIUM; e->ilpol = 1;
    if (any && sd_parts(sa->lpSecurityDescriptor, &owner, &dacl, &dp, &sacl)) {
        if (sacl) label_of(sacl, &e->il, &e->ilpol);
        if (!dp || !dacl) e->dacl_len = 0xFFFFFFFF;                /* NULL DACL: everyone */
        else if (acl_size(dacl) <= OSD_DACL) { e->dacl_len = acl_size(dacl); memcpy(e->dacl, dacl, e->dacl_len); }
        else e->dacl_len = 0;                                      /* too big to keep: creator's default */
    }
    if (!e->dacl_len) {
        if (k.dacl_len && k.dacl_len <= OSD_DACL) { e->dacl_len = k.dacl_len; memcpy(e->dacl, k.dacl, k.dacl_len); }
    }
    tunlock();
}
/* opening an existing named object (Open*, or Create* of a name that exists). TRUE = allowed. */
BOOL kex_tok_check_object(HANDLE h, int kind, DWORD desired)
{
    TOK k; TOSD e; BYTE b[TDACL + 64]; void *sd; BOOL ok, have = FALSE; DWORD got; void *o;
    if (!kex_tok_active()) return TRUE;
    if (!(o = kex_handle_obj(h))) return TRUE;
    effective(&k);
    tlock(); { TOSD *p = osd_find(o); if (p && p->type == (DWORD)kind) { e = *p; have = TRUE; } } tunlock();
    if (have && e.dacl_len == 0xFFFFFFFF) sd = NULL;
    else if (have && e.dacl_len) sd = sd_build(b, NULL, NULL, 0, e.dacl);
    else sd = sd_default(b, NULL);
    if (have && sd && e.il != IL_MEDIUM) {                         /* the creator's lower integrity level as the label */
        BYTE l[8 + 8 + 12]; TSID s; ASD *a = (ASD *)sd;
        l[0] = 2; l[1] = 0; *(WORD *)(l + 2) = sizeof(l); *(WORD *)(l + 4) = 1; *(WORD *)(l + 6) = 0;
        l[8] = 0x11; l[9] = 0; *(WORD *)(l + 10) = 8 + 12; *(DWORD *)(l + 12) = e.ilpol;
        tsid_mk(&s, 16, 1, e.il, 0, 0, 0, 0); memcpy(l + 16, &s, 12);
        a->sacl = l; a->ctl |= SE_SACL_PRESENT_K;
        got = ac_check(&k, sd, desired, mapping_of(kind), &ok);
    } else got = ac_check(&k, sd, desired, mapping_of(kind), &ok);
    if (!ok) { deny_note("--- sandbox: named object denied (kind 1 event/2 mutex/3 semaphore/4 section, desired, granted, thread)", kind, desired, got); SetLastError(ERROR_ACCESS_DENIED); }
    return ok;
}

/* ---------------------------------------------------------------- process creation
 * kex_tok_spawn_begin: before CreateProcess. Returns -1 = refused (the token may not execute files), 0 = nothing to do,
 * 1 = the child needs a token: create it suspended and call kex_tok_spawn_end with its raw process id. */
static LONG g_pending_slot = -1; static DWORD g_pending_tid;
int kex_tok_spawn_begin(void)
{
    int want = 0;
    if (!tab()) return 0;
    if (g_pending_tid == GetCurrentThreadId() && g_pending_slot >= 0) want = 1;
    else { TPROC *p; tlock(); p = proc_find(GetCurrentProcessId()); want = p && p->restricted; tunlock(); }   /* NT: the creator's primary token */
    if (!kex_tok_check_fixed(6, FILE_EXECUTE | FILE_READ_DATA | SYNCHRONIZE)) {   /* the image: the caller's effective token */
        if (g_pending_tid == GetCurrentThreadId()) { g_pending_slot = -1; g_pending_tid = 0; }
        return -1;
    }
    return want;
}
void kex_tok_spawn_end(BOOL ok, DWORD child_pid)
{
    LONG s, src = -1;
    if (!g_t) return;
    tlock();
    if (g_pending_tid == GetCurrentThreadId() && g_pending_slot >= 0) { src = g_pending_slot; g_pending_slot = -1; g_pending_tid = 0; }
    else { TPROC *p = proc_find(GetCurrentProcessId()); if (p && p->restricted) src = p->slot; }   /* a child gets its parent's primary token */
    if (ok && child_pid && src >= 0 && (s = slot_new(&g_t->slot[src])) >= 0) {
        g_t->slot[s].type = 1;
        proc_add(child_pid, s);
    }
    tunlock();
}
/* CreateProcessAsUser: the next CreateProcess of this thread uses tok as the child's primary token */
BOOL kex_tok_spawn_as(HANDLE tok)
{
    LONG s;
    if (!tab() || !tok) return FALSE;
    tlock(); s = slot_of(tok);
    if (s >= 0) { g_pending_slot = s; g_pending_tid = GetCurrentThreadId(); }
    tunlock();
    return s >= 0;
}

/* ---------------------------------------------------------------- process / thread end */
void kex_tok_process_exit(void)
{
    int i; DWORD me;
    if (!g_t) return;
    me = GetCurrentProcessId();
    tlock();
    for (i = 0; i < NPROC; i++) if (g_t->proc[i].pid == me) { slot_unref(g_t->proc[i].slot); memset(&g_t->proc[i], 0, sizeof(TPROC)); }
    for (i = 0; i < NTHR; i++) if (g_t->thr[i].pid == me) { slot_unref(g_t->thr[i].slot); memset(&g_t->thr[i], 0, sizeof(TTHR)); }
    bump(); tunlock();
}
void kex_tok_thread_exit(void)
{
    TTHR *t;
    if (!g_t) return;
    tlock();
    if ((t = thr_find(GetCurrentThreadId())) != NULL) { slot_unref(t->slot); memset(t, 0, sizeof(*t)); bump(); }
    tunlock();
}

/* ================================================================ the API (only reached with SandboxEnforce=1) */
static BOOL fail(DWORD e) { SetLastError(e); return FALSE; }

/* OpenProcessToken */
BOOL kex_tok_open_process(HANDLE process, DWORD access, PHANDLE out)
{
    DWORD pid; LONG s; HANDLE h;
    if (!out || IsBadWritePtr(out, sizeof(*out))) return fail(ERROR_NOACCESS);
    pid = (process == GetCurrentProcess() || process == (HANDLE)(LONG_PTR)-1) ? GetCurrentProcessId() : kex_process_id(process);
    if (!pid) return fail(ERROR_INVALID_HANDLE);
    if (pid != GetCurrentProcessId() && !kex_tok_check_process(pid, PROCESS_QUERY_INFORMATION)) return FALSE;
    tlock(); s = proc_slot_or_new(pid); h = s >= 0 ? hnd_new(s) : NULL; tunlock();
    if (!h) return FALSE;
    *out = h; SetLastError(ERROR_SUCCESS);
    return TRUE;
}
/* OpenThreadToken */
BOOL kex_tok_open_thread(HANDLE thread, DWORD access, BOOL as_self, PHANDLE out)
{
    DWORD tid; TTHR *t; HANDLE h = NULL;
    if (out) *out = NULL;
    if (!out) return fail(ERROR_NOACCESS);
    tid = (thread == GetCurrentThread()) ? GetCurrentThreadId() : kex_GetThreadId(thread);
    if (!tid) return fail(ERROR_INVALID_HANDLE);
    tlock();
    if ((t = thr_find(tid)) != NULL) h = hnd_new(t->slot);
    tunlock();
    if (!t) return fail(ERROR_NO_TOKEN);
    if (!h) return FALSE;
    *out = h; SetLastError(ERROR_SUCCESS);
    return TRUE;
}
/* DuplicateTokenEx / DuplicateToken */
BOOL kex_tok_duplicate(HANDLE tok, DWORD access, int implevel, int type, PHANDLE out)
{
    LONG s, d; HANDLE h = NULL;
    if (!out || IsBadWritePtr(out, sizeof(*out))) return fail(ERROR_NOACCESS);
    tlock();
    s = slot_of(tok);
    if (s >= 0 && (d = slot_new(&g_t->slot[s])) >= 0) {
        g_t->slot[d].type = type == 2 ? 2 : 1;
        if (type == 2) g_t->slot[d].implevel = (DWORD)implevel;
        h = hnd_new(d);
    }
    tunlock();
    if (s < 0) return fail(ERROR_INVALID_HANDLE);
    if (!h) return FALSE;
    *out = h; SetLastError(ERROR_SUCCESS);
    return TRUE;
}
/* CreateRestrictedToken */
BOOL kex_tok_restrict(HANDLE tok, DWORD flags, DWORD ndis, const SID_AND_ATTRIBUTES *dis, DWORD ndel,
                      const LUID_AND_ATTRIBUTES *del, DWORD nres, const SID_AND_ATTRIBUTES *res, PHANDLE out)
{
    LONG s, d; HANDLE h = NULL; TOK *k; DWORD i, j; TSID x;
    if (!out || IsBadWritePtr(out, sizeof(*out))) return fail(ERROR_NOACCESS);
    if ((ndis && (!dis || IsBadReadPtr(dis, ndis * sizeof(*dis)))) || (ndel && (!del || IsBadReadPtr(del, ndel * sizeof(*del)))) ||
        (nres && (!res || IsBadReadPtr(res, nres * sizeof(*res))))) return fail(ERROR_INVALID_PARAMETER);
    for (i = 0; i < nres; i++) if (!tsid_ok(res[i].Sid)) return fail(ERROR_INVALID_SID);
    tlock();
    s = slot_of(tok);
    if (s < 0) { tunlock(); return fail(ERROR_INVALID_HANDLE); }
    if ((d = slot_new(&g_t->slot[s])) < 0) { tunlock(); return fail(ERROR_NOT_ENOUGH_MEMORY); }
    k = &g_t->slot[d];
    if (flags & DISABLE_MAX_PRIVILEGE) {                           /* all privileges but SeChangeNotifyPrivilege */
        for (i = j = 0; i < k->npriv; i++) if (k->priv[i].Luid.LowPart == 23 && !k->priv[i].Luid.HighPart) k->priv[j++] = k->priv[i];
        k->npriv = j;
    }
    for (i = 0; i < ndel; i++) {
        for (j = 0; j < k->npriv; j++)
            if (k->priv[j].Luid.LowPart == del[i].Luid.LowPart && k->priv[j].Luid.HighPart == del[i].Luid.HighPart) {
                k->priv[j] = k->priv[--k->npriv]; break;
            }
    }
    for (i = 0; i < ndis; i++) {                                    /* SIDs to disable -> deny-only */
        if (!tsid_ok(dis[i].Sid)) continue;
        sid_user(&x); if (tsid_eq(&x, dis[i].Sid)) k->user_attr |= G_DENYONLY;
        for (j = 0; j < NG; j++) { sid_group((int)j, &x); if (tsid_eq(&x, dis[i].Sid)) { k->gattr[j] |= G_DENYONLY; k->gattr[j] &= ~0x2UL; } }
    }
    if (flags & 4) {                                               /* LUA_TOKEN: medium integrity, not an administrator */
        if (k->il > IL_MEDIUM) k->il = IL_MEDIUM;
        k->gattr[1] = (k->gattr[1] | G_DENYONLY) & ~0x2UL;
    }
    if (flags & 8) k->flags |= TF_WRITE_RESTRICTED;
    if (flags & 2) k->flags |= TF_SANDBOX_INERT;
    for (i = 0; i < nres && k->nrs < TMAX_RS; i++) {                /* restricting SIDs are added to the existing ones */
        DWORD l = tsid_len(res[i].Sid);
        for (j = 0; j < k->nrs; j++) if (tsid_eq(k->rs[j], res[i].Sid)) break;
        if (j == k->nrs && l <= SIDMAX) memcpy(k->rs[k->nrs++], res[i].Sid, l);
    }
    k->type = 1;
    h = hnd_new(d);
    tunlock();
    if (!h) return FALSE;
    *out = h; SetLastError(ERROR_SUCCESS);
    return TRUE;
}
BOOL kex_tok_is_restricted(HANDLE tok)
{
    LONG s; BOOL r = FALSE;
    tlock(); s = slot_of(tok); if (s >= 0) r = g_t->slot[s].nrs != 0; tunlock();
    SetLastError(ERROR_SUCCESS);
    return r;
}

/* GetTokenInformation for a kexnt token */
static BOOL need(DWORD n, DWORD len, PDWORD ret, void *buf)
{
    if (ret) *ret = n;
    if (len < n || !buf) return fail(ERROR_INSUFFICIENT_BUFFER);
    if (IsBadWritePtr(buf, n)) return fail(ERROR_NOACCESS);
    return TRUE;
}
static BOOL put_dw(DWORD v, void *buf, DWORD len, PDWORD ret) { if (!need(4, len, ret, buf)) return FALSE; *(DWORD *)buf = v; return TRUE; }
static BOOL put_sid1(const void *sid, DWORD hdr, DWORD attr, void *buf, DWORD len, PDWORD ret)
{
    DWORD n = hdr + tsid_len(sid);
    if (!need(n, len, ret, buf)) return FALSE;
    memset(buf, 0, hdr); memcpy((BYTE *)buf + hdr, sid, tsid_len(sid));
    ((DWORD *)buf)[0] = (DWORD)(ULONG_PTR)((BYTE *)buf + hdr);
    if (hdr >= 8) ((DWORD *)buf)[1] = attr;
    return TRUE;
}
static BOOL put_sids(int cnt, const void *const *sids, const DWORD *attrs, void *buf, DWORD len, PDWORD ret)
{
    DWORD n = 4 + 8 * cnt, off; int i;
    for (i = 0; i < cnt; i++) n += tsid_len(sids[i]);
    if (!need(n, len, ret, buf)) return FALSE;
    ((DWORD *)buf)[0] = (DWORD)cnt; off = 4 + 8 * cnt;
    for (i = 0; i < cnt; i++) {
        memcpy((BYTE *)buf + off, sids[i], tsid_len(sids[i]));
        ((DWORD *)buf)[1 + 2 * i] = (DWORD)(ULONG_PTR)((BYTE *)buf + off);
        ((DWORD *)buf)[2 + 2 * i] = attrs[i];
        off += tsid_len(sids[i]);
    }
    return TRUE;
}
BOOL kex_tok_get(HANDLE tok, DWORD cls, LPVOID buf, DWORD len, PDWORD ret)
{
    TOK k; LONG s; TSID x, g[NG]; const void *p[TMAX_RS > NG ? TMAX_RS : NG]; DWORD a[TMAX_RS > NG ? TMAX_RS : NG]; int i;
    tlock(); s = slot_of(tok); if (s >= 0) k = g_t->slot[s]; tunlock();
    if (s < 0) return fail(ERROR_INVALID_HANDLE);
    switch (cls) {
    case 1: sid_user(&x); return put_sid1(&x, 8, k.user_attr, buf, len, ret);                       /* TokenUser */
    case 2: case 28:                                                                                 /* TokenGroups / TokenLogonSid */
        for (i = 0; i < NG; i++) { sid_group(i, &g[i]); p[i] = &g[i]; a[i] = k.gattr[i]; }
        return cls == 2 ? put_sids(NG, p, a, buf, len, ret) : put_sids(1, p + NG - 1, a + NG - 1, buf, len, ret);
    case 3:                                                                                          /* TokenPrivileges */
        if (!need(4 + 12 * k.npriv, len, ret, buf)) return FALSE;
        *(DWORD *)buf = k.npriv; memcpy((BYTE *)buf + 4, k.priv, 12 * k.npriv); return TRUE;
    case 4: sid_user(&x); return put_sid1(&x, 4, 0, buf, len, ret);                                  /* TokenOwner */
    case 5: tsid_mk(&x, 5, 5, 21, 0, 0, 0, 513); return put_sid1(&x, 4, 0, buf, len, ret);          /* TokenPrimaryGroup */
    case 6:                                                                                          /* TokenDefaultDacl */
        if (!need(4 + k.dacl_len, len, ret, buf)) return FALSE;
        *(DWORD *)buf = k.dacl_len ? (DWORD)(ULONG_PTR)((BYTE *)buf + 4) : 0;
        if (k.dacl_len) memcpy((BYTE *)buf + 4, k.dacl, k.dacl_len);
        return TRUE;
    case 7:                                                                                          /* TokenSource */
        if (!need(16, len, ret, buf)) return FALSE;
        memcpy(buf, "User32  ", 8); memset((BYTE *)buf + 8, 0, 8); ((DWORD *)buf)[2] = 1000; return TRUE;
    case 8: return put_dw(k.type, buf, len, ret);                                                    /* TokenType */
    case 9: if (k.type != 2) return fail(ERROR_INVALID_PARAMETER); return put_dw(k.implevel, buf, len, ret);
    case 10: {                                                                                       /* TokenStatistics */
        DWORD *d;
        if (!need(56, len, ret, buf)) return FALSE;
        d = (DWORD *)buf; memset(d, 0, 56);
        d[0] = k.id; d[2] = 1000; d[4] = 0xFFFFFFFF; d[5] = 0x7FFFFFFF; d[6] = k.type; d[7] = k.type == 2 ? k.implevel : 0;
        d[10] = NG; d[11] = k.npriv; d[12] = k.modid;
        return TRUE;
    }
    case 11:                                                                                         /* TokenRestrictedSids */
        for (i = 0; i < (int)k.nrs; i++) { p[i] = k.rs[i]; a[i] = G_ENABLED | 3; }
        return put_sids((int)k.nrs, p, a, buf, len, ret);
    case 12: return put_dw(0, buf, len, ret);                                                        /* TokenSessionId */
    case 18: return put_dw(k.il >= IL_HIGH ? 1 : 3, buf, len, ret);                                  /* TokenElevationType */
    case 20: return put_dw(k.il >= IL_HIGH, buf, len, ret);                                          /* TokenElevation */
    case 21: return put_dw(!tok_full(&k), buf, len, ret);                                            /* TokenHasRestrictions */
    case 23: case 24: case 26: return put_dw(0, buf, len, ret);
    case 25: tsid_mk(&x, 16, 1, k.il, 0, 0, 0, 0); return put_sid1(&x, 8, 0x60, buf, len, ret);     /* TokenIntegrityLevel */
    case 27: return put_dw(k.mpolicy, buf, len, ret);                                                /* TokenMandatoryPolicy */
    case 29: case 32: return put_dw(0, buf, len, ret);                                               /* not an AppContainer */
    case 30: return put_dw(0, buf, len, ret);                                                        /* TokenCapabilities */
    case 31: return put_dw(0, buf, len, ret);                                                        /* TokenAppContainerSid */
    }
    return fail(ERROR_INVALID_PARAMETER);
}
/* SetTokenInformation for a kexnt token. Integrity can only go down (raising needs SeRelabelPrivilege). */
BOOL kex_tok_set(HANDLE tok, DWORD cls, LPVOID buf, DWORD len)
{
    LONG s; TOK *k; BOOL r = TRUE; DWORD e = ERROR_SUCCESS;
    if (len && (!buf || IsBadReadPtr(buf, len))) return fail(ERROR_NOACCESS);
    tlock();
    s = slot_of(tok);
    if (s < 0) { tunlock(); return fail(ERROR_INVALID_HANDLE); }
    k = &g_t->slot[s];
    switch (cls) {
    case 6: {                                                                                        /* TokenDefaultDacl */
        const BYTE *acl = len >= 4 ? *(const BYTE **)buf : NULL;
        if (!acl) k->dacl_len = 0;
        else if (IsBadReadPtr(acl, 8) || acl_size(acl) > TDACL || IsBadReadPtr(acl, acl_size(acl))) { r = FALSE; e = ERROR_INVALID_ACL; }
        else { k->dacl_len = acl_size(acl); memcpy(k->dacl, acl, k->dacl_len); }
        break;
    }
    case 25: {                                                                                       /* TokenIntegrityLevel */
        const BYTE *sid = len >= 8 ? *(const BYTE **)buf : NULL; DWORD il;
        if (!tsid_ok(sid) || sid[7] != 16 || sid[1] < 1) { r = FALSE; e = ERROR_INVALID_SID; break; }
        il = *(const DWORD *)(sid + 8 + 4 * (sid[1] - 1));
        if (il > k->il) { r = FALSE; e = ERROR_PRIVILEGE_NOT_HELD; break; }
        k->il = il;
        break;
    }
    case 27:                                                                                         /* TokenMandatoryPolicy: SeTcbPrivilege */
        r = FALSE; e = ERROR_PRIVILEGE_NOT_HELD; break;
    case 12:                                                                                         /* TokenSessionId: SeTcbPrivilege */
        if (len >= 4 && *(DWORD *)buf == 0) break;                 /* same session: nothing changes */
        r = FALSE; e = ERROR_PRIVILEGE_NOT_HELD; break;
    default: {
        static LONG n;
        if (InterlockedIncrement(&n) <= 10) kex_crashnote("--- sandbox: SetTokenInformation class not modelled, refused (class, len, -, -)", cls, len, 0, 0);
        r = FALSE; e = ERROR_INVALID_PARAMETER;
    }
    }
    if (r) { k->modid = g_t->next_id++; proc_refresh(s); }
    tunlock();
    SetLastError(e);
    return r;
}
/* AdjustTokenPrivileges: only privileges the token holds can change; the others give ERROR_NOT_ALL_ASSIGNED */
BOOL kex_tok_adjust_privs(HANDLE tok, BOOL disable_all, const TOKEN_PRIVILEGES *nw, DWORD plen, TOKEN_PRIVILEGES *prev, PDWORD retlen)
{
    LONG s; TOK *k; DWORD i, j, missing = 0, nprev = 0; LUID_AND_ATTRIBUTES old[TMAX_PRIV];
    tlock();
    s = slot_of(tok);
    if (s < 0) { tunlock(); return fail(ERROR_INVALID_HANDLE); }
    k = &g_t->slot[s];
    if (disable_all) { for (i = 0; i < k->npriv; i++) if (k->priv[i].Attributes & 2) { old[nprev++] = k->priv[i]; k->priv[i].Attributes &= ~2UL; } }
    else if (nw && !IsBadReadPtr(nw, 4) && !IsBadReadPtr(nw, 4 + 12 * nw->PrivilegeCount)) {
        for (i = 0; i < nw->PrivilegeCount; i++) {
            for (j = 0; j < k->npriv; j++)
                if (k->priv[j].Luid.LowPart == nw->Privileges[i].Luid.LowPart && k->priv[j].Luid.HighPart == nw->Privileges[i].Luid.HighPart) break;
            if (j == k->npriv) { missing++; continue; }
            if (nprev < TMAX_PRIV) old[nprev++] = k->priv[j];
            if (nw->Privileges[i].Attributes & 4) k->priv[j] = k->priv[--k->npriv];       /* SE_PRIVILEGE_REMOVED */
            else k->priv[j].Attributes = (k->priv[j].Attributes & ~2UL) | (nw->Privileges[i].Attributes & 2);
        }
    }
    tunlock();
    if (retlen) *retlen = 4 + 12 * nprev;
    if (prev && plen >= 4 + 12 * nprev && !IsBadWritePtr(prev, 4 + 12 * nprev)) { prev->PrivilegeCount = nprev; memcpy(prev->Privileges, old, 12 * nprev); }
    SetLastError(missing ? ERROR_NOT_ALL_ASSIGNED : ERROR_SUCCESS);
    return TRUE;
}
/* CheckTokenMembership: NULL token = the thread's impersonation token, else the process token */
BOOL kex_tok_membership(HANDLE tok, PSID sid, PBOOL is)
{
    TOK k; LONG s = -1;
    if (!is || !tsid_ok(sid)) return fail(ERROR_INVALID_PARAMETER);
    if (tok) { tlock(); s = slot_of(tok); if (s >= 0) k = g_t->slot[s]; tunlock(); if (s < 0) return fail(ERROR_INVALID_HANDLE); }
    else effective(&k);
    *is = sid_in(&k, 0, (const BYTE *)sid, FALSE) && (!k.nrs || (k.flags & TF_WRITE_RESTRICTED) || sid_in(&k, 1, (const BYTE *)sid, FALSE));
    SetLastError(ERROR_SUCCESS);
    return TRUE;
}
/* AccessCheck: needs an impersonation token, as on NT */
BOOL kex_tok_accesscheck(PSECURITY_DESCRIPTOR sd, HANDLE tok, DWORD desired, PGENERIC_MAPPING gm, PPRIVILEGE_SET ps,
                         LPDWORD pslen, LPDWORD granted, LPBOOL status)
{
    TOK k; LONG s; MAPPING g; BOOL ok; DWORD got;
    if (!sd || !gm || !granted || !status || !pslen || IsBadReadPtr(gm, 16)) return fail(ERROR_INVALID_PARAMETER);
    tlock(); s = slot_of(tok); if (s >= 0) k = g_t->slot[s]; tunlock();
    if (s < 0) return fail(ERROR_INVALID_HANDLE);
    if (k.type != 2) return fail(ERROR_NO_IMPERSONATION_TOKEN);
    if (desired & (GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL)) return fail(ERROR_GENERIC_NOT_MAPPED);
    if (*pslen < 8) { *pslen = 8; return fail(ERROR_INSUFFICIENT_BUFFER); }
    if (ps && !IsBadWritePtr(ps, 8)) { ps->PrivilegeCount = 0; ps->Control = 0; }
    g.r = gm->GenericRead; g.w = gm->GenericWrite; g.x = gm->GenericExecute; g.a = gm->GenericAll;
    {   const BYTE *o, *d, *sa; BOOL dp; if (!sd_parts(sd, &o, &d, &dp, &sa)) return fail(ERROR_INVALID_SECURITY_DESCR); }
    got = ac_check(&k, sd, desired, &g, &ok);
    *granted = ok ? got : 0; *status = ok;
    SetLastError(ok ? ERROR_SUCCESS : ERROR_ACCESS_DENIED);
    return TRUE;
}

/* impersonation: SetThreadToken (also on another process's thread), ImpersonateLoggedOnUser, RevertToSelf */
BOOL kex_tok_set_thread(HANDLE thread, HANDLE tok)
{
    DWORD tid, pid; LONG s = -1, d; TTHR *t;
    if (!thread) { tid = GetCurrentThreadId(); pid = GetCurrentProcessId(); }
    else {
        tid = kex_GetThreadId(thread);
        pid = kex_pid_real(kex_GetProcessIdOfThread(thread));
        if (!tid || !pid) return fail(ERROR_INVALID_HANDLE);
    }
    tlock();
    if (tok) {
        s = slot_of(tok);
        if (s < 0) { tunlock(); return fail(ERROR_INVALID_HANDLE); }
        if (g_t->slot[s].type != 2) { tunlock(); return fail(ERROR_BAD_TOKEN_TYPE); }
    }
    t = thr_find(tid);
    if (t) { slot_unref(t->slot); memset(t, 0, sizeof(*t)); }
    if (s >= 0) {
        if (!(t = thr_find(0))) { gc(); t = thr_find(0); }
        if (!t || (d = slot_new(&g_t->slot[s])) < 0) { tunlock(); return fail(ERROR_NOT_ENOUGH_MEMORY); }
        t->tid = tid; t->pid = pid; t->slot = d; slot_ref(d);
    }
    bump(); tunlock();
    SetLastError(ERROR_SUCCESS);
    return TRUE;
}
BOOL kex_tok_impersonate(HANDLE tok)
{
    HANDLE imp; BOOL r;
    if (!kex_tok_duplicate(tok, 0, 2, 2, &imp)) return FALSE;
    r = kex_tok_set_thread(NULL, imp);
    { void kex_tok_close(HANDLE); kex_tok_close(imp); } CloseHandle(imp);
    return r;
}
BOOL kex_tok_impersonate_self(DWORD level)
{
    HANDLE p, imp; BOOL r;
    if (!kex_tok_open_process(GetCurrentProcess(), TOKEN_DUPLICATE, &p)) return FALSE;
    r = kex_tok_duplicate(p, 0, (int)level, 2, &imp);
    kex_tok_close(p); CloseHandle(p);
    if (!r) return FALSE;
    r = kex_tok_set_thread(NULL, imp);
    kex_tok_close(imp); CloseHandle(imp);
    return r;
}
BOOL kex_tok_revert(void) { return kex_tok_set_thread(NULL, NULL); }

/* ================================================================ helpers for other files' wrappers */
/* CreateFile & co.: the file's (fixed) descriptor. TRUE = allowed. */
BOOL kex_tok_file_ok(DWORD access, DWORD flags)
{
    if (!kex_tok_active()) return TRUE;
    return kex_tok_check_fixed(6, access | SYNCHRONIZE | FILE_READ_ATTRIBUTES | ((flags & FILE_FLAG_DELETE_ON_CLOSE) ? DELETE : 0));
}
/* after Create<Object>(sa, ..., name): an existing object is opened with 'access' (NT: Create* asks for all access) */
HANDLE kex_tok_after_create(HANDLE h, int kind, LPSECURITY_ATTRIBUTES sa, BOOL named, DWORD access)
{
    DWORD e = GetLastError();
    if (!h || !named || !tab()) return h;
    if (e == ERROR_ALREADY_EXISTS) {
        if (!kex_tok_check_object(h, kind, access)) { CloseHandle(h); SetLastError(ERROR_ACCESS_DENIED); return NULL; }
    } else kex_tok_object_created(h, kind, sa);
    SetLastError(e);
    return h;
}
HANDLE kex_tok_after_open(HANDLE h, int kind, DWORD access)
{
    DWORD e = GetLastError();
    if (!h || !tab()) return h;
    if (!kex_tok_check_object(h, kind, access)) { CloseHandle(h); SetLastError(ERROR_ACCESS_DENIED); return NULL; }
    SetLastError(e);
    return h;
}

/* ================================================================ exported wrappers
 * With SandboxEnforce=0 every one of them hands the call to the implementation the program got before
 * (KernelEx's, else Windows 98's own), unchanged. */
static FARPROC prev_or_native(const char *dll, const char *name)
{
    FARPROC f = kex_prev_impl(dll, name);
    if (!f) { HMODULE m = GetModuleHandleA(dll); if (!m) m = LoadLibraryA(dll); f = m ? kex_sysproc(dll, name) : NULL; }
    return f;
}
#define PREVF(T, v, dll, name) static T v; if (!v) v = (T)(void *)prev_or_native(dll, name)

/* ---- token API */
typedef BOOL (WINAPI *T_OPT)(HANDLE, DWORD, PHANDLE);
BOOL KEXAPI kex_OpenProcessToken(HANDLE process, DWORD access, PHANDLE out)
{
    PREVF(T_OPT, f, "ADVAPI32.DLL", "OpenProcessToken");
    if (kex_tok_on() && tab()) return kex_tok_open_process(process, access, out);
    if (f) return f(process, access, out);
    return fail(ERROR_CALL_NOT_IMPLEMENTED);
}
typedef BOOL (WINAPI *T_DTE)(HANDLE, DWORD, LPSECURITY_ATTRIBUTES, int, int, PHANDLE);
BOOL KEXAPI kex_DuplicateTokenEx(HANDLE tok, DWORD access, LPSECURITY_ATTRIBUTES sa, int level, int type, PHANDLE out)
{
    PREVF(T_DTE, f, "ADVAPI32.DLL", "DuplicateTokenEx");
    if (kex_tok_on() && kex_tok_is(tok)) return kex_tok_duplicate(tok, access, level, type, out);
    if (f) return f(tok, access, sa, level, type, out);
    return fail(ERROR_CALL_NOT_IMPLEMENTED);
}
typedef BOOL (WINAPI *T_DT)(HANDLE, int, PHANDLE);
BOOL KEXAPI kex_DuplicateToken(HANDLE tok, int level, PHANDLE out)
{
    PREVF(T_DT, f, "ADVAPI32.DLL", "DuplicateToken");
    if (kex_tok_on() && kex_tok_is(tok)) return kex_tok_duplicate(tok, 0, level, 2, out);
    if (f) return f(tok, level, out);
    return kex_DuplicateTokenEx(tok, 0, NULL, level, 2, out);
}
typedef BOOL (WINAPI *T_CRT)(HANDLE, DWORD, DWORD, PSID_AND_ATTRIBUTES, DWORD, PLUID_AND_ATTRIBUTES, DWORD, PSID_AND_ATTRIBUTES, PHANDLE);
BOOL KEXAPI kex_CreateRestrictedToken(HANDLE tok, DWORD flags, DWORD ndis, PSID_AND_ATTRIBUTES dis, DWORD ndel,
                                      PLUID_AND_ATTRIBUTES del, DWORD nres, PSID_AND_ATTRIBUTES res, PHANDLE out)
{
    PREVF(T_CRT, f, "ADVAPI32.DLL", "CreateRestrictedToken");
    if (kex_tok_on() && kex_tok_is(tok)) return kex_tok_restrict(tok, flags, ndis, dis, ndel, del, nres, res, out);
    if (f) return f(tok, flags, ndis, dis, ndel, del, nres, res, out);
    return fail(ERROR_CALL_NOT_IMPLEMENTED);
}
typedef BOOL (WINAPI *T_CTM)(HANDLE, PSID, PBOOL);
BOOL KEXAPI kex_CheckTokenMembership(HANDLE tok, PSID sid, PBOOL is)
{
    PREVF(T_CTM, f, "ADVAPI32.DLL", "CheckTokenMembership");
    if (kex_tok_on() && tab() && (!tok || kex_tok_is(tok))) return kex_tok_membership(tok, sid, is);
    if (f) return f(tok, sid, is);
    return fail(ERROR_CALL_NOT_IMPLEMENTED);
}
typedef BOOL (WINAPI *T_AC)(PSECURITY_DESCRIPTOR, HANDLE, DWORD, PGENERIC_MAPPING, PPRIVILEGE_SET, LPDWORD, LPDWORD, LPBOOL);
BOOL KEXAPI kex_AccessCheck(PSECURITY_DESCRIPTOR sd, HANDLE tok, DWORD desired, PGENERIC_MAPPING gm, PPRIVILEGE_SET ps,
                            LPDWORD pslen, LPDWORD granted, LPBOOL status)
{
    PREVF(T_AC, f, "ADVAPI32.DLL", "AccessCheck");
    if (kex_tok_on() && kex_tok_is(tok)) return kex_tok_accesscheck(sd, tok, desired, gm, ps, pslen, granted, status);
    if (f) return f(sd, tok, desired, gm, ps, pslen, granted, status);
    return fail(ERROR_CALL_NOT_IMPLEMENTED);
}
typedef BOOL (WINAPI *T_ATP)(HANDLE, BOOL, PTOKEN_PRIVILEGES, DWORD, PTOKEN_PRIVILEGES, PDWORD);
BOOL KEXAPI kex_AdjustTokenPrivileges(HANDLE tok, BOOL all, PTOKEN_PRIVILEGES nw, DWORD len, PTOKEN_PRIVILEGES prev, PDWORD ret)
{
    PREVF(T_ATP, f, "ADVAPI32.DLL", "AdjustTokenPrivileges");
    if (kex_tok_on() && kex_tok_is(tok)) return kex_tok_adjust_privs(tok, all, nw, len, prev, ret);
    if (f) return f(tok, all, nw, len, prev, ret);
    return fail(ERROR_CALL_NOT_IMPLEMENTED);
}

/* ---- named kernel objects (kind 1 event, 2 mutex, 3 semaphore) */
typedef HANDLE (WINAPI *T_CEA)(LPSECURITY_ATTRIBUTES, BOOL, BOOL, LPCSTR);
typedef HANDLE (WINAPI *T_CEW)(LPSECURITY_ATTRIBUTES, BOOL, BOOL, LPCWSTR);
typedef HANDLE (WINAPI *T_CMA)(LPSECURITY_ATTRIBUTES, BOOL, LPCSTR);
typedef HANDLE (WINAPI *T_CMW)(LPSECURITY_ATTRIBUTES, BOOL, LPCWSTR);
typedef HANDLE (WINAPI *T_CSA)(LPSECURITY_ATTRIBUTES, LONG, LONG, LPCSTR);
typedef HANDLE (WINAPI *T_CSW)(LPSECURITY_ATTRIBUTES, LONG, LONG, LPCWSTR);
typedef HANDLE (WINAPI *T_OA)(DWORD, BOOL, LPCSTR);
typedef HANDLE (WINAPI *T_OW)(DWORD, BOOL, LPCWSTR);
#define NOFN { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return NULL; }
HANDLE KEXAPI kex_CreateEventA(LPSECURITY_ATTRIBUTES sa, BOOL manual, BOOL initial, LPCSTR name)
{ PREVF(T_CEA, f, "KERNEL32.DLL", "CreateEventA"); if (!f) NOFN; return kex_tok_after_create(f(sa, manual, initial, name), 1, sa, name && *name, EVENT_ALL_ACCESS); }
HANDLE KEXAPI kex_CreateEventW(LPSECURITY_ATTRIBUTES sa, BOOL manual, BOOL initial, LPCWSTR name)
{ PREVF(T_CEW, f, "KERNEL32.DLL", "CreateEventW"); if (!f) NOFN; return kex_tok_after_create(f(sa, manual, initial, name), 1, sa, name && *name, EVENT_ALL_ACCESS); }
HANDLE KEXAPI kex_OpenEventA(DWORD access, BOOL inherit, LPCSTR name)
{ PREVF(T_OA, f, "KERNEL32.DLL", "OpenEventA"); if (!f) NOFN; return kex_tok_after_open(f(access, inherit, name), 1, access); }
HANDLE KEXAPI kex_OpenEventW(DWORD access, BOOL inherit, LPCWSTR name)
{ PREVF(T_OW, f, "KERNEL32.DLL", "OpenEventW"); if (!f) NOFN; return kex_tok_after_open(f(access, inherit, name), 1, access); }
HANDLE KEXAPI kex_CreateMutexA(LPSECURITY_ATTRIBUTES sa, BOOL own, LPCSTR name)
{ PREVF(T_CMA, f, "KERNEL32.DLL", "CreateMutexA"); if (!f) NOFN; return kex_tok_after_create(f(sa, own, name), 2, sa, name && *name, MUTEX_ALL_ACCESS); }
HANDLE KEXAPI kex_CreateMutexW(LPSECURITY_ATTRIBUTES sa, BOOL own, LPCWSTR name)
{ PREVF(T_CMW, f, "KERNEL32.DLL", "CreateMutexW"); if (!f) NOFN; return kex_tok_after_create(f(sa, own, name), 2, sa, name && *name, MUTEX_ALL_ACCESS); }
HANDLE KEXAPI kex_OpenMutexA(DWORD access, BOOL inherit, LPCSTR name)
{ PREVF(T_OA, f, "KERNEL32.DLL", "OpenMutexA"); if (!f) NOFN; return kex_tok_after_open(f(access, inherit, name), 2, access); }
HANDLE KEXAPI kex_OpenMutexW(DWORD access, BOOL inherit, LPCWSTR name)
{ PREVF(T_OW, f, "KERNEL32.DLL", "OpenMutexW"); if (!f) NOFN; return kex_tok_after_open(f(access, inherit, name), 2, access); }
HANDLE KEXAPI kex_CreateSemaphoreA(LPSECURITY_ATTRIBUTES sa, LONG init, LONG max, LPCSTR name)
{ PREVF(T_CSA, f, "KERNEL32.DLL", "CreateSemaphoreA"); if (!f) NOFN; return kex_tok_after_create(f(sa, init, max, name), 3, sa, name && *name, SEMAPHORE_ALL_ACCESS); }
HANDLE KEXAPI kex_CreateSemaphoreW(LPSECURITY_ATTRIBUTES sa, LONG init, LONG max, LPCWSTR name)
{ PREVF(T_CSW, f, "KERNEL32.DLL", "CreateSemaphoreW"); if (!f) NOFN; return kex_tok_after_create(f(sa, init, max, name), 3, sa, name && *name, SEMAPHORE_ALL_ACCESS); }
HANDLE KEXAPI kex_OpenSemaphoreA(DWORD access, BOOL inherit, LPCSTR name)
{ PREVF(T_OA, f, "KERNEL32.DLL", "OpenSemaphoreA"); if (!f) NOFN; return kex_tok_after_open(f(access, inherit, name), 3, access); }
HANDLE KEXAPI kex_OpenSemaphoreW(DWORD access, BOOL inherit, LPCWSTR name)
{ PREVF(T_OW, f, "KERNEL32.DLL", "OpenSemaphoreW"); if (!f) NOFN; return kex_tok_after_open(f(access, inherit, name), 3, access); }

/* ---- registry keys (one fixed descriptor; KEY_WOW64_* are not rights) */
#define KEYACC(a) ((a) & ~0x300UL)
typedef LONG (WINAPI *T_ROEA)(HKEY, LPCSTR, DWORD, REGSAM, PHKEY);
typedef LONG (WINAPI *T_ROEW)(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY);
typedef LONG (WINAPI *T_RCEA)(HKEY, LPCSTR, DWORD, LPSTR, DWORD, REGSAM, LPSECURITY_ATTRIBUTES, PHKEY, LPDWORD);
typedef LONG (WINAPI *T_RCEW)(HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, REGSAM, LPSECURITY_ATTRIBUTES, PHKEY, LPDWORD);
typedef LONG (WINAPI *T_ROA)(HKEY, LPCSTR, PHKEY);
typedef LONG (WINAPI *T_ROW)(HKEY, LPCWSTR, PHKEY);
typedef LONG (WINAPI *T_RDA)(HKEY, LPCSTR);
typedef LONG (WINAPI *T_RDW)(HKEY, LPCWSTR);
#define KEYCHECK(a) if (!kex_tok_check_fixed(7, (a))) return ERROR_ACCESS_DENIED
LONG KEXAPI kex_RegOpenKeyExA(HKEY k, LPCSTR sub, DWORD opt, REGSAM sam, PHKEY out)
{ PREVF(T_ROEA, f, "ADVAPI32.DLL", "RegOpenKeyExA"); KEYCHECK(KEYACC(sam)); return f ? f(k, sub, opt, sam, out) : ERROR_CALL_NOT_IMPLEMENTED; }
LONG KEXAPI kex_RegOpenKeyExW(HKEY k, LPCWSTR sub, DWORD opt, REGSAM sam, PHKEY out)
{ PREVF(T_ROEW, f, "ADVAPI32.DLL", "RegOpenKeyExW"); KEYCHECK(KEYACC(sam)); return f ? f(k, sub, opt, sam, out) : ERROR_CALL_NOT_IMPLEMENTED; }
LONG KEXAPI kex_RegCreateKeyExA(HKEY k, LPCSTR sub, DWORD r, LPSTR cls, DWORD opt, REGSAM sam, LPSECURITY_ATTRIBUTES sa, PHKEY out, LPDWORD disp)
{ PREVF(T_RCEA, f, "ADVAPI32.DLL", "RegCreateKeyExA"); KEYCHECK(KEYACC(sam) | KEY_CREATE_SUB_KEY); return f ? f(k, sub, r, cls, opt, sam, sa, out, disp) : ERROR_CALL_NOT_IMPLEMENTED; }
LONG KEXAPI kex_RegCreateKeyExW(HKEY k, LPCWSTR sub, DWORD r, LPWSTR cls, DWORD opt, REGSAM sam, LPSECURITY_ATTRIBUTES sa, PHKEY out, LPDWORD disp)
{ PREVF(T_RCEW, f, "ADVAPI32.DLL", "RegCreateKeyExW"); KEYCHECK(KEYACC(sam) | KEY_CREATE_SUB_KEY); return f ? f(k, sub, r, cls, opt, sam, sa, out, disp) : ERROR_CALL_NOT_IMPLEMENTED; }
LONG KEXAPI kex_RegOpenKeyA(HKEY k, LPCSTR sub, PHKEY out)
{ PREVF(T_ROA, f, "ADVAPI32.DLL", "RegOpenKeyA"); KEYCHECK(MAXIMUM_ALLOWED); return f ? f(k, sub, out) : ERROR_CALL_NOT_IMPLEMENTED; }
LONG KEXAPI kex_RegOpenKeyW(HKEY k, LPCWSTR sub, PHKEY out)
{ PREVF(T_ROW, f, "ADVAPI32.DLL", "RegOpenKeyW"); KEYCHECK(MAXIMUM_ALLOWED); return f ? f(k, sub, out) : ERROR_CALL_NOT_IMPLEMENTED; }
LONG KEXAPI kex_RegCreateKeyA(HKEY k, LPCSTR sub, PHKEY out)
{ PREVF(T_ROA, f, "ADVAPI32.DLL", "RegCreateKeyA"); KEYCHECK(MAXIMUM_ALLOWED | KEY_CREATE_SUB_KEY); return f ? f(k, sub, out) : ERROR_CALL_NOT_IMPLEMENTED; }
LONG KEXAPI kex_RegCreateKeyW(HKEY k, LPCWSTR sub, PHKEY out)
{ PREVF(T_ROW, f, "ADVAPI32.DLL", "RegCreateKeyW"); KEYCHECK(MAXIMUM_ALLOWED | KEY_CREATE_SUB_KEY); return f ? f(k, sub, out) : ERROR_CALL_NOT_IMPLEMENTED; }
LONG KEXAPI kex_RegDeleteKeyA(HKEY k, LPCSTR sub)
{ PREVF(T_RDA, f, "ADVAPI32.DLL", "RegDeleteKeyA"); KEYCHECK(DELETE); return f ? f(k, sub) : ERROR_CALL_NOT_IMPLEMENTED; }
LONG KEXAPI kex_RegDeleteKeyW(HKEY k, LPCWSTR sub)
{ PREVF(T_RDW, f, "ADVAPI32.DLL", "RegDeleteKeyW"); KEYCHECK(DELETE); return f ? f(k, sub) : ERROR_CALL_NOT_IMPLEMENTED; }
