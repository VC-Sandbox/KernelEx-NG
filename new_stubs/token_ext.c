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
 * SandboxEnforce=0 (and by default in all but Google Chrome and Edge) nothing here runs at all and the old placeholder answers stay.
 * The shared table is writable by every process: KXSBX.VXD (M5 S3) protects it later; until then this layer is
 * enforcement against well-behaved and generic code, not an isolation boundary.
 * Written from the documentation only.
 */
#include "kexnt_common.h"
/* do the first n characters agree (no C library in kexnt) */
static inline int kx_differ(const char *a, const char *b, int n) { for (; n > 0; n--, a++, b++) { if (*a != *b) return 1; if (!*a) return 0; } return 0; }

void *kex_handle_obj(HANDLE h);                         /* procspawn_ext.c */
DWORD KEXAPI kex_GetThreadId(HANDLE thread);            /* chrome_ext.c: raw Windows 98 thread id */
DWORD KEXAPI kex_GetProcessIdOfThread(HANDLE thread);   /* chrome_ext.c: NT-style id */
DWORD kex_process_id(HANDLE process);                   /* chrome_ext.c: raw Windows 98 process id */
DWORD kex_pid_real(DWORD id);                           /* pid_ext.c */
FARPROC kex_prev_impl(const char *dll, const char *name);
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);

/* ---------------------------------------------------------------- switch */
/* SandboxEnforce: 1 = on for every modern program, 0 = off, not set (the default since build 216) = on for Google Chrome and
 * Microsoft Edge only. Neither works without it (measured: Chrome ends after some 3 s, Edge shows no page), and nobody adds
 * --no-sandbox to their shortcuts. Chromium builds of others stay as they are. */
static BOOL path_has(const char *s, const char *what)
{
    int n = lstrlenA(what);
    for (; *s; s++) if (CompareStringA(LOCALE_SYSTEM_DEFAULT, NORM_IGNORECASE, s, lstrlenA(s) < n ? lstrlenA(s) : n, what, n) == CSTR_EQUAL) return TRUE;
    return FALSE;
}
static BOOL auto_program(void)
{
    char p[MAX_PATH], l[MAX_PATH]; const char *b, *q; DWORD n;
    n = GetModuleFileNameA(NULL, p, MAX_PATH); if (!n || n >= MAX_PATH) return FALSE;
    n = GetLongPathNameA(p, l, MAX_PATH); if (!n || n >= MAX_PATH) lstrcpyA(l, p);      /* started by its short name */
    for (b = q = l; *q; q++) if (*q == '\\') b = q + 1;
    if (!lstrcmpiA(b, "chrome.exe")) return path_has(l, "\\Google\\Chrome");
    if (!lstrcmpiA(b, "msedge.exe") || !lstrcmpiA(b, "msedgewebview2.exe")) return path_has(l, "\\Microsoft\\Edge");
    return FALSE;
}
static LONG g_on = -1;
int kex_tok_on(void)
{
    if (g_on < 0) {
        HKEY k; DWORD v = 0, n = sizeof(v); BOOL set = FALSE;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
            set = RegQueryValueExA(k, "SandboxEnforce", NULL, NULL, (BYTE *)&v, &n) == ERROR_SUCCESS;
            RegCloseKey(k);
        }
        g_on = kex_is_win9x() && (set ? v != 0 : auto_program());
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
#define TMAX_PRIV 24
#define TDACL     448
#define TMAX_CAP  16
#define TF_WRITE_RESTRICTED 1
#define TF_SANDBOX_INERT    2
#define TF_NULL_DACL        4   /* build NEXT: the default DACL was set to NULL (reported so; the checks go on using sd_default's two entries) */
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
    DWORD ac, ncap; BYTE acsid[56], cap[TMAX_CAP][48];   /* AppContainer (build 216): ac 0 no, 1 yes, 2 less privileged (LPAC); its SID and capability SIDs */
} TOK;

typedef struct { DWORD pid; LONG slot; DWORD restricted; LONG winsta, desk; DWORD edb, claimed, nochild; } TPROC;   /* nochild: PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY restricted it */   /* edb: the process's environment block (PDB+40h) - ids are reused */   /* primary token of a process; its window station and desktop (record + 1, 0 = WinSta0 / Default) */
typedef struct { DWORD tid, pid; LONG slot; DWORD stack, claimed; } TTHR;    /* impersonation token of a thread; stack: its stack base (ids are reused) */
typedef struct { void *obj; LONG slot; LONG uo; DWORD pid; } THND;             /* handle (kernel object) -> token (slot) or window station / desktop (uo = record + 1, slot -1) */
#define UO_NAME 64
typedef struct { LONG refs; DWORD kind, builtin; LONG parent; WCHAR name[UO_NAME]; DWORD il, ilpol, dacl_len; BYTE dacl[256];  DWORD maker; } TUO;   /* kind 1 window station, 2 desktop */
#define NUO 96
#define OSD_DACL 192
typedef struct { void *obj; DWORD type, il, ilpol, dacl_len; BYTE dacl[OSD_DACL]; } TOSD;   /* named object -> its DACL */

/* 2026-12-21: 48 token slots were too few: Office 2007's caching service (OSE) keeps its caller's token for every download,
 * about four per package - after 12 packages impersonation failed ("Download error 0x80070005", "Setup cannot find
 * ...Proof.xml"). NT has no such limit. */
#define NSLOT 512
#define NPROC 128
#define NTHR  512
#define NHND  1024
#define NOSD  96
/* build 216: the entries a program put into a file's or folder's DACL for an AppContainer package or capability SID
 * (SetNamedSecurityInfo). FAT keeps no descriptors, so they last as long as a program using this table runs; Chromium sets them
 * at every start. */
#define NGRANT 96
typedef struct { DWORD used, mask, flags; BYTE sid[56]; char path[MAX_PATH]; } TGRANT;   /* flags: ACE flags; path: grant_path() form */
typedef struct {
    DWORD magic, gen, next_id;
    TOK   slot[NSLOT];
    TPROC proc[NPROC];
    TTHR  thr[NTHR];
    THND  hnd[NHND];
    TOSD  osd[NOSD];
    TUO   uo[NUO];
    TGRANT grant[NGRANT];
} TTAB;
#define TTAB_MAGIC 0x4B58543BUL       /* 'KXT;' (layout 11: who makes a desktop; layout 10: the owner of a handle, 96 desktops; layout 9: folder grants; layout 8: AppContainers; layout 7: larger tables; layout 6: nochild; layout 5 added claimed flags against reused ids) */

/* build NEXT: 96 descriptors were too few, and those of programs that were ended by force stayed for ever: SharePoint Workspace 2010 and a few
 * programs ended by force filled the table, no descriptor was kept any more, and sandboxed Chromium was refused its own pipe (FATAL
 * platform_channel.cc:112, no page loaded). A full table is now cleared of objects that are gone (osd_gc), and there is a second table for
 * more. The section's name carries the layout: a kexnt.dll of another build may be running beside this one until Windows restarts, and each
 * of them cleared a table it did not know (a smaller one even past its end). */
#define TTAB_NAME "KXTOKEN_TABLE_L11"
#define NOSD2 256
typedef struct { DWORD magic, version; TOSD osd[NOSD2]; } TTAB2;
static TTAB *g_t; static TTAB2 *g_t2; static HANDLE g_tmtx; static LONG g_tinit;
static TTAB *tab(void)
{
    if (g_t) return g_t;
    if (!kex_tok_on()) return NULL;
    if (InterlockedCompareExchange(&g_tinit, 1, 0) == 0) {
        HANDLE m;
        g_tmtx = CreateMutexA(NULL, FALSE, "KXTOKEN_LOCK");
        m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(TTAB), TTAB_NAME);
        if (m && g_tmtx) {
            TTAB *t = (TTAB *)MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0);   /* mapping kept for the process's life */
            if (t) {
                kex_xlock(g_tmtx, INFINITE);
                if (t->magic != TTAB_MAGIC) { memset(t, 0, sizeof(*t)); t->magic = TTAB_MAGIC; t->next_id = 0x1000; }
                {   HANDLE m2 = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(TTAB2), TTAB_NAME "B"); TTAB2 *t2;
                    if (m2 && (t2 = (TTAB2 *)MapViewOfFile(m2, FILE_MAP_ALL_ACCESS, 0, 0, 0)) != NULL) {
                        if (!t2->magic) { t2->version = 1; t2->magic = TTAB_MAGIC; }
                        if (t2->magic == TTAB_MAGIC && t2->version == 1) g_t2 = t2;      /* another version's: left alone, the first table only */
                    }
                }
                kex_xunlock(g_tmtx);
                g_t = t;
            }
        }
        InterlockedExchange(&g_tinit, 2);
    } else while (g_tinit == 1) Sleep(0);
    return g_t;
}
static void tlock(void) { kex_xlock(g_tmtx, INFINITE); }
static void tunlock(void) { kex_xunlock(g_tmtx); }
static void bump(void) { g_t->gen++; }   /* process/thread token entries changed: processes recheck whether they are restricted */

/* The full token says what the one Windows 98 user is: an elevated administrator (high integrity, Administrators as
 * owner - as secsid_ext.c reports). An NT administrator token holds these privileges; SeChangeNotify, SeImpersonate
 * and SeCreateGlobal are enabled by default, the rest must be enabled with AdjustTokenPrivileges. Chromium reads
 * TokenPrivileges and refuses a token without any (base::win::AccessToken: buffer smaller than TOKEN_PRIVILEGES). */
static const BYTE g_priv_default[][2] = {   /* LUID low part, enabled-by-default */
    { 5, 0 }, { 8, 0 }, { 9, 0 }, { 10, 0 }, { 11, 0 }, { 12, 0 }, { 13, 0 }, { 14, 0 }, { 15, 0 }, { 17, 0 }, { 18, 0 },
    { 19, 0 }, { 20, 0 }, { 22, 0 }, { 23, 1 }, { 24, 0 }, { 25, 0 }, { 28, 0 }, { 29, 1 }, { 30, 1 }, { 33, 0 }, { 34, 0 },
    { 35, 0 }, { 36, 0 } };
static void tok_default(TOK *k)
{
    int i;
    memset(k, 0, sizeof(*k));
    k->type = 1; k->implevel = 2; k->il = IL_HIGH; k->mpolicy = 1; k->user_attr = 0;
    for (i = 0; i < NG; i++) k->gattr[i] = g_gattr_default[i];
    for (i = 0; i < (int)(sizeof(g_priv_default) / sizeof(g_priv_default[0])) && i < TMAX_PRIV; i++) {
        k->priv[i].Luid.LowPart = g_priv_default[i][0]; k->priv[i].Luid.HighPart = 0;
        k->priv[i].Attributes = g_priv_default[i][1] ? 3 /* ENABLED | ENABLED_BY_DEFAULT */ : 0;
    }
    k->npriv = (DWORD)i;
}
static BOOL priv_enabled(const TOK *k, DWORD luid)
{
    DWORD i;
    for (i = 0; i < k->npriv; i++) if (k->priv[i].Luid.LowPart == luid && !k->priv[i].Luid.HighPart) return (k->priv[i].Attributes & 2) != 0;
    return FALSE;
}
/* the full default token: nothing to enforce */
static BOOL tok_full(const TOK *k)
{
    int i;
    if (k->nrs || k->ac || k->il < IL_HIGH || (k->user_attr & G_DENYONLY)) return FALSE;
    for (i = 0; i < NG; i++) if ((k->gattr[i] & G_DENYONLY) || !(k->gattr[i] & G_ENABLED)) return FALSE;
    return TRUE;
}

/* lock held for all of these */
static TOSD *osd_at(int i) { return i < NOSD ? &g_t->osd[i] : &g_t2->osd[i - NOSD]; }
#define NOSD_ALL (g_t2 ? NOSD + NOSD2 : NOSD)
static void gc(void);
static LONG slot_new(const TOK *from)
{
    LONG i; int pass;
    for (pass = 0; pass < 2; pass++, gc())
    for (i = 0; i < NSLOT; i++) if (g_t->slot[i].refs <= 0) {
        if (from) g_t->slot[i] = *from; else tok_default(&g_t->slot[i]);
        g_t->slot[i].refs = 0; g_t->slot[i].id = g_t->next_id++; g_t->slot[i].modid = g_t->slot[i].id;
        return i;
    }
    {   static LONG n; if (InterlockedIncrement(&n) <= 3) kex_crashnote("sandbox tokens: every token slot is in use (slots)", NSLOT, 0, 0, 0); }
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
/* Windows 98 process and thread ids are their database addresses (obfuscated): a new process or thread can get the id of
 * one that ended without kexnt's cleanup (killed, crash box). An entry therefore also stores a value of that instance:
 * the process's environment block (PDB+40h) / the thread's stack base, checked when the id comes back.
 * Those stamps are not enough: Windows 98 allocates deterministically, and a process started right after a killed one
 * can get its id, environment block AND main-thread stack (measured: Chromium's browser inherited a killed sandboxed
 * child's restricted token, every file and key denied, icu_util.cc:316). So each entry also says whether a running
 * instance has used it ("claimed"): entries a parent makes for a child it starts suspended are unclaimed until the
 * child's kexnt attach claims them; an entry already claimed when a process / thread with that id attaches belongs to
 * an earlier instance and is dropped. A child kexnt ends (TerminateProcess, job kill-on-close) loses its entries. */
BYTE *kex_k32_object(HANDLE h, int type);   /* chrome_ext.c */
static DWORD own_edb(void) { BYTE *pdb; __asm__ volatile("movl %%fs:0x30, %0" : "=r"(pdb)); return pdb && !IsBadReadPtr(pdb + 0x40, 4) ? *(DWORD *)(pdb + 0x40) : 0; }
static DWORD own_stack(void) { DWORD v; __asm__ volatile("movl %%fs:4, %0" : "=r"(v)); return v; }
static DWORD edb_of_pid(DWORD pid)
{
    HANDLE h; BYTE *pdb; DWORD v = 0;
    if (pid == GetCurrentProcessId()) return own_edb();
    if (!(h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid))) return 0;
    if ((pdb = kex_k32_object(h, 6)) && !IsBadReadPtr(pdb + 0x40, 4)) v = *(DWORD *)(pdb + 0x40);
    CloseHandle(h);
    return v;
}
static DWORD stack_of_thread(HANDLE th)
{
    BYTE *tdb;
    if (!th) return own_stack();
    if (!(tdb = kex_k32_object(th, 7)) || IsBadReadPtr(tdb + 8 + 4, 4)) return 0;
    return *(DWORD *)(tdb + 8 + 4);                                  /* TDB.tib.StackBase */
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
static TPROC *proc_add_(DWORD pid, LONG slot, DWORD claimed)
{
    TPROC *p = proc_find(pid);
    if (!p) { p = proc_find(0); if (!p) { gc(); p = proc_find(0); } }
    if (!p) return NULL;
    if (p->pid) slot_unref(p->slot);
    if (p->pid != pid) p->nochild = 0;
    p->pid = pid; p->slot = slot; slot_ref(slot);
    p->restricted = !tok_full(&g_t->slot[slot]);
    p->edb = edb_of_pid(pid);
    p->claimed = claimed;
    bump();
    return p;
}
#define proc_add(pid, slot) proc_add_((pid), (slot), 1)               /* a running process */
#define proc_add_child(pid, slot) proc_add_((pid), (slot), 0)         /* a child started suspended, not yet attached */
static void proc_refresh(LONG slot)   /* a token changed: processes using it may now be restricted */
{
    int i; BOOL r = !tok_full(&g_t->slot[slot]);
    for (i = 0; i < NPROC; i++) if (g_t->proc[i].pid && g_t->proc[i].slot == slot) g_t->proc[i].restricted = r;
    bump();
}

/* ---------------------------------------------------------------- token handles */
/* M5 diagnostics: the last 128 token / desktop handles this process created or kexnt closed itself (what, handle, caller) */
static struct { DWORD what; HANDLE h; DWORD c1, c2, tick; } g_hring[128]; static LONG g_hpos;
static void hnote(DWORD what, HANDLE h)
{
    DWORD *fp = (DWORD *)__builtin_frame_address(0), *f1 = !IsBadReadPtr((void *)fp[0], 8) ? (DWORD *)fp[0] : NULL;
    LONG i = InterlockedIncrement(&g_hpos) & 127;
    g_hring[i].what = what; g_hring[i].h = h; g_hring[i].c1 = f1 ? f1[1] : 0;
    g_hring[i].c2 = f1 && !IsBadReadPtr((void *)f1[0], 8) ? ((DWORD *)f1[0])[1] : 0; g_hring[i].tick = GetTickCount();
}
void kex_tok_hring_dump(HANDLE h)   /* sec_ext.c, when CloseHandle(h) failed */
{
    int i;
    for (i = 0; i < 128; i++) if (g_hring[i].h == h)
        kex_crashnote("  token_ext history of this handle (1 created / 2 closed by kexnt, caller, caller's caller, ms ago)", g_hring[i].what, g_hring[i].c1, g_hring[i].c2, GetTickCount() - g_hring[i].tick);
}
/* lock held: a kernel object was just created at address o - any entry for o belongs to a dead object whose memory
 * Windows reused (its process ended without kexnt seeing CloseHandle) */
static void drop_stale(void *o)
{
    int i;
    for (i = 0; i < NHND; i++) if (g_t->hnd[i].obj == o) {
        slot_unref(g_t->hnd[i].slot);
        if (g_t->hnd[i].uo > 0) { TUO *u = &g_t->uo[g_t->hnd[i].uo - 1]; if (u->refs > 0 && --u->refs == 0 && !u->builtin) memset(u, 0, sizeof(*u)); }
        memset(&g_t->hnd[i], 0, sizeof(THND));
    }
    for (i = 0; i < NOSD_ALL; i++) if (osd_at(i)->obj == o) memset(osd_at(i), 0, sizeof(TOSD));
}
static HANDLE hnd_new(LONG slot)     /* lock held */
{
    HANDLE h; void *o; THND *e;
    if (slot < 0) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    if (!(e = hnd_find(NULL))) { gc(); e = hnd_find(NULL); }
    if (!e) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    if (!(h = CreateEventA(NULL, TRUE, FALSE, NULL))) return NULL;
    if (!(o = kex_handle_obj(h))) { CloseHandle(h); SetLastError(ERROR_INVALID_HANDLE); return NULL; }
    drop_stale(o);
    if (e->obj) e = hnd_find(NULL);                      /* drop_stale cannot fill e, but keep the free entry certain */
    e->obj = o; e->slot = slot; e->uo = 0; e->pid = GetCurrentProcessId(); slot_ref(slot);
    hnote(1, h);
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
/* diagnostics (sec_ext.c): 1 token, 2 window station / desktop, 3 named object with a descriptor, 0 none */
int kex_tok_kind(HANDLE h)
{
    void *o; THND *e; int k = 0, i;
    if (!g_t || !h || !(o = kex_handle_obj(h))) return 0;
    tlock();
    if ((e = hnd_find(o)) != NULL) k = e->uo > 0 ? 2 : 1;
    else for (i = 0; i < NOSD_ALL; i++) if (osd_at(i)->obj == o) { k = 3; break; }
    tunlock();
    return k;
}
/* CloseHandle (sec_ext.c): the last handle of a token object is going away */
void kex_tok_close(HANDLE h)
{
    BYTE *o; THND *e;
    if (!g_t) return;
    if (!(o = (BYTE *)kex_handle_obj(h)) || IsBadReadPtr(o, 4) || *(WORD *)(o + 2) > 1) return;
    tlock();
    if ((e = hnd_find(o)) != NULL) {
        slot_unref(e->slot);
        if (e->uo > 0 && g_t->uo[e->uo - 1].refs > 0 && --g_t->uo[e->uo - 1].refs == 0 && !g_t->uo[e->uo - 1].builtin) memset(&g_t->uo[e->uo - 1], 0, sizeof(TUO));
        memset(e, 0, sizeof(*e));
    }
    {   int i; for (i = 0; i < NOSD_ALL; i++) if (osd_at(i)->obj == o) memset(osd_at(i), 0, sizeof(TOSD)); }
    tunlock();
}
void kex_tok_close_obj(void *o)   /* a named object's last handle: forget its descriptor */
{
    int i;
    if (!g_t || !o) return;
    tlock(); for (i = 0; i < NOSD_ALL; i++) if (osd_at(i)->obj == o) memset(osd_at(i), 0, sizeof(TOSD)); tunlock();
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
    if (restricted_pass == 3) {                                    /* only what names this package or one of its capabilities */
        if (tsid_eq(k->acsid, sid)) return TRUE;
        for (i = 0; i < (int)k->ncap; i++) if (tsid_eq(k->cap[i], sid)) return TRUE;
        return FALSE;
    }
    if (restricted_pass == 2) {                                    /* AppContainer pass: package, capabilities, ALL (RESTRICTED) APPLICATION PACKAGES */
        if (tsid_eq(k->acsid, sid)) return TRUE;
        for (i = 0; i < (int)k->ncap; i++) if (tsid_eq(k->cap[i], sid)) return TRUE;
        tsid_mk(&s, 15, 2, 2, 2, 0, 0, 0); if (tsid_eq(&s, sid)) return TRUE;
        tsid_mk(&s, 15, 2, 2, 1, 0, 0, 0); return k->ac == 1 && tsid_eq(&s, sid);
    }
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
    if ((want & ACCESS_SYSTEM_SECURITY) && !priv_enabled(k, 8)) return 0;   /* the SACL needs SeSecurityPrivilege, enabled */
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
    if (k->ac) got &= dacl_pass(k, 2, owner, dacl, dpresent, maxall ? 0 : want, maxall, g);   /* AppContainer: the package needs the right too */
    label_of(sacl, &il, &pol);                                     /* mandatory integrity */
    if ((k->mpolicy & 1) && k->il < il) {
        DWORD deny = 0;
        if (pol & 1) deny |= g->w | WRITE_DAC | WRITE_OWNER | DELETE;
        if (pol & 2) deny |= g->r;
        if (pol & 4) deny |= g->x;
        deny &= ~(READ_CONTROL | SYNCHRONIZE);
        /* a right granted to the AppContainer by name is not taken away by the label: NT programs give an AppContainer (low
         * integrity) write access to an unlabelled folder with an allow entry alone (Chromium's network data folder) */
        if (k->ac && dacl) deny &= ~dacl_pass(k, 3, owner, dacl, dpresent, maxall ? 0 : want, maxall, g);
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
    TSID sys, adm, usr, evr, ap, rp, net; const TSID *s[5]; DWORD m[5];
    tsid_mk(&sys, 5, 1, 18, 0, 0, 0, 0); sid_group(1, &adm); sid_group(2, &usr); sid_group(0, &evr);
    tsid_mk(&ap, 15, 2, 2, 1, 0, 0, 0); tsid_mk(&rp, 15, 2, 2, 2, 0, 0, 0); tsid_mk(&net, 15, 2, 3, 1, 0, 0, 0);
    if (kind == 8) {                                                /* network (AFD); an AppContainer needs the internetClient capability */
        s[0] = &evr; s[1] = &net; m[0] = m[1] = GENERIC_READ | GENERIC_WRITE; return sd_build(buf, s, m, 2, NULL); }
    /* AppContainers read and execute everywhere, as NT allows them in Windows and Program Files; FAT volumes keep no
     * descriptors, so user folders are not told apart (a restricted token is still refused by its own pass) */
    s[0] = &sys; s[1] = &adm; s[2] = &usr; m[0] = m[1] = m[2] = GENERIC_ALL;
    s[3] = &ap; s[4] = &rp; m[3] = m[4] = GENERIC_READ | GENERIC_EXECUTE;
    return sd_build(buf, s, m, 5, NULL);
}
/* ---- folder grants (build 216). One form for a path: full, long names, ASCII upper case (as KXSBX.VXD compares), no trailing
 * backslash except a root's. FALSE = not a drive path. */
static BOOL grant_path(const char *name, char *out)
{
    char f[MAX_PATH], l[MAX_PATH], *part; DWORD n; int i;
    if (!name || !*name) return FALSE;
    if (!kx_differ(name, "\\\\?\\", 4) || !kx_differ(name, "\\\\.\\", 4)) name += 4;
    n = GetFullPathNameA(name, MAX_PATH, f, &part);
    if (!n || n >= MAX_PATH || f[1] != ':' || f[2] != '\\') return FALSE;
    for (i = 0; f[i] && f[i] != '~'; i++) ;
    if (f[i]) {                                                     /* short names: the file itself may not exist yet */
        n = GetLongPathNameA(f, l, MAX_PATH);
        if (n && n < MAX_PATH) lstrcpyA(f, l);
        else if (part && part > f + 3) {
            char c[MAX_PATH]; lstrcpyA(c, part); part[-1] = 0;
            n = GetLongPathNameA(f, l, MAX_PATH);
            if (n && n + 1 + (DWORD)lstrlenA(c) < MAX_PATH) { lstrcpyA(f, l); lstrcatA(f, "\\"); lstrcatA(f, c); }
            else return FALSE;
        }
    }
    for (i = 0; f[i]; i++) out[i] = (f[i] >= 'a' && f[i] <= 'z') ? (char)(f[i] - 32) : f[i];
    if (i > 3 && out[i - 1] == '\\') i--;
    out[i] = 0;
    return TRUE;
}
/* does the entry apply to path p (grant_path form)? Below its folder only when files and subfolders inherit it. */
static BOOL grant_covers(const TGRANT *g, const char *p)
{
    int l = lstrlenA(g->path);
    if (!g->used || kx_differ(p, g->path, l)) return FALSE;
    if (!p[l]) return !(g->flags & 8);                              /* INHERIT_ONLY_ACE */
    if ((g->flags & 7) != 3) return FALSE;                          /* OBJECT_INHERIT and CONTAINER_INHERIT, no NO_PROPAGATE */
    return p[l] == '\\' || g->path[l - 1] == '\\';
}
/* the enforced descriptor of one path: the fixed one and the grants that apply. b: FSDMAX bytes; masks mapped when asked. */
#define FSDMAX 1400
static void *sd_file(BYTE *b, const char *path, BOOL mapped)
{
    ASD *sd = (ASD *)sd_fixed(b, 6); BYTE *acl = (BYTE *)sd->dacl, *p = acl + acl_size(acl); char c[MAX_PATH]; int i;
    if (path && tab() && grant_path(path, c)) {
        tlock();
        for (i = 0; i < NGRANT; i++) {
            const TGRANT *g = &g_t->grant[i]; DWORD l;
            if (!grant_covers(g, c)) continue;
            l = tsid_len(g->sid);
            if (p + 8 + l > b + FSDMAX) break;
            p[0] = 0; p[1] = (BYTE)(lstrcmpA(g->path, c) ? 0x13 : g->flags & 0x0F);   /* INHERITED_ACE below the folder */
            *(WORD *)(p + 2) = (WORD)(8 + l); *(DWORD *)(p + 4) = g->mask; memcpy(p + 8, g->sid, l);
            p += 8 + l; ++*(WORD *)(acl + 4);
        }
        tunlock();
        *(WORD *)(acl + 2) = (WORD)(p - acl);
    }
    if (mapped) for (i = 0, p = acl + 8; i < *(WORD *)(acl + 4); i++, p += *(WORD *)(p + 2)) *(DWORD *)(p + 4) = map_generic(*(DWORD *)(p + 4), &M_FILE);
    return sd;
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
/* a file by name: as kind 6, with the folder grants for an AppContainer */
BOOL kex_tok_check_path(const char *path, DWORD desired)
{
    TOK k; BYTE b[FSDMAX]; BOOL ok; DWORD got;
    if (!kex_tok_active()) return TRUE;
    effective(&k);
    if (!k.ac) return kex_tok_check_fixed(6, desired);
    got = ac_check(&k, sd_file(b, path, FALSE), desired ? desired : MAXIMUM_ALLOWED, &M_FILE, &ok);
    if (!ok) { static LONG n; if (InterlockedIncrement(&n) <= 40) { char t[MAX_PATH + 80]; lstrcpyA(t, "--- sandbox: file access denied (desired, granted): "); lstrcpynA(t + lstrlenA(t), path ? path : "-", MAX_PATH - 1); kex_crashnote(t, desired, got, 0, 0); }
        SetLastError(ERROR_ACCESS_DENIED); }
    return ok;
}
BOOL kex_tok_check_path_w(LPCWSTR path, DWORD desired)
{
    char a[MAX_PATH];
    if (!kex_tok_active()) return TRUE;
    if (!path || !WideCharToMultiByte(AreFileApisANSI() ? CP_ACP : CP_OEMCP, 0, path, -1, a, MAX_PATH, NULL, NULL)) return kex_tok_check_fixed(6, desired);
    return kex_tok_check_path(a, desired);
}
/* SetNamedSecurityInfo(file, DACL): replaces the grants recorded for this path. Kept are the allow entries for a package or a
 * capability SID; for everybody else the fixed descriptor stays (FAT). KXSBX.VXD gets them for the processes they name. */
#define GRANT_WRITE 0x10116UL                                       /* FILE_WRITE_DATA | APPEND | EA | ATTRIBUTES | DELETE */
static BOOL grant_names(const TGRANT *g, const TOK *k) { return k->ac && sid_in(k, 3, g->sid, FALSE); }
HANDLE kex_sbx_dev(void);
DWORD kex_fgrant_set(const char *path, const BYTE *dacl)
{
    char c[MAX_PATH]; const BYTE *ace; int i, j, n; DWORD e = ERROR_SUCCESS, left = 0;
    static const BYTE au[8] = { 0, 0, 0, 0, 0, 15, 0, 0 };
    if (!tab() || !grant_path(path, c)) return ERROR_SUCCESS;
    if (!kex_tok_check_fixed(6, WRITE_DAC)) return ERROR_ACCESS_DENIED;
    {   static LONG nn; if (InterlockedIncrement(&nn) <= 40) { char t[MAX_PATH + 80]; lstrcpyA(t, "--- sandbox: file permissions set (entries in the DACL): "); lstrcatA(t, c); kex_crashnote(t, dacl ? *(const WORD *)(dacl + 4) : 0, 0, 0, 0); } }
    tlock();
    for (i = 0; i < NGRANT; i++) if (g_t->grant[i].used && !lstrcmpA(g_t->grant[i].path, c)) memset(&g_t->grant[i], 0, sizeof(TGRANT));
    if (dacl) for (n = *(const WORD *)(dacl + 4), ace = dacl + 8, i = 0; i < n; i++, ace += *(const WORD *)(ace + 2)) {
        WORD sz = *(const WORD *)(ace + 2); const BYTE *s = ace + 8; DWORD l, m, sub;
        if (sz < 8 || ace + sz > dacl + acl_size(dacl)) break;
        if (ace[0] || (ace[1] & 0x10) || sz < 16) continue;         /* allow entries set here, not inherited ones */
        l = tsid_len(s); sub = *(const DWORD *)(s + 8);
        if (memcmp(s + 2, au, 6) || s[1] < 2 || (sub != 2 && sub != 3) || l > sizeof(g_t->grant[0].sid) || 8 + l > sz) continue;
        if (s[1] == 2 && sub == 2) continue;                        /* ALL (RESTRICTED) APPLICATION PACKAGES: the fixed descriptor's */
        m = map_generic(*(const DWORD *)(ace + 4), &M_FILE);
        for (j = 0; j < NGRANT && g_t->grant[j].used; j++) ;
        if (j == NGRANT) { e = ERROR_NOT_ENOUGH_MEMORY; break; }
        g_t->grant[j].mask = m; g_t->grant[j].flags = ace[1] & 0x0F; memcpy(g_t->grant[j].sid, s, l); lstrcpyA(g_t->grant[j].path, c); g_t->grant[j].used = 1; left++;
    }
    tunlock();
    if (left) {   /* running AppContainers: outside the lock, one process at a time */
        DWORD blob[4 + MAX_PATH]; WCHAR *w = (WCHAR *)(blob + 1); DWORD got; HANDLE dev = INVALID_HANDLE_VALUE;
        kex_crashnote("--- sandbox: file permissions recorded for AppContainers (entries, error)", left, e, 0, 0);
        for (i = 0; i < NPROC; i++) {
            DWORD pid = 0, sub = 0;
            tlock();
            if (g_t->proc[i].pid && g_t->proc[i].slot >= 0) for (j = 0; j < NGRANT; j++) {
                const TGRANT *g = &g_t->grant[j];
                if (g->used && (g->mask & GRANT_WRITE) && !lstrcmpA(g->path, c) && grant_names(g, &g_t->slot[g_t->proc[i].slot])) { pid = g_t->proc[i].pid; if ((g->flags & 7) == 3) sub = 1; }
            }
            tunlock();
            if (!pid || pid == GetCurrentProcessId()) continue;
            if (dev == INVALID_HANDLE_VALUE && (dev = kex_sbx_dev()) == INVALID_HANDLE_VALUE) break;
            blob[0] = pid; n = MultiByteToWideChar(CP_ACP, 0, c, -1, w, MAX_PATH);
            if (!n) break;
            if (sub && w[n - 2] != '\\') { w[n - 1] = '\\'; w[n++] = 0; }
            { BOOL ok = DeviceIoControl(dev, 9, blob, 4 + n * 2, NULL, 0, &got, NULL); if (!ok) kex_crashnote("--- sandbox: KXSBX.VXD did not take a folder grant (process, error)", pid, GetLastError(), 0, 0); }
        }
    }
    return e;
}
/* the write grants of this process's own token, as KXSBX write paths (a folder with a trailing backslash); returns the count.
 * i: running index, -1 at the end */
int kex_fgrant_own(int i, char *out)
{
    TPROC *p; int r = -1;
    if (!tab()) return -1;
    tlock();
    if ((p = proc_find(GetCurrentProcessId())) != NULL)
        for (; i < NGRANT; i++) {
            const TGRANT *g = &g_t->grant[i];
            if (!g->used || !(g->mask & GRANT_WRITE) || !grant_names(g, &g_t->slot[p->slot])) continue;
            lstrcpyA(out, g->path);
            if ((g->flags & 7) == 3 && out[lstrlenA(out) - 1] != '\\') lstrcatA(out, "\\");
            r = i + 1; break;
        }
    tunlock();
    return r;
}
/* a process: its own token's default DACL and integrity label protect it */
BOOL kex_tok_check_process(DWORD real_pid, DWORD desired)
{
    TOK k, tk; BYTE b[TDACL + 64]; BOOL ok; DWORD got; TPROC *p; const MAPPING *g = &M_PROC;
    if (!kex_tok_active()) return TRUE;
    effective(&k);
    if (priv_enabled(&k, 20)) return TRUE;                          /* SeDebugPrivilege enabled: any process, as on NT */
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
/* build NEXT: may process CALLER change a window of process OWNER (xwnd_ext.c)? NT's UIPI compares the two processes' integrity
 * levels (primary tokens, not a thread's impersonation). A process without an entry has the full token. Real process ids. */
BOOL kex_tok_window_ok(DWORD caller, DWORD owner)
{
    TPROC *c, *o; BOOL ok;
    if (!kex_tok_on() || !tab()) return TRUE;
    tlock();
    c = proc_find(caller); o = proc_find(owner);
    ok = (c ? g_t->slot[c->slot].il : IL_HIGH) >= (o ? g_t->slot[o->slot].il : IL_HIGH);
    tunlock();
    return ok;
}
/* named kernel objects. kind 1 event, 2 mutex, 3 semaphore, 4 section. */
static TOSD *osd_find(void *o) { int i, n = NOSD_ALL; for (i = 0; i < n; i++) if (osd_at(i)->obj == o) return osd_at(i); return NULL; }
/* Entries whose object is certainly gone. Windows 98 never changes the type in the first byte of a kernel object and counts at least one
 * reference (+2) as long as there is a handle or a view; freed memory shows another type, or the count 0. In doubt the entry stays: without
 * it an object would be judged by the default descriptor (measured: 59 of 60 entries of a killed program recognized, the memory of the last one
 * was a living object of the same type again). */
static int osd_gc(void)
{
    static const BYTE type[] = { 0, 2, 3, 1, 0xD, 0, 0, 0, 0, 2 };          /* kind -> Windows 98's object type; 9: a pipe is kexnt's own event */
    int i, n = NOSD_ALL, gone = 0;
    for (i = 0; i < n; i++) {
        TOSD *e = osd_at(i); BYTE *o = (BYTE *)e->obj;
        if (!o || !e->type || e->type >= sizeof(type) || !type[e->type]) continue;
        if (!IsBadReadPtr(o, 4) && o[0] == type[e->type] && *(WORD *)(o + 2)) continue;
        memset(e, 0, sizeof(*e)); gone++;
    }
    {   static LONG k; if (InterlockedIncrement(&k) <= 10) kex_crashnote("sandbox: table of named objects' descriptors full, entries of objects that are gone removed (entries, removed)", (DWORD)n, (DWORD)gone, 0, 0); }
    return gone;
}
static TOSD *osd_free(void) { TOSD *e = osd_find(NULL); return e || !osd_gc() ? e : osd_find(NULL); }
/* creation of a NEW named object: remember the descriptor its creator gave, or the creator's default DACL */
static void osd_record(void *o, int kind, LPSECURITY_ATTRIBUTES sa)
{
    TOSD *e; TOK k; const BYTE *owner, *dacl, *sacl; BOOL dp; BOOL any;
    any = sa && sa->lpSecurityDescriptor;
    if (!any && !kex_tok_active()) return;                         /* default descriptor of the full token: nothing to keep */
    effective(&k);
    tlock();
    drop_stale(o);                                        /* a new object: nothing recorded for this address is valid */
    if (!(e = osd_free())) { tunlock(); return; }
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
void kex_tok_object_created(HANDLE h, int kind, LPSECURITY_ATTRIBUTES sa)
{
    void *o;
    if (!h || !tab() || !(o = kex_handle_obj(h))) return;
    osd_record(o, kind, sa);
}
/* opening an existing object: its recorded descriptor, else the default one. TRUE = allowed. */
static BOOL osd_check(void *o, int kind, DWORD desired)
{
    TOK k; TOSD e; BYTE b[TDACL + 64]; void *sd; BOOL ok, have = FALSE; DWORD got;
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
    if (!ok) { deny_note("--- sandbox: named object denied (kind 1 event/2 mutex/3 semaphore/4 section/9 pipe, desired, granted, thread)", kind, desired, got); SetLastError(ERROR_ACCESS_DENIED); }
    return ok;
}
BOOL kex_tok_check_object(HANDLE h, int kind, DWORD desired)
{
    void *o;
    if (!kex_tok_active()) return TRUE;
    if (!(o = kex_handle_obj(h))) return TRUE;
    return osd_check(o, kind, desired);
}
/* Named pipes (pipe_ext.c - kexnt's own; key = the K32 event object of an instance's server end). As on NT, a pipe is
 * protected by the descriptor its first instance was created with (or the creator token's default DACL), not by a
 * file descriptor: a sandboxed process can open the pipe it created itself (Chromium's mojo channels,
 * platform_channel.cc CreateChannel - measured: the fixed file descriptor gave a restricted renderer read-only access,
 * FATAL platform_channel.cc:112). A further instance needs FILE_CREATE_PIPE_INSTANCE and shares that descriptor. */
#define KIND_PIPE 9
void kex_tok_pipe_created(void *key, void *first_key, LPSECURITY_ATTRIBUTES sa)
{
    if (!key || !tab()) return;
    if (first_key) {
        TOSD *f, *e;
        tlock();
        drop_stale(key);
        if ((f = osd_find(first_key)) != NULL && f->type == KIND_PIPE) { TOSD c = *f; if ((e = osd_free()) != NULL) { *e = c; e->obj = key; } }
        tunlock();
        return;
    }
    tlock(); drop_stale(key); tunlock();
    osd_record(key, KIND_PIPE, sa);
}
BOOL kex_tok_pipe_check(void *key, DWORD desired)
{
    if (!kex_tok_active() || !key) return TRUE;
    return osd_check(key, KIND_PIPE, desired | SYNCHRONIZE | FILE_READ_ATTRIBUTES);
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
/* lock held: how full the shared table is (slots in use, processes, threads, handles) - for the notes below */
static void tab_usage(DWORD *u)
{
    int i;
    u[0] = u[1] = u[2] = u[3] = 0;
    for (i = 0; i < NSLOT; i++) if (g_t->slot[i].refs > 0) u[0]++;
    for (i = 0; i < NPROC; i++) if (g_t->proc[i].pid) u[1]++;
    for (i = 0; i < NTHR; i++) if (g_t->thr[i].tid) u[2]++;
    for (i = 0; i < NHND; i++) if (g_t->hnd[i].obj) u[3]++;
}
void kex_tok_spawn_end(BOOL ok, DWORD child_pid)
{
    LONG s = -1, src = -1; TPROC *c = NULL; DWORD u[4];
    if (!g_t) return;
    tlock();
    if (g_pending_tid == GetCurrentThreadId() && g_pending_slot >= 0) { src = g_pending_slot; g_pending_slot = -1; g_pending_tid = 0; }
    else { TPROC *p = proc_find(GetCurrentProcessId()); if (p && p->restricted) src = p->slot; }   /* a child gets its parent's primary token */
    if (ok && child_pid && src >= 0 && (s = slot_new(&g_t->slot[src])) >= 0) {
        g_t->slot[s].type = 1;
        c = proc_add_child(child_pid, s);
    }
    tab_usage(u);
    tunlock();
    if (ok && child_pid && src >= 0 && !c)
        kex_crashnote("--- sandbox: child's token NOT recorded - table full (slots, processes, threads, handles in use)", u[0], u[1], u[2], u[3]);
}
/* CreateProcessAsUser: the next CreateProcess of this thread uses tok as the child's primary token */
BOOL kex_tok_spawn_as(HANDLE tok)
{
    LONG s;
    if (!tab() || !tok) return FALSE;
    DWORD u[4];
    tlock(); s = slot_of(tok);
    if (s >= 0) { g_pending_slot = s; g_pending_tid = GetCurrentThreadId(); }
    tab_usage(u);
    tunlock();
    if (s < 0) kex_crashnote("--- sandbox: CreateProcessAsUser token not found in the table (slots, processes, threads, handles in use)", u[0], u[1], u[2], u[3]);
    return s >= 0;
}

/* ---------------------------------------------------------------- process / thread end */
/* how many entries of this process's handle table (Windows 98: PDB+44h -> {count, {flags, object}...}) name object o */
static DWORD my_handles_to(void *o)
{
    BYTE *pdb; DWORD *t, n, i, c = 0;
    __asm__ volatile("movl %%fs:0x30, %0" : "=r"(pdb));
    if (!pdb || IsBadReadPtr(pdb + 0x44, 4) || !(t = *(DWORD **)(pdb + 0x44)) || IsBadReadPtr(t, 4)) return 0;
    n = t[0];
    if (n > 4096 || IsBadReadPtr(t, 4 + 8 * n)) return 0;
    for (i = 0; i < n; i++) if ((void *)(ULONG_PTR)t[2 + 2 * i] == o) c++;
    return c;
}
/* Windows closes a process's handles at exit without kexnt seeing CloseHandle: objects only this process still holds
 * are about to be freed (and their memory reused) - forget them now */
static void forget_my_objects(void)
{
    int i;
    for (i = 0; i < NHND; i++) {
        BYTE *o = (BYTE *)g_t->hnd[i].obj; DWORD mine;
        if (!o || IsBadReadPtr(o, 4) || !(mine = my_handles_to(o)) || *(WORD *)(o + 2) > mine) continue;
        slot_unref(g_t->hnd[i].slot);
        if (g_t->hnd[i].uo > 0) { TUO *u = &g_t->uo[g_t->hnd[i].uo - 1]; if (u->refs > 0 && --u->refs == 0 && !u->builtin) memset(u, 0, sizeof(*u)); }
        memset(&g_t->hnd[i], 0, sizeof(THND));
    }
    for (i = 0; i < NOSD_ALL; i++) {
        BYTE *o = (BYTE *)osd_at(i)->obj; DWORD mine;
        if (!o || IsBadReadPtr(o, 4) || !(mine = my_handles_to(o)) || *(WORD *)(o + 2) > mine) continue;
        memset(osd_at(i), 0, sizeof(TOSD));
    }
}
void kex_tok_process_exit(void)
{
    int i; DWORD me;
    if (!g_t) return;
    me = GetCurrentProcessId();
    tlock();
    forget_my_objects();
    for (i = 0; i < NPROC; i++) if (g_t->proc[i].pid == me) { slot_unref(g_t->proc[i].slot); memset(&g_t->proc[i], 0, sizeof(TPROC)); }
    for (i = 0; i < NTHR; i++) if (g_t->thr[i].pid == me) { slot_unref(g_t->thr[i].slot); memset(&g_t->thr[i], 0, sizeof(TTHR)); }
    bump(); tunlock();
}
/* crashlog_ext.c TerminateProcess of another process / job_ext.c kill-on-close: it has ended without its detach */
void kex_tok_process_ended(DWORD pid)
{
    int i, ch = 0;
    if (!g_t || !pid) return;
    tlock();
    for (i = 0; i < NPROC; i++) if (g_t->proc[i].pid == pid) { slot_unref(g_t->proc[i].slot); memset(&g_t->proc[i], 0, sizeof(TPROC)); ch = 1; }
    for (i = 0; i < NTHR; i++) if (g_t->thr[i].tid && g_t->thr[i].pid == pid) { slot_unref(g_t->thr[i].slot); memset(&g_t->thr[i], 0, sizeof(TTHR)); ch = 1; }
    if (ch) bump();
    tunlock();
}
/* M5 S3 (sbxvxd_ext.c): 0 = not locked down (primary token unrestricted, or a thread of this process still
 * impersonates); else 1 | 2 (the fixed file descriptor denies the primary token FILE_GENERIC_READ) | 4 (... WRITE)
 * | 8 (the fixed key descriptor denies KEY_READ) | 16 (... KEY_WRITE) */
int kex_tok_lock_state(void)
{
    TPROC *p; TOK k; BYTE b[320]; BOOL ok; int i, r = 1; DWORD me = GetCurrentProcessId();
    if (!kex_tok_on() || !tab()) return 0;
    tlock();
    p = proc_find(me);
    if (!p || !p->restricted) { tunlock(); return 0; }
    for (i = 0; i < NTHR; i++) if (g_t->thr[i].tid && g_t->thr[i].pid == me) { tunlock(); return 0; }
    k = g_t->slot[p->slot];
    tunlock();
    ac_check(&k, sd_fixed(b, 6), FILE_GENERIC_READ, mapping_of(6), &ok); if (!ok) r |= 2;
    ac_check(&k, sd_fixed(b, 6), FILE_GENERIC_WRITE, mapping_of(6), &ok); if (!ok) r |= 4;
    ac_check(&k, sd_fixed(b, 7), KEY_READ, mapping_of(7), &ok); if (!ok) r |= 8;
    ac_check(&k, sd_fixed(b, 7), KEY_WRITE, mapping_of(7), &ok); if (!ok) r |= 16;
    return r == 1 ? 0 : r;
}
/* kexnt DLL_PROCESS_ATTACH: entries for this process id or its main thread that belong to an earlier instance */
void kex_tok_process_attach(void)
{
    int i, ch = 0; DWORD me = GetCurrentProcessId(), tid = GetCurrentThreadId(), e, rp = 0, rt = 0;
    if (!kex_tok_on() || !tab()) return;
    e = own_edb();
    tlock();
    for (i = 0; i < NPROC; i++)
        if (g_t->proc[i].pid == me) {
            /* the environment block is set up by CreateProcess before the child runs, so it is checked also for an
             * entry the parent made; a stale unclaimed entry (child killed while suspended) differs there */
            DWORD why = g_t->proc[i].claimed ? 1 : (g_t->proc[i].edb && g_t->proc[i].edb != e) ? 2 : 0;
            if (why) { slot_unref(g_t->proc[i].slot); memset(&g_t->proc[i], 0, sizeof(TPROC)); ch |= 1; rp = why; }
            else { g_t->proc[i].claimed = 1; ch |= 2; }           /* set up by the parent for this start */
        }
    for (i = 0; i < NTHR; i++)                            /* only the main thread exists yet; a broker may have set its token */
        if (g_t->thr[i].tid && (g_t->thr[i].pid == me || g_t->thr[i].tid == tid)) {
            /* the stack base of a thread that has not run yet is not final: checked only for claimed entries */
            DWORD why = g_t->thr[i].claimed ? 1 : (g_t->thr[i].tid != tid || g_t->thr[i].pid != me) ? 3 : 0;
            if (why) { slot_unref(g_t->thr[i].slot); memset(&g_t->thr[i], 0, sizeof(TTHR)); ch |= 1; rt = why; }
            else { g_t->thr[i].claimed = 1; ch |= 2; }
        }
    if (ch) bump();
    tunlock();
    if (ch & 1) kex_crashnote("--- sandbox: entries of an earlier process / thread with this id removed (pid, process why, thread why, -; 1 claimed before, 2 other environment block, 3 other process)", me, rp, rt, 0);
    { void kex_sbx_lock(void); kex_sbx_lock(); }          /* sbxvxd_ext.c (M5 S3) */
}
/* kexnt DLL_THREAD_ATTACH: an entry for this thread id from an earlier thread */
void kex_tok_thread_attach(void)
{
    TTHR *t; DWORD st;
    if (!g_t) return;
    st = own_stack();
    tlock();
    if ((t = thr_find(GetCurrentThreadId())) != NULL && (t->pid != GetCurrentProcessId() || (t->stack && t->stack != st))) {
        slot_unref(t->slot); memset(t, 0, sizeof(*t)); bump();
    }
    tunlock();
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
/* M5 diagnostics: every refusal of this file is noted (first 80 per process): error, caller chain */
static void failnote(const char *what, DWORD e, DWORD a)
{
    static LONG n; DWORD *fp = (DWORD *)__builtin_frame_address(0), *f1, *f2;
    if (InterlockedIncrement(&n) > 80) return;
    f1 = !IsBadReadPtr((void *)fp[0], 8) ? (DWORD *)fp[0] : NULL;
    f2 = f1 && !IsBadReadPtr((void *)f1[0], 8) ? (DWORD *)f1[0] : NULL;
    kex_crashnote(what, e, a, f1 ? f1[1] : 0, f2 ? f2[1] : 0);
}
static BOOL fail_(DWORD e, DWORD line)
{
    if (e != ERROR_INSUFFICIENT_BUFFER && e != ERROR_NO_TOKEN)   /* the normal answers to a size query / a thread that does not impersonate */
        failnote("--- token_ext refused (error, source line, caller, caller's caller)", e, line);
    SetLastError(e); return FALSE;
}
#define fail(e) fail_((e), __LINE__)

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
        if (k.flags & TF_NULL_DACL) return put_dw(0, buf, len, ret);
        if (!k.dacl_len) { BOOL kex_default_dacl(void *, DWORD, PDWORD); return kex_default_dacl(buf, len, ret); }   /* build NEXT: what sd_default uses (secsid_ext.c) */
        if (!need(4 + k.dacl_len, len, ret, buf)) return FALSE;
        *(DWORD *)buf = (DWORD)(ULONG_PTR)((BYTE *)buf + 4);
        memcpy((BYTE *)buf + 4, k.dacl, k.dacl_len);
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
    case 29: return put_dw(k.ac != 0, buf, len, ret);                                                /* TokenIsAppContainer */
    case 32: return put_dw(k.ac ? k.id : 0, buf, len, ret);                                          /* TokenAppContainerNumber */
    case 30: {                                                                                       /* TokenCapabilities */
        const void *cp[TMAX_CAP]; DWORD ca[TMAX_CAP];
        for (i = 0; i < (int)k.ncap; i++) { cp[i] = k.cap[i]; ca[i] = G_ENABLED; }
        return put_sids((int)k.ncap, cp, ca, buf, len, ret); }
    case 31: return k.ac ? put_sid1(k.acsid, 4, 0, buf, len, ret) : put_dw(0, buf, len, ret);        /* TokenAppContainerSid */
    case 13: {                                                                                       /* TokenGroupsAndPrivileges */
        /* {SidCount, SidLength, Sids, RestrictedSidCount, RestrictedSidLength, RestrictedSids, PrivilegeCount,
         *  PrivilegeLength, Privileges, AuthenticationId (8)} then the arrays and SIDs */
        DWORD hdr = 40, sl = 0, rl = 0, pl = 12 * k.npriv, n, off; BYTE *b = (BYTE *)buf; DWORD *d;
        sid_user(&x); for (i = 0; i < NG; i++) sid_group(i, &g[i]);
        sl = 8 * (NG + 1) + tsid_len(&x); for (i = 0; i < NG; i++) sl += tsid_len(&g[i]);
        rl = 8 * k.nrs; for (i = 0; i < (int)k.nrs; i++) rl += tsid_len(k.rs[i]);
        n = hdr + sl + rl + pl;
        if (!need(n, len, ret, buf)) return FALSE;
        d = (DWORD *)b; memset(b, 0, n); off = hdr;
        d[0] = NG + 1; d[1] = sl; d[2] = (DWORD)(ULONG_PTR)(b + off);
        {   DWORD sidoff = off + 8 * (NG + 1); int j;
            for (j = 0; j <= NG; j++) {
                const TSID *sp = j == 0 ? &x : &g[j - 1];
                ((DWORD *)(b + off))[2 * j] = (DWORD)(ULONG_PTR)(b + sidoff); ((DWORD *)(b + off))[2 * j + 1] = j == 0 ? k.user_attr : k.gattr[j - 1];
                memcpy(b + sidoff, sp, tsid_len(sp)); sidoff += tsid_len(sp);
            }
            off += sl;
            d[3] = k.nrs; d[4] = rl; d[5] = k.nrs ? (DWORD)(ULONG_PTR)(b + off) : 0;
            sidoff = off + 8 * k.nrs;
            for (j = 0; j < (int)k.nrs; j++) {
                ((DWORD *)(b + off))[2 * j] = (DWORD)(ULONG_PTR)(b + sidoff); ((DWORD *)(b + off))[2 * j + 1] = G_ENABLED | 3;
                memcpy(b + sidoff, k.rs[j], tsid_len(k.rs[j])); sidoff += tsid_len(k.rs[j]);
            }
            off += rl;
        }
        d[6] = k.npriv; d[7] = pl; d[8] = k.npriv ? (DWORD)(ULONG_PTR)(b + off) : 0;
        memcpy(b + off, k.priv, pl);
        ((DWORD *)b)[9] = 1000;                                                                      /* AuthenticationId (low part; high in the next DWORD is 0) */
        return TRUE;
    }
    case 15: return put_dw((k.flags & TF_SANDBOX_INERT) != 0, buf, len, ret);                         /* TokenSandBoxInert */
    case 17: if (!need(8, len, ret, buf)) return FALSE; memset(buf, 0, 8); return TRUE;              /* TokenOrigin: no origin logon session */
    case 19: return fail(ERROR_NO_SUCH_LOGON_SESSION);                                               /* TokenLinkedToken: no split (UAC) token on 98 */
    case 39: case 43: if (!need(12, len, ret, buf)) return FALSE; memset(buf, 0, 12); ((WORD *)buf)[0] = 1; return TRUE;   /* security / singleton attributes: none */
    case 40: return put_dw(k.nrs != 0, buf, len, ret);                                               /* TokenIsRestricted */
    case 41: return put_dw(0, buf, len, ret);                                                        /* TokenProcessTrustLevel: none */
    case 42: case 45: case 46: return put_dw(0, buf, len, ret);                                      /* private namespace, child process flags, LPAC */
    case 47: return put_dw(k.nrs != 0 || k.il < IL_LOW, buf, len, ret);                              /* TokenIsSandboxed */
    }
    failnote("--- GetTokenInformation: class not modelled (class, len, -, -)", cls, len);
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
        if (!acl) { k->dacl_len = 0; k->flags |= TF_NULL_DACL; }
        else if (IsBadReadPtr(acl, 8) || acl_size(acl) > TDACL || IsBadReadPtr(acl, acl_size(acl))) { r = FALSE; e = ERROR_INVALID_ACL; }
        else { k->dacl_len = acl_size(acl); memcpy(k->dacl, acl, k->dacl_len); k->flags &= ~TF_NULL_DACL; }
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
    if (!r) failnote("--- token_ext SetTokenInformation refused (error, class, caller, caller's caller)", e, cls);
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
/* Windows 98's MapGenericMask does nothing (probes/mapgen.c). Chromium maps GENERIC_READ | GENERIC_EXECUTE with it before the access
 * check of its own chrome.exe; unmapped the check fails, the sandboxed network service does not start, Chromium starts it again
 * without the first page's request: the page stayed blank until F5 (0 of 8 starts with the sandbox, 2026-12-23). */
VOID KEXAPI kex_MapGenericMask(PDWORD mask, PGENERIC_MAPPING g)
{
    DWORD m = *mask;
    if (m & GENERIC_READ) m |= g->GenericRead;
    if (m & GENERIC_WRITE) m |= g->GenericWrite;
    if (m & GENERIC_EXECUTE) m |= g->GenericExecute;
    if (m & GENERIC_ALL) m |= g->GenericAll;
    *mask = m & 0x0FFFFFFF;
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
        t->tid = tid; t->pid = pid; t->slot = d; t->stack = stack_of_thread(thread); slot_ref(d);
        {   TPROC *tp = proc_find(pid); t->claimed = !(tp && !tp->claimed); }   /* main thread of a child not yet started */
    }
    bump(); tunlock();
    if (!tok && !thread) { void kex_sbx_lock(void); kex_sbx_lock(); }   /* sbxvxd_ext.c (M5 S3): the last impersonation may have ended */
    SetLastError(ERROR_SUCCESS);
    return TRUE;
}
BOOL kex_tok_impersonate(HANDLE tok)
{
    HANDLE imp; BOOL r;
    if (!kex_tok_duplicate(tok, 0, 2, 2, &imp)) return FALSE;
    r = kex_tok_set_thread(NULL, imp);
    kex_tok_close(imp); hnote(2, imp); CloseHandle(imp);
    return r;
}
BOOL kex_tok_impersonate_self(DWORD level)
{
    HANDLE p, imp; BOOL r;
    if (!kex_tok_open_process(GetCurrentProcess(), TOKEN_DUPLICATE, &p)) return FALSE;
    r = kex_tok_duplicate(p, 0, (int)level, 2, &imp);
    kex_tok_close(p); hnote(2, p); CloseHandle(p);
    if (!r) return FALSE;
    r = kex_tok_set_thread(NULL, imp);
    kex_tok_close(imp); hnote(2, imp); CloseHandle(imp);
    return r;
}
BOOL kex_tok_revert(void) { return kex_tok_set_thread(NULL, NULL); }

/* ================================================================ helpers for other files' wrappers */
/* CreateFile & co.: the file's (fixed) descriptor. TRUE = allowed. */
BOOL kex_tok_file_ok(const char *name, LPCWSTR namew, DWORD access, DWORD flags)
{
    if (!kex_tok_active()) return TRUE;
    return (namew ? kex_tok_check_path_w(namew, access | SYNCHRONIZE | FILE_READ_ATTRIBUTES | ((flags & FILE_FLAG_DELETE_ON_CLOSE) ? DELETE : 0)) :
        kex_tok_check_path(name, access | SYNCHRONIZE | FILE_READ_ATTRIBUTES | ((flags & FILE_FLAG_DELETE_ON_CLOSE) ? DELETE : 0)));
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

int kex_ntroute_open_token(int thread, HANDLE obj, DWORD access, BOOL self, PHANDLE out, BOOL *ok);   /* ntroute_ext.c (M5 S2) */
int kex_ntroute_open_pt(int thread, DWORD access, BOOL inh, DWORD id, HANDLE *out);
int kex_ntroute_regkey(int create, HKEY k, LPCWSTR sub, DWORD opt, REGSAM sam, LPSECURITY_ATTRIBUTES sa, PHKEY out, LPDWORD disp, LONG *err);
/* ---- threads (M5 S2). NT keeps a descriptor per thread; here a thread is judged by its owner process's descriptor
 * (kex_tok_check_process) with the thread rights mapped to the process rights of the same kind. */
#include <tlhelp32.h>
BOOL kex_tok_check_thread(DWORD tid, DWORD desired)
{
    static const DWORD map[][2] = { { 0x1, 0x1 } /* TERMINATE */, { 0x2, 0x800 } /* SUSPEND_RESUME */, { 0x8, 0x10 } /* GET_CONTEXT: VM_READ */,
        { 0x10, 0x20 } /* SET_CONTEXT: VM_WRITE */, { 0x20, 0x200 } /* SET_INFORMATION */, { 0x40, 0x400 } /* QUERY_INFORMATION */,
        { 0x80, 0x200 } /* SET_THREAD_TOKEN */, { 0x100, 0x8 } /* IMPERSONATE: VM_OPERATION */, { 0x200, 0x8 } /* DIRECT_IMPERSONATION */,
        { 0x400, 0x2000 } /* SET_LIMITED_INFORMATION */, { 0x800, 0x1000 } /* QUERY_LIMITED_INFORMATION */ };
    HANDLE sn; THREADENTRY32 te; DWORD owner = 0, pd = desired & 0xFFFF0000UL; int i;
    if (!kex_tok_active() || !tid) return TRUE;
    if ((desired & 0x3FF) == 0x3FF) pd |= 0x1FFF;                    /* THREAD_ALL_ACCESS */
    else for (i = 0; i < (int)(sizeof(map) / sizeof(map[0])); i++) if (desired & map[i][0]) pd |= map[i][1];
    if ((sn = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)) == INVALID_HANDLE_VALUE) return TRUE;
    te.dwSize = sizeof(te);
    if (Thread32First(sn, &te)) do {
        if ((te.th32ThreadID | 0x80000000UL) == (tid | 0x80000000UL)) { owner = te.th32OwnerProcessID; break; }
        te.dwSize = sizeof(te);
    } while (Thread32Next(sn, &te));
    CloseHandle(sn);
    if (!owner) return TRUE;                                          /* no such thread: OpenThread itself fails */
    return kex_tok_check_process(kex_pid_real(owner), pd);
}
typedef HANDLE (WINAPI *T_OTH)(DWORD, BOOL, DWORD);
HANDLE KEXAPI kex_OpenThread(DWORD access, BOOL inherit, DWORD tid)
{
    T_OTH f = (T_OTH)(void *)kex_prev_impl("KERNEL32.DLL", "OpenThread"); HANDLE h;
    if (kex_tok_on()) {
        if (kex_ntroute_open_pt(1, access, inherit, tid, &h)) return h;
        if (!kex_tok_check_thread(tid, access)) return NULL;
    }
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return NULL; }
    return f(access, inherit, tid);
}

/* ---- token API */
typedef BOOL (WINAPI *T_OPT)(HANDLE, DWORD, PHANDLE);
BOOL KEXAPI kex_OpenProcessToken(HANDLE process, DWORD access, PHANDLE out)
{
    PREVF(T_OPT, f, "ADVAPI32.DLL", "OpenProcessToken");
    BOOL ok;
    if (kex_tok_on() && tab()) { if (kex_ntroute_open_token(0, process, access, FALSE, out, &ok)) return ok; return kex_tok_open_process(process, access, out); }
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
    /* build 216: without the token layer KernelEx's stub said "member" for every group there is. Microsoft Edge asks for Local System
     * and does not run as that account (exit code 1002 right after its start). The answer now comes from the identity
     * GetTokenInformation gives (secsid_ext.c: user, primary group, groups); Local System only for a service kexnt runs. */
    if (tsid_ok(sid) && is && !IsBadWritePtr(is, sizeof(*is))) {
        BOOL kex_svc_self(void); TSID t; int i; BOOL m; (void)f;
        sid_user(&t); m = tsid_eq(sid, &t); t.sub[4] = 513; m |= tsid_eq(sid, &t);
        for (i = 0; i < NG && !m; i++) { sid_group(i, &t); m = tsid_eq(sid, &t); }
        if (!m) { tsid_mk(&t, 5, 1, 18, 0, 0, 0, 0); m = tsid_eq(sid, &t) && kex_svc_self(); }
        *is = m; SetLastError(ERROR_SUCCESS); return TRUE;
    }
    return fail(ERROR_INVALID_PARAMETER);
}
typedef BOOL (WINAPI *T_AC)(PSECURITY_DESCRIPTOR, HANDLE, DWORD, PGENERIC_MAPPING, PPRIVILEGE_SET, LPDWORD, LPDWORD, LPBOOL);
BOOL KEXAPI kex_AccessCheck(PSECURITY_DESCRIPTOR sd, HANDLE tok, DWORD desired, PGENERIC_MAPPING gm, PPRIVILEGE_SET ps,
                            LPDWORD pslen, LPDWORD granted, LPBOOL status)
{
    BOOL KEXAPI kexb_AccessCheck(PSECURITY_DESCRIPTOR, HANDLE, DWORD, PGENERIC_MAPPING, PPRIVILEGE_SET, LPDWORD, LPDWORD, LPBOOL);   /* secsid_ext.c */
    if (kex_tok_on() && kex_tok_is(tok)) return kex_tok_accesscheck(sd, tok, desired, gm, ps, pslen, granted, status);
    return kexb_AccessCheck(sd, tok, desired, gm, ps, pslen, granted, status);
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
/* build 216: alias\name of an open private namespace (edge_ext.c) -> its Windows 98 name; other names unchanged */
LPCSTR kex_pns_a(LPCSTR name, char *buf, int cb); LPCWSTR kex_pns_w(LPCWSTR name, WCHAR *buf, int cch);
#define PNSA char pb_[MAX_PATH + 32]; name = kex_pns_a(name, pb_, sizeof(pb_));
#define PNSW WCHAR pb_[MAX_PATH + 32]; name = kex_pns_w(name, pb_, MAX_PATH + 32);
#define NOFN { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return NULL; }
HANDLE KEXAPI kex_CreateEventA(LPSECURITY_ATTRIBUTES sa, BOOL manual, BOOL initial, LPCSTR name)
{ PNSA PREVF(T_CEA, f, "KERNEL32.DLL", "CreateEventA"); if (!f) NOFN; return kex_tok_after_create(f(sa, manual, initial, name), 1, sa, name && *name, EVENT_ALL_ACCESS); }
HANDLE KEXAPI kex_CreateEventW(LPSECURITY_ATTRIBUTES sa, BOOL manual, BOOL initial, LPCWSTR name)
{ PNSW PREVF(T_CEW, f, "KERNEL32.DLL", "CreateEventW"); if (!f) NOFN; return kex_tok_after_create(f(sa, manual, initial, name), 1, sa, name && *name, EVENT_ALL_ACCESS); }
HANDLE KEXAPI kexb_OpenEventA(DWORD, BOOL, LPCSTR);   /* w10_ext.c: NT's error for a missing name */
HANDLE KEXAPI kex_OpenEventA(DWORD access, BOOL inherit, LPCSTR name)
{ PNSA HANDLE kex_desk_event_a(HANDLE, BOOL, LPCSTR); return kex_tok_after_open(kex_desk_event_a(kexb_OpenEventA(access, inherit, name), inherit, name), 1, access); }
HANDLE KEXAPI kexb_OpenEventW(DWORD, BOOL, LPCWSTR);   /* w10_ext.c: NT's error for a missing name */
HANDLE KEXAPI kex_OpenEventW(DWORD access, BOOL inherit, LPCWSTR name)
{ PNSW HANDLE kex_desk_event_w(HANDLE, BOOL, LPCWSTR); return kex_tok_after_open(kex_desk_event_w(kexb_OpenEventW(access, inherit, name), inherit, name), 1, access); }
HANDLE KEXAPI kex_CreateMutexA(LPSECURITY_ATTRIBUTES sa, BOOL own, LPCSTR name)
{ PNSA PREVF(T_CMA, f, "KERNEL32.DLL", "CreateMutexA"); if (!f) NOFN; return kex_tok_after_create(f(sa, own, name), 2, sa, name && *name, MUTEX_ALL_ACCESS); }
HANDLE KEXAPI kex_CreateMutexW(LPSECURITY_ATTRIBUTES sa, BOOL own, LPCWSTR name)
{ PNSW PREVF(T_CMW, f, "KERNEL32.DLL", "CreateMutexW"); if (!f) NOFN; return kex_tok_after_create(f(sa, own, name), 2, sa, name && *name, MUTEX_ALL_ACCESS); }
HANDLE KEXAPI kexb_OpenMutexA(DWORD, BOOL, LPCSTR);   /* w10_ext.c: NT's error for a missing name */
HANDLE KEXAPI kex_OpenMutexA(DWORD access, BOOL inherit, LPCSTR name)
{ PNSA return kex_tok_after_open(kexb_OpenMutexA(access, inherit, name), 2, access); }
HANDLE KEXAPI kexb_OpenMutexW(DWORD, BOOL, LPCWSTR);   /* w10_ext.c: NT's error for a missing name */
HANDLE KEXAPI kex_OpenMutexW(DWORD access, BOOL inherit, LPCWSTR name)
{ PNSW return kex_tok_after_open(kexb_OpenMutexW(access, inherit, name), 2, access); }
HANDLE KEXAPI kex_CreateSemaphoreA(LPSECURITY_ATTRIBUTES sa, LONG init, LONG max, LPCSTR name)
{ PNSA PREVF(T_CSA, f, "KERNEL32.DLL", "CreateSemaphoreA"); if (!f) NOFN; return kex_tok_after_create(f(sa, init, max, name), 3, sa, name && *name, SEMAPHORE_ALL_ACCESS); }
HANDLE KEXAPI kex_CreateSemaphoreW(LPSECURITY_ATTRIBUTES sa, LONG init, LONG max, LPCWSTR name)
{ PNSW PREVF(T_CSW, f, "KERNEL32.DLL", "CreateSemaphoreW"); if (!f) NOFN; return kex_tok_after_create(f(sa, init, max, name), 3, sa, name && *name, SEMAPHORE_ALL_ACCESS); }
HANDLE KEXAPI kexb_OpenSemaphoreA(DWORD, BOOL, LPCSTR);   /* w10_ext.c: NT's error for a missing name */
HANDLE KEXAPI kex_OpenSemaphoreA(DWORD access, BOOL inherit, LPCSTR name)
{ PNSA return kex_tok_after_open(kexb_OpenSemaphoreA(access, inherit, name), 3, access); }
HANDLE KEXAPI kexb_OpenSemaphoreW(DWORD, BOOL, LPCWSTR);   /* w10_ext.c: NT's error for a missing name */
HANDLE KEXAPI kex_OpenSemaphoreW(DWORD access, BOOL inherit, LPCWSTR name)
{ PNSW return kex_tok_after_open(kexb_OpenSemaphoreW(access, inherit, name), 3, access); }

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
static int reg_route_a(int create, HKEY k, LPCSTR sub, DWORD opt, REGSAM sam, LPSECURITY_ATTRIBUTES sa, PHKEY out, LPDWORD disp, LONG *e)
{
    WCHAR w[MAX_PATH];
    if (!kex_tok_on() || !kex_tok_active()) return 0;
    if (sub && !MultiByteToWideChar(CP_ACP, 0, sub, -1, w, MAX_PATH)) return 0;
    return kex_ntroute_regkey(create, k, sub ? w : NULL, opt, sam, sa, out, disp, e);
}
void kex_prn_regkeys(HKEY root, LPCWSTR sub);   /* spool_ext.c: NT's printer list in the registry (build NEXT) */
static void prn_regkeys_a(HKEY k, LPCSTR sub)
{
    WCHAR w[MAX_PATH];
    if (sub && k != HKEY_LOCAL_MACHINE && k != HKEY_CLASSES_ROOT && MultiByteToWideChar(CP_ACP, 0, sub, -1, w, MAX_PATH)) kex_prn_regkeys(k, w);
}
LONG KEXAPI kex_RegOpenKeyExA(HKEY k, LPCSTR sub, DWORD opt, REGSAM sam, PHKEY out)
{
    PREVF(T_ROEA, f, "ADVAPI32.DLL", "RegOpenKeyExA"); LONG e;
    if (reg_route_a(0, k, sub, opt, KEYACC(sam), NULL, out, NULL, &e)) return e;
    KEYCHECK(KEYACC(sam));
    prn_regkeys_a(k, sub);
    return f ? f(k, sub, opt, sam, out) : ERROR_CALL_NOT_IMPLEMENTED;
}
int kex_devclass_alias(void *open, HKEY k, LPCWSTR sub, DWORD opt, REGSAM sam, PHKEY out, LONG *err);   /* dispdev_ext.c */
LONG KEXAPI kex_RegOpenKeyExW(HKEY k, LPCWSTR sub, DWORD opt, REGSAM sam, PHKEY out)
{
    PREVF(T_ROEW, f, "ADVAPI32.DLL", "RegOpenKeyExW"); LONG e;
    if (kex_ntroute_regkey(0, k, sub, opt, KEYACC(sam), NULL, out, NULL, &e)) return e;
    KEYCHECK(KEYACC(sam));
    if (!f) return ERROR_CALL_NOT_IMPLEMENTED;
    kex_prn_regkeys(k, sub);
    e = f(k, sub, opt, sam, out);
    if (e == ERROR_FILE_NOT_FOUND) { LONG e2; if (kex_devclass_alias((void *)f, k, sub, opt, sam, out, &e2)) return e2; }   /* build 208 */
    return e;
}
LONG KEXAPI kex_RegCreateKeyExA(HKEY k, LPCSTR sub, DWORD r, LPSTR cls, DWORD opt, REGSAM sam, LPSECURITY_ATTRIBUTES sa, PHKEY out, LPDWORD disp)
{ PREVF(T_RCEA, f, "ADVAPI32.DLL", "RegCreateKeyExA"); LONG e; if (!cls && reg_route_a(1, k, sub, opt, KEYACC(sam), sa, out, disp, &e)) return e; KEYCHECK(KEYACC(sam) | KEY_CREATE_SUB_KEY); prn_regkeys_a(k, sub); return f ? f(k, sub, r, cls, opt, sam, sa, out, disp) : ERROR_CALL_NOT_IMPLEMENTED; }
LONG KEXAPI kex_RegCreateKeyExW(HKEY k, LPCWSTR sub, DWORD r, LPWSTR cls, DWORD opt, REGSAM sam, LPSECURITY_ATTRIBUTES sa, PHKEY out, LPDWORD disp)
{ PREVF(T_RCEW, f, "ADVAPI32.DLL", "RegCreateKeyExW"); LONG e; if (!cls && kex_ntroute_regkey(1, k, sub, opt, KEYACC(sam), sa, out, disp, &e)) return e; KEYCHECK(KEYACC(sam) | KEY_CREATE_SUB_KEY); kex_prn_regkeys(k, sub); return f ? f(k, sub, r, cls, opt, sam, sa, out, disp) : ERROR_CALL_NOT_IMPLEMENTED; }
LONG KEXAPI kex_RegOpenKeyA(HKEY k, LPCSTR sub, PHKEY out)
{ PREVF(T_ROA, f, "ADVAPI32.DLL", "RegOpenKeyA"); KEYCHECK(MAXIMUM_ALLOWED); prn_regkeys_a(k, sub); return f ? f(k, sub, out) : ERROR_CALL_NOT_IMPLEMENTED; }
LONG KEXAPI kex_RegOpenKeyW(HKEY k, LPCWSTR sub, PHKEY out)
{ PREVF(T_ROW, f, "ADVAPI32.DLL", "RegOpenKeyW"); KEYCHECK(MAXIMUM_ALLOWED); kex_prn_regkeys(k, sub); return f ? f(k, sub, out) : ERROR_CALL_NOT_IMPLEMENTED; }
LONG KEXAPI kex_RegCreateKeyA(HKEY k, LPCSTR sub, PHKEY out)
{ PREVF(T_ROA, f, "ADVAPI32.DLL", "RegCreateKeyA"); KEYCHECK(MAXIMUM_ALLOWED | KEY_CREATE_SUB_KEY); prn_regkeys_a(k, sub); return f ? f(k, sub, out) : ERROR_CALL_NOT_IMPLEMENTED; }
LONG KEXAPI kex_RegCreateKeyW(HKEY k, LPCWSTR sub, PHKEY out)
{ PREVF(T_ROW, f, "ADVAPI32.DLL", "RegCreateKeyW"); KEYCHECK(MAXIMUM_ALLOWED | KEY_CREATE_SUB_KEY); kex_prn_regkeys(k, sub); return f ? f(k, sub, out) : ERROR_CALL_NOT_IMPLEMENTED; }
LONG KEXAPI kexb_RegDeleteKeyA(HKEY, LPCSTR); LONG KEXAPI kexb_RegDeleteKeyW(HKEY, LPCWSTR);   /* ntreg_ext.c: NT's delete */
LONG KEXAPI kex_RegDeleteKeyA(HKEY k, LPCSTR sub) { KEYCHECK(DELETE); return kexb_RegDeleteKeyA(k, sub); }
LONG KEXAPI kex_RegDeleteKeyW(HKEY k, LPCWSTR sub) { KEYCHECK(DELETE); return kexb_RegDeleteKeyW(k, sub); }

/* ================================================================ M5 S5a: window stations and desktops
 * Windows 98 has one screen and no window stations or desktops; USER32 has no such objects. Chromium's broker needs
 * them before it starts anything: CreateAlternateDesktop(kAlternateWinstation) CHECKs (sandbox.cc:71) that it can make
 * a new window station and a desktop in it, read and set their security, and name them for the target's STARTUPINFO.
 * Here they are kexnt objects (a kernel handle + a record in the shared table): name, kind, parent window station,
 * DACL and integrity label. WinSta0 and WinSta0\Default are the one real screen. A process records the window station
 * and desktop it was started on (STARTUPINFO.lpDesktop) or switched to (SetProcessWindowStation).
 * What a desktop guarantees on NT - processes on another desktop cannot reach its windows, hooks, clipboard or
 * atoms, and its windows are never on the user's screen - is enforced by S5b (UI layer, KXSBX); until then an
 * alternate desktop is a name and a descriptor only. Only with SandboxEnforce=1; otherwise the previous answers. */
static const MAPPING M_WINSTA = { 0x20303, 0x2001C, 0x20060, 0xF037F };
static const MAPPING M_DESK   = { 0x20041, 0x200BE, 0x20100, 0xF01FF };
static int wlen(const WCHAR *w) { int n = 0; while (w && w[n]) n++; return n; }
static int weq_i(const WCHAR *a, const WCHAR *b)
{
    for (;; a++, b++) {
        WCHAR x = *a, y = *b;
        if (x >= 'a' && x <= 'z') x -= 32;
        if (y >= 'a' && y <= 'z') y -= 32;
        if (x != y) return 0;
        if (!x) return 1;
    }
}
static void wcopy(WCHAR *d, const WCHAR *s, int n) { int i; for (i = 0; i < n - 1 && s && s[i]; i++) d[i] = s[i]; d[i] = 0; }
/* lock held: record index of (kind, name, parent) or -1 */
static LONG uo_find(DWORD kind, const WCHAR *name, LONG parent)
{
    LONG i;
    for (i = 0; i < NUO; i++)
        if (g_t->uo[i].kind == kind && (kind == 1 || g_t->uo[i].parent == parent) && weq_i(g_t->uo[i].name, name)) return i;
    return -1;
}
/* window stations and desktops nobody has any more: counted from the handles and processes that exist, not from the running count.
 * 2026-12-24: a process that ended kept its desktop's count up, so every start of Chrome or Edge left a desktop behind; with
 * all 32 places taken CreateDesktop failed and Chromium's sandbox stopped the browser at its start (error 11, cannot create
 * desktop) - after some 15 rounds of the stress run, until Windows was restarted. probes/deskleak.c. */
static void uo_sweep(void)
{
    LONG r, n; int i, kind;
    for (i = 0; i < NPROC; i++) if (g_t->proc[i].pid && !pid_alive(g_t->proc[i].pid)) { slot_unref(g_t->proc[i].slot); memset(&g_t->proc[i], 0, sizeof(TPROC)); }
    for (i = 0; i < NHND; i++) if (g_t->hnd[i].obj && g_t->hnd[i].uo > 0 && g_t->hnd[i].pid && !pid_alive(g_t->hnd[i].pid)) memset(&g_t->hnd[i], 0, sizeof(THND));
    for (kind = 2; kind; kind--)                                   /* desktops first: they keep their window station */
        for (r = 0; r < NUO; r++) {
            TUO *u = &g_t->uo[r];
            if (u->kind != (DWORD)kind || (!u->refs && !u->builtin && pid_alive(u->maker))) continue;   /* 0: its creator, without the lock for a moment, has no handle yet */
            for (n = 0, i = 0; i < NHND; i++) if (g_t->hnd[i].obj && g_t->hnd[i].uo == r + 1) n++;
            for (i = 0; i < NPROC; i++) if (g_t->proc[i].pid && (g_t->proc[i].desk == r + 1 || g_t->proc[i].winsta == r + 1)) n++;
            if (kind == 1) for (i = 0; i < NUO; i++) if (g_t->uo[i].kind == 2 && g_t->uo[i].parent == r) n++;
            if (n || u->builtin) u->refs = n; else memset(u, 0, sizeof(*u));
        }
}
static LONG uo_new(DWORD kind, const WCHAR *name, LONG parent, DWORD builtin)
{
    LONG i;
    if (!builtin) { gc(); uo_sweep(); }                            /* gc: entries of handles that are gone, too */
    for (i = 0; i < NUO; i++) if (!g_t->uo[i].kind) {
        memset(&g_t->uo[i], 0, sizeof(TUO));
        g_t->uo[i].kind = kind; g_t->uo[i].parent = parent; g_t->uo[i].builtin = builtin; g_t->uo[i].il = IL_MEDIUM; g_t->uo[i].ilpol = 1;
        g_t->uo[i].maker = GetCurrentProcessId();
        wcopy(g_t->uo[i].name, name, UO_NAME);
        return i;
    }
    return -1;
}
static LONG uo_winsta0(void) { static const WCHAR n[] = { 'W','i','n','S','t','a','0',0 }; LONG r = uo_find(1, n, -1); return r >= 0 ? r : uo_new(1, n, -1, 1); }
static LONG uo_default(void) { static const WCHAR n[] = { 'D','e','f','a','u','l','t',0 }; LONG w = uo_winsta0(), r = uo_find(2, n, w); return r >= 0 ? r : uo_new(2, n, w, 1); }
static LONG uo_proc_winsta(void) { TPROC *p = proc_find(GetCurrentProcessId()); return p && p->winsta > 0 ? p->winsta - 1 : uo_winsta0(); }
static LONG uo_proc_desk(void) { TPROC *p = proc_find(GetCurrentProcessId()); return p && p->desk > 0 ? p->desk - 1 : uo_default(); }
/* lock held: a new handle for record r */
static HANDLE uo_handle(LONG r)
{
    HANDLE h; THND *e;
    if (r < 0) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    if ((h = hnd_new(-1)) == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY) {   /* hnd_new refuses slot -1: do it here */
        void *o;
        if (!(e = hnd_find(NULL))) { gc(); e = hnd_find(NULL); }
        if (!e || !(h = CreateEventA(NULL, TRUE, FALSE, NULL))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
        if (!(o = kex_handle_obj(h))) { CloseHandle(h); SetLastError(ERROR_INVALID_HANDLE); return NULL; }
        drop_stale(o);
        e->obj = o; e->slot = -1; e->uo = r + 1; e->pid = GetCurrentProcessId(); g_t->uo[r].refs++;
        hnote(1, h);
    }
    return h;
}
static LONG uo_of(HANDLE h)   /* lock held: record of a window station / desktop handle, or -1 */
{
    THND *e; void *o;
    if (!h || h == INVALID_HANDLE_VALUE || !(o = kex_handle_obj(h))) return -1;
    e = hnd_find(o);
    return e && e->uo > 0 ? e->uo - 1 : -1;
}
static void uo_set_sd(TUO *u, LPSECURITY_ATTRIBUTES sa)
{
    const BYTE *owner, *dacl, *sacl; BOOL dp;
    if (sa && sa->lpSecurityDescriptor && sd_parts(sa->lpSecurityDescriptor, &owner, &dacl, &dp, &sacl)) {
        if (sacl) label_of(sacl, &u->il, &u->ilpol);
        if (!dp || !dacl) u->dacl_len = 0xFFFFFFFF;
        else if (acl_size(dacl) <= sizeof(u->dacl)) { u->dacl_len = acl_size(dacl); memcpy(u->dacl, dacl, u->dacl_len); }
    }
}
/* the access check for opening / using record r (desired rights of its kind). TRUE = allowed. */
static BOOL uo_access(LONG r, DWORD desired)
{
    TOK k; TUO u; BYTE b[TDACL + 64]; void *sd; BOOL ok; DWORD got;
    if (!kex_tok_active()) return TRUE;
    effective(&k);
    tlock(); u = g_t->uo[r]; tunlock();
    sd = u.dacl_len == 0xFFFFFFFF ? NULL : u.dacl_len ? sd_build(b, NULL, NULL, 0, u.dacl) : sd_default(b, NULL);
    if (sd && u.il != IL_MEDIUM) {
        BYTE l[8 + 8 + 12]; TSID x; ASD *a = (ASD *)sd;
        l[0] = 2; l[1] = 0; *(WORD *)(l + 2) = sizeof(l); *(WORD *)(l + 4) = 1; *(WORD *)(l + 6) = 0;
        l[8] = 0x11; l[9] = 0; *(WORD *)(l + 10) = 8 + 12; *(DWORD *)(l + 12) = u.ilpol;
        tsid_mk(&x, 16, 1, u.il, 0, 0, 0, 0); memcpy(l + 16, &x, 12);
        a->sacl = l; a->ctl |= SE_SACL_PRESENT_K;
        got = ac_check(&k, sd, desired, u.kind == 1 ? &M_WINSTA : &M_DESK, &ok);
    } else got = ac_check(&k, sd, desired, u.kind == 1 ? &M_WINSTA : &M_DESK, &ok);
    if (!ok) { deny_note("--- sandbox: window station / desktop denied (kind, desired, granted, thread)", u.kind, desired, got); SetLastError(ERROR_ACCESS_DENIED); }
    return ok;
}

static HANDLE g_proc_winsta_h, g_proc_desk_h; static LONG g_proc_winsta_r = -1, g_proc_desk_r = -1;
HANDLE kex_uo_get_process_winsta(void)
{
    LONG r; HANDLE h;
    tlock(); r = uo_proc_winsta();
    if (r == g_proc_winsta_r && g_proc_winsta_h) { tunlock(); return g_proc_winsta_h; }   /* NT: the same handle every time; never close it */
    h = uo_handle(r); if (h) { g_proc_winsta_h = h; g_proc_winsta_r = r; }
    tunlock();
    return h;
}
HANDLE kex_uo_get_thread_desktop(DWORD tid)
{
    LONG r; HANDLE h;
    (void)tid;                                           /* every thread of a process is on the process's desktop */
    tlock(); r = uo_proc_desk();
    if (r == g_proc_desk_r && g_proc_desk_h) { tunlock(); return g_proc_desk_h; }
    h = uo_handle(r); if (h) { g_proc_desk_h = h; g_proc_desk_r = r; }
    tunlock();
    return h;
}
BOOL kex_uo_set_process_winsta(HANDLE h)
{
    LONG r; TPROC *p;
    tlock();
    if ((r = uo_of(h)) < 0 || g_t->uo[r].kind != 1) { tunlock(); return fail(ERROR_INVALID_HANDLE); }
    proc_slot_or_new(GetCurrentProcessId());
    if (!(p = proc_find(GetCurrentProcessId()))) { tunlock(); return fail(ERROR_NOT_ENOUGH_MEMORY); }
    p->winsta = r + 1;
    tunlock();
    SetLastError(ERROR_SUCCESS);
    return TRUE;
}
HANDLE kex_uo_create_winsta(const WCHAR *name, DWORD flags, DWORD access, LPSECURITY_ATTRIBUTES sa)
{
    WCHAR gen[40]; LONG r; HANDLE h; BOOL existed;
    if (!name || !*name) {                                /* NT makes up "Service-0x<luid high>-<luid low>$" */
        static const char hex[] = "0123456789abcdef"; DWORD v; int i, n;
        const char *pre = "Service-0x0-";
        tlock(); v = g_t->next_id++; tunlock();
        for (n = 0; pre[n]; n++) gen[n] = (WCHAR)pre[n];
        for (i = 28; i >= 0; i -= 4) if ((v >> i) || i == 0) { for (; i >= 0; i -= 4) gen[n++] = (WCHAR)hex[(v >> i) & 15]; break; }
        gen[n++] = '$'; gen[n] = 0; name = gen;
    }
    if (wlen(name) >= UO_NAME) return (HANDLE)(ULONG_PTR)fail(ERROR_INVALID_NAME);
    tlock();
    r = uo_find(1, name, -1); existed = r >= 0;
    if (!existed && (r = uo_new(1, name, -1, 0)) >= 0) {
        TOK k; tunlock(); effective(&k); tlock();
        if (k.dacl_len && k.dacl_len <= sizeof(g_t->uo[r].dacl)) { g_t->uo[r].dacl_len = k.dacl_len; memcpy(g_t->uo[r].dacl, k.dacl, k.dacl_len); }
        if (k.il < IL_MEDIUM) g_t->uo[r].il = k.il;
        uo_set_sd(&g_t->uo[r], sa);
    }
    tunlock();
    if (r < 0) return (HANDLE)(ULONG_PTR)fail(ERROR_NOT_ENOUGH_MEMORY);
    if (existed && !uo_access(r, access)) return NULL;
    if (existed && (flags & 1)) return (HANDLE)(ULONG_PTR)fail(ERROR_ALREADY_EXISTS);   /* CWF_CREATE_ONLY */
    tlock(); h = uo_handle(r); if (!h && !existed) memset(&g_t->uo[r], 0, sizeof(TUO)); tunlock();
    if (!h) return NULL;                                  /* uo_handle's error */
    SetLastError(existed ? ERROR_ALREADY_EXISTS : ERROR_SUCCESS);
    return h;
}
HANDLE kex_uo_create_desktop(const WCHAR *name, DWORD flags, DWORD access, LPSECURITY_ATTRIBUTES sa)
{
    LONG r, ws; HANDLE h; BOOL existed;
    (void)flags;
    if (!name || !*name || wlen(name) >= UO_NAME) return (HANDLE)(ULONG_PTR)fail(ERROR_INVALID_NAME);
    tlock();
    ws = uo_proc_winsta();
    if (ws < 0) { tunlock(); return (HANDLE)(ULONG_PTR)fail(ERROR_NOT_ENOUGH_MEMORY); }
    r = uo_find(2, name, ws); existed = r >= 0;
    if (!existed && (r = uo_new(2, name, ws, 0)) >= 0) {
        TOK k; tunlock(); effective(&k); tlock();
        if (k.dacl_len && k.dacl_len <= sizeof(g_t->uo[r].dacl)) { g_t->uo[r].dacl_len = k.dacl_len; memcpy(g_t->uo[r].dacl, k.dacl, k.dacl_len); }
        if (k.il < IL_MEDIUM) g_t->uo[r].il = k.il;
        uo_set_sd(&g_t->uo[r], sa);
    }
    tunlock();
    if (r < 0) return (HANDLE)(ULONG_PTR)fail(ERROR_NOT_ENOUGH_MEMORY);
    if (existed && !uo_access(r, access)) return NULL;
    tlock(); h = uo_handle(r); if (!h && !existed) memset(&g_t->uo[r], 0, sizeof(TUO)); tunlock();
    if (!h) return NULL;                                  /* uo_handle's error */
    SetLastError(existed ? ERROR_ALREADY_EXISTS : ERROR_SUCCESS);
    return h;
}
HANDLE kex_uo_open_desktop(const WCHAR *name, DWORD access)
{
    LONG r; HANDLE h;
    tlock(); r = name ? uo_find(2, name, uo_proc_winsta()) : -1; tunlock();
    if (r < 0) return (HANDLE)(ULONG_PTR)fail(ERROR_FILE_NOT_FOUND);
    if (!uo_access(r, access)) return NULL;
    tlock(); h = uo_handle(r); tunlock();
    return h;
}
int kex_uo_is(HANDLE h) { LONG r; if (!tab()) return 0; tlock(); r = uo_of(h); tunlock(); return r >= 0; }
/* GetUserObjectInformationW: UOI_FLAGS 1, UOI_NAME 2, UOI_TYPE 3, UOI_USER_SID 4, UOI_HEAPSIZE 5, UOI_IO 6 */
BOOL kex_uo_info(HANDLE h, int idx, PVOID buf, DWORD len, LPDWORD need)
{
    TUO u; LONG r; WCHAR t[16]; const WCHAR *src = NULL; DWORD n;
    tlock(); r = uo_of(h); if (r >= 0) u = g_t->uo[r]; tunlock();
    if (r < 0) return fail(ERROR_INVALID_HANDLE);
    switch (idx) {
    case 1: { DWORD f[3] = { 0, 0, u.kind == 1 ? (DWORD)(u.builtin ? 1 /* WSF_VISIBLE */ : 0) : 0 };
        if (need) *need = sizeof(f);
        if (len < sizeof(f) || !buf) return fail(ERROR_INSUFFICIENT_BUFFER);
        memcpy(buf, f, sizeof(f)); return TRUE; }
    case 2: src = u.name; break;
    case 3: { const char *ty = u.kind == 1 ? "WindowStation" : "Desktop"; int i; for (i = 0; ty[i]; i++) t[i] = (WCHAR)ty[i]; t[i] = 0; src = t; break; }
    case 4: if (need) *need = 0; return TRUE;          /* no user logged on to the object: NULL SID, length 0 */
    case 5: if (need) *need = 4; if (len < 4 || !buf) return fail(ERROR_INSUFFICIENT_BUFFER); *(DWORD *)buf = u.kind == 2 ? 3072 : 0; return TRUE;
    case 6: if (need) *need = 4; if (len < 4 || !buf) return fail(ERROR_INSUFFICIENT_BUFFER); *(DWORD *)buf = u.builtin && u.kind == 2; return TRUE;
    default: return fail(ERROR_INVALID_PARAMETER);
    }
    n = (DWORD)(wlen(src) + 1) * sizeof(WCHAR);
    if (need) *need = n;
    if (len < n || !buf) return fail(ERROR_INSUFFICIENT_BUFFER);
    memcpy(buf, src, n);
    return TRUE;
}

/* ---- security descriptors of these objects and of named kernel objects (GetSecurityInfo / SetSecurityInfo) */
/* self-relative SD in LocalAlloc'ed memory: owner = the user, group = its primary group, DACL (NULL = no DACL
 * present / NULL DACL), label (SACL) when asked for */
static PSECURITY_DESCRIPTOR sd_self(DWORD info, const BYTE *dacl, BOOL dacl_null, DWORD il, DWORD ilpol)
{
    TSID own, grp, lab; BYTE *p, *q; DWORD dl = dacl ? acl_size(dacl) : 0, n; RSD *r;
    sid_user(&own); tsid_mk(&grp, 5, 5, 21, 0, 0, 0, 513); tsid_mk(&lab, 16, 1, il, 0, 0, 0, 0);
    n = sizeof(RSD) + tsid_len(&own) + tsid_len(&grp) + dl + 8 + 8 + 12;
    if (!(p = (BYTE *)LocalAlloc(LPTR, n))) return NULL;
    r = (RSD *)p; r->rev = 1; r->ctl = SE_SELF_RELATIVE_K; q = p + sizeof(RSD);
    if (info & OWNER_SECURITY_INFORMATION) { r->owner = (DWORD)(q - p); memcpy(q, &own, tsid_len(&own)); q += tsid_len(&own); }
    if (info & GROUP_SECURITY_INFORMATION) { r->group = (DWORD)(q - p); memcpy(q, &grp, tsid_len(&grp)); q += tsid_len(&grp); }
    if (info & DACL_SECURITY_INFORMATION) {
        r->ctl |= SE_DACL_PRESENT_K;
        if (!dacl_null && dacl) { r->dacl = (DWORD)(q - p); memcpy(q, dacl, dl); q += dl; }
    }
    if (info & 0x10 /* LABEL_SECURITY_INFORMATION */) {
        r->ctl |= SE_SACL_PRESENT_K; r->sacl = (DWORD)(q - p);
        q[0] = 2; *(WORD *)(q + 2) = 8 + 8 + 12; *(WORD *)(q + 4) = 1;
        q[8] = 0x11; *(WORD *)(q + 10) = 8 + 12; *(DWORD *)(q + 12) = ilpol; memcpy(q + 16, &lab, 12);
        q += 8 + 8 + 12;
    }
    return p;
}
/* which object stands behind h: user object record (>= 0, *kind 1/2), named kernel object descriptor (*osd), or none */
static void sec_target(HANDLE h, LONG *uo, TOSD *o, BOOL *have_osd)
{
    void *obj = kex_handle_obj(h);
    *uo = -1; *have_osd = FALSE;
    if (!obj) return;
    tlock();
    *uo = uo_of(h);
    if (*uo < 0) { TOSD *e = osd_find(obj); if (e) { *o = *e; *have_osd = TRUE; } }
    tunlock();
}
/* GetSecurityInfo for a handle. objtype: SE_KERNEL_OBJECT 6, SE_WINDOW_OBJECT 7. 0xFFFFFFFF = not ours (caller falls back). */
DWORD kex_sec_get(HANDLE h, DWORD objtype, DWORD info, PSID *owner, PSID *group, PACL *dacl, PACL *sacl, PSECURITY_DESCRIPTOR *out)
{
    LONG r; TOSD o; BOOL ho; PSECURITY_DESCRIPTOR sd; BYTE def[320]; const BYTE *d = NULL; BOOL dnull = FALSE; DWORD il = IL_MEDIUM, pol = 1;
    if (objtype != 6 && objtype != 7) return 0xFFFFFFFF;
    sec_target(h, &r, &o, &ho);
    if (r < 0 && !ho && objtype == 7) return 0xFFFFFFFF;
    if (!kex_handle_obj(h)) return ERROR_INVALID_HANDLE;
    if (r >= 0) {
        TUO u; tlock(); u = g_t->uo[r]; tunlock();
        if (!uo_access(r, READ_CONTROL)) return ERROR_ACCESS_DENIED;
        il = u.il; pol = u.ilpol;
        if (u.dacl_len == 0xFFFFFFFF) dnull = TRUE;
        else if (u.dacl_len) { memcpy(def, u.dacl, u.dacl_len); d = def; }
        else d = (const BYTE *)((ASD *)sd_default(def, NULL))->dacl;
    } else if (ho) {
        il = o.il; pol = o.ilpol;
        if (o.dacl_len == 0xFFFFFFFF) dnull = TRUE;
        else if (o.dacl_len) { memcpy(def, o.dacl, o.dacl_len); d = def; }
        else d = (const BYTE *)((ASD *)sd_default(def, NULL))->dacl;
    } else d = (const BYTE *)((ASD *)sd_default(def, NULL))->dacl;   /* a kernel object nobody gave a descriptor: the default DACL */
    if (!(sd = sd_self(info, d, dnull, il, pol))) return ERROR_NOT_ENOUGH_MEMORY;
    {   RSD *s = (RSD *)sd;
        if (owner) *owner = s->owner ? (PSID)((BYTE *)sd + s->owner) : NULL;
        if (group) *group = s->group ? (PSID)((BYTE *)sd + s->group) : NULL;
        if (dacl) *dacl = s->dacl ? (PACL)((BYTE *)sd + s->dacl) : NULL;
        if (sacl) *sacl = s->sacl ? (PACL)((BYTE *)sd + s->sacl) : NULL;
    }
    if (out) *out = sd; else LocalFree(sd);
    return ERROR_SUCCESS;
}
/* SetSecurityInfo for a handle: DACL and label are kept; owner / group only as the user or Administrators */
DWORD kex_sec_set(HANDLE h, DWORD objtype, DWORD info, PSID owner, PSID group, PACL dacl, PACL sacl)
{
    LONG r; TOSD o; BOOL ho; void *obj; DWORD il = 0xFFFFFFFF, pol = 1;
    if (objtype != 6 && objtype != 7) return 0xFFFFFFFF;
    sec_target(h, &r, &o, &ho);
    if (r < 0 && objtype == 7) return 0xFFFFFFFF;
    if (!(obj = kex_handle_obj(h))) return ERROR_INVALID_HANDLE;
    if (info & OWNER_SECURITY_INFORMATION) {
        TSID u, a; sid_user(&u); sid_group(1, &a);
        if (!tsid_ok(owner) || (!tsid_eq(owner, &u) && !tsid_eq(owner, &a))) return ERROR_INVALID_OWNER;
    }
    (void)group;
    if (info & 0x10) { BYTE *l = (BYTE *)sacl; if (l && !IsBadReadPtr(l, 8) && !IsBadReadPtr(l, acl_size(l))) label_of(l, &il, &pol); else { il = IL_MEDIUM; pol = 1; } }
    if (dacl && (info & DACL_SECURITY_INFORMATION) && (IsBadReadPtr(dacl, 8) || IsBadReadPtr(dacl, acl_size((BYTE *)dacl)))) return ERROR_INVALID_ACL;
    if (r >= 0 && !uo_access(r, (info & DACL_SECURITY_INFORMATION ? WRITE_DAC : 0) | (info & OWNER_SECURITY_INFORMATION ? WRITE_OWNER : 0) | READ_CONTROL)) return ERROR_ACCESS_DENIED;
    tlock();
    if (r >= 0) {
        TUO *u = &g_t->uo[r];
        if (info & DACL_SECURITY_INFORMATION) {
            if (!dacl) u->dacl_len = 0xFFFFFFFF;
            else if (acl_size((BYTE *)dacl) <= sizeof(u->dacl)) { u->dacl_len = acl_size((BYTE *)dacl); memcpy(u->dacl, dacl, u->dacl_len); }
            else { tunlock(); return ERROR_NOT_ENOUGH_MEMORY; }
        }
        if (il != 0xFFFFFFFF) { u->il = il; u->ilpol = pol; }
    } else {
        TOSD *e = osd_find(obj);
        if (!e) { if (!(e = osd_free())) { tunlock(); return ERROR_NOT_ENOUGH_MEMORY; } memset(e, 0, sizeof(*e)); e->obj = obj; e->type = *(BYTE *)obj == 2 ? 1 : *(BYTE *)obj == 3 ? 2 : *(BYTE *)obj == 1 ? 3 : 4; e->il = IL_MEDIUM; e->ilpol = 1; }
        if (info & DACL_SECURITY_INFORMATION) {
            if (!dacl) e->dacl_len = 0xFFFFFFFF;
            else if (acl_size((BYTE *)dacl) <= OSD_DACL) { e->dacl_len = acl_size((BYTE *)dacl); memcpy(e->dacl, dacl, e->dacl_len); }
            else { tunlock(); return ERROR_NOT_ENOUGH_MEMORY; }
        }
        if (il != 0xFFFFFFFF) { e->il = il; e->ilpol = pol; }
    }
    tunlock();
    return ERROR_SUCCESS;
}

/* ---- process creation: the desktop named in STARTUPINFO.lpDesktop ("winsta\desktop" or "desktop") */
static LONG g_pending_desk = -1; static DWORD g_pending_desk_tid;
void kex_uo_spawn_desktop(const WCHAR *name)
{
    WCHAR ws[UO_NAME], dk[UO_NAME]; const WCHAR *bs; LONG w, d = -1; int n;
    if (!name || !*name || !tab()) return;
    for (bs = name; *bs && *bs != '\\'; bs++) ;
    if (*bs) { n = (int)(bs - name); if (n >= UO_NAME) n = UO_NAME - 1; memcpy(ws, name, n * sizeof(WCHAR)); ws[n] = 0; wcopy(dk, bs + 1, UO_NAME); }
    else { ws[0] = 0; wcopy(dk, name, UO_NAME); }
    tlock();
    w = ws[0] ? uo_find(1, ws, -1) : uo_proc_winsta();
    if (w >= 0) d = uo_find(2, dk, w);
    tunlock();
    if (d < 0) { kex_crashnote("--- sandbox: CreateProcess names a desktop that does not exist; the child stays on WinSta0\\Default", 0, 0, 0, 0); return; }
    g_pending_desk = d; g_pending_desk_tid = GetCurrentThreadId();
}
int kex_uo_spawn_pending(void) { return g_pending_desk >= 0 && g_pending_desk_tid == GetCurrentThreadId(); }
void kex_uo_spawn_end(BOOL ok, DWORD child_pid)
{
    LONG d; TPROC *p;
    if (!kex_uo_spawn_pending()) return;
    d = g_pending_desk; g_pending_desk = -1; g_pending_desk_tid = 0;
    if (!ok || !child_pid || !g_t) return;
    tlock();
    if (!(p = proc_find(child_pid))) {                    /* a child with the full token, but on another desktop */
        LONG s = slot_new(NULL);
        if (s >= 0) p = proc_add_child(child_pid, s);
    }
    if (p) { p->desk = d + 1; p->winsta = g_t->uo[d].parent + 1; g_t->uo[d].refs++; bump(); }
    tunlock();
}

/* ---- PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY (procspawn_ext.c): the suspended child may not create processes */
BOOL kex_tok_child_policy(DWORD child_pid, DWORD flags)
{
    TPROC *p; BOOL ok = FALSE;
    if (!tab() || !child_pid) return FALSE;
    tlock();
    if (!(p = proc_find(child_pid))) {                    /* a child with the full token: give it an entry to carry the flag */
        LONG s = slot_new(NULL);
        if (s < 0) { gc(); s = slot_new(NULL); }
        if (s >= 0) { g_t->slot[s].type = 1; p = proc_add_child(child_pid, s); }
    }
    if (p) { p->nochild = (flags & 5) && !(flags & 2); ok = TRUE; bump(); }
    tunlock();
    return ok;
}
/* 1 = this process was started with the child process policy: CreateProcess must fail (ERROR_CHILD_PROCESS_BLOCKED) */
int kex_tok_child_blocked(void)
{
    TPROC *p; int r = 0;
    if (!tab()) return 0;
    tlock(); p = proc_find(GetCurrentProcessId()); r = p && p->claimed && p->nochild; tunlock();
    return r;
}

/* ---- AppContainers (build 216, appcont_ext.c): what NT's lowbox token creation does to a token - package and capability
 * SIDs, low integrity, and the package in the default DACL so that the container's own objects stay usable to it. */
static BOOL lowbox(TOK *k, const void *sid, DWORD n, const SID_AND_ATTRIBUTES *caps, int lpac)
{
    DWORD i, l = tsid_len(sid); BYTE b[320], *p; ASD *sd;
    if (l > sizeof(k->acsid) || n > TMAX_CAP) return FALSE;
    for (i = 0; i < n; i++) if (tsid_len(caps[i].Sid) > sizeof(k->cap[0])) return FALSE;
    if (!k->dacl_len) { sd = (ASD *)sd_default(b, NULL); k->dacl_len = acl_size((BYTE *)sd->dacl); memcpy(k->dacl, sd->dacl, k->dacl_len); }
    if (*(WORD *)(k->dacl + 2) + 8 + l <= TDACL) {
        p = k->dacl + *(WORD *)(k->dacl + 2);
        p[0] = 0; p[1] = 0; *(WORD *)(p + 2) = (WORD)(8 + l); *(DWORD *)(p + 4) = GENERIC_ALL; memcpy(p + 8, sid, l);
        *(WORD *)(k->dacl + 2) += (WORD)(8 + l); (*(WORD *)(k->dacl + 4))++; k->dacl_len = *(WORD *)(k->dacl + 2);
    }
    memcpy(k->acsid, sid, l); k->ncap = n;
    for (i = 0; i < n; i++) memcpy(k->cap[i], caps[i].Sid, tsid_len(caps[i].Sid));
    k->ac = lpac ? 2 : 1;
    if (k->il > IL_LOW) k->il = IL_LOW;
    return TRUE;
}
static BOOL caps_ok(const void *sid, DWORD n, const SID_AND_ATTRIBUTES *caps)
{
    DWORD i;
    if (!tsid_ok(sid) || (n && (!caps || IsBadReadPtr(caps, n * sizeof(*caps))))) return FALSE;
    for (i = 0; i < n; i++) if (!tsid_ok(caps[i].Sid)) return FALSE;
    return TRUE;
}
/* a new token like tok, in the container; tok NULL: the process's */
BOOL kex_tok_lowbox(HANDLE tok, const void *sid, DWORD n, const SID_AND_ATTRIBUTES *caps, PHANDLE out)
{
    LONG s, d = -1; HANDLE h = NULL; BOOL ok = FALSE;
    if (!out || IsBadWritePtr(out, sizeof(*out))) return fail(ERROR_NOACCESS);
    if (!caps_ok(sid, n, caps)) return fail(ERROR_INVALID_PARAMETER);
    if (!tab()) return fail(ERROR_NOT_SUPPORTED);
    tlock();
    s = tok ? slot_of(tok) : proc_slot_or_new(GetCurrentProcessId());
    if (s >= 0 && (d = slot_new(&g_t->slot[s])) >= 0 && (ok = lowbox(&g_t->slot[d], sid, n, caps, 0))) h = hnd_new(d);
    tunlock();
    if (s < 0) return fail(ERROR_INVALID_HANDLE);
    if (d >= 0 && !ok) return fail(ERROR_INVALID_PARAMETER);
    if (!h) return fail(ERROR_NOT_ENOUGH_MEMORY);
    *out = h; SetLastError(ERROR_SUCCESS);
    return TRUE;
}
/* PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES (procspawn_ext.c): the suspended child's own token goes into the container */
BOOL kex_tok_child_lowbox(DWORD child_pid, const void *sid, DWORD n, const SID_AND_ATTRIBUTES *caps, int lpac)
{
    TPROC *p; BOOL ok = FALSE;
    if (!tab() || !child_pid || !caps_ok(sid, n, caps)) return FALSE;
    tlock();
    if (!(p = proc_find(child_pid))) {
        LONG s = slot_new(NULL);
        if (s >= 0) { g_t->slot[s].type = 1; p = proc_add_child(child_pid, s); }
    }
    if (p && (ok = lowbox(&g_t->slot[p->slot], sid, n, caps, lpac))) proc_refresh(p->slot);
    tunlock();
    return ok;
}

/* ---- exported USER32 / ADVAPI32 functions */
typedef HWINSTA (WINAPI *T_GPWS)(void);
typedef BOOL (WINAPI *T_SPWS)(HWINSTA);
typedef HDESK (WINAPI *T_GTD)(DWORD);
typedef BOOL (WINAPI *T_STD)(HDESK);
typedef BOOL (WINAPI *T_CLOSEUO)(HANDLE);
typedef HWINSTA (WINAPI *T_CWSW)(LPCWSTR, DWORD, ACCESS_MASK, LPSECURITY_ATTRIBUTES);
typedef HWINSTA (WINAPI *T_CWSA)(LPCSTR, DWORD, ACCESS_MASK, LPSECURITY_ATTRIBUTES);
typedef HDESK (WINAPI *T_CDW)(LPCWSTR, LPCWSTR, LPVOID, DWORD, ACCESS_MASK, LPSECURITY_ATTRIBUTES);
typedef HDESK (WINAPI *T_CDA)(LPCSTR, LPCSTR, LPVOID, DWORD, ACCESS_MASK, LPSECURITY_ATTRIBUTES);
typedef HDESK (WINAPI *T_ODW)(LPCWSTR, DWORD, BOOL, ACCESS_MASK);
typedef HDESK (WINAPI *T_ODA)(LPCSTR, DWORD, BOOL, ACCESS_MASK);
typedef BOOL (WINAPI *T_GUOI)(HANDLE, int, PVOID, DWORD, LPDWORD);
typedef BOOL (WINAPI *T_GUOS)(HANDLE, PSECURITY_INFORMATION, PSECURITY_DESCRIPTOR, DWORD, LPDWORD);
typedef BOOL (WINAPI *T_SUOS)(HANDLE, PSECURITY_INFORMATION, PSECURITY_DESCRIPTOR);
typedef DWORD (WINAPI *T_GSI)(HANDLE, DWORD, DWORD, PSID *, PSID *, PACL *, PACL *, PSECURITY_DESCRIPTOR *);
typedef DWORD (WINAPI *T_SSI)(HANDLE, DWORD, DWORD, PSID, PSID, PACL, PACL);
#define UOON() (kex_tok_on() && tab())
static WCHAR *a2w(LPCSTR a, WCHAR *w, int n) { if (!a) return NULL; if (!MultiByteToWideChar(CP_ACP, 0, a, -1, w, n)) w[0] = 0; w[n - 1] = 0; return w; }

HWINSTA KEXAPI kex_GetProcessWindowStation(void)
{ PREVF(T_GPWS, f, "USER32.DLL", "GetProcessWindowStation"); if (UOON()) return (HWINSTA)kex_uo_get_process_winsta(); return f ? f() : NULL; }
BOOL KEXAPI kex_SetProcessWindowStation(HWINSTA h)
{ PREVF(T_SPWS, f, "USER32.DLL", "SetProcessWindowStation"); if (UOON()) return kex_uo_set_process_winsta((HANDLE)h); return f ? f(h) : fail(ERROR_CALL_NOT_IMPLEMENTED); }
HDESK KEXAPI kex_GetThreadDesktop(DWORD tid)
{ PREVF(T_GTD, f, "USER32.DLL", "GetThreadDesktop"); if (UOON()) return (HDESK)kex_uo_get_thread_desktop(tid); return f ? f(tid) : NULL; }
BOOL KEXAPI kex_SetThreadDesktop(HDESK h)
{
    PREVF(T_STD, f, "USER32.DLL", "SetThreadDesktop");
    if (UOON()) {                                         /* only the desktop the thread is already on (one screen) */
        LONG r, cur; tlock(); r = uo_of((HANDLE)h); cur = uo_proc_desk(); tunlock();
        if (r < 0 || g_t->uo[r].kind != 2) return fail(ERROR_INVALID_HANDLE);
        if (r != cur) return fail(ERROR_BUSY);
        SetLastError(ERROR_SUCCESS); return TRUE;
    }
    return f ? f(h) : fail(ERROR_CALL_NOT_IMPLEMENTED);
}
BOOL KEXAPI kex_CloseDesktop(HDESK h)
{
    PREVF(T_CLOSEUO, f, "USER32.DLL", "CloseDesktop");
    if (UOON() && kex_uo_is((HANDLE)h)) { if ((HANDLE)h == g_proc_desk_h) return fail(ERROR_BUSY); kex_tok_close((HANDLE)h); hnote(2, (HANDLE)h); return CloseHandle((HANDLE)h); }
    return f ? f((HANDLE)h) : fail(ERROR_CALL_NOT_IMPLEMENTED);
}
BOOL KEXAPI kex_CloseWindowStation(HWINSTA h)
{
    PREVF(T_CLOSEUO, f, "USER32.DLL", "CloseWindowStation");
    if (UOON() && kex_uo_is((HANDLE)h)) { if ((HANDLE)h == g_proc_winsta_h) return fail(ERROR_BUSY); kex_tok_close((HANDLE)h); hnote(2, (HANDLE)h); return CloseHandle((HANDLE)h); }
    return f ? f((HANDLE)h) : fail(ERROR_CALL_NOT_IMPLEMENTED);
}
HWINSTA KEXAPI kex_CreateWindowStationW(LPCWSTR name, DWORD flags, ACCESS_MASK access, LPSECURITY_ATTRIBUTES sa)
{ PREVF(T_CWSW, f, "USER32.DLL", "CreateWindowStationW"); if (UOON()) return (HWINSTA)kex_uo_create_winsta(name, flags, access, sa); return f ? f(name, flags, access, sa) : (HWINSTA)(ULONG_PTR)fail(ERROR_CALL_NOT_IMPLEMENTED); }
HWINSTA KEXAPI kex_CreateWindowStationA(LPCSTR name, DWORD flags, ACCESS_MASK access, LPSECURITY_ATTRIBUTES sa)
{ WCHAR w[UO_NAME]; PREVF(T_CWSA, f, "USER32.DLL", "CreateWindowStationA"); if (UOON()) return (HWINSTA)kex_uo_create_winsta(a2w(name, w, UO_NAME), flags, access, sa); return f ? f(name, flags, access, sa) : (HWINSTA)(ULONG_PTR)fail(ERROR_CALL_NOT_IMPLEMENTED); }
HDESK KEXAPI kex_CreateDesktopW(LPCWSTR name, LPCWSTR dev, LPVOID mode, DWORD flags, ACCESS_MASK access, LPSECURITY_ATTRIBUTES sa)
{ { int kex_ui_limit(DWORD, const char *); if (kex_ui_limit(0x40, "--- job UI limit: CreateDesktop refused (limit, -)")) return NULL; } PREVF(T_CDW, f, "USER32.DLL", "CreateDesktopW"); if (UOON()) return (HDESK)kex_uo_create_desktop(name, flags, access, sa); return f ? f(name, dev, mode, flags, access, sa) : (HDESK)(ULONG_PTR)fail(ERROR_CALL_NOT_IMPLEMENTED); }
HDESK KEXAPI kex_CreateDesktopA(LPCSTR name, LPCSTR dev, LPVOID mode, DWORD flags, ACCESS_MASK access, LPSECURITY_ATTRIBUTES sa)
{ { int kex_ui_limit(DWORD, const char *); if (kex_ui_limit(0x40, "--- job UI limit: CreateDesktop refused (limit, -)")) return NULL; } WCHAR w[UO_NAME]; PREVF(T_CDA, f, "USER32.DLL", "CreateDesktopA"); if (UOON()) return (HDESK)kex_uo_create_desktop(a2w(name, w, UO_NAME), flags, access, sa); return f ? f(name, dev, mode, flags, access, sa) : (HDESK)(ULONG_PTR)fail(ERROR_CALL_NOT_IMPLEMENTED); }
HDESK KEXAPI kex_OpenDesktopW(LPCWSTR name, DWORD flags, BOOL inherit, ACCESS_MASK access)
{ PREVF(T_ODW, f, "USER32.DLL", "OpenDesktopW"); if (UOON()) return (HDESK)kex_uo_open_desktop(name, access); return f ? f(name, flags, inherit, access) : (HDESK)(ULONG_PTR)fail(ERROR_CALL_NOT_IMPLEMENTED); }
HDESK KEXAPI kex_OpenDesktopA(LPCSTR name, DWORD flags, BOOL inherit, ACCESS_MASK access)
{ WCHAR w[UO_NAME]; PREVF(T_ODA, f, "USER32.DLL", "OpenDesktopA"); if (UOON()) return (HDESK)kex_uo_open_desktop(a2w(name, w, UO_NAME), access); return f ? f(name, flags, inherit, access) : (HDESK)(ULONG_PTR)fail(ERROR_CALL_NOT_IMPLEMENTED); }
BOOL KEXAPI kex_GetUserObjectInformationW(HANDLE h, int idx, PVOID buf, DWORD len, LPDWORD need)
{ PREVF(T_GUOI, f, "USER32.DLL", "GetUserObjectInformationW"); if (UOON() && kex_uo_is(h)) return kex_uo_info(h, idx, buf, len, need); return f ? f(h, idx, buf, len, need) : fail(ERROR_CALL_NOT_IMPLEMENTED); }
BOOL KEXAPI kex_GetUserObjectInformationA(HANDLE h, int idx, PVOID buf, DWORD len, LPDWORD need)
{
    PREVF(T_GUOI, f, "USER32.DLL", "GetUserObjectInformationA");
    if (UOON() && kex_uo_is(h)) {
        WCHAR w[UO_NAME + 16]; DWORD n = 0; int k;
        if (idx != 2 && idx != 3) return kex_uo_info(h, idx, buf, len, need);
        if (!kex_uo_info(h, idx, w, sizeof(w), &n)) return FALSE;
        k = WideCharToMultiByte(CP_ACP, 0, w, -1, NULL, 0, NULL, NULL);
        if (need) *need = (DWORD)k;
        if ((int)len < k || !buf) return fail(ERROR_INSUFFICIENT_BUFFER);
        WideCharToMultiByte(CP_ACP, 0, w, -1, (char *)buf, k, NULL, NULL);
        return TRUE;
    }
    return f ? f(h, idx, buf, len, need) : fail(ERROR_CALL_NOT_IMPLEMENTED);
}
BOOL KEXAPI kex_GetUserObjectSecurity(HANDLE h, PSECURITY_INFORMATION si, PSECURITY_DESCRIPTOR sd, DWORD len, LPDWORD need)
{
    PREVF(T_GUOS, f, "USER32.DLL", "GetUserObjectSecurity");
    if (UOON() && kex_uo_is(h)) {
        PSECURITY_DESCRIPTOR p = NULL; DWORD e = kex_sec_get(h, 7, si ? *si : 0, NULL, NULL, NULL, NULL, &p), n;
        if (e) return fail(e);
        n = (DWORD)LocalSize(p);
        if (need) *need = n;
        if (len < n || !sd) { LocalFree(p); return fail(ERROR_INSUFFICIENT_BUFFER); }
        memcpy(sd, p, n); LocalFree(p); return TRUE;
    }
    return f ? f(h, si, sd, len, need) : fail(ERROR_CALL_NOT_IMPLEMENTED);
}
BOOL KEXAPI kex_SetUserObjectSecurity(HANDLE h, PSECURITY_INFORMATION si, PSECURITY_DESCRIPTOR sd)
{
    PREVF(T_SUOS, f, "USER32.DLL", "SetUserObjectSecurity");
    if (UOON() && kex_uo_is(h)) {
        const BYTE *o, *d, *s; BOOL dp; DWORD e;
        if (!si || !sd_parts(sd, &o, &d, &dp, &s)) return fail(ERROR_INVALID_SECURITY_DESCR);
        e = kex_sec_set(h, 7, *si, (PSID)o, NULL, dp ? (PACL)d : NULL, (PACL)s);
        if (e) return fail(e);
        return TRUE;
    }
    return f ? f(h, si, sd) : fail(ERROR_CALL_NOT_IMPLEMENTED);
}
/* build 206: GetSecurityInfo / SetSecurityInfo on a registry key (SE_REGISTRY_KEY 4). Windows 98's registry has no
 * security; its ADVAPI32 answers ERROR_CALL_NOT_IMPLEMENTED. Measured: Google Chrome's updater (system scope) gives the
 * Interactive group access to HKLM\...\ClientStateMedium through ATL's AtlGetDacl / AtlSetDacl; the 120 ended its
 * service ("CreateClientStateMedium failed: AddAllowedAce returned -2147024776" -> "Shutdown: 75002", setup error
 * 0x124fb). As RegGetKeySecurity / RegSetKeySecurity (sec_ext.c, build 168): reading returns what Windows 98 enforces -
 * a DACL that gives Everyone full access to the key; setting succeeds for an open key and changes nothing.
 * KexNG\NoRegKeySecInfo=1: Windows 98's answer (A/B). */
static int regsec_off(void)
{
    static LONG off = -1;
    if (off < 0) {
        HKEY hk; DWORD v = 0, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "NoRegKeySecInfo", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 0;
            RegCloseKey(hk);
        }
        off = v != 0;
    }
    return (int)off;
}
LONG kex_reg_key_ok(HKEY k);   /* sec_ext.c */
static DWORD regkey_get(HANDLE h, DWORD info, PSID *owner, PSID *group, PACL *dacl, PACL *sacl, PSECURITY_DESCRIPTOR *out)
{
    BYTE acl[28]; PSECURITY_DESCRIPTOR sd; LONG e = kex_reg_key_ok((HKEY)h);
    if (e != ERROR_SUCCESS) return (DWORD)e;
    memset(acl, 0, sizeof acl);
    acl[0] = 2; *(WORD *)(acl + 2) = 28; *(WORD *)(acl + 4) = 1;        /* ACL_REVISION, size, 1 ACE */
    acl[8] = 0; acl[9] = 0; *(WORD *)(acl + 10) = 20;                    /* ACCESS_ALLOWED_ACE, flags, size */
    *(DWORD *)(acl + 12) = 0xF003F;                                      /* KEY_ALL_ACCESS */
    acl[16] = 1; acl[17] = 1; acl[23] = 1; *(DWORD *)(acl + 24) = 0;     /* S-1-1-0 (Everyone) */
    if (!(sd = sd_self(info & 0xF, acl, FALSE, IL_MEDIUM, 1))) return ERROR_NOT_ENOUGH_MEMORY;
    {   RSD *s = (RSD *)sd;
        if (owner) *owner = s->owner ? (PSID)((BYTE *)sd + s->owner) : NULL;
        if (group) *group = s->group ? (PSID)((BYTE *)sd + s->group) : NULL;
        if (dacl) *dacl = s->dacl ? (PACL)((BYTE *)sd + s->dacl) : NULL;
        if (sacl) *sacl = s->sacl ? (PACL)((BYTE *)sd + s->sacl) : NULL;
    }
    if (out) *out = sd; else LocalFree(sd);
    return ERROR_SUCCESS;
}
DWORD KEXAPI kex_GetSecurityInfo(HANDLE h, DWORD objtype, DWORD info, PSID *owner, PSID *group, PACL *dacl, PACL *sacl, PSECURITY_DESCRIPTOR *sd)
{
    PREVF(T_GSI, f, "ADVAPI32.DLL", "GetSecurityInfo");
    if (objtype == 4 /* SE_REGISTRY_KEY */ && !regsec_off()) return regkey_get(h, info, owner, group, dacl, sacl, sd);
    if (UOON()) { DWORD e = kex_sec_get(h, objtype, info, owner, group, dacl, sacl, sd); if (e && e != 0xFFFFFFFF) failnote("--- GetSecurityInfo refused (error, object type, caller, -)", e, objtype); if (e != 0xFFFFFFFF) return e; }
    return f ? f(h, objtype, info, owner, group, dacl, sacl, sd) : ERROR_CALL_NOT_IMPLEMENTED;
}
/* build 216: GetNamedSecurityInfo of a file, where the sandbox support is on: the descriptor that is really enforced for files
 * (sd_file: SYSTEM, Administrators, Users full; AppContainers read and execute, and what a program granted them). KernelEx's own answer is "Everyone full", which
 * says nothing about AppContainers: Chromium asked it whether its sandboxed network service may read chrome.exe, got "no", and did
 * not start it ("Sandbox cannot access executable"). */
static DWORD file_named_get(LPCWSTR name, DWORD info, PSID *owner, PSID *group, PACL *dacl, PACL *sacl, PSECURITY_DESCRIPTOR *out)
{
    char a[MAX_PATH * 2]; BYTE b[FSDMAX], *acl; PSECURITY_DESCRIPTOR sd; RSD *s;
    if (!name || !(owner || group || dacl || sacl || out)) return ERROR_INVALID_PARAMETER;
    if (!WideCharToMultiByte(CP_ACP, 0, name, -1, a, sizeof(a), NULL, NULL)) return ERROR_FILENAME_EXCED_RANGE;
    if (GetFileAttributesA(!kx_differ(a, "\\\\?\\", 4) && a[5] == ':' ? a + 4 : a) == INVALID_FILE_ATTRIBUTES) return GetLastError();
    acl = (BYTE *)((ASD *)sd_file(b, a, TRUE))->dacl;
    if (!(sd = sd_self(info & 0x1F, acl, FALSE, IL_MEDIUM, 1))) return ERROR_NOT_ENOUGH_MEMORY;
    s = (RSD *)sd;
    if (owner) *owner = s->owner ? (PSID)((BYTE *)sd + s->owner) : NULL;
    if (group) *group = s->group ? (PSID)((BYTE *)sd + s->group) : NULL;
    if (dacl) *dacl = s->dacl ? (PACL)((BYTE *)sd + s->dacl) : NULL;
    if (sacl) *sacl = s->sacl ? (PACL)((BYTE *)sd + s->sacl) : NULL;
    if (out) *out = sd;                                             /* without it NT leaks the block as well */
    return ERROR_SUCCESS;
}
DWORD KEXAPI kex_GetNamedSecurityInfoW(LPWSTR name, DWORD type, DWORD info, PSID *owner, PSID *group, PACL *dacl, PACL *sacl, PSECURITY_DESCRIPTOR *sd)
{
    typedef DWORD (WINAPI *T_GNSI)(LPWSTR, DWORD, DWORD, PSID *, PSID *, PACL *, PACL *, PSECURITY_DESCRIPTOR *);
    PREVF(T_GNSI, f, "ADVAPI32.DLL", "GetNamedSecurityInfoW");
    if (type == 1 /* SE_FILE_OBJECT */ && UOON()) return file_named_get(name, info, owner, group, dacl, sacl, sd);
    return f ? f(name, type, info, owner, group, dacl, sacl, sd) : ERROR_CALL_NOT_IMPLEMENTED;
}
DWORD KEXAPI kex_GetNamedSecurityInfoA(LPSTR name, DWORD type, DWORD info, PSID *owner, PSID *group, PACL *dacl, PACL *sacl, PSECURITY_DESCRIPTOR *sd)
{
    WCHAR w[MAX_PATH * 2];
    if (!name) return ERROR_INVALID_PARAMETER;
    if (!MultiByteToWideChar(CP_ACP, 0, name, -1, w, MAX_PATH * 2)) return ERROR_FILENAME_EXCED_RANGE;
    return kex_GetNamedSecurityInfoW(w, type, info, owner, group, dacl, sacl, sd);
}
DWORD KEXAPI kex_SetSecurityInfo(HANDLE h, DWORD objtype, DWORD info, PSID owner, PSID group, PACL dacl, PACL sacl)
{
    PREVF(T_SSI, f, "ADVAPI32.DLL", "SetSecurityInfo");
    DWORD r;
    if (objtype == 4 /* SE_REGISTRY_KEY */ && !regsec_off()) return (DWORD)kex_reg_key_ok((HKEY)h);   /* build 206: see regkey_get */
    if (UOON()) {
        DWORD e = kex_sec_set(h, objtype, info, owner, group, dacl, sacl);
        {   static LONG n; if (InterlockedIncrement(&n) <= 30) kex_crashnote("--- SetSecurityInfo (handle, object type, info, result; FFFFFFFF = not kexnt's object)", (DWORD)(ULONG_PTR)h, objtype, info, e); }
        if (e && e != 0xFFFFFFFF) failnote("--- SetSecurityInfo refused (error, object type, caller, -)", e, objtype);
        if (e != 0xFFFFFFFF) return e;
    }
    r = f ? f(h, objtype, info, owner, group, dacl, sacl) : ERROR_CALL_NOT_IMPLEMENTED;
    if (UOON() && r) { static LONG n2; if (InterlockedIncrement(&n2) <= 30) kex_crashnote("--- SetSecurityInfo: previous implementation failed (handle, object type, info, error)", (DWORD)(ULONG_PTR)h, objtype, info, r); }
    return r;
}
