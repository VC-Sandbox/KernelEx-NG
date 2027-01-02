/*
 * job_ext.c - KernelEx-NG build 96: job objects with NT's "kill on job close".
 *
 * Windows 98 has no job objects; KernelEx 4.5 answers CreateJobObject with a dummy handle and every other job
 * call with "done". Chromium puts every helper process (tabs, GPU, utilities) into a job with
 * JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: on NT, when the browser ends - normally, by a crash, or killed - the job's
 * last handle closes and Windows ends every process in it. On Windows 98 the helpers lived on after the browser
 * was gone, kept chrome.dll and the profile files open ("in use", "write protected" until a restart).
 *
 * Here a job is a real kernel object (an unnamed event), so CloseHandle / DuplicateHandle / inheritance work.
 * kexnt keeps the job's members (process handles of its own) and its limit flags, and ends the members:
 *   - when the last handle of the job is closed (K32 reference count of the event),
 *   - when the owning process ends (ExitProcess, TerminateProcess of itself, kexnt process detach),
 *   - TerminateJobObject.
 * If the owner dies in a way kexnt never sees (Windows 98's "illegal operation" box, Ctrl+Alt+Del End Task),
 * every member watches its owner itself: AssignProcessToJobObject records (member pid, owner, kill flag) in a
 * small shared table and gives the member a handle to the owner process; the member's kexnt starts a thread
 * that waits on it and ends its own process when the owner is gone and the job said "kill on close".
 * Only programs kexnt serves (modern programs) are affected; Windows 9x programs never reach this code.
 */
#include "kexnt_common.h"

BYTE *kex_k32_object(HANDLE h, int type);          /* chrome_ext.c */
DWORD kex_pid_of(HANDLE ph);                      /* proctime_ext.c */
BOOL kex_term_other(HANDLE h, UINT code);          /* threadterm_ext.c */
FARPROC kex_prev_impl(const char *dll, const char *name);
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);

#define K32_EVENT 2
#define JOB_KILL_ON_CLOSE 0x00002000UL
#define NJOB 32
#define NMEM 160

typedef struct {
    HANDLE ev;                    /* the handle CreateJobObject returned (kept for lookups) */
    BYTE  *obj;                   /* K32 event object: identifies the job behind any handle */
    BYTE   limit[112];            /* JOBOBJECT_EXTENDED_LIMIT_INFORMATION as last set */
    int    n;
    HANDLE mh[NMEM];              /* members: our own process handles */
    DWORD  mpid[NMEM];
    LONG   total;                 /* processes ever assigned */
    BYTE   mdone[NMEM];           /* M5: exit of this member already posted to the port */
    HANDLE port; ULONG_PTR key;   /* M5: JobObjectAssociateCompletionPortInformation (our handle, not duplicated) */
    DWORD  ui;                    /* M5: JOB_OBJECT_UILIMIT_* (JobObjectBasicUIRestrictions) */
    int    zero_sent;             /* M5: ACTIVE_PROCESS_ZERO posted since the last member joined */
} JOB;
static JOB g_job[NJOB];
static CRITICAL_SECTION g_jcs; static volatile LONG g_jcs_state;
static void jlock(void)
{
    if (g_jcs_state != 2) {
        if (InterlockedCompareExchange(&g_jcs_state, 1, 0) == 0) { InitializeCriticalSection(&g_jcs); InterlockedExchange(&g_jcs_state, 2); }
        else while (g_jcs_state != 2) Sleep(0);
    }
    EnterCriticalSection(&g_jcs);
}
static void junlock(void) { LeaveCriticalSection(&g_jcs); }
static DWORD limit_flags(const JOB *j) { return *(const DWORD *)(j->limit + 16); }
static DWORD limit_active(const JOB *j) { return *(const DWORD *)(j->limit + 28); }
int kex_tok_on(void);                             /* token_ext.c: KexNG\SandboxEnforce (M5) */
DWORD kex_pid_nt(DWORD real); DWORD kex_pid_real(DWORD id);   /* pid_ext.c */
BOOL KEXAPI kex_PostQueuedCompletionStatus(HANDLE port, DWORD bytes, ULONG_PTR key, LPOVERLAPPED ov);   /* iocp_ext.c */
#define JOB_LIMIT_ACTIVE_PROCESS 0x00000008UL
#define JOB_LIMIT_DIE_ON_UNHANDLED 0x00000400UL
#define JOB_LIMIT_BREAKAWAY_OK 0x00000800UL
#define JOB_LIMIT_SILENT_BREAKAWAY_OK 0x00001000UL
#define JMSG_ACTIVE_PROCESS_LIMIT 3
#define JMSG_ACTIVE_PROCESS_ZERO 4
#define JMSG_NEW_PROCESS 6
#define JMSG_EXIT_PROCESS 7
#define JMSG_ABNORMAL_EXIT_PROCESS 8
#define K_ERROR_NOT_ENOUGH_QUOTA 1816

static JOB *job_of(HANDLE h)      /* lock held */
{
    BYTE *o; int i;
    if (!h || h == INVALID_HANDLE_VALUE) return NULL;
    for (i = 0; i < NJOB; i++) if (g_job[i].ev == h) return &g_job[i];
    o = kex_k32_object(h, K32_EVENT);
    if (!o) return NULL;
    for (i = 0; i < NJOB; i++) if (g_job[i].obj == o) return &g_job[i];
    return NULL;
}

/* ---------------------------------------------------------------- shared table: who watches whom */
typedef struct { DWORD child, owner, owner_h, kill, job, flags, active, ui; } JW;   /* M5: the job's limits, for its members */
#define NJW 512
typedef struct { DWORD magic; volatile LONG gen; JW e[NJW]; } JWT;   /* gen: bumped when limits change */
static JWT *g_jw; static HANDLE g_jw_mtx;
static BOOL jw_open(BOOL create)
{
    HANDLE m;
    if (g_jw) return TRUE;
    if (!g_jw_mtx) g_jw_mtx = CreateMutexA(NULL, FALSE, "KXJOB_LOCK");
    m = create ? CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(JWT), "KXJOB_TABLE2")
               : OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, "KXJOB_TABLE2");
    if (!m || !g_jw_mtx) return FALSE;
    g_jw = (JWT *)MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0);   /* mapping handle kept for the process' life */
    return g_jw != NULL;
}
static BOOL pid_alive(DWORD pid)
{
    HANDLE p = OpenProcess(SYNCHRONIZE, FALSE, pid); BOOL a;
    if (!p) return FALSE;
    a = WaitForSingleObject(p, 0) != WAIT_OBJECT_0;
    CloseHandle(p);
    return a;
}
/* the owner tells member `child` (still suspended or just started) to watch it */
static void jw_register_ex(HANDLE child_ph, DWORD child, DWORD owner, DWORD jobid, DWORD kill, DWORD flags, DWORD active, DWORD ui)
{
    HANDLE self, hc = NULL; int i, slot = -1;
    if (!child || !jw_open(TRUE)) return;
    self = OpenProcess(SYNCHRONIZE | PROCESS_DUP_HANDLE, FALSE, owner);
    if (self) { DuplicateHandle(GetCurrentProcess(), self, child_ph, &hc, SYNCHRONIZE, FALSE, 0); CloseHandle(self); }
    if (!hc) return;
    kex_xlock(g_jw_mtx, 5000);
    for (i = 0; i < NJW; i++) if (g_jw->e[i].child == child) { slot = i; break; }
    if (slot < 0) for (i = 0; i < NJW; i++) if (!g_jw->e[i].child) { slot = i; break; }
    if (slot < 0) for (i = 0; i < NJW; i++) if (!pid_alive(g_jw->e[i].child)) { slot = i; break; }
    if (slot >= 0) {
        g_jw->e[slot].child = child; g_jw->e[slot].owner = owner;
        g_jw->e[slot].owner_h = (DWORD)(ULONG_PTR)hc; g_jw->e[slot].kill = kill; g_jw->e[slot].job = jobid;
        g_jw->e[slot].flags = flags; g_jw->e[slot].active = active; g_jw->e[slot].ui = ui;
        InterlockedIncrement(&g_jw->gen);
    }
    kex_xunlock(g_jw_mtx);
}
static void jw_register(HANDLE child_ph, DWORD child, const JOB *j)
{
    jw_register_ex(child_ph, child, GetCurrentProcessId(), (DWORD)(ULONG_PTR)j->obj, (limit_flags(j) & JOB_KILL_ON_CLOSE) ? 1 : 0,
                   limit_flags(j), limit_active(j), j->ui);
}
static void jw_set_limits(DWORD jobid, DWORD kill, DWORD flags, DWORD active, DWORD ui)
{
    int i;
    if (!g_jw) return;
    kex_xlock(g_jw_mtx, 5000);
    for (i = 0; i < NJW; i++)
        if (g_jw->e[i].owner == GetCurrentProcessId() && g_jw->e[i].job == jobid) {
            g_jw->e[i].kill = kill; g_jw->e[i].flags = flags; g_jw->e[i].active = active; g_jw->e[i].ui = ui;
        }
    InterlockedIncrement(&g_jw->gen);
    kex_xunlock(g_jw_mtx);
}
static void jw_set_kill(DWORD jobid, DWORD kill) { jw_set_limits(jobid, kill, 0, 0, 0); }
/* M5: forget table entries of this owner's job - one member (child != 0) or all (child 0). Windows 98 reuses process
 * ids and the job's event object address, so a stale entry would be adopted by a later job. */
static void jw_forget(DWORD jobid, DWORD child)
{
    int i;
    if (!g_jw) return;
    kex_xlock(g_jw_mtx, 5000);
    for (i = 0; i < NJW; i++)
        if (g_jw->e[i].child && g_jw->e[i].owner == GetCurrentProcessId() && g_jw->e[i].job == jobid && (!child || g_jw->e[i].child == child))
            memset(&g_jw->e[i], 0, sizeof(JW));
    InterlockedIncrement(&g_jw->gen);
    kex_xunlock(g_jw_mtx);
}
static void jw_sync(const JOB *j)
{
    jw_set_limits((DWORD)(ULONG_PTR)j->obj, (limit_flags(j) & JOB_KILL_ON_CLOSE) ? 1 : 0, limit_flags(j), limit_active(j), j->ui);
}
/* member side: this process's own entry (0 = not in a job) */
static int jw_self(JW *out)
{
    DWORD me = GetCurrentProcessId(); int i, r = 0;
    if (!jw_open(FALSE)) return 0;
    kex_xlock(g_jw_mtx, 5000);
    for (i = 0; i < NJW; i++) if (g_jw->e[i].child == me) { *out = g_jw->e[i]; r = 1; break; }
    kex_xunlock(g_jw_mtx);
    return r;
}
/* live members of (owner, job) in the shared table */
static int jw_live(DWORD owner, DWORD jobid)
{
    DWORD c[NJW]; int i, n = 0, live = 0;
    if (!g_jw) return 0;
    kex_xlock(g_jw_mtx, 5000);
    for (i = 0; i < NJW; i++) if (g_jw->e[i].child && g_jw->e[i].owner == owner && g_jw->e[i].job == jobid) c[n++] = g_jw->e[i].child;
    kex_xunlock(g_jw_mtx);
    for (i = 0; i < n; i++) if (pid_alive(c[i])) live++;
    return live;
}
/* M5: the UI restrictions of this process's job, cached per table generation (gdiguard_ext.c / token_ext.c) */
DWORD kex_job_ui(void)
{
    static LONG gen = -1; static DWORD ui;
    static DWORD tried; JW e;
    if (!kex_tok_on()) return 0;
    if (!g_jw) {                                    /* no job table yet: look again at most once a second (hot path) */
        DWORD now = GetTickCount();
        if (tried && now - tried < 1000) return 0;
        tried = now ? now : 1;
        if (!jw_open(FALSE)) return 0;
    }
    if (g_jw->gen == gen) return ui;
    gen = g_jw->gen;
    ui = jw_self(&e) ? e.ui : 0;
    return ui;
}
/* member side */
static DWORD WINAPI watch_owner(LPVOID hv)
{
    HANDLE h = (HANDLE)hv; DWORD me = GetCurrentProcessId(), owner = 0, kill = 0; int i;
    WaitForSingleObject(h, INFINITE);
    kex_xlock(g_jw_mtx, 5000);
    for (i = 0; i < NJW; i++) if (g_jw->e[i].child == me) { owner = g_jw->e[i].owner; kill = g_jw->e[i].kill; g_jw->e[i].child = 0; break; }
    kex_xunlock(g_jw_mtx);
    if (kill) {
        kex_crashnote("job: the process that owned this process's job has ended - ending too, as NT does (kill on job close) (owner)",
                      owner, 0, 0, 0);
        { void kex_gl_ending(void); kex_gl_ending(); }           /* loader_ext.c */
        { void kex_ct_ending(void); kex_ct_ending(); }           /* threadterm_ext.c */
        { void kex_end_others_marked(void); kex_end_others_marked(); }
        TerminateProcess(GetCurrentProcess(), 0);
    }
    return 0;
}
void kex_job_child_init(void)
{
    DWORD me = GetCurrentProcessId(), tid, die = 0; int i; HANDLE hc = NULL;
    if (!jw_open(FALSE)) return;
    kex_xlock(g_jw_mtx, 5000);
    for (i = 0; i < NJW; i++) if (g_jw->e[i].child == me) { hc = (HANDLE)(ULONG_PTR)g_jw->e[i].owner_h; die = g_jw->e[i].flags & JOB_LIMIT_DIE_ON_UNHANDLED; break; }
    kex_xunlock(g_jw_mtx);
    if (die && kex_tok_on()) {   /* M5: as NT, SEM_NOGPFAULTERRORBOX for every process of such a job (Windows 98 honours it) */
        SetErrorMode(SetErrorMode(0) | SEM_NOGPFAULTERRORBOX);
        kex_crashnote("job: die on unhandled exception - no fault box for this process (-, -, -, -)", 0, 0, 0, 0);
    }
    if (hc) { HANDLE t = kex_service_thread(0x4000, watch_owner, hc, 0, &tid); if (t) CloseHandle(t); }
}

/* ---------------------------------------------------------------- ending members */
static void post(JOB *j, DWORD msg, DWORD pid)   /* lock held: a job notification to the associated port */
{
    if (!j->port) return;
    kex_PostQueuedCompletionStatus(j->port, msg, j->key, (LPOVERLAPPED)(ULONG_PTR)(pid ? kex_pid_nt(pid) : 0));
}
static int live_members(JOB *j)                   /* lock held */
{
    int k, n = 0;
    for (k = 0; k < j->n; k++) if (j->mh[k] && WaitForSingleObject(j->mh[k], 0) != WAIT_OBJECT_0) n++;
    return n;
}
/* lock held: member k has ended - post its exit (once), and ACTIVE_PROCESS_ZERO when it was the last */
static void member_ended(JOB *j, int k)
{
    DWORD code = 0;
    if (j->mdone[k]) return;
    j->mdone[k] = 1;
    if (kex_tok_on()) jw_forget((DWORD)(ULONG_PTR)j->obj, j->mpid[k]);
    if (!j->port) return;
    GetExitCodeProcess(j->mh[k], &code);
    post(j, code >= 0xC0000000UL ? JMSG_ABNORMAL_EXIT_PROCESS : JMSG_EXIT_PROCESS, j->mpid[k]);
    if (!j->zero_sent && !live_members(j)) {
        static LONG c; j->zero_sent = 1; post(j, JMSG_ACTIVE_PROCESS_ZERO, 0);
        if (InterlockedIncrement(&c) <= 30) kex_crashnote("job: last member ended - ACTIVE_PROCESS_ZERO posted (job object, key, member, total)", (DWORD)(ULONG_PTR)j->obj, (DWORD)j->key, j->mpid[k], (DWORD)j->total);
    }
}
/* lock held: processes members of this job started (they joined through the shared table) become ours */
static void adopt(JOB *j)
{
    DWORD c[NJW], me = GetCurrentProcessId(), id = (DWORD)(ULONG_PTR)j->obj; int i, k, n = 0;
    if (!kex_tok_on() || !g_jw) return;
    kex_xlock(g_jw_mtx, 5000);
    for (i = 0; i < NJW; i++) if (g_jw->e[i].child && g_jw->e[i].owner == me && g_jw->e[i].job == id) c[n++] = g_jw->e[i].child;
    kex_xunlock(g_jw_mtx);
    for (i = 0; i < n; i++) {
        HANDLE h;
        for (k = 0; k < j->n; k++) if (j->mh[k] && j->mpid[k] == c[i]) break;
        if (k < j->n) continue;
        if (!(h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE | PROCESS_QUERY_INFORMATION, FALSE, c[i]))) continue;
        for (k = 0; k < j->n && j->mh[k]; k++) ;
        if (k == NMEM) { CloseHandle(h); break; }
        j->mh[k] = h; j->mpid[k] = c[i]; j->mdone[k] = 0; if (k == j->n) j->n++;
        j->total++; j->zero_sent = 0;
        post(j, JMSG_NEW_PROCESS, c[i]);
        { static LONG cn; if (InterlockedIncrement(&cn) <= 30) kex_crashnote("job: process a member started joins the job (job object, process, members, -)", id, c[i], (DWORD)j->n, 0); }
    }
}
/* lock held. On NT this ends all members and waits for none. Here the waits (a new thread racing with the end, the token entries) share
 * JOB_KILL_MS for the whole job: Chromium's sandbox gives its own closing 5 s in all and then ends the browser hard (exit code 7014). One member
 * that could not disappear yet - a thread of it was inside Windows 98's DHCP driver - used to take 7 s alone. */
#define JOB_KILL_MS 1500
static int kill_members(JOB *j, UINT code)
{
    BOOL kex_term_other_ms(HANDLE h, UINT code, DWORD ms), kex_target_ending(HANDLE h), kex_term_gone(HANDLE h, DWORD ms);  /* threadterm_ext.c */
    BYTE was[NMEM];                                         /* it had ended itself before: no wait worth mentioning */
    void kex_tok_process_ended(DWORD pid);
    int k, n = 0, late = 0; DWORD t0 = GetTickCount(), d;
    adopt(j);
    for (k = 0; k < j->n; k++)
        if (j->mh[k] && WaitForSingleObject(j->mh[k], 0) != WAIT_OBJECT_0) {
            was[k] = (BYTE)kex_target_ending(j->mh[k]); d = GetTickCount() - t0;
            kex_term_other_ms(j->mh[k], code, d < JOB_KILL_MS ? JOB_KILL_MS - d : 0);
            n++;
        } else was[k] = 0;
    for (k = 0; k < j->n; k++)
        if (j->mh[k]) {
            d = GetTickCount() - t0;
            if (!kex_term_gone(j->mh[k], d >= JOB_KILL_MS ? 0 : was[k] ? 100 : JOB_KILL_MS - d)) late++;
            kex_tok_process_ended(j->mpid[k]);               /* M5: its token entries */
            member_ended(j, k);
            CloseHandle(j->mh[k]); j->mh[k] = NULL;
        }
    j->n = 0;
    if (late) { static LONG c; if (InterlockedIncrement(&c) <= 20) kex_crashnote("job: ended, but Windows has not taken them apart yet - not waited for (job object, processes ended, still there, ms)", (DWORD)(ULONG_PTR)j->obj, (DWORD)n, (DWORD)late, GetTickCount() - t0); }
    return n;
}

/* M5: one thread per owner process waits for members of jobs that have a completion port and posts their exits */
static HANDLE g_jwake; static volatile LONG g_jwatch;
static DWORD WINAPI job_watch(LPVOID unused)
{
    for (;;) {
        HANDLE h[MAXIMUM_WAIT_OBJECTS]; int ji[MAXIMUM_WAIT_OBJECTS], mk[MAXIMUM_WAIT_OBJECTS], n = 1, i, k; DWORD w;
        h[0] = g_jwake;
        jlock();
        for (i = 0; i < NJOB; i++) {
            if (!g_job[i].obj || !g_job[i].port) continue;
            adopt(&g_job[i]);
            for (k = 0; k < g_job[i].n && n < MAXIMUM_WAIT_OBJECTS; k++)
                if (g_job[i].mh[k] && !g_job[i].mdone[k]) {
                    if (WaitForSingleObject(g_job[i].mh[k], 0) == WAIT_OBJECT_0) { member_ended(&g_job[i], k); continue; }
                    h[n] = g_job[i].mh[k]; ji[n] = i; mk[n] = k; n++;
                }
        }
        junlock();
        w = WaitForMultipleObjects((DWORD)n, h, FALSE, 2000);   /* 2 s: members that joined through the table */
        if (w > WAIT_OBJECT_0 && w < WAIT_OBJECT_0 + (DWORD)n) {
            i = (int)(w - WAIT_OBJECT_0);
            jlock();
            if (g_job[ji[i]].obj && g_job[ji[i]].mh[mk[i]] == h[i]) member_ended(&g_job[ji[i]], mk[i]);
            junlock();
        }
    }
    return 0;
}
static void watch_start(void)
{
    DWORD tid; HANDLE t;
    if (g_jwake) { SetEvent(g_jwake); return; }
    if (InterlockedExchange(&g_jwatch, 1)) return;
    g_jwake = CreateEventA(NULL, FALSE, FALSE, NULL);
    if (g_jwake && (t = kex_service_thread(0x4000, job_watch, NULL, 0, &tid))) CloseHandle(t);
}
static void job_free(JOB *j) { jw_set_kill((DWORD)(ULONG_PTR)j->obj, 0); if (kex_tok_on()) jw_forget((DWORD)(ULONG_PTR)j->obj, 0); ZeroMemory(j, sizeof(*j)); }

/* CloseHandle (sec_ext.c), before the handle is closed */
void kex_job_close(HANDLE h)
{
    JOB *j; BYTE *o;
    if (g_jcs_state != 2) return;
    jlock();
    if ((j = job_of(h)) != NULL) {
        o = j->obj;
        if (*(volatile WORD *)(o + 2) <= 1) {           /* the last handle of the job */
            if (limit_flags(j) & JOB_KILL_ON_CLOSE) {
                int n = kill_members(j, 0);
                kex_crashnote("job: last handle closed, kill-on-close: processes ended (job, ended)", (DWORD)(ULONG_PTR)h, (DWORD)n, 0, 0);
            }
            job_free(j);
        } else if (j->ev == h) j->ev = NULL;
    }
    junlock();
}
/* the owning process ends (crashlog_ext.c ExitProcess / TerminateProcess(self), kexnt process detach) */
void kex_job_process_exit(void)
{
    int i, n = 0;
    if (g_jcs_state != 2) return;
    jlock();
    for (i = 0; i < NJOB; i++)
        if (g_job[i].obj && (limit_flags(&g_job[i]) & JOB_KILL_ON_CLOSE)) n += kill_members(&g_job[i], 0);
    junlock();
    if (n) kex_crashnote("job: this process ends, kill-on-close jobs: processes ended", (DWORD)n, 0, 0, 0);
}

/* ---------------------------------------------------------------- the API */
static HANDLE job_create(LPSECURITY_ATTRIBUTES sa)
{
    SECURITY_ATTRIBUTES s; HANDLE h; int i; JOB *j = NULL;
    if (sa) { s.nLength = sizeof(s); s.lpSecurityDescriptor = NULL; s.bInheritHandle = sa->bInheritHandle; }
    h = CreateEventA(sa ? &s : NULL, TRUE, FALSE, NULL);
    if (!h) return NULL;
    jlock();
    for (i = 0; i < NJOB; i++) if (!g_job[i].obj) { j = &g_job[i]; break; }
    if (j) { ZeroMemory(j, sizeof(*j)); j->ev = h; j->obj = kex_k32_object(h, K32_EVENT); }
    junlock();
    if (!j || !j->obj) { if (j) ZeroMemory(j, sizeof(*j)); CloseHandle(h); SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    { static LONG c; if (InterlockedIncrement(&c) <= 8) kex_crashnote("job: CreateJobObject (handle, caller)", (DWORD)(ULONG_PTR)h, (DWORD)(ULONG_PTR)__builtin_return_address(0), 0, 0); }
    SetLastError(0);
    return h;
}
HANDLE KEXAPI kex_CreateJobObjectW(LPSECURITY_ATTRIBUTES sa, LPCWSTR name) { (void)name; return job_create(sa); }
HANDLE KEXAPI kex_CreateJobObjectA(LPSECURITY_ATTRIBUTES sa, LPCSTR name)  { (void)name; return job_create(sa); }

BOOL KEXAPI kex_AssignProcessToJobObject(HANDLE job, HANDLE proc)
{
    JOB *j; HANDLE d = NULL; DWORD pid, kill; int k;
    jlock();
    if (!(j = job_of(job))) { junlock(); SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    pid = kex_pid_of(proc);
    if (!DuplicateHandle(GetCurrentProcess(), proc, GetCurrentProcess(), &d, PROCESS_TERMINATE | SYNCHRONIZE | PROCESS_QUERY_INFORMATION, FALSE, 0)) {
        DWORD le = GetLastError(); junlock(); SetLastError(le); return FALSE;
    }
    adopt(j);
    for (k = 0; k < j->n; k++)                          /* reuse the slot of a member that has ended */
        if (j->mh[k] && WaitForSingleObject(j->mh[k], 0) == WAIT_OBJECT_0) { member_ended(j, k); CloseHandle(j->mh[k]); j->mh[k] = NULL; }
    for (k = 0; k < j->n; k++)                          /* M5: already a member (job list at creation, then assigned again) */
        if (j->mh[k] && j->mpid[k] == pid) { junlock(); CloseHandle(d); SetLastError(0); return TRUE; }
    if (kex_tok_on() && (limit_flags(j) & JOB_LIMIT_ACTIVE_PROCESS) && live_members(j) >= (int)limit_active(j)) {
        /* M5: NT ends the process and the association fails */
        post(j, JMSG_ACTIVE_PROCESS_LIMIT, 0);
        junlock(); CloseHandle(d);
        kex_term_other(proc, 0xC0000044UL);           /* STATUS_QUOTA_EXCEEDED */
        { static LONG c; if (InterlockedIncrement(&c) <= 10) kex_crashnote("job: active process limit reached - process ended, assignment refused (job, process id, limit)", (DWORD)(ULONG_PTR)job, pid, limit_active(j), 0); }
        SetLastError(K_ERROR_NOT_ENOUGH_QUOTA); return FALSE;
    }
    for (k = 0; k < j->n && j->mh[k]; k++) ;
    if (k == NMEM) { junlock(); CloseHandle(d); SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    j->mh[k] = d; j->mpid[k] = pid; j->mdone[k] = 0; if (k == j->n) j->n++;
    j->total++; j->zero_sent = 0;
    if (kex_tok_on()) post(j, JMSG_NEW_PROCESS, pid);
    kill = (limit_flags(j) & JOB_KILL_ON_CLOSE) ? 1 : 0;
    jw_register(proc, pid, j);                          /* lock order: job lock, then the table mutex */
    junlock();
    if (kex_tok_on() && j->port) watch_start();
    { static LONG c; if (InterlockedIncrement(&c) <= 20) kex_crashnote("job: process assigned (job, process id, kill on close, members)", (DWORD)(ULONG_PTR)job, pid, kill, (DWORD)j->n); }
    SetLastError(0);
    return TRUE;
}

BOOL KEXAPI kex_SetInformationJobObject(HANDLE job, int cls, LPVOID info, DWORD len)
{
    JOB *j; DWORD id = 0, kill = 0; BOOL known;
    {   static LONG c;   /* M5: which job settings programs make (class, length, DWORD 0, the limit flags / DWORD 1) */
        if (InterlockedIncrement(&c) <= 60 && info && !IsBadReadPtr(info, len < 8 ? len : 8))
            kex_crashnote("job: SetInformationJobObject (class, length, first DWORD, limit flags or second DWORD)", (DWORD)cls, len,
                          len >= 4 ? ((DWORD *)info)[0] : 0, (cls == 2 || cls == 9) && len >= 20 ? ((DWORD *)info)[4] : len >= 8 ? ((DWORD *)info)[1] : 0); }
    jlock();
    j = job_of(job); known = j != NULL;
    if (j && info && (cls == 2 || cls == 9)) {           /* basic / extended limit information */
        DWORD n = len < sizeof(j->limit) ? len : sizeof(j->limit);
        if (cls == 2 && n > 48) n = 48;
        memcpy(j->limit, info, n);
        id = (DWORD)(ULONG_PTR)j->obj; kill = (limit_flags(j) & JOB_KILL_ON_CLOSE) ? 1 : 0;
    }
    if (j && info && kex_tok_on() && cls == 4 && len >= 4) { j->ui = *(DWORD *)info; id = (DWORD)(ULONG_PTR)j->obj; }   /* M5: UI restrictions */
    if (j && info && kex_tok_on() && cls == 7 && len >= 8) {   /* M5: JobObjectAssociateCompletionPortInformation */
        int k;
        j->key = (ULONG_PTR)((DWORD *)info)[0]; j->port = (HANDLE)(ULONG_PTR)((DWORD *)info)[1];
        adopt(j);
        for (k = 0; k < j->n; k++) if (j->mh[k] && !j->mdone[k]) post(j, JMSG_NEW_PROCESS, j->mpid[k]);   /* as NT: the members so far */
        watch_start();
    }
    if (id && kex_tok_on()) jw_sync(j);
    junlock();
    if (!known) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    if (id && !kex_tok_on()) jw_set_kill(id, kill);
    return TRUE;                                         /* other classes (CPU rates, ...): accepted, no effect */
}

BOOL KEXAPI kex_QueryInformationJobObject(HANDLE job, int cls, LPVOID info, DWORD len, LPDWORD ret)
{
    JOB *j; int k, live = 0; DWORD need = 0;
    jlock();
    j = job ? job_of(job) : NULL;
    if (!j) { junlock(); SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    adopt(j);                                            /* M5: processes members started */
    for (k = 0; k < j->n; k++) if (j->mh[k] && WaitForSingleObject(j->mh[k], 0) != WAIT_OBJECT_0) live++;
    switch (cls) {
    case 2: case 9:
        need = cls == 2 ? 48 : 112;
        if (len < need || !info) break;
        memcpy(info, j->limit, need);
        break;
    case 1:                                              /* basic accounting: times 0, process counts */
        need = 48;
        if (len < need || !info) break;
        ZeroMemory(info, need);
        ((DWORD *)info)[8] = (DWORD)j->total; ((DWORD *)info)[9] = (DWORD)live;
        break;
    case 3: {                                            /* basic process id list */
        DWORD fit = len >= 8 ? (len - 8) / 4 : 0, o = 0;
        need = 8;
        if (len < 8 || !info) break;
        for (k = 0; k < j->n; k++) if (j->mh[k] && WaitForSingleObject(j->mh[k], 0) != WAIT_OBJECT_0) {
            if (o < fit) { DWORD kex_pid_nt(DWORD real); ((DWORD *)info)[2 + o] = kex_pid_nt(j->mpid[k]); }   /* build 131 */
            o++;
        }
        ((DWORD *)info)[0] = (DWORD)live; ((DWORD *)info)[1] = o < fit ? o : fit;
        need = 8 + 4 * (o < fit ? o : fit);
        break;
    }
    default:
        junlock(); SetLastError(ERROR_NOT_SUPPORTED); return FALSE;
    }
    junlock();
    if (len < need) { SetLastError(ERROR_BAD_LENGTH); return FALSE; }
    if (ret) *ret = need;
    return TRUE;
}

BOOL KEXAPI kex_TerminateJobObject(HANDLE job, UINT code)
{
    JOB *j;
    jlock();
    if (!(j = job_of(job))) { junlock(); SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    kill_members(j, code);
    junlock();
    return TRUE;
}

BOOL KEXAPI kex_IsProcessInJob(HANDLE proc, HANDLE job, PBOOL result)
{
    DWORD pid; int i, k; BOOL in = FALSE;
    if (!result) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    pid = kex_pid_of(proc);
    jlock();
    for (i = 0; i < NJOB && !in; i++) {
        if (!g_job[i].obj) continue;
        if (job && job_of(job) != &g_job[i]) continue;
        for (k = 0; k < g_job[i].n; k++) if (g_job[i].mh[k] && g_job[i].mpid[k] == pid) { in = TRUE; break; }
    }
    junlock();
    if (!in && !job && jw_open(FALSE)) {                 /* a process another program put into a job */
        kex_xlock(g_jw_mtx, 5000);
        for (i = 0; i < NJW; i++) if (g_jw->e[i].child == pid && pid) { in = TRUE; break; }
        kex_xunlock(g_jw_mtx);
    }
    *result = in;
    return TRUE;
}

/* ---------------------------------------------------------------- M5: a member of a job starts a process
 * (procspawn_ext.c, KexNG\SandboxEnforce=1). On NT the child joins the parent's job unless it breaks away
 * (CREATE_BREAKAWAY_FROM_JOB with BREAKAWAY_OK, or SILENT_BREAKAWAY_OK), and the active process limit counts it.
 * Here the child is entered into the shared table under the same owner and job; the owner's kexnt adopts it (kill,
 * lists, limits, port messages). Before: 0 = go on, else the error for CreateProcess. */
#define K_CREATE_BREAKAWAY_FROM_JOB 0x01000000UL
DWORD kex_job_spawn_check(DWORD cflags, int *join)
{
    JW e;
    *join = 0;
    if (!kex_tok_on() || !jw_self(&e)) return 0;
    if (e.flags & JOB_LIMIT_SILENT_BREAKAWAY_OK) return 0;
    if (cflags & K_CREATE_BREAKAWAY_FROM_JOB) return (e.flags & JOB_LIMIT_BREAKAWAY_OK) ? 0 : ERROR_ACCESS_DENIED;
    if ((e.flags & JOB_LIMIT_ACTIVE_PROCESS) && jw_live(e.owner, e.job) >= (int)e.active) {
        static LONG c; if (InterlockedIncrement(&c) <= 10) kex_crashnote("job: CreateProcess refused, the job's active process limit (limit, owner, -, -)", e.active, e.owner, 0, 0);
        return K_ERROR_NOT_ENOUGH_QUOTA;
    }
    *join = 1;
    return 0;
}
void kex_job_spawn_join(HANDLE child_ph, DWORD child_raw)
{
    JW e;
    if (!jw_self(&e)) return;
    jw_register_ex(child_ph, child_raw, e.owner, e.job, e.kill, e.flags, e.active, e.ui);
}

/* M5: is a process (raw id) this process or a member of this process's job? (uilimit_ext.c, JOB_OBJECT_UILIMIT_HANDLES) */
int kex_job_member_pid(DWORD pid)
{
    static DWORD set[64]; static int n; static LONG gen = -1; static DWORD t;
    JW e; DWORD now = GetTickCount(); int i;
    if (pid == GetCurrentProcessId()) return 1;
    if (!g_jw) return 0;
    if (g_jw->gen != gen || now - t > 500) {
        gen = g_jw->gen; t = now; n = 0;
        if (jw_self(&e)) {
            kex_xlock(g_jw_mtx, 5000);
            for (i = 0; i < NJW && n < 64; i++)
                if (g_jw->e[i].child && g_jw->e[i].owner == e.owner && g_jw->e[i].job == e.job) set[n++] = g_jw->e[i].child;
            kex_xunlock(g_jw_mtx);
        }
    }
    for (i = 0; i < n; i++) if (set[i] == pid) return 1;
    return 0;
}

/* M5: crashlog_ext.c - an exception nobody handled in a process whose job says DIE_ON_UNHANDLED_EXCEPTION */
int kex_job_die_on_unhandled(void)
{
    JW e;
    return kex_tok_on() && jw_self(&e) && (e.flags & JOB_LIMIT_DIE_ON_UNHANDLED);
}

/* UserHandleGrantAccess (XP): the job's owner lets the job's members use one USER handle (a window) despite
 * JOB_OBJECT_UILIMIT_HANDLES. Office 2010's MSO.DLL imports it statically (no Office 2010 program could start without
 * it). Grants live in a shared table (job object, handle), which the members' HANDLES check reads
 * (uilimit_ext.c kex_ui_hwnd_ok). Without SandboxEnforce no UI limit is enforced, so a grant changes nothing there. */
typedef struct { DWORD job, h; } JGRANT;
#define NJG 256
typedef struct { DWORD magic; JGRANT g[NJG]; } JGT;
static JGT *g_jg;
static BOOL jg_open(BOOL create)
{
    HANDLE m;
    if (g_jg) return TRUE;
    if (!g_jw_mtx) g_jw_mtx = CreateMutexA(NULL, FALSE, "KXJOB_LOCK");
    m = create ? CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(JGT), "KXJOB_GRANTS")
               : OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, "KXJOB_GRANTS");
    if (!m || !g_jw_mtx) return FALSE;
    g_jg = (JGT *)MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0);   /* kept for the process' life */
    return g_jg != NULL;
}
BOOL KEXAPI kex_UserHandleGrantAccess(HANDLE user, HANDLE job, BOOL grant)
{
    JOB *j; DWORD obj = 0; int i, free_ = -1, found = -1;
    jlock(); if ((j = job_of(job)) != NULL) obj = (DWORD)(ULONG_PTR)j->obj; junlock();
    if (!obj || !user) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    if (!jg_open(TRUE)) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    kex_xlock(g_jw_mtx, 5000);
    for (i = 0; i < NJG; i++) {
        if (g_jg->g[i].job == obj && g_jg->g[i].h == (DWORD)(ULONG_PTR)user) found = i;
        else if (!g_jg->g[i].job && free_ < 0) free_ = i;
    }
    if (grant && found < 0 && free_ >= 0) { g_jg->g[free_].job = obj; g_jg->g[free_].h = (DWORD)(ULONG_PTR)user; }
    if (!grant && found >= 0) g_jg->g[found].job = 0, g_jg->g[found].h = 0;
    kex_xunlock(g_jw_mtx);
    if (grant && found < 0 && free_ < 0) { SetLastError(K_ERROR_NOT_ENOUGH_QUOTA); return FALSE; }
    return TRUE;
}
/* uilimit_ext.c: has this process's job been granted handle h? */
int kex_job_handle_granted(HANDLE h)
{
    JW e; int i, r = 0;
    if (!jg_open(FALSE) || !jw_self(&e)) return 0;
    kex_xlock(g_jw_mtx, 5000);
    for (i = 0; i < NJG && !r; i++) if (g_jg->g[i].job == e.job && g_jg->g[i].h == (DWORD)(ULONG_PTR)h) r = 1;
    kex_xunlock(g_jw_mtx);
    return r;
}
