/* procspawn_ext.c - child processes the way Chromium launches them (2026-11-02, build 10).
 *
 * Chromium's base::LaunchProcess (launch_win.cc) for every child (GPU, network service, renderer):
 *   1. SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) for each handle the child needs
 *      (the Mojo channel end, shared memory regions) and PCHECKs the result. Windows 98 has the export but
 *      always fails with ERROR_CALL_NOT_IMPLEMENTED (0x78) - launch_win.cc:345 "This function is only
 *      valid in Win32 mode".
 *   2. STARTUPINFOEXW (cb 72) + EXTENDED_STARTUPINFO_PRESENT + PROC_THREAD_ATTRIBUTE_HANDLE_LIST, and
 *      CreateProcessW(bInheritHandles = TRUE). The handle VALUES go to the child on its command line
 *      (--mojo-platform-channel-handle=N, --field-trial-handle=...), so they must be the same numbers there.
 *
 * Windows 98 keeps the inherit bit in the process handle table entry itself (HANDLE_TABLE_ENTRY.flags bit 31,
 * HF_INHERIT in common/kstructs.h, the bit CreateProcess looks at when it copies a parent's inheritable
 * entries to the SAME slots of the child's table). So SetHandleInformation sets/clears that bit in place
 * and the handle keeps its value - exactly NT's behaviour. HANDLE_FLAG_PROTECT_FROM_CLOSE is remembered and
 * reported by GetHandleInformation (9x has no such bit; CloseHandle still closes).
 *
 * CreateProcessA/W: flags Windows 98 does not know are removed before the call (EXTENDED_STARTUPINFO_PRESENT,
 * CREATE_BREAKAWAY_FROM_JOB, CREATE_PRESERVE_CODE_AUTHZ_LEVEL, INHERIT_PARENT_AFFINITY, CREATE_PROTECTED_PROCESS,
 * CREATE_SECURE_PROCESS, ...); a STARTUPINFOEX is passed on as a plain STARTUPINFO (its attribute list has no
 * 9x meaning: a HANDLE_LIST only narrows what is inherited, and 9x passes every inheritable handle). A
 * CREATE_UNICODE_ENVIRONMENT block is converted to the ANSI block Windows 98 expects (KernelEx 4.5 drops the
 * flag but passes the UTF-16 block on unchanged, which the child reads as a one-letter environment).
 * Behaviour from the documentation; table layout from KernelEx's own kstructs.h / kexcoresdk.cpp. */
#include "kexnt_common.h"

FARPROC kex_prev_impl(const char *dll, const char *name);                      /* gdiguard_ext.c */
void kex_trace(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);           /* crashlog_ext.c */

#define HF_INHERIT 0x80000000UL
#ifndef HANDLE_FLAG_INHERIT
#define HANDLE_FLAG_INHERIT 1
#define HANDLE_FLAG_PROTECT_FROM_CLOSE 2
#endif
#ifndef EXTENDED_STARTUPINFO_PRESENT
#define EXTENDED_STARTUPINFO_PRESENT 0x00080000
#endif

/* ---------------------------------------------------------------- the 9x handle table */
typedef struct { DWORD flags; void *obj; } HTE;
typedef struct { DWORD count; HTE e[1]; } HTAB;

static HTE *entry(HANDLE h)
{
    BYTE *pdb; HTAB *t; DWORD i = (DWORD)(ULONG_PTR)h;
    if (!kex_is_win9x() || !i || (i & 3) || i >= 0x80000000UL) return NULL;   /* pseudo / global handles */
    __asm__ volatile("movl %%fs:0x30, %0" : "=r"(pdb));
    if (!pdb || IsBadReadPtr(pdb + 0x44, 4)) return NULL;
    t = *(HTAB **)(pdb + 0x44);                                               /* PDB98.pHandleTable */
    i /= 4;
    if (!t || IsBadReadPtr(t, 4) || i > t->count || IsBadWritePtr(&t->e[i], sizeof(HTE))) return NULL;
    if (!t->e[i].obj || IsBadReadPtr(t->e[i].obj, 4)) return NULL;
    return &t->e[i];
}

#define NPROT 64
static HANDLE g_prot[NPROT];
static LONG   g_prot_lock;
static void prot_set(HANDLE h, BOOL on)
{
    int i, free_slot = -1;
    kex_spin_acquire((volatile LONG *)&g_prot_lock);
    for (i = 0; i < NPROT; i++) {
        if (g_prot[i] == h) { if (!on) g_prot[i] = 0; free_slot = -2; break; }
        if (!g_prot[i] && free_slot == -1) free_slot = i;
    }
    if (on && free_slot >= 0) g_prot[free_slot] = h;
    g_prot_lock = 0;
}
static BOOL prot_get(HANDLE h)
{
    int i;
    for (i = 0; i < NPROT; i++) if (g_prot[i] == h) return TRUE;
    return FALSE;
}

BOOL KEXAPI kex_SetHandleInformation(HANDLE h, DWORD mask, DWORD flags)
{
    typedef BOOL (WINAPI *T)(HANDLE, DWORD, DWORD);
    HTE *e;
    if (!kex_is_win9x()) {
        T f = (T)(void *)kex_sysproc("KERNEL32.DLL", "SetHandleInformation");
        return f ? f(h, mask, flags) : FALSE;
    }
    if (!(e = entry(h))) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    if (mask & HANDLE_FLAG_INHERIT) {
        if (flags & HANDLE_FLAG_INHERIT) e->flags |= HF_INHERIT;
        else e->flags &= ~HF_INHERIT;
    }
    if (mask & HANDLE_FLAG_PROTECT_FROM_CLOSE) prot_set(h, (flags & HANDLE_FLAG_PROTECT_FROM_CLOSE) != 0);
    return TRUE;
}

BOOL KEXAPI kex_GetHandleInformation(HANDLE h, LPDWORD flags)
{
    typedef BOOL (WINAPI *T)(HANDLE, LPDWORD);
    HTE *e;
    if (!kex_is_win9x()) {
        T f = (T)(void *)kex_sysproc("KERNEL32.DLL", "GetHandleInformation");
        return f ? f(h, flags) : FALSE;
    }
    if (!flags) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!(e = entry(h))) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    *flags = ((e->flags & HF_INHERIT) ? HANDLE_FLAG_INHERIT : 0) | (prot_get(h) ? HANDLE_FLAG_PROTECT_FROM_CLOSE : 0);
    return TRUE;
}

/* ---------------------------------------------------------------- CreateProcess */
/* What Windows 98's CreateProcess understands (plus CREATE_UNICODE_ENVIRONMENT, handled here). */
#define K9X_FLAGS (DEBUG_PROCESS | DEBUG_ONLY_THIS_PROCESS | CREATE_SUSPENDED | DETACHED_PROCESS | \
                   CREATE_NEW_CONSOLE | NORMAL_PRIORITY_CLASS | IDLE_PRIORITY_CLASS | HIGH_PRIORITY_CLASS | \
                   REALTIME_PRIORITY_CLASS | CREATE_NEW_PROCESS_GROUP | CREATE_SEPARATE_WOW_VDM | \
                   CREATE_SHARED_WOW_VDM | CREATE_DEFAULT_ERROR_MODE | CREATE_NO_WINDOW)
/* BELOW/ABOVE_NORMAL_PRIORITY_CLASS (0x4000 / 0x8000) are NT-only: dropped, the child runs at normal priority.
 * CREATE_NO_WINDOW is kept: KernelEx's CreateProcessA turns it into SW_HIDE. */

static DWORD fix_flags(DWORD f)
{
    DWORD r = f & (K9X_FLAGS | CREATE_UNICODE_ENVIRONMENT);
    r &= ~CREATE_UNICODE_ENVIRONMENT;                                     /* the block is ANSI by now */
    if ((r | CREATE_UNICODE_ENVIRONMENT) != (f | CREATE_UNICODE_ENVIRONMENT)) kex_trace("CreateProcess: flags Windows 98 does not know removed", f, r, 0, 0);
    return r;
}

/* UTF-16 environment block -> ANSI block (HeapAlloc'd), NULL when not needed / on failure. */
static char *env_to_ansi(const WCHAR *w)
{
    const WCHAR *p = w; int n, len; char *a;
    if (!w) return NULL;
    while (*p) p += lstrlenW(p) + 1;
    len = (int)(p - w) + 1;                                               /* including the final NUL */
    n = WideCharToMultiByte(CP_ACP, 0, w, len, NULL, 0, NULL, NULL);
    if (n <= 0 || !(a = (char *)HeapAlloc(GetProcessHeap(), 0, n + 1))) return NULL;
    WideCharToMultiByte(CP_ACP, 0, w, len, a, n, NULL, NULL);
    a[n] = 0;
    return a;
}

typedef BOOL (WINAPI *T_CPW)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID,
                             LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
typedef BOOL (WINAPI *T_CPA)(LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID,
                             LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION);

/* build 83: PROC_THREAD_ATTRIBUTE_HANDLE_LIST honoured. Windows 98 copies EVERY inheritable handle of the parent
 * into a child; NT copies only the listed ones. Build 82's log showed tab processes holding (and closing) the
 * browser's own pipe ends - copies they were never given - and every Chrome helper inheriting all pipe ends,
 * sections and events the browser had marked inheritable for earlier launches (pipe instances kept alive,
 * "other end gone" decided by whoever closed last, K32 objects piling up until CreateEvent failed: browser FATAL
 * platform_channel.cc:112 "Not enough storage" at 21:38:42). Now: for the duration of the CreateProcess call
 * every inheritable handle NOT in the list has its HF_INHERIT bit cleared in this process's handle table, and
 * set again afterwards. One launch at a time (critical section), so two launches cannot undo each other. */
#define PTA_HANDLE_LIST 0x00020002
PVOID kex_ProcThreadAttributeFind(LPPROC_THREAD_ATTRIBUTE_LIST list, DWORD_PTR attr, SIZE_T *size);   /* sysinfo_ext.c */
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
static CRITICAL_SECTION g_launch_cs; static volatile LONG g_launch_init;
#define NHIDE 2048
static DWORD g_hidden[NHIDE];
static int narrow_inherit(const HANDLE *keep, int nkeep)
{
    BYTE *pdb; HTAB *t; DWORD i; int n = 0, k;
    __asm__ volatile("movl %%fs:0x30, %0" : "=r"(pdb));
    if (!pdb || IsBadReadPtr(pdb + 0x44, 4)) return 0;
    t = *(HTAB **)(pdb + 0x44);
    if (!t || IsBadReadPtr(t, 4) || IsBadWritePtr(&t->e[0], (t->count + 1) * sizeof(HTE))) return 0;
    for (i = 1; i <= t->count && n < NHIDE; i++) {
        HANDLE h = (HANDLE)(ULONG_PTR)(i * 4);
        if (!t->e[i].obj || !(t->e[i].flags & HF_INHERIT)) continue;
        for (k = 0; k < nkeep; k++) if (keep[k] == h) break;
        if (k < nkeep) continue;
        t->e[i].flags &= ~HF_INHERIT; g_hidden[n++] = i;
    }
    return n;
}
static void restore_inherit(int n)
{
    BYTE *pdb; HTAB *t; int k;
    __asm__ volatile("movl %%fs:0x30, %0" : "=r"(pdb));
    if (!pdb || IsBadReadPtr(pdb + 0x44, 4)) return;
    t = *(HTAB **)(pdb + 0x44);
    if (!t) return;
    for (k = 0; k < n; k++) if (g_hidden[k] <= t->count && t->e[g_hidden[k]].obj) t->e[g_hidden[k]].flags |= HF_INHERIT;
}

/* build 131: the EXE a CreateProcess call names (application name, else the command line's first word) */
static void exe_of(const char *app, const char *cmd, char *out, int cb)
{
    const char *q; int n = 0;
    out[0] = 0;
    if (app && app[0]) { lstrcpynA(out, app, cb); return; }
    if (!cmd) return;
    while (*cmd == ' ' || *cmd == '\t') cmd++;
    if (*cmd == '"') { for (q = cmd + 1; *q && *q != '"' && n < cb - 1; q++) out[n++] = *q; }
    else for (q = cmd; *q && *q != ' ' && *q != '\t' && n < cb - 1; q++) out[n++] = *q;
    out[n] = 0;
}
void kex_fpeb_note_child(DWORD pid, const char *exe);   /* chrome_ext.c */
static void note_child_w(LPCWSTR app, LPCWSTR cmd, LPPROCESS_INFORMATION pi)
{
    char a[MAX_PATH], c[MAX_PATH * 2], e[MAX_PATH];
    a[0] = c[0] = 0;
    if (app) WideCharToMultiByte(CP_ACP, 0, app, -1, a, sizeof(a), NULL, NULL);
    if (cmd) WideCharToMultiByte(CP_ACP, 0, cmd, -1, c, sizeof(c), NULL, NULL);
    a[sizeof(a) - 1] = c[sizeof(c) - 1] = 0;
    exe_of(a, c, e, sizeof(e));
    kex_fpeb_note_child(pi->dwProcessId, e);
}

/* M5: the other creation attributes Chromium's broker passes (measured with Chromium 159: job list 0x2000D, child process
 * policy 0x2000E, component filter 0x2001A), honoured with KexNG\SandboxEnforce=1:
 *   - job list: the child joins each job before it runs (started suspended; a failed join ends it and CreateProcess
 *     fails with that error, as on NT). Without this the sandboxed children were outside Chromium's job: no
 *     kill-on-close, no limits.
 *   - child process policy RESTRICTED / RESTRICTED_UNLESS_SECURE: the child's own CreateProcess* fails with
 *     ERROR_CHILD_PROCESS_BLOCKED (367). Enforced in kexnt's CreateProcess paths; routes below kexnt (WinExec and
 *     ShellExecute through Windows 98's own code, int 21h exec) are S3's (KXSBX.VXD).
 *   - component filter COMPONENT_KTM: Windows 98 has no transaction manager (kexnt's KTM exports fail), nothing to block. */
#define PTA_JOB_LIST     0x0002000D
#define PTA_CHILD_POLICY 0x0002000E
#define K_ERROR_CHILD_PROCESS_BLOCKED 367
#define PTA_SEC_CAPS     0x00020009          /* build 216: AppContainer (SECURITY_CAPABILITIES), and its "less privileged" opt-out */
#define PTA_AAP_POLICY   0x0002000F
typedef struct { PSID sid; SID_AND_ATTRIBUTES *caps; DWORD ncaps, res; } SECCAPS;
typedef struct { const HANDLE *jobs; int njobs; int has_cp; DWORD cp; const SECCAPS *sc; int lpac; } SPAWNATTR;
BOOL kex_tok_child_lowbox(DWORD child_pid, const void *sid, DWORD n, const SID_AND_ATTRIBUTES *caps, int lpac);   /* token_ext.c */
int kex_tok_on(void); BOOL kex_tok_child_policy(DWORD child_pid, DWORD flags); int kex_tok_child_blocked(void);   /* token_ext.c */
BOOL KEXAPI kex_AssignProcessToJobObject(HANDLE job, HANDLE proc);                                             /* job_ext.c */
static int spawn_attrs(const void *si, DWORD flags, SIZE_T base, SPAWNATTR *a)   /* 1 = something to do after creation */
{
    LPPROC_THREAD_ATTRIBUTE_LIST al; SIZE_T sz = 0; const DWORD *v;
    memset(a, 0, sizeof(*a));
    if (!kex_tok_on() || !(flags & EXTENDED_STARTUPINFO_PRESENT) || *(const DWORD *)si < base + sizeof(void *)) return 0;
    al = *(LPPROC_THREAD_ATTRIBUTE_LIST *)((const BYTE *)si + base);
    if ((a->jobs = (const HANDLE *)kex_ProcThreadAttributeFind(al, PTA_JOB_LIST, &sz))) a->njobs = (int)(sz / sizeof(HANDLE));
    if ((v = (const DWORD *)kex_ProcThreadAttributeFind(al, PTA_CHILD_POLICY, &sz)) && sz >= 4) { a->has_cp = 1; a->cp = *v; }
    if ((a->sc = (const SECCAPS *)kex_ProcThreadAttributeFind(al, PTA_SEC_CAPS, &sz)) && (sz < 12 || !a->sc->sid)) a->sc = NULL;
    if ((v = (const DWORD *)kex_ProcThreadAttributeFind(al, PTA_AAP_POLICY, &sz)) && sz >= 4) a->lpac = *v & 1;
    return a->njobs > 0 || a->has_cp || a->sc != NULL;
}
static DWORD spawn_apply(const SPAWNATTR *a, PROCESS_INFORMATION *pi)   /* child still suspended; 0 = ok, else the error */
{
    int i; DWORD e = 0;
    for (i = 0; i < a->njobs && !e; i++) if (!kex_AssignProcessToJobObject(a->jobs[i], pi->hProcess)) e = GetLastError() ? GetLastError() : ERROR_ACCESS_DENIED;
    /* the raw Windows 98 id: CreateProcessW reaches KernelEx's CreateProcessW, which calls kexnt's CreateProcessA - that
     * one already returns the NT-style id (pid_ext.c) */
    {   DWORD kex_pid_real(DWORD id);
        if (!e && a->has_cp && !kex_tok_child_policy(kex_pid_real(pi->dwProcessId), a->cp)) e = ERROR_NOT_ENOUGH_MEMORY; }
    if (!e && a->sc) {
        DWORD kex_pid_real(DWORD id); static LONG n;
        if (!kex_tok_child_lowbox(kex_pid_real(pi->dwProcessId), a->sc->sid, a->sc->ncaps, a->sc->caps, a->lpac)) e = ERROR_INVALID_PARAMETER;
        if (InterlockedIncrement(&n) <= 10) kex_crashnote("--- CreateProcess in an AppContainer (capabilities, less privileged, error, child)", a->sc->ncaps, (DWORD)a->lpac, e, pi->dwProcessId);
    }
    {   static LONG n;
        if (InterlockedIncrement(&n) <= 20) kex_crashnote("--- CreateProcess attributes applied (jobs joined, child process policy, error, child)", (DWORD)a->njobs, a->has_cp ? a->cp : 0xFFFFFFFF, e, pi->dwProcessId); }
    if (e) { TerminateProcess(pi->hProcess, e); CloseHandle(pi->hThread); CloseHandle(pi->hProcess); memset(pi, 0, sizeof(*pi)); }
    return e;
}
DWORD kex_job_spawn_check(DWORD cflags, int *join); void kex_job_spawn_join(HANDLE child_ph, DWORD child_raw);   /* job_ext.c */
static int child_blocked(void)
{
    if (!kex_tok_on() || !kex_tok_child_blocked()) return 0;
    {   static LONG n; if (InterlockedIncrement(&n) <= 10) kex_crashnote("--- sandbox: CreateProcess refused, child process policy (caller, -, -, -)", (DWORD)(ULONG_PTR)__builtin_return_address(0), 0, 0, 0); }
    SetLastError(K_ERROR_CHILD_PROCESS_BLOCKED);
    return 1;
}

BOOL kex_std_pipes(BOOL inherit, DWORD flags_si, HANDLE in, HANDLE out, HANDLE err);   /* pipe_ext.c (build 183) */
void kex_std_pass(HANDLE proc, DWORD pid, HANDLE in, HANDLE out, HANDLE err);
int kex_tok_on(void); int kex_tok_spawn_begin(void); void kex_tok_spawn_end(BOOL ok, DWORD child_pid); BOOL kex_tok_spawn_as(HANDLE tok);   /* token_ext.c (M5 S1) */
void kex_uo_spawn_desktop(const WCHAR *name); int kex_uo_spawn_pending(void); void kex_uo_spawn_end(BOOL ok, DWORD child_pid);   /* token_ext.c (M5 S5a) */
/* After build 219: "\\?\C:\..." as program, first word of the command line or working folder. Windows 98 does not know the
 * prefix (error 2): Steam starts its SteamService.exe that way, which installs the runtimes a game needs. */
static LPCWSTR no_prefix_w(LPCWSTR p)
{ return p && !IsBadReadPtr(p, 14) && p[0] == '\\' && p[1] == '\\' && p[2] == '?' && p[3] == '\\' && p[4] && p[5] == ':' ? p + 4 : NULL; }
static LPCSTR no_prefix_a(LPCSTR p)
{ return p && !IsBadReadPtr(p, 7) && p[0] == '\\' && p[1] == '\\' && p[2] == '?' && p[3] == '\\' && p[4] && p[5] == ':' ? p + 4 : NULL; }
void kex_crashnote_text(const char *t);
/* A .cmd file as program: Windows NT runs it with its command interpreter, Windows 98 has none. "<Windows>\KERNELEX\KEXCMD.EXE" (kexcmd.c)
 * runs it. A new command line (heap), NULL = not a .cmd file or no KEXCMD.EXE. */
static char *cmdfile_a(LPCSTR app, LPCSTR cmd)
{
    const char *f = app, *e = NULL, *rest = ""; char k[MAX_PATH + 16], *o; int n, i;
    if (!f) {
        if (!cmd || IsBadStringPtrA(cmd, 32768)) return NULL;
        if (*cmd == '"') { f = cmd + 1; for (e = f; *e && *e != '"'; e++) ; rest = *e ? e + 1 : e; }
        else {   /* unquoted: up to ".cmd" before a blank or the end */
            f = cmd; for (i = 0; cmd[i]; i++) if (cmd[i] == '.' && (cmd[i + 1] | 32) == 'c' && (cmd[i + 2] | 32) == 'm' && (cmd[i + 3] | 32) == 'd' && (!cmd[i + 4] || cmd[i + 4] == ' ')) { e = cmd + i + 4; break; }
            if (!e) return NULL;
            rest = e;
        }
    } else {
        if (IsBadStringPtrA(app, 32768)) return NULL;
        e = f + lstrlenA(f);
        if (cmd && !IsBadStringPtrA(cmd, 32768)) { int q = 0; for (rest = cmd; *rest && (q || *rest != ' '); rest++) if (*rest == '"') q = !q; }
    }
    if (e - f < 5 || e - f >= MAX_PATH || e[-4] != '.' || (e[-3] | 32) != 'c' || (e[-2] | 32) != 'm' || (e[-1] | 32) != 'd') return NULL;
    lstrcpynA(k, f, (int)(e - f) + 1); if (GetFileAttributesA(k) == INVALID_FILE_ATTRIBUTES) return NULL;
    n = (int)GetWindowsDirectoryA(k, MAX_PATH - 24); if (n <= 0 || n >= MAX_PATH - 24) return NULL;
    lstrcatA(k, k[n - 1] == '\\' ? "KERNELEX\\KEXCMD.EXE" : "\\KERNELEX\\KEXCMD.EXE");
    if (GetFileAttributesA(k) == INVALID_FILE_ATTRIBUTES) return NULL;
    if (!(o = (char *)HeapAlloc(GetProcessHeap(), 0, lstrlenA(k) + (e - f) + lstrlenA(rest) + 8))) return NULL;
    lstrcpyA(o, "\""); lstrcatA(o, k); lstrcatA(o, "\" \""); n = lstrlenA(o); lstrcpynA(o + n, f, (int)(e - f) + 1); lstrcatA(o, "\""); lstrcatA(o, rest);
    {   static LONG c; if (InterlockedIncrement(&c) <= 5) { kex_crashnote("CreateProcess of a .cmd file: run by KEXCMD.EXE (-, -, -, -)", 0, 0, 0, 0); kex_crashnote_text(o); } }
    return o;
}
static WCHAR *cmdfile_w(LPCWSTR app, LPCWSTR cmd)
{
    char *a = NULL, *c = NULL, *o = NULL; WCHAR *w = NULL; int n; LPCWSTR p = app ? app : cmd;
    if (!p || IsBadStringPtrW(p, 32768)) return NULL;
    for (; *p; p++) if (p[0] == '.' && (p[1] | 32) == 'c' && (p[2] | 32) == 'm' && (p[3] | 32) == 'd') break;
    if (!*p) return NULL;
    if (app && (n = WideCharToMultiByte(CP_ACP, 0, app, -1, NULL, 0, NULL, NULL)) > 0 && (a = (char *)HeapAlloc(GetProcessHeap(), 0, n))) WideCharToMultiByte(CP_ACP, 0, app, -1, a, n, NULL, NULL);
    if (cmd && !IsBadStringPtrW(cmd, 32768) && (n = WideCharToMultiByte(CP_ACP, 0, cmd, -1, NULL, 0, NULL, NULL)) > 0 && (c = (char *)HeapAlloc(GetProcessHeap(), 0, n))) WideCharToMultiByte(CP_ACP, 0, cmd, -1, c, n, NULL, NULL);
    if ((app ? a : c) != NULL) o = cmdfile_a(a, c);
    if (o && (n = MultiByteToWideChar(CP_ACP, 0, o, -1, NULL, 0)) > 0 && (w = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, n * sizeof(WCHAR)))) MultiByteToWideChar(CP_ACP, 0, o, -1, w, n);
    if (a) HeapFree(GetProcessHeap(), 0, a);
    if (c) HeapFree(GetProcessHeap(), 0, c);
    if (o) HeapFree(GetProcessHeap(), 0, o);
    return w;
}
BOOL KEXAPI kex_CreateProcessW(LPCWSTR app, LPWSTR cmd, LPSECURITY_ATTRIBUTES pa, LPSECURITY_ATTRIBUTES ta,
                               BOOL inherit, DWORD flags, LPVOID env, LPCWSTR dir, LPSTARTUPINFOW si,
                               LPPROCESS_INFORMATION pi)
{
    static T_CPW cp;
    STARTUPINFOW s; char *aenv = NULL; BOOL r; DWORD e;
    const HANDLE *keep = NULL; int nkeep = 0, hidden = 0; BOOL narrowed = FALSE, stdp; WCHAR *mcmd = NULL;
    WCHAR lk_ab[MAX_PATH], lk_db[MAX_PATH]; SPAWNATTR sa; int sa_x, jn = 0;
    if (!cp) cp = (T_CPW)(void *)kex_prev_impl("KERNEL32.DLL", "CreateProcessW");
    if (!cp) { SetLastError(ERROR_PROC_NOT_FOUND); return FALSE; }
    if (!kex_is_win9x()) return cp(app, cmd, pa, ta, inherit, flags, env, dir, si, pi);
    if (!si) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    {   LPCWSTR na = no_prefix_w(app), nd = no_prefix_w(dir), nc = !app && cmd ? no_prefix_w(cmd + (*cmd == '"')) : NULL;
        if (na) app = na;
        if (nd) dir = nd;
        if (nc) {                                         /* a copy: the caller's buffer stays as it is */
            WCHAR *c = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (lstrlenW(cmd) + 1) * sizeof(WCHAR)); int q = *cmd == '"';
            if (!c) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            c[0] = '"'; lstrcpyW(c + q, nc);
            r = kex_CreateProcessW(NULL, c, pa, ta, inherit, flags, env, dir, si, pi); e = GetLastError();
            HeapFree(GetProcessHeap(), 0, c); SetLastError(e); return r;
        } }
    {   WCHAR *c = cmdfile_w(app, cmd);                    /* the interpreter in place of the .cmd file */
        if (c) { r = kex_CreateProcessW(NULL, c, pa, ta, inherit, flags, env, dir, si, pi); e = GetLastError(); HeapFree(GetProcessHeap(), 0, c); SetLastError(e); return r; } }
    if (child_blocked()) return FALSE;                    /* M5: child process policy */
    { DWORD je = kex_job_spawn_check(flags, &jn); if (je) { SetLastError(je); return FALSE; } }   /* M5: the caller's job */
    {   BOOL kex_mv_relaunch_w(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, LPPROCESS_INFORMATION); if (kex_mv_relaunch_w(app, cmd, dir, flags, pi)) return TRUE; }   /* fpath_ext.c: a program that replaced its own file */
    sa_x = spawn_attrs(si, flags, sizeof(STARTUPINFOW), &sa) | jn;
    memset(&s, 0, sizeof(s));
    memcpy(&s, si, si->cb && si->cb < sizeof(s) ? si->cb : sizeof(s));
    s.cb = sizeof(s);
    if (s.lpDesktop && !s.lpDesktop[0]) s.lpDesktop = NULL;
    if (s.lpDesktop && kex_tok_on()) { kex_uo_spawn_desktop(s.lpDesktop); s.lpDesktop = NULL; }   /* M5 S5a: the desktop is kexnt's; Windows 98 has one */
    if ((flags & CREATE_UNICODE_ENVIRONMENT) && env) {
        if (!(aenv = env_to_ansi((const WCHAR *)env))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        env = aenv;
    }
    {   WCHAR *kex_msiexec_cmd_w(LPCWSTR app, LPCWSTR cmd);   /* msicompat_ext.c (build 149): msiexec for Windows Installer 2.0 */
        if ((mcmd = kex_msiexec_cmd_w(app, cmd)) != NULL) cmd = mcmd; }
    {   /* build 149: program and working folder through junctions / symbolic links (link_ext.c) */
        WCHAR *kex_link_proc_w(LPCWSTR, LPCWSTR, LPCWSTR, WCHAR *, WCHAR *, LPCWSTR *, LPCWSTR *); WCHAR *lc;
        if ((lc = kex_link_proc_w(app, cmd, dir, lk_ab, lk_db, &app, &dir)) != NULL) { if (mcmd) HeapFree(GetProcessHeap(), 0, mcmd); cmd = mcmd = lc; } }
    if (inherit && (flags & EXTENDED_STARTUPINFO_PRESENT) && si->cb >= sizeof(STARTUPINFOW) + sizeof(void *)) {
        LPPROC_THREAD_ATTRIBUTE_LIST al = *(LPPROC_THREAD_ATTRIBUTE_LIST *)((BYTE *)si + sizeof(STARTUPINFOW));
        SIZE_T sz = 0;
        keep = (const HANDLE *)kex_ProcThreadAttributeFind(al, PTA_HANDLE_LIST, &sz);
        if (keep) { nkeep = (int)(sz / sizeof(HANDLE)); narrowed = TRUE; }
    }
    flags = fix_flags(flags);
    if (narrowed) {
        if (InterlockedCompareExchange(&g_launch_init, 1, 0) == 0) {          /* 0 -> 1: this thread initialises */
            InitializeCriticalSection(&g_launch_cs); InterlockedExchange(&g_launch_init, 2);
        }
        while (g_launch_init != 2) Sleep(1);
        EnterCriticalSection(&g_launch_cs);
        hidden = narrow_inherit(keep, nkeep);
        {   /* build 189 diagnostics: each listed handle's table entry (inheritable? which object type) */
            static LONG kd; int q;
            for (q = 0; q < nkeep && InterlockedIncrement(&kd) <= 24; q++) {
                HTE *he = entry(keep[q]);
                kex_crashnote("CreateProcess handle list entry (handle, flags, object, object type)", (DWORD)(ULONG_PTR)keep[q],
                              he ? he->flags : 0xFFFFFFFF, he ? (DWORD)(ULONG_PTR)he->obj : 0, he && he->obj ? *(BYTE *)he->obj : 0);
            }
        }
    }
    stdp = kex_std_pipes(inherit, s.dwFlags, s.hStdInput, s.hStdOutput, s.hStdError);   /* build 183 */
    {   /* M5 S1 (token_ext.c): the image needs execute access; a child with a token starts suspended until it is registered */
        int tk = kex_tok_spawn_begin();
        if (tk < 0) { r = FALSE; e = ERROR_ACCESS_DENIED; if (kex_uo_spawn_pending()) kex_uo_spawn_end(FALSE, 0); }
        else {
            if (kex_uo_spawn_pending()) tk |= 2;          /* M5 S5a: a desktop to record before the child runs */
            if (sa_x) tk |= 4;                            /* M5: jobs / child process policy before the child runs */
            r = cp(app, cmd, pa, ta, inherit, (stdp || tk) ? flags | CREATE_SUSPENDED : flags, env, dir, &s, pi);
            e = GetLastError();
            if (tk & 1) kex_tok_spawn_end(r, r ? pi->dwProcessId : 0);
            if (tk & 2) kex_uo_spawn_end(r, r ? pi->dwProcessId : 0);
            if (r && jn) { DWORD kex_pid_real(DWORD id); kex_job_spawn_join(pi->hProcess, kex_pid_real(pi->dwProcessId)); }   /* M5: joins the caller's job */
            if (r && (tk & 4) && (e = spawn_apply(&sa, pi)) != 0) r = FALSE;
            if (r && stdp) kex_std_pass(pi->hProcess, pi->dwProcessId, s.hStdInput, s.hStdOutput, s.hStdError);
            if (r && (stdp || tk) && !(flags & CREATE_SUSPENDED)) ResumeThread(pi->hThread);
        }
    }
    if (narrowed) {
        static LONG k;
        restore_inherit(hidden);
        LeaveCriticalSection(&g_launch_cs);
        if (InterlockedIncrement(&k) <= 10)
            kex_crashnote("CreateProcess with a handle list: handles passed, other inheritable handles held back (passed, held back, ok, child)",
                          (DWORD)nkeep, (DWORD)hidden, (DWORD)r, r && pi ? pi->dwProcessId : 0);
    }
    kex_trace("CreateProcessW", r, r ? 0 : e, inherit, r && pi ? pi->dwProcessId : 0);
    if (r && pi) { DWORD kex_pid_nt(DWORD); note_child_w(app, cmd, pi); pi->dwProcessId = kex_pid_nt(pi->dwProcessId); SetLastError(e); }   /* build 131: PEB record; NT-style id */
    if (!r) {   /* build 131: which program could not start (error 31 = an import it needs is missing) */
        static LONG kf; char t[300] = "CreateProcess FAILED (error, -, -, -): ";
        if (InterlockedIncrement(&kf) <= 20) {
            int n = lstrlenA(t);
            WideCharToMultiByte(CP_ACP, 0, app ? app : (cmd ? cmd : L"?"), -1, t + n, (int)sizeof(t) - n - 1, NULL, NULL);
            t[sizeof(t) - 1] = 0;
            kex_crashnote(t, e, 0, 0, 0);
            if (e == 31 && kf == 1) {   /* keep a copy of the program for the import check (setups delete it at once) */
                char src[MAX_PATH], dst[MAX_PATH], *q = t + n, *z; DWORD k = 0;
                if (*q == '"') { q++; for (z = q; *z && *z != '"'; z++) ; *z = 0; }
                else if (!app) { for (z = q; *z && *z != ' '; z++) ; *z = 0; }
                lstrcpynA(src, q, MAX_PATH);
                k = GetTempPathA(MAX_PATH - 20, dst);
                if (k && k < MAX_PATH - 20) { lstrcatA(dst, "KEXFAIL31.EXE"); if (CopyFileA(src, dst, FALSE)) kex_crashnote("  copy kept as %TEMP%\\KEXFAIL31.EXE", 0, 0, 0, 0); }
            }
        }
    }
    if (aenv) HeapFree(GetProcessHeap(), 0, aenv);
    if (mcmd) HeapFree(GetProcessHeap(), 0, mcmd);
    SetLastError(e);
    return r;
}

/* Build 131: CreateProcessAsUser. Windows 98 runs every program with the same rights and has no tokens (kexnt's are a
 * placeholder), so a program started "as a user" is started like any other - Chromium's sandbox (Firefox 115's content
 * processes) creates every child with CreateProcessAsUserW and its restricted token; Windows 98's export fails (120,
 * SBOX_ERROR_CREATE_PROCESS). */
BOOL KEXAPI kex_CreateProcessAsUserW(HANDLE tok, LPCWSTR app, LPWSTR cmd, LPSECURITY_ATTRIBUTES pa, LPSECURITY_ATTRIBUTES ta,
                                     BOOL inherit, DWORD flags, LPVOID env, LPCWSTR dir, LPSTARTUPINFOW si,
                                     LPPROCESS_INFORMATION pi)
{
    if (kex_tok_on() && tok) kex_tok_spawn_as(tok);   /* M5 S1: the child's primary token (token_ext.c) */
    return kex_CreateProcessW(app, cmd, pa, ta, inherit, flags, env, dir, si, pi);
}
BOOL KEXAPI kex_CreateProcessAsUserA(HANDLE tok, LPCSTR app, LPSTR cmd, LPSECURITY_ATTRIBUTES pa, LPSECURITY_ATTRIBUTES ta,
                                     BOOL inherit, DWORD flags, LPVOID env, LPCSTR dir, LPSTARTUPINFOA si,
                                     LPPROCESS_INFORMATION pi);

BOOL KEXAPI kex_CreateProcessA(LPCSTR app, LPSTR cmd, LPSECURITY_ATTRIBUTES pa, LPSECURITY_ATTRIBUTES ta,
                               BOOL inherit, DWORD flags, LPVOID env, LPCSTR dir, LPSTARTUPINFOA si,
                               LPPROCESS_INFORMATION pi)
{
    static T_CPA cp;
    STARTUPINFOA s; char *aenv = NULL, *mcmd = NULL; BOOL r; DWORD e; char lk_ab[MAX_PATH], lk_db[MAX_PATH]; SPAWNATTR sa; int sa_x, jn = 0;
    if (!cp) cp = (T_CPA)(void *)kex_prev_impl("KERNEL32.DLL", "CreateProcessA");
    if (!cp) { SetLastError(ERROR_PROC_NOT_FOUND); return FALSE; }
    if (!kex_is_win9x()) return cp(app, cmd, pa, ta, inherit, flags, env, dir, si, pi);
    if (!si) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    {   LPCSTR na = no_prefix_a(app), nd = no_prefix_a(dir), nc = !app && cmd ? no_prefix_a(cmd + (*cmd == '"')) : NULL;
        if (na) app = na;
        if (nd) dir = nd;
        if (nc) {                                         /* a copy: the caller's buffer stays as it is */
            char *c = (char *)HeapAlloc(GetProcessHeap(), 0, (lstrlenA(cmd) + 1) * sizeof(char)); int q = *cmd == '"';
            if (!c) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            c[0] = '"'; lstrcpyA(c + q, nc);
            r = kex_CreateProcessA(NULL, c, pa, ta, inherit, flags, env, dir, si, pi); e = GetLastError();
            HeapFree(GetProcessHeap(), 0, c); SetLastError(e); return r;
        } }
    {   char *c = cmdfile_a(app, cmd);                    /* the interpreter in place of the .cmd file */
        if (c) { r = kex_CreateProcessA(NULL, c, pa, ta, inherit, flags, env, dir, si, pi); e = GetLastError(); HeapFree(GetProcessHeap(), 0, c); SetLastError(e); return r; } }
    if (child_blocked()) return FALSE;                    /* M5: child process policy */
    { DWORD je = kex_job_spawn_check(flags, &jn); if (je) { SetLastError(je); return FALSE; } }   /* M5: the caller's job */
    {   BOOL kex_mv_relaunch(LPCSTR, LPCSTR, LPCSTR, DWORD, LPPROCESS_INFORMATION); if (kex_mv_relaunch(app, cmd, dir, flags, pi)) return TRUE; }   /* fpath_ext.c: a program that replaced its own file */
    sa_x = spawn_attrs(si, flags, sizeof(STARTUPINFOA), &sa) | jn;
    memset(&s, 0, sizeof(s));
    memcpy(&s, si, si->cb && si->cb < sizeof(s) ? si->cb : sizeof(s));
    s.cb = sizeof(s);
    if (s.lpDesktop && !s.lpDesktop[0]) s.lpDesktop = NULL;
    if (s.lpDesktop && kex_tok_on()) { WCHAR wd[MAX_PATH]; if (MultiByteToWideChar(CP_ACP, 0, s.lpDesktop, -1, wd, MAX_PATH)) kex_uo_spawn_desktop(wd); s.lpDesktop = NULL; }   /* M5 S5a */
    if ((flags & CREATE_UNICODE_ENVIRONMENT) && env) {
        if (!(aenv = env_to_ansi((const WCHAR *)env))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        env = aenv;
    }
    flags = fix_flags(flags);
    {   char *kex_msiexec_cmd_a(const char *app, const char *cmd);   /* msicompat_ext.c (build 149) */
        if ((mcmd = kex_msiexec_cmd_a(app, cmd)) != NULL) cmd = mcmd; }
    {   /* build 149: program and working folder through junctions / symbolic links (link_ext.c) */
        char *kex_link_proc_a(LPCSTR, LPCSTR, LPCSTR, char *, char *, LPCSTR *, LPCSTR *); char *lc;
        if ((lc = kex_link_proc_a(app, cmd, dir, lk_ab, lk_db, &app, &dir)) != NULL) { if (mcmd) HeapFree(GetProcessHeap(), 0, mcmd); cmd = mcmd = lc; } }
    {   BOOL stdp = kex_std_pipes(inherit, s.dwFlags, s.hStdInput, s.hStdOutput, s.hStdError);   /* build 183 */
        int tk = kex_tok_spawn_begin();                                                         /* M5 S1 (token_ext.c) */
        if (tk < 0) { r = FALSE; e = ERROR_ACCESS_DENIED; if (kex_uo_spawn_pending()) kex_uo_spawn_end(FALSE, 0); }
        else {
            if (kex_uo_spawn_pending()) tk |= 2;          /* M5 S5a: a desktop to record before the child runs */
            if (sa_x) tk |= 4;                            /* M5: jobs / child process policy before the child runs */
            { void kex_msitmp_before(const char *path); char x[MAX_PATH]; exe_of(app, cmd, x, sizeof(x)); kex_msitmp_before(x); }   /* build 216 (gate_ext.c) */
            r = cp(app, cmd, pa, ta, inherit, (stdp || tk) ? flags | CREATE_SUSPENDED : flags, env, dir, &s, pi);
            e = GetLastError();
            if (tk & 1) kex_tok_spawn_end(r, r ? pi->dwProcessId : 0);
            if (tk & 2) kex_uo_spawn_end(r, r ? pi->dwProcessId : 0);
            if (r && jn) { DWORD kex_pid_real(DWORD id); kex_job_spawn_join(pi->hProcess, kex_pid_real(pi->dwProcessId)); }   /* M5: joins the caller's job */
            if (r && (tk & 4) && (e = spawn_apply(&sa, pi)) != 0) r = FALSE;
            if (r && stdp) kex_std_pass(pi->hProcess, pi->dwProcessId, s.hStdInput, s.hStdOutput, s.hStdError);
            if (r && (stdp || tk) && !(flags & CREATE_SUSPENDED)) ResumeThread(pi->hThread);
        } }
    if (r && pi) { DWORD kex_pid_nt(DWORD); char x[MAX_PATH]; exe_of(app, cmd, x, sizeof(x)); kex_fpeb_note_child(pi->dwProcessId, x); pi->dwProcessId = kex_pid_nt(pi->dwProcessId); }   /* build 131 */
    if (aenv) HeapFree(GetProcessHeap(), 0, aenv);
    if (mcmd) HeapFree(GetProcessHeap(), 0, mcmd);
    SetLastError(e);
    return r;
}

/* ---------------------------------------------------------------- handle facts for NtQueryObject & co. (build 14)
 * K32 object type (first byte of the object: WIN98_K32OBJ_*), the access mask Windows 98 keeps in the handle table
 * entry (without HF_INHERIT) and whether the handle is inheritable. FALSE for invalid / pseudo / global handles. */
BOOL kex_handle_facts(HANDLE h, BYTE *type, DWORD *access, BOOL *inherit)
{
    HTE *e = entry(h);
    BYTE *o;
    if (!e) return FALSE;
    o = (BYTE *)e->obj;
    if (IsBadReadPtr(o, 1)) return FALSE;
    if (type) *type = o[0];
    if (access) *access = e->flags & ~HF_INHERIT;
    if (inherit) *inherit = (e->flags & HF_INHERIT) != 0;
    return TRUE;
}

/* build 175 (W2): the Windows 98 kernel object behind a handle (NULL if none) - shm_ext.c checks that a handle value it
 * recorded access for still names the same object (another process may have closed it with DUPLICATE_CLOSE_SOURCE). */
void *kex_handle_obj(HANDLE h)
{
    HTE *e = entry(h);
    return e ? e->obj : NULL;
}

BOOL KEXAPI kex_CreateProcessAsUserA(HANDLE tok, LPCSTR app, LPSTR cmd, LPSECURITY_ATTRIBUTES pa, LPSECURITY_ATTRIBUTES ta,
                                     BOOL inherit, DWORD flags, LPVOID env, LPCSTR dir, LPSTARTUPINFOA si,
                                     LPPROCESS_INFORMATION pi)
{
    if (kex_tok_on() && tok) kex_tok_spawn_as(tok);  /* M5 S1; build 131: see kex_CreateProcessAsUserW */
    return kex_CreateProcessA(app, cmd, pa, ta, inherit, flags, env, dir, si, pi);
}
