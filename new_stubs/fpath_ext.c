/*
 * fpath_ext.c - KernelEx-NG (build 50): which file a handle belongs to.
 *
 * Windows 98 keeps no path per file handle, so NT calls that work on an open handle had nothing to go on:
 * SetFileInformationByHandle(FileDispositionInfo) - "delete when closed", which Chromium sets and clears on its
 * download, cache and temporary files (base::File::DeleteOnClose) - and GetFinalPathNameByHandle. Every Chromium
 * download failed with "Something went wrong" (KEXCRASH: class 4 refused, 40+ times per run).
 * kexnt's CreateFileA/W remember the full path of each disk file they open (hash table, heap strings); the
 * disposition flag is kept here and the file is deleted when kexnt's CloseHandle closes that handle.
 */
#include "kexnt_common.h"

#define FP_N 4096                                  /* open slots; Chromium has a few hundred files open */
typedef struct { HANDLE h; char *path; BOOL del, mapped; } FP;
static FP g_fp[FP_N];
static volatile LONG g_fplk;

static DWORD slot0(HANDLE h) { return ((DWORD)(ULONG_PTR)h >> 2) * 2654435761UL % FP_N; }

void kex_fpath_note(HANDLE h, LPCSTR name)
{
    char full[MAX_PATH], *fp; DWORD n, i, s; char *p;
    if (h == INVALID_HANDLE_VALUE || !h || !name) return;
    n = GetFullPathNameA(name, MAX_PATH, full, &fp);
    if (!n || n >= MAX_PATH) return;
    if (!(p = (char *)HeapAlloc(GetProcessHeap(), 0, n + 1))) return;
    lstrcpyA(p, full);
    kex_spin_acquire(&g_fplk);
    for (i = 0, s = slot0(h); i < FP_N; i++, s = (s + 1) % FP_N)
        if (!g_fp[s].h || g_fp[s].h == h) {          /* a stale entry for a reused handle value is replaced */
            char *old = g_fp[s].h == h ? g_fp[s].path : NULL;
            g_fp[s].h = h; g_fp[s].path = p; g_fp[s].del = g_fp[s].mapped = FALSE; p = old;
            break;
        }
    InterlockedExchange(&g_fplk, 0);
    if (p) HeapFree(GetProcessHeap(), 0, p);         /* the old string, or ours if the table is full */
}

static int find(HANDLE h)
{
    DWORD i, s;
    for (i = 0, s = slot0(h); i < FP_N && g_fp[s].h; i++, s = (s + 1) % FP_N) if (g_fp[s].h == h) return (int)s;
    return -1;
}

/* path of an open handle into buf (ANSI), FALSE if unknown */
BOOL kex_fpath_get(HANDLE h, char *buf, DWORD cb)
{
    int s; BOOL ok = FALSE;
    kex_spin_acquire(&g_fplk);
    if ((s = find(h)) >= 0 && (DWORD)lstrlenA(g_fp[s].path) < cb) { lstrcpyA(buf, g_fp[s].path); ok = TRUE; }
    InterlockedExchange(&g_fplk, 0);
    return ok;
}

BOOL kex_fpath_set_delete(HANDLE h, BOOL del)
{
    int s; BOOL ok = FALSE;
    kex_spin_acquire(&g_fplk);
    if ((s = find(h)) >= 0) { g_fp[s].del = del; ok = TRUE; }
    InterlockedExchange(&g_fplk, 0);
    return ok;
}

/* build 218: shm_ext.c asks at each writable mapping of a file: was this handle mapped before? (marked from now on) */
BOOL kex_fpath_mapped(HANDLE h)
{
    int s; BOOL was = FALSE;
    kex_spin_acquire(&g_fplk);
    if ((s = find(h)) >= 0) { was = g_fp[s].mapped; g_fp[s].mapped = TRUE; }
    InterlockedExchange(&g_fplk, 0);
    return was;
}

/* kex_CloseHandle, after Windows closed h: forget it, delete the file if it was marked (open-addressing removal) */
void kex_fpath_closed(HANDLE h)
{
    int s; char *path = NULL; BOOL del = FALSE; DWORD i, j, k;
    kex_spin_acquire(&g_fplk);
    if ((s = find(h)) >= 0) {
        path = g_fp[s].path; del = g_fp[s].del;
        g_fp[s].h = NULL; g_fp[s].path = NULL; g_fp[s].del = FALSE;
        /* re-insert the cluster after s so lookups do not stop at the hole */
        for (i = 1, j = ((DWORD)s + 1) % FP_N; i < FP_N && g_fp[j].h; i++, j = (j + 1) % FP_N) {
            FP e = g_fp[j]; g_fp[j].h = NULL; g_fp[j].path = NULL; g_fp[j].del = FALSE;
            for (k = slot0(e.h); g_fp[k].h; k = (k + 1) % FP_N) ;
            g_fp[k] = e;
        }
    }
    InterlockedExchange(&g_fplk, 0);
    if (path) {
        if (del) { DWORD a = GetFileAttributesA(path); if (a != 0xFFFFFFFF && (a & FILE_ATTRIBUTE_READONLY)) SetFileAttributesA(path, a & ~FILE_ATTRIBUTE_READONLY); DeleteFileA(path); }
        HeapFree(GetProcessHeap(), 0, path);
    }
}

/* ---- build 51: what Chromium's download does on disk. Pass-through wrappers (KernelEx's implementation or
 * Windows' own) that write to KEXCRASH: every move/rename (first 30, with result), and failed deletes /
 * directory creations. */
void kex_dl_note(const char *api, const char *path, BOOL ok, DWORD err, DWORD x);
FARPROC kex_prev_impl(const char *dll, const char *name);
void kex_filefail(const char *api, const char *path, DWORD err, DWORD a, DWORD b);
void kex_crashlog_text(const char *s);
static void w2a(LPCWSTR w, char *a, int cb) { a[0] = 0; if (w) WideCharToMultiByte(CP_ACP, 0, w, -1, a, cb, NULL, NULL); a[cb - 1] = 0; }
static void note_move(const char *api, LPCWSTR from, LPCWSTR to, BOOL ok, DWORD err, DWORD flags)
{
    static volatile LONG n; char t[2 * MAX_PATH + 120], a[MAX_PATH], b[MAX_PATH]; int l; DWORD v; int i;
    if (InterlockedIncrement(&n) > 30) return;
    w2a(from, a, MAX_PATH); w2a(to, b, MAX_PATH);
    lstrcpyA(t, "--- file move: "); lstrcatA(t, api); lstrcatA(t, ok ? " ok" : " FAILED error ");
    if (!ok) { char d[12]; int k = 11; d[k] = 0; v = err; do { d[--k] = (char)('0' + v % 10); v /= 10; } while (v); lstrcatA(t, d + k); }
    lstrcatA(t, " flags "); l = lstrlenA(t); for (i = 3; i >= 0; i--) t[l++] = "0123456789abcdef"[(flags >> (i * 4)) & 15]; t[l] = 0;
    lstrcatA(t, "  "); lstrcatA(t, a); lstrcatA(t, " -> "); lstrcatA(t, b);
    kex_crashlog_text(t);
}
/* M5 S1: token checks (token_ext.c) */
BOOL kex_tok_check_path_w(LPCWSTR path, DWORD desired);
/* 2026-12-19: with any junction/link registered (link_ext.c), MoveFile(Ex)W went to kex_MoveFileExA and returned from
 * there, without build 147's FILE_SHARE_DELETE handling (sharedel_ext.c): a move of a file this process still holds
 * open was refused (5/32), or - with MOVEFILE_COPY_ALLOWED, which plain MoveFileW implies - the file was copied and the
 * still-open source stayed behind (probes/sdmove.c on a VM with a link). Same handling as the path without links. */
static void sd_after_link_move(const char *fa, const char *ta, DWORD flags, BOOL *r, DWORD *le)
{
    BOOL kex_sd_move(const char *from, const char *to, DWORD flags); BOOL kex_sd_delete(const char *path);
    if (!*r && (*le == ERROR_ACCESS_DENIED || *le == ERROR_SHARING_VIOLATION)) {
        if (kex_sd_move(fa, ta, flags)) { *r = TRUE; *le = 0; }
    } else if (*r && lstrcmpiA(fa, ta) && GetFileAttributesA(fa) != INVALID_FILE_ATTRIBUTES) {
        kex_sd_delete(fa);   /* copied, source still open with FILE_SHARE_DELETE: its name goes at the last close */
        SetLastError(*le);
    }
}
/* build 216: a "move" that KernelEx did as copy + delete, where the delete failed. KernelEx 4.5's MoveFileExA
 * (apilibs/kexbases/Kernel32/file.c) copies when the rename fails and ignores a failed DeleteFile of the source, so the
 * call returns TRUE with the source still there. Windows NT renames a running program's own .exe; Windows 98 refuses
 * any access to it. Google Chrome's uninstaller moves its running setup.exe to a temporary file and schedules that for
 * deletion at the next restart: the temporary copy went away, but setup.exe and its Installer folder stayed for good
 * (measured: "MoveFileExW ok flags 0003 ...setup.exe -> ...tmp", then DeleteFileW error 5 on setup.exe, WININIT.INI
 * held only the .tmp). The source is now deleted at the next restart through WININIT.INI, as NT's result after the
 * reboot. Only when the source still exists, the target was written and deleting the source is refused (5 / 32).
 *
 * That alone was dangerous: Chrome's update swaps its running program (setup.exe --rename-chrome-exe: chrome.exe ->
 * old_chrome.exe, new_chrome.exe -> chrome.exe). It saw chrome.exe still there, gave up and rolled back - and the restart
 * would have deleted the chrome.exe it went on using (measured 2026-12-23: NUL=...\CHROME.EXE in WININIT.INI). So for the
 * process that moved it, the old name P counts as gone, as on NT:
 *   DeleteFile(P) succeeds, GetFileAttributes(P) says "not found";
 *   moving Q to P: Q stays where it is and WININIT.INI replaces P by it at the restart (P=Q); Q's name counts as gone.
 *     Q must keep its name: Chrome's clean-up (--delete-old-versions) keeps the version folders of the chrome.exe and
 *     new_chrome.exe it finds on disk, and until the restart both are needed;
 *   moving things back (P -> Q, then the copy -> P: a rollback) takes the entries out again.
 * While a replacement of P is waiting, another process' move of the in-use P fails with "access denied" - else Chrome,
 * which still finds new_chrome.exe at every start, would swap and start itself again without end.
 * A file that another program puts under P before the restart must survive it: entries made here are also listed in the
 * section [kexng] of WININIT.INI (Windows drops the whole file after the restart) and are taken out by such a move / copy.
 * Entries a program asked for itself are never touched. KexNG\NoMoveRebootDelete=1: none of this. */
typedef struct MVA { struct MVA *next; int alias; char repl[MAX_PATH], copy[MAX_PATH], path[MAX_PATH]; } MVA;
static MVA *g_mva;                                 /* alias: this is a Q, waiting to replace some P */
static volatile LONG g_mvlk;
#define MVINI "WININIT.INI"
#define MVSEC 32767
static MVA *mv_find(const char *f) { MVA *e; for (e = g_mva; e; e = e->next) if (!lstrcmpiA(e->path, f)) break; return e; }
static BOOL mv_full(const char *in, char *out)
{
    char *x; DWORD n;
    if (in && in[0] == '\\' && in[1] == '\\' && in[2] == '?' && in[3] == '\\' && in[4] && in[5] == ':') in += 4;   /* \\?\C:\... (Steam) */
    n = in ? GetFullPathNameA(in, MAX_PATH, out, &x) : 0;
    return n && n < MAX_PATH;
}
static BOOL mv_add(const char *f, const char *copy, int alias)
{
    MVA *e = mv_find(f);
    if (!e) {
        if (!(e = (MVA *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*e)))) return FALSE;
        lstrcpyA(e->path, f); e->next = g_mva; g_mva = e;
    }
    e->alias = alias; e->repl[0] = 0; lstrcpyA(e->copy, copy ? copy : "");
    return TRUE;
}
static void mv_drop(const char *f)
{
    MVA **p, *e;
    for (p = &g_mva; (e = *p) != NULL; p = &e->next) if (!lstrcmpiA(e->path, f)) { *p = e->next; HeapFree(GetProcessHeap(), 0, e); return; }
}
static BOOL mv_off(void)
{
    static LONG off = -1;
    if (off < 0) {
        HKEY hk; DWORD v = 0, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "NoMoveRebootDelete", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 0;
            RegCloseKey(hk);
        }
        off = v != 0;
    }
    return off;
}
static BOOL mv_ini_there(void)
{
    char w[MAX_PATH]; UINT n = GetWindowsDirectoryA(w, MAX_PATH - 14);
    if (!n) return FALSE;
    lstrcatA(w, "\\" MVINI);
    return GetFileAttributesA(w) != INVALID_FILE_ATTRIBUTES;
}
/* [rename] lines "key=val" (NULL: any): how many there are; del: take them out */
static int mv_ini(const char *key, const char *val, BOOL del)
{
    char *b, *r, *w; int n = 0;
    if (!mv_ini_there() || !(b = (char *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, MVSEC + 2))) return 0;
    GetPrivateProfileSectionA("rename", b, MVSEC, MVINI);
    for (r = w = b; *r; ) {
        int l = lstrlenA(r) + 1, hit = 0; char *q = r; while (*q && *q != '=') q++; if (!*q) q = NULL;
        if (q) { *q = 0; hit = (!key || !lstrcmpiA(r, key)) && (!val || !lstrcmpiA(q + 1, val)); *q = '='; }
        if (hit) n++;
        if (!hit || !del) { if (w != r) memmove(w, r, l); w += l; }
        r += l;
    }
    if (del && n) { w[0] = 0; w[1] = 0; WritePrivateProfileSectionA("rename", b, MVINI); }
    HeapFree(GetProcessHeap(), 0, b);
    return n;
}
static void mv_text(const char *what, const char *f)
{
    static LONG k; char t[2 * MAX_PATH];
    if (InterlockedIncrement(&k) > 40) return;
    lstrcpyA(t, "--- file move: "); lstrcatA(t, what); lstrcatA(t, f); kex_crashlog_text(t);
}
static BOOL mv_schedule(const char *src, const char *dst)      /* dst NULL: delete src */
{
    typedef BOOL (WINAPI *T)(LPCSTR, LPCSTR, DWORD); static T pa;
    if (!pa) pa = (T)(void *)kex_prev_impl("KERNEL32.DLL", "MoveFileExA");
    return pa && pa(src, dst, MOVEFILE_DELAY_UNTIL_REBOOT | (dst ? MOVEFILE_REPLACE_EXISTING : 0));
}
/* KEXSWAP.EXE (tests/kexswap.c) makes the replacements when this process has ended: for the program's own files the restart is too late */
static BOOL mv_helper(const char *dir, const char *cmd, LPPROCESS_INFORMATION out)
{
    typedef BOOL (WINAPI *T)(LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION);
    static T cp; char w[MAX_PATH], *c; STARTUPINFOA si; PROCESS_INFORMATION pi; BOOL r = FALSE; DWORD e = GetLastError(); UINT n = GetWindowsDirectoryA(w, MAX_PATH - 24);
    if (!n || (dir && lstrlenA(dir) >= MAX_PATH)) return FALSE;
    lstrcatA(w, w[n - 1] == '\\' ? "KERNELEX\\KEXSWAP.EXE" : "\\KERNELEX\\KEXSWAP.EXE");
    if (GetFileAttributesA(w) == INVALID_FILE_ATTRIBUTES) { SetLastError(e); return FALSE; }
    if (!cp) cp = (T)(void *)kex_prev_impl("KERNEL32.DLL", "CreateProcessA");
    if (!cp || !(c = (char *)HeapAlloc(GetProcessHeap(), 0, 2 * MAX_PATH + 64 + (cmd ? lstrlenA(cmd) : 0)))) return FALSE;
    {   DWORD id = GetCurrentProcessId(); char h[10]; int k;
        for (k = 0; k < 8; k++) h[k] = "0123456789abcdef"[(id >> (28 - 4 * k)) & 15];
        h[8] = ' '; h[9] = 0; c[0] = '"'; lstrcpyA(c + 1, w); lstrcatA(c, "\" "); lstrcatA(c, h); }
    lstrcatA(c, "\""); if (dir) lstrcatA(c, dir); lstrcatA(c, "\""); if (cmd) { lstrcatA(c, " "); lstrcatA(c, cmd); }
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    if (cp(NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { r = TRUE; if (out) *out = pi; else { CloseHandle(pi.hThread); CloseHandle(pi.hProcess); } }
    HeapFree(GetProcessHeap(), 0, c); SetLastError(e);
    return r;
}
static BOOL mv_own_module(const char *f)                      /* the program itself or a DLL it has loaded */
{
    const char *n = f + lstrlenA(f); char m[MAX_PATH]; HMODULE h;
    if (GetModuleFileNameA(NULL, m, MAX_PATH) && !lstrcmpiA(m, f)) return TRUE;
    while (n > f && n[-1] != '\\') n--;
    return (h = GetModuleHandleA(n)) != NULL && GetModuleFileNameA(h, m, MAX_PATH) && !lstrcmpiA(m, f);
}
/* CreateProcess: a file of ours that waits for its replacement is to be started. TRUE: KEXSWAP does it once we have ended. */
BOOL kex_mv_relaunch(LPCSTR app, LPCSTR cmd, LPCSTR dir, DWORD flags, LPPROCESS_INFORMATION pi)
{
    char x[MAX_PATH], f[MAX_PATH], d[MAX_PATH]; const char *s; char *q = NULL; int n = 0; MVA *e; BOOL w, r;
    if (!g_mva || !pi || (flags & CREATE_SUSPENDED)) return FALSE;
    if (app) lstrcpynA(x, app, MAX_PATH);
    else {
        if (!(s = cmd)) return FALSE;
        if (*s == '"') { for (s++; *s && *s != '"' && n < MAX_PATH - 1; s++) x[n++] = *s; }
        else for (; *s && n < MAX_PATH - 1; s++) { if (*s == ' ' && n > 4 && !lstrcmpiA((x[n] = 0, x + n - 4), ".exe")) break; x[n++] = *s; }
        x[n] = 0;
    }
    if (!mv_full(x, f)) return FALSE;
    kex_spin_acquire(&g_mvlk); e = mv_find(f); w = e && !e->alias && e->repl[0]; InterlockedExchange(&g_mvlk, 0);
    if (!w || !mv_own_module(f)) return FALSE;
    if (!cmd) { if (!(q = (char *)HeapAlloc(GetProcessHeap(), 0, MAX_PATH + 4))) return FALSE; q[0] = '"'; lstrcpyA(q + 1, f); lstrcatA(q, "\""); }
    if (!dir && GetCurrentDirectoryA(MAX_PATH, d)) dir = d;
    r = mv_helper(dir, cmd ? cmd : q, pi);
    if (q) HeapFree(GetProcessHeap(), 0, q);
    if (r) mv_text("starting it again once this process has ended and its new file is in place: ", f);
    return r;
}
BOOL kex_mv_relaunch_w(LPCWSTR app, LPCWSTR cmd, LPCWSTR dir, DWORD flags, LPPROCESS_INFORMATION pi)
{
    char a[MAX_PATH], d[MAX_PATH], *c = NULL; int n; BOOL r;
    if (!g_mva) return FALSE;
    if (app) w2a(app, a, MAX_PATH);
    if (dir) w2a(dir, d, MAX_PATH);
    if (cmd) { n = WideCharToMultiByte(CP_ACP, 0, cmd, -1, NULL, 0, NULL, NULL); if (!n || !(c = (char *)HeapAlloc(GetProcessHeap(), 0, n))) return FALSE; WideCharToMultiByte(CP_ACP, 0, cmd, -1, c, n, NULL, NULL); }
    r = kex_mv_relaunch(app ? a : NULL, c, dir ? d : NULL, flags, pi);
    if (c) HeapFree(GetProcessHeap(), 0, c);
    return r;
}
static BOOL mv_in_use(const char *f)
{
    HANDLE h = CreateFileA(f, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); DWORD e;
    if (h != INVALID_HANDLE_VALUE) { CloseHandle(h); return FALSE; }
    e = GetLastError();
    return (e == ERROR_ACCESS_DENIED || e == ERROR_SHARING_VIOLATION) && !(GetFileAttributesA(f) & FILE_ATTRIBUTE_READONLY);
}
/* does this process see the name as gone? (GetFileAttributes, DeleteFile) */
BOOL kex_mv_gone(const char *path)
{
    char f[MAX_PATH]; MVA *e; BOOL r;
    if (!g_mva || !mv_full(path, f)) return FALSE;
    kex_spin_acquire(&g_mvlk);
    e = mv_find(f); r = e && (e->alias || !e->repl[0]);
    InterlockedExchange(&g_mvlk, 0);
    return r;
}
BOOL kex_mv_gone_w(LPCWSTR w) { char a[MAX_PATH]; if (!g_mva || !w) return FALSE; w2a(w, a, MAX_PATH); return kex_mv_gone(a); }
/* before a move: TRUE = answered here (*r, last error set) */
static BOOL mv_before(const char *from, const char *to, DWORD flags, BOOL *r)
{
    char f[MAX_PATH], t[MAX_PATH], sf[MAX_PATH], st[MAX_PATH]; MVA *a, *b; BOOL done = FALSE, own = FALSE; DWORD err = 0; const char *say = NULL; static LONG helper;
    if ((flags & MOVEFILE_DELAY_UNTIL_REBOOT) || mv_off() || !mv_full(from, f) || !mv_full(to, t)) return FALSE;
    if (g_mva) {
        kex_spin_acquire(&g_mvlk);
        a = mv_find(f); b = mv_find(t);
        if (a && !a->alias && a->repl[0] && !lstrcmpiA(a->repl, t)) {                  /* P -> Q: undo the replacement */
            if (GetShortPathNameA(f, sf, MAX_PATH) && GetShortPathNameA(t, st, MAX_PATH)) mv_ini(sf, st, TRUE);
            a->repl[0] = 0; mv_drop(t); done = TRUE; say = "moved back, not replaced at the restart any more: ";
        } else if (a && (a->alias || !a->repl[0])) { done = TRUE; err = ERROR_FILE_NOT_FOUND; }
        else if (a) { done = TRUE; err = ERROR_ACCESS_DENIED; }
        else if (b && !b->alias && !b->repl[0]) {
            done = TRUE;
            if (!GetShortPathNameA(t, st, MAX_PATH) || !GetShortPathNameA(f, sf, MAX_PATH)) err = ERROR_FILE_NOT_FOUND;
            else if (!lstrcmpiA(b->copy, f)) {                                         /* the copy -> P: undo the move */
                mv_ini("NUL", st, TRUE); WritePrivateProfileStringA("kexng", st, NULL, MVINI);
                DeleteFileA(f); mv_drop(t); say = "moved back, not deleted at the restart any more: ";
            } else if (GetFileAttributesA(f) & FILE_ATTRIBUTE_DIRECTORY) err = ERROR_ACCESS_DENIED;
            else if (!mv_schedule(f, t)) { err = GetLastError(); if (!err) err = ERROR_ACCESS_DENIED; }
            else if (!mv_add(f, NULL, 1)) { mv_ini(st, sf, TRUE); err = ERROR_NOT_ENOUGH_MEMORY; }
            else { lstrcpyA(b->repl, f); say = "the name is still in use; replaced at the next restart: "; own = mv_own_module(t); }
        } else if (b) { done = TRUE; err = (flags & MOVEFILE_REPLACE_EXISTING) || b->alias ? ERROR_ACCESS_DENIED : ERROR_ALREADY_EXISTS; }
        InterlockedExchange(&g_mvlk, 0);
        if (own && !InterlockedExchange(&helper, 1)) mv_helper(NULL, NULL, NULL);
        if (done) { if (say) mv_text(say, t); *r = !err; SetLastError(err); return TRUE; }
    }
    if (mv_ini_there() && GetShortPathNameA(f, sf, MAX_PATH) && mv_ini(sf, NULL, FALSE) && mv_in_use(f)) {
        mv_text("in use, and its replacement already waits for the restart - refused: ", f);
        *r = FALSE; SetLastError(ERROR_ACCESS_DENIED); return TRUE;
    }
    return FALSE;
}
/* a file was put under this name for good: an entry of ours for the file that was there before must not take it away */
void kex_mv_target_written(const char *path)
{
    char t[MAX_PATH], st[MAX_PATH], v[8]; DWORD e = GetLastError();
    if (g_mva && mv_full(path, t)) {                  /* and this process sees the name again */
        MVA *m; kex_spin_acquire(&g_mvlk);
        if ((m = mv_find(t)) != NULL && !m->alias) mv_drop(t);
        InterlockedExchange(&g_mvlk, 0);
    }
    if (mv_ini_there() && mv_full(path, t) && GetShortPathNameA(t, st, MAX_PATH) &&
        GetPrivateProfileStringA("kexng", st, "", v, sizeof(v), MVINI) && v[0]) {
        mv_ini("NUL", st, TRUE); mv_ini(st, NULL, TRUE); WritePrivateProfileStringA("kexng", st, NULL, MVINI);
        mv_text("a new file has this name now; not deleted / replaced at the restart: ", t);
    }
    SetLastError(e);
}
static void move_left_source(const char *from, const char *to, DWORD flags, BOOL r)
{
    char fa[MAX_PATH], ta[MAX_PATH], sf[MAX_PATH]; DWORD e = GetLastError(), d; BOOL ok;
    if (!r || (flags & MOVEFILE_DELAY_UNTIL_REBOOT) || mv_off() || !mv_full(from, fa) || !mv_full(to, ta) || !lstrcmpiA(fa, ta)) { SetLastError(e); return; }
    if ((d = GetFileAttributesA(fa)) == INVALID_FILE_ATTRIBUTES || (d & FILE_ATTRIBUTE_DIRECTORY) ||
        GetFileAttributesA(ta) == INVALID_FILE_ATTRIBUTES) { SetLastError(e); return; }
    if (DeleteFileA(fa) || (GetLastError() != ERROR_ACCESS_DENIED && GetLastError() != ERROR_SHARING_VIOLATION)) { SetLastError(e); return; }
    ok = GetShortPathNameA(fa, sf, MAX_PATH) && (mv_ini("NUL", sf, FALSE) || mv_schedule(fa, NULL));
    if (ok) {
        WritePrivateProfileStringA("kexng", sf, "1", MVINI);
        kex_spin_acquire(&g_mvlk); mv_add(fa, ta, 0); InterlockedExchange(&g_mvlk, 0);
    }
    mv_text(ok ? "source in use (copied); deleted at the next restart: " : "source in use (copied); scheduling its deletion FAILED: ", fa);
    SetLastError(e);
}
BOOL KEXAPI kex_MoveFileExW_0(LPCWSTR from, LPCWSTR to, DWORD flags)
{
    typedef BOOL (WINAPI *T)(LPCWSTR, LPCWSTR, DWORD); static T p; BOOL r; DWORD le;
    if (!p) p = (T)(void *)kex_prev_impl("KERNEL32.DLL", "MoveFileExW");
    if (!p) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (!kex_tok_check_path_w(from, DELETE) || (to && !kex_tok_check_path_w(to, FILE_GENERIC_WRITE))) return FALSE;   /* M5 S1 */
    if (from && to) { char fa[MAX_PATH], ta[MAX_PATH]; w2a(from, fa, MAX_PATH); w2a(to, ta, MAX_PATH);   /* build 216 */
        if (mv_before(fa, ta, flags, &r)) { le = GetLastError(); note_move("MoveFileExW", from, to, r, le, flags); SetLastError(le); return r; } }
    {   /* build 149: junctions / symbolic links (link_ext.c) */
        int kex_link_any(void); BOOL KEXAPI kex_MoveFileExA(LPCSTR, LPCSTR, DWORD); char fa[MAX_PATH], ta[MAX_PATH];
        if (kex_link_any() && from) {
            w2a(from, fa, MAX_PATH); if (to) w2a(to, ta, MAX_PATH);
            r = kex_MoveFileExA(fa, to ? ta : NULL, flags); le = GetLastError();
            if (to) sd_after_link_move(fa, ta, flags, &r, &le);
            if (to) move_left_source(fa, ta, flags, r);
            if (r && to && !(flags & MOVEFILE_DELAY_UNTIL_REBOOT)) kex_mv_target_written(ta);
            note_move("MoveFileExW", from, to, r, le, flags);
            SetLastError(le); return r; } }
    r = p(from, to, flags); le = GetLastError();
    if (!r && (le == ERROR_ACCESS_DENIED || le == ERROR_SHARING_VIOLATION)) {   /* build 147: FILE_SHARE_DELETE (sharedel_ext.c) */
        BOOL kex_sd_move(const char *from, const char *to, DWORD flags); char fa[MAX_PATH], ta[MAX_PATH]; w2a(from, fa, MAX_PATH); w2a(to, ta, MAX_PATH);
        if (kex_sd_move(fa, ta, flags)) { r = TRUE; le = 0; } }
    /* also without MOVEFILE_COPY_ALLOWED: KernelEx copies then too and leaves the source (Steam's update of its own steam.exe) */
    if (r && from && to) { char fa[MAX_PATH], ta[MAX_PATH]; w2a(from, fa, MAX_PATH); w2a(to, ta, MAX_PATH); move_left_source(fa, ta, flags, r); }
    if (r && to && !(flags & MOVEFILE_DELAY_UNTIL_REBOOT)) { char ta[MAX_PATH]; w2a(to, ta, MAX_PATH); kex_mv_target_written(ta); }
    note_move("MoveFileExW", from, to, r, le, flags);
    { char a[MAX_PATH]; w2a(to, a, MAX_PATH); kex_dl_note("MoveFileExW (to)", a, r, le, flags); }
    SetLastError(le); return r;
}
BOOL KEXAPI kex_MoveFileW_0(LPCWSTR from, LPCWSTR to)
{
    typedef BOOL (WINAPI *T)(LPCWSTR, LPCWSTR); static T p; BOOL r; DWORD le;
    if (!p) p = (T)(void *)kex_prev_impl("KERNEL32.DLL", "MoveFileW");
    if (!p) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (from && to) { char fa[MAX_PATH], ta[MAX_PATH]; w2a(from, fa, MAX_PATH); w2a(to, ta, MAX_PATH);   /* build 216 */
        if (mv_before(fa, ta, 0, &r)) { le = GetLastError(); note_move("MoveFileW", from, to, r, le, 0); SetLastError(le); return r; } }
    {   int kex_link_any(void); BOOL KEXAPI kex_MoveFileExA(LPCSTR, LPCSTR, DWORD); char fa[MAX_PATH], ta[MAX_PATH];   /* build 149 */
        if (kex_link_any() && from && to) {
            w2a(from, fa, MAX_PATH); w2a(to, ta, MAX_PATH);
            r = kex_MoveFileExA(fa, ta, MOVEFILE_COPY_ALLOWED); le = GetLastError();
            sd_after_link_move(fa, ta, 0, &r, &le);
            note_move("MoveFileW", from, to, r, le, MOVEFILE_COPY_ALLOWED);
            SetLastError(le); return r; } }
    r = p(from, to); le = GetLastError();
    if (!r && (le == ERROR_ACCESS_DENIED || le == ERROR_SHARING_VIOLATION)) {   /* build 147: FILE_SHARE_DELETE (sharedel_ext.c) */
        BOOL kex_sd_move(const char *from, const char *to, DWORD flags); char fa[MAX_PATH], ta[MAX_PATH]; w2a(from, fa, MAX_PATH); w2a(to, ta, MAX_PATH);
        if (kex_sd_move(fa, ta, 0)) { r = TRUE; le = 0; } }
    if (r && to) { char ta[MAX_PATH]; w2a(to, ta, MAX_PATH); kex_mv_target_written(ta); }
    note_move("MoveFileW", from, to, r, le, 0);
    SetLastError(le); return r;
}
BOOL KEXAPI kex_DeleteFileW_0(LPCWSTR name)
{
    LPCWSTR kex_sep_w(LPCWSTR in, LPWSTR buf, int cap); WCHAR sp[MAX_PATH * 2];   /* link_ext.c: doubled separators */
    typedef BOOL (WINAPI *T)(LPCWSTR); static T p; BOOL r; DWORD le;
    name = kex_sep_w(name, sp, MAX_PATH * 2);
    if (!p) p = (T)(void *)kex_prev_impl("KERNEL32.DLL", "DeleteFileW");
    if (!p) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (!kex_tok_check_path_w(name, DELETE)) return FALSE;   /* M5 S1 */
    if (kex_mv_gone_w(name)) { SetLastError(0); return TRUE; }   /* build 216: moved away by this process, still in use */
    {   /* build 149: junctions / symbolic links (link_ext.c) */
        int kex_link_any(void); int kex_link_delete(LPCSTR name, char *t, LPCSTR *use); char na[MAX_PATH], t[MAX_PATH]; LPCSTR use; int lr;
        if (kex_link_any() && name) {
            w2a(name, na, MAX_PATH);
            if ((lr = kex_link_delete(na, t, &use)) >= 0) return (BOOL)lr;
            if (use != na) return DeleteFileA(use);
        } }
    r = p(name); le = GetLastError();
    if (!r && (le == ERROR_ACCESS_DENIED || le == ERROR_SHARING_VIOLATION)) {   /* build 147: FILE_SHARE_DELETE (sharedel_ext.c) */
        BOOL kex_sd_delete(const char *path); char na[MAX_PATH]; w2a(name, na, MAX_PATH);
        if (kex_sd_delete(na)) { SetLastError(0); return TRUE; } }
    if (!r && le != ERROR_FILE_NOT_FOUND && le != ERROR_PATH_NOT_FOUND) { char a[MAX_PATH]; w2a(name, a, MAX_PATH); kex_filefail("DeleteFileW", a, le, 0, 0); }
    SetLastError(le); return r;
}
BOOL KEXAPI kex_CreateDirectoryW(LPCWSTR name, LPSECURITY_ATTRIBUTES sa)
{
    LPCWSTR kex_sep_w(LPCWSTR in, LPWSTR buf, int cap); WCHAR sp[MAX_PATH * 2];   /* link_ext.c: doubled separators */
    typedef BOOL (WINAPI *T)(LPCWSTR, LPSECURITY_ATTRIBUTES); static T p; BOOL r; DWORD le;
    name = kex_sep_w(name, sp, MAX_PATH * 2);
    if (!p) p = (T)(void *)kex_prev_impl("KERNEL32.DLL", "CreateDirectoryW");
    if (!p) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (!kex_tok_check_path_w(name, FILE_GENERIC_WRITE)) return FALSE;   /* M5 S1 */
    {   BOOL kex_link_create_dir_w(LPCWSTR name, LPSECURITY_ATTRIBUTES sa, BOOL *done); BOOL done;   /* build 149: link_ext.c */
        r = kex_link_create_dir_w(name, sa, &done); if (done) return r; }
    r = p(name, sa); le = GetLastError();
    {   char a[MAX_PATH]; w2a(name, a, MAX_PATH);
        if (!r && le != ERROR_ALREADY_EXISTS) kex_filefail("CreateDirectoryW", a, le, 0, 0);
        { void kex_dl_note(const char *api, const char *path, BOOL ok, DWORD err, DWORD x); kex_dl_note("CreateDirectoryW", a, r, le, 0); } }
    SetLastError(le); return r;
}

/* build 54: everything that touches a download (path contains "download", ".crdownload" or "unconfirmed"),
 * successes too, first 60 - Chromium's downloads fail without any failing call logged so far. */
void kex_dl_note(const char *api, const char *path, BOOL ok, DWORD err, DWORD x)
{
    static volatile LONG n; char t[MAX_PATH + 120], low[MAX_PATH]; int i; DWORD v; char d[12]; int k;
    if (!path) return;
    for (i = 0; path[i] && i < MAX_PATH - 1; i++) low[i] = (path[i] >= 'A' && path[i] <= 'Z') ? (char)(path[i] + 32) : path[i];
    low[i] = 0;
    { const char *pat[3] = { "download", ".crdownload", "unconfirmed" }; int m, hit = 0;
      for (m = 0; m < 3 && !hit; m++) { const char *q = low; int L = lstrlenA(pat[m]);
        for (; *q && !hit; q++) { int j; for (j = 0; j < L && q[j] == pat[m][j]; j++) ; if (j == L) hit = 1; } }
      if (!hit) return; }
    if (InterlockedIncrement(&n) > 60) return;
    lstrcpyA(t, "--- download file: "); lstrcatA(t, api); lstrcatA(t, ok ? " ok" : " FAILED error ");
    if (!ok) { k = 11; d[k] = 0; v = err; do { d[--k] = (char)('0' + v % 10); v /= 10; } while (v); lstrcatA(t, d + k); }
    lstrcatA(t, " ("); k = 11; d[k] = 0; v = x; do { d[--k] = (char)('0' + v % 10); v /= 10; } while (v); lstrcatA(t, d + k); lstrcatA(t, ") ");
    lstrcatA(t, path);
    kex_crashlog_text(t);
}
