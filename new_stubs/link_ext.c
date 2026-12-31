/*
 * link_ext.c - KernelEx-NG build 149: NTFS junctions and symbolic links for programs on FAT32 (translation layer).
 *
 * FAT32 cannot store reparse points. Java 8u513's setup creates the junction "Program Files\Java\latest\jre-1.8"
 * (CreateFileW(dir, BACKUP_SEMANTICS | OPEN_REPARSE_POINT) + DeviceIoControl(FSCTL_SET_REPARSE_POINT)); it failed
 * (error 87), MSIMaintainJunction returned an error and the whole install rolled back. Java 8u2xx also creates the
 * symbolic link "Common Files\Oracle\Java\java8path" (CreateSymbolicLink failed with ERROR_NOT_SUPPORTED).
 *
 * Nothing in Windows 98 is changed. A link is
 *   - an ordinary empty folder (junction, directory symlink) or empty file (file symlink) at the link's path, so
 *     the name exists on disk for every program, and
 *   - a record: link path -> target path, kept in HKLM\Software\KernelEx\KexNG\Links (survives a restart) and in a
 *     small shared table ("KexNG.Links.1", one per system) that every kexnt process reads.
 * kexnt's file functions (the ones a program built for NT reaches through the gate) translate a path that goes
 * THROUGH a link ("...\latest\jre-1.8\bin\java.exe") to the target before Windows 98 sees it. The link itself
 * answers as on NT: GetFileAttributes adds FILE_ATTRIBUTE_REPARSE_POINT, FindFirstFile marks the entry (attribute +
 * dwReserved0 = reparse tag), RemoveDirectory / DeleteFile remove the link and never the target's contents,
 * MoveFile moves the link, FSCTL_GET/SET/DELETE_REPARSE_POINT read/write/remove the record, CreateFile with
 * FILE_FLAG_OPEN_REPARSE_POINT opens the link itself, without it the target.
 * Programs built for Windows 9x, Explorer and MS-DOS never pass through here: they see the empty folder.
 * Speed: with no link on the system every hook costs one compare (shared count == 0); with links, the paths are
 * compared only as strings (GetFullPathName + prefix compare), no disk access.
 */
#include "kexnt_common.h"

#define LK_MAX 64
#define LK_JUNCTION 1          /* IO_REPARSE_TAG_MOUNT_POINT */
#define LK_DIRLINK  2          /* IO_REPARSE_TAG_SYMLINK, directory */
#define LK_FILELINK 3          /* IO_REPARSE_TAG_SYMLINK, file */
#define TAG_MOUNT   0xA0000003UL
#define TAG_SYMLINK 0xA000000CUL
#ifndef FILE_ATTRIBUTE_REPARSE_POINT
#define FILE_ATTRIBUTE_REPARSE_POINT 0x400
#endif
#ifndef FILE_FLAG_OPEN_REPARSE_POINT
#define FILE_FLAG_OPEN_REPARSE_POINT 0x00200000
#endif
#define FSCTL_SET_REPARSE 0x000900A4UL
#define FSCTL_GET_REPARSE 0x000900A8UL
#define FSCTL_DEL_REPARSE 0x000900ACUL
#define ERR_NOT_REPARSE   4390      /* ERROR_NOT_A_REPARSE_POINT */
#define ERR_BAD_REPARSE   4392      /* ERROR_INVALID_REPARSE_DATA */
#define ERR_TAG_MISMATCH  4394      /* ERROR_REPARSE_TAG_MISMATCH */

typedef struct {
    DWORD kind;                /* 0 free, LK_* */
    DWORD rel;                 /* symlink: target given relative to the link's folder */
    char link[MAX_PATH];       /* full path, as the program named it (case kept) */
    char target[MAX_PATH];     /* full path of the target */
    char given[MAX_PATH];      /* the target as the program gave it (substitute name without \??\) */
} LKE;
typedef struct {
    volatile LONG lock;
    volatile LONG state;       /* 0 new, 1 loading from the registry, 2 ready */
    volatile LONG count;       /* used entries; 0 = nothing to translate (the fast path) */
    LONG pad;
    LKE e[LK_MAX];
} LKTAB;

static LKTAB *g_lt;
static volatile LONG g_lt_tried;
static const char g_regkey[] = "Software\\KernelEx\\KexNG\\Links";

/* shared by all processes: its owner must not be suspended or ended (a spin lock is never given up) */
static void lk_lock(void) { kex_mc_enter(); kex_spin_acquire(&g_lt->lock); }
static void lk_unlock(void) { InterlockedExchange((LONG *)&g_lt->lock, 0); kex_mc_leave(); }
/* NtSuspendProcess (ntproc_ext.c) holds it while it suspends; 1 = taken, 2 = there is no table (nothing to give back), 0 = busy */
int kex_link_trylock(void) { if (!g_lt) return 2; kex_mc_enter(); if (InterlockedCompareExchange((LONG *)&g_lt->lock, 1, 0) == 0) return 1; kex_mc_leave(); return 0; }
void kex_link_unlock(void) { lk_unlock(); }

static char *chr(char *s, char c) { for (; *s; s++) if (*s == c) return s; return NULL; }
static const char *cchr(const char *s, char c) { for (; *s; s++) if (*s == c) return s; return NULL; }
static char *putu(char *d, DWORD v) { char t[12]; int i = 11; t[i] = 0; do { t[--i] = (char)('0' + v % 10); v /= 10; } while (v); lstrcpyA(d, t + i); return d + lstrlenA(d); }
static char up(char c) { return (c >= 'a' && c <= 'z') ? (char)(c - 32) : c; }
static int same(const char *a, const char *b) { while (*a && up(*a) == up(*b)) { a++; b++; } return !*a && !*b; }
/* length of p when s starts with p followed by '\' or the end; else -1 */
static int prefix(const char *s, const char *p)
{
    int n = 0;
    while (p[n] && up(s[n]) == up(p[n])) n++;
    if (p[n]) return -1;
    return (s[n] == '\\' || !s[n]) ? n : -1;
}

/* record format: "<kind>|<rel>|<target>|<given>" */
static void reg_load(LKTAB *lt)
{
    HKEY k; DWORD i, nn, nd, t; char name[MAX_PATH], data[3 * MAX_PATH];
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, g_regkey, 0, KEY_READ, &k) != ERROR_SUCCESS) return;
    for (i = 0; lt->count < LK_MAX; i++) {
        char *p, *q, *r; LKE *e;
        nn = sizeof(name); nd = sizeof(data) - 1;
        if (RegEnumValueA(k, i, name, &nn, NULL, &t, (BYTE *)data, &nd) != ERROR_SUCCESS) break;
        if (t != REG_SZ) continue;
        data[nd] = 0;
        if (!(p = chr(data, '|')) || !(q = chr(p + 1, '|')) || !(r = chr(q + 1, '|'))) continue;
        *p = *q = *r = 0;
        e = &lt->e[lt->count];
        e->kind = (DWORD)(data[0] - '0'); e->rel = (DWORD)(p[1] - '0');
        if (e->kind < LK_JUNCTION || e->kind > LK_FILELINK) { e->kind = 0; continue; }
        lstrcpynA(e->link, name, MAX_PATH); lstrcpynA(e->target, q + 1, MAX_PATH); lstrcpynA(e->given, r + 1, MAX_PATH);
        lt->count++;
    }
    RegCloseKey(k);
}
static void reg_put(const LKE *e)
{
    HKEY k; char d[3 * MAX_PATH + 8];
    if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, g_regkey, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) != ERROR_SUCCESS) return;
    {   char *q = putu(d, e->kind); *q++ = '|'; q = putu(q, e->rel); *q++ = '|';
        lstrcpyA(q, e->target); lstrcatA(q, "|"); lstrcatA(q, e->given); }
    RegSetValueExA(k, e->link, 0, REG_SZ, (const BYTE *)d, lstrlenA(d) + 1);
    RegCloseKey(k);
}
static void reg_del(const char *link)
{
    HKEY k;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, g_regkey, 0, KEY_ALL_ACCESS, &k) != ERROR_SUCCESS) return;
    RegDeleteValueA(k, link);
    RegCloseKey(k);
}

static LKTAB *tab(void)
{
    HANDLE m; LKTAB *t;
    if (g_lt) return g_lt;
    if (g_lt_tried == 2) return NULL;
    m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(LKTAB), "KexNG.Links.1");
    t = m ? (LKTAB *)MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(LKTAB)) : NULL;
    if (!t) { if (m) CloseHandle(m); g_lt_tried = 2; return NULL; }   /* the handle stays open: the table lives while kexnt runs */
    kex_mc_enter();                                                   /* ended or suspended while loading: all others would wait for ever */
    if (InterlockedCompareExchange((LONG *)&t->state, 1, 0) == 0) {   /* first process: the records from the registry */
        reg_load(t);
        InterlockedExchange((LONG *)&t->state, 2);
    }
    kex_mc_leave();
    while (t->state != 2) Sleep(1);
    if (InterlockedCompareExchangePointer((PVOID *)&g_lt, t, NULL) != NULL) { UnmapViewOfFile(t); CloseHandle(m); }   /* another thread won */
    return g_lt;
}

/* The fast path of every hook: is there any link at all? */
int kex_link_any(void) { LKTAB *t = g_lt ? g_lt : tab(); return t && t->count; }

/* "\\?\C:\x" is "C:\x" and "\\?\UNC\srv\x" is "\\srv\x"; Windows 98 rejects both prefixes (error 123). */
static int long_prefix(const char *in) { return in && in[0] == '\\' && in[1] == '\\' && in[2] == '?' && in[3] == '\\'; }
static int full_path(const char *in, char *out)
{
    char *fp, unc[MAX_PATH]; DWORD n;
    if (!in || !in[0]) return 0;
    if (long_prefix(in)) {
        in += 4;
        if ((in[0] == 'U' || in[0] == 'u') && (in[1] == 'N' || in[1] == 'n') && (in[2] == 'C' || in[2] == 'c') && in[3] == '\\') {
            if (lstrlenA(in + 3) + 2 > MAX_PATH) return 0;
            unc[0] = '\\'; lstrcpyA(unc + 1, in + 3); in = unc;
        }
    }
    n = GetFullPathNameA(in, MAX_PATH, out, &fp);
    if (!n || n >= MAX_PATH) return 0;
    while (n > 3 && out[n - 1] == '\\') out[--n] = 0;                               /* "dir\" = "dir" */
    return 1;
}
static int find_exact(const char *full)
{
    int i, n = 0;
    for (i = 0; i < LK_MAX && n < g_lt->count; i++) if (g_lt->e[i].kind) { n++; if (same(g_lt->e[i].link, full)) return i; }
    return -1;
}
/* Translate the folders of a path that go through links (not its last part); "follow" also the last part.
 * Returns 1 when out holds a different path. A "\\?\" name always comes back without the prefix (build 168: HotSpot
 * 17 checks "\\?\C:\...\lib\modules" with GetFileAttributesExW; with any link recorded the name reached Windows 98's
 * GetFileAttributesExA unchanged, error 123, and the JVM stopped with "Failed setting boot class path"). */
static int resolve(const char *in, char *out, int follow)
{
    char cur[MAX_PATH], nx[MAX_PATH]; int round, i, n, changed = 0;
    if (!full_path(in, cur)) return 0;
    lk_lock();
    for (round = 0; round < 16; round++) {
        int hit = 0, c;
        for (i = 0, c = 0; i < LK_MAX && c < g_lt->count; i++) {
            LKE *e = &g_lt->e[i];
            if (!e->kind) continue;
            c++;
            if ((n = prefix(cur, e->link)) < 0) continue;
            if (!cur[n] && !follow) continue;                     /* the link itself */
            if (lstrlenA(e->target) + lstrlenA(cur + n) >= MAX_PATH) continue;
            lstrcpyA(nx, e->target); lstrcatA(nx, cur + n);
            lstrcpyA(cur, nx); hit = changed = 1;
            break;
        }
        if (!hit) break;
    }
    lk_unlock();
    if (changed || long_prefix(in)) { lstrcpyA(out, cur); return 1; }
    return 0;
}
static int has_sep(const char *s) { for (; *s; s++) if (*s == '\\' || *s == '/' || *s == ':') return 1; return 0; }

/* For other kexnt modules: the path to hand to Windows 98 (buf MAX_PATH). follow: also the last part. */
LPCSTR kex_link_path(LPCSTR in, char *buf, int follow)
{
    if (!in || !kex_link_any()) return in;
    return resolve(in, buf, follow) ? buf : in;
}
/* Module names without a folder are searched by Windows; only paths are translated. */
LPCSTR kex_link_path_if_dir(LPCSTR in, char *buf)
{
    if (!in || !kex_link_any() || !has_sep(in)) return in;
    return resolve(in, buf, 1) ? buf : in;
}
/* Is this path (after its folders are translated) a link? Returns its kind, 0 if not; phys: the placeholder path. */
static int link_at(LPCSTR in, char *phys, LKE *copy)
{
    char p[MAX_PATH]; int i, k = 0;
    if (!kex_link_any()) return 0;
    if (!resolve(in, p, 0) && !full_path(in, p)) return 0;
    lk_lock();
    if ((i = find_exact(p)) >= 0) { k = (int)g_lt->e[i].kind; if (copy) *copy = g_lt->e[i]; }
    lk_unlock();
    if (phys) lstrcpyA(phys, p);
    return k;
}

/* ---------------------------------------------------------------- the table */
static BOOL add_link(const char *link_full, int kind, const char *target_full, const char *given, int rel)
{
    int i, free_i = -1; LKE e;
    if (!tab()) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    ZeroMemory(&e, sizeof(e));
    e.kind = (DWORD)kind; e.rel = (DWORD)rel;
    lstrcpynA(e.link, link_full, MAX_PATH); lstrcpynA(e.target, target_full, MAX_PATH); lstrcpynA(e.given, given, MAX_PATH);
    lk_lock();
    if ((i = find_exact(link_full)) >= 0) free_i = i;
    else for (i = 0; i < LK_MAX; i++) if (!g_lt->e[i].kind) { free_i = i; break; }
    if (free_i < 0) { lk_unlock(); SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!g_lt->e[free_i].kind) InterlockedIncrement((LONG *)&g_lt->count);
    g_lt->e[free_i] = e;
    lk_unlock();
    reg_put(&e);
    return TRUE;
}
static BOOL del_link(const char *phys)
{
    int i; char name[MAX_PATH];
    if (!kex_link_any()) return FALSE;
    lk_lock();
    if ((i = find_exact(phys)) >= 0) {
        lstrcpyA(name, g_lt->e[i].link);
        g_lt->e[i].kind = 0;
        InterlockedDecrement((LONG *)&g_lt->count);
    }
    lk_unlock();
    if (i < 0) return FALSE;
    reg_del(name);
    return TRUE;
}
/* After a successful move of "from" (a link, or a folder holding links) to "to": the records follow. */
static void moved(const char *from, const char *to)
{
    int i, n, c; LKE upd[LK_MAX]; char old[LK_MAX][MAX_PATH]; int nu = 0;
    if (!kex_link_any()) return;
    lk_lock();
    for (i = 0, c = 0; i < LK_MAX && c < g_lt->count; i++) {
        LKE *e = &g_lt->e[i];
        if (!e->kind) continue;
        c++;
        if ((n = prefix(e->link, from)) < 0 || lstrlenA(to) + lstrlenA(e->link + n) >= MAX_PATH) continue;
        lstrcpyA(old[nu], e->link);
        { char nl[MAX_PATH]; lstrcpyA(nl, to); lstrcatA(nl, e->link + n); lstrcpyA(e->link, nl); }
        upd[nu++] = *e;
    }
    lk_unlock();
    for (i = 0; i < nu; i++) { reg_del(old[i]); reg_put(&upd[i]); }
}
static int dir_empty(const char *d)
{
    char pat[MAX_PATH + 4]; WIN32_FIND_DATAA f; HANDLE h; int empty = 1;
    if (lstrlenA(d) + 3 >= (int)sizeof(pat)) return 0;
    lstrcpyA(pat, d); lstrcatA(pat, "\\*");
    if ((h = FindFirstFileA(pat, &f)) == INVALID_HANDLE_VALUE) return 1;
    do if (lstrcmpA(f.cFileName, ".") && lstrcmpA(f.cFileName, "..")) { empty = 0; break; } while (FindNextFileA(h, &f));
    FindClose(h);
    return empty;
}

/* ---------------------------------------------------------------- calling the functions below kexnt */
FARPROC kex_prev_impl(const char *dll, const char *name);   /* gdiguard_ext.c: KernelEx's version, or NULL */
static FARPROC prev(const char *name, FARPROC *cache)
{
    if (!*cache) { FARPROC f = kex_prev_impl("KERNEL32.DLL", name); if (!f) f = GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), name); *cache = f; }
    return *cache;
}
#define PREVF(T, name) static FARPROC c_; T p = (T)(void *)prev(name, &c_)
/* Doubled separators inside a path ("C:\\\\Program Files\\x", "C:\\dir\\\\"): Windows NT collapses them in every path function. Windows 98 answers
 * error 53 (it reads "\\\\Program Files" as a server name) or 3, and its GetFullPathName hands them back. Mozilla's setup builds such paths
 * (common.nsh GetLongPath) and lost its install folder. A leading "\\\\server", "\\\\?\\" or "\\\\.\\" stays; Windows 9x programs are not touched.
 * Returns the caller's string when there is nothing to do. probes/nsispath.c, probes/dblslash.c. */
BOOL kex_gate_modern(void);
#define SEP(c) ((c) == '\\' || (c) == '/')
#define SEPFN(fn, CH, BADP) \
const CH *fn(const CH *in, CH *buf, int cap) \
{ \
    int i, o, st = 0; \
    if (!HIWORD((ULONG_PTR)in) || BADP(in, 0x7FFF)) return in; \
    if (SEP(in[0]) && SEP(in[1])) { if ((in[2] == '?' || in[2] == '.') && SEP(in[3])) return in; st = 2; } \
    for (i = st; in[i] && !(SEP(in[i]) && SEP(in[i + 1])); i++) ; \
    if (!in[i] || !kex_gate_modern()) return in; \
    for (i = o = 0; in[i]; i++) { \
        if (i > st && SEP(in[i]) && SEP(in[i - 1])) continue; \
        if (o >= cap - 1) return in; \
        buf[o++] = in[i]; \
    } \
    buf[o] = 0; return buf; \
}
SEPFN(kex_sep_a, char, IsBadStringPtrA)
SEPFN(kex_sep_w, WCHAR, IsBadStringPtrW)
#define FIXA(n) char sp_##n[MAX_PATH * 2]; n = kex_sep_a(n, sp_##n, MAX_PATH * 2)
#define FIXW(n) WCHAR sp_##n[MAX_PATH * 2]; n = kex_sep_w(n, sp_##n, MAX_PATH * 2)
DWORD KEXAPI kex_GetFullPathNameA(LPCSTR name, DWORD cb, LPSTR out, LPSTR *part)
{
    typedef DWORD (WINAPI *T)(LPCSTR, DWORD, LPSTR, LPSTR *); PREVF(T, "GetFullPathNameA"); FIXA(name);
    return p(name, cb, out, part);
}
DWORD KEXAPI kex_GetFullPathNameW(LPCWSTR name, DWORD cb, LPWSTR out, LPWSTR *part)
{
    typedef DWORD (WINAPI *T)(LPCWSTR, DWORD, LPWSTR, LPWSTR *); PREVF(T, "GetFullPathNameW"); FIXW(name);
    return p(name, cb, out, part);
}

static UINT fcp(void) { return AreFileApisANSI() ? CP_ACP : CP_OEMCP; }
static int w2a(LPCWSTR w, char *a) { if (!w) return 0; return WideCharToMultiByte(fcp(), 0, w, -1, a, MAX_PATH, NULL, NULL) > 0; }
static void a2w(LPCSTR a, WCHAR *w, int n) { if (!MultiByteToWideChar(fcp(), 0, a, -1, w, n)) w[0] = 0; }

/* ---------------------------------------------------------------- attributes */
BOOL kex_mv_gone(const char *path); BOOL kex_mv_gone_w(LPCWSTR w); void kex_mv_target_written(const char *path);   /* build 216 (fpath_ext.c) */
DWORD KEXAPI kex_GetFileAttributesA(LPCSTR name)
{
    FIXA(name);
    typedef DWORD (WINAPI *T)(LPCSTR); PREVF(T, "GetFileAttributesA");
    char ph[MAX_PATH], t[MAX_PATH]; DWORD a;
    if (kex_mv_gone(name)) { SetLastError(ERROR_FILE_NOT_FOUND); return 0xFFFFFFFF; }
    if (!kex_link_any()) return p(name);
    if (link_at(name, ph, NULL)) { a = p(ph); return a == 0xFFFFFFFF ? a : (a | FILE_ATTRIBUTE_REPARSE_POINT); }
    return p(resolve(name, t, 0) ? t : name);
}
DWORD KEXAPI kex_GetFileAttributesW_0(LPCWSTR name)
{
    FIXW(name);
    typedef DWORD (WINAPI *T)(LPCWSTR); PREVF(T, "GetFileAttributesW");
    char a[MAX_PATH];
    if (kex_mv_gone_w(name)) { SetLastError(ERROR_FILE_NOT_FOUND); return 0xFFFFFFFF; }
    {   /* M5 S2: in a sandboxed process through a broker's patched NtQueryAttributesFile (ntroute_ext.c), else the
         * token check NT's kernel makes (FILE_READ_ATTRIBUTES) */
        int kex_ntroute_attrs(LPCWSTR name, DWORD *attrs); BOOL kex_tok_check_fixed(int kind, DWORD desired); DWORD at;
        if (kex_ntroute_attrs(name, &at)) return at;
        if (!kex_tok_check_fixed(6, FILE_READ_ATTRIBUTES)) return 0xFFFFFFFF;
    }
    if (!kex_link_any() || !w2a(name, a)) return p(name);
    return kex_GetFileAttributesA(a);
}
BOOL KEXAPI kex_GetFileAttributesExA(LPCSTR name, GET_FILEEX_INFO_LEVELS lv, LPVOID info)
{
    FIXA(name);
    typedef BOOL (WINAPI *T)(LPCSTR, GET_FILEEX_INFO_LEVELS, LPVOID); PREVF(T, "GetFileAttributesExA");
    char ph[MAX_PATH], t[MAX_PATH]; BOOL r;
    if (kex_mv_gone(name)) { SetLastError(ERROR_FILE_NOT_FOUND); return FALSE; }
    if (!kex_link_any()) return p(name, lv, info);
    if (link_at(name, ph, NULL)) {
        r = p(ph, lv, info);
        if (r && info) ((WIN32_FILE_ATTRIBUTE_DATA *)info)->dwFileAttributes |= FILE_ATTRIBUTE_REPARSE_POINT;
        return r;
    }
    return p(resolve(name, t, 0) ? t : name, lv, info);
}
/* M5 S1: token checks (token_ext.c) */
BOOL kex_tok_check_fixed(int kind, DWORD desired);
BOOL kex_tok_check_path(const char *path, DWORD desired);
BOOL KEXAPI kex_GetFileAttributesExW_0(LPCWSTR name, GET_FILEEX_INFO_LEVELS lv, LPVOID info)
{
    FIXW(name);
    typedef BOOL (WINAPI *T)(LPCWSTR, GET_FILEEX_INFO_LEVELS, LPVOID); PREVF(T, "GetFileAttributesExW");
    char a[MAX_PATH];
    if (kex_mv_gone_w(name)) { SetLastError(ERROR_FILE_NOT_FOUND); return FALSE; }
    {   int kex_ntroute_attrs_ex(LPCWSTR name, WIN32_FILE_ATTRIBUTE_DATA *d, BOOL *ok); BOOL ok;   /* M5 S2 (ntroute_ext.c) */
        if (lv == GetFileExInfoStandard && kex_ntroute_attrs_ex(name, (WIN32_FILE_ATTRIBUTE_DATA *)info, &ok)) return ok; }
    if (!kex_tok_check_fixed(6, FILE_READ_ATTRIBUTES)) return FALSE;   /* M5 S1 */
    if (!kex_link_any() || !w2a(name, a)) return p(name, lv, info);
    return kex_GetFileAttributesExA(a, lv, info);
}
BOOL KEXAPI kex_SetFileAttributesA(LPCSTR name, DWORD attr)
{
    FIXA(name);
    typedef BOOL (WINAPI *T)(LPCSTR, DWORD); PREVF(T, "SetFileAttributesA");
    char t[MAX_PATH];
    if (!kex_link_any()) return p(name, attr);
    return p(resolve(name, t, 0) ? t : name, attr & ~FILE_ATTRIBUTE_REPARSE_POINT);
}
BOOL KEXAPI kex_SetFileAttributesW_0(LPCWSTR name, DWORD attr)
{
    FIXW(name);
    typedef BOOL (WINAPI *T)(LPCWSTR, DWORD); PREVF(T, "SetFileAttributesW");
    char a[MAX_PATH];
    if (!kex_link_any() || !w2a(name, a)) return p(name, attr);
    return kex_SetFileAttributesA(a, attr);
}

/* ---------------------------------------------------------------- directory listings */
#define FH_MAX 32
static struct { HANDLE h; char dir[MAX_PATH]; } g_fh[FH_MAX];
static volatile LONG g_fhlk;
static void fh_add(HANDLE h, const char *dir)
{
    int i;
    kex_spin_acquire(&g_fhlk);
    for (i = 0; i < FH_MAX; i++) if (!g_fh[i].h) { g_fh[i].h = h; lstrcpyA(g_fh[i].dir, dir); break; }
    InterlockedExchange((LONG *)&g_fhlk, 0);
}
static int fh_dir(HANDLE h, char *dir, int remove)
{
    int i, f = 0;
    kex_spin_acquire(&g_fhlk);
    for (i = 0; i < FH_MAX; i++) if (g_fh[i].h == h) { if (dir) lstrcpyA(dir, g_fh[i].dir); if (remove) g_fh[i].h = NULL; f = 1; break; }
    InterlockedExchange((LONG *)&g_fhlk, 0);
    return f;
}
/* does any link live directly in this folder? */
static int dir_has_links(const char *dir)
{
    int i, c, n, r = 0;
    lk_lock();
    for (i = 0, c = 0; i < LK_MAX && c < g_lt->count; i++) {
        LKE *e = &g_lt->e[i];
        if (!e->kind) continue;
        c++;
        if ((n = prefix(e->link, dir)) > 0 && e->link[n] == '\\' && !cchr(e->link + n + 1, '\\')) { r = 1; break; }
    }
    lk_unlock();
    return r;
}
static void mark_entry(const char *dir, const char *name, DWORD *attr, DWORD *res0)
{
    char p[MAX_PATH]; int i;
    if (!lstrcmpA(name, ".") || !lstrcmpA(name, "..") || lstrlenA(dir) + lstrlenA(name) + 2 > MAX_PATH) return;
    lstrcpyA(p, dir); lstrcatA(p, "\\"); lstrcatA(p, name);
    lk_lock();
    if ((i = find_exact(p)) >= 0) { *attr |= FILE_ATTRIBUTE_REPARSE_POINT; *res0 = g_lt->e[i].kind == LK_JUNCTION ? TAG_MOUNT : TAG_SYMLINK; }
    lk_unlock();
}
/* the folder of a search pattern (after translation) */
static int pattern_dir(const char *pat, char *dir)
{
    char *s;
    lstrcpyA(dir, pat);
    for (s = dir + lstrlenA(dir); s > dir && s[-1] != '\\'; s--) ;
    if (s <= dir) return 0;
    s[-1] = 0;
    if (lstrlenA(dir) == 2 && dir[1] == ':') lstrcatA(dir, "\\");
    return 1;
}
static HANDLE find_first_a(LPCSTR pat, LPVOID data, int wide, FINDEX_INFO_LEVELS lv, FINDEX_SEARCH_OPS op, LPVOID filt, DWORD fl, int ex)
{
    char t[MAX_PATH], full[MAX_PATH], dir[MAX_PATH]; LPCSTR use = pat; HANDLE h;
    WCHAR wb[MAX_PATH];
    if (resolve(pat, t, 0)) use = t;
    else if (full_path(pat, full)) lstrcpyA(t, full), use = pat;
    else t[0] = 0;
    if (wide) {
        a2w(use, wb, MAX_PATH);
        if (ex) { typedef HANDLE (WINAPI *T)(LPCWSTR, FINDEX_INFO_LEVELS, LPVOID, FINDEX_SEARCH_OPS, LPVOID, DWORD); PREVF(T, "FindFirstFileExW"); h = p(wb, lv, data, op, filt, fl); }
        else { typedef HANDLE (WINAPI *T)(LPCWSTR, LPWIN32_FIND_DATAW); PREVF(T, "FindFirstFileW"); h = p(wb, (LPWIN32_FIND_DATAW)data); }
    } else {
        if (ex) { typedef HANDLE (WINAPI *T)(LPCSTR, FINDEX_INFO_LEVELS, LPVOID, FINDEX_SEARCH_OPS, LPVOID, DWORD); PREVF(T, "FindFirstFileExA"); h = p(use, lv, data, op, filt, fl); }
        else { typedef HANDLE (WINAPI *T)(LPCSTR, LPWIN32_FIND_DATAA); PREVF(T, "FindFirstFileA"); h = p(use, (LPWIN32_FIND_DATAA)data); }
    }
    if (h != INVALID_HANDLE_VALUE && t[0] && pattern_dir(t, dir) && dir_has_links(dir)) {
        DWORD le = GetLastError();
        if (wide) { LPWIN32_FIND_DATAW d = (LPWIN32_FIND_DATAW)data; char n[MAX_PATH]; if (w2a(d->cFileName, n)) mark_entry(dir, n, &d->dwFileAttributes, &d->dwReserved0); }
        else { LPWIN32_FIND_DATAA d = (LPWIN32_FIND_DATAA)data; mark_entry(dir, d->cFileName, &d->dwFileAttributes, &d->dwReserved0); }
        fh_add(h, dir);
        SetLastError(le);
    }
    return h;
}
HANDLE KEXAPI kex_FindFirstFileA(LPCSTR pat, LPWIN32_FIND_DATAA d)
{
    FIXA(pat);
    typedef HANDLE (WINAPI *T)(LPCSTR, LPWIN32_FIND_DATAA); PREVF(T, "FindFirstFileA");
    if (!kex_tok_check_fixed(6, FILE_LIST_DIRECTORY | SYNCHRONIZE)) return INVALID_HANDLE_VALUE;   /* M5 S1, as the Ex functions below */
    if (!kex_link_any() || !pat) return p(pat, d);
    return find_first_a(pat, d, 0, FindExInfoStandard, FindExSearchNameMatch, NULL, 0, 0);
}
HANDLE KEXAPI kex_FindFirstFileW(LPCWSTR pat, LPWIN32_FIND_DATAW d)
{
    FIXW(pat);
    typedef HANDLE (WINAPI *T)(LPCWSTR, LPWIN32_FIND_DATAW); PREVF(T, "FindFirstFileW");
    char a[MAX_PATH];
    if (!kex_tok_check_fixed(6, FILE_LIST_DIRECTORY | SYNCHRONIZE)) return INVALID_HANDLE_VALUE;   /* M5 S1 */
    if (!kex_link_any() || !w2a(pat, a)) return p(pat, d);
    return find_first_a(a, d, 1, FindExInfoStandard, FindExSearchNameMatch, NULL, 0, 0);
}
HANDLE KEXAPI kex_FindFirstFileExA(LPCSTR pat, FINDEX_INFO_LEVELS lv, LPVOID d, FINDEX_SEARCH_OPS op, LPVOID f, DWORD fl)
{
    FIXA(pat);
    typedef HANDLE (WINAPI *T)(LPCSTR, FINDEX_INFO_LEVELS, LPVOID, FINDEX_SEARCH_OPS, LPVOID, DWORD); PREVF(T, "FindFirstFileExA");
    if (!kex_tok_check_fixed(6, FILE_LIST_DIRECTORY | SYNCHRONIZE)) return INVALID_HANDLE_VALUE;   /* M5 S1 */
    if (!kex_link_any() || !pat) return p(pat, lv, d, op, f, fl);
    return find_first_a(pat, d, 0, lv, op, f, fl, 1);
}
HANDLE KEXAPI kex_FindFirstFileExW(LPCWSTR pat, FINDEX_INFO_LEVELS lv, LPVOID d, FINDEX_SEARCH_OPS op, LPVOID f, DWORD fl)
{
    FIXW(pat);
    typedef HANDLE (WINAPI *T)(LPCWSTR, FINDEX_INFO_LEVELS, LPVOID, FINDEX_SEARCH_OPS, LPVOID, DWORD); PREVF(T, "FindFirstFileExW");
    char a[MAX_PATH];
    if (!kex_tok_check_fixed(6, FILE_LIST_DIRECTORY | SYNCHRONIZE)) return INVALID_HANDLE_VALUE;   /* M5 S1 */
    if (!kex_link_any() || !w2a(pat, a)) return p(pat, lv, d, op, f, fl);
    return find_first_a(a, d, 1, lv, op, f, fl, 1);
}
BOOL KEXAPI kex_FindNextFileA(HANDLE h, LPWIN32_FIND_DATAA d)
{
    typedef BOOL (WINAPI *T)(HANDLE, LPWIN32_FIND_DATAA); PREVF(T, "FindNextFileA");
    char dir[MAX_PATH]; BOOL r = p(h, d);
    if (r && g_lt && g_lt->count && fh_dir(h, dir, 0)) { DWORD le = GetLastError(); mark_entry(dir, d->cFileName, &d->dwFileAttributes, &d->dwReserved0); SetLastError(le); }
    return r;
}
BOOL KEXAPI kex_FindNextFileW(HANDLE h, LPWIN32_FIND_DATAW d)
{
    typedef BOOL (WINAPI *T)(HANDLE, LPWIN32_FIND_DATAW); PREVF(T, "FindNextFileW");
    char dir[MAX_PATH], n[MAX_PATH]; BOOL r = p(h, d);
    if (r && g_lt && g_lt->count && fh_dir(h, dir, 0) && w2a(d->cFileName, n)) { DWORD le = GetLastError(); mark_entry(dir, n, &d->dwFileAttributes, &d->dwReserved0); SetLastError(le); }
    return r;
}
BOOL KEXAPI kex_FindClose(HANDLE h)
{
    typedef BOOL (WINAPI *T)(HANDLE); PREVF(T, "FindClose");
    if (g_lt && g_lt->count) fh_dir(h, NULL, 1);
    return p(h);
}

/* ---------------------------------------------------------------- folders, files */
BOOL KEXAPI kex_CreateDirectoryA(LPCSTR name, LPSECURITY_ATTRIBUTES sa)
{
    FIXA(name);
    typedef BOOL (WINAPI *T)(LPCSTR, LPSECURITY_ATTRIBUTES); PREVF(T, "CreateDirectoryA");
    char t[MAX_PATH];
    if (!kex_tok_check_path(name, FILE_GENERIC_WRITE)) return FALSE;   /* M5 S1 */
    return p(kex_link_path(name, t, 0), sa);
}
BOOL kex_link_create_dir_w(LPCWSTR name, LPSECURITY_ATTRIBUTES sa, BOOL *done)   /* fpath_ext.c kex_CreateDirectoryW */
{
    char a[MAX_PATH], t[MAX_PATH];
    *done = FALSE;
    if (!kex_link_any() || !w2a(name, a) || !resolve(a, t, 0)) return FALSE;
    *done = TRUE;
    return CreateDirectoryA(t, sa);
}
BOOL KEXAPI kex_CreateDirectoryExA(LPCSTR tmpl, LPCSTR name, LPSECURITY_ATTRIBUTES sa)
{
    typedef BOOL (WINAPI *T)(LPCSTR, LPCSTR, LPSECURITY_ATTRIBUTES); PREVF(T, "CreateDirectoryExA");
    char t1[MAX_PATH], t2[MAX_PATH];
    return p(kex_link_path(tmpl, t1, 1), kex_link_path(name, t2, 0), sa);
}
BOOL KEXAPI kex_CreateDirectoryExW(LPCWSTR tmpl, LPCWSTR name, LPSECURITY_ATTRIBUTES sa)
{
    typedef BOOL (WINAPI *T)(LPCWSTR, LPCWSTR, LPSECURITY_ATTRIBUTES); PREVF(T, "CreateDirectoryExW");
    char a1[MAX_PATH], a2[MAX_PATH];
    if (!kex_link_any() || !w2a(tmpl, a1) || !w2a(name, a2)) return p(tmpl, name, sa);
    return kex_CreateDirectoryExA(a1, a2, sa);
}
BOOL KEXAPI kex_RemoveDirectoryA(LPCSTR name)
{
    FIXA(name);
    typedef BOOL (WINAPI *T)(LPCSTR); PREVF(T, "RemoveDirectoryA");
    char ph[MAX_PATH], t[MAX_PATH]; int k;
    if (!kex_link_any()) return p(name);
    if ((k = link_at(name, ph, NULL))) {
        if (k == LK_FILELINK) { SetLastError(ERROR_DIRECTORY); return FALSE; }
        if (!p(ph) && GetFileAttributesA(ph) != 0xFFFFFFFF) return FALSE;   /* the empty folder (or it is already gone) */
        del_link(ph);
        SetLastError(0);
        return TRUE;
    }
    return p(resolve(name, t, 0) ? t : name);
}
BOOL KEXAPI kex_RemoveDirectoryW(LPCWSTR name)
{
    FIXW(name);
    typedef BOOL (WINAPI *T)(LPCWSTR); PREVF(T, "RemoveDirectoryW");
    char a[MAX_PATH];
    if (!kex_link_any() || !w2a(name, a)) return p(name);
    return kex_RemoveDirectoryA(a);
}
/* DeleteFile: a file symlink is removed (its target stays); other paths through links are translated. Returns
 * -1 when the caller should do the normal delete with *use as the path. */
int kex_link_delete(LPCSTR name, char *t, LPCSTR *use)
{
    char ph[MAX_PATH]; int k;
    *use = name;
    if (!kex_link_any()) return -1;
    if ((k = link_at(name, ph, NULL))) {
        if (k != LK_FILELINK) { SetLastError(ERROR_ACCESS_DENIED); return 0; }   /* NT: DeleteFile on a folder */
        if (!DeleteFileA(ph) && GetFileAttributesA(ph) != 0xFFFFFFFF) return 0;
        del_link(ph);
        SetLastError(0);
        return 1;
    }
    if (resolve(name, t, 0)) *use = t;
    return -1;
}
BOOL KEXAPI kex_DeleteFileA_0(LPCSTR name)
{
    FIXA(name);
    typedef BOOL (WINAPI *T)(LPCSTR); PREVF(T, "DeleteFileA");
    char t[MAX_PATH]; LPCSTR use; int r;
    if (!kex_tok_check_path(name, DELETE)) return FALSE;   /* M5 S1 */
    if (kex_mv_gone(name)) { SetLastError(0); return TRUE; }
    r = kex_link_delete(name, t, &use);
    return r >= 0 ? (BOOL)r : p(use);
}
/* MoveFile: both names are translated through links; moving a link (or a folder holding links) moves the record. */
int kex_link_move(LPCSTR from, LPCSTR to, char *t1, char *t2, LPCSTR *uf, LPCSTR *ut)
{
    *uf = from; *ut = to;
    if (!kex_link_any() || !from || !to) return 0;
    if (resolve(from, t1, 0)) *uf = t1; else if (full_path(from, t1)) *uf = t1;
    if (resolve(to, t2, 0)) *ut = t2; else if (full_path(to, t2)) *ut = t2;
    return 1;
}
void kex_link_moved(LPCSTR from_phys, LPCSTR to_phys) { moved(from_phys, to_phys); }
BOOL KEXAPI kex_MoveFileExA_0(LPCSTR from, LPCSTR to, DWORD fl)
{
    typedef BOOL (WINAPI *T)(LPCSTR, LPCSTR, DWORD); PREVF(T, "MoveFileExA");
    char t1[MAX_PATH], t2[MAX_PATH]; LPCSTR f, d; BOOL r;
    if (!kex_tok_check_path(from, DELETE) || (to && !kex_tok_check_path(to, FILE_GENERIC_WRITE))) return FALSE;   /* M5 S1 */
    if (!kex_link_move(from, to, t1, t2, &f, &d)) return p(from, to, fl);
    r = p(f, d, fl);
    if (r && to) { DWORD le = GetLastError(); moved(f, d); SetLastError(le); }
    return r;
}
BOOL KEXAPI kex_MoveFileA(LPCSTR from, LPCSTR to) { return kex_MoveFileExA_0(from, to, MOVEFILE_COPY_ALLOWED); }
BOOL KEXAPI kex_CopyFileA(LPCSTR from, LPCSTR to, BOOL fail)
{
    typedef BOOL (WINAPI *T)(LPCSTR, LPCSTR, BOOL); PREVF(T, "CopyFileA");
    char t1[MAX_PATH], t2[MAX_PATH];
    return p(kex_link_path(from, t1, 1), kex_link_path(to, t2, 1), fail);
}
BOOL KEXAPI kex_CopyFileW_0(LPCWSTR from, LPCWSTR to, BOOL fail)
{
    typedef BOOL (WINAPI *T)(LPCWSTR, LPCWSTR, BOOL); PREVF(T, "CopyFileW");
    char a1[MAX_PATH], a2[MAX_PATH];
    {   BOOL r = !kex_link_any() || !w2a(from, a1) || !w2a(to, a2) ? p(from, to, fail) : kex_CopyFileA(a1, a2, fail);
        if (r && w2a(to, a2)) kex_mv_target_written(a2);
        return r; }
}
BOOL KEXAPI kex_CopyFileExA(LPCSTR from, LPCSTR to, LPPROGRESS_ROUTINE pr, LPVOID data, LPBOOL cancel, DWORD fl)
{
    typedef BOOL (WINAPI *T)(LPCSTR, LPCSTR, LPPROGRESS_ROUTINE, LPVOID, LPBOOL, DWORD); PREVF(T, "CopyFileExA");
    char t1[MAX_PATH], t2[MAX_PATH];
    return p(kex_link_path(from, t1, 1), kex_link_path(to, t2, 1), pr, data, cancel, fl);
}
BOOL KEXAPI kex_CopyFileExW(LPCWSTR from, LPCWSTR to, LPPROGRESS_ROUTINE pr, LPVOID data, LPBOOL cancel, DWORD fl)
{
    typedef BOOL (WINAPI *T)(LPCWSTR, LPCWSTR, LPPROGRESS_ROUTINE, LPVOID, LPBOOL, DWORD); PREVF(T, "CopyFileExW");
    char a1[MAX_PATH], a2[MAX_PATH], t1[MAX_PATH], t2[MAX_PATH]; WCHAR w1[MAX_PATH], w2[MAX_PATH]; int c1, c2;
    if (!kex_link_any() || !w2a(from, a1) || !w2a(to, a2)) return p(from, to, pr, data, cancel, fl);
    c1 = resolve(a1, t1, 1); c2 = resolve(a2, t2, 1);
    if (!c1 && !c2) return p(from, to, pr, data, cancel, fl);
    if (c1) a2w(t1, w1, MAX_PATH); if (c2) a2w(t2, w2, MAX_PATH);
    return p(c1 ? w1 : from, c2 ? w2 : to, pr, data, cancel, fl);
}
BOOL KEXAPI kex_SetCurrentDirectoryA(LPCSTR name)
{
    typedef BOOL (WINAPI *T)(LPCSTR); PREVF(T, "SetCurrentDirectoryA");
    char t[MAX_PATH];
    return p(kex_link_path(name, t, 1));
}
BOOL KEXAPI kex_SetCurrentDirectoryW(LPCWSTR name)
{
    typedef BOOL (WINAPI *T)(LPCWSTR); PREVF(T, "SetCurrentDirectoryW");
    char a[MAX_PATH], t[MAX_PATH];
    if (!kex_link_any() || !w2a(name, a) || !resolve(a, t, 1)) return p(name);
    return kex_SetCurrentDirectoryA(t);
}
HANDLE KEXAPI kex_FindFirstChangeNotificationA(LPCSTR name, BOOL sub, DWORD filt)
{
    typedef HANDLE (WINAPI *T)(LPCSTR, BOOL, DWORD); PREVF(T, "FindFirstChangeNotificationA");
    char t[MAX_PATH];
    return p(kex_link_path(name, t, 1), sub, filt);
}
HANDLE KEXAPI kex_FindFirstChangeNotificationW(LPCWSTR name, BOOL sub, DWORD filt)
{
    typedef HANDLE (WINAPI *T)(LPCWSTR, BOOL, DWORD); PREVF(T, "FindFirstChangeNotificationW");
    char a[MAX_PATH], t[MAX_PATH];
    if (!kex_link_any() || !w2a(name, a) || !resolve(a, t, 1)) return p(name, sub, filt);
    return kex_FindFirstChangeNotificationA(t, sub, filt);
}

/* ---------------------------------------------------------------- creating links */
static BOOLEAN make_symlink(LPCSTR link, LPCSTR target, DWORD flags)
{
    char lf[MAX_PATH], ph[MAX_PATH], tf[MAX_PATH], base[MAX_PATH], *s; int rel = 0, dir = (flags & 1) != 0;
    if (!link || !target || !link[0] || !target[0]) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tab()) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!resolve(link, lf, 0) && !full_path(link, lf)) { SetLastError(ERROR_INVALID_NAME); return FALSE; }
    lstrcpyA(ph, lf);
    if (GetFileAttributesA(ph) != 0xFFFFFFFF) { SetLastError(ERROR_ALREADY_EXISTS); return FALSE; }
    /* the target: absolute (C:\..., \\server\..., \...) or relative to the link's folder */
    if ((target[0] && target[1] == ':') || target[0] == '\\' || target[0] == '/') {
        if (!full_path(target, tf)) { SetLastError(ERROR_INVALID_NAME); return FALSE; }
    } else {
        lstrcpyA(base, lf);
        for (s = base + lstrlenA(base); s > base && s[-1] != '\\'; s--) ;
        *s = 0;
        if (lstrlenA(base) + lstrlenA(target) >= MAX_PATH) { SetLastError(ERROR_FILENAME_EXCED_RANGE); return FALSE; }
        lstrcatA(base, target);
        if (!full_path(base, tf)) { SetLastError(ERROR_INVALID_NAME); return FALSE; }
        rel = 1;
    }
    if (dir) { if (!CreateDirectoryA(ph, NULL)) return FALSE; }
    else {
        HANDLE h = CreateFileA(ph, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_ARCHIVE, NULL);
        if (h == INVALID_HANDLE_VALUE) return FALSE;
        CloseHandle(h);
    }
    if (!add_link(lf, dir ? LK_DIRLINK : LK_FILELINK, tf, target, rel)) {
        DWORD le = GetLastError();
        if (dir) RemoveDirectoryA(ph); else DeleteFileA(ph);
        SetLastError(le); return FALSE;
    }
    SetLastError(0);
    return TRUE;
}
BOOLEAN KEXAPI kex_CreateSymbolicLinkA(LPCSTR link, LPCSTR target, DWORD flags) { return make_symlink(link, target, flags); }
BOOLEAN KEXAPI kex_CreateSymbolicLinkW(LPCWSTR link, LPCWSTR target, DWORD flags)
{
    char a[MAX_PATH], b[MAX_PATH];
    if (!w2a(link, a) || !w2a(target, b)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    return make_symlink(a, b, flags);
}

/* ---------------------------------------------------------------- reparse points on an open handle */
BOOL kex_dir_path_of(HANDLE h, char *out);            /* dirhandle_ext.c */
BOOL kex_fpath_get(HANDLE h, char *buf, DWORD cb);    /* fpath_ext.c */
static int handle_path(HANDLE h, char *out, int *isdir)
{
    if (kex_dir_path_of(h, out)) { *isdir = 1; return 1; }
    if (kex_fpath_get(h, out, MAX_PATH)) { *isdir = 0; return 1; }
    return 0;
}
static int is_reparse_code(DWORD c) { return c == FSCTL_SET_REPARSE || c == FSCTL_GET_REPARSE || c == FSCTL_DEL_REPARSE; }

/* REPARSE_DATA_BUFFER: tag, data length, reserved, then (mount point) subst off/len, print off/len, path buffer;
 * (symlink) the same four WORDs, ULONG flags, path buffer. Offsets/lengths in bytes. */
static BOOL set_reparse(const char *path, int isdir, const BYTE *in, DWORD nin)
{
    DWORD tag; WORD so, sl, po, pl; const WCHAR *pb; char sub[MAX_PATH], tf[MAX_PATH], given[MAX_PATH]; int kind, rel = 0;
    WCHAR tmp[MAX_PATH];
    if (!in || nin < 8) { SetLastError(ERR_BAD_REPARSE); return FALSE; }
    tag = *(const DWORD *)in;
    if (tag == TAG_MOUNT) {
        if (nin < 16) { SetLastError(ERR_BAD_REPARSE); return FALSE; }
        pb = (const WCHAR *)(in + 16); kind = LK_JUNCTION;
        if (!isdir) { SetLastError(ERR_BAD_REPARSE); return FALSE; }       /* NT: a junction must be a folder */
    } else if (tag == TAG_SYMLINK) {
        if (nin < 20) { SetLastError(ERR_BAD_REPARSE); return FALSE; }
        pb = (const WCHAR *)(in + 20); kind = isdir ? LK_DIRLINK : LK_FILELINK;
        rel = (*(const DWORD *)(in + 16)) & 1;
    } else { SetLastError(ERROR_NOT_SUPPORTED); return FALSE; }               /* third-party tags need their filter */
    so = *(const WORD *)(in + 8); sl = *(const WORD *)(in + 10); po = *(const WORD *)(in + 12); pl = *(const WORD *)(in + 14);
    (void)po; (void)pl;
    if (!sl || sl >= sizeof(tmp) || (DWORD)((const BYTE *)pb - in) + so + sl > nin) { SetLastError(ERR_BAD_REPARSE); return FALSE; }
    CopyMemory(tmp, (const BYTE *)pb + so, sl); tmp[sl / 2] = 0;
    if (!WideCharToMultiByte(fcp(), 0, tmp, -1, sub, MAX_PATH, NULL, NULL)) { SetLastError(ERR_BAD_REPARSE); return FALSE; }
    {   const char *s = sub;
        if (s[0] == '\\' && s[1] == '?' && s[2] == '?' && s[3] == '\\') s += 4;          /* \??\C:\... */
        lstrcpyA(given, s);
        if (rel) {
            char base[MAX_PATH], *e; lstrcpyA(base, path);
            for (e = base + lstrlenA(base); e > base && e[-1] != '\\'; e--) ;
            *e = 0;
            if (lstrlenA(base) + lstrlenA(s) >= MAX_PATH) { SetLastError(ERR_BAD_REPARSE); return FALSE; }
            lstrcatA(base, s);
            if (!full_path(base, tf)) { SetLastError(ERR_BAD_REPARSE); return FALSE; }
        } else if (!full_path(s, tf)) { SetLastError(ERR_BAD_REPARSE); return FALSE; }
    }
    if (kind != LK_FILELINK && !dir_empty(path) && !link_at(path, NULL, NULL)) { SetLastError(ERROR_DIR_NOT_EMPTY); return FALSE; }
    return add_link(path, kind, tf, given, rel);
}
static BOOL get_reparse(const char *path, BYTE *out, DWORD nout, LPDWORD ret)
{
    LKE e; WCHAR sub[MAX_PATH + 4], prt[MAX_PATH]; char s[MAX_PATH + 4]; DWORD hdr, sl, pl, need; BYTE buf[16 + 4 + 4 * MAX_PATH + 16];
    if (!link_at(path, NULL, &e)) { SetLastError(ERR_NOT_REPARSE); return FALSE; }
    if (e.kind == LK_JUNCTION || !e.rel) { lstrcpyA(s, "\\??\\"); lstrcatA(s, e.kind == LK_JUNCTION ? e.target : e.given); }
    else lstrcpyA(s, e.given);
    a2w(s, sub, MAX_PATH + 4);
    a2w(e.kind == LK_JUNCTION ? e.target : e.given, prt, MAX_PATH);
    sl = (DWORD)lstrlenW(sub) * 2; pl = (DWORD)lstrlenW(prt) * 2;
    hdr = e.kind == LK_JUNCTION ? 16 : 20;
    need = hdr + sl + 2 + pl + 2;
    ZeroMemory(buf, sizeof(buf));
    *(DWORD *)buf = e.kind == LK_JUNCTION ? TAG_MOUNT : TAG_SYMLINK;
    *(WORD *)(buf + 4) = (WORD)(need - 8);
    *(WORD *)(buf + 8) = 0; *(WORD *)(buf + 10) = (WORD)sl;
    *(WORD *)(buf + 12) = (WORD)(sl + 2); *(WORD *)(buf + 14) = (WORD)pl;
    if (e.kind != LK_JUNCTION) *(DWORD *)(buf + 16) = e.rel ? 1 : 0;
    CopyMemory(buf + hdr, sub, sl); CopyMemory(buf + hdr + sl + 2, prt, pl);
    if (!out || nout < 8) { if (ret) *ret = 0; SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (nout < need) { CopyMemory(out, buf, nout); if (ret) *ret = nout; SetLastError(ERROR_MORE_DATA); return FALSE; }
    CopyMemory(out, buf, need);
    if (ret) *ret = need;
    SetLastError(0);
    return TRUE;
}
/* DeviceIoControl (mem_ext.c): 1 = handled here (result in *ok), 0 = not a reparse request for a known handle */
int kex_link_ioctl(HANDLE h, DWORD code, LPVOID in, DWORD nin, LPVOID out, DWORD nout, LPDWORD ret, BOOL *ok)
{
    char path[MAX_PATH]; int isdir;
    if (!is_reparse_code(code) || !handle_path(h, path, &isdir)) return 0;
    if (ret) *ret = 0;
    switch (code) {
    case FSCTL_SET_REPARSE: *ok = set_reparse(path, isdir, (const BYTE *)in, nin); break;
    case FSCTL_GET_REPARSE: *ok = get_reparse(path, (BYTE *)out, nout, ret); break;
    default:
        if (in && nin >= 4 && link_at(path, NULL, NULL)) {
            LKE e; link_at(path, NULL, &e);
            if (*(const DWORD *)in != (e.kind == LK_JUNCTION ? TAG_MOUNT : TAG_SYMLINK)) { SetLastError(ERR_TAG_MISMATCH); *ok = FALSE; break; }
        }
        *ok = del_link(path);
        if (!*ok) SetLastError(ERR_NOT_REPARSE); else SetLastError(0);
    }
    return 1;
}

/* CreateFile (pipe_ext.c create_file_a_kex): which path Windows 98 opens. FILE_FLAG_OPEN_REPARSE_POINT opens the
 * link itself (its empty folder or file), otherwise the target. */
LPCSTR kex_link_open_path(LPCSTR name, DWORD flags, char *buf)
{
    if (!name || !kex_link_any()) return name;
    return resolve(name, buf, !(flags & FILE_FLAG_OPEN_REPARSE_POINT)) ? buf : name;
}

/* ---------------------------------------------------------------- NT modules inside Windows 9x processes
 * msiexec.exe is a Windows 98 program, so kexnt's gate sends its calls to Windows 98 - also those of a custom action
 * DLL built for NT that it loads (Java's MSIMaintainJunction). KEXSETUP gives such modules a profile that maps the
 * link-related calls to kexver.dll, whose thunks jump here (the program's return address stays on the stack).
 * A module built for Windows 9x that reaches these gets exactly the function it had before. */
static int caller_is_nt(void *ra)
{
    static void *last; static int last_r;
    MEMORY_BASIC_INFORMATION m; BYTE *b; IMAGE_NT_HEADERS *nt;
    if (!VirtualQuery(ra, &m, sizeof(m)) || !(b = (BYTE *)m.AllocationBase)) return 0;
    if (b == last) return last_r;
    if (IsBadReadPtr(b, 0x40) || ((IMAGE_DOS_HEADER *)b)->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    if (IsBadReadPtr(nt, sizeof(*nt)) || nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    last_r = nt->OptionalHeader.MajorSubsystemVersion >= 5;
    last = b;
    return last_r;
}
extern volatile LONG kex_gate_state;
HANDLE kex_dir_open(LPCSTR name, DWORD disp, DWORD flags);   /* dirhandle_ext.c */
void kex_dir_close(HANDLE h);
BOOL kex_dir_is(HANDLE h);
#define NTCALLER caller_is_nt(__builtin_return_address(0))

DWORD KEXAPI kex_GetFileAttributesW(LPCWSTR); BOOL KEXAPI kex_GetFileAttributesExW(LPCWSTR, GET_FILEEX_INFO_LEVELS, LPVOID);   /* ftrace_ext.c */
HANDLE KEXAPI kex_CreateFileA(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
HANDLE KEXAPI kex_CreateFileW(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
BOOL KEXAPI kex_CloseHandle(HANDLE);
BOOL KEXAPI kex_DeviceIoControl(HANDLE, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
BOOL kex_gate_modern(void);
/* In a modern process (a Java DLL inside java.exe) these are kexnt's full functions, as the gate would give. */
HANDLE KEXAPI kex_KexLink_CreateFileA(LPCSTR name, DWORD acc, DWORD sh, LPSECURITY_ATTRIBUTES sa, DWORD disp, DWORD fl, HANDLE tp)
{
    typedef HANDLE (WINAPI *T)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE); PREVF(T, "CreateFileA");
    char t[MAX_PATH]; HANDLE h;
    if (kex_gate_modern()) return kex_CreateFileA(name, acc, sh, sa, disp, fl, tp);
    if (!NTCALLER) return p(name, acc, sh, sa, disp, fl, tp);
    name = kex_link_open_path(name, fl, t);
    if ((fl & FILE_FLAG_BACKUP_SEMANTICS) && (h = kex_dir_open(name, disp, fl))) return h;
    return p(name, acc, sh & ~FILE_SHARE_DELETE, sa, disp, fl & ~FILE_FLAG_OPEN_REPARSE_POINT, tp);
}
HANDLE KEXAPI kex_KexLink_CreateFileW(LPCWSTR name, DWORD acc, DWORD sh, LPSECURITY_ATTRIBUTES sa, DWORD disp, DWORD fl, HANDLE tp)
{
    typedef HANDLE (WINAPI *T)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE); PREVF(T, "CreateFileW");
    char a[MAX_PATH], t[MAX_PATH]; LPCSTR use; HANDLE h; WCHAR w[MAX_PATH];
    if (kex_gate_modern()) return kex_CreateFileW(name, acc, sh, sa, disp, fl, tp);
    if (!NTCALLER || !w2a(name, a)) return p(name, acc, sh, sa, disp, fl, tp);
    use = kex_link_open_path(a, fl, t);
    if ((fl & FILE_FLAG_BACKUP_SEMANTICS) && (h = kex_dir_open(use, disp, fl))) return h;
    if (use == a) return p(name, acc, sh, sa, disp, fl & ~FILE_FLAG_OPEN_REPARSE_POINT, tp);
    a2w(use, w, MAX_PATH);
    return p(w, acc, sh, sa, disp, fl & ~FILE_FLAG_OPEN_REPARSE_POINT, tp);
}
BOOL KEXAPI kex_KexLink_CloseHandle(HANDLE h)
{
    if (kex_gate_modern()) return kex_CloseHandle(h);
    if (kex_dir_is(h)) kex_dir_close(h);
    return CloseHandle(h);
}
BOOL KEXAPI kex_KexLink_DeviceIoControl(HANDLE h, DWORD code, LPVOID in, DWORD nin, LPVOID out, DWORD nout, LPDWORD ret, LPOVERLAPPED ov)
{
    BOOL ok;
    if (kex_gate_modern()) return kex_DeviceIoControl(h, code, in, nin, out, nout, ret, ov);
    if (NTCALLER && kex_link_ioctl(h, code, in, nin, out, nout, ret, &ok)) return ok;
    return DeviceIoControl(h, code, in, nin, out, nout, ret, ov);
}
#define FWD1(api, T1) \
DWORD KEXAPI kex_KexLink_##api(T1 a) \
{ typedef DWORD (WINAPI *T)(T1); PREVF(T, #api); return (kex_gate_modern() || NTCALLER) ? (DWORD)kex_##api(a) : p(a); }
FWD1(GetFileAttributesA, LPCSTR)
FWD1(GetFileAttributesW, LPCWSTR)
FWD1(RemoveDirectoryA, LPCSTR)
FWD1(RemoveDirectoryW, LPCWSTR)
BOOL KEXAPI kex_KexLink_GetFileAttributesExA(LPCSTR n, GET_FILEEX_INFO_LEVELS l, LPVOID i)
{ typedef BOOL (WINAPI *T)(LPCSTR, GET_FILEEX_INFO_LEVELS, LPVOID); PREVF(T, "GetFileAttributesExA"); return (kex_gate_modern() || NTCALLER) ? kex_GetFileAttributesExA(n, l, i) : p(n, l, i); }
BOOL KEXAPI kex_KexLink_GetFileAttributesExW(LPCWSTR n, GET_FILEEX_INFO_LEVELS l, LPVOID i)
{ typedef BOOL (WINAPI *T)(LPCWSTR, GET_FILEEX_INFO_LEVELS, LPVOID); PREVF(T, "GetFileAttributesExW"); return (kex_gate_modern() || NTCALLER) ? kex_GetFileAttributesExW_0(n, l, i) : p(n, l, i); }
BOOLEAN KEXAPI kex_KexLink_CreateSymbolicLinkA(LPCSTR l, LPCSTR t, DWORD f) { return make_symlink(l, t, f); }
BOOLEAN KEXAPI kex_KexLink_CreateSymbolicLinkW(LPCWSTR l, LPCWSTR t, DWORD f) { return kex_CreateSymbolicLinkW(l, t, f); }

/* ---------------------------------------------------------------- CreateProcess (procspawn_ext.c)
 * The program file (lpApplicationName, or the first word of the command line) and the working folder are
 * translated; the rest of the command line is the program's business, as on NT. Returns a new command line
 * (HeapAlloc) or NULL when it stays. */
char *kex_link_proc_a(LPCSTR app, LPCSTR cmd, LPCSTR dir, char *abuf, char *dbuf, LPCSTR *app_out, LPCSTR *dir_out)
{
    char tok[MAX_PATH], t[MAX_PATH]; const char *s, *e; int n, q; char *nc;
    *app_out = app; *dir_out = dir;
    if (!kex_link_any()) return NULL;
    if (app && has_sep(app) && resolve(app, abuf, 1)) *app_out = abuf;
    if (dir && resolve(dir, dbuf, 1)) *dir_out = dbuf;
    if (app || !cmd) return NULL;
    s = cmd; while (*s == ' ' || *s == '\t') s++;
    q = *s == '"'; if (q) s++;
    for (e = s; *e && (q ? *e != '"' : (*e != ' ' && *e != '\t')); e++) ;
    n = (int)(e - s);
    if (n <= 0 || n >= MAX_PATH) return NULL;
    CopyMemory(tok, s, n); tok[n] = 0;
    if (!has_sep(tok) || !resolve(tok, t, 1)) return NULL;
    if (q && *e == '"') e++;
    if (!(nc = (char *)HeapAlloc(GetProcessHeap(), 0, lstrlenA(t) + lstrlenA(e) + 4))) return NULL;
    nc[0] = '"'; lstrcpyA(nc + 1, t); lstrcatA(nc, "\""); lstrcatA(nc, e);
    return nc;
}
WCHAR *kex_link_proc_w(LPCWSTR app, LPCWSTR cmd, LPCWSTR dir, WCHAR *abuf, WCHAR *dbuf, LPCWSTR *app_out, LPCWSTR *dir_out)
{
    char a[MAX_PATH], d[MAX_PATH], *c = NULL, ab[MAX_PATH], db[MAX_PATH], *nc; LPCSTR ao, dout; WCHAR *w = NULL; int n;
    *app_out = app; *dir_out = dir;
    if (!kex_link_any()) return NULL;
    if (app && !w2a(app, a)) return NULL;
    if (dir && !w2a(dir, d)) return NULL;
    if (cmd && !app) {
        n = WideCharToMultiByte(fcp(), 0, cmd, -1, NULL, 0, NULL, NULL);
        if (n <= 0 || !(c = (char *)HeapAlloc(GetProcessHeap(), 0, n))) return NULL;
        WideCharToMultiByte(fcp(), 0, cmd, -1, c, n, NULL, NULL);
    }
    nc = kex_link_proc_a(app ? a : NULL, c, dir ? d : NULL, ab, db, &ao, &dout);
    if (app && ao == ab) { a2w(ab, abuf, MAX_PATH); *app_out = abuf; }
    if (dir && dout == db) { a2w(db, dbuf, MAX_PATH); *dir_out = dbuf; }
    if (nc) {
        n = MultiByteToWideChar(fcp(), 0, nc, -1, NULL, 0);
        if (n > 0 && (w = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, n * sizeof(WCHAR)))) MultiByteToWideChar(fcp(), 0, nc, -1, w, n);
        HeapFree(GetProcessHeap(), 0, nc);
    }
    if (c) HeapFree(GetProcessHeap(), 0, c);
    return w;
}
