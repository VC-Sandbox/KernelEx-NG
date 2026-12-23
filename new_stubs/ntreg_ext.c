/*
 * ntreg_ext.c - NT native registry API on Windows 98 SE (KernelEx-NG).
 *
 * Chromium's chrome_elf.dll (and chrome.dll) talk to the registry through the native
 * NT calls: NtCreateKey / NtOpenKeyEx / NtQueryValueKey / NtSetValueKey / NtDeleteKey /
 * NtClose with object paths such as  \Registry\Machine\SOFTWARE\...  and
 * \Registry\User\<sid>\...  (prefix from RtlFormatCurrentUserKeyPath).
 *
 * Win98 has no object manager, so we translate:
 *   \Registry\Machine\...        -> HKEY_LOCAL_MACHINE\...
 *   \Registry\User\<KEX_CU_SID>  -> HKEY_CURRENT_USER   (the SID we hand out ourselves)
 *   \Registry\User\<other>\...   -> HKEY_USERS\<other>\...
 *   RootDirectory = key handle   -> relative to that key
 * and call Win98's own ANSI registry functions (RegOpenKeyExA ...), converting UTF-16 names
 * and REG_SZ / REG_EXPAND_SZ / REG_MULTI_SZ data with the ANSI code page.
 *
 * Key handles are the real Win98 HKEYs (so Reg*W on them keeps working). Every handle we
 * return is remembered in a small table together with its root and path: NtClose uses it to
 * tell keys from kernel objects, and NtDeleteKey needs the path because Win98 deletes by name.
 * Behaviour follows the documented NT semantics (MSDN / WDK headers): NtDeleteKey refuses a
 * key that still has subkeys (Win98's RegDeleteKeyA would delete the whole tree).
 */
#include "kexnt_common.h"
#include <string.h>

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } KUSTR;
typedef struct {                               /* OBJECT_ATTRIBUTES, x86 = 24 bytes */
    ULONG Length; HANDLE RootDirectory; KUSTR *ObjectName; ULONG Attributes;
    PVOID SecurityDescriptor, SecurityQualityOfService;
} KOBJATTR;

#define STATUS_BUFFER_OVERFLOW_K       ((NTSTATUS)0x80000005L)
#define STATUS_OBJECT_NAME_INVALID_K   ((NTSTATUS)0xC0000033L)
#define STATUS_OBJECT_NAME_NOT_FOUND_K ((NTSTATUS)0xC0000034L)
#define STATUS_OBJECT_PATH_NOT_FOUND_K ((NTSTATUS)0xC000003AL)
#define STATUS_ACCESS_DENIED_K2        ((NTSTATUS)0xC0000022L)
#define STATUS_CANNOT_DELETE_K         ((NTSTATUS)0xC0000121L)
#define STATUS_KEY_DELETED_K           ((NTSTATUS)0xC000017CL)
#define STATUS_UNSUCCESSFUL_K          ((NTSTATUS)0xC0000001L)

/* The "SID" our RtlFormatCurrentUserKeyPath reports for the current user (Win98 has none). */
static const WCHAR KEX_CU_SID[] = L"S-1-5-21-0-0-0-1000";

NTSTATUS kex_status_from_win32(DWORD e);       /* chrome_ext.c */

static void *xalloc(SIZE_T n) { return HeapAlloc(GetProcessHeap(), 0, n ? n : 1); }
static void  xfree(void *p)   { if (p) HeapFree(GetProcessHeap(), 0, p); }

/* ---------------------------------------------------------------- handle table */
typedef struct { HKEY h; HKEY root; char *path; BOOL deleted; } KEYENT;   /* path relative to root */
static KEYENT *g_keys;
static LONG    g_nkeys, g_capkeys;
static volatile LONG g_lock;

static void lock(void)   { kex_spin_acquire((volatile LONG *)&g_lock); }
static void unlock(void) { InterlockedExchange((LONG *)&g_lock, 0); }

static BOOL is_predef(HKEY h) { return ((ULONG_PTR)h & 0xFFFFFFF0UL) == 0x80000000UL; }

/* caller holds the lock */
static KEYENT *find_key(HKEY h)
{
    LONG i;
    for (i = 0; i < g_nkeys; i++) if (g_keys[i].h == h) return &g_keys[i];
    return NULL;
}

static BOOL add_key(HKEY h, HKEY root, const char *path)
{
    char *p; size_t n = strlen(path) + 1;
    if (!(p = xalloc(n))) return FALSE;
    memcpy(p, path, n);
    lock();
    {   KEYENT *e = find_key(h);                  /* a handle value Windows reused (the old key was closed with RegCloseKey) */
        if (e) { char *o = e->path; e->root = root; e->path = p; e->deleted = FALSE; unlock(); xfree(o); return TRUE; } }
    if (g_nkeys == g_capkeys) {
        LONG nc = g_capkeys ? g_capkeys * 2 : 32;
        KEYENT *nk = g_keys ? HeapReAlloc(GetProcessHeap(), 0, g_keys, nc * sizeof(KEYENT))
                            : HeapAlloc(GetProcessHeap(), 0, nc * sizeof(KEYENT));
        if (!nk) { unlock(); xfree(p); return FALSE; }
        g_keys = nk; g_capkeys = nc;
    }
    g_keys[g_nkeys].h = h; g_keys[g_nkeys].root = root; g_keys[g_nkeys].path = p; g_keys[g_nkeys].deleted = FALSE;
    g_nkeys++;
    unlock();
    return TRUE;
}

int kex_ntreg_known(HKEY h) { int r; lock(); r = find_key(h) != NULL; unlock(); return r; }   /* ntroute_ext.c (M5 S2) */

/* Remove h from the table; returns TRUE if it was ours. */
static BOOL remove_key(HKEY h)
{
    KEYENT *e; char *p = NULL;
    lock();
    if ((e = find_key(h)) != NULL) { p = e->path; *e = g_keys[--g_nkeys]; }
    unlock();
    if (!e) return FALSE;
    xfree(p);
    return TRUE;
}

/* Copy of the root/path of a tracked key (path allocated). */
static BOOL key_info(HKEY h, HKEY *root, char **path, BOOL *deleted)
{
    KEYENT *e; BOOL ok = FALSE;
    lock();
    if ((e = find_key(h)) != NULL) {
        size_t n = strlen(e->path) + 1;
        if ((*path = xalloc(n)) != NULL) {
            memcpy(*path, e->path, n); *root = e->root; if (deleted) *deleted = e->deleted; ok = TRUE;
        }
    }
    unlock();
    return ok;
}

static void mark_deleted(HKEY h)
{
    KEYENT *e;
    lock();
    if ((e = find_key(h)) != NULL) e->deleted = TRUE;
    unlock();
}

/* ---------------------------------------------------------------- strings */
static int wlen_ci_prefix(const WCHAR *s, int n, const char *pre)
{
    /* length of pre if s[0..n) starts with pre (ASCII, case-insensitive) followed by '\' or end */
    int i;
    for (i = 0; pre[i]; i++) {
        WCHAR c;
        if (i >= n) return -1;
        c = s[i]; if (c >= 'a' && c <= 'z') c -= 32;
        if (c != (WCHAR)(pre[i] >= 'a' && pre[i] <= 'z' ? pre[i] - 32 : pre[i])) return -1;
    }
    if (i < n && s[i] != '\\') return -1;
    return i;
}

static BOOL wsame_ci(const WCHAR *a, int n, const WCHAR *b)
{
    int i;
    for (i = 0; i < n; i++) {
        WCHAR x = a[i], y = b[i];
        if (!y) return FALSE;
        if (x >= 'a' && x <= 'z') x -= 32;
        if (y >= 'a' && y <= 'z') y -= 32;
        if (x != y) return FALSE;
    }
    return b[n] == 0;
}

/* UTF-16 (counted) -> ANSI, allocated, NUL terminated. */
static char *w2a(const WCHAR *w, int n)
{
    int m; char *a;
    if (n <= 0) { a = xalloc(1); if (a) a[0] = 0; return a; }
    m = WideCharToMultiByte(CP_ACP, 0, w, n, NULL, 0, NULL, NULL);
    if (m <= 0 || !(a = xalloc(m + 1))) return NULL;
    WideCharToMultiByte(CP_ACP, 0, w, n, a, m, NULL, NULL);
    a[m] = 0;
    return a;
}

static char *join_path(const char *a, const char *b)
{
    size_t la = strlen(a), lb = strlen(b);
    char *p = xalloc(la + lb + 2);
    if (!p) return NULL;
    memcpy(p, a, la);
    if (la && lb) p[la++] = '\\';
    memcpy(p + la, b, lb + 1);
    return p;
}

/* Strip leading/trailing/doubled backslashes in place. */
static void tidy_path(char *p)
{
    char *s = p, *d = p;
    while (*s == '\\') s++;
    while (*s) {
        if (*s == '\\' && (s[1] == '\\' || s[1] == 0)) { s++; continue; }
        *d++ = *s++;
    }
    *d = 0;
}

/*
 * Resolve OBJECT_ATTRIBUTES to (root predefined key, path relative to it).
 * Returns STATUS_SUCCESS and an allocated *path.
 */
static NTSTATUS resolve(const KOBJATTR *oa, HKEY *root, char **path)
{
    const WCHAR *w; int n; char *rel, *full;
    if (!oa) return STATUS_INVALID_PARAMETER;
    if (oa->ObjectName && oa->ObjectName->Buffer) { w = oa->ObjectName->Buffer; n = oa->ObjectName->Length / 2; }
    else { w = L""; n = 0; }

    if (oa->RootDirectory) {
        HKEY base = (HKEY)oa->RootDirectory; char *bpath; BOOL del = FALSE;
        if (n && w[0] == '\\') return STATUS_OBJECT_PATH_NOT_FOUND_K;      /* NT: must be relative */
        if (is_predef(base)) { *root = base; bpath = NULL; }
        else if (!key_info(base, root, &bpath, &del)) return STATUS_INVALID_HANDLE_K;
        if (del) { xfree(bpath); return STATUS_KEY_DELETED_K; }
        if (!(rel = w2a(w, n))) { xfree(bpath); return STATUS_NO_MEMORY_K; }
        full = join_path(bpath ? bpath : "", rel);
        xfree(bpath); xfree(rel);
        if (!full) return STATUS_NO_MEMORY_K;
        tidy_path(full);
        *path = full;
        return STATUS_SUCCESS;
    }

    {
        int k = wlen_ci_prefix(w, n, "\\REGISTRY");
        if (k < 0) return STATUS_OBJECT_PATH_NOT_FOUND_K;
        w += k; n -= k; if (n && *w == '\\') { w++; n--; }
        if ((k = wlen_ci_prefix(w, n, "MACHINE")) >= 0) {
            *root = HKEY_LOCAL_MACHINE;
        } else if ((k = wlen_ci_prefix(w, n, "USER")) >= 0) {
            int j;
            *root = HKEY_USERS;
            w += k; n -= k; if (n && *w == '\\') { w++; n--; }
            for (j = 0; j < n && w[j] != '\\'; j++) ;
            if (j && wsame_ci(w, j, KEX_CU_SID)) { *root = HKEY_CURRENT_USER; k = j; }
            else k = 0;                                   /* keep "<sid>\..." below HKEY_USERS */
        } else return STATUS_OBJECT_PATH_NOT_FOUND_K;
        w += k; n -= k;
    }
    if (!(full = w2a(w, n))) return STATUS_NO_MEMORY_K;
    tidy_path(full);
    *path = full;
    return STATUS_SUCCESS;
}

static NTSTATUS reg_status(LONG e)
{
    switch (e) {
    case ERROR_SUCCESS: return STATUS_SUCCESS;
    case ERROR_FILE_NOT_FOUND: case ERROR_BADKEY: return STATUS_OBJECT_NAME_NOT_FOUND_K;
    case ERROR_PATH_NOT_FOUND: return STATUS_OBJECT_PATH_NOT_FOUND_K;
    case ERROR_ACCESS_DENIED: return STATUS_ACCESS_DENIED_K2;
    case ERROR_INVALID_HANDLE: return STATUS_INVALID_HANDLE_K;
    case ERROR_KEY_DELETED: return STATUS_KEY_DELETED_K;
    case ERROR_MORE_DATA: return STATUS_BUFFER_OVERFLOW_K;
    case ERROR_OUTOFMEMORY: case ERROR_NOT_ENOUGH_MEMORY: return STATUS_NO_MEMORY_K;
    default: return kex_status_from_win32((DWORD)e);
    }
}

static REGSAM clean_sam(ACCESS_MASK a)
{
    a &= ~(KEY_WOW64_32KEY | KEY_WOW64_64KEY);
    if (a & (MAXIMUM_ALLOWED | GENERIC_ALL)) return KEY_ALL_ACCESS;
    return a ? a : KEY_READ;
}

/* ---------------------------------------------------------------- keys */
BOOL kex_tok_check_fixed(int kind, DWORD desired);   /* token_ext.c (M5 S1): registry = kind 7 */
NTSTATUS KEXAPI kex_NtOpenKeyEx(PHANDLE out, ACCESS_MASK access, KOBJATTR *oa, ULONG options)
{
    HKEY root, h; char *path; NTSTATUS s; LONG e;
    if (!out) return STATUS_INVALID_PARAMETER;
    *out = NULL;
    if (!kex_tok_check_fixed(7, access & ~0x300UL)) return (NTSTATUS)0xC0000022L;   /* STATUS_ACCESS_DENIED */
    if ((s = resolve(oa, &root, &path)) != STATUS_SUCCESS) return s;
    e = RegOpenKeyExA(root, path, 0, clean_sam(access), &h);
    if (e == ERROR_SUCCESS) {
        if (!add_key(h, root, path)) { RegCloseKey(h); xfree(path); return STATUS_NO_MEMORY_K; }
        *out = (HANDLE)h;
    }
    xfree(path);
    return reg_status(e);
}

NTSTATUS KEXAPI kex_NtOpenKey(PHANDLE out, ACCESS_MASK access, KOBJATTR *oa)
{
    return kex_NtOpenKeyEx(out, access, oa, 0);
}

NTSTATUS KEXAPI kex_NtCreateKey(PHANDLE out, ACCESS_MASK access, KOBJATTR *oa, ULONG title,
                                KUSTR *cls, ULONG options, PULONG disposition)
{
    HKEY root, h; char *path; NTSTATUS s; LONG e; DWORD disp = REG_OPENED_EXISTING_KEY;
    if (!out) return STATUS_INVALID_PARAMETER;
    *out = NULL;
    if (!kex_tok_check_fixed(7, (access & ~0x300UL) | KEY_CREATE_SUB_KEY)) return (NTSTATUS)0xC0000022L;   /* M5 S1 */
    if ((s = resolve(oa, &root, &path)) != STATUS_SUCCESS) return s;
    if (!path[0]) e = RegOpenKeyExA(root, NULL, 0, clean_sam(access), &h);   /* the root itself */
    else {
        e = RegOpenKeyExA(root, path, 0, clean_sam(access), &h);
        if (e != ERROR_SUCCESS) {
            /* NT creates only the last component: the parent must already exist. */
            char *slash = strrchr(path, '\\');
            if (slash) {
                HKEY ph; LONG pe;
                *slash = 0; pe = RegOpenKeyExA(root, path, 0, KEY_READ, &ph); *slash = '\\';
                if (pe != ERROR_SUCCESS) { xfree(path); return STATUS_OBJECT_NAME_NOT_FOUND_K; }
                RegCloseKey(ph);
            }
            e = RegCreateKeyExA(root, path, 0, NULL, REG_OPTION_NON_VOLATILE, clean_sam(access), NULL, &h, &disp);
            if (e == ERROR_SUCCESS) disp = REG_CREATED_NEW_KEY;
        }
    }
    if (e == ERROR_SUCCESS) {
        if (!add_key(h, root, path)) { RegCloseKey(h); xfree(path); return STATUS_NO_MEMORY_K; }
        *out = (HANDLE)h;
        if (disposition) *disposition = disp;
    }
    xfree(path);
    return reg_status(e);
}

NTSTATUS KEXAPI kex_NtDeleteKey(HANDLE key)
{
    HKEY root; char *path; BOOL del; DWORD nsub = 0; LONG e;
    if (!key_info((HKEY)key, &root, &path, &del)) return STATUS_INVALID_HANDLE_K;
    if (del) { xfree(path); return STATUS_KEY_DELETED_K; }
    if (!path[0]) { xfree(path); return STATUS_CANNOT_DELETE_K; }               /* a hive root */
    e = RegQueryInfoKeyA((HKEY)key, NULL, NULL, NULL, &nsub, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    if (e == ERROR_SUCCESS && nsub) { xfree(path); return STATUS_CANNOT_DELETE_K; }  /* NT: no subkeys allowed */
    e = RegDeleteKeyA(root, path);
    xfree(path);
    if (e == ERROR_SUCCESS) mark_deleted((HKEY)key);
    return reg_status(e);
}

NTSTATUS KEXAPI kex_NtFlushKey(HANDLE key)
{
    return reg_status(RegFlushKey((HKEY)key));
}

/* ---------------------------------------------------------------- values */
static BOOL is_str_type(DWORD t) { return t == REG_SZ || t == REG_EXPAND_SZ || t == REG_MULTI_SZ; }

/* Value name -> ANSI ("" = default value). */
static char *value_name(const KUSTR *n)
{
    return w2a(n && n->Buffer ? n->Buffer : L"", n && n->Buffer ? n->Length / 2 : 0);
}

/*
 * Read a value; for string types returns UTF-16 data (always terminated: one NUL for SZ,
 * two for MULTI_SZ, as NT stores them when written by Win32 callers).
 */
static NTSTATUS read_value(HKEY h, const char *name, DWORD *type, BYTE **data, DWORD *len)
{
    DWORD t = 0, sz = 0; BYTE *a; LONG e;
    e = RegQueryValueExA(h, name, NULL, &t, NULL, &sz);
    if (e != ERROR_SUCCESS && e != ERROR_MORE_DATA) return reg_status(e);
    if (!(a = xalloc(sz + 2))) return STATUS_NO_MEMORY_K;
    e = RegQueryValueExA(h, name, NULL, &t, a, &sz);
    if (e != ERROR_SUCCESS) { xfree(a); return reg_status(e); }
    if (is_str_type(t)) {
        int n = (int)sz, wn; WCHAR *w; int need = (t == REG_MULTI_SZ) ? 2 : 1;
        while (n > 0 && a[n - 1] == 0) n--;                           /* strip terminators, re-add below */
        wn = n ? MultiByteToWideChar(CP_ACP, 0, (char *)a, n, NULL, 0) : 0;
        if (n && wn <= 0) { xfree(a); return STATUS_UNSUCCESSFUL_K; }
        if (!(w = xalloc((wn + need) * sizeof(WCHAR)))) { xfree(a); return STATUS_NO_MEMORY_K; }
        if (wn) MultiByteToWideChar(CP_ACP, 0, (char *)a, n, w, wn);
        w[wn] = 0; if (need == 2) w[wn + 1] = 0;
        if (t == REG_MULTI_SZ && wn == 0) need = 1;                   /* empty multi-sz = one NUL */
        xfree(a);
        *data = (BYTE *)w; *len = (wn + need) * sizeof(WCHAR);
    } else { *data = a; *len = sz; }
    *type = t;
    return STATUS_SUCCESS;
}

/* KEY_VALUE_INFORMATION_CLASS */
#define KVBasic   0
#define KVFull    1
#define KVPartial 2
#define KVFullA64 3
#define KVPartA64 4

NTSTATUS KEXAPI kex_NtQueryValueKey(HANDLE key, KUSTR *vname, ULONG cls, PVOID buf, ULONG len, PULONG retlen)
{
    char *name; DWORD type = 0, dlen = 0; BYTE *data = NULL; NTSTATUS s;
    ULONG nbytes = (vname && vname->Buffer) ? vname->Length : 0;
    ULONG fixed, need, doff = 0;
    BOOL del = FALSE; HKEY r; char *p;

    if (retlen) *retlen = 0;
    if (cls > KVPartA64) return STATUS_INVALID_INFO_CLASS;
    if (key_info((HKEY)key, &r, &p, &del)) { xfree(p); if (del) return STATUS_KEY_DELETED_K; }
    if (!(name = value_name(vname))) return STATUS_NO_MEMORY_K;
    s = read_value((HKEY)key, name, &type, &data, &dlen);
    xfree(name);
    if (s != STATUS_SUCCESS) return s;

    switch (cls) {
    case KVBasic:   fixed = 12; need = fixed + nbytes; break;                 /* TitleIndex Type NameLength Name[] */
    case KVFull: case KVFullA64:                                              /* + DataOffset DataLength */
        fixed = 20;
        doff = fixed + nbytes;
        doff = (cls == KVFullA64) ? ((doff + 7) & ~7UL) : ((doff + 3) & ~3UL);
        need = doff + dlen; break;
    case KVPartA64: fixed = 8;  need = fixed + dlen; break;                    /* Type DataLength Data[] (8-aligned) */
    default:        fixed = 12; need = fixed + dlen; break;                    /* TitleIndex Type DataLength Data[] */
    }
    if (retlen) *retlen = need;
    if (len < fixed || !buf) { xfree(data); return STATUS_BUFFER_TOO_SMALL; }

    {
        ULONG *u = (ULONG *)buf; BYTE *b = (BYTE *)buf;
        switch (cls) {
        case KVBasic:
            u[0] = 0; u[1] = type; u[2] = nbytes;
            if (len < need) { xfree(data); return STATUS_BUFFER_OVERFLOW_K; }
            if (nbytes) memcpy(b + 12, vname->Buffer, nbytes);
            break;
        case KVFull: case KVFullA64:
            u[0] = 0; u[1] = type; u[2] = doff; u[3] = dlen; u[4] = nbytes;
            if (len < need) { xfree(data); return STATUS_BUFFER_OVERFLOW_K; }
            if (nbytes) memcpy(b + 20, vname->Buffer, nbytes);
            if (doff > fixed + nbytes) memset(b + fixed + nbytes, 0, doff - fixed - nbytes);
            if (dlen) memcpy(b + doff, data, dlen);
            break;
        case KVPartA64:
            u[0] = type; u[1] = dlen;
            if (len < need) { xfree(data); return STATUS_BUFFER_OVERFLOW_K; }
            if (dlen) memcpy(b + 8, data, dlen);
            break;
        default:
            u[0] = 0; u[1] = type; u[2] = dlen;
            if (len < need) { xfree(data); return STATUS_BUFFER_OVERFLOW_K; }
            if (dlen) memcpy(b + 12, data, dlen);
            break;
        }
    }
    xfree(data);
    return STATUS_SUCCESS;
}

NTSTATUS KEXAPI kex_NtSetValueKey(HANDLE key, KUSTR *vname, ULONG title, ULONG type, PVOID data, ULONG size)
{
    char *name, *a = NULL; const BYTE *src = data; DWORD n = size; LONG e;
    BOOL del = FALSE; HKEY r; char *p;
    if (key_info((HKEY)key, &r, &p, &del)) { xfree(p); if (del) return STATUS_KEY_DELETED_K; }
    if (!(name = value_name(vname))) return STATUS_NO_MEMORY_K;
    if (is_str_type(type) && data) {
        int wn = (int)(size / 2), m;
        const WCHAR *w = (const WCHAR *)data;
        while (wn > 0 && w[wn - 1] == 0) wn--;                       /* re-terminate in ANSI */
        m = wn ? WideCharToMultiByte(CP_ACP, 0, w, wn, NULL, 0, NULL, NULL) : 0;
        if (wn && m <= 0) { xfree(name); return STATUS_INVALID_PARAMETER; }
        if (!(a = xalloc(m + 2))) { xfree(name); return STATUS_NO_MEMORY_K; }
        if (m) WideCharToMultiByte(CP_ACP, 0, w, wn, a, m, NULL, NULL);
        a[m] = 0; a[m + 1] = 0;
        n = m + ((type == REG_MULTI_SZ && m) ? 2 : 1);
        src = (const BYTE *)a;
    }
    e = RegSetValueExA((HKEY)key, name, 0, type, src, n);
    xfree(a); xfree(name);
    return reg_status(e);
}

NTSTATUS KEXAPI kex_NtDeleteValueKey(HANDLE key, KUSTR *vname)
{
    char *name; LONG e;
    if (!(name = value_name(vname))) return STATUS_NO_MEMORY_K;
    e = RegDeleteValueA((HKEY)key, name);
    xfree(name);
    return reg_status(e);
}

/* ---------------------------------------------------------------- handles */
NTSTATUS KEXAPI kex_NtClose(HANDLE h)
{
    void kex_section_forget(HANDLE h);
    if (h == (HANDLE)(ULONG_PTR)0xCAFE) return STATUS_SUCCESS;   /* token placeholder (sec_ext.c, nttoken_ext.c) */
    { BOOL kex_alias_is_dev(HANDLE h); if (kex_alias_is_dev(h)) return STATUS_INVALID_HANDLE_K; }   /* build NEXT, shm_ext.c */
    kex_section_forget(h);                                        /* shm_ext.c */
    { void kex_imgsec_forget(HANDLE s); kex_imgsec_forget(h); }   /* build 215 */
    if (remove_key((HKEY)h)) return reg_status(RegCloseKey((HKEY)h));
    if (is_predef((HKEY)h)) return STATUS_SUCCESS;
    if (CloseHandle(h)) return STATUS_SUCCESS;
    return STATUS_INVALID_HANDLE_K;
}

/* \REGISTRY\USER\<sid> for the current user; free with RtlFreeUnicodeString (process heap). */
NTSTATUS KEXAPI kex_RtlFormatCurrentUserKeyPath(KUSTR *out)
{
    static const WCHAR pre[] = L"\\REGISTRY\\USER\\";
    size_t a = sizeof(pre) / 2 - 1, b = sizeof(KEX_CU_SID) / 2 - 1;
    WCHAR *w;
    if (!out) return STATUS_INVALID_PARAMETER;
    if (!(w = xalloc((a + b + 1) * sizeof(WCHAR)))) return STATUS_NO_MEMORY_K;
    memcpy(w, pre, a * 2); memcpy(w + a, KEX_CU_SID, (b + 1) * 2);
    out->Buffer = w; out->Length = (USHORT)((a + b) * 2); out->MaximumLength = (USHORT)((a + b + 1) * 2);
    return STATUS_SUCCESS;
}

/* RtlOpenCurrentUser: a handle to HKEY_CURRENT_USER usable with the calls above. */
NTSTATUS KEXAPI kex_RtlOpenCurrentUser(ACCESS_MASK access, PHANDLE out)
{
    HKEY h; LONG e;
    if (!out) return STATUS_INVALID_PARAMETER;
    *out = NULL;
    e = RegOpenKeyExA(HKEY_CURRENT_USER, NULL, 0, clean_sam(access), &h);
    if (e == ERROR_SUCCESS) {
        if (!add_key(h, HKEY_CURRENT_USER, "")) { RegCloseKey(h); return STATUS_NO_MEMORY_K; }
        *out = (HANDLE)h;
    }
    return reg_status(e);
}

/* ---------------------------------------------------------------- HKEY_PERFORMANCE_DATA (build 142)
 * Windows 98 has no performance-data key: RegQueryValueEx on HKEY_PERFORMANCE_DATA fails with ERROR_BADKEY (1010).
 * .NET's PerformanceCounterCategory.Exists reads it (PerformanceMonitor.GetData) and threw Win32Exception "The
 * configuration registry key is invalid" - WF's WorkflowRuntime.StartRuntime always does (probe dotnet/wf.cs). In
 * programs KernelEx runs as NT the key answers as an NT system with no performance objects: the counter name tables
 * hold only NT's first pair (1 -> last index), and every data query returns a PERF_DATA_BLOCK with no object types.
 * Every other key, and every Windows 98 program, goes to the previous implementation unchanged. */
LONG kex_gate_decide(void);   /* gate_ext.c: 1 Windows 9x program, 2 modern */
FARPROC kex_prev_impl(const char *dll, const char *name);   /* gdiguard_ext.c */
typedef struct {
    WCHAR Signature[4]; DWORD LittleEndian, Version, Revision, TotalByteLength, HeaderLength, NumObjectTypes; LONG DefaultObject;
    SYSTEMTIME SystemTime; LARGE_INTEGER PerfTime, PerfFreq, PerfTime100nSec; DWORD SystemNameLength, SystemNameOffset;
} K_PERF_DATA_BLOCK;
static BOOL wpfx(LPCWSTR s, const char *p) { for (; *p; s++, p++) if (!s || (*s | 0x20) != (*p | 0x20)) return FALSE; return TRUE; }
static BOOL wpfx_a_tail(const char *s, const char *tail)             /* s ends with tail, case-insensitive */
{
    int ls = lstrlenA(s), lt = lstrlenA(tail);
    return ls >= lt && !lstrcmpiA(s + ls - lt, tail);
}
/* build 142: .NET's own counter categories (Performance\Library = netfxperf.dll, as PerformanceCounterCategory.Create and
 * WF's PerformanceCounterInstaller register them). On NT, lodctr / LoadPerfCounterTextStrings gives such a category its
 * name indexes (First Counter ...) and puts its names into the system tables; Windows 98 has neither, and .NET only
 * treats a category as custom (writable counters) when First Counter exists (probe dotnet/perfctr.cs: Library ok,
 * First Counter missing -> IsCustomCategory false -> WF's WorkflowRuntime.StartRuntime threw "not a custom counter").
 * Here, once per process: every such category without indexes gets them (as lodctr would, stable: written to its
 * key, the next free one kept in HKLM\Software\KernelEx\KexNG\PerfNextIndex), its names go into the Counter/Explain
 * tables, and the data block describes it (object type + counter definitions, no values: .NET's writers keep those in
 * shared memory, as on NT). */
#define PC_MAX 32
#define PC_MAXN 64
typedef struct { WCHAR name[128]; DWORD first; int n, multi; WCHAR cn[PC_MAXN][64]; DWORD ct[PC_MAXN]; } PCAT;
static PCAT g_pc[PC_MAX]; static int g_npc; static DWORD g_plast = 1847; static volatile LONG g_pscan;
static int ms_parse(HKEY k, const char *val, WCHAR out[][64], int max)   /* REG_MULTI_SZ (ANSI) or .reg hex: UTF-16 */
{
    BYTE buf[8192]; DWORD t = 0, n = sizeof(buf) - 4; int c = 0; const BYTE *p;
    if (RegQueryValueExA(k, val, NULL, &t, buf, &n) != ERROR_SUCCESS) return 0;
    buf[n] = buf[n + 1] = buf[n + 2] = buf[n + 3] = 0;
    if (t == REG_BINARY) {
        const WCHAR *w = (const WCHAR *)buf;
        while (*w && c < max) { { int q = 0; while (w[q] && q < 63) { out[c][q] = w[q]; q++; } out[c][q] = 0; c++; while (*w) w++; w++; } }
    } else for (p = buf; *p && c < max; p += lstrlenA((const char *)p) + 1) MultiByteToWideChar(CP_ACP, 0, (const char *)p, -1, out[c++], 64);
    return c;
}
static void perf_scan(void)
{
    HKEY svc, k, kx; char sub[256], path[300]; DWORD i, sl, t, v, n, next = 2000;
    if (InterlockedExchange((LONG *)&g_pscan, 1)) return;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_ALL_ACCESS, &kx) != ERROR_SUCCESS) kx = NULL;
    n = sizeof(v); if (kx && RegQueryValueExA(kx, "PerfNextIndex", NULL, &t, (BYTE *)&v, &n) == ERROR_SUCCESS && t == REG_DWORD && v >= 2000) next = v;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services", 0, KEY_READ, &svc) == ERROR_SUCCESS) {
        for (i = 0; g_npc < PC_MAX; i++) {
            char lib[MAX_PATH]; PCAT *c = &g_pc[g_npc]; WCHAR types[PC_MAXN][64]; int k2, nt;
            sl = sizeof(sub); if (RegEnumKeyExA(svc, i, sub, &sl, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
            lstrcpyA(path, sub); lstrcatA(path, "\\Performance");
            if (RegOpenKeyExA(svc, path, 0, KEY_ALL_ACCESS, &k) != ERROR_SUCCESS) continue;
            n = sizeof(lib); lib[0] = 0;
            if (RegQueryValueExA(k, "Library", NULL, &t, (BYTE *)lib, &n) != ERROR_SUCCESS || !wpfx_a_tail(lib, "netfxperf.dll")) { RegCloseKey(k); continue; }
            ZeroMemory(c, sizeof(*c));
            MultiByteToWideChar(CP_ACP, 0, sub, -1, c->name, 128);
            c->n = ms_parse(k, "Counter Names", c->cn, PC_MAXN);
            nt = ms_parse(k, "Counter Types", types, PC_MAXN);
            for (k2 = 0; k2 < c->n; k2++) { DWORD x = 0; const WCHAR *w = k2 < nt ? types[k2] : L"65536"; for (; *w >= L'0' && *w <= L'9'; w++) x = x * 10 + (*w - L'0'); c->ct[k2] = x; }
            n = sizeof(v); c->multi = RegQueryValueExA(k, "IsMultiInstance", NULL, &t, (BYTE *)&v, &n) == ERROR_SUCCESS && v;
            n = sizeof(v);
            if (RegQueryValueExA(k, "First Counter", NULL, &t, (BYTE *)&v, &n) == ERROR_SUCCESS && t == REG_DWORD && v) c->first = v;
            else {                                                    /* what lodctr would do: indexes, written to the key */
                DWORD f = next, fh = next + 1, l = next + 2 * c->n, lh = l + 1;
                RegSetValueExA(k, "First Counter", 0, REG_DWORD, (BYTE *)&f, 4); RegSetValueExA(k, "First Help", 0, REG_DWORD, (BYTE *)&fh, 4);
                RegSetValueExA(k, "Last Counter", 0, REG_DWORD, (BYTE *)&l, 4); RegSetValueExA(k, "Last Help", 0, REG_DWORD, (BYTE *)&lh, 4);
                c->first = f; next = lh + 1;
                if (kx) RegSetValueExA(kx, "PerfNextIndex", 0, REG_DWORD, (BYTE *)&next, 4);
            }
            if (c->first + 2 * c->n + 1 > g_plast) g_plast = c->first + 2 * c->n + 1;
            RegCloseKey(k); g_npc++;
        }
        RegCloseKey(svc);
    }
    if (kx) RegCloseKey(kx);
}
static DWORD ms_put(WCHAR *o, DWORD idx, const WCHAR *s)            /* "idx\0s\0", returns WCHARs written */
{
    WCHAR num[16]; int k = 0, j; DWORD x = idx, w;
    do { num[k++] = (WCHAR)(L'0' + x % 10); x /= 10; } while (x);
    for (j = 0; j < k; j++) o[j] = num[k - 1 - j];
    o[k] = 0; w = (DWORD)k + 1;
    { DWORD q = 0; while (s[q]) { o[w + q] = s[q]; q++; } o[w + q] = 0; w += q + 1; }
    return w;
}
static LONG perf_reply(const void *src, DWORD n, DWORD rtype, LPDWORD type, LPBYTE data, LPDWORD cb)
{
    if (type) *type = rtype;
    /* a size query (no buffer) of a name table succeeds with the size, as NT's; .NET reads the type from it and decodes
     * the REG_MULTI_SZ - answered ERROR_MORE_DATA it kept the raw bytes and failed (string[] cast, probe perfctr.cs) */
    if (!data && rtype == REG_MULTI_SZ) { *cb = n; return ERROR_SUCCESS; }
    if (!data || *cb < n) { *cb = n; return ERROR_MORE_DATA; }
    memcpy(data, src, n); *cb = n; return ERROR_SUCCESS;
}
typedef struct { DWORD TotalByteLength, DefinitionLength, HeaderLength, ObjectNameTitleIndex; LPWSTR ObjectNameTitle; DWORD ObjectHelpTitleIndex;
                 LPWSTR ObjectHelpTitle; DWORD DetailLevel, NumCounters; LONG DefaultCounter, NumInstances; DWORD CodePage;
                 LARGE_INTEGER PerfTime, PerfFreq; } K_PERF_OBJECT_TYPE;
typedef struct { DWORD ByteLength, CounterNameTitleIndex; LPWSTR CounterNameTitle; DWORD CounterHelpTitleIndex; LPWSTR CounterHelpTitle;
                 LONG DefaultScale; DWORD DetailLevel, CounterType, CounterSize, CounterOffset; } K_PERF_COUNTER_DEFINITION;
static BOOL wants(LPCWSTR q, DWORD idx)                              /* "Global", or idx in a space-separated list */
{
    DWORD x;
    if (!q || wpfx(q, "global")) return TRUE;
    while (*q) {
        while (*q == L' ') q++;
        for (x = 0; *q >= L'0' && *q <= L'9'; q++) x = x * 10 + (*q - L'0');
        if (x && x == idx) return TRUE;
        while (*q && *q != L' ') q++;
    }
    return FALSE;
}
static LONG perf_query(LPCWSTR name, LPDWORD type, LPBYTE data, LPDWORD cb)
{
    LONG r; int i, j;
    if (!cb) return ERROR_INVALID_PARAMETER;
    perf_scan();
    if (name && (wpfx(name, "counter") || wpfx(name, "explain") || wpfx(name, "help"))) {
        int help = !wpfx(name, "counter"); DWORD n = 64; WCHAR *o, *w; WCHAR last[16];
        for (i = 0; i < g_npc; i++) n += 2 * (g_pc[i].n + 1) * 80;
        if (!(o = (WCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n * sizeof(WCHAR)))) return ERROR_OUTOFMEMORY;
        w = o; { DWORD x = g_plast, k = 0, t2; WCHAR tmp[16]; do { tmp[k++] = (WCHAR)(L'0' + x % 10); x /= 10; } while (x); for (t2 = 0; t2 < k; t2++) last[t2] = tmp[k - 1 - t2]; last[k] = 0; }
        w += ms_put(w, 1, last);
        for (i = 0; i < g_npc; i++) {
            w += ms_put(w, g_pc[i].first + help, g_pc[i].name);
            for (j = 0; j < g_pc[i].n; j++) w += ms_put(w, g_pc[i].first + help + 2 * (j + 1), g_pc[i].cn[j]);
        }
        *w++ = 0;
        r = perf_reply(o, (DWORD)((w - o) * sizeof(WCHAR)), REG_MULTI_SZ, type, data, cb);
        HeapFree(GetProcessHeap(), 0, o);
        return r;
    } else {
        DWORD hdr = (sizeof(K_PERF_DATA_BLOCK) + 2 * (MAX_COMPUTERNAME_LENGTH + 8) + 7) & ~7UL, total = hdr, nobj = 0; BYTE *buf, *at;
        K_PERF_DATA_BLOCK *b; char cn[MAX_COMPUTERNAME_LENGTH + 1]; DWORD cl = sizeof(cn); int wl, sel[PC_MAX];
        for (i = 0; i < g_npc; i++) {
            sel[i] = !(name && wpfx(name, "costly")) && wants(name, g_pc[i].first);
            if (sel[i]) { total += (sizeof(K_PERF_OBJECT_TYPE) + g_pc[i].n * sizeof(K_PERF_COUNTER_DEFINITION) + 8 + 8 * g_pc[i].n + 7) & ~7UL; nobj++; }
        }
        if (!(buf = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, total + 64))) return ERROR_OUTOFMEMORY;
        b = (K_PERF_DATA_BLOCK *)buf;
        b->Signature[0] = L'P'; b->Signature[1] = L'E'; b->Signature[2] = L'R'; b->Signature[3] = L'F';
        b->LittleEndian = 1; b->Version = 1; b->Revision = 1; b->HeaderLength = hdr; b->NumObjectTypes = nobj; b->DefaultObject = 238;
        GetSystemTime(&b->SystemTime); QueryPerformanceCounter(&b->PerfTime); QueryPerformanceFrequency(&b->PerfFreq);
        GetSystemTimeAsFileTime((FILETIME *)&b->PerfTime100nSec);
        if (!GetComputerNameA(cn, &cl)) lstrcpyA(cn, "COMPUTER");
        wl = MultiByteToWideChar(CP_ACP, 0, cn, -1, (WCHAR *)(buf + sizeof(*b)), MAX_COMPUTERNAME_LENGTH + 4);
        b->SystemNameOffset = sizeof(*b); b->SystemNameLength = (DWORD)(wl > 0 ? wl : 1) * 2;
        at = buf + hdr;
        for (i = 0; i < g_npc; i++) {
            K_PERF_OBJECT_TYPE *o = (K_PERF_OBJECT_TYPE *)at; K_PERF_COUNTER_DEFINITION *d; DWORD off = 8, blk;
            if (!sel[i]) continue;
            o->HeaderLength = sizeof(*o); o->DefinitionLength = sizeof(*o) + g_pc[i].n * sizeof(K_PERF_COUNTER_DEFINITION);
            o->ObjectNameTitleIndex = g_pc[i].first; o->ObjectHelpTitleIndex = g_pc[i].first + 1; o->DetailLevel = 100; /* PERF_DETAIL_NOVICE */
            o->NumCounters = (DWORD)g_pc[i].n; o->DefaultCounter = 0; o->NumInstances = g_pc[i].multi ? 0 : -1;     /* PERF_NO_INSTANCES */
            o->PerfTime = b->PerfTime; o->PerfFreq = b->PerfFreq;
            d = (K_PERF_COUNTER_DEFINITION *)(at + sizeof(*o));
            for (j = 0; j < g_pc[i].n; j++, d++) {
                DWORD sz = (g_pc[i].ct[j] & 0x300) == 0x100 ? 8 : 4;   /* PERF_SIZE_LARGE */
                d->ByteLength = sizeof(*d); d->CounterNameTitleIndex = g_pc[i].first + 2 * (j + 1); d->CounterHelpTitleIndex = d->CounterNameTitleIndex + 1;
                d->DetailLevel = 100; d->CounterType = g_pc[i].ct[j]; d->CounterSize = sz;
                if (sz == 8) off = (off + 7) & ~7UL;
                d->CounterOffset = off; off += sz;
            }
            blk = (off + 7) & ~7UL;
            if (!g_pc[i].multi) *(DWORD *)(at + o->DefinitionLength) = blk;   /* PERF_COUNTER_BLOCK.ByteLength, values 0 */
            o->TotalByteLength = (o->DefinitionLength + (g_pc[i].multi ? 0 : blk) + 7) & ~7UL;
            at += o->TotalByteLength;
        }
        b->TotalByteLength = (DWORD)(at - buf);
        r = perf_reply(buf, b->TotalByteLength, REG_BINARY, type, data, cb);
        HeapFree(GetProcessHeap(), 0, buf);
        return r;
    }
}
int kex_drvver_value(HKEY h, LPCWSTR name, LPDWORD type, LPBYTE data, LPDWORD cb, LONG *r);   /* dispdev_ext.c */
typedef LONG (WINAPI *T_RQVW)(HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
LONG KEXAPI kex_RegQueryValueExW(HKEY h, LPCWSTR name, LPDWORD res, LPDWORD type, LPBYTE data, LPDWORD cb)
{
    static T_RQVW f;
    if (h == HKEY_PERFORMANCE_DATA && kex_gate_decide() == 2) return perf_query(name, type, data, cb);
    if (!f) f = (T_RQVW)(void *)kex_prev_impl("ADVAPI32.DLL", "RegQueryValueExW");
    if (!f || (void *)f == (void *)kex_RegQueryValueExW) return ERROR_CALL_NOT_IMPLEMENTED;
    {   LONG r = f(h, name, res, type, data, cb), r2;
        if (r == ERROR_FILE_NOT_FOUND && kex_drvver_value(h, name, type, data, cb, &r2)) return r2;   /* build 208 */
        return r; }
}

/* ---------------------------------------------------------------- RegQueryValueW (build NEXT)
 * The default value of a key or of a subkey. KernelEx passed this to the Unicode layer (UNICOWS.DLL), which allocates
 * *cb bytes on the stack even when data is NULL - where *cb is output only and may hold anything. Word 2010 asks
 * this way for "{class}\\Implemented Categories\\{category}" with an unset *cb when a clip is inserted: *cb was a stack
 * address, the allocation ran off the stack (exception C00000FD) and Word ended. As on NT: a key without a default
 * value gives an empty string, not an error. */
LONG KEXAPI kex_RegOpenKeyExW(HKEY k, LPCWSTR sub, DWORD opt, REGSAM sam, PHKEY out);   /* token_ext.c */
LONG KEXAPI kex_RegQueryValueW(HKEY h, LPCWSTR sub, LPWSTR data, PLONG cb)
{
    HKEY k = h; DWORD n = data && cb ? (*cb > 0 ? (DWORD)*cb : 0) : 0, room = n, type = REG_SZ; LONG r;
    if (data && !cb) return ERROR_INVALID_PARAMETER;
    if (sub && *sub && (r = kex_RegOpenKeyExW(h, sub, 0, KEY_QUERY_VALUE, &k)) != ERROR_SUCCESS) return r;
    r = kex_RegQueryValueExW(k, NULL, NULL, &type, (LPBYTE)data, &n);
    if ((r == ERROR_SUCCESS || r == ERROR_MORE_DATA) && type != REG_SZ && type != REG_EXPAND_SZ) r = ERROR_INVALID_DATA;   /* as NT: a text or nothing */
    if (r == ERROR_FILE_NOT_FOUND) {
        n = sizeof(WCHAR); r = ERROR_SUCCESS;
        if (data) { if (room < n) r = ERROR_MORE_DATA; else *data = 0; }
    }
    if (k != h) RegCloseKey(k);
    if (cb && (r == ERROR_SUCCESS || r == ERROR_MORE_DATA)) *cb = (LONG)n;
    return r;
}

/* ---------------------------------------------------------------- RegDeleteKey (build 187)
 * NT deletes only a key without subkeys (RegDeleteKey: "The subkey to be deleted must not have subkeys";
 * ERROR_ACCESS_DENIED otherwise); Windows 98's RegDeleteKey deletes the key with everything below it. NT programs
 * rely on the refusal: a cleanup that deletes "its" key on the way up stops at the first one still in use.
 * After Office 2007 setup rolled back on Windows 98, HKEY_LOCAL_MACHINE\Software was gone but for three keys the
 * boot recreated (offline read of SYSTEM.DAT: 2727 reachable keys instead of 20265) and Windows 98 started its setup
 * wizard at every boot. Modern programs now get NT's answer; every refusal is noted in KEXCRASH (key, caller).
 * Windows' own DLLs (system folder: msi.dll of Windows Installer 2.0 deletes a product's key tree this way, error 1404
 * when refused) and RegDeleteTree / SHDeleteKey, which are meant to delete whole trees, keep Windows 98's behaviour. */
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
void kex_crashlog_text(const char *s);
/* refusals also go to %WINDIR%\\KEXREGDEL.LOG (KEXCRASH exists only for traced processes): which program relied on
 * Windows 98's whole-tree delete */
static void regdel_note(const char *line)
{
    char p[MAX_PATH], exe[MAX_PATH]; HANDLE h; DWORD w; SYSTEMTIME t; char ts[32];
    if (!GetWindowsDirectoryA(p, MAX_PATH - 16)) return;
    lstrcatA(p, "\\KEXREGDEL.LOG");
    h = CreateFileA(p, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    if (GetFileSize(h, NULL) > 256 * 1024) { CloseHandle(h); return; }
    SetFilePointer(h, 0, NULL, FILE_END);
    GetLocalTime(&t);
    ts[0] = '0' + t.wHour / 10; ts[1] = '0' + t.wHour % 10; ts[2] = ':'; ts[3] = '0' + t.wMinute / 10; ts[4] = '0' + t.wMinute % 10;
    ts[5] = ':'; ts[6] = '0' + t.wSecond / 10; ts[7] = '0' + t.wSecond % 10; ts[8] = ' '; ts[9] = 0;
    if (!GetModuleFileNameA(NULL, exe, MAX_PATH)) exe[0] = 0;
    WriteFile(h, ts, lstrlenA(ts), &w, NULL); WriteFile(h, exe, lstrlenA(exe), &w, NULL);
    WriteFile(h, " refused (has subkeys):", 23, &w, NULL); WriteFile(h, line, lstrlenA(line), &w, NULL);
    WriteFile(h, "\r\n", 2, &w, NULL);
    CloseHandle(h);
}
static BOOL caller_is_system(DWORD caller, char *mod, int cb)   /* a Windows DLL (system folder) keeps 98 semantics */
{
    MEMORY_BASIC_INFORMATION m; char sys[MAX_PATH]; int n;
    mod[0] = 0;
    if (!VirtualQuery((LPCVOID)(ULONG_PTR)caller, &m, sizeof(m)) || !m.AllocationBase) return FALSE;
    if (!GetModuleFileNameA((HMODULE)m.AllocationBase, mod, cb)) { mod[0] = 0; return FALSE; }
    n = (int)GetSystemDirectoryA(sys, sizeof(sys));
    if (n <= 0 || lstrlenA(mod) <= n || mod[n] != '\\') return FALSE;
    return CompareStringA(LOCALE_SYSTEM_DEFAULT, NORM_IGNORECASE, mod, n, sys, n) == CSTR_EQUAL;
}
static LONG nt_regdelete(HKEY k, LPCSTR sub, DWORD caller)
{
    HKEY t; DWORD nsub = 0;
    if (RegOpenKeyExA(k, sub ? sub : "", 0, KEY_READ, &t) == ERROR_SUCCESS) {
        LONG e = RegQueryInfoKeyA(t, NULL, NULL, NULL, &nsub, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
        RegCloseKey(t);
        if (e == ERROR_SUCCESS && nsub) {
            static LONG n; char mod[MAX_PATH]; BOOL sys = caller_is_system(caller, mod, sizeof(mod));
            if (InterlockedIncrement(&n) <= 200) {
                char line[2 * MAX_PATH + 64];
                kex_crashnote(sys ? "RegDeleteKey of a key with subkeys by a Windows DLL: whole tree (98) (root/handle, subkeys, caller)"
                                  : "RegDeleteKey refused as on NT: the key has subkeys (root/handle, subkeys, caller)",
                              (DWORD)(ULONG_PTR)k, nsub, caller, 0);
                lstrcpyA(line, "  key: "); lstrcpynA(line + 7, sub ? sub : "(itself)", MAX_PATH);
                lstrcatA(line, "  caller: "); lstrcatA(line, mod[0] ? mod : "?");
                kex_crashlog_text(line);
                if (!sys) regdel_note(line);
            }
            if (!sys) return ERROR_ACCESS_DENIED;
        }
    }
    return RegDeleteKeyA(k, sub);
}
static LONG nt_regdeleteW(HKEY k, LPCWSTR sub, DWORD caller)
{
    char a[MAX_PATH * 2];
    if (!sub) return ERROR_INVALID_PARAMETER;
    if (!WideCharToMultiByte(CP_ACP, 0, sub, -1, a, sizeof(a), NULL, NULL)) return ERROR_FILENAME_EXCED_RANGE;
    return nt_regdelete(k, a, caller);
}
/* M5: the exports are token_ext.c's (key access check), which call these */
LONG KEXAPI kexb_RegDeleteKeyA(HKEY k, LPCSTR sub)
{ return sub ? nt_regdelete(k, sub, (DWORD)(ULONG_PTR)__builtin_return_address(0)) : ERROR_INVALID_PARAMETER; }
LONG KEXAPI kexb_RegDeleteKeyW(HKEY k, LPCWSTR sub)
{ return nt_regdeleteW(k, sub, (DWORD)(ULONG_PTR)__builtin_return_address(0)); }
LONG KEXAPI kex_RegDeleteKeyExA(HKEY k, LPCSTR sub, REGSAM sam, DWORD res)
{ (void)sam; (void)res; return sub ? nt_regdelete(k, sub, (DWORD)(ULONG_PTR)__builtin_return_address(0)) : ERROR_INVALID_PARAMETER; }
LONG KEXAPI kex_RegDeleteKeyExW(HKEY k, LPCWSTR sub, REGSAM sam, DWORD res)
{ (void)sam; (void)res; return nt_regdeleteW(k, sub, (DWORD)(ULONG_PTR)__builtin_return_address(0)); }
