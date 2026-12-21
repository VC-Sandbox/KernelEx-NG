/*
 * setupapi_ext.c - the Unicode INF and cabinet functions of SETUPAPI for modern programs (build 132).
 *
 * Windows 98's SETUPAPI.DLL exports the W functions, but they fail with ERROR_CALL_NOT_IMPLEMENTED (120). Measured with
 * probes/infw.c on the .NET Framework 3.5 SP1 setup's setup.sdb (a UTF-16 INF): SetupOpenInfFileW -> INVALID_HANDLE_VALUE,
 * error 120; an ANSI copy of the same text opens with SetupOpenInfFileA (its "$Windows NT$" signature accepted) and
 * SetupFindFirstLineA/SetupGetStringFieldA read it. The setup's engine (SITSETUP.DLL, LoadSetupDatabase) loads
 * SETUPAPI and opens setup.sdb with SetupOpenInfFileW -> "The .sdb file is either missing, corrupt, or the signiture
 * portion is missing" and the setup stopped. Its other modules (setup.exe, vs_setup.dll, ...) use SetupIterateCabinetW.
 *
 * Here the W functions go through the A ones:
 *   SetupOpenInfFileW      a UTF-16 INF (FF FE) is opened from an ANSI copy in %TEMP% (deleted by SetupCloseInfFile);
 *                          any other file by its ANSI name
 *   SetupFindFirstLineW, SetupGetLineTextW, SetupGetStringFieldW   strings converted (CP_ACP); buffer rules as NT:
 *                          NULL buffer -> size only; too small -> ERROR_INSUFFICIENT_BUFFER, required size set
 *   SetupCloseInfFile      closes, removes the ANSI copy
 *   SetupIterateCabinetW   SetupIterateCabinetA with a callback that hands the program W notifications
 *                          (FILE_IN_CABINET_INFO, CABINET_INFO, FILEPATHS) and copies its target path back
 * Text that does not exist in the ANSI code page cannot pass through the A functions (as with every W->A layer).
 */
#include "kexnt_common.h"

void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);

typedef PVOID HINF_K;
typedef struct { PVOID Inf, CurrentInf; UINT Section, Line; } KINFCTX;
typedef HINF_K (WINAPI *T_OIA)(PCSTR, PCSTR, DWORD, PUINT);
typedef BOOL (WINAPI *T_FFLA)(HINF_K, PCSTR, PCSTR, KINFCTX *);
typedef BOOL (WINAPI *T_GLTA)(KINFCTX *, HINF_K, PCSTR, PCSTR, PSTR, DWORD, PDWORD);
typedef BOOL (WINAPI *T_GSFA)(KINFCTX *, DWORD, PSTR, DWORD, PDWORD);
typedef VOID (WINAPI *T_CIF)(HINF_K);
typedef UINT (CALLBACK *T_MSGW)(PVOID, UINT, UINT_PTR, UINT_PTR);
typedef BOOL (WINAPI *T_ICA)(PCSTR, DWORD, T_MSGW, PVOID);

static FARPROC sa(const char *name) { return kex_sysproc("SETUPAPI.DLL", name); }

/* W string -> new ANSI string (NULL stays NULL); free with HeapFree */
static char *a_dup(LPCWSTR w)
{
    int n; char *a;
    if (!w) return NULL;
    n = WideCharToMultiByte(CP_ACP, 0, w, -1, NULL, 0, NULL, NULL);
    if (n <= 0 || !(a = (char *)HeapAlloc(GetProcessHeap(), 0, n))) return NULL;
    WideCharToMultiByte(CP_ACP, 0, w, -1, a, n, NULL, NULL);
    return a;
}
static void a_free(char *a) { if (a) HeapFree(GetProcessHeap(), 0, a); }

/* ANSI result (with its terminating zero, na bytes) -> caller's W buffer under NT's size rules */
static BOOL put_w(const char *a, PWSTR buf, DWORD size, PDWORD req)
{
    int n = MultiByteToWideChar(CP_ACP, 0, a, -1, NULL, 0);
    if (n <= 0) n = 1;
    if (req) *req = (DWORD)n;
    if (!buf) { if (size) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; } SetLastError(ERROR_SUCCESS); return TRUE; }
    if (size < (DWORD)n) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    MultiByteToWideChar(CP_ACP, 0, a, -1, buf, (int)size);
    SetLastError(ERROR_SUCCESS);
    return TRUE;
}

/* ---- INF handles opened from an ANSI copy: the copy is removed when the INF is closed */
#define NCOPY 32
static struct { HINF_K inf; char path[MAX_PATH]; } g_copy[NCOPY];
static volatile LONG g_lock;

static BOOL utf16_copy(const char *src, char *dst)
{
    HANDLE f = CreateFileA(src, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    DWORD size, got = 0, put = 0; BYTE *b = NULL; char *a = NULL, tmp[MAX_PATH]; int n; BOOL ok = FALSE;
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    size = GetFileSize(f, NULL);
    if (size >= 2 && size != 0xFFFFFFFF && size < 64 * 1024 * 1024 && (b = (BYTE *)HeapAlloc(GetProcessHeap(), 0, size)) &&
        ReadFile(f, b, size, &got, NULL) && got == size && b[0] == 0xFF && b[1] == 0xFE) {
        n = WideCharToMultiByte(CP_ACP, 0, (WCHAR *)(b + 2), (int)((size - 2) / 2), NULL, 0, NULL, NULL);
        if (n >= 0 && (a = (char *)HeapAlloc(GetProcessHeap(), 0, n + 1))) {
            WideCharToMultiByte(CP_ACP, 0, (WCHAR *)(b + 2), (int)((size - 2) / 2), a, n, NULL, NULL);
            if (GetTempPathA(MAX_PATH, tmp) && GetTempFileNameA(tmp, "KXI", 0, dst)) {
                HANDLE o = CreateFileA(dst, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                if (o != INVALID_HANDLE_VALUE) { ok = WriteFile(o, a, (DWORD)n, &put, NULL) && put == (DWORD)n; CloseHandle(o); }
                if (!ok) DeleteFileA(dst);
            }
        }
    }
    CloseHandle(f);
    if (b) HeapFree(GetProcessHeap(), 0, b);
    if (a) HeapFree(GetProcessHeap(), 0, a);
    return ok;
}

HINF_K KEXAPI kex_SetupOpenInfFileW(PCWSTR name, PCWSTR cls, DWORD style, PUINT errline)
{
    static T_OIA p; char *an = a_dup(name), *ac = a_dup(cls), copy[MAX_PATH]; HINF_K r; BOOL is_copy; DWORD e; int i;
    if (!p) p = (T_OIA)(void *)sa("SetupOpenInfFileA");
    if (!p || !an) { a_free(an); a_free(ac); SetLastError(p ? ERROR_INVALID_PARAMETER : ERROR_CALL_NOT_IMPLEMENTED); return (HINF_K)INVALID_HANDLE_VALUE; }
    is_copy = utf16_copy(an, copy);
    r = p(is_copy ? copy : an, ac, style, errline);
    e = GetLastError();
    if (is_copy) {
        if (r == (HINF_K)INVALID_HANDLE_VALUE) DeleteFileA(copy);
        else {
            kex_spin_acquire(&g_lock);
            for (i = 0; i < NCOPY; i++) if (!g_copy[i].inf) { g_copy[i].inf = r; lstrcpynA(g_copy[i].path, copy, MAX_PATH); break; }
            InterlockedExchange((LONG *)&g_lock, 0);
            if (i == NCOPY) DeleteFileA(copy);      /* SETUPAPI has read the whole file already */
        }
        {   static LONG k; if (InterlockedIncrement(&k) <= 10) kex_crashnote("SetupOpenInfFileW: UTF-16 INF opened from an ANSI copy (handle, error, -, -)", (DWORD)(ULONG_PTR)r, e, 0, 0); }
    }
    a_free(an); a_free(ac);
    SetLastError(e);
    return r;
}

VOID KEXAPI kex_SetupCloseInfFile(HINF_K inf)
{
    static T_CIF p; int i; char path[MAX_PATH]; path[0] = 0;
    if (!p) p = (T_CIF)(void *)sa("SetupCloseInfFile");
    if (p) p(inf);
    kex_spin_acquire(&g_lock);
    for (i = 0; i < NCOPY; i++) if (g_copy[i].inf && g_copy[i].inf == inf) { lstrcpyA(path, g_copy[i].path); g_copy[i].inf = NULL; break; }
    InterlockedExchange((LONG *)&g_lock, 0);
    if (path[0]) DeleteFileA(path);
}

BOOL KEXAPI kex_SetupFindFirstLineW(HINF_K inf, PCWSTR sec, PCWSTR key, KINFCTX *ctx)
{
    static T_FFLA p; char *as = a_dup(sec), *ak = a_dup(key); BOOL r; DWORD e;
    if (!p) p = (T_FFLA)(void *)sa("SetupFindFirstLineA");
    if (!p) { a_free(as); a_free(ak); SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    r = p(inf, as, ak, ctx); e = GetLastError();
    a_free(as); a_free(ak);
    SetLastError(e);
    return r;
}

BOOL KEXAPI kex_SetupGetLineTextW(KINFCTX *ctx, HINF_K inf, PCWSTR sec, PCWSTR key, PWSTR buf, DWORD size, PDWORD req)
{
    static T_GLTA p; char *as = a_dup(sec), *ak = a_dup(key), *a; DWORD n = 0; BOOL r;
    if (!p) p = (T_GLTA)(void *)sa("SetupGetLineTextA");
    if (!p) { a_free(as); a_free(ak); SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    r = p(ctx, inf, as, ak, NULL, 0, &n);
    if (r && n && (a = (char *)HeapAlloc(GetProcessHeap(), 0, n + 1))) {
        r = p(ctx, inf, as, ak, a, n + 1, &n);
        if (r) r = put_w(a, buf, size, req);
        HeapFree(GetProcessHeap(), 0, a);
    } else if (r) r = put_w("", buf, size, req);
    a_free(as); a_free(ak);
    return r;
}

BOOL KEXAPI kex_SetupGetStringFieldW(KINFCTX *ctx, DWORD field, PWSTR buf, DWORD size, PDWORD req)
{
    static T_GSFA p; char *a; DWORD n = 0; BOOL r;
    if (!p) p = (T_GSFA)(void *)sa("SetupGetStringFieldA");
    if (!p) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    r = p(ctx, field, NULL, 0, &n);
    if (!r) return FALSE;
    if (!n) return put_w("", buf, size, req);
    if (!(a = (char *)HeapAlloc(GetProcessHeap(), 0, n + 1))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    r = p(ctx, field, a, n + 1, &n);
    if (r) r = put_w(a, buf, size, req);
    HeapFree(GetProcessHeap(), 0, a);
    return r;
}

/* ---- SetupIterateCabinetW */
typedef struct { LPCSTR NameInCabinet; DWORD FileSize, Win32Error; WORD DosDate, DosTime, DosAttribs; CHAR FullTargetName[MAX_PATH]; } KFICA;
typedef struct { LPCWSTR NameInCabinet; DWORD FileSize, Win32Error; WORD DosDate, DosTime, DosAttribs; WCHAR FullTargetName[MAX_PATH]; } KFICW;
typedef struct { LPCSTR CabinetPath, CabinetFile, DiskName; USHORT SetId, CabinetNumber; } KCIA;
typedef struct { LPCWSTR CabinetPath, CabinetFile, DiskName; USHORT SetId, CabinetNumber; } KCIW;
typedef struct { LPCSTR Target, Source; UINT Win32Error; DWORD Flags; } KFPA;
typedef struct { LPCWSTR Target, Source; UINT Win32Error; DWORD Flags; } KFPW;
#define N_CABINETINFO    0x10
#define N_FILEINCABINET  0x11
#define N_NEEDNEWCABINET 0x12
#define N_FILEEXTRACTED  0x13
typedef struct { T_MSGW handler; PVOID ctx; } KCAB;

static void w_of(LPCSTR a, WCHAR *w, int cch) { if (!a) { w[0] = 0; return; } if (!MultiByteToWideChar(CP_ACP, 0, a, -1, w, cch)) w[0] = 0; }

static UINT CALLBACK cab_cb(PVOID context, UINT n, UINT_PTR p1, UINT_PTR p2)
{
    KCAB *c = (KCAB *)context; UINT r;
    switch (n) {
    case N_FILEINCABINET: {
        KFICA *a = (KFICA *)p1; KFICW w; WCHAR name[MAX_PATH], cab[MAX_PATH];
        w_of(a->NameInCabinet, name, MAX_PATH); w_of((LPCSTR)p2, cab, MAX_PATH);
        w.NameInCabinet = name; w.FileSize = a->FileSize; w.Win32Error = a->Win32Error;
        w.DosDate = a->DosDate; w.DosTime = a->DosTime; w.DosAttribs = a->DosAttribs; w_of(a->FullTargetName, w.FullTargetName, MAX_PATH);
        r = c->handler(c->ctx, n, (UINT_PTR)&w, (UINT_PTR)cab);
        if (!WideCharToMultiByte(CP_ACP, 0, w.FullTargetName, -1, a->FullTargetName, MAX_PATH, NULL, NULL)) a->FullTargetName[0] = 0;
        a->Win32Error = w.Win32Error;
        return r;
    }
    case N_CABINETINFO: case N_NEEDNEWCABINET: {
        KCIA *a = (KCIA *)p1; KCIW w; WCHAR path[MAX_PATH], file[MAX_PATH], disk[MAX_PATH], newpath[MAX_PATH];
        w_of(a->CabinetPath, path, MAX_PATH); w_of(a->CabinetFile, file, MAX_PATH); w_of(a->DiskName, disk, MAX_PATH);
        w.CabinetPath = path; w.CabinetFile = file; w.DiskName = disk; w.SetId = a->SetId; w.CabinetNumber = a->CabinetNumber;
        newpath[0] = 0;
        r = c->handler(c->ctx, n, (UINT_PTR)&w, n == N_NEEDNEWCABINET ? (UINT_PTR)newpath : p2);
        if (n == N_NEEDNEWCABINET && p2) { if (!WideCharToMultiByte(CP_ACP, 0, newpath, -1, (LPSTR)p2, MAX_PATH, NULL, NULL)) ((LPSTR)p2)[0] = 0; }
        return r;
    }
    case N_FILEEXTRACTED: {
        KFPA *a = (KFPA *)p1; KFPW w; WCHAR t[MAX_PATH], s[MAX_PATH];
        w_of(a->Target, t, MAX_PATH); w_of(a->Source, s, MAX_PATH);
        w.Target = t; w.Source = s; w.Win32Error = a->Win32Error; w.Flags = a->Flags;
        return c->handler(c->ctx, n, (UINT_PTR)&w, p2);
    }
    default:
        {   static LONG k; if (InterlockedIncrement(&k) <= 10) kex_crashnote("SetupIterateCabinetW: notification passed through unchanged (code, -, -, -)", n, 0, 0, 0); }
        return c->handler(c->ctx, n, p1, p2);
    }
}

BOOL KEXAPI kex_SetupIterateCabinetW(PCWSTR cab, DWORD reserved, T_MSGW handler, PVOID context)
{
    static T_ICA p; char *a = a_dup(cab); KCAB c; BOOL r; DWORD e;
    if (!p) p = (T_ICA)(void *)sa("SetupIterateCabinetA");
    if (!p || !a || !handler) { a_free(a); SetLastError(p ? ERROR_INVALID_PARAMETER : ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    c.handler = handler; c.ctx = context;
    r = p(a, reserved, cab_cb, &c); e = GetLastError();
    a_free(a);
    SetLastError(e);
    return r;
}

/* ===================== private SETUPAPI functions of Windows XP (build 152) =====================
 * The XP hotfix engine (update.exe 6.3, used by the Windows Imaging Component and XPS packages of the .NET 3.5 setup)
 * loads SetupApi.DLL and takes these by GetProcAddress when GetVersionEx reports 5.1 or later. Windows 98's
 * SETUPAPI has none of them (its StringTable* functions are ANSI and named without "pSetup"), so update.exe found
 * pSetupStringTableInitializeEx missing, logged "InitializeCustomStringTable: Failed to create a custom string
 * table" (error 8) and the WIC install ended with 1603 (2026-12-06, update.exe /log on a clean 98 SE machine).
 * Signatures from update.exe's call wrappers (stdcall sizes) and the documented semantics of XP's string table:
 * a case-insensitive (flag 1: case-sensitive) Unicode set of strings, each with optional fixed-size extra data;
 * ids are opaque and never 0 or -1; -1 = not found / failure. */
#define ST_CASE_SENSITIVE   0x1
#define ST_NEW_EXTRADATA    0x8
#define ST_NBUCKET          1024
typedef struct st_ent { struct st_ent *next; DWORD hash, id; WCHAR *s, *key; BYTE extra[1]; } ST_ENT;
typedef struct { DWORD magic, extra_max, count, cap; ST_ENT **byid; ST_ENT *bucket[ST_NBUCKET]; CRITICAL_SECTION cs; } ST_TAB;
#define ST_MAGIC 0x6B585354u

int KEXAPI kex_LCMapStringW(LCID l, DWORD f, LPCWSTR s, int n, LPWSTR d, int dn);

static void *st_alloc(SIZE_T n) { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n); }
static void st_free(void *p) { if (p) HeapFree(GetProcessHeap(), 0, p); }
static int st_len(LPCWSTR s) { int n = 0; while (s[n]) n++; return n; }

/* upper-case copy for case-insensitive keys (the system's Unicode case map; ASCII fold if it fails) */
static WCHAR *st_fold(LPCWSTR s, int n)
{
    WCHAR *k = (WCHAR *)st_alloc((n + 1) * sizeof(WCHAR));
    int i;
    if (!k) return NULL;
    if (n == 0 || kex_LCMapStringW(0x0409, LCMAP_UPPERCASE, s, n, k, n) != n)
        for (i = 0; i < n; i++) k[i] = (s[i] >= 'a' && s[i] <= 'z') ? (WCHAR)(s[i] - 32) : s[i];
    k[n] = 0;
    return k;
}
static DWORD st_hash(LPCWSTR k) { DWORD h = 2166136261u; while (*k) { h ^= *k++; h *= 16777619u; } return h; }
static BOOL st_eq(LPCWSTR a, LPCWSTR b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }
static ST_TAB *st_tab(PVOID t) { ST_TAB *x = (ST_TAB *)t; return (x && x->magic == ST_MAGIC) ? x : NULL; }

/* entry for string s or NULL; *pk receives the folded key (caller frees) */
static ST_ENT *st_find(ST_TAB *t, LPCWSTR s, DWORD flags, WCHAR **pk)
{
    WCHAR *k = st_fold(s, st_len(s));
    ST_ENT *e = NULL;
    if (k) {
        DWORD h = st_hash(k);
        for (e = t->bucket[h % ST_NBUCKET]; e; e = e->next)
            if (e->hash == h && st_eq(e->key, k) && (!(flags & ST_CASE_SENSITIVE) || st_eq(e->s, s))) break;
    }
    if (pk) *pk = k; else st_free(k);
    return e;
}

PVOID KEXAPI kex_pSetupStringTableInitializeEx(UINT extra, UINT reserved)
{
    ST_TAB *t = (ST_TAB *)st_alloc(sizeof(ST_TAB));
    (void)reserved;
    if (!t) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    t->magic = ST_MAGIC; t->extra_max = extra;
    InitializeCriticalSection(&t->cs);
    return t;
}
PVOID KEXAPI kex_pSetupStringTableInitialize(void) { return kex_pSetupStringTableInitializeEx(0, 0); }

VOID KEXAPI kex_pSetupStringTableDestroy(PVOID table)
{
    ST_TAB *t = st_tab(table);
    DWORD i;
    if (!t) return;
    for (i = 0; i < t->count; i++) { st_free(t->byid[i]->s); st_free(t->byid[i]->key); st_free(t->byid[i]); }
    st_free(t->byid);
    DeleteCriticalSection(&t->cs);
    t->magic = 0;
    st_free(t);
}

DWORD KEXAPI kex_pSetupStringTableAddStringEx(PVOID table, PWSTR s, DWORD flags, PVOID extra, UINT esize)
{
    ST_TAB *t = st_tab(table);
    ST_ENT *e; WCHAR *k = NULL; DWORD id = (DWORD)-1;
    if (!t || !s) { SetLastError(ERROR_INVALID_PARAMETER); return (DWORD)-1; }
    if (esize > t->extra_max) esize = t->extra_max;
    EnterCriticalSection(&t->cs);
    e = st_find(t, s, flags, &k);
    if (e) {
        if ((flags & ST_NEW_EXTRADATA) && extra && t->extra_max) {
            memset(e->extra, 0, t->extra_max);
            memcpy(e->extra, extra, esize);
        }
        id = e->id;
    } else if (k) {
        int n = st_len(s);
        e = (ST_ENT *)st_alloc(sizeof(ST_ENT) + t->extra_max);
        if (e) e->s = (WCHAR *)st_alloc((n + 1) * sizeof(WCHAR));
        if (e && e->s && t->count == t->cap) {
            DWORD nc = t->cap ? t->cap * 2 : 64;
            ST_ENT **nb = (ST_ENT **)st_alloc(nc * sizeof(ST_ENT *));
            if (nb) { if (t->byid) { memcpy(nb, t->byid, t->count * sizeof(ST_ENT *)); st_free(t->byid); } t->byid = nb; t->cap = nc; }
        }
        if (e && e->s && t->count < t->cap) {
            memcpy(e->s, s, (n + 1) * sizeof(WCHAR));
            e->key = k; k = NULL;
            e->hash = st_hash(e->key);
            if (extra && esize) memcpy(e->extra, extra, esize);
            e->next = t->bucket[e->hash % ST_NBUCKET];
            t->bucket[e->hash % ST_NBUCKET] = e;
            t->byid[t->count++] = e;
            id = e->id = t->count;
        } else {
            if (e) { st_free(e->s); st_free(e); }
            SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        }
    }
    LeaveCriticalSection(&t->cs);
    st_free(k);
    return id;
}
DWORD KEXAPI kex_pSetupStringTableAddString(PVOID table, PWSTR s, DWORD flags)
{
    return kex_pSetupStringTableAddStringEx(table, s, flags, NULL, 0);
}

DWORD KEXAPI kex_pSetupStringTableLookUpStringEx(PVOID table, PWSTR s, DWORD flags, PVOID extra, UINT esize)
{
    ST_TAB *t = st_tab(table);
    ST_ENT *e; DWORD id = (DWORD)-1;
    if (!t || !s) return (DWORD)-1;
    EnterCriticalSection(&t->cs);
    e = st_find(t, s, flags, NULL);
    if (e) {
        id = e->id;
        if (extra && esize) memcpy(extra, e->extra, esize < t->extra_max ? esize : t->extra_max);
    }
    LeaveCriticalSection(&t->cs);
    return id;
}
DWORD KEXAPI kex_pSetupStringTableLookUpString(PVOID table, PWSTR s, DWORD flags)
{
    return kex_pSetupStringTableLookUpStringEx(table, s, flags, NULL, 0);
}

typedef BOOL (CALLBACK *ST_ENUM_CB)(PVOID, DWORD, PCWSTR, PVOID, UINT, LPARAM);
BOOL KEXAPI kex_pSetupStringTableEnum(PVOID table, PVOID buf, UINT bsize, ST_ENUM_CB cb, LPARAM lp)
{
    ST_TAB *t = st_tab(table);
    DWORD i;
    BOOL ok = TRUE;
    if (!t || !cb) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    for (i = 0; i < t->count && ok; i++) {
        ST_ENT *e = t->byid[i];
        if (buf && bsize) memcpy(buf, e->extra, bsize < t->extra_max ? bsize : t->extra_max);
        ok = cb(table, i + 1, e->s, buf, bsize, lp);
    }
    return ok;
}

static DWORD g_setup_flags;
DWORD KEXAPI kex_pSetupGetGlobalFlags(void) { return g_setup_flags; }
VOID KEXAPI kex_pSetupSetGlobalFlags(DWORD f) { g_setup_flags = f; }

VOID KEXAPI kex_pSetupGetRealSystemTime(LPSYSTEMTIME st) { if (st) GetSystemTime(st); }

PCWSTR KEXAPI kex_pSetupGetFileTitle(PCWSTR path)
{
    PCWSTR t = path;
    if (!path) return NULL;
    for (; *path; path++) if (*path == '\\' || *path == '/' || *path == ':') t = path + 1;
    return t;
}

/* Catalogs. Windows 98 SE keeps a catalog database of its own (MSCAT32: %windir%\SYSTEM\CatRoot\{F750E6C3-...}\
 * CATMAST/HASHMAST, its driver catalogs). pSetupInstallCatalog adds the catalog there the way NT does, through
 * CryptCATAdminAddCatalog of the driver subsystem (wintrust_ext.c calls Windows 98's MSCAT32), and reports the
 * installed path. pSetupVerifyCatalogFile only checks that the file exists: the signature itself is checked by
 * WinVerifyTrust where the program asks for it. */
BOOL KEXAPI kex_CryptCATAdminAcquireContext(HANDLE *admin, const GUID *sub, DWORD flags);
BOOL KEXAPI kex_CryptCATAdminReleaseContext(HANDLE admin, DWORD flags);
HANDLE KEXAPI kex_CryptCATAdminAddCatalog(HANDLE admin, LPWSTR file, LPWSTR base, DWORD flags);
BOOL KEXAPI kex_CryptCATCatalogInfoFromContext(HANDLE info, PVOID ci, DWORD flags);
BOOL KEXAPI kex_CryptCATAdminReleaseCatalogContext(HANDLE admin, HANDLE info, DWORD flags);
static const GUID g_driver_verify = { 0xF750E6C3, 0x38EE, 0x11D1, { 0x85, 0xE5, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };

DWORD KEXAPI kex_pSetupVerifyCatalogFile(PCWSTR cat)
{
    return (cat && GetFileAttributesW(cat) != INVALID_FILE_ATTRIBUTES) ? NO_ERROR : ERROR_FILE_NOT_FOUND;
}
DWORD KEXAPI kex_pSetupInstallCatalog(PCWSTR cat, PCWSTR base, PWSTR full)
{
    struct { DWORD cb; WCHAR file[MAX_PATH]; } ci;
    WCHAR nm[MAX_PATH];
    HANDLE admin = NULL, info;
    DWORD err = NO_ERROR;
    PCWSTR t;
    int i;
    if (!cat || !base) return ERROR_INVALID_PARAMETER;
    t = kex_pSetupGetFileTitle(base);
    for (i = 0; t[i] && i < MAX_PATH - 1; i++) nm[i] = t[i];
    nm[i] = 0;
    if (!kex_CryptCATAdminAcquireContext(&admin, &g_driver_verify, 0)) return GetLastError() ? GetLastError() : ERROR_GEN_FAILURE;
    info = kex_CryptCATAdminAddCatalog(admin, (LPWSTR)cat, nm, 0);
    if (!info) err = GetLastError() ? GetLastError() : ERROR_GEN_FAILURE;
    else {
        if (full) {
            ci.cb = sizeof(ci); ci.file[0] = 0;
            if (kex_CryptCATCatalogInfoFromContext(info, &ci, 0)) { for (i = 0; ci.file[i] && i < MAX_PATH - 1; i++) full[i] = ci.file[i]; full[i] = 0; }
            else full[0] = 0;
        }
        kex_CryptCATAdminReleaseCatalogContext(admin, info, 0);
    }
    kex_CryptCATAdminReleaseContext(admin, 0);
    return err;
}

/* SetupVerifyInfFileW: no INF on Windows 98 is catalog-signed; answer as XP does for an unsigned INF. */
BOOL KEXAPI kex_SetupVerifyInfFileW(PCWSTR inf, PVOID alt, PVOID signer)
{
    (void)alt; (void)signer;
    SetLastError(inf ? 0xE000022F /* ERROR_NO_CATALOG_FOR_OEM_INF */ : ERROR_INVALID_PARAMETER);
    return FALSE;
}

/* ===================== device information sets, Unicode (build 208) =====================
 * Windows 98's SETUPAPI answers the ANSI device functions (SetupDiGetClassDevsA, SetupDiGetDeviceRegistryPropertyA,
 * SetupDiGetDeviceInstanceIdA) but its W forms fail with 120. Measured on a real Windows 98 SE PC (probes/gpuid.c): with an
 * instance ID as enumerator and DIGCF_ALLCLASSES the A form finds the Radeon and gives DEVICEDESC, HARDWAREID, CLASS,
 * CLASSGUID, DRIVER ("Display\0001"), MFG and the instance ID; FRIENDLYNAME fails with ERROR_INVALID_DATA as on NT.
 * Gecko's GfxInfo::Init asks exactly these (SetupDiGetClassDevsW(NULL, <DeviceID>, ...), SPDRP_DRIVER) to find the
 * display driver's version; with the W forms failing it never learnt the GPU and blocked every GPU feature
 * ("BLOCKLIST_FEATURE_FAILURE_UNKNOWN_DEVICE_VENDOR"). The W forms now go through the A ones; the set handles,
 * SP_DEVINFO_DATA and every function without strings stay Windows 98's own. String properties come back in UTF-16
 * under NT's size rules (bytes, terminating zeros included); the ID lists are REG_MULTI_SZ as on NT. */
typedef HANDLE (WINAPI *T_GCDA)(const GUID *, PCSTR, HWND, DWORD);
typedef BOOL (WINAPI *T_GDRPA)(HANDLE, PVOID, DWORD, PDWORD, PBYTE, DWORD, PDWORD);
typedef BOOL (WINAPI *T_GDIIA)(HANDLE, PVOID, PSTR, DWORD, PDWORD);

HANDLE KEXAPI kex_SetupDiGetClassDevsW(const GUID *cls, PCWSTR enumr, HWND parent, DWORD flags)
{
    T_GCDA f = (T_GCDA)sa("SetupDiGetClassDevsA"); char *a; HANDLE h;
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return INVALID_HANDLE_VALUE; }
    a = a_dup(enumr);
    if (enumr && !a) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    h = f(cls, a, parent, flags);
    a_free(a);
    return h;
}
/* build NEXT: Windows 98 SE's SetupDiGetClassDevsExA has six parameters (ret 18h: no DeviceInfoSet), not Windows 2000's seven;
 * calling it with seven left the stack wrong and the caller crashed (probe devifs.c; found with the ink engine's WISPTIS.EXE).
 * Without a list to extend and another machine it is SetupDiGetClassDevs; those two do not exist on Windows 98. */
HANDLE KEXAPI kex_SetupDiGetClassDevsExW(const GUID *cls, PCWSTR enumr, HWND parent, DWORD flags, HANDLE set, PCWSTR machine, PVOID res)
{
    if (res) { SetLastError(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    if (set || machine) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return INVALID_HANDLE_VALUE; }
    return kex_SetupDiGetClassDevsW(cls, enumr, parent, flags);
}
BOOL KEXAPI kex_SetupDiGetDeviceInstanceIdW(HANDLE set, PVOID dd, PWSTR buf, DWORD size, PDWORD req)
{
    T_GDIIA f = (T_GDIIA)sa("SetupDiGetDeviceInstanceIdA"); char a[512]; DWORD n = 0;
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (!f(set, dd, a, sizeof(a), &n)) return FALSE;            /* 200 characters is the limit (MAX_DEVICE_ID_LEN) */
    return put_w(a, buf, size, req);
}
#define K_SPDRP_HARDWAREID 1
#define K_SPDRP_COMPATIBLEIDS 2
#define K_SPDRP_UPPERFILTERS 0x11
#define K_SPDRP_LOWERFILTERS 0x12
BOOL KEXAPI kex_SetupDiGetDeviceRegistryPropertyW(HANDLE set, PVOID dd, DWORD prop, PDWORD type, PBYTE buf, DWORD size, PDWORD req)
{
    T_GDRPA f = (T_GDRPA)sa("SetupDiGetDeviceRegistryPropertyA");
    BYTE stack[1024], *a = stack; DWORD t = 0, n = 0, cap = sizeof(stack), need; BOOL ok; int multi, wn;
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    ok = f(set, dd, prop, &t, a, cap, &n);
    if (!ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER && n > cap && n < 0x100000) {
        if (!(a = (BYTE *)HeapAlloc(GetProcessHeap(), 0, n + 2))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        cap = n; ok = f(set, dd, prop, &t, a, cap, &n);
    }
    if (!ok) { DWORD e = GetLastError(); if (a != stack) HeapFree(GetProcessHeap(), 0, a); SetLastError(e); return FALSE; }
    if (n > cap) n = cap;
    multi = prop == K_SPDRP_HARDWAREID || prop == K_SPDRP_COMPATIBLEIDS || prop == K_SPDRP_UPPERFILTERS ||
            prop == K_SPDRP_LOWERFILTERS || t == REG_MULTI_SZ;
    if (t == REG_SZ || t == REG_EXPAND_SZ || t == REG_MULTI_SZ) {
        /* the A data: strings, each with its zero; a list ends with an extra zero (Windows 98 may leave it out) */
        DWORD len = n, i;
        while (len && a[len - 1] == 0) len--;                       /* text without trailing zeros */
        wn = len ? MultiByteToWideChar(CP_ACP, 0, (const char *)a, (int)len, NULL, 0) : 0;
        need = (DWORD)(wn + (multi ? 2 : 1)) * sizeof(WCHAR);
        if (type) *type = multi ? REG_MULTI_SZ : t;
        if (req) *req = need;
        if (!buf || size < need) {
            if (a != stack) HeapFree(GetProcessHeap(), 0, a);
            SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE;
        }
        if (wn) MultiByteToWideChar(CP_ACP, 0, (const char *)a, (int)len, (PWSTR)buf, wn);
        for (i = (DWORD)wn; i < need / sizeof(WCHAR); i++) ((PWSTR)buf)[i] = 0;
        if (a != stack) HeapFree(GetProcessHeap(), 0, a);
        SetLastError(ERROR_SUCCESS);
        return TRUE;
    }
    if (type) *type = t;                                            /* DWORD / binary: unchanged */
    if (req) *req = n;
    if (!buf || size < n) { if (a != stack) HeapFree(GetProcessHeap(), 0, a); SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(buf, a, n);
    if (a != stack) HeapFree(GetProcessHeap(), 0, a);
    SetLastError(ERROR_SUCCESS);
    return TRUE;
}
