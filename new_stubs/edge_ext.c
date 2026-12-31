/*
 * edge_ext.c - KernelEx-NG build 216: functions Microsoft Edge 159's setup.exe, msedge.exe, msedge.dll and their DLLs import
 * and nothing provided so far (list: KEXIMP on the unpacked package). Written from the documented behaviour.
 *
 * With a Windows 98 counterpart: private object namespaces, AddDllDirectory, the ntdll address parsers, shell names of an
 * item id list, icons at a given size, popup placement, working set calls. Without one (packages, performance counter
 * providers, WinRT activation factories, app containers): NT's answer for "nothing there" or "not supported".
 */
#include "kexnt_common.h"

FARPROC kex_prev_impl(const char *dll, const char *name);   /* gdiguard_ext.c */
#define HR_NOTIMPL_ ((HRESULT)0x80004001L)
#define HR_NOIF_    ((HRESULT)0x80004002L)
#define HR_INVARG_  ((HRESULT)0x80070057L)
#define HR_UNSUPP_  ((HRESULT)0x80070032L)

/* ---------------------------------------------------------------- private object namespaces (Vista)
 * A boundary (name + SIDs) identifies a namespace, an alias names it inside a process, objects are called alias\name.
 * Windows 98 has one flat name space: the namespace is a named event KXNS_<hash of the boundary> (it exists as long as somebody
 * holds it, like NT's directory object) and alias\X becomes KXNS_<hash>_X. The access check against the boundary's
 * SIDs is not made: Windows 98 has one user. */
typedef struct { DWORD magic, h1, h2; } KBD;
typedef struct PNS { struct PNS *next; HANDLE h; DWORD h1, h2; int len; char alias[MAX_PATH]; } PNS;
#define KBD_MAGIC 0x4442584BUL
static PNS *g_pns; static volatile LONG g_pns_lock;

static void hash2(const BYTE *p, DWORD n, DWORD *a, DWORD *b)
{
    DWORD x = 0x811C9DC5UL, y = 0x9747B28CUL, i;
    for (i = 0; i < n; i++) { x = (x ^ p[i]) * 0x01000193UL; y = (y ^ p[i]) * 0x5BD1E995UL; y ^= y >> 15; }
    *a = x; *b = y;
}
HANDLE KEXAPI kex_CreateBoundaryDescriptorW(LPCWSTR name, ULONG flags)
{
    KBD *d;
    if (!name || !*name || (flags & ~1UL)) { SetLastError(ERROR_INVALID_PARAMETER); return NULL; }
    if (!(d = (KBD *)HeapAlloc(GetProcessHeap(), 0, sizeof(*d)))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    d->magic = KBD_MAGIC;
    hash2((const BYTE *)name, lstrlenW(name) * sizeof(WCHAR), &d->h1, &d->h2);
    return (HANDLE)d;
}
BOOL KEXAPI kex_AddSIDToBoundaryDescriptor(HANDLE *bd, PSID sid)
{
    const BYTE *s = (const BYTE *)sid; KBD *d; DWORD a, b;
    if (!bd || !(d = (KBD *)*bd) || d->magic != KBD_MAGIC || !s || s[0] != 1 || s[1] > 15) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    hash2(s, 8 + 4 * s[1], &a, &b);
    d->h1 += a; d->h2 += b;                                                      /* a set: the order does not matter */
    return TRUE;
}
VOID KEXAPI kex_DeleteBoundaryDescriptor(HANDLE bd)
{
    KBD *d = (KBD *)bd;
    if (d && d->magic == KBD_MAGIC) { d->magic = 0; HeapFree(GetProcessHeap(), 0, d); }
}
static void hex8(char *o, DWORD v) { int i; for (i = 7; i >= 0; i--, v >>= 4) o[i] = "0123456789abcdef"[v & 15]; }
static void pns_name(char *o, DWORD a, DWORD b) { memcpy(o, "KXNS_", 5); hex8(o + 5, a); hex8(o + 13, b); o[21] = 0; }
static HANDLE pns_open(LPVOID bd, LPCWSTR alias, LPSECURITY_ATTRIBUTES sa, BOOL create)
{
    KBD *d = (KBD *)bd; PNS *n; char ev[40]; HANDLE h; SECURITY_ATTRIBUTES s; int l;
    if (!d || d->magic != KBD_MAGIC || !alias || !*alias) { SetLastError(ERROR_INVALID_PARAMETER); return NULL; }
    if (!(n = (PNS *)HeapAlloc(GetProcessHeap(), 0, sizeof(*n)))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    l = WideCharToMultiByte(CP_ACP, 0, alias, -1, n->alias, MAX_PATH, NULL, NULL);
    if (l <= 1) { HeapFree(GetProcessHeap(), 0, n); SetLastError(ERROR_INVALID_PARAMETER); return NULL; }
    n->len = l - 1; n->h1 = d->h1; n->h2 = d->h2;
    pns_name(ev, d->h1, d->h2);
    if (create) {
        s.nLength = sizeof(s); s.lpSecurityDescriptor = NULL; s.bInheritHandle = sa ? sa->bInheritHandle : FALSE;
        h = CreateEventA(&s, TRUE, FALSE, ev);
        if (h && GetLastError() == ERROR_ALREADY_EXISTS) { CloseHandle(h); HeapFree(GetProcessHeap(), 0, n); SetLastError(ERROR_ALREADY_EXISTS); return NULL; }
    } else if (!(h = OpenEventA(EVENT_ALL_ACCESS, FALSE, ev))) SetLastError(ERROR_PATH_NOT_FOUND);
    if (!h) { DWORD e = GetLastError(); HeapFree(GetProcessHeap(), 0, n); SetLastError(e); return NULL; }
    n->h = h;
    kex_spin_acquire(&g_pns_lock); n->next = g_pns; g_pns = n; InterlockedExchange((LONG *)&g_pns_lock, 0);
    SetLastError(0);
    return h;
}
HANDLE KEXAPI kex_CreatePrivateNamespaceW(LPSECURITY_ATTRIBUTES sa, LPVOID bd, LPCWSTR alias) { return pns_open(bd, alias, sa, TRUE); }
HANDLE KEXAPI kex_OpenPrivateNamespaceW(LPVOID bd, LPCWSTR alias) { return pns_open(bd, alias, NULL, FALSE); }
BOOLEAN KEXAPI kex_ClosePrivateNamespace(HANDLE h, ULONG flags)
{
    PNS **p, *n = NULL;
    (void)flags;                                                                 /* PRIVATE_NAMESPACE_FLAG_DESTROY: goes with its last handle */
    kex_spin_acquire(&g_pns_lock);
    for (p = &g_pns; *p; p = &(*p)->next) if ((*p)->h == h) { n = *p; *p = n->next; break; }
    InterlockedExchange((LONG *)&g_pns_lock, 0);
    if (!n) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    CloseHandle(h); HeapFree(GetProcessHeap(), 0, n);
    return TRUE;
}
/* the Windows 98 name of alias\X for the named-object functions; any other name comes back as it is */
LPCSTR kex_pns_a(LPCSTR name, char *buf, int cb)
{
    PNS *n; int i, k;
    if (!g_pns || !name || IsBadStringPtrA(name, MAX_PATH)) return name;
    kex_spin_acquire(&g_pns_lock);
    for (n = g_pns; n; n = n->next) {
        for (i = 0; i < n->len && name[i] && ((name[i] | 32) == (n->alias[i] | 32)); i++) ;
        if (i == n->len && name[i] == '\\' && lstrlenA(name + i) + 24 < cb) {
            pns_name(buf, n->h1, n->h2); buf[21] = '_';
            for (k = 22, i++; name[i]; i++) buf[k++] = name[i] == '\\' ? '_' : name[i];
            buf[k] = 0; name = buf;
            break;
        }
    }
    InterlockedExchange((LONG *)&g_pns_lock, 0);
    return name;
}
LPCWSTR kex_pns_w(LPCWSTR name, WCHAR *buf, int cch)
{
    char a[MAX_PATH], b[MAX_PATH + 32];
    if (!g_pns || !name || !WideCharToMultiByte(CP_ACP, 0, name, -1, a, MAX_PATH, NULL, NULL)) return name;
    if (kex_pns_a(a, b, sizeof(b)) != b) return name;
    return MultiByteToWideChar(CP_ACP, 0, b, -1, buf, cch) ? buf : name;
}

/* ---------------------------------------------------------------- AddDllDirectory (searched by loader_ext.c) */
typedef struct UDIR { struct UDIR *next; char dir[MAX_PATH]; } UDIR;
static UDIR *g_udir; static volatile LONG g_udir_lock;
PVOID KEXAPI kex_AddDllDirectory(PCWSTR dir)
{
    UDIR *u; DWORD at; int l;
    if (!dir || !((dir[0] && dir[1] == ':') || (dir[0] == '\\' && dir[1] == '\\'))) { SetLastError(ERROR_INVALID_PARAMETER); return NULL; }
    if (!(u = (UDIR *)HeapAlloc(GetProcessHeap(), 0, sizeof(*u)))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    l = WideCharToMultiByte(CP_ACP, 0, dir, -1, u->dir, MAX_PATH, NULL, NULL);
    at = l ? GetFileAttributesA(u->dir) : 0xFFFFFFFF;
    if (at == 0xFFFFFFFF || !(at & FILE_ATTRIBUTE_DIRECTORY)) { HeapFree(GetProcessHeap(), 0, u); SetLastError(ERROR_FILE_NOT_FOUND); return NULL; }
    if (l > 2 && u->dir[l - 2] == '\\') u->dir[l - 2] = 0;
    kex_spin_acquire(&g_udir_lock); u->next = g_udir; g_udir = u; InterlockedExchange((LONG *)&g_udir_lock, 0);
    return u;
}
BOOL KEXAPI kex_RemoveDllDirectory(PVOID cookie)
{
    UDIR **p, *u = NULL;
    kex_spin_acquire(&g_udir_lock);
    for (p = &g_udir; *p; p = &(*p)->next) if (*p == cookie) { u = *p; *p = u->next; break; }
    InterlockedExchange((LONG *)&g_udir_lock, 0);
    if (!u) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    HeapFree(GetProcessHeap(), 0, u);
    return TRUE;
}
/* the i-th added folder into out (MAX_PATH) */
BOOL kex_user_dll_dir(int i, char *out)
{
    UDIR *u; BOOL r = FALSE;
    if (!g_udir) return FALSE;
    kex_spin_acquire(&g_udir_lock);
    for (u = g_udir; u && i > 0; u = u->next) i--;
    if (u) { lstrcpyA(out, u->dir); r = TRUE; }
    InterlockedExchange((LONG *)&g_udir_lock, 0);
    return r;
}

/* ---------------------------------------------------------------- packages: none are installed, no process belongs to one */
#define NO_PACKAGE     15700L        /* APPMODEL_ERROR_NO_PACKAGE */
#define NO_APPLICATION 15703L        /* APPMODEL_ERROR_NO_APPLICATION */
LONG KEXAPI kex_GetPackageFamilyName(HANDLE p, UINT32 *len, PWSTR name) { (void)p; (void)name; if (!len) return ERROR_INVALID_PARAMETER; *len = 0; return NO_PACKAGE; }
LONG KEXAPI kex_GetCurrentPackageFamilyName(UINT32 *len, PWSTR name) { (void)name; if (!len) return ERROR_INVALID_PARAMETER; *len = 0; return NO_PACKAGE; }
LONG KEXAPI kex_GetCurrentPackagePath(UINT32 *len, PWSTR path) { (void)path; if (!len) return ERROR_INVALID_PARAMETER; *len = 0; return NO_PACKAGE; }
LONG KEXAPI kex_GetApplicationUserModelId(HANDLE p, UINT32 *len, PWSTR id) { (void)p; (void)id; if (!len) return ERROR_INVALID_PARAMETER; *len = 0; return NO_APPLICATION; }
LONG KEXAPI kex_FindPackagesByPackageFamily(PCWSTR family, UINT32 filters, UINT32 *count, PWSTR *names, UINT32 *len, WCHAR *buf, UINT32 *props)
{
    (void)filters; (void)names; (void)buf; (void)props;
    if (!family || !count || !len) return ERROR_INVALID_PARAMETER;
    *count = 0; *len = 0;
    return ERROR_SUCCESS;
}
LONG KEXAPI kex_OpenPackageInfoByFullName(PCWSTR name, UINT32 reserved, PVOID *ref)
{
    if (!name || reserved || !ref) return ERROR_INVALID_PARAMETER;
    *ref = NULL;
    return ERROR_NOT_FOUND;
}
LONG KEXAPI kex_GetPackageApplicationIds(PVOID ref, UINT32 *len, BYTE *buf, UINT32 *count)
{ (void)ref; (void)len; (void)buf; if (count) *count = 0; return ERROR_INVALID_PARAMETER; }              /* no such reference can exist */

/* ---------------------------------------------------------------- working set */
BOOL KEXAPI kex_GetProcessWorkingSetSizeEx(HANDLE p, PSIZE_T mn, PSIZE_T mx, PDWORD flags)
{
    if (!mn || !mx || !flags) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    *flags = 0x2 | 0x8;                                          /* QUOTA_LIMITS_HARDWS_MIN_DISABLE | _MAX_DISABLE: NT's default */
    return GetProcessWorkingSetSize(p, mn, mx);
}
BOOL KEXAPI kex_SetProcessWorkingSetSizeEx(HANDLE p, SIZE_T mn, SIZE_T mx, DWORD flags) { (void)flags; return SetProcessWorkingSetSize(p, mn, mx); }
BOOL KEXAPI kex_K32EmptyWorkingSet(HANDLE p) { return SetProcessWorkingSetSize(p, (SIZE_T)-1, (SIZE_T)-1); }

/* ---------------------------------------------------------------- ntdll: "address[:port]", "[address%scope]:port" */
INT KEXAPI kex_inet_pton(INT af, PCSTR s, PVOID out);            /* sysdll_ext.c */
static int num(const char **ps, DWORD *v)                        /* decimal, 0octal or 0xhex, as inet_addr takes them */
{
    const char *s = *ps; DWORD r = 0, base = 10; int d = 0;
    if (*s == '0' && (s[1] | 32) == 'x') { base = 16; s += 2; } else if (*s == '0') base = 8;
    for (;; s++, d++) {
        DWORD c = (BYTE)*s, x;
        if (c >= '0' && c <= '9') x = c - '0'; else if ((c | 32) >= 'a' && (c | 32) <= 'f') x = (c | 32) - 'a' + 10; else break;
        if (x >= base || r > (0xFFFFFFFFUL - x) / base) return 0;
        r = r * base + x;
    }
    if (!d) return 0;
    *ps = s; *v = r;
    return 1;
}
static int port_of(const char *s, USHORT *port)
{
    DWORD v;
    if (!num(&s, &v) || *s || !v || v > 0xFFFF) return 0;
    *port = (USHORT)((v & 0xFF) << 8 | v >> 8);
    return 1;
}
NTSTATUS KEXAPI kex_RtlIpv4StringToAddressExA(PCSTR s, BOOLEAN strict, BYTE *addr, USHORT *port)
{
    DWORD v[4], a = 0; int n = 0, i; USHORT pt = 0; const char *start = s;
    if (!s || !addr || !port) return STATUS_INVALID_PARAMETER;
    for (;;) {
        if (n == 4 || !num(&s, &v[n])) return STATUS_INVALID_PARAMETER;
        n++;
        if (*s != '.') break;
        s++;
    }
    if (*s && *s != ':') return STATUS_INVALID_PARAMETER;
    if (strict) {                                                /* exactly four decimal parts */
        char b[16]; BYTE t[4]; int l = (int)(s - start);
        if (n != 4 || l > 15) return STATUS_INVALID_PARAMETER;
        memcpy(b, start, l); b[l] = 0;
        if (kex_inet_pton(2, b, t) != 1) return STATUS_INVALID_PARAMETER;
        for (i = 0; i < 4; i++) a = a << 8 | t[i];
    } else {
        for (i = 0; i < n - 1; i++) { if (v[i] > 255) return STATUS_INVALID_PARAMETER; a |= v[i] << (24 - 8 * i); }
        if (n > 1 && v[n - 1] >> (32 - 8 * (n - 1))) return STATUS_INVALID_PARAMETER;
        a |= v[n - 1];
    }
    if (*s == ':' && !port_of(s + 1, &pt)) return STATUS_INVALID_PARAMETER;
    for (i = 0; i < 4; i++) addr[i] = (BYTE)(a >> (24 - 8 * i));
    *port = pt;
    return STATUS_SUCCESS;
}
NTSTATUS KEXAPI kex_RtlIpv6StringToAddressExA(PCSTR s, BYTE *addr, ULONG *scope, USHORT *port)
{
    char b[64]; int n = 0, br; BYTE t[16]; DWORD sc = 0; USHORT pt = 0;
    if (!s || !addr || !scope || !port) return STATUS_INVALID_PARAMETER;
    if ((br = *s == '[') != 0) s++;
    while (*s && *s != '%' && *s != ']') { if (n > 62) return STATUS_INVALID_PARAMETER; b[n++] = *s++; }
    b[n] = 0;
    if (kex_inet_pton(23, b, t) != 1) return STATUS_INVALID_PARAMETER;                                  /* AF_INET6 */
    if (*s == '%') {
        s++;
        if (*s < '0' || *s > '9') return STATUS_INVALID_PARAMETER;
        while (*s >= '0' && *s <= '9') { if (sc > 429496728UL) return STATUS_INVALID_PARAMETER; sc = sc * 10 + (*s++ - '0'); }
    }
    if (br) {
        if (*s++ != ']') return STATUS_INVALID_PARAMETER;
        if (*s == ':') { if (!port_of(s + 1, &pt)) return STATUS_INVALID_PARAMETER; }
        else if (*s) return STATUS_INVALID_PARAMETER;
    } else if (*s) return STATUS_INVALID_PARAMETER;
    memcpy(addr, t, 16); *scope = sc; *port = pt;
    return STATUS_SUCCESS;
}

/* ---------------------------------------------------------------- shell */
#define VT(p, i) ((*(void ***)(p))[i])
typedef HRESULT (WINAPI *T_QI)(void *, const GUID *, void **);
typedef ULONG (WINAPI *T_REL)(void *);
static const GUID IID_ShellItem = { 0x43826D1E, 0xE718, 0x42EE, { 0xBC, 0x55, 0xA1, 0xE2, 0x61, 0xC3, 0x7B, 0xFE } };
static const GUID IID_PersistFolder2 = { 0x1AC3D9F0, 0x175C, 0x11D1, { 0x95, 0xBE, 0x00, 0x60, 0x97, 0x97, 0xEA, 0x4F } };
HRESULT KEXAPI kex_SHCreateItemFromIDList(const void *pidl, const GUID *riid, void **out);     /* filedlg_ext.c */
HRESULT KEXAPI kex_SHGetNameFromIDList(const void *pidl, DWORD sigdn, PWSTR *name)
{
    void *it = NULL; HRESULT hr;
    if (!name) return HR_INVARG_;
    *name = NULL;
    if (FAILED(hr = kex_SHCreateItemFromIDList(pidl, &IID_ShellItem, &it))) return hr;
    hr = ((HRESULT (WINAPI *)(void *, DWORD, PWSTR *))VT(it, 5))(it, sigdn, name);               /* IShellItem::GetDisplayName */
    ((T_REL)VT(it, 2))(it);
    return hr;
}
HRESULT KEXAPI kex_SHGetIDListFromObject(void *unk, void **pidl)
{
    void *o = NULL; HRESULT hr;
    if (!pidl) return HR_INVARG_;
    *pidl = NULL;
    if (!unk) return HR_INVARG_;
    if (SUCCEEDED(((T_QI)VT(unk, 0))(unk, &IID_PersistFolder2, &o)) && o) {
        hr = ((HRESULT (WINAPI *)(void *, void **))VT(o, 5))(o, pidl);                           /* GetCurFolder */
        ((T_REL)VT(o, 2))(o);
        return hr;
    }
    if (SUCCEEDED(((T_QI)VT(unk, 0))(unk, &IID_ShellItem, &o)) && o) {
        PWSTR p = NULL; HRESULT kex_pidl_of_path(PCWSTR path, void **pidl);
        VOID (WINAPI *fr)(LPVOID) = (VOID (WINAPI *)(LPVOID))(void *)kex_sysproc("OLE32.DLL", "CoTaskMemFree");
        hr = ((HRESULT (WINAPI *)(void *, DWORD, PWSTR *))VT(o, 5))(o, 0x80028000UL, &p);        /* SIGDN_DESKTOPABSOLUTEPARSING */
        ((T_REL)VT(o, 2))(o);
        if (SUCCEEDED(hr)) { hr = kex_pidl_of_path(p, pidl); if (p && fr) fr(p); }
        return hr;
    }
    return HR_NOIF_;
}
HRESULT KEXAPI kex_SHGetPropertyStoreFromParsingName(PCWSTR path, void *bc, DWORD flags, const GUID *riid, void **out)
{ (void)path; (void)bc; (void)flags; (void)riid; if (out) *out = NULL; return HR_NOTIMPL_; }     /* no file property stores on Windows 98 */
VOID KEXAPI kex_CoFreeUnusedLibrariesEx(DWORD delay, DWORD reserved)
{
    VOID (WINAPI *f)(VOID) = (VOID (WINAPI *)(VOID))(void *)kex_sysproc("OLE32.DLL", "CoFreeUnusedLibraries");
    (void)delay; (void)reserved;
    if (f) f();
}

/* ---------------------------------------------------------------- USER32 (kexnt imports only KERNEL32 and ADVAPI32) */
static int metric(int i) { int (WINAPI *f)(int) = (int (WINAPI *)(int))(void *)kex_sysproc("USER32.DLL", "GetSystemMetrics"); return f ? f(i) : 0; }
BOOL KEXAPI kex_PhysicalToLogicalPointForPerMonitorDPI(HWND w, POINT *p) { (void)w; return p != NULL; }     /* one DPI: the same point */
BOOL KEXAPI kex_IsGUIThread(BOOL convert) { (void)convert; return TRUE; }        /* every Windows 98 thread may use USER */
BOOL KEXAPI kex_CalculatePopupWindowPosition(const POINT *at, const SIZE *sz, UINT flags, RECT *ex, RECT *out)
{
    RECT wa, r; int w, h; BOOL (WINAPI *spi)(UINT, UINT, PVOID, UINT);
    if (!at || !sz || !out) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    w = sz->cx; h = sz->cy;
    spi = (BOOL (WINAPI *)(UINT, UINT, PVOID, UINT))(void *)kex_sysproc("USER32.DLL", "SystemParametersInfoA");
    if (!spi || !spi(SPI_GETWORKAREA, 0, &wa, 0)) { wa.left = wa.top = 0; wa.right = metric(SM_CXSCREEN); wa.bottom = metric(SM_CYSCREEN); }
    r.left = (flags & TPM_RIGHTALIGN) ? at->x - w : (flags & TPM_CENTERALIGN) ? at->x - w / 2 : at->x;
    r.top = (flags & TPM_BOTTOMALIGN) ? at->y - h : (flags & TPM_VCENTERALIGN) ? at->y - h / 2 : at->y;
    if (r.left + w > wa.right) r.left = wa.right - w;
    if (r.left < wa.left) r.left = wa.left;
    if (r.top + h > wa.bottom) r.top = wa.bottom - h;
    if (r.top < wa.top) r.top = wa.top;
    r.right = r.left + w; r.bottom = r.top + h;
    if (ex && r.left < ex->right && r.right > ex->left && r.top < ex->bottom && r.bottom > ex->top) {      /* off the excluded rectangle */
        if (flags & TPM_VERTICAL) {
            if (ex->bottom + h <= wa.bottom) r.top = ex->bottom; else if (ex->top - h >= wa.top) r.top = ex->top - h;
        } else {
            if (ex->right + w <= wa.right) r.left = ex->right; else if (ex->left - w >= wa.left) r.left = ex->left - w;
        }
        r.right = r.left + w; r.bottom = r.top + h;
    }
    *out = r;
    return TRUE;
}
/* icons of a file at a given size: SHELL32's ExtractIconEx gives the large or the small one, CopyImage scales it */
UINT KEXAPI kex_PrivateExtractIconsW(LPCWSTR file, int index, int cx, int cy, HICON *icons, UINT *ids, UINT n, UINT flags)
{
    typedef UINT (WINAPI *T_XI)(LPCSTR, int, HICON *, HICON *, UINT); char a[MAX_PATH]; UINT i, got = 0;
    T_XI xi = (T_XI)(void *)kex_sysproc("SHELL32.DLL", "ExtractIconExA");
    HANDLE (WINAPI *ci)(HANDLE, UINT, int, int, UINT) = (HANDLE (WINAPI *)(HANDLE, UINT, int, int, UINT))(void *)kex_sysproc("USER32.DLL", "CopyImage");
    BOOL (WINAPI *di)(HICON) = (BOOL (WINAPI *)(HICON))(void *)kex_sysproc("USER32.DLL", "DestroyIcon");
    (void)flags;
    if (!file || !xi || !WideCharToMultiByte(CP_ACP, 0, file, -1, a, MAX_PATH, NULL, NULL)) return 0xFFFFFFFFUL;
    if (GetFileAttributesA(a) == 0xFFFFFFFF) return 0xFFFFFFFFUL;                                         /* NT: file not found */
    if (!icons) return xi(a, -1, NULL, NULL, 0);
    cx &= 0xFFFF; cy &= 0xFFFF;                                                                            /* a second size in the high words */
    for (i = 0; i < n; i++) {
        HICON h = NULL, s;
        icons[i] = NULL; if (ids) ids[i] = 0;
        if ((cx && cx <= metric(SM_CXSMICON) ? xi(a, index + (int)i, NULL, &h, 1) : xi(a, index + (int)i, &h, NULL, 1)) == 0xFFFFFFFFUL || !h) break;
        if (cx && cy && ci && di && (s = (HICON)ci(h, IMAGE_ICON, cx, cy, 0)) != NULL) { di(h); h = s; }
        icons[i] = h; if (ids) ids[i] = index >= 0 ? (UINT)index + i : (UINT)-index;
        got++;
        if (index < 0) break;                                                                              /* a resource id names one icon */
    }
    return got;
}

/* ---------------------------------------------------------------- not on Windows 98: failures the callers handle */
ULONG KEXAPI kex_PerfStartProviderEx(GUID *id, PVOID ctx, HANDLE *h) { (void)id; (void)ctx; if (h) *h = NULL; return ERROR_CALL_NOT_IMPLEMENTED; }
ULONG KEXAPI kex_PerfStopProvider(HANDLE h) { (void)h; return ERROR_INVALID_PARAMETER; }
PVOID KEXAPI kex_PerfCreateInstance(HANDLE h, const GUID *set, PCWSTR name, ULONG id) { (void)h; (void)set; (void)name; (void)id; SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return NULL; }
ULONG KEXAPI kex_PerfDeleteInstance(HANDLE h, PVOID inst) { (void)h; (void)inst; return ERROR_INVALID_PARAMETER; }
ULONG KEXAPI kex_PerfSetCounterRefValue(HANDLE h, PVOID inst, ULONG id, PVOID addr) { (void)h; (void)inst; (void)id; (void)addr; return ERROR_INVALID_PARAMETER; }
ULONG KEXAPI kex_PerfSetCounterSetInfo(HANDLE h, PVOID tmpl, ULONG size) { (void)h; (void)tmpl; (void)size; return ERROR_INVALID_PARAMETER; }
DWORD KEXAPI kex_GetIpForwardTable2(USHORT af, PVOID *t) { (void)af; if (!t) return ERROR_INVALID_PARAMETER; *t = NULL; return ERROR_NOT_SUPPORTED; }
HRESULT KEXAPI kex_CreateUri(PCWSTR s, DWORD flags, DWORD_PTR res, void **out) { (void)s; (void)flags; (void)res; if (out) *out = NULL; return HR_NOTIMPL_; }   /* IE 7+ */
LONG KEXAPI kex_SspiEncodeAuthIdentityAsStrings(PVOID id, PCWSTR *u, PCWSTR *d, PCWSTR *p) { (void)id; if (u) *u = NULL; if (d) *d = NULL; if (p) *p = NULL; return (LONG)0x80090302L; }   /* SEC_E_UNSUPPORTED_FUNCTION */
VOID KEXAPI kex_SspiFreeAuthIdentity(PVOID id) { (void)id; }
VOID KEXAPI kex_SspiLocalFree(PVOID p) { if (p) LocalFree((HLOCAL)p); }
DWORD KEXAPI kex_InternetGetCookieEx2(PCWSTR url, PCWSTR name, DWORD flags, PVOID *cookies, DWORD *count)
{ (void)url; (void)name; (void)flags; if (!cookies || !count) return ERROR_INVALID_PARAMETER; *cookies = NULL; *count = 0; return ERROR_NOT_SUPPORTED; }
VOID KEXAPI kex_InternetFreeCookies(PVOID c, DWORD n) { (void)c; (void)n; }
VOID KEXAPI kex_RoFailFastWithErrorContext(HRESULT hr) { ULONG_PTR a = (ULONG_PTR)hr; for (;;) RaiseException(0xC000027BUL, EXCEPTION_NONCONTINUABLE, 1, &a); }   /* STATUS_STOWED_EXCEPTION */
HRESULT KEXAPI kex_RoRegisterActivationFactories(PVOID *ids, PVOID *cb, UINT32 n, PVOID *cookie) { (void)ids; (void)cb; (void)n; if (cookie) *cookie = NULL; return HR_NOTIMPL_; }
VOID KEXAPI kex_RoRevokeActivationFactories(PVOID cookie) { (void)cookie; }
PCWSTR KEXAPI kex_WindowsGetStringRawBuffer(PVOID h, UINT32 *len);
HRESULT KEXAPI kex_WindowsStringHasEmbeddedNull(PVOID h, BOOL *has)
{
    UINT32 n = 0, i; PCWSTR s;
    if (!has) return HR_INVARG_;
    *has = FALSE;
    if (!h) return S_OK;
    s = kex_WindowsGetStringRawBuffer(h, &n);
    for (i = 0; s && i < n; i++) if (!s[i]) { *has = TRUE; break; }
    return S_OK;
}

/* ---------------------------------------------------------------- device family (Windows 10): Edge's setup and browser stop
 * with a failed CHECK when ntdll has no RtlGetDeviceFamilyInfoEnum. A desktop PC, with the version of this program's mode. */
NTSTATUS KEXAPI kex_RtlGetVersion(PVOID vi);
VOID KEXAPI kex_RtlGetDeviceFamilyInfoEnum(ULONGLONG *uap, DWORD *family, DWORD *form)
{
    if (uap) {
        OSVERSIONINFOW v; ZeroMemory(&v, sizeof(v)); v.dwOSVersionInfoSize = sizeof(v); kex_RtlGetVersion(&v);
        *uap = (ULONGLONG)(v.dwMajorVersion << 16 | (v.dwMinorVersion & 0xFFFF)) << 32 | (v.dwBuildNumber & 0xFFFF) << 16;
    }
    if (family) *family = 3;                                                     /* DEVICEFAMILYINFOENUM_DESKTOP */
    if (form) *form = 3;                                                         /* DEVICEFAMILYDEVICEFORM_DESKTOP */
}
/* kexver.c has it for programs with a KernelEx mode of their own; in the default mode a Go library (termenv) stopped with "Failed to find
 * RtlGetNtVersionNumbers procedure in ntdll.dll". Same version as RtlGetVersion's; F0000000h in the build: a retail Windows. */
VOID KEXAPI kex_RtlGetNtVersionNumbers(DWORD *maj, DWORD *min, DWORD *build)
{
    OSVERSIONINFOW v; ZeroMemory(&v, sizeof(v)); v.dwOSVersionInfoSize = sizeof(v); kex_RtlGetVersion(&v);
    if (maj) *maj = v.dwMajorVersion;
    if (min) *min = v.dwMinorVersion;
    if (build) *build = (v.dwBuildNumber & 0xFFFF) | 0xF0000000UL;
}
BOOLEAN KEXAPI kex_RtlIsStateSeparationEnabled(void) { return FALSE; }

/* NtSetInformationProcess: msedge.exe stops with a failed CHECK when ntdll has none; it sets class 0x6A and only keeps the
 * status. Priority class, memory and I/O priority have a meaning here; an unknown class is NT's STATUS_INVALID_INFO_CLASS. */
NTSTATUS KEXAPI kex_NtSetInformationProcess(HANDLE p, ULONG cls, PVOID info, ULONG len)
{
    static const DWORD prio[5] = { 0, IDLE_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS, HIGH_PRIORITY_CLASS, REALTIME_PRIORITY_CLASS };
    if (cls == 18) {                                             /* ProcessPriorityClass: BOOLEAN foreground, UCHAR class */
        BYTE c;
        if (len != 2) return (NTSTATUS)0xC0000004L;
        if (!info) return (NTSTATUS)0xC0000005L;
        c = ((BYTE *)info)[1];
        if (!c || c > 6) return STATUS_INVALID_PARAMETER;
        return SetPriorityClass(p, c == 5 ? IDLE_PRIORITY_CLASS : c == 6 ? NORMAL_PRIORITY_CLASS : prio[c]) ? STATUS_SUCCESS : (NTSTATUS)0xC0000008L;
    }
    if (cls == 33 || cls == 39) {                                /* ProcessIoPriority, ProcessPagePriority: hints, taken and not used */
        if (len != 4) return (NTSTATUS)0xC0000004L;
        return info ? STATUS_SUCCESS : (NTSTATUS)0xC0000005L;
    }
    return (NTSTATUS)0xC0000003L;
}
