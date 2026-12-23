/*
 * office14_ext.c - KernelEx-NG: functions of Windows XP (and one of Windows 7) that parts of Office 2010 need and Windows 98 SE lacks.
 * Found by comparing the imports of all 372 Office 2010 SP2 modules with what Windows 98, KernelEx and kexnt provide, and in the
 * debugger. Written from the public documentation; for modern programs only (kexnt).
 *
 *   SHGetPropertyStoreForWindow     InfoPath 2010 (its window never appeared)
 *   SHCreateFileExtractIconW        OneNote: recordings and attached files (icon and place on the page)
 *   SHGetFolderPathAndSubDirA/W     contextual spelling (MSCSS7EN.DLL) in OneNote, Word, Outlook, PowerPoint; OneNoteSyncPC.DLL
 *   SHPathPrepareForWriteA/W        Office Picture Manager (OISAPP.DLL)
 *   SetSecurityDescriptorControl    SharePoint Workspace 2010 (GROOVE.EXE)
 *   SHGetIconOverlayIndexA/W        its Outlook and Explorer add-in (GROOVEEX.DLL)
 *   CredDeleteW, CoInternetSetFeatureEnabled   Outlook Social Connector
 *   RpcError*, RpcCancelThreadEx    Exchange accounts (EMSMDB32.DLL)
 *   DsGetDcNameA/W                  MSO.DLL (loaded on demand): there is no domain
 *   DragQueryFileA/W                a clip copied in Clip Organizer, pasted into Word: Unicode lists of files
 *   GetMetaFileA/W, CopyMetaFileA/W clips (.WMF) from the Clip Art pane: files with long names
 */
#include "kexnt_common.h"

#define HR32(e) ((HRESULT)(0x80070000UL | (DWORD)(e)))
#define HR_OK 0
#define HR_ARG ((HRESULT)0x80070057L)
#define HR_NOIF ((HRESULT)0x80004002L)
#define HR_MEM ((HRESULT)0x8007000EL)

/* ---- SHGetPropertyStoreForWindow (build 215) ----
 * The per-window property store of Windows 7 (taskbar identity: AppUserModel.ID and relatives). Until now it answered
 * E_NOTIMPL. InfoPath 2010 asks for the function on every Windows (its version test takes the wrong branch below Windows 7;
 * on XP the export is missing and the step is skipped), and a failing call ended its start-up without a message: the window was
 * made and never shown (InfoPath.exe 3004ff03 -> 80004001, measured). Now a real store: values live as long as the window, in
 * this process; Windows 98 has no taskbar that would read them. */
typedef struct { GUID fmtid; DWORD pid; } KPKEY;
typedef struct { WORD vt, r1, r2, r3; DWORD v[2]; } KPV;                     /* PROPVARIANT on x86 */
typedef struct { HWND w; KPKEY k; KPV v; } WPVAL;
typedef struct { void **vt; LONG ref; HWND w; } WPS;
#define NWPV 256
static WPVAL g_wpv[NWPV]; static volatile LONG g_wpv_lock;
static const GUID IID_IUnknown_o = {0x00000000,0,0,{0xC0,0,0,0,0,0,0,0x46}};
static const GUID IID_IPropertyStore_o = {0x886D8EEB,0x8CF2,0x4446,{0x8D,0x02,0xCD,0xBA,0x1D,0xBD,0xCF,0x99}};
typedef HRESULT (WINAPI *T_PVC)(KPV *, const KPV *); typedef HRESULT (WINAPI *T_PVCL)(KPV *);
static T_PVC pv_copy(void) { static T_PVC f; if (!f) f = (T_PVC)(void *)kex_sysproc("OLE32.DLL", "PropVariantCopy"); return f; }
static T_PVCL pv_clear(void) { static T_PVCL f; if (!f) f = (T_PVCL)(void *)kex_sysproc("OLE32.DLL", "PropVariantClear"); return f; }
static BOOL is_window(HWND w) { typedef BOOL (WINAPI *T)(HWND); static T f; if (!f) f = (T)(void *)kex_sysproc("USER32.DLL", "IsWindow"); return f && f(w); }
static HRESULT WINAPI wps_qi(WPS *t, const GUID *iid, void **out)
{
    if (!out) return HR_ARG;
    *out = NULL;
    if (!iid || (memcmp(iid, &IID_IUnknown_o, 16) && memcmp(iid, &IID_IPropertyStore_o, 16))) return HR_NOIF;
    InterlockedIncrement(&t->ref); *out = t; return HR_OK;
}
static ULONG WINAPI wps_addref(WPS *t) { return (ULONG)InterlockedIncrement(&t->ref); }
static ULONG WINAPI wps_release(WPS *t) { LONG r = InterlockedDecrement(&t->ref); if (!r) HeapFree(GetProcessHeap(), 0, t); return (ULONG)r; }
static HRESULT WINAPI wps_getcount(WPS *t, DWORD *n)
{
    int i; DWORD c = 0;
    if (!n) return HR_ARG;
    kex_spin_acquire(&g_wpv_lock);
    for (i = 0; i < NWPV; i++) if (g_wpv[i].w == t->w) c++;
    InterlockedExchange((LONG *)&g_wpv_lock, 0);
    *n = c; return HR_OK;
}
static HRESULT WINAPI wps_getat(WPS *t, DWORD at, KPKEY *k)
{
    int i; HRESULT hr = HR_ARG;
    if (!k) return HR_ARG;
    kex_spin_acquire(&g_wpv_lock);
    for (i = 0; i < NWPV; i++) if (g_wpv[i].w == t->w && !at--) { *k = g_wpv[i].k; hr = HR_OK; break; }
    InterlockedExchange((LONG *)&g_wpv_lock, 0);
    return hr;
}
static HRESULT WINAPI wps_getvalue(WPS *t, const KPKEY *k, KPV *v)
{
    int i; HRESULT hr = HR_OK;
    if (!k || !v) return HR_ARG;
    memset(v, 0, sizeof(*v));                                                /* not set: VT_EMPTY, success */
    if (!pv_copy()) return HR_OK;
    kex_spin_acquire(&g_wpv_lock);
    for (i = 0; i < NWPV; i++) if (g_wpv[i].w == t->w && !memcmp(&g_wpv[i].k, k, sizeof(*k))) { hr = pv_copy()(v, &g_wpv[i].v); break; }
    InterlockedExchange((LONG *)&g_wpv_lock, 0);
    return hr;
}
static HRESULT WINAPI wps_setvalue(WPS *t, const KPKEY *k, const KPV *v)
{
    KPV nv, old; HRESULT hr; int i, at = -1, fr = -1;
    if (!k || !v) return HR_ARG;
    if (!is_window(t->w)) return HR32(ERROR_INVALID_WINDOW_HANDLE);
    memset(&nv, 0, sizeof(nv)); memset(&old, 0, sizeof(old));
    if (!pv_copy() || !pv_clear()) return HR32(ERROR_PROC_NOT_FOUND);
    if (FAILED(hr = pv_copy()(&nv, v))) return hr;
    kex_spin_acquire(&g_wpv_lock);
    for (i = 0; i < NWPV && at < 0; i++) {
        if (g_wpv[i].w == t->w && !memcmp(&g_wpv[i].k, k, sizeof(*k))) at = i;
        else if (!g_wpv[i].w && fr < 0) fr = i;
    }
    if (at >= 0) { old = g_wpv[at].v; if (nv.vt) g_wpv[at].v = nv; else memset(&g_wpv[at], 0, sizeof(WPVAL)); }   /* VT_EMPTY removes it */
    else if (nv.vt && fr >= 0) { g_wpv[fr].w = t->w; g_wpv[fr].k = *k; g_wpv[fr].v = nv; }
    else if (nv.vt) hr = HR_MEM;
    InterlockedExchange((LONG *)&g_wpv_lock, 0);
    if (hr == HR_MEM) pv_clear()(&nv);
    if (old.vt) pv_clear()(&old);
    return hr;
}
static HRESULT WINAPI wps_commit(WPS *t) { return HR_OK; }
static void *const g_wps_vt[8] = { (void *)wps_qi, (void *)wps_addref, (void *)wps_release, (void *)wps_getcount,
                                   (void *)wps_getat, (void *)wps_getvalue, (void *)wps_setvalue, (void *)wps_commit };
HRESULT KEXAPI kex_SHGetPropertyStoreForWindow(HWND w, const GUID *riid, void **out)
{
    WPS *t; HRESULT hr; int i;
    if (!out) return HR_ARG;
    *out = NULL;
    if (!is_window(w)) return HR32(ERROR_INVALID_WINDOW_HANDLE);
    for (i = 0; i < NWPV; i++) {                                              /* values of windows that are gone */
        HWND g = g_wpv[i].w; KPV v;
        if (!g || is_window(g)) continue;
        memset(&v, 0, sizeof(v));
        kex_spin_acquire(&g_wpv_lock);
        if (g_wpv[i].w == g) { v = g_wpv[i].v; memset(&g_wpv[i], 0, sizeof(WPVAL)); }
        InterlockedExchange((LONG *)&g_wpv_lock, 0);
        if (v.vt && pv_clear()) pv_clear()(&v);
    }
    if (!(t = (WPS *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(WPS)))) return HR_MEM;
    t->vt = (void **)g_wps_vt; t->ref = 1; t->w = w;
    hr = wps_qi(t, riid, out);
    wps_release(t);
    return hr;
}

/* ---- SHCreateFileExtractIconW (build 215; E_NOTIMPL since build 189) ----
 * The icon of a file that need not exist, by name and attributes. OneNote 2010 takes the icon of a recording or an attached file from
 * it and has no other way: without an icon it gave up half-way, and the note stayed at the page's corner without its icon
 * (ONMAIN 3af04de4). The object asks Windows 98's shell (SHGetFileInfo with SHGFI_USEFILEATTRIBUTES). */
typedef struct { void **vt; LONG ref; DWORD attr; char name[MAX_PATH]; } XICO;
static const GUID IID_IExtractIconW_o = {0x000214FA,0,0,{0xC0,0,0,0,0,0,0,0x46}}, IID_IExtractIconA_o = {0x000214EB,0,0,{0xC0,0,0,0,0,0,0,0x46}};
typedef struct { HICON icon; int idx; DWORD attr; char disp[MAX_PATH]; char type[80]; } KSHFI;
static ULONG WINAPI xi_addref(XICO *t) { return (ULONG)InterlockedIncrement(&t->ref); }
static ULONG WINAPI xi_release(XICO *t) { LONG r = InterlockedDecrement(&t->ref); if (!r) HeapFree(GetProcessHeap(), 0, t); return (ULONG)r; }
static HICON xi_icon(XICO *t, int small)
{
    typedef DWORD (WINAPI *T)(LPCSTR, DWORD, KSHFI *, UINT, UINT); static T f; KSHFI i;
    if (!f) f = (T)(void *)kex_sysproc("SHELL32.DLL", "SHGetFileInfoA");
    memset(&i, 0, sizeof(i));
    return f && f(t->name, t->attr, &i, sizeof(i), 0x100 /* SHGFI_ICON */ | 0x10 /* USEFILEATTRIBUTES */ | (small ? 1 : 0)) ? i.icon : NULL;
}
/* no file holds the icon: the caller has to ask Extract */
static HRESULT xi_loc(XICO *t, int wide, void *file, UINT cch, int *idx, UINT *fl)
{
    if (!file || !cch || !idx || !fl) return HR_ARG;
    if (wide) { if (!MultiByteToWideChar(CP_ACP, 0, t->name, -1, (LPWSTR)file, (int)cch)) return HR32(ERROR_INSUFFICIENT_BUFFER); }
    else { if ((UINT)lstrlenA(t->name) >= cch) return HR32(ERROR_INSUFFICIENT_BUFFER); lstrcpyA((LPSTR)file, t->name); }
    *idx = 0; *fl = 0x8 /* GIL_NOTFILENAME */;
    return HR_OK;
}
static HRESULT WINAPI xi_loc_w(XICO *t, UINT f, LPWSTR file, UINT cch, int *idx, UINT *fl) { return xi_loc(t, 1, file, cch, idx, fl); }
static HRESULT WINAPI xi_loc_a(XICO *t, UINT f, LPSTR file, UINT cch, int *idx, UINT *fl) { return xi_loc(t, 0, file, cch, idx, fl); }
static HRESULT WINAPI xi_extract(XICO *t, const void *file, UINT idx, HICON *large, HICON *small, UINT size)
{
    if (large && !(*large = xi_icon(t, 0))) return (HRESULT)0x80004005L;
    if (small) *small = xi_icon(t, 1);                      /* both belong to the caller (DestroyIcon) */
    return HR_OK;
}
static HRESULT WINAPI xi_qi(XICO *t, const GUID *iid, void **out);
static void *const g_xiw_vt[5] = { (void *)xi_qi, (void *)xi_addref, (void *)xi_release, (void *)xi_loc_w, (void *)xi_extract };
static void *const g_xia_vt[5] = { (void *)xi_qi, (void *)xi_addref, (void *)xi_release, (void *)xi_loc_a, (void *)xi_extract };
static HRESULT xi_make(const char *name, DWORD attr, const GUID *iid, void **out)
{
    XICO *t; int a = !memcmp(iid, &IID_IExtractIconA_o, 16);
    if (!a && memcmp(iid, &IID_IExtractIconW_o, 16) && memcmp(iid, &IID_IUnknown_o, 16)) return HR_NOIF;
    if (!(t = (XICO *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(XICO)))) return HR_MEM;
    t->vt = (void **)(a ? g_xia_vt : g_xiw_vt); t->ref = 1; t->attr = attr; lstrcpynA(t->name, name, MAX_PATH);
    *out = t; return HR_OK;
}
static HRESULT WINAPI xi_qi(XICO *t, const GUID *iid, void **out)
{
    if (!out) return HR_ARG;
    *out = NULL;
    if (!iid) return HR_ARG;
    if (!memcmp(iid, &IID_IUnknown_o, 16) || !memcmp(iid, t->vt == (void **)g_xia_vt ? &IID_IExtractIconA_o : &IID_IExtractIconW_o, 16)) { xi_addref(t); *out = t; return HR_OK; }
    return xi_make(t->name, t->attr, iid, out);              /* the other of the two forms */
}
HRESULT KEXAPI kex_SHCreateFileExtractIconW(LPCWSTR file, DWORD attr, const GUID *riid, void **out)
{
    char n[MAX_PATH];
    if (!out) return HR_ARG;
    *out = NULL;
    if (!file || !riid || !WideCharToMultiByte(CP_ACP, 0, file, -1, n, MAX_PATH, NULL, NULL)) return HR_ARG;
    return xi_make(n, attr ? attr : FILE_ATTRIBUTE_NORMAL, riid, out);
}

/* ---- folders ---- */
/* cut trailing backslashes of a path longer than its root; a double-byte character may end in the same byte. Returns the length */
static int trim_path(char *p)
{
    int i, last = 0, n;
    for (;;) {
        for (i = 0, last = 0; p[i]; i++) { last = p[i] == '\\'; if (IsDBCSLeadByte((BYTE)p[i]) && p[i + 1]) { i++; last = 0; } }
        n = i;
        if (!last || n <= 3) return n;
        p[n - 1] = 0;
    }
}
/* make every missing level of a full path ("C:\a\b", "\\server\share\a"); 0 or a Windows error */
static DWORD make_path(const char *path)
{
    char p[MAX_PATH]; int i, n = lstrlenA(path), s = 0; DWORD a;
    if (n < 3 || n >= MAX_PATH) return n >= MAX_PATH ? ERROR_FILENAME_EXCED_RANGE : ERROR_PATH_NOT_FOUND;
    lstrcpyA(p, path);
    n = trim_path(p);
    if (p[0] == '\\' && p[1] == '\\') { for (i = 2, a = 0; p[i] && a < 2; i++) if (p[i] == '\\') a++; s = i; }
    else if (p[1] == ':' && p[2] == '\\') s = 3;
    else return ERROR_BAD_PATHNAME;
    for (i = s; i <= n; i++) {
        char c = p[i];
        if (c && IsDBCSLeadByte((BYTE)c)) { i++; continue; }
        if (c && c != '\\') continue;
        p[i] = 0; a = GetFileAttributesA(p);
        if (a == INVALID_FILE_ATTRIBUTES) { if (!CreateDirectoryA(p, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) { a = GetLastError(); return a ? a : ERROR_PATH_NOT_FOUND; } }
        else if (!(a & FILE_ATTRIBUTE_DIRECTORY)) return ERROR_DIRECTORY;
        p[i] = c;
        if (!c) break;
    }
    return 0;
}
HRESULT KEXAPI kex_SHGetFolderPathA(HWND w, int csidl, HANDLE tok, DWORD flags, LPSTR path);   /* sysdll_ext.c */
HRESULT KEXAPI kex_SHGetFolderPathAndSubDirA(HWND w, int csidl, HANDLE tok, DWORD flags, LPCSTR sub, LPSTR out)
{
    char p[MAX_PATH]; HRESULT hr; int n; DWORD a, e;
    if (!out) return HR_ARG;
    out[0] = 0; p[0] = 0;
    hr = kex_SHGetFolderPathA(w, csidl, tok, flags, p);
    if (hr != HR_OK) return hr;
    if (sub && *sub) {
        while (*sub == '\\') sub++;
        n = trim_path(p);
        if (n + 1 + lstrlenA(sub) >= MAX_PATH) return HR32(ERROR_FILENAME_EXCED_RANGE);
        if (n == 3 && p[2] == '\\') n = 2;                                /* "C:\\" */
        p[n] = '\\'; lstrcpyA(p + n + 1, sub);
        trim_path(p);
    }
    a = GetFileAttributesA(p);
    if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY)) {
        if (!(csidl & 0x4000 /* CSIDL_FLAG_DONT_VERIFY */)) {
            if (!(csidl & 0x8000 /* CSIDL_FLAG_CREATE */)) return HR32(ERROR_PATH_NOT_FOUND);
            if ((e = make_path(p)) != 0) return HR32(e);
        }
    }
    lstrcpyA(out, p);
    return HR_OK;
}
HRESULT KEXAPI kex_SHGetFolderPathAndSubDirW(HWND w, int csidl, HANDLE tok, DWORD flags, LPCWSTR sub, LPWSTR out)
{
    char s[MAX_PATH] = "", p[MAX_PATH]; HRESULT hr;
    if (!out) return HR_ARG;
    out[0] = 0;
    if (sub && !WideCharToMultiByte(CP_ACP, 0, sub, -1, s, MAX_PATH, NULL, NULL)) return HR_ARG;
    hr = kex_SHGetFolderPathAndSubDirA(w, csidl, tok, flags, s, p);
    if (hr == HR_OK && !MultiByteToWideChar(CP_ACP, 0, p, -1, out, MAX_PATH)) hr = HR_ARG;
    return hr;
}
/* flags: 1 create the folder, 2 create it after asking, 4 the last part of the path is a file name, 8 no write check, 10h media only */
HRESULT KEXAPI kex_SHPathPrepareForWriteA(HWND w, void *site, LPCSTR path, DWORD flags)
{
    char p[MAX_PATH], root[4]; DWORD a, e; int i, cut = 0;
    if (!path || !*path) return HR_ARG;
    if (lstrlenA(path) >= MAX_PATH) return HR32(ERROR_FILENAME_EXCED_RANGE);
    lstrcpyA(p, path);
    if (flags & 4) {
        for (i = 0; p[i]; i++) { if (IsDBCSLeadByte((BYTE)p[i]) && p[i + 1]) { i++; continue; } if (p[i] == '\\') cut = i; }
        if (cut) p[(p[1] == ':' && cut == 2) ? 3 : cut] = 0;
    }
    if (p[1] == ':') {                                                         /* the drive must be there */
        root[0] = p[0]; root[1] = ':'; root[2] = '\\'; root[3] = 0;
        if (GetFileAttributesA(root) == INVALID_FILE_ATTRIBUTES) { e = GetLastError(); return HR32(e ? e : ERROR_PATH_NOT_FOUND); }
    }
    if (flags & 0x10) return HR_OK;
    a = GetFileAttributesA(p);
    if (a != INVALID_FILE_ATTRIBUTES) return a & FILE_ATTRIBUTE_DIRECTORY ? HR_OK : HR32(ERROR_DIRECTORY);
    if (!(flags & 3)) return HR32(ERROR_PATH_NOT_FOUND);
    if ((flags & 2) && w) {
        typedef int (WINAPI *T_MB)(HWND, LPCSTR, LPCSTR, UINT); T_MB mb = (T_MB)(void *)kex_sysproc("USER32.DLL", "MessageBoxA");
        char m[MAX_PATH + 80]; lstrcpyA(m, "The folder '"); lstrcatA(m, p); lstrcatA(m, "' does not exist.\n\nDo you want to create it?");
        if (mb && mb(w, m, "Create Folder", MB_YESNO | MB_ICONQUESTION) != IDYES) return HR32(ERROR_CANCELLED);
    }
    e = make_path(p);
    return e ? HR32(e) : HR_OK;
}
HRESULT KEXAPI kex_SHPathPrepareForWriteW(HWND w, void *site, LPCWSTR path, DWORD flags)
{
    char p[MAX_PATH];
    if (!path || !*path) return HR_ARG;
    if (!WideCharToMultiByte(CP_ACP, 0, path, -1, p, MAX_PATH, NULL, NULL)) return HR32(ERROR_FILENAME_EXCED_RANGE);
    return kex_SHPathPrepareForWriteA(w, site, p, flags);
}
/* no icon overlay handlers on Windows 98 */
int KEXAPI kex_SHGetIconOverlayIndexA(LPCSTR path, int icon) { return -1; }
int KEXAPI kex_SHGetIconOverlayIndexW(LPCWSTR path, int icon) { return -1; }

/* ---- security, credentials, Internet features ---- */
BOOL KEXAPI kex_SetSecurityDescriptorControl(void *sd, DWORD mask, DWORD bits)   /* both are WORDs, 4 bytes each on the stack */
{
    struct { BYTE rev, sbz; WORD control; } *s = sd; WORD m = (WORD)mask, b = (WORD)bits;
    if (!s || (m & ~0x3F00) || (b & ~m)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }   /* inheritance and "protected" bits only */
    if (s->rev != 1) { SetLastError(ERROR_UNKNOWN_REVISION); return FALSE; }
    s->control = (WORD)((s->control & ~m) | b);
    return TRUE;
}
BOOL KEXAPI kex_CredDeleteW(LPCWSTR target, DWORD type, DWORD flags) { SetLastError(1168 /* ERROR_NOT_FOUND */); return FALSE; }   /* as CredDeleteA */
HRESULT KEXAPI kex_CoInternetSetFeatureEnabled(int feature, DWORD flags, BOOL on) { return feature >= 0 && feature < 28 ? HR_OK : (HRESULT)0x80004005L; }

/* ---- RPC extended error information: there never is any ---- */
#define RPC_NONE 1761L                                                            /* RPC_S_ENTRY_NOT_FOUND */
LONG KEXAPI kex_RpcErrorStartEnumeration(void *h) { if (h) memset(h, 0, 12); return RPC_NONE; }
LONG KEXAPI kex_RpcErrorGetNextRecord(void *h, BOOL copy, void *rec) { return RPC_NONE; }
LONG KEXAPI kex_RpcErrorEndEnumeration(void *h) { return 0; }
LONG KEXAPI kex_RpcErrorResetEnumeration(void *h) { return 0; }
LONG KEXAPI kex_RpcErrorGetNumberOfRecords(void *h, int *n) { if (n) *n = 0; return 0; }
LONG KEXAPI kex_RpcErrorSaveErrorInfo(void *h, void **blob, SIZE_T *size) { if (blob) *blob = NULL; if (size) *size = 0; return RPC_NONE; }
LONG KEXAPI kex_RpcErrorLoadErrorInfo(void *blob, SIZE_T size, void *h) { return ERROR_INVALID_PARAMETER; }
LONG KEXAPI kex_RpcErrorAddRecord(void *rec) { return 0; }
void KEXAPI kex_RpcErrorClearInformation(void) { }
LONG KEXAPI kex_RpcCancelThreadEx(HANDLE th, LONG timeout)                       /* Windows 98 has the form without a time limit */
{
    typedef LONG (WINAPI *T)(HANDLE); static T f;
    if (!f) f = (T)(void *)kex_sysproc("RPCRT4.DLL", "RpcCancelThread");
    return f ? f(th) : 1764L /* RPC_S_CANNOT_SUPPORT */;
}

/* ---- metafiles in files with long names (build NEXT) ----
 * Windows 98's GetMetaFile, CopyMetaFile and CreateMetaFile are 16-bit code: they take 8.3 names only - any long file or
 * folder name gives NULL - and a file that is open for writing brings GDI's own full-screen box "Windows cannot find ..."
 * (probe: MIA.WMF works, "Mi long name.wmf" and "Mi long name dir\\a.wmf" do not). Office's picture code writes the metafile to
 * "Temporary Internet Files\\Content.MSO\\..." and calls GetMetaFileW: every .WMF clip inserted into a Word document from the Clip Art
 * pane became "Error! Not a valid embedded object." The file is read and written here, GDI gets it in memory. */
typedef HMETAFILE (WINAPI *T_SMFB)(UINT, const BYTE *);
typedef UINT (WINAPI *T_GMFB)(HMETAFILE, UINT, LPVOID);
HANDLE KEXAPI kex_CreateFileW(LPCWSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa, DWORD disp, DWORD flags, HANDLE tmpl);
static HMETAFILE mf_from(HANDLE h)
{
    static T_SMFB set; HMETAFILE m = NULL; DWORD n, g = 0, e; BYTE *b;
    if (h == INVALID_HANDLE_VALUE) return NULL;
    if (!set) set = (T_SMFB)(void *)kex_sysproc("GDI32.DLL", "SetMetaFileBitsEx");
    n = GetFileSize(h, NULL); e = ERROR_INVALID_DATA;
    if (set && n != 0xFFFFFFFF && n >= 18) {                       /* METAHEADER */
        if (!(b = (BYTE *)HeapAlloc(GetProcessHeap(), 0, n))) e = ERROR_NOT_ENOUGH_MEMORY;
        else {
            if (ReadFile(h, b, n, &g, NULL) && g == n && (b[0] == 1 || b[0] == 2) && !b[1] && b[2] == 9 && !b[3]) m = set(n, b);
            HeapFree(GetProcessHeap(), 0, b);
        }
    }
    CloseHandle(h); if (!m) SetLastError(e);
    return m;
}
HMETAFILE KEXAPI kex_GetMetaFileA(LPCSTR name)
{
    return mf_from(CreateFileA(name, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL));
}
HMETAFILE KEXAPI kex_GetMetaFileW(LPCWSTR name)
{
    return mf_from(kex_CreateFileW(name, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL));
}
/* The bits first, the file last: a source that is no metafile leaves the user's file alone. An existing file gets its room
 * before anything in it is overwritten, so a full disk leaves it as it was; a new file that cannot be written goes away. */
BOOL KEXAPI kex_DeleteFileW_0(LPCWSTR);
static HMETAFILE mf_to(HMETAFILE m, LPCSTR na, LPCWSTR nw)                      /* no name: a copy in memory */
{
    static T_SMFB set; static T_GMFB get; HMETAFILE r = NULL; UINT n; DWORD w, was = 0, e = 0; BYTE *b; HANDLE h = NULL; BOOL old, ok;
    if (!set) set = (T_SMFB)(void *)kex_sysproc("GDI32.DLL", "SetMetaFileBitsEx");
    if (!get) get = (T_GMFB)(void *)kex_sysproc("GDI32.DLL", "GetMetaFileBitsEx");
    if (!set || !get || !(n = get(m, 0, NULL))) { SetLastError(ERROR_INVALID_HANDLE); return NULL; }
    if (!(b = (BYTE *)HeapAlloc(GetProcessHeap(), 0, n))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    if (get(m, n, b) != n || !(r = set(n, b))) e = ERROR_INVALID_HANDLE;
    else if (na || nw) {
        SetLastError(0);
        h = na ? CreateFileA(na, GENERIC_WRITE, 0, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL) : kex_CreateFileW(nw, GENERIC_WRITE, 0, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE) e = GetLastError();
        else {
            old = GetLastError() == ERROR_ALREADY_EXISTS; was = GetFileSize(h, NULL); ok = TRUE;
            if (n > was) {
                ok = SetFilePointer(h, n, NULL, FILE_BEGIN) == n && SetEndOfFile(h);
                if (!ok) { e = GetLastError(); if (!e) e = ERROR_DISK_FULL; SetFilePointer(h, was, NULL, FILE_BEGIN); SetEndOfFile(h); }
            }
            if (ok) {
                SetFilePointer(h, 0, NULL, FILE_BEGIN); ok = WriteFile(h, b, n, &w, NULL) && w == n;
                if (ok) SetEndOfFile(h); else { e = GetLastError(); if (!e) e = ERROR_DISK_FULL; }
            }
            CloseHandle(h);
            if (!ok && !old) { if (na) DeleteFileA(na); else kex_DeleteFileW_0(nw); }
        }
    }
    HeapFree(GetProcessHeap(), 0, b);
    if (e) { if (r) { static BOOL (WINAPI *del)(HMETAFILE); if (!del) del = (BOOL (WINAPI *)(HMETAFILE))(void *)kex_sysproc("GDI32.DLL", "DeleteMetaFile"); if (del) del(r); } r = NULL; SetLastError(e); }
    return r;
}
HMETAFILE KEXAPI kex_CopyMetaFileA(HMETAFILE m, LPCSTR name) { return mf_to(m, name, NULL); }
HMETAFILE KEXAPI kex_CopyMetaFileW(HMETAFILE m, LPCWSTR name) { return mf_to(m, NULL, name); }

/* ---- LoadStringW ------------------------------------------------------------------------------------------------------
 * build NEXT: NT looks at the low 16 bits of a string's number. Outlook 2010 passes 0x1ADB1 for the text of its "a program is trying
 * to access..." question (string 0xADB1 of OUTLLIBR.DLL); KernelEx's LoadStringW looked in block 0x1ADC, which no DLL has, and the
 * question came up without its text. */
FARPROC kex_prev_impl(const char *, const char *);
int KEXAPI kex_LoadStringW(HINSTANCE h, UINT id, LPWSTR b, int n)
{
    typedef int (WINAPI *T)(HINSTANCE, UINT, LPWSTR, int); static T p;
    if (!p) p = (T)(void *)kex_prev_impl("USER32.DLL", "LoadStringW");
    if (!p) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return 0; }
    return p(h, id & 0xFFFF, b, n);
}

/* ---- a dropped or copied list of files with Unicode names (build NEXT) ----
 * DROPFILES.fWide: Windows 98's DragQueryFile takes every list for ANSI, "C:\MIPIC.JPG" in Unicode is a file "C" there. Clip
 * Organizer 2010 copies clips with such a list; pasted into Word: "Word cannot obtain the data for the C link." A Unicode list
 * is read here; an ANSI list goes to Windows, as before. */
typedef struct { DWORD off; LONG x, y; BOOL nc, wide; } KDROP;             /* DROPFILES */
typedef UINT (WINAPI *T_DQF)(HANDLE, UINT, LPSTR, UINT);
static T_DQF dqf_sys(void) { static T_DQF f; if (!f) f = (T_DQF)(void *)kex_sysproc("SHELL32.DLL", "DragQueryFileA"); return f; }
/* 0: no Unicode list. 1: *r is the answer, *w a copy of name i (HeapAlloc) or NULL when only counted / no such name */
static int dq_wide(HANDLE d, UINT i, UINT *r, WCHAR **w)
{
    const KDROP *p = (const KDROP *)GlobalLock(d); SIZE_T n = p ? GlobalSize(d) : 0, k; const WCHAR *t; UINT c = 0; int ret = 0;
    *w = NULL; *r = 0;
    if (p && n >= sizeof(KDROP) + 4 && p->wide && p->off >= sizeof(KDROP) && p->off < n) {
        ret = 1; t = (const WCHAR *)((const BYTE *)p + p->off); n = (n - p->off) / 2;
        while (n && *t) {
            for (k = 0; k < n && t[k]; k++) ;
            if (k == n) break;                                             /* not terminated */
            if (c++ == i) {
                if ((*w = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (k + 1) * 2)) != NULL) { memcpy(*w, t, (k + 1) * 2); *r = (UINT)k; }
                break;
            }
            t += k + 1; n -= k + 1;
        }
        if (i == 0xFFFFFFFF) *r = c;
    }
    if (p) GlobalUnlock(d);
    return ret;
}
UINT KEXAPI kex_DragQueryFileW(HANDLE d, UINT i, LPWSTR buf, UINT cch)
{
    UINT r, k; WCHAR *w; char *a; T_DQF f;
    if (dq_wide(d, i, &r, &w)) {
        if (w && buf && cch) { for (k = 0; k + 1 < cch && w[k]; k++) buf[k] = w[k]; buf[k] = 0; r = k; }
        if (w) HeapFree(GetProcessHeap(), 0, w);
        return r;
    }
    if (!(f = dqf_sys())) return 0;
    if (i == 0xFFFFFFFF) return f(d, i, NULL, 0);
    if (!(k = f(d, i, NULL, 0)) || !(a = (char *)HeapAlloc(GetProcessHeap(), 0, k + 1))) return 0;
    f(d, i, a, k + 1); r = (UINT)MultiByteToWideChar(CP_ACP, 0, a, -1, NULL, 0);
    w = r ? (WCHAR *)HeapAlloc(GetProcessHeap(), 0, r * 2) : NULL;
    if (w && MultiByteToWideChar(CP_ACP, 0, a, -1, w, (int)r)) {
        r--;
        if (buf && cch) { for (k = 0; k + 1 < cch && w[k]; k++) buf[k] = w[k]; buf[k] = 0; r = k; }
    } else r = 0;
    if (w) HeapFree(GetProcessHeap(), 0, w);
    HeapFree(GetProcessHeap(), 0, a);
    return r;
}
UINT KEXAPI kex_DragQueryFileA(HANDLE d, UINT i, LPSTR buf, UINT cch)
{
    UINT r, k; WCHAR *w; char *a; T_DQF f;
    if (dq_wide(d, i, &r, &w)) {
        if (!w) return r;
        r = (UINT)WideCharToMultiByte(CP_ACP, 0, w, -1, NULL, 0, NULL, NULL); a = r ? (char *)HeapAlloc(GetProcessHeap(), 0, r) : NULL;
        if (a && WideCharToMultiByte(CP_ACP, 0, w, -1, a, (int)r, NULL, NULL)) {
            r--;
            if (buf && cch) { for (k = 0; k + 1 < cch && a[k]; k++) buf[k] = a[k]; buf[k] = 0; r = k; }
        } else r = 0;
        if (a) HeapFree(GetProcessHeap(), 0, a);
        HeapFree(GetProcessHeap(), 0, w);
        return r;
    }
    return (f = dqf_sys()) != NULL ? f(d, i, buf, cch) : 0;
}

/* ---- no Active Directory domain ---- */
DWORD KEXAPI kex_DsGetDcNameA(LPCSTR pc, LPCSTR domain, const GUID *g, LPCSTR site, ULONG flags, void **info) { if (!info) return ERROR_INVALID_PARAMETER; *info = NULL; return 1355; /* ERROR_NO_SUCH_DOMAIN */ }
DWORD KEXAPI kex_DsGetDcNameW(LPCWSTR pc, LPCWSTR domain, const GUID *g, LPCWSTR site, ULONG flags, void **info) { if (!info) return ERROR_INVALID_PARAMETER; *info = NULL; return 1355; }
