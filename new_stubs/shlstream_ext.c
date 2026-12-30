/*
 * shlstream_ext.c - KernelEx-NG build 216: SHLWAPI SHCreateStreamOnFileEx (Windows XP and later).
 *
 * Windows 98's SHLWAPI (Internet Explorer 6) has SHCreateStreamOnFileA/W but not the Ex form. Microsoft Edge's setup
 * (MicrosoftEdgeUpdateSetup, built for Windows XP) delay-loads it: the setup ended with exception C06D007F (delay-load
 * import not found) right after it started (KEXIMP: SHLWAPI.dll!SHCreateStreamOnFileEx MISSING).
 *
 * Written from the documented interface (shlwapi.h, objidl.h IStream): a stream on a file handle.
 *   disposition: STGM_CREATE -> CREATE_ALWAYS; otherwise fCreate -> OPEN_ALWAYS (create if missing);
 *                otherwise OPEN_EXISTING.
 *   access: STGM_READ / STGM_WRITE / STGM_READWRITE; sharing from STGM_SHARE_*; dwAttributes as CreateFile's.
 *   pstmTemplate must be NULL (documented: reserved).
 * Files go through kexnt's own CreateFileW (paths kexnt knows, Unicode names). Transactions (STGM_TRANSACTED) and
 * region locks are not offered, as with the system's file streams (E_INVALIDARG / STG_E_INVALIDFUNCTION).
 */
#include "kexnt_common.h"
#include <objidl.h>

HANDLE KEXAPI kex_CreateFileW(LPCWSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa, DWORD disp, DWORD flags, HANDLE tmpl);

typedef struct {
    IStreamVtbl *vt;
    LONG ref;
    HANDLE f;
    DWORD mode;
    WCHAR *name;
} FSTREAM;

static void *co_alloc(SIZE_T n) { typedef void *(WINAPI *T)(SIZE_T); static T f; if (!f) f = (T)(void *)kex_sysproc("OLE32.DLL", "CoTaskMemAlloc"); return f ? f(n) : NULL; }
static HRESULT hr_last(void) { DWORD e = GetLastError(); return e ? HRESULT_FROM_WIN32(e) : E_FAIL; }

static HRESULT STDMETHODCALLTYPE fs_qi(IStream *s, REFIID iid, void **out)
{
    static const IID iid_unk = {0x00000000,0,0,{0xC0,0,0,0,0,0,0,0x46}};
    static const IID iid_seq = {0x0c733a30,0x2a1c,0x11ce,{0xad,0xe5,0x00,0xaa,0x00,0x44,0x77,0x3d}};
    static const IID iid_stm = {0x0000000c,0,0,{0xC0,0,0,0,0,0,0,0x46}};
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &iid_unk) || IsEqualIID(iid, &iid_seq) || IsEqualIID(iid, &iid_stm)) {
        *out = s; s->lpVtbl->AddRef(s); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE fs_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((FSTREAM *)s)->ref); }
static ULONG STDMETHODCALLTYPE fs_release(IStream *s)
{
    FSTREAM *t = (FSTREAM *)s; LONG r = InterlockedDecrement(&t->ref);
    if (!r) { CloseHandle(t->f); if (t->name) HeapFree(GetProcessHeap(), 0, t->name); HeapFree(GetProcessHeap(), 0, t); }
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE fs_read(IStream *s, void *buf, ULONG n, ULONG *got)
{
    DWORD g = 0;
    if (!buf) return STG_E_INVALIDPOINTER;
    if (!ReadFile(((FSTREAM *)s)->f, buf, n, &g, NULL)) { if (got) *got = 0; return STG_E_READFAULT; }
    if (got) *got = g;
    return g < n ? S_FALSE : S_OK;
}
static HRESULT STDMETHODCALLTYPE fs_write(IStream *s, const void *buf, ULONG n, ULONG *put)
{
    DWORD p = 0;
    if (!buf) return STG_E_INVALIDPOINTER;
    if (!WriteFile(((FSTREAM *)s)->f, buf, n, &p, NULL)) {
        if (put) *put = 0;
        return GetLastError() == ERROR_ACCESS_DENIED ? STG_E_ACCESSDENIED : STG_E_WRITEFAULT;
    }
    if (put) *put = p;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE fs_seek(IStream *s, LARGE_INTEGER d, DWORD origin, ULARGE_INTEGER *pos)
{
    LONG hi = d.HighPart; DWORD lo, how;
    switch (origin) { case STREAM_SEEK_SET: how = FILE_BEGIN; break; case STREAM_SEEK_CUR: how = FILE_CURRENT; break;
                      case STREAM_SEEK_END: how = FILE_END; break; default: return STG_E_INVALIDFUNCTION; }
    SetLastError(0);
    lo = SetFilePointer(((FSTREAM *)s)->f, (LONG)d.LowPart, &hi, how);
    if (lo == INVALID_SET_FILE_POINTER && GetLastError()) return STG_E_INVALIDFUNCTION;
    if (pos) { pos->LowPart = lo; pos->HighPart = (DWORD)hi; }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE fs_setsize(IStream *s, ULARGE_INTEGER n)
{
    FSTREAM *t = (FSTREAM *)s; LONG ohi = 0, hi = (LONG)n.HighPart; DWORD olo; HRESULT r = S_OK;
    olo = SetFilePointer(t->f, 0, &ohi, FILE_CURRENT);
    if (SetFilePointer(t->f, (LONG)n.LowPart, &hi, FILE_BEGIN) == INVALID_SET_FILE_POINTER && GetLastError()) r = STG_E_INVALIDFUNCTION;
    else if (!SetEndOfFile(t->f)) r = STG_E_MEDIUMFULL;
    SetFilePointer(t->f, (LONG)olo, &ohi, FILE_BEGIN);
    return r;
}
static HRESULT STDMETHODCALLTYPE fs_copyto(IStream *s, IStream *dst, ULARGE_INTEGER n, ULARGE_INTEGER *rd, ULARGE_INTEGER *wr)
{
    BYTE buf[8192]; ULONGLONG left = n.QuadPart, tr = 0, tw = 0; HRESULT r = S_OK;
    if (!dst) return STG_E_INVALIDPOINTER;
    while (left) {
        ULONG want = left > sizeof(buf) ? sizeof(buf) : (ULONG)left, got = 0, put = 0;
        r = fs_read(s, buf, want, &got); if (FAILED(r)) break;
        tr += got;
        if (got) { r = dst->lpVtbl->Write(dst, buf, got, &put); tw += put; if (FAILED(r)) break; }
        if (got < want) { r = S_OK; break; }
        left -= got;
    }
    if (rd) rd->QuadPart = tr;
    if (wr) wr->QuadPart = tw;
    return r;
}
static HRESULT STDMETHODCALLTYPE fs_commit(IStream *s, DWORD flags) { (void)flags; FlushFileBuffers(((FSTREAM *)s)->f); return S_OK; }
static HRESULT STDMETHODCALLTYPE fs_revert(IStream *s) { (void)s; return S_OK; }   /* not transacted: nothing to undo */
static HRESULT STDMETHODCALLTYPE fs_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER n, DWORD t) { (void)s; (void)o; (void)n; (void)t; return STG_E_INVALIDFUNCTION; }
static HRESULT STDMETHODCALLTYPE fs_stat(IStream *s, STATSTG *st, DWORD flag)
{
    FSTREAM *t = (FSTREAM *)s; BY_HANDLE_FILE_INFORMATION fi;
    if (!st) return STG_E_INVALIDPOINTER;
    memset(st, 0, sizeof(*st));
    if (!GetFileInformationByHandle(t->f, &fi)) return hr_last();
    st->type = STGTY_STREAM;
    st->cbSize.LowPart = fi.nFileSizeLow; st->cbSize.HighPart = fi.nFileSizeHigh;
    st->mtime = fi.ftLastWriteTime; st->ctime = fi.ftCreationTime; st->atime = fi.ftLastAccessTime;
    st->grfMode = t->mode;
    if (!(flag & STATFLAG_NONAME) && t->name) {
        int n = lstrlenW(t->name) + 1;
        if (!(st->pwcsName = (WCHAR *)co_alloc(n * sizeof(WCHAR)))) return E_OUTOFMEMORY;
        memcpy(st->pwcsName, t->name, n * sizeof(WCHAR));
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE fs_clone(IStream *s, IStream **out) { (void)s; if (out) *out = NULL; return E_NOTIMPL; }

static IStreamVtbl g_vt = { fs_qi, fs_addref, fs_release, fs_read, fs_write, fs_seek, fs_setsize, fs_copyto,
                            fs_commit, fs_revert, fs_lock, fs_lock, fs_stat, fs_clone };

HRESULT KEXAPI kex_SHCreateStreamOnFileEx(LPCWSTR file, DWORD mode, DWORD attrs, BOOL create, IStream *tmpl, IStream **out)
{
    DWORD access, share, disp; HANDLE h; FSTREAM *t; const WCHAR *base; int n;
    if (!out) return E_INVALIDARG;
    *out = NULL;
    if (!file || tmpl || (mode & STGM_TRANSACTED)) return E_INVALIDARG;
    switch (mode & 0x3) {
    case STGM_READ: access = GENERIC_READ; break;
    case STGM_WRITE: access = GENERIC_WRITE; break;
    case STGM_READWRITE: access = GENERIC_READ | GENERIC_WRITE; break;
    default: return E_INVALIDARG;
    }
    switch (mode & 0x70) {
    case STGM_SHARE_DENY_NONE: case 0: share = FILE_SHARE_READ | FILE_SHARE_WRITE; break;
    case STGM_SHARE_DENY_READ: share = FILE_SHARE_WRITE; break;
    case STGM_SHARE_DENY_WRITE: share = FILE_SHARE_READ; break;
    case STGM_SHARE_EXCLUSIVE: share = 0; break;
    default: return E_INVALIDARG;
    }
    if (mode & STGM_CREATE) disp = CREATE_ALWAYS;
    else if (create) disp = OPEN_ALWAYS;   /* STGM_FAILIFTHERE (0) with fCreate: create if missing, open if present */
    else disp = OPEN_EXISTING;
    h = kex_CreateFileW(file, access, share, NULL, disp, attrs ? attrs : FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return hr_last();
    if (!(t = (FSTREAM *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*t)))) { CloseHandle(h); return E_OUTOFMEMORY; }
    for (base = file; *file; file++) if (*file == '\\' || *file == '/') base = file + 1;
    n = lstrlenW(base) + 1;
    if ((t->name = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, n * sizeof(WCHAR)))) memcpy(t->name, base, n * sizeof(WCHAR));
    t->vt = &g_vt; t->ref = 1; t->f = h; t->mode = mode;
    *out = (IStream *)t;
    return S_OK;
}
