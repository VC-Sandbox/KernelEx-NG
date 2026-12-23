/* kxstream.c - KernelEx-NG (build NEXT): the file stream of Wine's gdiplus (LGPL 2.1+ like the rest of this folder).
 * Wine uses SHLWAPI's SHCreateStreamOnFileW. The one of Windows 98 with Internet Explorer 5 or 6 answers IStream::Stat with
 * E_NOTIMPL, and Microsoft's Windows Imaging Component asks Stat for the size before it reads: with .NET 3.x installed, GDI+
 * could not load any BMP, PNG, JPEG or TIFF file (probes/gdipload.c shows the calls). Own code. */
#include <windows.h>
#include <objidl.h>

typedef struct {
    IStream iface;
    LONG ref;
    HANDLE file;
    DWORD access;
    int dirty;               /* the buffer holds written bytes that are not in the file yet */
    DWORD at, len, pos;      /* place of the buffer in the file, bytes in it, place in it */
    BYTE buf[16384];
} FSTREAM;

static HRESULT last_error(void) { DWORD e = GetLastError(); return e ? HRESULT_FROM_WIN32(e) : E_FAIL; }

/* write out what was written, or forget what was read ahead; the file pointer is then at the stream's place */
static HRESULT settle(FSTREAM *s)
{
    HRESULT hr = S_OK; DWORD done;
    if (s->dirty) {
        if (s->len && (!WriteFile(s->file, s->buf, s->len, &done, NULL) || done != s->len)) {
            hr = GetLastError() ? last_error() : STG_E_MEDIUMFULL;
        }
        s->at += s->len;
    } else {
        s->at += s->pos;
        if (s->pos != s->len && SetFilePointer(s->file, s->at, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER) hr = last_error();
    }
    s->dirty = 0; s->len = s->pos = 0;
    return hr;
}

static HRESULT WINAPI fs_QueryInterface(IStream *This, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_ISequentialStream) || IsEqualGUID(iid, &IID_IStream)) {
        *out = This; IStream_AddRef(This); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fs_AddRef(IStream *This) { return InterlockedIncrement(&((FSTREAM *)This)->ref); }
static ULONG WINAPI fs_Release(IStream *This)
{
    FSTREAM *s = (FSTREAM *)This; LONG ref = InterlockedDecrement(&s->ref);
    if (!ref) { settle(s); CloseHandle(s->file); HeapFree(GetProcessHeap(), 0, s); }
    return ref;
}
static HRESULT WINAPI fs_Read(IStream *This, void *data, ULONG size, ULONG *done)
{
    FSTREAM *s = (FSTREAM *)This; HRESULT hr = S_OK; ULONG n, total = 0;
    if (done) *done = 0;
    if (!data) return STG_E_INVALIDPOINTER;
    if (!(s->access & GENERIC_READ)) return STG_E_ACCESSDENIED;
    if (s->dirty && FAILED(hr = settle(s))) return hr;
    while (size) {
        if (s->pos == s->len) {
            s->at += s->len; s->pos = s->len = 0;
            if (size >= sizeof(s->buf)) {                       /* large pieces: straight from the file */
                if (!ReadFile(s->file, data, size, &n, NULL)) { hr = last_error(); break; }
                s->at += n; total += n;
                break;
            }
            if (!ReadFile(s->file, s->buf, sizeof(s->buf), &s->len, NULL)) { s->len = 0; hr = last_error(); break; }
            if (!s->len) break;
        }
        n = min(size, s->len - s->pos);
        memcpy(data, s->buf + s->pos, n);
        s->pos += n; data = (BYTE *)data + n; size -= n; total += n;
    }
    if (done) *done = total;
    return hr;
}
static HRESULT WINAPI fs_Write(IStream *This, const void *data, ULONG size, ULONG *done)
{
    FSTREAM *s = (FSTREAM *)This; HRESULT hr; ULONG n, total = 0;
    if (done) *done = 0;
    if (!data) return STG_E_INVALIDPOINTER;
    if (!(s->access & GENERIC_WRITE)) return STG_E_ACCESSDENIED;
    if (!s->dirty && FAILED(hr = settle(s))) return hr;
    s->dirty = 1;
    while (size) {
        n = min(size, sizeof(s->buf) - s->len);
        memcpy(s->buf + s->len, (const BYTE *)data + total, n);
        s->len += n; size -= n;
        if (s->len == sizeof(s->buf)) { if (FAILED(hr = settle(s))) return hr; s->dirty = 1; }
        total += n;
    }
    if (done) *done = total;
    return S_OK;
}
static HRESULT WINAPI fs_Seek(IStream *This, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *place)
{
    FSTREAM *s = (FSTREAM *)This; HRESULT hr; LONGLONG to = move.QuadPart; DWORD size;
    if (origin == STREAM_SEEK_CUR) to += (LONGLONG)s->at + (s->dirty ? s->len : s->pos);
    else if (origin == STREAM_SEEK_END) {
        if (s->dirty && FAILED(hr = settle(s))) return hr;
        if ((size = GetFileSize(s->file, NULL)) == INVALID_FILE_SIZE) return last_error();
        to += size;
    } else if (origin != STREAM_SEEK_SET) return STG_E_INVALIDFUNCTION;
    if (to < 0 || to > 0xFFFFFFFELL) return STG_E_INVALIDFUNCTION;
    if (s->dirty ? to != (LONGLONG)s->at + s->len : to < s->at || to > (LONGLONG)s->at + s->len) {
        LONG high = 0;
        if (FAILED(hr = settle(s))) return hr;
        if (SetFilePointer(s->file, (DWORD)to, &high, FILE_BEGIN) == INVALID_SET_FILE_POINTER && GetLastError()) return last_error();
        s->at = (DWORD)to;
    } else if (!s->dirty) s->pos = (DWORD)to - s->at;
    if (place) place->QuadPart = to;
    return S_OK;
}
static HRESULT WINAPI fs_SetSize(IStream *This, ULARGE_INTEGER size)
{
    FSTREAM *s = (FSTREAM *)This; HRESULT hr;
    if (!(s->access & GENERIC_WRITE)) return STG_E_ACCESSDENIED;
    if (size.u.HighPart) return STG_E_INVALIDFUNCTION;
    if (FAILED(hr = settle(s))) return hr;
    if (SetFilePointer(s->file, size.u.LowPart, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER || !SetEndOfFile(s->file)) hr = last_error();
    SetFilePointer(s->file, s->at, NULL, FILE_BEGIN);
    return hr;
}
static HRESULT WINAPI fs_CopyTo(IStream *This, IStream *dst, ULARGE_INTEGER size, ULARGE_INTEGER *read, ULARGE_INTEGER *written)
{
    BYTE buf[4096]; HRESULT hr = S_OK; ULONG n, w; ULONGLONG in = 0, out = 0;
    if (!dst) return STG_E_INVALIDPOINTER;
    while (size.QuadPart) {
        if (FAILED(hr = fs_Read(This, buf, (ULONG)min(size.QuadPart, sizeof(buf)), &n)) || !n) break;
        in += n; size.QuadPart -= n; w = 0;
        hr = IStream_Write(dst, buf, n, &w); out += w;
        if (FAILED(hr)) break;
    }
    if (read) read->QuadPart = in;
    if (written) written->QuadPart = out;
    return hr;
}
static HRESULT WINAPI fs_Commit(IStream *This, DWORD flags) { FSTREAM *s = (FSTREAM *)This; return s->dirty ? settle(s) : S_OK; }
static HRESULT WINAPI fs_Revert(IStream *This) { return S_OK; }
static HRESULT WINAPI fs_LockRegion(IStream *This, ULARGE_INTEGER at, ULARGE_INTEGER n, DWORD type) { return STG_E_INVALIDFUNCTION; }
static HRESULT WINAPI fs_UnlockRegion(IStream *This, ULARGE_INTEGER at, ULARGE_INTEGER n, DWORD type) { return STG_E_INVALIDFUNCTION; }
static HRESULT WINAPI fs_Stat(IStream *This, STATSTG *st, DWORD flags)
{
    FSTREAM *s = (FSTREAM *)This; HRESULT hr;
    if (!st) return STG_E_INVALIDPOINTER;
    memset(st, 0, sizeof(*st));
    if (s->dirty && FAILED(hr = settle(s))) return hr;
    st->type = STGTY_STREAM;
    if ((st->cbSize.u.LowPart = GetFileSize(s->file, NULL)) == INVALID_FILE_SIZE) return last_error();
    GetFileTime(s->file, &st->ctime, &st->atime, &st->mtime);
    st->grfMode = (s->access & GENERIC_WRITE) ? ((s->access & GENERIC_READ) ? STGM_READWRITE : STGM_WRITE) : STGM_READ;
    return S_OK;
}
static HRESULT WINAPI fs_Clone(IStream *This, IStream **out) { if (out) *out = NULL; return E_NOTIMPL; }

static IStreamVtbl fs_vtbl = {
    fs_QueryInterface, fs_AddRef, fs_Release, fs_Read, fs_Write, fs_Seek, fs_SetSize, fs_CopyTo,
    fs_Commit, fs_Revert, fs_LockRegion, fs_UnlockRegion, fs_Stat, fs_Clone
};

static HANDLE open_file(const WCHAR *name, DWORD access, DWORD how)
{
    HANDLE h = CreateFileW(name, access, FILE_SHARE_READ, NULL, how, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED) {      /* Windows 98's own */
        char path[MAX_PATH * 2];
        if (!WideCharToMultiByte(CP_ACP, 0, name, -1, path, sizeof(path), NULL, NULL)) return h;
        h = CreateFileA(path, access, FILE_SHARE_READ, NULL, how, FILE_ATTRIBUTE_NORMAL, NULL);
    }
    return h;
}
/* writing: the file is made new, and can be read back (an encoder may) */
HRESULT kx_file_stream(const WCHAR *name, BOOL write, IStream **stream)
{
    FSTREAM *s; DWORD access = write ? GENERIC_READ | GENERIC_WRITE : GENERIC_READ; HANDLE h;
    *stream = NULL;
    h = open_file(name, access, write ? CREATE_ALWAYS : OPEN_EXISTING);
    if (h == INVALID_HANDLE_VALUE) return last_error();
    if (!(s = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*s)))) { CloseHandle(h); return E_OUTOFMEMORY; }
    s->iface.lpVtbl = &fs_vtbl; s->ref = 1; s->file = h; s->access = access;
    *stream = &s->iface;
    return S_OK;
}
