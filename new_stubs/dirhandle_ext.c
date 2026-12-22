/*
 * dirhandle_ext.c - KernelEx-NG: handles to directories (CreateFile + FILE_FLAG_BACKUP_SEMANTICS).
 *
 * NT opens a directory with CreateFile when FILE_FLAG_BACKUP_SEMANTICS is given; programs then ask the handle
 * for times/attributes (GetFileInformationByHandle, GetFileTime) and close it. Windows 98 cannot open
 * directories at all: CreateFile fails with ERROR_ACCESS_DENIED. Mozilla's OS.File.stat() does exactly this;
 * in Mypal 29 the search service died on it ("Win error 5 during operation open on file
 * ...\browser\searchplugins"), and with it the address bar (2026-11-02).
 * A directory handle here is a real kernel object (an event, so CloseHandle/DuplicateHandle work) remembered
 * with the directory's full path; the file-information calls answer from FindFirstFile / GetFileAttributes.
 */
#include "kexnt_common.h"

/* build NEXT: lists without a limit. The tables held 64 directory handles and 64 pending ReadDirectoryChangesW requests. A
 * program that watches one folder per handle (Java's WatchService, .NET's FileSystemWatcher) got ERROR_ACCESS_DENIED for the
 * 65th folder: the full table made CreateFile fall through to Windows 98's, which cannot open directories. Each handle now has
 * an entry of its own, which also holds its pending requests. Hashed, because CloseHandle, GetFileType, GetFileSize... ask
 * here about every handle; an empty chain is answered without the lock (a handle's entry is linked before the program gets it). */
typedef struct RDC { struct RDC *next; LPOVERLAPPED ov; } RDC;
typedef struct DIRH { struct DIRH *next; HANDLE h; RDC *rdc; char path[MAX_PATH]; } DIRH;
#define NDHB 64
#define DHB(h) (((DWORD)(ULONG_PTR)(h) >> 2) & (NDHB - 1))      /* Windows 98's handles are multiples of 4 */
static DIRH *g_dh[NDHB];
static volatile LONG g_dh_lock;
static void dlock(void) { kex_spin_acquire((volatile LONG *)&g_dh_lock); }
static void dunlock(void) { InterlockedExchange((LONG *)&g_dh_lock, 0); }
static DIRH **dfind(HANDLE h)        /* lock held: the link that points to h's entry (for unlinking), or NULL */
{
    DIRH **p;
    for (p = &g_dh[DHB(h)]; *p; p = &(*p)->next) if ((*p)->h == h) return p;
    return NULL;
}

/* CreateFileA path for directories: returns a handle, or NULL if this is not a directory request.
 * build NEXT: INVALID_HANDLE_VALUE (error set) when there is no memory for it; the callers return any non-NULL answer as it is */
HANDLE kex_dir_open(LPCSTR name, DWORD disp, DWORD flags)
{
    char full[MAX_PATH], *fp; DWORD a; HANDLE h; DIRH *d;
    if (!(flags & FILE_FLAG_BACKUP_SEMANTICS) || !name) return NULL;
    if (disp != OPEN_EXISTING && disp != OPEN_ALWAYS) return NULL;
    a = GetFileAttributesA(name);
    if (a == 0xFFFFFFFF || !(a & FILE_ATTRIBUTE_DIRECTORY)) return NULL;
    if (!GetFullPathNameA(name, sizeof(full), full, &fp)) return NULL;
    if (!(d = (DIRH *)HeapAlloc(GetProcessHeap(), 0, sizeof(*d)))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    if (!(h = CreateEventA(NULL, TRUE, TRUE, NULL))) { a = GetLastError(); HeapFree(GetProcessHeap(), 0, d); SetLastError(a); return INVALID_HANDLE_VALUE; }
    d->h = h; d->rdc = NULL; lstrcpynA(d->path, full, MAX_PATH);
    dlock(); d->next = g_dh[DHB(h)]; g_dh[DHB(h)] = d; dunlock();
    SetLastError(0);
    return h;
}

static BOOL dir_path(HANDLE h, char *out)
{
    DIRH **p;
    if (!h || h == INVALID_HANDLE_VALUE || !g_dh[DHB(h)]) return FALSE;
    dlock();
    if ((p = dfind(h)) != NULL && out) lstrcpyA(out, (*p)->path);
    dunlock();
    return p != NULL;
}

BOOL kex_dir_is(HANDLE h) { return dir_path(h, NULL); }
BOOL kex_dir_path_of(HANDLE h, char *out) { return dir_path(h, out); }   /* build 149: link_ext.c */

/* ReadDirectoryChangesW (build 21). Win98's KERNEL32 export fails it. With an OVERLAPPED the request is
 * accepted and stays pending (no change is ever reported); closing the directory handle completes it with
 * ERROR_OPERATION_ABORTED - event, OVERLAPPED status and completion-port packet - as NT does. Chromium's
 * FilePathWatcher (base/files/file_path_watcher_win.cc) relies on exactly that to retire a watch. */
void kex_iocp_done2(HANDLE h, LPOVERLAPPED ov, HANDLE ev, DWORD bytes, DWORD err, BOOL immediate);   /* iocp_ext.c */
BOOL KEXAPI kex_ReadDirectoryChangesW_0(HANDLE h, LPVOID buf, DWORD len, BOOL subtree, DWORD filter, LPDWORD ret,
                                       LPOVERLAPPED ov, LPOVERLAPPED_COMPLETION_ROUTINE routine)
{
    DIRH **p; RDC *r;
    (void)buf; (void)subtree; (void)filter; (void)routine;
    if (!dir_path(h, NULL)) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    if (!len || !ov) { SetLastError(ERROR_NOT_SUPPORTED); return FALSE; }   /* a synchronous call would wait forever */
    if (!(r = (RDC *)HeapAlloc(GetProcessHeap(), 0, sizeof(*r)))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    r->ov = ov;
    /* build NEXT: before the request is linked - from then on another thread's CloseHandle/CancelIo may complete it, and the
     * program may free the OVERLAPPED (written afterwards, "pending" could overwrite "cancelled") */
    ov->Internal = 0x103; ov->InternalHigh = 0;                                 /* STATUS_PENDING */
    if (ov->hEvent) ResetEvent(ov->hEvent);
    if (ret) *ret = 0;
    dlock();
    if ((p = dfind(h)) != NULL) { r->next = (*p)->rdc; (*p)->rdc = r; }
    dunlock();
    if (!p) { HeapFree(GetProcessHeap(), 0, r); SetLastError(ERROR_INVALID_HANDLE); return FALSE; }   /* closed meanwhile */
    return TRUE;
}

/* Complete requests already taken off their handle's entry as cancelled, oldest first, and free them (no lock held).
 * Returns how many. */
static int rdc_abort(HANDLE h, RDC *l)
{
    RDC *r, *o = NULL; int n = 0;
    while ((r = l) != NULL) { l = r->next; r->next = o; o = r; }                 /* newest first -> oldest first */
    while ((r = o) != NULL) {
        LPOVERLAPPED ov = r->ov; HANDLE ev = ov->hEvent;                         /* before signalling (build 37) */
        o = r->next; HeapFree(GetProcessHeap(), 0, r); n++;
        ov->InternalHigh = 0; ov->Internal = 0xC0000120;                         /* STATUS_CANCELLED */
        kex_iocp_done2(h, ov, ev, 0, ERROR_OPERATION_ABORTED, FALSE);
        if (ev) SetEvent(ev);
    }
    return n;
}

void kex_dir_close(HANDLE h)
{
    DIRH **p, *d = NULL; DWORD e;
    if (!h || !g_dh[DHB(h)]) return;                  /* nearly every CloseHandle ends here */
    dlock();
    if ((p = dfind(h)) != NULL) { d = *p; *p = d->next; }
    dunlock();
    if (!d) return;
    e = GetLastError();
    rdc_abort(h, d->rdc);
    HeapFree(GetProcessHeap(), 0, d);
    SetLastError(e);
}

/* build 190: CancelIo on a directory handle completes its pending ReadDirectoryChangesW requests as cancelled (status,
 * event, completion-port packet), as NT does - the handle stays open. OneNote 2007 retires its notebook-folder watcher
 * with GetOverlappedResult(wait FALSE) -> ERROR_IO_INCOMPLETE -> CancelIo, then waits for the request; with Windows 98's
 * CancelIo nothing completed and OneNote never closed (main thread in WaitForMultipleObjectsEx(wait all) for the
 * watcher thread). Returns the number of requests completed. */
int kex_dir_cancel(HANDLE h)
{
    DIRH **p; RDC *l = NULL;
    if (!h || !g_dh[DHB(h)]) return -1;
    dlock();
    if ((p = dfind(h)) != NULL) { l = (*p)->rdc; (*p)->rdc = NULL; }
    dunlock();
    return p ? rdc_abort(h, l) : -1;
}

static BOOL dir_info(HANDLE h, BY_HANDLE_FILE_INFORMATION *fi)
{
    char p[MAX_PATH], root[4]; WIN32_FIND_DATAA fd; HANDLE f; DWORD serial = 0, hash = 2166136261UL; int n; const char *s;
    if (!dir_path(h, p)) return FALSE;
    memset(fi, 0, sizeof(*fi));
    n = lstrlenA(p);
    while (n > 3 && p[n - 1] == '\\') p[--n] = 0;               /* "C:\dir\" -> "C:\dir" for FindFirstFile */
    f = FindFirstFileA(p, &fd);
    if (f != INVALID_HANDLE_VALUE) {
        FindClose(f);
        fi->dwFileAttributes = fd.dwFileAttributes;
        fi->ftCreationTime = fd.ftCreationTime; fi->ftLastAccessTime = fd.ftLastAccessTime; fi->ftLastWriteTime = fd.ftLastWriteTime;
    } else
        fi->dwFileAttributes = GetFileAttributesA(p) | FILE_ATTRIBUTE_DIRECTORY;   /* a drive root */
    if (p[0] && p[1] == ':') { root[0] = p[0]; root[1] = ':'; root[2] = '\\'; root[3] = 0;
        GetVolumeInformationA(root, NULL, 0, &serial, NULL, NULL, NULL, 0); }
    fi->dwVolumeSerialNumber = serial;
    fi->nNumberOfLinks = 1;
    for (s = p; *s; s++) { char c = *s; if (c >= 'a' && c <= 'z') c -= 32; hash = (hash ^ (BYTE)c) * 16777619UL; }
    fi->nFileIndexLow = hash; fi->nFileIndexHigh = 0x4B58;      /* stable per path, never 0 */
    return TRUE;
}

BOOL KEXAPI kex_GetFileInformationByHandle_0(HANDLE h, BY_HANDLE_FILE_INFORMATION *fi)
{
    if (!fi) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (kex_dir_is(h)) return dir_info(h, fi);
    return GetFileInformationByHandle(h, fi);
}

BOOL KEXAPI kex_GetFileTime(HANDLE h, FILETIME *c, FILETIME *a, FILETIME *w)
{
    BY_HANDLE_FILE_INFORMATION fi;
    if (!kex_dir_is(h)) return GetFileTime(h, c, a, w);
    if (!dir_info(h, &fi)) return FALSE;
    if (c) *c = fi.ftCreationTime;
    if (a) *a = fi.ftLastAccessTime;
    if (w) *w = fi.ftLastWriteTime;
    return TRUE;
}

BOOL KEXAPI kex_SetFileTime(HANDLE h, const FILETIME *c, const FILETIME *a, const FILETIME *w)
{
    if (kex_dir_is(h)) return TRUE;                       /* 9x keeps no settable directory times: accept */
    return SetFileTime(h, c, a, w);
}

DWORD KEXAPI kex_GetFileSize_0(HANDLE h, LPDWORD hi)
{
    if (kex_dir_is(h)) { if (hi) *hi = 0; SetLastError(0); return 0; }
    return GetFileSize(h, hi);
}
