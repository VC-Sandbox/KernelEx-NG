/* fview_ext.c - read-only views of files that are also written with WriteFile (2026-11-10, build 23).
 *
 * On NT a mapped view of a file and ReadFile/WriteFile on the same file share one cache: what WriteFile
 * stores is immediately visible in the view. On Windows 98 they do not (the pager reads the file into its own
 * pages; WriteFile goes through VCACHE), so a view shows stale data after a write.
 * SQLite relies on the NT behaviour: with memory-mapped I/O it READS the database through a PAGE_READONLY
 * view of the very handle it WRITES with (sqlite3.c winMapfile/winWrite). Chromium turns that on for every
 * database (sql/database.cc: "PRAGMA mmap_size=268435456"), so on Win98 a fresh profile's databases failed
 * right after their first write ("Failed to set up eq_classes table", "Profile error occurred").
 *
 * Here: a PAGE_READONLY mapping made from a file handle that was opened for writing gets, per view, a private
 * copy of that file range (VirtualAlloc: 64 KB aligned like NT views) instead of a Win98 view, and every
 * WriteFile through that handle is copied into the views that overlap it. Files opened read-only
 * (resources, ICU data, ...) and writable mappings keep real Win98 views.
 * Limits: writes through another handle or another process are not seen (they are not on Win98 either).
 */
#include "kexnt_common.h"
#include <string.h>
void kex_trace(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
BOOL KEXAPI kex_ReadFile(HANDLE h, LPVOID buf, DWORD n, LPDWORD got, LPOVERLAPPED ov);   /* pipe_ext.c */

#define NWR    8192            /* handle/4 slots: handles opened for writing */
#define NSEC   128
#define NVIEW  256
#define MAX_VIEW (64UL * 1024 * 1024)

static BYTE g_wr[NWR];
typedef struct { HANDLE sec, file; } FSEC;
typedef struct { BYTE *base; DWORD size; HANDLE file; DWORD off; } FVIEW;
static FSEC g_sec[NSEC];
static FVIEW g_view[NVIEW];
static volatile LONG g_lock, g_nsec, g_nview;

static void lk(void) { kex_spin_acquire(&g_lock); }
static void ulk(void) { InterlockedExchange((LONG *)&g_lock, 0); }
static DWORD slot(HANDLE h) { return (DWORD)(ULONG_PTR)h >> 2; }

/* CreateFile succeeded (pipe_ext.c): remember whether the handle can write. */
void kex_fview_file_opened(HANDLE h, DWORD access)
{
    DWORD s = slot(h);
    if (h == INVALID_HANDLE_VALUE || s >= NWR) return;
    g_wr[s] = (access & (GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_DATA | FILE_APPEND_DATA)) ? 1 : 2;   /* 2 = read-only */
}
/* build 66: what kexnt knows about a file handle - 1 writable, 2 read-only, 0 unknown (NtQueryObject) */
int kex_fview_access(HANDLE h) { DWORD s = slot(h); return (h && h != INVALID_HANDLE_VALUE && s < NWR) ? g_wr[s] : 0; }
/* DuplicateHandle in this process: the copy has the source's rights (same access) or the asked ones */
void kex_fview_dup(HANDLE src, HANDLE dst, BOOL same, DWORD access)
{
    DWORD s = slot(src), d = slot(dst);
    if (!dst || dst == INVALID_HANDLE_VALUE || d >= NWR) return;
    if (same) g_wr[d] = s < NWR ? g_wr[s] : 0;
    else if (s < NWR && g_wr[s]) g_wr[d] = (g_wr[s] == 1 && (access & (GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_DATA | FILE_APPEND_DATA))) ? 1 : 2;
    else g_wr[d] = 0;
}

/* CreateFileMapping succeeded (shm_ext.c). */
static void rsec_add(HANDLE sec, HANDLE file, DWORD protect);
void kex_fview_section(HANDLE sec, HANDLE file, DWORD protect)
{
    int i;
    if (sec && file && file != INVALID_HANDLE_VALUE) rsec_add(sec, file, protect);   /* build 149 */
    if (!sec || !file || file == INVALID_HANDLE_VALUE || (protect & 0xFF) != PAGE_READONLY) return;
    if (slot(file) >= NWR || g_wr[slot(file)] != 1 || GetFileType(file) != FILE_TYPE_DISK) return;
    lk();
    for (i = 0; i < NSEC; i++) if (!g_sec[i].sec) { g_sec[i].sec = sec; g_sec[i].file = file; g_nsec++; break; }
    ulk();
    { static LONG n; if (InterlockedIncrement(&n) <= 40) kex_trace("fview: read-only mapping of a writable file", (DWORD)(ULONG_PTR)sec, (DWORD)(ULONG_PTR)file, i < NSEC, 0); }
}

/* MapViewOfFile: a private, filled view - or NULL to let Win98 map it. */
LPVOID kex_fview_map(HANDLE sec, DWORD access, DWORD hi, DWORD lo, SIZE_T n)
{
    HANDLE file = NULL; int i; BYTE *b; DWORD size, got = 0, fsz, fhi = 0; LONG ph = 0; DWORD pl; OVERLAPPED ov; BOOL ok;
    if (!g_nsec || access != FILE_MAP_READ || hi) return NULL;
    lk();
    for (i = 0; i < NSEC; i++) if (g_sec[i].sec == sec) { file = g_sec[i].file; break; }
    ulk();
    if (!file) return NULL;
    fsz = GetFileSize(file, &fhi);
    if (fsz == 0xFFFFFFFF || fhi || lo >= fsz) return NULL;
    size = n ? (DWORD)n : fsz - lo;
    if (!size || size > MAX_VIEW) return NULL;
    if (!(b = (BYTE *)VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE))) return NULL;
    pl = SetFilePointer(file, 0, &ph, FILE_CURRENT);            /* the file position is the program's: keep it */
    ZeroMemory(&ov, sizeof(ov)); ov.Offset = lo;
    ok = kex_ReadFile(file, b, size < fsz - lo ? size : fsz - lo, &got, &ov);
    if (pl != 0xFFFFFFFF || GetLastError() == NO_ERROR) SetFilePointer(file, (LONG)pl, &ph, FILE_BEGIN);
    if (!ok) { VirtualFree(b, 0, MEM_RELEASE); kex_trace("fview: reading the file failed", (DWORD)(ULONG_PTR)file, lo, size, GetLastError()); return NULL; }
    lk();
    for (i = 0; i < NVIEW; i++) if (!g_view[i].base) { g_view[i].base = b; g_view[i].size = size; g_view[i].file = file; g_view[i].off = lo; g_nview++; break; }
    ulk();
    if (i == NVIEW) { VirtualFree(b, 0, MEM_RELEASE); return NULL; }
    { static LONG c; if (InterlockedIncrement(&c) <= 60) kex_trace("fview: private view", (DWORD)(ULONG_PTR)b, lo, size, (DWORD)(ULONG_PTR)file); }
    SetLastError(0);
    return b;
}

/* build 149: a view at a REQUESTED address below 2 GB. NT maps it there (or fails); Windows 98 puts every view in the
 * shared arena and returned another address for it. Java's HotSpot maps its class data sharing archive (classes.jsa,
 * FILE_MAP_COPY) at the address it has just released and, given another one, released that region a second time:
 * "os::release_memory failed" (hs_err, virtualspace.cpp:125) - every JRE with a CDS archive died at start. A copy or
 * read view of a file mapping at such an address is a private copy of the file range at exactly that address (NT:
 * a copy view is private; a read view does not see later writes here - a snapshot). Not free -> ERROR_INVALID_ADDRESS
 * as NT. The mapping is remembered by its file's path (the program may close the file handle). */
#define NRSEC 64
typedef struct { HANDLE sec; char path[MAX_PATH]; } RSEC;
static RSEC g_rsec[NRSEC];
static volatile LONG g_nrsec;
BOOL kex_fpath_get(HANDLE h, char *buf, DWORD cb);   /* fpath_ext.c */
static void rsec_add(HANDLE sec, HANDLE file, DWORD protect)
{
    char path[MAX_PATH]; int i; DWORD p = protect & 0xFF;
    if (p != PAGE_READONLY && p != PAGE_WRITECOPY && p != PAGE_EXECUTE_READ && p != PAGE_EXECUTE_WRITECOPY) return;
    if (GetFileType(file) != FILE_TYPE_DISK || !kex_fpath_get(file, path, sizeof(path))) return;
    lk();
    for (i = 0; i < NRSEC; i++) if (!g_rsec[i].sec) { g_rsec[i].sec = sec; lstrcpyA(g_rsec[i].path, path); g_nrsec++; break; }
    ulk();
}
LPVOID kex_fview_map_at(HANDLE sec, DWORD access, DWORD hi, DWORD lo, SIZE_T n, LPVOID base, BOOL *ours)
{
    char path[MAX_PATH]; int i; HANDLE f; BYTE *b; DWORD fsz, fhi = 0, size, got = 0, old; BOOL ok;
    *ours = FALSE;
    if (!g_nrsec || !base || (ULONG_PTR)base >= 0x80000000UL || hi || (access != FILE_MAP_COPY && access != FILE_MAP_READ)) return NULL;
    path[0] = 0;
    lk();
    for (i = 0; i < NRSEC; i++) if (g_rsec[i].sec == sec) { lstrcpyA(path, g_rsec[i].path); break; }
    ulk();
    if (!path[0]) return NULL;
    *ours = TRUE;
    if ((ULONG_PTR)base & 0xFFFF) { SetLastError(ERROR_MAPPED_ALIGNMENT); return NULL; }
    f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return NULL;
    fsz = GetFileSize(f, &fhi);
    if (fsz == 0xFFFFFFFF || fhi || lo > fsz || (!n && lo == fsz)) { CloseHandle(f); SetLastError(ERROR_INVALID_PARAMETER); return NULL; }
    size = n ? (DWORD)n : fsz - lo;
    b = (BYTE *)VirtualAlloc(base, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (b != (BYTE *)base) {
        if (b) VirtualFree(b, 0, MEM_RELEASE);
        CloseHandle(f); kex_trace("fview: view at a requested address - not free", (DWORD)(ULONG_PTR)base, size, 0, 0);
        SetLastError(ERROR_INVALID_ADDRESS); return NULL;
    }
    ok = SetFilePointer(f, (LONG)lo, NULL, FILE_BEGIN) != 0xFFFFFFFF && kex_ReadFile(f, b, size < fsz - lo ? size : fsz - lo, &got, NULL);
    CloseHandle(f);
    if (!ok) { VirtualFree(b, 0, MEM_RELEASE); SetLastError(ERROR_READ_FAULT); return NULL; }
    if (access == FILE_MAP_READ) VirtualProtect(b, size, PAGE_READONLY, &old);
    lk();
    for (i = 0; i < NVIEW; i++) if (!g_view[i].base) { g_view[i].base = b; g_view[i].size = size; g_view[i].file = NULL; g_view[i].off = lo; g_nview++; break; }
    ulk();
    if (i == NVIEW) { VirtualFree(b, 0, MEM_RELEASE); SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    { static LONG c; if (InterlockedIncrement(&c) <= 20) kex_trace("fview: private view at the requested address (view, offset, size, access)", (DWORD)(ULONG_PTR)b, lo, size, access); }
    SetLastError(0);
    return b;
}

/* UnmapViewOfFile: TRUE if a was one of ours (released). */
BOOL kex_fview_unmap(LPCVOID a)
{
    int i; BOOL f = FALSE;
    if (!g_nview || !a) return FALSE;
    lk();
    for (i = 0; i < NVIEW; i++) if (g_view[i].base == (const BYTE *)a) { g_view[i].base = NULL; g_nview--; f = TRUE; break; }
    ulk();
    if (f) VirtualFree((LPVOID)a, 0, MEM_RELEASE);
    return f;
}

/* WriteFile(h, buf, n) stored n bytes at off: show them in the views of h. */
void kex_fview_written(HANDLE h, const BYTE *buf, DWORD n, DWORD off_lo, DWORD off_hi)
{
    int i;
    if (!g_nview || !n || off_hi) return;
    lk();
    for (i = 0; i < NVIEW; i++) {
        FVIEW *v = &g_view[i]; DWORD a, b;
        if (!v->base || v->file != h) continue;
        a = off_lo > v->off ? off_lo : v->off;
        b = (off_lo + n < v->off + v->size) ? off_lo + n : v->off + v->size;
        if (off_lo + n < off_lo) b = v->off + v->size;            /* wrapped past 4 GB */
        if (a < b) memcpy(v->base + (a - v->off), buf + (a - off_lo), b - a);
    }
    ulk();
}
BOOL kex_fview_any(void) { return g_nview != 0; }

/* CloseHandle. */
void kex_fview_close(HANDLE h)
{
    int i;
    if (slot(h) < NWR) g_wr[slot(h)] = 0;
    if (g_nrsec) { lk(); for (i = 0; i < NRSEC; i++) if (g_rsec[i].sec == h) { g_rsec[i].sec = NULL; g_nrsec--; } ulk(); }
    if (!g_nsec && !g_nview) return;
    lk();
    for (i = 0; i < NSEC; i++) {
        if (g_sec[i].sec == h) { g_sec[i].sec = NULL; g_sec[i].file = NULL; g_nsec--; }
        else if (g_sec[i].sec && g_sec[i].file == h) g_sec[i].file = NULL;      /* its file is gone: later views are Win98's */
    }
    for (i = 0; i < NVIEW; i++) if (g_view[i].base && g_view[i].file == h) g_view[i].file = NULL;   /* a snapshot from now on */
    ulk();
}

/* FlushViewOfFile (build 24). SQLite's winSync calls FlushViewOfFile(view, 0) after every commit when the database
 * is memory-mapped and treats failure as SQLITE_IOERR_MMAP ("disk I/O error"). Win98 refuses it for our private
 * views (plain memory) and for KEXALIAS addresses. A private view never holds unwritten data (every write went
 * through WriteFile), so flushing it is a no-op; an alias is flushed through the real view. */
LPVOID kex_alias_real(LPCVOID a);                         /* shm_ext.c */
BOOL KEXAPI kex_FlushViewOfFile(LPCVOID a, SIZE_T n)
{
    int i; BOOL mine = FALSE; LPVOID real;
    if (g_nview && a) {
        lk();
        for (i = 0; i < NVIEW; i++)
            if (g_view[i].base && (const BYTE *)a >= g_view[i].base && (const BYTE *)a < g_view[i].base + g_view[i].size) { mine = TRUE; break; }
        ulk();
        if (mine) return TRUE;
    }
    if ((real = kex_alias_real(a)) != NULL) {
        /* build 149: a write through the alias sets the dirty bit in the ALIAS's page-table entry only, so flushing
         * the real view wrote nothing (the data reached the file only when the alias went - KEXALIAS re-dirties then).
         * Each writable page of the flushed range is written once through the real view first (lock or [p],0: same
         * value, dirty bit set), as kex_alias_release does for an old VxD. */
        MEMORY_BASIC_INFORMATION m; BYTE *p = (BYTE *)((ULONG_PTR)real & ~(ULONG_PTR)0xFFF), *e;
        BOOL kex_alias_query(LPCVOID a, PMEMORY_BASIC_INFORMATION m);
        SIZE_T len = n;
        if (!len && kex_alias_query(a, &m)) len = m.RegionSize;                /* 0 = to the end of the view */
        e = (BYTE *)real + len;
        for (; p < e; p += 4096)
            if (VirtualQuery(p, &m, sizeof(m)) == sizeof(m) && m.State == MEM_COMMIT &&
                ((m.Protect & 0xFF) == PAGE_READWRITE || (m.Protect & 0xFF) == PAGE_EXECUTE_READWRITE))
                __atomic_fetch_or((volatile LONG *)p, 0, __ATOMIC_SEQ_CST);
        a = real;
    }
    if (FlushViewOfFile(a, n)) return TRUE;
    { static LONG c; DWORD le = GetLastError();
      if (InterlockedIncrement(&c) <= 20) kex_trace("FlushViewOfFile failed", (DWORD)(ULONG_PTR)a, (DWORD)n, le, 0);
      SetLastError(le); }
    return FALSE;
}

/* SetEndOfFile (build 24). With a mapping of the file open, NT refuses with ERROR_USER_MAPPED_FILE, which SQLite's
 * winTruncate expects and ignores (it truncates later). Win98 refuses with its own error code, which SQLite turns
 * into SQLITE_IOERR_TRUNCATE. For files that have one of our read-only mappings, report NT's code. */
BOOL KEXAPI kex_SetEndOfFile_0(HANDLE h)
{
    int i; BOOL mapped = FALSE; DWORD le;
    {   void kex_zero_to_pos(HANDLE h); void kex_fpos_lock(HANDLE h); void kex_fpos_unlock(HANDLE h); BOOL r, d = GetFileType(h) == FILE_TYPE_DISK;
        if (d) kex_fpos_lock(h);                                /* build NEXT: nobody moves the file pointer in between (pipe_ext.c g_async) */
        kex_zero_to_pos(h);                                     /* build 92: growing = zeros, as on NT */
        r = SetEndOfFile(h); le = GetLastError();
        if (d) kex_fpos_unlock(h);
        SetLastError(le); if (r) return TRUE;
    }
    if (le == ERROR_LOCK_VIOLATION) {                           /* build 132: locks of this process's other handles */
        BOOL kex_lockfile_eof_retry(HANDLE h);                  /* lockfile_ext.c */
        if (kex_lockfile_eof_retry(h)) return TRUE;
        le = GetLastError();
    }
    if (g_nsec) {
        lk();
        for (i = 0; i < NSEC; i++) if (g_sec[i].sec && g_sec[i].file == h) { mapped = TRUE; break; }
        ulk();
    }
    { static LONG c; if (InterlockedIncrement(&c) <= 20) kex_trace("SetEndOfFile failed (handle, error, mapped)", (DWORD)(ULONG_PTR)h, le, mapped, 0); }
    SetLastError(mapped ? 1224 /* ERROR_USER_MAPPED_FILE */ : le);
    return FALSE;
}
