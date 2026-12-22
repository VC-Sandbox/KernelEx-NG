/*
 * sharedel_ext.c - FILE_SHARE_DELETE for modern programs on Windows 98 (build 147).
 *
 * NT: a file opened with FILE_SHARE_DELETE may be renamed (MoveFile) or deleted (DeleteFile) by anyone while the
 * handle is open; a delete takes effect when the last handle is closed. Windows 98 has no such sharing mode: moving
 * or deleting an open file fails with ERROR_ACCESS_DENIED / ERROR_SHARING_VIOLATION.
 * Measured (crash notes, ngen install on Windows 98): mscorsvw.exe writes a new native image through a handle opened
 * GENERIC_READ|GENERIC_WRITE with FILE_SHARE_READ|FILE_SHARE_DELETE, keeps that handle and calls
 * MoveFileW(Temp\...\mscorlib.dll -> NativeImages_v4.0.30319_32\mscorlib\<hash>\mscorlib.ni.dll) -> error 5, then
 * DeleteFileW(temp) -> error 5: "Failed to install image to native image cache", no native image was ever stored.
 *
 * Here, for files this process opened with FILE_SHARE_DELETE (only through kexnt: modern programs):
 *   MoveFile(Ex)W failing with 5/32  -> the contents are copied (through a read-only open of the file, else the
 *                                       program's own handle) to the new
 *                                       name and the old name is deleted when its last such handle is closed;
 *   DeleteFileW failing with 5/32     -> the delete is remembered and done at that last close; TRUE (NT: delete
 *                                       pending).
 * Writes made through the old handle after such a move go to the old file (NT: the renamed one) - noted in the log.
 *
 * Build 152: renaming the file of a DLL this process has LOADED - NT allows renaming a mapped image (not deleting it);
 * Windows 98 locks the file. .NET 4.0's ngen worker (mscorsvw.exe, clr.dll 4.0.30319.1) writes Temp\<id>\mscorlib.dll
 * through a handle with share mode 0, closes it, LoadLibraryExW(that file, 8)s it and then MoveFileW(Temp\...\mscorlib.dll
 * -> NativeImages_v4.0.30319_32\mscorlib\<hash>\mscorlib.ni.dll) -> error 5; the worker then died for every queued
 * assembly (121 crash dialogs during the .NET 4.0 setup; KEXCRASH notes 2026-12-06). Here such a MoveFile copies the file
 * to the new name (the module keeps running from the old file); the old name is deleted once the module has been freed,
 * and a DeleteFile of that old name meanwhile reports success (on NT the name is already gone).
 * ONLY for files this process itself created for writing: a first version also took installed system DLLs - the .NET
 * 4.8 setup "renamed" the in-use SYSTEM\mscoree.dll to replace it, the emulation copied it and later deleted the name,
 * which by then held the new file: no mscoree.dll, no .NET program started (error 1157). Other loaded files keep
 * Windows 98's error, so installers use their replace-at-restart path as before.
 */
#include "kexnt_common.h"

void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
void kex_fpos_lock(HANDLE h);     /* pipe_ext.c */
void kex_fpos_unlock(HANDLE h);

/* build NEXT: no limits. The three tables of this file were fixed: 64 open FILE_SHARE_DELETE handles, the last 32 files created
 * for writing, 16 loaded DLL files waiting for their delete. What came beyond was silently not recorded (or pushed out the oldest
 * created file), and then renaming / deleting that open or loaded file failed with Windows 98's error 5/32 - the same kind of
 * fault as imgsec_ext.c's 65th mapping. Now heap entries: the handles hashed by handle (CloseHandle looks here every time), the
 * created files hashed by name, the few loaded DLLs a plain list. */
#define NSDH 256
#define SDHASH(h) (((DWORD)(ULONG_PTR)(h) >> 2 ^ (DWORD)(ULONG_PTR)(h) >> 10) & (NSDH - 1))
typedef struct SDH { struct SDH *next; HANDLE h; BYTE del; char path[]; } SDH;
static SDH *g_sd[NSDH];
static volatile LONG g_sdlock;
static void lk(void) { while (InterlockedExchange((LONG *)&g_sdlock, 1)) Sleep(0); }
static void ulk(void) { InterlockedExchange((LONG *)&g_sdlock, 0); }

static BOOL full(const char *in, char *out)
{
    char *fp;
    DWORD n = GetFullPathNameA(in, MAX_PATH, out, &fp);
    return n && n < MAX_PATH;
}

/* CreateFile succeeded (pipe_ext.c) */
void kex_sd_opened(HANDLE h, const char *path, DWORD share, DWORD flags)
{
    char f[MAX_PATH]; SDH *e, **b = &g_sd[SDHASH(h)];
    if (!(share & FILE_SHARE_DELETE) || (flags & FILE_FLAG_BACKUP_SEMANTICS) || !path || !full(path, f)) return;
    if (!(e = (SDH *)HeapAlloc(GetProcessHeap(), 0, sizeof(*e) + lstrlenA(f) + 1))) return;
    e->h = h; e->del = 0; lstrcpyA(e->path, f);
    lk(); e->next = *b; *b = e; ulk();
}

/* CloseHandle succeeded (sec_ext.c, after the real close): the last handle of a file with a pending delete deletes it */
void kex_sd_closed(HANDLE h)
{
    SDH **p, **hit = NULL, *e = NULL, *k; int i, others = 0; DWORD le;
    if (!h || !g_sd[SDHASH(h)]) return;                  /* the usual case: no lock */
    lk();
    /* the oldest entry of this value: another thread may have been given the same handle value again already */
    for (p = &g_sd[SDHASH(h)]; *p; p = &(*p)->next) if ((*p)->h == h) hit = p;
    if (hit) { e = *hit; *hit = e->next; }
    if (e && e->del)
        for (i = 0; i < NSDH; i++) for (k = g_sd[i]; k; k = k->next) if (!lstrcmpiA(k->path, e->path)) { others = 1; k->del = 1; }
    ulk();
    if (!e) return;
    le = GetLastError();
    if (e->del && !others) {
        if (!DeleteFileA(e->path)) kex_crashnote("FILE_SHARE_DELETE: pending delete at last close FAILED (error, -, -, -)", GetLastError(), 0, 0, 0);
    }
    HeapFree(GetProcessHeap(), 0, e);
    SetLastError(le);
}

/* an open FILE_SHARE_DELETE handle of this path, or NULL */
static HANDLE find(const char *f)
{
    int i; HANDLE h = NULL; SDH *e;
    lk();
    for (i = 0; i < NSDH && !h; i++) for (e = g_sd[i]; e; e = e->next) if (!lstrcmpiA(e->path, f)) { h = e->h; break; }
    ulk();
    return h;
}
static void mark_delete(const char *f)
{
    int i; SDH *e;
    lk();
    for (i = 0; i < NSDH; i++) for (e = g_sd[i]; e; e = e->next) if (!lstrcmpiA(e->path, f)) e->del = 1;
    ulk();
}

/* build 152: files this process created for writing (CreateFileW CREATE_NEW / CREATE_ALWAYS with write access) */
#define NCRH 256
typedef struct CRF { struct CRF *next; DWORD hash; char path[]; } CRF;
static CRF *g_cr[NCRH];
/* names equal for lstrcmpiA must hash alike: ASCII letters folded; a byte >= 0x80 (accented letter or DBCS lead byte) and the
 * one after it only count as "something there" */
static DWORD namehash(const char *f)
{
    DWORD h = 5381; BYTE c;
    while ((c = (BYTE)*f++) != 0) {
        if (c >= 0x80) { c = 0x80; if (*f) f++; }
        else if (c >= 'a' && c <= 'z') c -= 'a' - 'A';
        h = h * 33 + c;
    }
    return h;
}
static CRF *cr_find(const char *f, DWORD hash)           /* lock held */
{
    CRF *e;
    for (e = g_cr[hash & (NCRH - 1)]; e; e = e->next) if (e->hash == hash && !lstrcmpiA(e->path, f)) break;
    return e;
}
void kex_sd_created(const char *path, DWORD access, DWORD disp)
{
    char f[MAX_PATH]; CRF *e; DWORD hash;
    if (!(access & (GENERIC_WRITE | GENERIC_ALL)) || (disp != CREATE_NEW && disp != CREATE_ALWAYS) || !path || !full(path, f)) return;
    if (!(e = (CRF *)HeapAlloc(GetProcessHeap(), 0, sizeof(*e) + lstrlenA(f) + 1))) return;
    e->hash = hash = namehash(f); lstrcpyA(e->path, f);
    lk();
    if (!cr_find(f, hash)) { e->next = g_cr[hash & (NCRH - 1)]; g_cr[hash & (NCRH - 1)] = e; e = NULL; }
    ulk();
    if (e) HeapFree(GetProcessHeap(), 0, e);             /* known already */
}
static BOOL created_here(const char *f)
{
    BOOL r; DWORD hash = namehash(f);
    lk(); r = cr_find(f, hash) != NULL; ulk();
    return r;
}

/* build 152: files of modules this process has loaded, to be deleted once the module is gone */
typedef struct MDF { struct MDF *next; DWORD id; char path[]; } MDF;
static MDF *g_md;                                        /* newest first: ids fall along the list */
static DWORD g_mdid;
static BOOL module_loaded(const char *f)
{
    char m[MAX_PATH]; HMODULE h = GetModuleHandleA(f);
    return h && GetModuleFileNameA(h, m, MAX_PATH) && full(m, m) && !lstrcmpiA(m, f);
}
static MDF *md_find(const char *f)                       /* lock held */
{
    MDF *e;
    for (e = g_md; e; e = e->next) if (!lstrcmpiA(e->path, f)) break;
    return e;
}
static void md_add(const char *f)
{
    MDF *e = (MDF *)HeapAlloc(GetProcessHeap(), 0, sizeof(*e) + lstrlenA(f) + 1);
    if (!e) return;
    lstrcpyA(e->path, f);
    lk();
    if (!md_find(f)) { e->id = ++g_mdid; e->next = g_md; g_md = e; e = NULL; }
    ulk();
    if (e) HeapFree(GetProcessHeap(), 0, e);
}
static BOOL md_pending(const char *f)
{
    BOOL r;
    lk(); r = md_find(f) != NULL; ulk();
    return r;
}
/* FreeLibrary succeeded (ntfacade_ext.c): delete the files of modules that are gone now. The lock is not held while the module is
 * looked up, so the walk goes by id, never by a pointer another thread could have freed; who unlinks an entry owns it. */
void kex_sd_module_freed(void)
{
    char p[MAX_PATH]; MDF *e, **pp; DWORD id = 0xFFFFFFFF;
    while (g_md) {
        lk();
        for (e = g_md; e && e->id >= id; e = e->next) ;
        if (e) { id = e->id; lstrcpyA(p, e->path); }
        ulk();
        if (!e) break;
        if (module_loaded(p)) continue;
        lk();
        for (pp = &g_md; *pp && (*pp)->id != id; pp = &(*pp)->next) ;
        if ((e = *pp) != NULL) *pp = e->next;
        ulk();
        if (!e) continue;
        HeapFree(GetProcessHeap(), 0, e);
        if (!DeleteFileA(p) && GetLastError() != ERROR_FILE_NOT_FOUND)
            kex_crashnote("loaded DLL renamed/deleted: delete after FreeLibrary FAILED (error, -, -, -)", GetLastError(), 0, 0, 0);
    }
}

/* DeleteFileW failed with 5/32: TRUE if the delete is now pending on our handles */
BOOL kex_sd_delete(const char *path)
{
    char f[MAX_PATH];
    if (!path || !full(path, f)) return FALSE;
    if (!find(f)) {
        if (!md_pending(f)) return FALSE;                 /* NT: the name was moved away already - nothing to delete */
        kex_crashnote("loaded DLL: DeleteFile of a name moved away before - already pending (-, -, -, -)", 0, 0, 0, 0);
        return TRUE;
    }
    mark_delete(f);
    kex_crashnote("FILE_SHARE_DELETE: DeleteFile of an open file - deleted at its last close, as NT does (-, -, -, -)", 0, 0, 0, 0);
    return TRUE;
}

/* MoveFile(Ex)W failed with 5/32: copy through the open handle, delete the old name at last close */
static BOOL sd_move(const char *from, const char *to, DWORD flags, BYTE *buf);
/* build NEXT: a buffer per call - one shared by the whole process could mix the contents of two files moved at the same time */
BOOL kex_sd_move(const char *from, const char *to, DWORD flags)
{
    BYTE *b = (BYTE *)VirtualAlloc(NULL, 65536, MEM_COMMIT, PAGE_READWRITE); BOOL r; DWORD e;
    if (!b) return FALSE;
    r = sd_move(from, to, flags, b); e = GetLastError(); VirtualFree(b, 0, MEM_RELEASE); SetLastError(e);
    return r;
}
static BOOL sd_move(const char *from, const char *to, DWORD flags, BYTE *buf)
{
    char f[MAX_PATH], t[MAX_PATH]; HANDLE h, d; DWORD got, put, olo; LONG ohi = 0, zhi = 0;
    BOOL ok = TRUE;
    if (!from || !to || !full(from, f) || !full(to, t)) return FALSE;
    if (!(h = find(f))) {
        HANDLE src;
        if (!module_loaded(f) || !created_here(f)) return FALSE;   /* only a loaded file this process wrote itself */
        src = CreateFileA(f, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (src == INVALID_HANDLE_VALUE) {
            kex_crashnote("loaded DLL: MoveFile - its file cannot be read (error, -, -, -)", GetLastError(), 0, 0, 0);
            return FALSE;
        }
        d = CreateFileA(t, GENERIC_WRITE, 0, NULL, (flags & MOVEFILE_REPLACE_EXISTING) ? CREATE_ALWAYS : CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (d == INVALID_HANDLE_VALUE) { DWORD e = GetLastError(); CloseHandle(src); SetLastError(e); return FALSE; }
        while (ok) {
            if (!ReadFile(src, buf, 65536, &got, NULL)) { ok = FALSE; break; }
            if (!got) break;
            if (!WriteFile(d, buf, got, &put, NULL) || put != got) { ok = FALSE; break; }
        }
        { FILETIME c, a, w; if (GetFileTime(src, &c, &a, &w)) SetFileTime(d, &c, &a, &w); }
        CloseHandle(src); CloseHandle(d);
        if (!ok) { DWORD e = GetLastError(); DeleteFileA(t); SetLastError(e ? e : ERROR_ACCESS_DENIED); return FALSE; }
        md_add(f);
        kex_crashnote("loaded DLL: MoveFile of its file - copied, old name deleted when the module has been freed, as NT allows (flags, -, -, -)", flags, 0, 0, 0);
        SetLastError(0);
        return TRUE;
    }
    d = CreateFileA(t, GENERIC_WRITE, 0, NULL, (flags & MOVEFILE_REPLACE_EXISTING) ? CREATE_ALWAYS : CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (d == INVALID_HANDLE_VALUE) {                              /* its error stands (e.g. the target exists) */
        kex_crashnote("FILE_SHARE_DELETE: MoveFile of an open file - the new name cannot be created (error, flags, -, -)", GetLastError(), flags, 0, 0);
        return FALSE;
    }
    {   /* Mypal 78 (2026-12-19, KexNG\FileTrace on the real PC): its atomic-write helper creates X.tmp with GENERIC_WRITE
         * ONLY (share read|write|delete), writes, MoveFileW(X.tmp -> X) with the handle still open, then closes it.
         * Reading through that handle fails (no read access), so every such save failed: sessionCheckpoints.json,
         * xulstore.json, extensions.json, ... never existed and shutdown froze until Mypal's watchdog crashed it.
         * The copy now reads through a separate read-only open of the file - allowed, the program shares read - and
         * through the program's handle only when that open is refused (a program that shares delete but not read). */
        HANDLE src = CreateFileA(f, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        DWORD e = 0, step = 0;
        if (src != INVALID_HANDLE_VALUE) {
            while (ok) {
                if (!ReadFile(src, buf, 65536, &got, NULL)) { e = GetLastError(); step = 1; ok = FALSE; break; }
                if (!got) break;
                if (!WriteFile(d, buf, got, &put, NULL) || put != got) { e = GetLastError(); step = 2; ok = FALSE; break; }
            }
            { FILETIME c, a, w; if (GetFileTime(src, &c, &a, &w)) SetFileTime(d, &c, &a, &w); }
            CloseHandle(src);
        } else {
            kex_fpos_lock(h);
            olo = SetFilePointer(h, 0, &ohi, FILE_CURRENT);
            if (SetFilePointer(h, 0, &zhi, FILE_BEGIN) == INVALID_SET_FILE_POINTER && GetLastError() != NO_ERROR) { e = GetLastError(); step = 3; ok = FALSE; }
            while (ok) {
                if (!ReadFile(h, buf, sizeof(buf), &got, NULL)) { e = GetLastError(); step = 4; ok = FALSE; break; }
                if (!got) break;
                if (!WriteFile(d, buf, got, &put, NULL) || put != got) { e = GetLastError(); step = 5; ok = FALSE; break; }
            }
            SetFilePointer(h, (LONG)olo, &ohi, FILE_BEGIN);
            kex_fpos_unlock(h);
            { FILETIME c, a, w; if (GetFileTime(h, &c, &a, &w)) SetFileTime(d, &c, &a, &w); }
        }
        CloseHandle(d);
        if (!ok) {
            kex_crashnote("FILE_SHARE_DELETE: MoveFile of an open file - copy FAILED (error, step: 1/2 own read handle read/write, 3/4/5 program's handle seek/read/write, -, -)", e, step, 0, 0);
            DeleteFileA(t); SetLastError(e ? e : ERROR_ACCESS_DENIED); return FALSE;
        }
    }
    mark_delete(f);
    kex_crashnote("FILE_SHARE_DELETE: MoveFile of an open file - copied, old name deleted at its last close (flags, -, -, -)", flags, 0, 0, 0);
    SetLastError(0);
    return TRUE;
}
