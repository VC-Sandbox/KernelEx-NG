/* ftrace_ext.c - build 190: file call trace (diagnostics only, off by default).
 *
 * Office 2007's Outlook could not create its mail file (.pst) and kexnt's crash log showed only the last symptom (a
 * failed delete of the temporary file). To see the steps that lead there, every file call kexnt routes can be logged:
 * call, result, last error, the caller (module+offset) and the arguments, one line each, to KEXFT_<program>.LOG in the
 * program's log folder (kex_logdir_for). Off unless HKLM\Software\KernelEx\KexNG "FileTrace" (DWORD) is 1; then only
 * programs whose path contains the text in "FileTraceExe" (REG_SZ, any case; empty or missing = every program).
 *
 * The real implementations are named kex_<api>_0 in their own files; the exported kex_<api> here only adds the log
 * line, so when tracing is off the cost is one test of a cached flag. */
#include <windows.h>
#include "kexnt_common.h"

HANDLE KEXAPI kex_CreateFileA_0(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
HANDLE KEXAPI kex_CreateFileW_0(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
BOOL KEXAPI kex_ReadFile_0(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
BOOL KEXAPI kex_WriteFile_0(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
BOOL KEXAPI kex_FlushFileBuffers_0(HANDLE);
BOOL KEXAPI kex_SetEndOfFile_0(HANDLE);
BOOL KEXAPI kex_LockFileEx_0(HANDLE, DWORD, DWORD, DWORD, DWORD, LPOVERLAPPED);
BOOL KEXAPI kex_UnlockFileEx_0(HANDLE, DWORD, DWORD, DWORD, LPOVERLAPPED);
HANDLE KEXAPI kex_CreateFileMappingA_0(HANDLE, LPSECURITY_ATTRIBUTES, DWORD, DWORD, DWORD, LPCSTR);
HANDLE KEXAPI kex_CreateFileMappingW_0(HANDLE, LPSECURITY_ATTRIBUTES, DWORD, DWORD, DWORD, LPCWSTR);
LPVOID KEXAPI kex_MapViewOfFileEx_0(HANDLE, DWORD, DWORD, DWORD, SIZE_T, LPVOID);
LPVOID KEXAPI kex_MapViewOfFile_0(HANDLE, DWORD, DWORD, DWORD, SIZE_T);
BOOL KEXAPI kex_CloseHandle_0(HANDLE);
DWORD KEXAPI kex_GetFileAttributesW_0(LPCWSTR);
BOOL KEXAPI kex_GetFileAttributesExW_0(LPCWSTR, GET_FILEEX_INFO_LEVELS, LPVOID);
BOOL KEXAPI kex_SetFileAttributesW_0(LPCWSTR, DWORD);
BOOL KEXAPI kex_DeleteFileA_0(LPCSTR);
BOOL KEXAPI kex_MoveFileExA_0(LPCSTR, LPCSTR, DWORD);
BOOL KEXAPI kex_CopyFileW_0(LPCWSTR, LPCWSTR, BOOL);
BOOL KEXAPI kex_DeviceIoControl_0(HANDLE, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
BOOL KEXAPI kex_GetFileInformationByHandle_0(HANDLE, BY_HANDLE_FILE_INFORMATION *);
BOOL KEXAPI kex_ReplaceFileW_0(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, LPVOID, LPVOID);
BOOL KEXAPI kex_MoveFileExW_0(LPCWSTR, LPCWSTR, DWORD);
BOOL KEXAPI kex_MoveFileW_0(LPCWSTR, LPCWSTR);
BOOL KEXAPI kex_DeleteFileW_0(LPCWSTR);

int kex_logdir_for(const char *exe_path, char *dir, int cap);
BOOL kex_fpath_get(HANDLE h, char *buf, DWORD cb);

static volatile LONG g_ft_state;      /* 0 = not read yet, 1 = on, 2 = off */
static volatile LONG g_ft_lock, g_ft_lines;
static HANDLE g_ft_file = INVALID_HANDLE_VALUE;

static int ft_on(void)
{
    LONG s = g_ft_state;
    if (s) return s == 1;
    {
        HKEY k; DWORD v = 0, t, n = sizeof(v); char want[MAX_PATH], exe[MAX_PATH], dir[MAX_PATH], up[MAX_PATH]; int on = 0, i;
        want[0] = 0;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_READ, &k) == ERROR_SUCCESS) {
            if (RegQueryValueExA(k, "FileTrace", NULL, &t, (BYTE *)&v, &n) != ERROR_SUCCESS || t != REG_DWORD) v = 0;
            n = sizeof(want);
            if (RegQueryValueExA(k, "FileTraceExe", NULL, &t, (BYTE *)want, &n) != ERROR_SUCCESS || t != REG_SZ) want[0] = 0;
            RegCloseKey(k);
        }
        exe[0] = 0; GetModuleFileNameA(NULL, exe, sizeof(exe)); exe[MAX_PATH - 1] = 0;
        if (v) {
            on = 1;
            if (want[0]) {
                for (i = 0; exe[i]; i++) up[i] = (exe[i] >= 'a' && exe[i] <= 'z') ? (char)(exe[i] - 32) : exe[i];
                up[i] = 0;
                for (i = 0; want[i]; i++) if (want[i] >= 'a' && want[i] <= 'z') want[i] = (char)(want[i] - 32);
                { const char *p = up; int L = lstrlenA(want), hit = 0;
                  for (; *p && !hit; p++) { int j; for (j = 0; j < L && p[j] == want[j]; j++) ; if (j == L) hit = 1; }
                  on = hit; }
            }
        }
        if (on) {
            int l = kex_logdir_for(exe, dir, MAX_PATH - 40); const char *b = exe, *q;
            for (q = exe; *q; q++) if (*q == '\\') b = q + 1;
            if (l > 0) {
                char nm[64]; int j = 0;
                for (q = b; *q && *q != '.' && j < 40; q++) nm[j++] = *q;
                nm[j] = 0;
                lstrcpyA(dir + l, "KEXFT_"); lstrcatA(dir, nm); lstrcatA(dir, ".LOG");
                g_ft_file = CreateFileA(dir, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            }
            if (g_ft_file == INVALID_HANDLE_VALUE) on = 0;
        }
        InterlockedExchange(&g_ft_state, on ? 1 : 2);
        return on;
    }
}

/* ---- line builder */
typedef struct { char b[1100]; int n; } LN;
static void ps(LN *l, const char *s) { while (s && *s && l->n < (int)sizeof(l->b) - 3) l->b[l->n++] = *s++; }
static void px(LN *l, DWORD v) { int i; ps(l, " "); for (i = 7; i >= 0; i--) if (l->n < (int)sizeof(l->b) - 3) l->b[l->n++] = "0123456789abcdef"[(v >> (i * 4)) & 15]; }
static void pd(LN *l, DWORD v) { char t[12]; int i = 11; t[i] = 0; do { t[--i] = (char)('0' + v % 10); v /= 10; } while (v); ps(l, t + i); }
static void pw(LN *l, LPCWSTR w)
{
    char a[MAX_PATH + 2];
    ps(l, " \"");
    if (!w) ps(l, "(null)");
    else if ((ULONG_PTR)w < 0x10000) { ps(l, "#"); pd(l, (DWORD)(ULONG_PTR)w); }
    else if (IsBadStringPtrW(w, MAX_PATH)) ps(l, "(bad)");
    else { a[0] = 0; WideCharToMultiByte(CP_ACP, 0, w, -1, a, MAX_PATH, NULL, NULL); a[MAX_PATH - 1] = 0; ps(l, a); }
    ps(l, "\"");
}
static void pa(LN *l, LPCSTR s)
{
    ps(l, " \"");
    if (!s) ps(l, "(null)"); else if (IsBadStringPtrA(s, MAX_PATH)) ps(l, "(bad)"); else ps(l, s);
    ps(l, "\"");
}
static void ppath(LN *l, HANDLE h)
{
    char t[MAX_PATH];
    if (kex_fpath_get(h, t, sizeof(t))) { ps(l, " ="); ps(l, t); }
}
static void pcaller(LN *l, void *ra)
{
    MEMORY_BASIC_INFORMATION mi; char m[MAX_PATH]; const char *b = "?", *q;
    if (VirtualQuery(ra, &mi, sizeof(mi)) && mi.AllocationBase && GetModuleFileNameA((HMODULE)mi.AllocationBase, m, sizeof(m))) {
        for (q = b = m; *q; q++) if (*q == '\\') b = q + 1;
        ps(l, " "); ps(l, b); ps(l, "+"); { int i; DWORD v = (DWORD)((ULONG_PTR)ra - (ULONG_PTR)mi.AllocationBase);
            for (i = 7; i >= 0; i--) l->b[l->n++] = "0123456789abcdef"[(v >> (i * 4)) & 15]; }
    } else px(l, (DWORD)(ULONG_PTR)ra);
}
/* start: "<tick> <thread> <api> r=<result> e=<error> <caller>" */
static void begin(LN *l, const char *api, DWORD r, DWORD e, void *ra)
{
    l->n = 0; pd(l, GetTickCount()); px(l, GetCurrentThreadId()); ps(l, " "); ps(l, api);
    ps(l, " r"); px(l, r); ps(l, " e="); pd(l, e); pcaller(l, ra); ps(l, " |");
}
static void end(LN *l)
{
    DWORD w;
    l->b[l->n++] = '\r'; l->b[l->n++] = '\n';
    if (InterlockedIncrement(&g_ft_lines) > 900000) return;
    kex_spin_acquire(&g_ft_lock);
    WriteFile(g_ft_file, l->b, (DWORD)l->n, &w, NULL);
    InterlockedExchange(&g_ft_lock, 0);
}

/* CryptoAPI calls (Office 2010's licensing service: license installs failing with 0x8007000D): logged to the same
 * KEXFT_<program>.LOG under the same switch; up to four numbers per call (what each means is in the caller). */
void kex_ft_crypt(const char *api, DWORD r, DWORD e, void *ra, int n, DWORD a, DWORD b, DWORD c, DWORD d)
{
    DWORD le = GetLastError(); LN l;
    if (!ft_on()) { SetLastError(le); return; }
    begin(&l, api, r, e, ra);
    if (n > 0) px(&l, a);
    if (n > 1) px(&l, b);
    if (n > 2) px(&l, c);
    if (n > 3) px(&l, d);
    end(&l);
    SetLastError(le);
}

#define RA __builtin_return_address(0)
#define PRE  DWORD le; LN l; if (!ft_on())
#define POST le = GetLastError()

HANDLE KEXAPI kex_CreateFileW(LPCWSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa, DWORD disp, DWORD flags, HANDLE tmpl)
{
    HANDLE r; PRE return kex_CreateFileW_0(name, access, share, sa, disp, flags, tmpl);
    r = kex_CreateFileW_0(name, access, share, sa, disp, flags, tmpl); POST;
    begin(&l, "CreateFileW", (DWORD)(ULONG_PTR)r, le, RA); px(&l, access); px(&l, share); px(&l, disp); px(&l, flags); pw(&l, name); end(&l);
    SetLastError(le); return r;
}
HANDLE KEXAPI kex_CreateFileA(LPCSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa, DWORD disp, DWORD flags, HANDLE tmpl)
{
    HANDLE r; PRE return kex_CreateFileA_0(name, access, share, sa, disp, flags, tmpl);
    r = kex_CreateFileA_0(name, access, share, sa, disp, flags, tmpl); POST;
    begin(&l, "CreateFileA", (DWORD)(ULONG_PTR)r, le, RA); px(&l, access); px(&l, share); px(&l, disp); px(&l, flags); pa(&l, name); end(&l);
    SetLastError(le); return r;
}
static DWORD cur_pos(HANDLE h, LPOVERLAPPED ov)
{
    DWORD le = GetLastError(), p;
    if (ov) return ov->Offset;
    p = SetFilePointer(h, 0, NULL, FILE_CURRENT); SetLastError(le); return p;
}
/* convt_ext.c: a console whose program asked for escape sequences */
extern volatile LONG kex_convt_out, kex_convt_in;
int kex_convt_write(HANDLE h, const void *s, DWORD n, BOOL wide);
int kex_convt_read(HANDLE h, void *buf, DWORD n, BOOL wide);
BOOL KEXAPI kex_ReadFile(HANDLE h, LPVOID buf, DWORD n, LPDWORD got, LPOVERLAPPED ov)
{
    BOOL r; DWORD at;
    if (kex_convt_in && buf) { int k = kex_convt_read(h, buf, n, FALSE); if (k >= 0) { if (got) *got = k; return TRUE; } }
    PRE return kex_ReadFile_0(h, buf, n, got, ov);
    at = cur_pos(h, ov);
    r = kex_ReadFile_0(h, buf, n, got, ov); POST;
    begin(&l, "ReadFile", r, le, RA); px(&l, (DWORD)(ULONG_PTR)h); ps(&l, " at"); px(&l, at); ps(&l, " n"); px(&l, n); ps(&l, " got"); px(&l, got ? *got : 0xFFFFFFFF); ps(&l, ov ? " ov" : ""); end(&l);
    SetLastError(le); return r;
}
void kex_bigres_prefill(const void *buf, DWORD n);   /* res_ext.c (build 206) */
BOOL KEXAPI kex_WriteFile(HANDLE h, LPCVOID buf, DWORD n, LPDWORD put, LPOVERLAPPED ov)
{
    BOOL r; DWORD at;
    if (kex_convt_out && buf && kex_convt_write(h, buf, n, FALSE)) { if (put) *put = n; return TRUE; }
    kex_bigres_prefill(buf, n);
    PRE return kex_WriteFile_0(h, buf, n, put, ov);
    at = cur_pos(h, ov);
    r = kex_WriteFile_0(h, buf, n, put, ov); POST;
    begin(&l, "WriteFile", r, le, RA); px(&l, (DWORD)(ULONG_PTR)h); ps(&l, " at"); px(&l, at); ps(&l, " n"); px(&l, n); ps(&l, " put"); px(&l, put ? *put : 0xFFFFFFFF); ps(&l, ov ? " ov" : ""); end(&l);
    SetLastError(le); return r;
}
BOOL KEXAPI kex_FlushFileBuffers(HANDLE h)
{
    BOOL r; PRE return kex_FlushFileBuffers_0(h);
    r = kex_FlushFileBuffers_0(h); POST;
    begin(&l, "FlushFileBuffers", r, le, RA); px(&l, (DWORD)(ULONG_PTR)h); end(&l);
    SetLastError(le); return r;
}
BOOL KEXAPI kex_SetEndOfFile(HANDLE h)
{
    BOOL r; DWORD at; PRE return kex_SetEndOfFile_0(h);
    at = cur_pos(h, NULL);
    r = kex_SetEndOfFile_0(h); POST;
    begin(&l, "SetEndOfFile", r, le, RA); px(&l, (DWORD)(ULONG_PTR)h); ps(&l, " at"); px(&l, at); end(&l);
    SetLastError(le); return r;
}
BOOL KEXAPI kex_LockFileEx(HANDLE h, DWORD flags, DWORD res, DWORD lo, DWORD hi, LPOVERLAPPED ov)
{
    BOOL r; PRE return kex_LockFileEx_0(h, flags, res, lo, hi, ov);
    r = kex_LockFileEx_0(h, flags, res, lo, hi, ov); POST;
    begin(&l, "LockFileEx", r, le, RA); px(&l, (DWORD)(ULONG_PTR)h); px(&l, flags); ps(&l, " at"); px(&l, ov ? ov->OffsetHigh : 0); px(&l, ov ? ov->Offset : 0); ps(&l, " len"); px(&l, lo); end(&l);
    SetLastError(le); return r;
}
BOOL KEXAPI kex_UnlockFileEx(HANDLE h, DWORD res, DWORD lo, DWORD hi, LPOVERLAPPED ov)
{
    BOOL r; PRE return kex_UnlockFileEx_0(h, res, lo, hi, ov);
    r = kex_UnlockFileEx_0(h, res, lo, hi, ov); POST;
    begin(&l, "UnlockFileEx", r, le, RA); px(&l, (DWORD)(ULONG_PTR)h); ps(&l, " at"); px(&l, ov ? ov->OffsetHigh : 0); px(&l, ov ? ov->Offset : 0); ps(&l, " len"); px(&l, lo); end(&l);
    SetLastError(le); return r;
}
HANDLE KEXAPI kex_CreateFileMappingW(HANDLE f, LPSECURITY_ATTRIBUTES sa, DWORD prot, DWORD hi, DWORD lo, LPCWSTR name)
{
    HANDLE r; PRE return kex_CreateFileMappingW_0(f, sa, prot, hi, lo, name);
    r = kex_CreateFileMappingW_0(f, sa, prot, hi, lo, name); POST;
    if (f == INVALID_HANDLE_VALUE && r) { SetLastError(le); return r; }     /* page-file sections: too many, not files */
    begin(&l, "CreateFileMappingW", (DWORD)(ULONG_PTR)r, le, RA); px(&l, (DWORD)(ULONG_PTR)f); px(&l, prot); px(&l, lo); pw(&l, name); end(&l);
    SetLastError(le); return r;
}
HANDLE KEXAPI kex_CreateFileMappingA(HANDLE f, LPSECURITY_ATTRIBUTES sa, DWORD prot, DWORD hi, DWORD lo, LPCSTR name)
{
    HANDLE r; PRE return kex_CreateFileMappingA_0(f, sa, prot, hi, lo, name);
    r = kex_CreateFileMappingA_0(f, sa, prot, hi, lo, name); POST;
    if (f == INVALID_HANDLE_VALUE && r) { SetLastError(le); return r; }
    begin(&l, "CreateFileMappingA", (DWORD)(ULONG_PTR)r, le, RA); px(&l, (DWORD)(ULONG_PTR)f); px(&l, prot); px(&l, lo); pa(&l, name); end(&l);
    SetLastError(le); return r;
}
LPVOID KEXAPI kex_MapViewOfFileEx(HANDLE h, DWORD acc, DWORD hi, DWORD lo, SIZE_T n, LPVOID base)
{
    LPVOID r; PRE return kex_MapViewOfFileEx_0(h, acc, hi, lo, n, base);
    r = kex_MapViewOfFileEx_0(h, acc, hi, lo, n, base); POST;
    begin(&l, "MapViewOfFileEx", (DWORD)(ULONG_PTR)r, le, RA); px(&l, (DWORD)(ULONG_PTR)h); px(&l, acc); px(&l, lo); px(&l, (DWORD)n); px(&l, (DWORD)(ULONG_PTR)base); end(&l);
    SetLastError(le); return r;
}
LPVOID KEXAPI kex_MapViewOfFile(HANDLE h, DWORD acc, DWORD hi, DWORD lo, SIZE_T n)
{
    LPVOID r; PRE return kex_MapViewOfFile_0(h, acc, hi, lo, n);
    r = kex_MapViewOfFile_0(h, acc, hi, lo, n); POST;
    begin(&l, "MapViewOfFile", (DWORD)(ULONG_PTR)r, le, RA); px(&l, (DWORD)(ULONG_PTR)h); px(&l, acc); px(&l, lo); px(&l, (DWORD)n); end(&l);
    SetLastError(le); return r;
}
BOOL KEXAPI kex_CloseHandle(HANDLE h)
{
    BOOL r; int disk; char t[MAX_PATH]; PRE return kex_CloseHandle_0(h);
    { BOOL kex_dir_is(HANDLE h); DWORD e = GetLastError(); disk = h && h != INVALID_HANDLE_VALUE && (kex_dir_is(h) || GetFileType(h) == FILE_TYPE_DISK); SetLastError(e); }
    if (!disk) return kex_CloseHandle_0(h);
    t[0] = 0; kex_fpath_get(h, t, sizeof(t));
    r = kex_CloseHandle_0(h); POST;
    begin(&l, "CloseHandle", r, le, RA); px(&l, (DWORD)(ULONG_PTR)h); if (t[0]) { ps(&l, " ="); ps(&l, t); } end(&l);
    SetLastError(le); return r;
}
DWORD KEXAPI kex_GetFileAttributesW(LPCWSTR name)
{
    DWORD r; PRE return kex_GetFileAttributesW_0(name);
    r = kex_GetFileAttributesW_0(name); POST;
    begin(&l, "GetFileAttributesW", r, le, RA); pw(&l, name); end(&l);
    SetLastError(le); return r;
}
BOOL KEXAPI kex_GetFileAttributesExW(LPCWSTR name, GET_FILEEX_INFO_LEVELS lv, LPVOID info)
{
    BOOL r; PRE return kex_GetFileAttributesExW_0(name, lv, info);
    r = kex_GetFileAttributesExW_0(name, lv, info); POST;
    begin(&l, "GetFileAttributesExW", r, le, RA);
    if (r && info) { px(&l, ((WIN32_FILE_ATTRIBUTE_DATA *)info)->dwFileAttributes); px(&l, ((WIN32_FILE_ATTRIBUTE_DATA *)info)->nFileSizeLow); }
    pw(&l, name); end(&l);
    SetLastError(le); return r;
}
BOOL KEXAPI kex_SetFileAttributesW(LPCWSTR name, DWORD a)
{
    BOOL r; PRE return kex_SetFileAttributesW_0(name, a);
    r = kex_SetFileAttributesW_0(name, a); POST;
    begin(&l, "SetFileAttributesW", r, le, RA); px(&l, a); pw(&l, name); end(&l);
    SetLastError(le); return r;
}
BOOL KEXAPI kex_DeleteFileA(LPCSTR name)
{
    BOOL r; PRE return kex_DeleteFileA_0(name);
    r = kex_DeleteFileA_0(name); POST;
    begin(&l, "DeleteFileA", r, le, RA); pa(&l, name); end(&l);
    SetLastError(le); return r;
}
BOOL KEXAPI kex_DeleteFileW(LPCWSTR name)
{
    BOOL r; PRE return kex_DeleteFileW_0(name);
    r = kex_DeleteFileW_0(name); POST;
    begin(&l, "DeleteFileW", r, le, RA); pw(&l, name); end(&l);
    SetLastError(le); return r;
}
BOOL KEXAPI kex_MoveFileExA(LPCSTR a, LPCSTR b, DWORD fl)
{
    BOOL r; PRE return kex_MoveFileExA_0(a, b, fl);
    r = kex_MoveFileExA_0(a, b, fl); POST;
    begin(&l, "MoveFileExA", r, le, RA); px(&l, fl); pa(&l, a); pa(&l, b); end(&l);
    SetLastError(le); return r;
}
BOOL KEXAPI kex_MoveFileExW(LPCWSTR a, LPCWSTR b, DWORD fl)
{
    BOOL r; PRE return kex_MoveFileExW_0(a, b, fl);
    r = kex_MoveFileExW_0(a, b, fl); POST;
    begin(&l, "MoveFileExW", r, le, RA); px(&l, fl); pw(&l, a); pw(&l, b); end(&l);
    SetLastError(le); return r;
}
BOOL KEXAPI kex_MoveFileW(LPCWSTR a, LPCWSTR b)
{
    BOOL r; PRE return kex_MoveFileW_0(a, b);
    r = kex_MoveFileW_0(a, b); POST;
    begin(&l, "MoveFileW", r, le, RA); pw(&l, a); pw(&l, b); end(&l);
    SetLastError(le); return r;
}
BOOL KEXAPI kex_CopyFileW(LPCWSTR a, LPCWSTR b, BOOL fail)
{
    BOOL r; PRE return kex_CopyFileW_0(a, b, fail);
    r = kex_CopyFileW_0(a, b, fail); POST;
    begin(&l, "CopyFileW", r, le, RA); px(&l, fail); pw(&l, a); pw(&l, b); end(&l);
    SetLastError(le); return r;
}
BOOL KEXAPI kex_ReplaceFileW(LPCWSTR a, LPCWSTR b, LPCWSTR c, DWORD fl, LPVOID x, LPVOID y)
{
    BOOL r; PRE return kex_ReplaceFileW_0(a, b, c, fl, x, y);
    r = kex_ReplaceFileW_0(a, b, c, fl, x, y); POST;
    begin(&l, "ReplaceFileW", r, le, RA); px(&l, fl); pw(&l, a); pw(&l, b); pw(&l, c); end(&l);
    SetLastError(le); return r;
}
BOOL KEXAPI kex_DeviceIoControl(HANDLE h, DWORD code, LPVOID in, DWORD nin, LPVOID out, DWORD nout, LPDWORD ret, LPOVERLAPPED ov)
{
    BOOL r; PRE return kex_DeviceIoControl_0(h, code, in, nin, out, nout, ret, ov);
    r = kex_DeviceIoControl_0(h, code, in, nin, out, nout, ret, ov); POST;
    begin(&l, "DeviceIoControl", r, le, RA); px(&l, (DWORD)(ULONG_PTR)h); px(&l, code); px(&l, nin); px(&l, nout); ppath(&l, h); end(&l);
    SetLastError(le); return r;
}
BOOL KEXAPI kex_GetFileInformationByHandle(HANDLE h, BY_HANDLE_FILE_INFORMATION *fi)
{
    BOOL r; PRE return kex_GetFileInformationByHandle_0(h, fi);
    r = kex_GetFileInformationByHandle_0(h, fi); POST;
    begin(&l, "GetFileInformationByHandle", r, le, RA); px(&l, (DWORD)(ULONG_PTR)h);
    if (r && fi) { px(&l, fi->dwFileAttributes); px(&l, fi->nFileSizeLow); px(&l, fi->nNumberOfLinks); }
    end(&l);
    SetLastError(le); return r;
}
BOOL KEXAPI kex_GetOverlappedResult_0(HANDLE, LPOVERLAPPED, LPDWORD, BOOL);
BOOL KEXAPI kex_GetOverlappedResult(HANDLE h, LPOVERLAPPED ov, LPDWORD n, BOOL wait)
{
    BOOL r; DWORD disk; PRE return kex_GetOverlappedResult_0(h, ov, n, wait);
    { DWORD e = GetLastError(); disk = GetFileType(h) == FILE_TYPE_DISK; SetLastError(e); }
    r = kex_GetOverlappedResult_0(h, ov, n, wait); POST;
    if (!disk) { SetLastError(le); return r; }
    begin(&l, "GetOverlappedResult", r, le, RA); px(&l, (DWORD)(ULONG_PTR)h); px(&l, wait); ps(&l, " n"); px(&l, n ? *n : 0xFFFFFFFF);
    if (ov) { ps(&l, " ov"); px(&l, (DWORD)ov->Internal); px(&l, (DWORD)ov->InternalHigh); px(&l, ov->Offset); px(&l, (DWORD)(ULONG_PTR)ov->hEvent); }
    end(&l);
    SetLastError(le); return r;
}
DWORD KEXAPI kex_GetFileSize_0(HANDLE, LPDWORD);
DWORD KEXAPI kex_GetFileSize(HANDLE h, LPDWORD hi)
{
    DWORD r; PRE return kex_GetFileSize_0(h, hi);
    r = kex_GetFileSize_0(h, hi); POST;
    begin(&l, "GetFileSize", r, le, RA); px(&l, (DWORD)(ULONG_PTR)h); end(&l);
    SetLastError(le); return r;
}

BOOL KEXAPI kex_ReadDirectoryChangesW_0(HANDLE, LPVOID, DWORD, BOOL, DWORD, LPDWORD, LPOVERLAPPED, LPOVERLAPPED_COMPLETION_ROUTINE);
BOOL KEXAPI kex_ReadDirectoryChangesW(HANDLE h, LPVOID buf, DWORD len, BOOL sub, DWORD filt, LPDWORD ret, LPOVERLAPPED ov, LPOVERLAPPED_COMPLETION_ROUTINE cr)
{
    BOOL r; PRE return kex_ReadDirectoryChangesW_0(h, buf, len, sub, filt, ret, ov, cr);
    r = kex_ReadDirectoryChangesW_0(h, buf, len, sub, filt, ret, ov, cr); POST;
    begin(&l, "ReadDirectoryChangesW", r, le, RA); px(&l, (DWORD)(ULONG_PTR)h); px(&l, (DWORD)(ULONG_PTR)ov);
    px(&l, ov ? (DWORD)(ULONG_PTR)ov->hEvent : 0); px(&l, (DWORD)(ULONG_PTR)cr); ppath(&l, h); end(&l);
    SetLastError(le); return r;
}
BOOL KEXAPI kex_CancelIo_0(HANDLE);
BOOL KEXAPI kex_CancelIo(HANDLE h)
{
    BOOL r; PRE return kex_CancelIo_0(h);
    r = kex_CancelIo_0(h); POST;
    begin(&l, "CancelIo", r, le, RA); px(&l, (DWORD)(ULONG_PTR)h); end(&l);
    SetLastError(le); return r;
}
