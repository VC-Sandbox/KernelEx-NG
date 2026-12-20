/* lmdblock: LMDB's lock-file downgrade on Windows (mdb_env_excl_lock + mdb_env_share_locks) and NT's rules for one
   handle holding an exclusive AND a shared lock on the same byte. Mypal 78 froze at shutdown: its extension-store
   (rkv/LMDB) did LockFile(0,1) exclusive, then LockFileEx(shared, 0,1) on the same handle - kexnt waited for itself.
   Expected (NT): every line PASS. Output: lmdblock.txt */
#include <windows.h>
#include <stdio.h>
static FILE *o; static int fails; static HANDLE g_a; static BOOL g_r; static DWORD g_e;
static void ck(int ok, const char *what, BOOL r, DWORD e) { fprintf(o, "%s %s (r %d, err %lu)\n", ok ? "PASS" : "FAIL", what, r, e); if (!ok) fails++; }
static OVERLAPPED ov0(void) { OVERLAPPED v; memset(&v, 0, sizeof v); return v; }
static DWORD WINAPI shared_a(LPVOID p) { OVERLAPPED v = ov0(); (void)p; g_r = LockFileEx(g_a, 0, 0, 1, 0, &v); g_e = g_r ? 0 : GetLastError(); return 0; }
#define T(call, expect, what) do { BOOL r_ = (call); DWORD e_ = r_ ? 0 : GetLastError(); ck(!!r_ == !!(expect), what, r_, e_); } while (0)
int main(void)
{
    char p[MAX_PATH]; HANDLE b, t; OVERLAPPED v; DWORD w;
    o = fopen("lmdblock.txt", "w"); if (!o) return 1;
    GetCurrentDirectoryA(MAX_PATH - 20, p); if (p[lstrlenA(p) - 1] != '\\') lstrcatA(p, "\\"); lstrcatA(p, "lock.mdb");
    g_a = CreateFileA(p, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, 0, NULL);
    b = CreateFileA(p, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, 0, NULL);
    if (g_a == INVALID_HANDLE_VALUE || b == INVALID_HANDLE_VALUE) { fprintf(o, "FAIL open\n"); return 2; }
    { char z[8] = {0}; DWORD n; WriteFile(g_a, z, 8, &n, NULL); }
    T(LockFile(g_a, 0, 0, 1, 0), TRUE, "A: LockFile(0,1) exclusive");
    t = CreateThread(NULL, 0, shared_a, NULL, 0, NULL); w = WaitForSingleObject(t, 3000);
    ck(w == WAIT_OBJECT_0 && g_r, "A: LockFileEx(shared, 0,1) on a byte A holds exclusively - granted, no wait", g_r, w == WAIT_OBJECT_0 ? g_e : 999999);
    if (w != WAIT_OBJECT_0) { fprintf(o, "FAILED: hung (as Mypal's shutdown) - stopping\n"); fclose(o); ExitProcess(3); }
    T(UnlockFile(g_a, 0, 0, 1, 0), TRUE, "A: UnlockFile(0,1) - releases the exclusive lock, the shared one stays");
    v = ov0(); T(LockFileEx(b, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &v), FALSE, "B: exclusive LockFileEx refused (A holds it shared)");
    T(LockFile(b, 0, 0, 1, 0), FALSE, "B: LockFile refused (A holds it shared)");
    v = ov0(); T(LockFileEx(b, LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &v), TRUE, "B: shared LockFileEx granted next to A's shared");
    v = ov0(); T(UnlockFileEx(b, 0, 1, 0, &v), TRUE, "B: UnlockFileEx of its shared lock");
    T(UnlockFile(g_a, 0, 0, 1, 0), TRUE, "A: second UnlockFile(0,1) - releases the shared lock");
    T(LockFile(b, 0, 0, 1, 0), TRUE, "B: LockFile now granted");
    T(UnlockFile(b, 0, 0, 1, 0), TRUE, "B: UnlockFile");
    { BOOL r = UnlockFile(b, 0, 0, 1, 0); DWORD e = r ? 0 : GetLastError(); ck(!r && e == 158, "B: UnlockFile of a byte it does not hold -> ERROR_NOT_LOCKED (158)", r, e); }
    /* a shared lock goes away with its handle */
    v = ov0(); T(LockFileEx(g_a, LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &v), TRUE, "A: shared LockFileEx again");
    CloseHandle(g_a);
    T(LockFile(b, 0, 0, 1, 0), TRUE, "B: LockFile granted after A was closed");
    UnlockFile(b, 0, 0, 1, 0); CloseHandle(b); DeleteFileA(p);
    fprintf(o, "%s: %d failed\n", fails ? "FAILED" : "ALL PASS", fails);
    fclose(o); return fails;
}
