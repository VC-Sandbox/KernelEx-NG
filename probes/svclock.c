/* svclock.c - SVCLOCK.EXE > out: the service database lock and AutoHotkey 1.0's administrator test built on it (OpenSCManager
 * + LockServiceDatabase), as an Office 2007 disc's launcher uses. "native" build (4.0): Windows 98's stubs; 6.0: kexnt. */
#include <windows.h>
#include <stdio.h>
static int fails;
static void ck(const char *w, int ok) { printf("%-48s %s (error %lu)\n", w, ok ? "ok" : "FAIL", GetLastError()); if (!ok) fails++; }
int main(int argc, char **argv)
{
    SC_HANDLE m = OpenSCManagerA(NULL, NULL, SC_MANAGER_LOCK | SC_MANAGER_QUERY_LOCK_STATUS); SC_LOCK l, l2; BYTE b[256]; DWORD n = 0;
    QUERY_SERVICE_LOCK_STATUSA *q = (QUERY_SERVICE_LOCK_STATUSA *)b;
    ck("OpenSCManager", m != NULL);
    l = LockServiceDatabase(m); ck("LockServiceDatabase (AutoHotkey: administrator)", l != NULL);
    if (argc > 1) { printf("ending with the lock held\n"); return 0; }
    SetLastError(0); l2 = LockServiceDatabase(m); ck("second lock refused, 1055", !l2 && GetLastError() == 1055);
    ck("status: locked", QueryServiceLockStatusA(m, q, sizeof(b), &n) && q->fIsLocked);
    ck("status, no buffer: 122", !QueryServiceLockStatusA(m, NULL, 0, &n) && GetLastError() == 122 && n);
    ck("UnlockServiceDatabase", l && UnlockServiceDatabase(l));
    ck("status: free", QueryServiceLockStatusA(m, q, sizeof(b), &n) && !q->fIsLocked);
    l = LockServiceDatabase(m); ck("lock again", l != NULL); if (l) UnlockServiceDatabase(l);
    ck("CloseServiceHandle", CloseServiceHandle(m));
    printf("fails %d\n", fails); return fails;
}
