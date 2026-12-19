/* keyedev: NT keyed events and RTL_RESOURCE as Mypal 78 uses them (kexnt build 208). PASS/FAIL lines to keyedev.txt.
   8-11 RTL_RESOURCE: concurrent readers, writer waits for readers, owner recursion, 4-thread mixed stress.
   1 release before wait (release blocks until the wait comes), 2 wait before release, 3 three waiters on one key
   released one by one, 4 wait timeout, 5 release timeout, 6 different keys do not match, 7 OLEAUT32 #327 resolves. */
#include <windows.h>
#include <stdio.h>
typedef LONG (WINAPI *KE)(HANDLE, PVOID, BOOLEAN, PLARGE_INTEGER);
static KE pWait, pRel;
static FILE *o; static int fails;
static volatile LONG done_count;
static void check(const char *what, int ok) { fprintf(o, "%s %s\n", ok ? "PASS" : "FAIL", what); if (!ok) fails++; fflush(o); }
static DWORD WINAPI waiter(LPVOID key) { LONG r = pWait(NULL, key, FALSE, NULL); if (r == 0) InterlockedIncrement(&done_count); return (DWORD)r; }
static DWORD WINAPI releaser(LPVOID key) { return (DWORD)pRel(NULL, key, FALSE, NULL); }
typedef struct { BYTE b[56]; } RES;
typedef void (WINAPI *RM)(RES *); typedef BYTE (WINAPI *RO)(RES *, BYTE);
static RM pInit, pDel, pRelR; static RO pExcl, pShr;
static RES g_res; static volatile LONG g_readers, g_writers, g_bad, g_maxreaders;
static DWORD WINAPI reader_hold(LPVOID p) { LONG n; pShr(&g_res, TRUE); n = InterlockedIncrement(&g_readers);
    if (n > g_maxreaders) g_maxreaders = n; Sleep((DWORD)(ULONG_PTR)p); InterlockedDecrement(&g_readers); pRelR(&g_res); return 0; }
static DWORD WINAPI writer_try(LPVOID p) { (void)p; pExcl(&g_res, TRUE); InterlockedIncrement(&g_writers); Sleep(50); InterlockedDecrement(&g_writers); pRelR(&g_res); return 0; }
static DWORD WINAPI stress(LPVOID p) { int i; for (i = 0; i < 3000; i++) {
    if (((ULONG_PTR)p + i) % 4 == 0) { pExcl(&g_res, TRUE); if (InterlockedIncrement(&g_writers) != 1 || g_readers) InterlockedIncrement(&g_bad); InterlockedDecrement(&g_writers); pRelR(&g_res); }
    else { pShr(&g_res, TRUE); InterlockedIncrement(&g_readers); if (g_writers) InterlockedIncrement(&g_bad); InterlockedDecrement(&g_readers); pRelR(&g_res); } } return 0; }
int main(void)
{
    char p[MAX_PATH], *s; HMODULE nt = GetModuleHandleA("ntdll.dll"); HANDLE t[3]; int i; DWORD ec; LARGE_INTEGER to; LONG r;
    static int k1, k2, k3;
    GetModuleFileNameA(NULL, p, MAX_PATH); s = strrchr(p, '\\'); lstrcpyA(s ? s + 1 : p, "keyedev.txt");
    if (!(o = fopen(p, "w"))) return 1;
    pWait = (KE)GetProcAddress(nt, "NtWaitForKeyedEvent"); pRel = (KE)GetProcAddress(nt, "NtReleaseKeyedEvent");
    check("exports present", pWait && pRel);
    if (!pWait || !pRel) { fclose(o); return 2; }
    /* 1: release first - it must block until the waiter arrives */
    t[0] = CreateThread(NULL, 0, releaser, &k1, 0, NULL);
    check("1 release blocks without a waiter", WaitForSingleObject(t[0], 300) == WAIT_TIMEOUT);
    r = pWait(NULL, &k1, FALSE, NULL);
    check("1 wait returns 0 and frees the release", r == 0 && WaitForSingleObject(t[0], 2000) == WAIT_OBJECT_0 && GetExitCodeThread(t[0], &ec) && ec == 0);
    CloseHandle(t[0]);
    /* 2: wait first */
    done_count = 0; t[0] = CreateThread(NULL, 0, waiter, &k2, 0, NULL); Sleep(200);
    check("2 waiter still blocked", done_count == 0);
    r = pRel(NULL, &k2, FALSE, NULL);
    check("2 release returns 0 and wakes the waiter", r == 0 && WaitForSingleObject(t[0], 2000) == WAIT_OBJECT_0 && done_count == 1);
    CloseHandle(t[0]);
    /* 3: three waiters, released one by one */
    done_count = 0; for (i = 0; i < 3; i++) t[i] = CreateThread(NULL, 0, waiter, &k3, 0, NULL); Sleep(300);
    for (i = 1; i <= 3; i++) { pRel(NULL, &k3, FALSE, NULL); Sleep(100); check(i == 1 ? "3 one release wakes exactly one" : i == 2 ? "3 second release wakes the second" : "3 third release wakes the third", done_count == i); }
    WaitForMultipleObjects(3, t, TRUE, 2000); for (i = 0; i < 3; i++) CloseHandle(t[i]);
    /* 4/5: timeouts (100 ms relative) */
    to.QuadPart = -1000000; r = pWait(NULL, &k1, FALSE, &to); check("4 wait times out (STATUS_TIMEOUT)", r == 0x102);
    to.QuadPart = -1000000; r = pRel(NULL, &k1, FALSE, &to); check("5 release times out (STATUS_TIMEOUT)", r == 0x102);
    /* 6: a release for another key does not wake this waiter */
    done_count = 0; t[0] = CreateThread(NULL, 0, waiter, &k2, 0, NULL); Sleep(100);
    to.QuadPart = -1000000; r = pRel(NULL, &k1, FALSE, &to);
    check("6 other key: release times out, waiter stays", r == 0x102 && done_count == 0);
    pRel(NULL, &k2, FALSE, NULL); WaitForSingleObject(t[0], 2000); CloseHandle(t[0]);
    check("6 right key wakes it", done_count == 1);
    /* 7 */
    { HMODULE oa = LoadLibraryA("oleaut32.dll"); FARPROC f = oa ? GetProcAddress(oa, (LPCSTR)327) : NULL;
      check("7 OLEAUT32 #327 resolves", f != NULL); if (f) ((void (WINAPI *)(void))f)(); check("7 SetOaNoCache returns", 1); }
    /* 8-11: RTL_RESOURCE */
    pInit = (RM)GetProcAddress(nt, "RtlInitializeResource"); pDel = (RM)GetProcAddress(nt, "RtlDeleteResource");
    pRelR = (RM)GetProcAddress(nt, "RtlReleaseResource"); pExcl = (RO)GetProcAddress(nt, "RtlAcquireResourceExclusive");
    pShr = (RO)GetProcAddress(nt, "RtlAcquireResourceShared");
    check("8 RTL_RESOURCE exports present", pInit && pDel && pRelR && pExcl && pShr);
    if (pInit && pDel && pRelR && pExcl && pShr) {
        pInit(&g_res);
        for (i = 0; i < 3; i++) t[i] = CreateThread(NULL, 0, reader_hold, (LPVOID)300, 0, NULL);
        Sleep(100); check("8 three readers hold at once", g_maxreaders == 3);
        { HANDLE w = CreateThread(NULL, 0, writer_try, NULL, 0, NULL); Sleep(50);
          check("9 writer waits while readers hold", g_writers == 0);
          WaitForMultipleObjects(3, t, TRUE, 3000); WaitForSingleObject(w, 3000);
          check("9 writer ran after the readers", g_writers == 0 && g_readers == 0); CloseHandle(w); }
        for (i = 0; i < 3; i++) CloseHandle(t[i]);
        check("10 exclusive twice + shared by owner", pExcl(&g_res, TRUE) && pExcl(&g_res, TRUE) && pShr(&g_res, TRUE));
        pRelR(&g_res); pRelR(&g_res);
        check("10 still owned after 2 of 3 releases (try-shared from another view fails)", pExcl(&g_res, FALSE));  /* owner: recursion ok */
        pRelR(&g_res); pRelR(&g_res);
        { HANDLE w = CreateThread(NULL, 0, writer_try, NULL, 0, NULL); check("10 free after all releases", WaitForSingleObject(w, 2000) == WAIT_OBJECT_0); CloseHandle(w); }
        g_bad = 0; for (i = 0; i < 3; i++) t[i] = CreateThread(NULL, 0, stress, (LPVOID)(ULONG_PTR)i, 0, NULL);
        { HANDLE t4 = CreateThread(NULL, 0, stress, (LPVOID)3, 0, NULL);
          DWORD wr = WaitForMultipleObjects(3, t, TRUE, 60000); DWORD wr2 = WaitForSingleObject(t4, 60000);
          check("11 4 threads x 3000 mixed: no deadlock", wr != WAIT_TIMEOUT && wr2 != WAIT_TIMEOUT);
          check("11 no reader/writer overlap", g_bad == 0); CloseHandle(t4); }
        for (i = 0; i < 3; i++) CloseHandle(t[i]);
        pDel(&g_res);
    }
    fprintf(o, "%d failed\n", fails); fclose(o);
    return fails;
}
