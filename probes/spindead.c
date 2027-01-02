/* spindead.c - SPINDEAD.EXE out tries: threads are ended while they hold one of kexnt's spin locks (completion port), and the next caller
 * must get the lock again. 2027-01-02: an ended Chrome tab process kept one thread that waited for such a lock while it held
 * the machine-wide pipe lock; every browser stood still. Prints the tries, the longest wait and how many never came back. */
#include <windows.h>
#include <stdio.h>
static HANDLE g_port; static volatile LONG g_done;
static DWORD WINAPI hammer(LPVOID x) { for (;;) { DWORD b; ULONG_PTR k; LPOVERLAPPED o; PostQueuedCompletionStatus(g_port, 1, 2, NULL); GetQueuedCompletionStatus(g_port, &b, &k, &o, 0); } return 0; }
static DWORD WINAPI once(LPVOID x) { PostQueuedCompletionStatus(g_port, 1, 2, NULL); InterlockedExchange(&g_done, 1); return 0; }
int main(int c, char **v)
{
    FILE *f = fopen(c > 1 ? v[1] : "SPINDEAD.TXT", "w"); int n = c > 2 ? atoi(v[2]) : 300, i, slow = 0; DWORD t, mx = 0;
    g_port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    for (i = 0; i < n; i++) {
        DWORD id; HANDLE h = CreateThread(NULL, 0, hammer, NULL, 0, &id), o;
        Sleep(5 + i % 7); TerminateThread(h, 0); WaitForSingleObject(h, 2000); g_done = 0; t = GetTickCount();
        o = CreateThread(NULL, 0, once, NULL, 0, &id);
        if (WaitForSingleObject(o, 10000) != WAIT_OBJECT_0) { fprintf(f, "LOST at try %d\n", i + 1); fflush(f); break; }
        t = GetTickCount() - t; if (t > mx) mx = t; if (t > 200) slow++;
        CloseHandle(o); CloseHandle(h);
    }
    fprintf(f, "%d tries, lock taken over %d times, longest wait %lu ms\nend\n", i, slow, mx); fclose(f);
    TerminateProcess(GetCurrentProcess(), 0); return 0;
}
