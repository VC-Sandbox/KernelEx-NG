/* csstatic.c - CSSTATIC <out>: a critical section holding NT's static initializer (DebugInfo -1, LockCount -1, rest 0),
 * never passed to InitializeCriticalSection, as Basilisk's xul.dll uses one: Enter/Leave, TryEnter, then two threads
 * contending 200000 times each. NT treats it as a free lock. Built for NT 6.0 (a modern program). */
#include <windows.h>
#include <stdio.h>
static CRITICAL_SECTION cs = { (PRTL_CRITICAL_SECTION_DEBUG)-1, -1, 0, 0, 0, 0 };
static volatile LONG counter;
static DWORD WINAPI worker(LPVOID p)
{
    int i; (void)p;
    for (i = 0; i < 200000; i++) { EnterCriticalSection(&cs); counter++; LeaveCriticalSection(&cs); }
    return 0;
}
int main(int argc, char **argv)
{
    FILE *o = fopen(argc > 1 ? argv[1] : "CSSTATIC.TXT", "w"); HANDLE h[2]; BOOL t;
    fprintf(o, "before: first dwords %08lx %08lx\n", ((DWORD *)&cs)[0], ((DWORD *)&cs)[1]); fflush(o);
    EnterCriticalSection(&cs); LeaveCriticalSection(&cs);
    fprintf(o, "Enter/Leave ok, first byte now %02x\n", *(BYTE *)&cs); fflush(o);
    t = TryEnterCriticalSection(&cs); fprintf(o, "TryEnter %d\n", t); if (t) LeaveCriticalSection(&cs);
    h[0] = CreateThread(NULL, 0, worker, NULL, 0, NULL); h[1] = CreateThread(NULL, 0, worker, NULL, 0, NULL);
    WaitForMultipleObjects(2, h, TRUE, 60000);
    fprintf(o, "two threads: counter %ld (expected 400000)\n", counter);
    fclose(o); return 0;
}
