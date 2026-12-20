/* dumprace: kexnt's thread dump (KEXDUMP / KEXHANG) of threads that end while they are being dumped. A KEXDUMP while
   Mypal 78 was closing crashed a content process inside kexnt's dump_thread (it read the stack of a thread that had
   just ended). This program keeps 8 threads starting and ending - each with a deep stack (a 48 KB array) - for
   [seconds] (default 60) while KEXDUMP.EXE is run again and again from outside. Built for Windows Vista+ (subsystem 6)
   so kexnt arms its logs and thread dumps. Output: dumprace.txt "ALIVE <threads made>" at the end = it survived every dump. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static volatile LONG g_made;
static DWORD WINAPI worker(LPVOID p)
{
    volatile char deep[48 * 1024]; int i;
    for (i = 0; i < (int)sizeof(deep); i += 512) deep[i] = (char)i;   /* commit the stack pages */
    Sleep((DWORD)(ULONG_PTR)p % 50);                                  /* some end while a dump reads their stack */
    return deep[100];
}
int main(int argc, char **argv)
{
    DWORD secs = argc > 1 ? (DWORD)atoi(argv[1]) : 60, t0 = GetTickCount(); HANDLE h[8] = {0}; int i; FILE *o;
    while (GetTickCount() - t0 < secs * 1000) {
        for (i = 0; i < 8; i++) {
            if (h[i] && WaitForSingleObject(h[i], 0) == WAIT_TIMEOUT) continue;
            if (h[i]) CloseHandle(h[i]);
            h[i] = CreateThread(NULL, 64 * 1024, worker, (LPVOID)(ULONG_PTR)InterlockedIncrement(&g_made), 0, NULL);
        }
        Sleep(1);
    }
    for (i = 0; i < 8; i++) if (h[i]) { WaitForSingleObject(h[i], 5000); CloseHandle(h[i]); }
    if ((o = fopen("dumprace.txt", "w")) != NULL) { fprintf(o, "ALIVE %ld threads made\n", g_made); fclose(o); }
    return 0;
}
