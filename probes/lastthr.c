/* lastthr.c [log] - when does a program end whose threads leave one by one? The process ends with its last thread, with that thread's exit code;
 * kexnt's own threads (here the sweeper of large-address-aware programs, started by a reservation of 1 MB or more) must not count.
 * Link with --large-address-aware and --major-subsystem-version 5. Default log C:\LASTTHR.LOG; exit code = wrong answers.
 *   i686-w64-mingw32-gcc -O2 -o lastthr.exe lastthr.c -lwinmm -Wl,--major-subsystem-version,5,--large-address-aware */
#include <windows.h>
#include <mmsystem.h>
#include <stdio.h>
#include <stdlib.h>
static FILE *f; static int bad;
static DWORD WINAPI t_exit(void *p) { Sleep((DWORD)(ULONG_PTR)p); ExitThread(7); return 0; }
static DWORD WINAPI t_ret(void *p) { Sleep((DWORD)(ULONG_PTR)p); return 7; }
static DWORD WINAPI t_free(void *p) { HMODULE m = LoadLibraryA("VERSION.DLL"); Sleep(200); FreeLibraryAndExitThread(m, 7); return 0; }
static DWORD WINAPI t_make(void *p) { DWORD id; Sleep(200); CreateThread(NULL, 0, t_ret, (void *)300, 0, &id); ExitThread(4); return 0; }   /* the new one has not run yet */
static DWORD WINAPI t_quick(void *p) { return 0; }
static HANDLE sus; static DWORD WINAPI t_resume(void *p) { DWORD id; sus = CreateThread(NULL, 0, t_ret, (void *)10, CREATE_SUSPENDED, &id); ExitThread(4); return 0; }
static LONG ticks; static void CALLBACK tick(UINT a, UINT b, DWORD_PTR c, DWORD_PTR d, DWORD_PTR e) { if (++ticks == 20) ExitProcess(7); }
static int child(int k)
{
    DWORD id, i; HANDLE h[60];
    VirtualAlloc(NULL, 0x200000, MEM_RESERVE, PAGE_READWRITE); Sleep(50);
    switch (k) {
    case 0: ExitThread(7);
    case 1: CreateThread(NULL, 0, t_exit, (void *)300, 0, &id); ExitThread(3);
    case 2: CreateThread(NULL, 0, t_ret, (void *)300, 0, &id); ExitThread(3);
    case 3: CreateThread(NULL, 0, t_free, NULL, 0, &id); ExitThread(3);
    case 4: CreateThread(NULL, 0, t_make, NULL, 0, &id); ExitThread(3);
    case 5: for (i = 0; i < 60; i++) CreateThread(NULL, 0x10000, t_ret, (void *)300, 0, &id); ExitThread(7);        /* all at the same moment */
    case 6: timeSetEvent(50, 10, tick, 0, TIME_PERIODIC); ExitThread(3);                                             /* a thread of WINMM's goes on */
    case 7: CreateThread(NULL, 0, t_exit, (void *)7000, 0, &id); ExitThread(3);                                      /* long after the first look */
    case 8: { DWORD t = GetTickCount(); int n; for (n = 0; n < 40; n++) { for (i = 0; i < 50; i++) h[i] = CreateThread(NULL, 0x10000, t_quick, NULL, 0, &id); for (i = 0; i < 50; i++) { WaitForSingleObject(h[i], INFINITE); CloseHandle(h[i]); } }
              t = GetTickCount() - t; ExitProcess(t); }
    case 9: CreateThread(NULL, 0, t_resume, NULL, 0, &id); Sleep(100); ExitThread(3);                                /* only a suspended thread is left: stays */
    }
    return 99;
}
int main(int argc, char **argv)
{
    static const struct { const char *t; DWORD code, max, min; } W[] = { { "ExitThread in the only thread", 7, 1500, 0 }, { "ExitThread in the second", 7, 2000, 300 }, { "the second returns", 7, 2000, 300 }, { "FreeLibraryAndExitThread", 7, 2000, 200 },
        { "the last one has just made another", 7, 2500, 500 }, { "61 threads leave together", 7, 3000, 0 }, { "a multimedia timer runs", 7, 4000, 900 }, { "the last one leaves after 7 s", 7, 9000, 7000 }, { "2000 threads (ms)", 0, 60000, 0 }, { "a suspended thread is left: goes on", 259, 12000, 10000 } };
    int k; if (argc > 2) return child(atoi(argv[2]));
    f = fopen(argc > 1 ? argv[1] : "C:\\LASTTHR.LOG", "w");
    for (k = 0; k < 10; k++) {
        char me[MAX_PATH], c[MAX_PATH + 20]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD t = GetTickCount(), code = 0; int ok;
        GetModuleFileNameA(NULL, me, MAX_PATH); wsprintfA(c, "\"%s\" x %d", me, k); if (!CreateProcessA(NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 98;
        WaitForSingleObject(pi.hProcess, 11000); GetExitCodeProcess(pi.hProcess, &code); t = GetTickCount() - t; if (code == 259) TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
        ok = (k == 8 ? code != 259 : code == W[k].code) && t <= W[k].max && t >= W[k].min; if (!ok) bad++;
        if (k == 6) {   /* Windows 98's WINMM (shared data) keeps the timer worker of a process that ends inside its timer callback; the next process with the same id waits 5 s for it */
            wsprintfA(c, "\"%s\" x 0", me); if (CreateProcessA(NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { WaitForSingleObject(pi.hProcess, 11000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); } }
        fprintf(f, "%s %-38s code %lu after %lu ms\n", ok ? "ok " : "BAD", W[k].t, code, t); fflush(f);
    }
    fprintf(f, "wrong %d\n", bad); fclose(f); return bad;
}
