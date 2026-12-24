/* exitloop.c - a thread that goes on faulting while its program ends. Windows 98 ends the other threads in ExitProcess, but not one that is in a
 * DllMain: it holds the loader lock, a lock that must be given back first. Microsoft Edge 159, 1 of some 110 runs: such a thread's exception
 * handler faulted itself, that fault went to the same handler, and so on to the end of its stack; the process stayed and Windows
 * did not restart.
 *   EXITLOOP.EXE 150   a thread loads EXITBAD.DLL, its DllMain waits until main is in ExitProcess, then faults; the handler faults, too (150: ms until main ends)
 *   EXITLOOP.EXE 150 ok   the same with a handler that repairs its faults (200 of them, same place): it must go on working; writes "ok" to the log
 * i686-w64-mingw32-gcc -O1 -DDLL -shared exitloop.c -o EXITBAD.DLL ; i686-w64-mingw32-gcc -O1 exitloop.c -o EXITLOOP.EXE  (both with
 * -Wl,--major-subsystem-version,6 -Wl,--minor-subsystem-version,0) */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef DLL
static volatile LONG done; static int ok;
static int CALLBACK bad(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d) { (void)r; (void)f; (void)c; (void)d; return *(volatile int *)1; }
static int CALLBACK good(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d) { (void)r; (void)f; (void)d; c->Ecx = (DWORD)(ULONG_PTR)&done; return ExceptionContinueExecution; }
static void work(void)
{
    DWORD reg[2], old; int i; reg[1] = (DWORD)(ULONG_PTR)(ok ? (void *)good : (void *)bad);
    __asm__ volatile("movl %%fs:0, %0" : "=r"(old)); reg[0] = old; __asm__ volatile("movl %0, %%fs:0" : : "r"(reg) : "memory");
    Sleep(400);                                                       /* main is in ExitProcess now */
    for (i = 0; i < 200; i++) __asm__ volatile("movl $1, %%ecx; movl (%%ecx), %%eax" : : : "eax", "ecx", "memory");
    if (ok) { HANDLE h = CreateFileA("C:\\EXITLOOP.TXT", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DWORD n; WriteFile(h, "ok\r\n", 4, &n, NULL); CloseHandle(h); }
    __asm__ volatile("movl %0, %%fs:0" : : "r"(old) : "memory");
}
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) { (void)h; (void)p; if (r == DLL_PROCESS_ATTACH) { ok = strstr(GetCommandLineA(), " ok") != NULL; work(); } return TRUE; }
#else
static DWORD WINAPI th(LPVOID p) { (void)p; LoadLibraryA("EXITBAD.DLL"); Sleep(INFINITE); return 0; }
int main(int c, char **v) { DWORD t, ms = c > 1 ? atoi(v[1]) : 150; CloseHandle(CreateThread(NULL, 0, th, NULL, 0, &t)); Sleep(ms); ExitProcess(7); }
#endif
