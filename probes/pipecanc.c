/* pipecanc.c - PIPECANC.EXE out: 1 CancelIoEx / CancelIo have written the request's status when they return (NT), so that a program may free the
 * OVERLAPPED at once; 2 a program that faults inside kexnt's machine-wide pipe lock gives it back: every other program can still make
 * pipes, and the faulted one can be ended (with a filter of its own, and without one: Windows' error box). */
#define _WIN32_WINNT 0x0600
#include <windows.h>
#include <stdio.h>
__declspec(dllexport) int KexNG_ModernProcess = 1;
static LONG WINAPI flt(PEXCEPTION_POINTERS e) { ExitProcess(77); return 1; }
static DWORD WINAPI check(LPVOID p) { HANDLE h = CreateNamedPipeA("\\\\.\\pipe\\pccheck", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 8, 512, 512, 0, NULL); if (h != INVALID_HANDLE_VALUE) CloseHandle(h); return h != INVALID_HANDLE_VALUE; }
static int can_pipe(void) { DWORD x, c = 0; HANDLE h = CreateThread(NULL, 0, check, NULL, 0, &x); if (WaitForSingleObject(h, 8000)) return 0; GetExitCodeThread(h, &c); return (int)c; }
static void child(int own)
{
    char n[64], b[16] = "hello"; DWORD g; HANDLE s, c; SetErrorMode(own == 2 ? SEM_NOGPFAULTERRORBOX : 0);
    if (own) SetUnhandledExceptionFilter(flt);
    sprintf(n, "\\\\.\\pipe\\pc%lx", GetCurrentProcessId());
    s = CreateNamedPipeA(n, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 4096, 4096, 0, NULL); c = CreateFileA(n, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    WriteFile(c, b, 5, &g, NULL); ReadFile(s, (void *)0x20, 5, &g, NULL); ExitProcess(5);    /* the copy into 20h faults under the lock */
}
int main(int c, char **v)
{
    FILE *o; int i, k, bad[4] = {0}, fail = 0;
    if (c > 2 && v[1][0] == '-') child(atoi(v[2]));
    o = fopen(v[1], "w");
    for (i = 0; i < 1000; i++) for (k = 0; k < 4; k++) {     /* connect / read, one request / all */
        char n[64], b[8]; HANDLE s, q = INVALID_HANDLE_VALUE; DWORD g; BOOL r; OVERLAPPED *ov = VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_READWRITE);
        sprintf(n, "\\\\.\\pipe\\px%lx_%d", GetCurrentProcessId(), k);
        s = CreateNamedPipeA(n, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE, 1, 512, 512, 0, NULL);
        if (k & 1) { q = CreateFileA(n, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); r = ReadFile(s, b, 8, &g, ov); } else r = ConnectNamedPipe(s, ov);
        if (r || GetLastError() != ERROR_IO_PENDING) bad[k] += 100000;
        r = k & 2 ? CancelIo(s) : CancelIoEx(s, ov);
        if (!r || (DWORD)ov->Internal != 0xC0000120UL) bad[k]++;
        CloseHandle(s); if (q != INVALID_HANDLE_VALUE) CloseHandle(q); VirtualFree(ov, 0, MEM_RELEASE);
    }
    for (k = 0; k < 4; k++) { fprintf(o, "%s %s after %s: status not there yet in %d of 1000\n", bad[k] ? "FAIL" : "ok  ", k & 1 ? "read" : "connect", k & 2 ? "CancelIo" : "CancelIoEx", bad[k]); fail += bad[k] != 0; }
    fflush(o);
    for (k = 2; k >= 0; k--) {
        char cmd[300]; STARTUPINFOA si; PROCESS_INFORMATION pi; DWORD w, x = 0; int p;
        memset(&si, 0, sizeof si); si.cb = sizeof si; sprintf(cmd, "%s - %d", v[0], k);
        if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { fprintf(o, "FAIL child %d\n", k); fail++; continue; }
        w = WaitForSingleObject(pi.hProcess, 6000); p = can_pipe(); if (!p) fail++;
        fprintf(o, "%s fault under the lock, %s: other programs %s make a pipe\n", p ? "ok  " : "FAIL", k ? "own filter" : "no filter", p ? "can" : "can NOT"); fflush(o);
        if (w) { TerminateProcess(pi.hProcess, 9); w = WaitForSingleObject(pi.hProcess, 5000); } GetExitCodeProcess(pi.hProcess, &x); if (w) fail++;
        fprintf(o, "%s the program that faulted is gone (exit code %lu)\n", w ? "FAIL" : "ok  ", x); fflush(o);
    }
    fprintf(o, "%d failed\nend\n", fail); fclose(o); ExitProcess(fail); return 0;
}
