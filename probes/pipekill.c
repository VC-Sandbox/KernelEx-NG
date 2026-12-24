/* pipekill.c - PIPEKILL.EXE out rounds [port]: processes ended while their threads read pipes and write kexnt's notes. Afterwards a pipe must still
 * be possible (kexnt's machine-wide pipe lock given back). Stops at the first round where it is not. */
#define _WIN32_WINNT 0x0600
#include <windows.h>
#include <stdio.h>
static LONG go;
static DWORD WINAPI reader(LPVOID p)
{
    char n[64], b[64]; DWORD g, i = (DWORD)(ULONG_PTR)p; HANDLE s, c;
    sprintf(n, "\\\\.\\pipe\\pk%lx_%lu", GetCurrentProcessId(), i);
    s = CreateNamedPipeA(n, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 4096, 4096, 0, NULL); c = CreateFileA(n, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    WriteFile(c, b, 40, &g, NULL); WriteFile(c, b, 40, &g, NULL); Sleep(1050 + i * 40); InterlockedIncrement(&go);
    for (;;) { ReadFile(s, b, 1, &g, NULL); Sleep(3); }   /* kexnt notes the first 40 reads of data older than 1 s, inside its pipe lock */
}
/* overlapped reads that report to a completion port, whose own lock other threads use all the time (the second way the lock was lost) */
static HANDLE port;
static DWORD WINAPI poster(LPVOID p) { for (;;) { DWORD n; ULONG_PTR k; OVERLAPPED *o; int i; for (i = 0; i < 20; i++) PostQueuedCompletionStatus(port, 0, 0, NULL); for (i = 0; i < 20; i++) GetQueuedCompletionStatus(port, &n, &k, &o, 0); } }
static DWORD WINAPI ovl(LPVOID p)
{
    char n[64], b[64]; DWORD g, i = (DWORD)(ULONG_PTR)p; HANDLE s, c; OVERLAPPED o;
    sprintf(n, "\\\\.\\pipe\\po%lx_%lu", GetCurrentProcessId(), i);
    s = CreateNamedPipeA(n, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE, 1, 4096, 4096, 0, NULL); c = CreateFileA(n, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CreateIoCompletionPort(s, port, 1, 0);
    for (;;) { memset(&o, 0, sizeof o); ReadFile(s, b, 8, &g, &o); WriteFile(c, b, 8, &g, NULL); while (o.Internal == 0x103) Sleep(0); }
}
static DWORD WINAPI noter(LPVOID p) { while (!go) Sleep(1); for (;;) { char n[60]; DWORD i = GetTickCount() ^ (DWORD)(ULONG_PTR)p; sprintf(n, "C:\\nodir\\x%lx", i); CloseHandle(CreateFileA(n, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL)); sprintf(n, "nolib%lx.dll", i); LoadLibraryA(n); CloseHandle(CreateJobObjectA(NULL, NULL)); Sleep(2); } }   /* notes of other kinds */
static DWORD WINAPI check(LPVOID p) { HANDLE h = CreateNamedPipeA("\\\\.\\pipe\\pkcheck", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 8, 512, 512, 0, NULL); CloseHandle(h); return 0; }
int main(int c, char **v)
{
    FILE *o; int i, r, n; DWORD t0, x;
    if (c > 2 && v[1][0] == '-') { port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0); if (v[2][0] == 'o') { for (i = 0; i < 3; i++) CreateThread(NULL, 0, ovl, (LPVOID)(ULONG_PTR)i, 0, &x); for (i = 0; i < 3; i++) CreateThread(NULL, 0, poster, NULL, 0, &x); Sleep(INFINITE); } for (i = 0; i < 6; i++) CreateThread(NULL, 0, reader, (LPVOID)(ULONG_PTR)i, 0, &x); for (i = 0; i < 4; i++) CreateThread(NULL, 0, noter, (LPVOID)(ULONG_PTR)(i * 0x1000000), 0, &x); Sleep(INFINITE); }
    o = fopen(v[1], "w"); n = atoi(v[2]); srand(GetTickCount()); t0 = GetTickCount();
    for (r = 1; r <= n; r++) {
        char cmd[300]; HANDLE h, pr[3]; STARTUPINFOA si; PROCESS_INFORMATION pi;
        for (i = 0; i < 3; i++) { memset(&si, 0, sizeof si); si.cb = sizeof si; sprintf(cmd, "%s - %s", v[0], c > 3 ? "o" : "x"); if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 2; CloseHandle(pi.hThread); pr[i] = pi.hProcess; Sleep(20); }
        for (i = 0; i < 3; i++) { Sleep(i ? rand() % 60 : (c > 3 ? 150 : 1090) + rand() % 200); TerminateProcess(pr[i], 1); CloseHandle(pr[i]); }
        h = CreateThread(NULL, 0, check, NULL, 0, &x);
        if (WaitForSingleObject(h, 8000)) { fprintf(o, "FAIL round %d: no pipe within 8 s - the pipe lock is lost\n", r); fclose(o); ExitProcess(1); }
        CloseHandle(h); fseek(o, 0, SEEK_SET); fprintf(o, "rounds ok %d              \n", r); fflush(o);
    }
    fprintf(o, "PASS %d rounds, %lu s\n", n, (GetTickCount() - t0) / 1000); fclose(o); return 0;
}
