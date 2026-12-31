/* pipename.c - "\\?\pipe\name" and "\\.\pipe\name" are the same pipe on NT (libuv, so Node and Electron, uses the first form).
 * Every function that takes a pipe name is tried with both forms on both sides: CreateNamedPipe, CreateFile, WaitNamedPipe,
 * CallNamedPipe, each A and W. Wine 10 passes all checks (5 or 231: Wine looks at the limit first). usage: PIPENAME <log>      exit code = number of failed checks
 * i686-w64-mingw32-gcc -O1 -o PIPENAME.EXE pipename.c -Wl,--major-subsystem-version,6 -Wl,--minor-subsystem-version,0 */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static FILE *o; static int bad, good;
static void check(int ok, const char *what, int s, int c, int w)
{
    DWORD e = GetLastError();
    if (ok) good++; else bad++;
    fprintf(o, "%s  %-34s server \\\\%c\\ client \\\\%c\\ %c  (error %lu)\n", ok ? "ok  " : "FAIL", what, s, c, w ? 'W' : 'A', e); fflush(o);
}
static void mk(char *a, WCHAR *w, int form, const char *name)
{ int i; sprintf(a, "\\\\%c\\%s", form, name); for (i = 0; (w[i] = a[i]) != 0; i++) ; }

static HANDLE create(int wide, int form, const char *name, DWORD open, DWORD mode, DWORD inst)
{
    char a[80]; WCHAR w[80]; mk(a, w, form, name); SetLastError(0);
    return wide ? CreateNamedPipeW(w, PIPE_ACCESS_DUPLEX | open, mode, inst, 4096, 4096, 0, NULL)
                : CreateNamedPipeA(a, PIPE_ACCESS_DUPLEX | open, mode, inst, 4096, 4096, 0, NULL);
}
static HANDLE client(int wide, int form, const char *name)
{
    char a[80]; WCHAR w[80]; mk(a, w, form, name); SetLastError(0);
    return wide ? CreateFileW(w, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL)
                : CreateFileA(a, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
}
static BOOL waitp(int wide, int form, const char *name, DWORD ms)
{ char a[80]; WCHAR w[80]; mk(a, w, form, name); SetLastError(0); return wide ? WaitNamedPipeW(w, ms) : WaitNamedPipeA(a, ms); }
static BOOL callp(int wide, int form, const char *name, char *in, DWORD n, char *out, DWORD cb, DWORD *got, DWORD ms)
{
    char a[80]; WCHAR w[80]; mk(a, w, form, name); SetLastError(0); *got = 0;
    return wide ? CallNamedPipeW(w, in, n, out, cb, got, ms) : CallNamedPipeA(a, in, n, out, cb, got, ms);
}
/* one request per connection: the message comes back with "re:" in front; p = server end */
static DWORD WINAPI echo(LPVOID p)
{
    char b[64]; DWORD n;
    for (;;) {
        if (!ConnectNamedPipe(p, NULL) && GetLastError() != ERROR_PIPE_CONNECTED) return 1;
        memcpy(b, "re:", 3);
        if (ReadFile(p, b + 3, 32, &n, NULL)) {
            BOOL last = n == 4 && !memcmp(b + 3, "stop", 4);
            WriteFile(p, b, n + 3, &n, NULL); FlushFileBuffers(p); DisconnectNamedPipe(p);
            if (last) return 0;
        } else DisconnectNamedPipe(p);
    }
}
int main(int argc, char **argv)
{
    static const char F[2] = { '.', '?' }; int s, c, w, k = 0; char name[40], b[64]; DWORD n, m, tid, t;
    if (argc < 2 || !(o = fopen(argv[1], "w"))) return 99;
    for (s = 0; s < 2; s++) for (c = 0; c < 2; c++) for (w = 0; w < 2; w++) {
        HANDLE h, h2, x, th; int S = F[s], C = F[c];
        sprintf(name, "pipe\\PipeName%lx.%d", GetCurrentProcessId(), k++);
        h = create(w, S, name, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1);
        check(h != INVALID_HANDLE_VALUE, "CreateNamedPipe", S, C, w);
        if (h == INVALID_HANDLE_VALUE) continue;
        check(waitp(w, C, name, 100), "WaitNamedPipe: free", S, C, w);
        h2 = create(w, C, name, 0, PIPE_TYPE_MESSAGE, 1);
        check(h2 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PIPE_BUSY, "second one over the limit: 231", S, C, w);
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
        h2 = create(w, C, name, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_TYPE_MESSAGE, 1);
        check(h2 == INVALID_HANDLE_VALUE && (GetLastError() == ERROR_ACCESS_DENIED || GetLastError() == ERROR_PIPE_BUSY), "second FIRST_PIPE_INSTANCE: 5/231", S, C, w);
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
        x = client(w, C, name); check(x != INVALID_HANDLE_VALUE, "CreateFile", S, C, w);
        if (x != INVALID_HANDLE_VALUE) {
            memset(b, 0, sizeof(b));
            check(WriteFile(x, "hello", 5, &n, NULL) && ReadFile(h, b, sizeof(b), &m, NULL) && m == 5 && !memcmp(b, "hello", 5), "client to server", S, C, w);
            check(WriteFile(h, "answer", 6, &n, NULL) && ReadFile(x, b, sizeof(b), &m, NULL) && m == 6 && !memcmp(b, "answer", 6), "server to client", S, C, w);
            h2 = client(w, C, name); check(h2 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PIPE_BUSY, "CreateFile, pipe in use: 231", S, C, w);
            if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
            check(!waitp(w, C, name, 100) && GetLastError() == ERROR_SEM_TIMEOUT, "WaitNamedPipe, in use: 121", S, C, w);
            t = GetTickCount();
            check(!callp(w, C, name, "x", 1, b, sizeof(b), &n, 300) && GetLastError() == ERROR_SEM_TIMEOUT && GetTickCount() - t < 3000, "CallNamedPipe, in use: 121", S, C, w);
            CloseHandle(x);
        }
        DisconnectNamedPipe(h);
        th = CreateThread(NULL, 0, echo, h, 0, &tid);
        check(callp(w, C, name, "one", 3, b, sizeof(b), &n, 2000) && n == 6 && !memcmp(b, "re:one", 6), "CallNamedPipe", S, C, w);
        memset(b, 0, sizeof(b));
        check(!callp(w, C, name, "longer", 6, b, 4, &n, 2000) && GetLastError() == ERROR_MORE_DATA && n == 4 && !memcmp(b, "re:l", 5), "CallNamedPipe, small buffer: 234", S, C, w);
        check(callp(w, C, name, "stop", 4, b, sizeof(b), &n, 2000) && n == 7, "CallNamedPipe, third call", S, C, w);
        if (WaitForSingleObject(th, 3000)) TerminateThread(th, 0);
        CloseHandle(th); CloseHandle(h);
        x = client(w, C, name); check(x == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND, "CreateFile, pipe gone: 2", S, C, w);
        check(!waitp(w, C, name, 100) && GetLastError() == ERROR_FILE_NOT_FOUND, "WaitNamedPipe, pipe gone: 2", S, C, w);
        check(!callp(w, C, name, "x", 1, b, sizeof(b), &n, 100) && GetLastError() == ERROR_FILE_NOT_FOUND, "CallNamedPipe, pipe gone: 2", S, C, w);
        h = create(w, S, name, 0, PIPE_TYPE_BYTE, 1);           /* CallNamedPipe needs a message pipe */
        check(h != INVALID_HANDLE_VALUE && !callp(w, C, name, "x", 1, b, sizeof(b), &n, 100) && GetLastError() == ERROR_INVALID_PARAMETER, "CallNamedPipe, byte pipe: 87", S, C, w);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }
    fprintf(o, "%d ok, %d failed\n", good, bad); fclose(o);
    return bad;
}
