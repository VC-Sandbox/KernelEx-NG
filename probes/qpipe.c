/* qpipe.c - Qt 5.15 QProcess pipe pattern: overlapped named pipe read end, inheritable client write end as the child's
 * stdout, then ReadFileEx + alertable wait. Prints what each step returned. Usage: qpipe.exe "<child command line>" */
#include <windows.h>
#include <stdio.h>
static char buf[4096]; static DWORD got, gerr; static int done;
static VOID CALLBACK fin(DWORD e, DWORD n, LPOVERLAPPED o) { (void)o; gerr = e; got = n; done = 1; }
int main(int argc, char **argv)
{
    char name[64]; HANDLE rd, wr; SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE }; STARTUPINFOA si; PROCESS_INFORMATION pi;
    OVERLAPPED ov; DWORD avail = 0, total = 0, w; BOOL r;
    if (argc < 2) return 2;
    sprintf(name, "\\\\.\\pipe\\qt-%lX-%X", GetCurrentProcessId(), 1);
    rd = CreateNamedPipeA(name, PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 0, 4096, 0, NULL);
    printf("CreateNamedPipe %p err %lu\n", rd, GetLastError());
    wr = CreateFileA(name, GENERIC_WRITE, 0, &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    printf("CreateFile client %p err %lu\n", wr, GetLastError());
    ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si); si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE); si.hStdOutput = wr; si.hStdError = wr;
    r = CreateProcessA(NULL, argv[1], NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    printf("CreateProcess %d err %lu\n", r, GetLastError());
    CloseHandle(wr);
    for (;;) {
        ZeroMemory(&ov, sizeof(ov)); done = 0;
        SetLastError(0); r = ReadFileEx(rd, buf, sizeof(buf) - 1, &ov, fin);
        if (!r) { printf("ReadFileEx FALSE err %lu\n", GetLastError()); break; }
        w = SleepEx(15000, TRUE);
        if (!done) { printf("no completion (SleepEx %lu)\n", w); break; }
        if (gerr) { printf("completion err %lu\n", gerr); break; }
        buf[got] = 0; total += got; printf("read %lu: %.60s\n", got, buf);
    }
    r = PeekNamedPipe(rd, NULL, 0, NULL, &avail, NULL);
    printf("PeekNamedPipe %d avail %lu err %lu; total %lu\n", r, avail, GetLastError(), total);
    return 0;
}
