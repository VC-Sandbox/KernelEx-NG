/* filex.c - probe: ReadFileEx / WriteFileEx on a disk file: the calls succeed at once, the completion routine runs in the next alertable wait
 * with the error and the byte count (Steam's downloads write this way). FILEX.EXE > out.txt
 * i686-w64-mingw32-gcc -O2 -s -o filex.exe filex.c */
#include <windows.h>
#include <stdio.h>
static int bad, runs; static DWORD lerr, lbytes; static LPOVERLAPPED lov; static BYTE w[200000], r[200000];
static VOID CALLBACK done(DWORD e, DWORD n, LPOVERLAPPED o) { runs++; lerr = e; lbytes = n; lov = o; }
#define T(c, ...) do { int ok_ = (c); if (!ok_) bad++; printf("%s ", ok_ ? "ok  " : "FAIL"); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } while (0)
int main(void)
{
    static const DWORD fl[3] = { FILE_FLAG_OVERLAPPED, FILE_FLAG_OVERLAPPED | FILE_FLAG_SEQUENTIAL_SCAN, FILE_FLAG_OVERLAPPED | FILE_FLAG_WRITE_THROUGH }; int k, i; BOOL b; DWORD e, s; OVERLAPPED o, o2;
    for (i = 0; i < (int)sizeof w; i++) w[i] = (BYTE)(i * 7 + (i >> 8));
    for (k = 0; k < 3; k++) {
        HANDLE h = CreateFileA("C:\\FILEX.TMP", GENERIC_READ | GENERIC_WRITE, 3, NULL, CREATE_ALWAYS, fl[k], NULL); T(h != INVALID_HANDLE_VALUE, "file %d", k);
        SetFilePointer(h, sizeof w * 2, NULL, FILE_BEGIN); SetEndOfFile(h);
        runs = 0; ZeroMemory(&o, sizeof o); o.Offset = 65536; o.hEvent = (HANDLE)0x1234; SetLastError(0); b = WriteFileEx(h, w, sizeof w, &o, done); e = GetLastError(); T(b, "WriteFileEx %d error %lu", b, e); T(!runs, "routine not called yet");
        ZeroMemory(&o2, sizeof o2); b = WriteFileEx(h, w, 100, &o2, done); T(b, "a second one");
        s = SleepEx(2000, TRUE); T(s == WAIT_IO_COMPLETION, "SleepEx %lx", s); if (runs < 2) SleepEx(500, TRUE);
        T(runs == 2, "routine ran %d times", runs); T(!lerr && (lbytes == 100 || lbytes == sizeof w), "error %lu bytes %lu", lerr, lbytes); T(o.hEvent == (HANDLE)0x1234, "hEvent is the program's");
        runs = 0; ZeroMemory(&o, sizeof o); o.Offset = 65536; b = ReadFileEx(h, r, sizeof r, &o, done); T(b, "ReadFileEx error %lu", b ? 0 : GetLastError()); SleepEx(2000, TRUE);
        T(runs == 1 && !lerr && lbytes == sizeof r && lov == &o && !memcmp(w, r, sizeof r), "read back: runs %d error %lu bytes %lu", runs, lerr, lbytes);
        runs = 0; ZeroMemory(&o, sizeof o); o.Offset = sizeof w * 2; b = ReadFileEx(h, r, 100, &o, done); e = GetLastError(); s = SleepEx(300, TRUE); T((!b && e == ERROR_HANDLE_EOF && !runs) || (b && runs == 1 && lerr == ERROR_HANDLE_EOF), "at the end: %d error %lu, runs %d error %lu", b, e, runs, lerr);
        CloseHandle(h);
    }
    DeleteFileA("C:\\FILEX.TMP"); printf("filex: %d failures\n", bad); return bad;
}
