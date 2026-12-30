/* growrace.c LOG SECONDS [n]: one thread enlarges a file (SetFilePointer + SetEndOfFile) while another one writes at offsets through a copy of the handle,
 * as Outlook 2010 does with its mail file. The file is opened for overlapped I/O, so NT keeps the two apart. "n": KERNEL32 pointer calls only in one thread
 * (no second writer: control). Prints blocks lost, wrong sizes and the pointer moved behind the program's back. */
#include <windows.h>
#include <stdio.h>
#define B 0x200
static HANDLE h, d; static volatile LONG size, stop, wrote, werr; static BYTE done[1 << 17];
static void fill(BYTE *b, DWORD i) { DWORD k; for (k = 0; k < B / 4; k++) ((DWORD *)b)[k] = i * 2654435761u + k + 1; }
static DWORD WINAPI writer(LPVOID p)
{
    BYTE b[B]; OVERLAPPED o; DWORD i, n, r = 12345; (void)p;
    while (!stop) {
        r = r * 1103515245 + 12345; i = (r >> 8) % ((DWORD)size / B); if (i >= sizeof(done)) continue;
        fill(b, i); memset(&o, 0, sizeof(o)); o.Offset = i * B; o.hEvent = CreateEventA(0, 1, 0, 0); n = 0;
        if (!WriteFile(d, b, B, &n, &o) && (GetLastError() != ERROR_IO_PENDING || !GetOverlappedResult(d, &o, &n, TRUE))) werr++;
        else if (n != B) werr++; else { done[i] = 1; wrote++; }
        CloseHandle(o.hEvent);
    }
    return 0;
}
int main(int c, char **v)
{
    char nm[MAX_PATH]; FILE *f = fopen(v[1], "a"); DWORD t0, i, g, lost = 0, wrong = 0, ptr = 0, steps = 0, seen, sz; HANDLE t = 0; BYTE b[B], w[B]; OVERLAPPED o;
    GetTempPathA(sizeof(nm), nm); lstrcatA(nm, "growrace.dat");
    h = CreateFileA(nm, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, 0);
    if (h == INVALID_HANDLE_VALUE || !DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &d, 0, 0, DUPLICATE_SAME_ACCESS)) { fprintf(f, "open failed %lu\n", GetLastError()); return 1; }
    SetFilePointer(h, 0x10000, 0, FILE_BEGIN); SetEndOfFile(h); size = 0x10000;
    if (c < 4) t = CreateThread(0, 0, writer, 0, 0, &g);
    for (t0 = GetTickCount(); GetTickCount() - t0 < (DWORD)atoi(v[2]) * 1000 && size < (B << 17) - 0x10000; steps++) {
        sz = size + 0x4400; SetFilePointer(h, sz, 0, FILE_BEGIN); Sleep(steps & 1);
        if (SetFilePointer(h, 0, 0, FILE_CURRENT) != sz) ptr++;
        SetEndOfFile(h); if (GetFileSize(h, 0) != sz) wrong++;
        size = sz; Sleep(steps % 5 ? 0 : 5);
    }
    stop = 1; if (t) WaitForSingleObject(t, 10000);
    seen = GetFileSize(h, 0);
    for (i = 0; i < sizeof(done); i++) if (done[i]) {
        memset(&o, 0, sizeof(o)); o.Offset = i * B; o.hEvent = CreateEventA(0, 1, 0, 0); g = 0; fill(b, i);
        if (!ReadFile(h, w, B, &g, &o) && GetLastError() == ERROR_IO_PENDING) GetOverlappedResult(h, &o, &g, TRUE);
        CloseHandle(o.hEvent); if (g != B || memcmp(b, w, B)) lost++;
    }
    fprintf(f, "steps %lu writes %ld errors %ld | blocks lost %lu, size wrong %lu, pointer moved %lu, size at the end %lx should be %lx\n", steps, wrote, werr, lost, wrong, ptr, seen, size);
    CloseHandle(d); CloseHandle(h); DeleteFileA(nm); fclose(f); return 0;
}
