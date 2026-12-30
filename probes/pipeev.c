/* pipeev.c: CreateNamedPipe + CreateFile (client) + CloseHandle, N times, keeping one more event per step
 * so the pipe ends' kernel event objects keep landing at the edge of the growing kernel heap. Counts failures by error code. kexnt's pipe
 * ends are 98 events; before 2026-12-12 an event whose object sat in the last 40h bytes of a committed page failed
 * the lookup -> CreateNamedPipe / client open error 8 (Chromium: platform_channel.cc:71). Subsystem 6.0 (kexnt).
 * One unnamed event per step is kept open (never closed) so the kernel heap keeps growing.
 * usage: PIPEEV <log> [N=3000] */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv)
{
    FILE *lg; int n = argc > 2 ? atoi(argv[2]) : 3000, i, srvfail = 0, clifail = 0, e8s = 0, e8c = 0; 
    char name[64];
    if (argc < 2 || !(lg = fopen(argv[1], "w"))) return 1;
    for (i = 0; i < n; i++) {
        HANDLE s, c;
        sprintf(name, "\\\\.\\pipe\\pipeev.%lu.%d", GetCurrentProcessId(), i);
        s = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE, 1, 4096, 4096, 0, NULL);
        if (s == INVALID_HANDLE_VALUE) { DWORD e = GetLastError(); srvfail++; if (e == 8) e8s++; if (srvfail <= 10) fprintf(lg, "server %d failed %lu\n", i, e); continue; }
        c = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        if (c == INVALID_HANDLE_VALUE) { DWORD e = GetLastError(); clifail++; if (e == 8) e8c++; if (clifail <= 10) fprintf(lg, "client %d failed %lu\n", i, e); }
        else CloseHandle(c);
        CloseHandle(s);
        CreateEventA(NULL, TRUE, FALSE, NULL);       /* kept: takes the freed block, so the next ends sit at the heap's edge */
    }
    fprintf(lg, "pipes %d: server failures %d (error 8: %d), client failures %d (error 8: %d)\n", n, srvfail, e8s, clifail, e8c);
    fclose(lg); return 0;
}
