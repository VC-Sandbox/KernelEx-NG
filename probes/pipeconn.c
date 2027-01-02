/* pipeconn.c - PIPECONN.EXE out: a pending ConnectNamedPipe is finished when the client's CreateFile returns (NT). Firefox's crash helper code connects
 * both ends itself, asks GetOverlappedResultEx with no wait and frees the OVERLAPPED whatever the answer is: a later write hits the block's next owner.
 * a: client in the same thread   b: client in another process that says so with an event   c: HasOverlappedIoCompleted only */
#define _WIN32_WINNT 0x0602
#include <windows.h>
#include <stdio.h>
__declspec(dllexport) int KexNG_ModernProcess = 1;
typedef BOOL (WINAPI *T_GX)(HANDLE, LPOVERLAPPED, LPDWORD, DWORD, BOOL);
int main(int c, char **v)
{
    T_GX gx = (T_GX)(void *)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), "GetOverlappedResultEx"); FILE *o; int i, k, fail = 0, notyet[3] = {0}, late[3] = {0}, other[3] = {0};
    char n[64], e1[64], e2[64], cmd[400]; HANDLE ga, gb; DWORD g;
    if (c > 3 && v[1][0] == '-') {                            /* the other process: opens the client end each time it is asked */
        ga = OpenEventA(EVENT_ALL_ACCESS, FALSE, "PCONNGA"); gb = OpenEventA(EVENT_ALL_ACCESS, FALSE, "PCONNGB");
        for (i = 0; i < atoi(v[3]); i++) { HANDLE q; if (WaitForSingleObject(ga, 20000)) return 1; q = CreateFileA(v[2], GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); SetEvent(gb); Sleep(1); CloseHandle(q); }
        return 0;
    }
    o = fopen(v[1], "w"); if (!gx) { fprintf(o, "no GetOverlappedResultEx\n1 failed\nend\n"); return 1; }
    sprintf(n, "\\\\.\\pipe\\pconn%lx", GetCurrentProcessId()); (void)e1; (void)e2;
    ga = CreateEventA(NULL, FALSE, FALSE, "PCONNGA"); gb = CreateEventA(NULL, FALSE, FALSE, "PCONNGB");
    for (k = 0; k < 3; k++) {
        int rounds = k == 1 ? 200 : 1000; PROCESS_INFORMATION pi = {0};
        if (k == 1) { STARTUPINFOA si = { sizeof(si) }; sprintf(cmd, "\"%s\" -c %s %d", v[0], n, rounds); if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { fprintf(o, "no second process %lu\n", GetLastError()); fail++; break; } }
        for (i = 0; i < rounds; i++) {
            HANDLE s, q = INVALID_HANDLE_VALUE; BOOL r; DWORD e, *w, j; OVERLAPPED *ov = VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_READWRITE);
            s = CreateNamedPipeA(n, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE, 1, 512, 512, 0, NULL);
            r = ConnectNamedPipe(s, ov); e = GetLastError(); if (r || e != ERROR_IO_PENDING) { other[k]++; }
            if (k == 1) { SetEvent(ga); WaitForSingleObject(gb, 20000); } else q = CreateFileA(n, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (k == 2) { r = HasOverlappedIoCompleted(ov); e = ERROR_IO_INCOMPLETE; } else { g = 99; r = gx(s, ov, &g, 0, FALSE); e = GetLastError(); }
            if (!r) { notyet[k]++; if (e != ERROR_IO_INCOMPLETE) other[k]++; }
            w = (DWORD *)ov; for (j = 0; j < 5; j++) w[j] = 0xE5E5E5E5;      /* freed and used again */
            if (!r || i % 20 == 0) Sleep(5);
            CloseHandle(q); CloseHandle(s); Sleep(0);
            for (j = 0; j < 5; j++) if (w[j] != 0xE5E5E5E5) { if (++late[k] == 1) fprintf(o, "%c: written late: %08lx %08lx %08lx %08lx %08lx\n", 'a' + k, w[0], w[1], w[2], w[3], w[4]); break; }
            VirtualFree(ov, 0, MEM_RELEASE);
        }
        if (k == 1) { WaitForSingleObject(pi.hProcess, 20000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
        fprintf(o, "%c: %d rounds, not finished yet %d, written late %d, other answers %d\n", 'a' + k, rounds, notyet[k], late[k], other[k]); fflush(o);
        fail += notyet[k] != 0; fail += late[k] != 0; fail += other[k] != 0;
    }
    fprintf(o, "%d failed\nend\n", fail); fclose(o); return fail;
}
