/* npping.c - latency of kexnt's local pipes as Mojo uses them (W2 probe): a pending overlapped read in one process,
 * a write in another; how long until the reader's completion arrives? (NT: the write completes the pending read.)
 * usage: NPPING <rounds> <log>   (runs the echo side as a child: NPPING echo ...)
 * Each round: parent writes 32 bytes, child (overlapped read pending, completion port like Mojo) echoes them back,
 * parent's overlapped read completes. Logs the round-trip time histogram. Calls kexnt.dll's exports
 * (Windows 95 program); with no kexnt.dll, KERNEL32's (reference on NT / Wine). */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef HANDLE (WINAPI *T_CNPW)(LPCWSTR, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, LPSECURITY_ATTRIBUTES);
typedef HANDLE (WINAPI *T_CFW)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef BOOL (WINAPI *T_CONN)(HANDLE, LPOVERLAPPED);
typedef BOOL (WINAPI *T_RF)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL (WINAPI *T_WF)(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef HANDLE (WINAPI *T_CICP)(HANDLE, HANDLE, ULONG_PTR, DWORD);
typedef BOOL (WINAPI *T_GQCS)(HANDLE, LPDWORD, PULONG_PTR, LPOVERLAPPED *, DWORD);
static T_CNPW pCNP; static T_CFW pCF; static T_CONN pConn; static T_RF pRF; static T_WF pWF; static T_CICP pCICP; static T_GQCS pGQCS;
static const WCHAR NAME[] = L"\\\\.\\pipe\\npping_probe";

static DWORD read_iocp(HANDLE h, HANDLE port, BYTE *buf, DWORD n)
{
    OVERLAPPED ov, *got = NULL; DWORD bytes = 0; ULONG_PTR key;
    memset(&ov, 0, sizeof(ov));
    if (!pRF(h, buf, n, NULL, &ov) && GetLastError() != ERROR_IO_PENDING) return 0;
    if (!pGQCS(port, &bytes, &key, &got, 10000) || got != &ov) return 0;
    return bytes;
}
int main(int argc, char **argv)
{
    HMODULE k = LoadLibraryA("kexnt.dll"); HANDLE h, port; BYTE buf[64]; DWORD w;
    if (!k) k = GetModuleHandleA("kernel32.dll");
#define R(v, n) (*(FARPROC *)&v = GetProcAddress(k, n))
    R(pCNP, "CreateNamedPipeW"); R(pCF, "CreateFileW"); R(pConn, "ConnectNamedPipe"); R(pRF, "ReadFile"); R(pWF, "WriteFile");
    R(pCICP, "CreateIoCompletionPort"); R(pGQCS, "GetQueuedCompletionStatus");
    if (!pCNP || !pCF || !pRF || !pWF || !pCICP || !pGQCS) return 3;
    if (argc >= 3 && !strcmp(argv[1], "echo")) {
        int t = 0, rounds = atoi(argv[2]), i;
        while ((h = pCF(NAME, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL)) == INVALID_HANDLE_VALUE && t++ < 500) Sleep(10);
        if (h == INVALID_HANDLE_VALUE) return 11;
        port = pCICP(h, NULL, 1, 0);
        for (i = 0; i < rounds; i++) {
            DWORD n = read_iocp(h, port, buf, sizeof(buf)); OVERLAPPED ov;
            if (!n) return 12;
            memset(&ov, 0, sizeof(ov)); ov.hEvent = (HANDLE)((ULONG_PTR)CreateEventA(NULL, TRUE, FALSE, NULL) | 1);
            pWF(h, buf, n, &w, &ov);
        }
        return 0;
    }
    if (argc < 3) return 1;
    {
        int rounds = atoi(argv[1]), i, hist[8] = {0}; FILE *o; STARTUPINFOA si; PROCESS_INFORMATION pi; char self[MAX_PATH], cmd[MAX_PATH + 32];
        DWORD tmax = 0, ttot = 0; LARGE_INTEGER f, a, b;
        OVERLAPPED ov; memset(&ov, 0, sizeof(ov)); ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        if (!(o = fopen(argv[2], "a"))) return 1;
        h = pCNP(NAME, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE, 1, 65536, 65536, 0, NULL);
        if (h == INVALID_HANDLE_VALUE) return 10;
        GetModuleFileNameA(NULL, self, sizeof(self)); sprintf(cmd, "\"%s\" echo %d", self, rounds);
        memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
        if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 4;
        if (!pConn(h, &ov) && GetLastError() == ERROR_IO_PENDING) WaitForSingleObject(ov.hEvent, 10000);
        port = pCICP(h, NULL, 1, 0);
        QueryPerformanceFrequency(&f);
        for (i = 0; i < rounds; i++) {
            OVERLAPPED wo; DWORD n, us;
            memset(&wo, 0, sizeof(wo)); wo.hEvent = (HANDLE)((ULONG_PTR)CreateEventA(NULL, TRUE, FALSE, NULL) | 1);
            memset(buf, i, 32);
            QueryPerformanceCounter(&a);
            pWF(h, buf, 32, &w, &wo);
            n = read_iocp(h, port, buf, sizeof(buf));
            QueryPerformanceCounter(&b);
            if (n != 32) { fprintf(o, "npping: round %d failed (%lu bytes)\n", i, n); break; }
            us = (DWORD)((b.QuadPart - a.QuadPart) * 1000000 / f.QuadPart); ttot += us; if (us > tmax) tmax = us;
            hist[us < 100 ? 0 : us < 1000 ? 1 : us < 5000 ? 2 : us < 10000 ? 3 : us < 20000 ? 4 : us < 30000 ? 5 : us < 50000 ? 6 : 7]++;
            if (!(i % 7)) Sleep(1 + i % 5);
        }
        fprintf(o, "npping %d rounds: avg %lu us, max %lu us | <0.1ms %d, <1ms %d, <5ms %d, <10ms %d, <20ms %d, <30ms %d, <50ms %d, more %d\n",
                rounds, ttot / (rounds ? rounds : 1), tmax, hist[0], hist[1], hist[2], hist[3], hist[4], hist[5], hist[6], hist[7]);
        fclose(o);
        WaitForSingleObject(pi.hProcess, 5000);
    }
    return 0;
}
