/* npxact.c - Crashpad's ping pattern on kexnt's local named pipes (W1 probe).
 * Server (like exception_handler_server.cc PipeServiceProc): ConnectNamedPipe, ReadFile the request, WriteFile the
 * reply and DisconnectNamedPipe AT ONCE. Client (like registration_protocol_win.cc SendToCrashHandlerServer):
 * WaitNamedPipe, CreateFile, SetNamedPipeHandleState(PIPE_READMODE_MESSAGE), synchronous TransactNamedPipe, close.
 * usage: NPXACT <rounds> <log>          runs the server as a child process (NPXACT srv <rounds>) and the client here
 * Log: one summary line: rounds ok, failures by error code, wrong replies.
 * Calls kexnt.dll's exports directly (Windows 95 program; KernelEx not needed for the probe itself). */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef HANDLE (WINAPI *T_CNPW)(LPCWSTR, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, LPSECURITY_ATTRIBUTES);
typedef HANDLE (WINAPI *T_CFW)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef BOOL (WINAPI *T_H)(HANDLE);
typedef BOOL (WINAPI *T_CONN)(HANDLE, LPOVERLAPPED);
typedef BOOL (WINAPI *T_RF)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL (WINAPI *T_WF)(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL (WINAPI *T_SNPHS)(HANDLE, LPDWORD, LPDWORD, LPDWORD);
typedef BOOL (WINAPI *T_TNP)(HANDLE, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL (WINAPI *T_WNPW)(LPCWSTR, DWORD);
static T_CNPW pCreateNamedPipeW; static T_CFW pCreateFileW; static T_H pDisconnectNamedPipe, pCloseHandle;
static T_CONN pConnectNamedPipe; static T_RF pReadFile; static T_WF pWriteFile; static T_SNPHS pSetNamedPipeHandleState;
static T_TNP pTransactNamedPipe; static T_WNPW pWaitNamedPipeW;
static const WCHAR NAME[] = L"\\\\.\\pipe\\npxact_probe";

static int resolve(void)
{
    HMODULE k = LoadLibraryA("kexnt.dll");
    if (!k) return 0;
#define R(f) (*(FARPROC *)&p##f = GetProcAddress(k, #f)) != NULL
    return R(CreateNamedPipeW) && R(CreateFileW) && R(DisconnectNamedPipe) && R(ConnectNamedPipe) && R(ReadFile) &&
           R(WriteFile) && R(SetNamedPipeHandleState) && R(TransactNamedPipe) && R(WaitNamedPipeW) &&
           ((*(FARPROC *)&pCloseHandle = GetProcAddress(GetModuleHandleA("kernel32.dll"), "CloseHandle")) != NULL);
#undef R
}

static int server(int rounds)
{
    HANDLE s = pCreateNamedPipeW(NAME, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1,
                                 512, 512, 20, NULL);
    int i; char req[64]; DWORD n, w;
    if (s == INVALID_HANDLE_VALUE) return 10;
    for (i = 0; i < rounds; i++) {
        if (!pConnectNamedPipe(s, NULL) && GetLastError() != ERROR_PIPE_CONNECTED) continue;
        if (pReadFile(s, req, sizeof(req), &n, NULL) && n >= 4) {
            char rep[16]; memcpy(rep, "pong", 4); memcpy(rep + 4, req + 4, 4);    /* echo the round number */
            pWriteFile(s, rep, 8, &w, NULL);
        }
        pDisconnectNamedPipe(s);                         /* at once, as crashpad's handler does after kPing */
    }
    return 0;
}

int main(int argc, char **argv)
{
    int rounds, i, ok = 0, bad = 0, nerr = 0; DWORD codes[16], counts[16]; FILE *o;
    STARTUPINFOA si; PROCESS_INFORMATION pi; char cmd[MAX_PATH + 32], self[MAX_PATH];
    if (!resolve()) return 2;
    if (argc >= 3 && !strcmp(argv[1], "srv")) return server(atoi(argv[2]));
    if (argc < 3) return 1;
    rounds = atoi(argv[1]);
    GetModuleFileNameA(NULL, self, sizeof(self)); wsprintfA(cmd, "\"%s\" srv %d", self, rounds);
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 3;
    for (i = 0; i < rounds; i++) {
        HANDLE c; DWORD mode = PIPE_READMODE_MESSAGE, got = 0, e = 0; char req[8], rep[64]; int k;
        int tries = 0;
        while (!pWaitNamedPipeW(NAME, 5000)) {             /* no instance yet (server starting / between rounds) */
            if (GetLastError() != ERROR_FILE_NOT_FOUND || ++tries > 200) { e = 0x10000 | GetLastError(); goto fail; }
            Sleep(10);
        }
        c = pCreateFileW(NAME, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (c == INVALID_HANDLE_VALUE) { e = 0x20000 | GetLastError(); goto fail; }
        if (!pSetNamedPipeHandleState(c, &mode, NULL, NULL)) { e = 0x30000 | GetLastError(); pCloseHandle(c); goto fail; }
        memcpy(req, "ping", 4); memcpy(req + 4, &i, 4);
        if (!pTransactNamedPipe(c, req, 8, rep, sizeof(rep), &got, NULL)) { e = GetLastError(); pCloseHandle(c); goto fail; }
        pCloseHandle(c);
        if (got == 8 && !memcmp(rep, "pong", 4) && !memcmp(rep + 4, &i, 4)) ok++; else bad++;
        continue;
    fail:
        for (k = 0; k < nerr && codes[k] != e; k++) ;
        if (k == nerr && nerr < 16) { codes[nerr] = e; counts[nerr++] = 0; }
        if (k < 16) counts[k]++;
    }
    WaitForSingleObject(pi.hProcess, 10000);
    if ((o = fopen(argv[2], "a"))) {
        fprintf(o, "npxact %d rounds: ok %d, wrong reply %d, failed %d", rounds, ok, bad, rounds - ok - bad);
        for (i = 0; i < nerr; i++) fprintf(o, "  [error %lx (stage %lu): %lu]", codes[i] & 0xFFFF, codes[i] >> 16, counts[i]);
        fprintf(o, "\n"); fclose(o);
    }
    return 0;
}
