/* pipeclose: what Gecko's IPC::Channel::ChannelImpl::Close() (ipc_channel_win.cc) needs from a named pipe end that is
   registered with a completion port: an overlapped ReadFile is pending, the channel does CancelIo + CloseHandle and then
   waits INFINITE on the port until the cancelled read's packet arrives. NT queues that packet (ERROR_OPERATION_ABORTED)
   even though the handle is closed. Mypal 78's content processes hung there at every shutdown (PProfiler channel).
   Cases: client end and server end, with and without CancelIo before CloseHandle, plus a pending write-free read that
   completes normally before the close (its packet must arrive once, not twice).
   The functions come from kexnt.dll (as probes/npping.c): a probe has no KernelEx profile that routes KERNEL32's
   completion-port calls to kexnt, Gecko's processes do.
   Expected (NT): every line PASS. Output: pipeclose.txt */
#include <windows.h>
#include <stdio.h>
static HANDLE (WINAPI *pCNP)(LPCSTR, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, LPSECURITY_ATTRIBUTES);
static HANDLE (WINAPI *pCF)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
static BOOL (WINAPI *pRF)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
static BOOL (WINAPI *pWF)(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
static BOOL (WINAPI *pGOR)(HANDLE, LPOVERLAPPED, LPDWORD, BOOL);
static BOOL (WINAPI *pCIO)(HANDLE);
static BOOL (WINAPI *pCH)(HANDLE);
static HANDLE (WINAPI *pCICP)(HANDLE, HANDLE, ULONG_PTR, DWORD);
static BOOL (WINAPI *pGQCS)(HANDLE, LPDWORD, PULONG_PTR, LPOVERLAPPED *, DWORD);
#define CreateNamedPipeA pCNP
#define CreateFileA pCF
#define ReadFile pRF
#define WriteFile pWF
#define GetOverlappedResult pGOR
#define CancelIo pCIO
#define CloseHandle pCH
#define CreateIoCompletionPort pCICP
#define GetQueuedCompletionStatus pGQCS
static FILE *o; static int fails;
static void ck(int ok, const char *what, DWORD a, DWORD b) { fprintf(o, "%s %s (%lu, %lu)\n", ok ? "PASS" : "FAIL", what, a, b); if (!ok) fails++; }

static void one(int n, int close_server, int cancel_first)
{
    char name[64], what[160], buf[64]; HANDLE s, c, port, mine, other; OVERLAPPED ov; DWORD got = 0, bytes = 0, e; ULONG_PTR key = 0;
    LPOVERLAPPED po = NULL; BOOL r;
    sprintf(name, "\\\\.\\pipe\\kexprobe.pipeclose.%lu.%d", GetCurrentProcessId(), n);
    s = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1, 4096, 4096, 5000, NULL);
    c = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    sprintf(what, "case %d (%s end, %s): pipe made", n, close_server ? "server" : "client", cancel_first ? "CancelIo + CloseHandle" : "CloseHandle only");
    ck(s != INVALID_HANDLE_VALUE && c != INVALID_HANDLE_VALUE, what, (DWORD)(ULONG_PTR)s, (DWORD)(ULONG_PTR)c);
    if (s == INVALID_HANDLE_VALUE || c == INVALID_HANDLE_VALUE) return;
    mine = close_server ? s : c; other = close_server ? c : s;
    port = CreateIoCompletionPort(mine, NULL, 0x1234, 1);
    ck(port != NULL, "  CreateIoCompletionPort(pipe end)", port != NULL, GetLastError());
    memset(&ov, 0, sizeof ov);
    r = ReadFile(mine, buf, sizeof buf, &got, &ov); e = r ? 0 : GetLastError();
    ck(!r && e == ERROR_IO_PENDING, "  ReadFile pending (no data yet)", r, e);
    if (cancel_first) { r = CancelIo(mine); ck(r, "  CancelIo", r, GetLastError()); }
    r = CloseHandle(mine); ck(r, "  CloseHandle(pipe end)", r, GetLastError());
    SetLastError(0);
    r = GetQueuedCompletionStatus(port, &bytes, &key, &po, 3000); e = r ? 0 : GetLastError();
    ck(!r && po == &ov && key == 0x1234 && e == ERROR_OPERATION_ABORTED,
       "  the cancelled read's packet arrives (FALSE, our OVERLAPPED, our key, ERROR_OPERATION_ABORTED) - Gecko waits INFINITE for it",
       po == &ov, e);
    ck(ov.Internal == 0xC0000120UL, "  OVERLAPPED.Internal = STATUS_CANCELLED", (DWORD)ov.Internal, 0);
    po = NULL; r = GetQueuedCompletionStatus(port, &bytes, &key, &po, 300); e = r ? 0 : GetLastError();
    ck(!r && po == NULL && e == WAIT_TIMEOUT, "  no second packet", po != NULL, e);
    CloseHandle(other); CloseHandle(port);
}

/* a read that finishes normally just before the close: one packet with the data, nothing more */
static void done_before_close(void)
{
    char name[64], buf[64]; HANDLE s, c, port; OVERLAPPED ov; DWORD got = 0, bytes = 0, e, put; ULONG_PTR key = 0; LPOVERLAPPED po = NULL; BOOL r;
    sprintf(name, "\\\\.\\pipe\\kexprobe.pipeclose.%lu.done", GetCurrentProcessId());
    s = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1, 4096, 4096, 5000, NULL);
    c = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    if (s == INVALID_HANDLE_VALUE || c == INVALID_HANDLE_VALUE) { ck(0, "case 5: pipe made", 0, GetLastError()); return; }
    port = CreateIoCompletionPort(c, NULL, 0x55, 1);
    memset(&ov, 0, sizeof ov);
    r = ReadFile(c, buf, sizeof buf, &got, &ov); e = r ? 0 : GetLastError();
    ck(!r && e == ERROR_IO_PENDING, "case 5 (read completes, then close): ReadFile pending", r, e);
    { OVERLAPPED w; memset(&w, 0, sizeof w); w.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
      if (!WriteFile(s, "hello", 5, &put, &w)) GetOverlappedResult(s, &w, &put, TRUE);
      CloseHandle(w.hEvent); }
    r = GetQueuedCompletionStatus(port, &bytes, &key, &po, 3000); e = r ? 0 : GetLastError();
    ck(r && po == &ov && bytes == 5 && key == 0x55, "  packet with the 5 bytes", bytes, e);
    CancelIo(c); CloseHandle(c);
    po = NULL; r = GetQueuedCompletionStatus(port, &bytes, &key, &po, 300); e = r ? 0 : GetLastError();
    ck(!r && po == NULL && e == WAIT_TIMEOUT, "  no packet from the close", po != NULL, e);
    CloseHandle(s); CloseHandle(port);
}

int main(void)
{
    HMODULE k = LoadLibraryA("kexnt.dll");
    o = fopen("pipeclose.txt", "w"); if (!o) return 1;
    if (!k) { fprintf(o, "FAIL kexnt.dll not loaded (%lu)\n", GetLastError()); fclose(o); return 2; }
#define R(v, n) (*(FARPROC *)&v = GetProcAddress(k, n))
    R(pCNP, "CreateNamedPipeA"); R(pCF, "CreateFileA"); R(pRF, "ReadFile"); R(pWF, "WriteFile"); R(pGOR, "GetOverlappedResult");
    R(pCIO, "CancelIo"); R(pCH, "CloseHandle"); R(pCICP, "CreateIoCompletionPort"); R(pGQCS, "GetQueuedCompletionStatus");
    if (!pCNP || !pCF || !pRF || !pWF || !pGOR || !pCIO || !pCH || !pCICP || !pGQCS) { fprintf(o, "FAIL kexnt exports missing\n"); fclose(o); return 3; }
    one(1, 0, 1); one(2, 0, 0); one(3, 1, 1); one(4, 1, 0);
    done_before_close();
    fprintf(o, "%s: %d failed\n", fails ? "FAILED" : "ALL PASS", fails);
    fclose(o); return fails;
}
