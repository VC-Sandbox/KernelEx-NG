/* npstress.c - does kexnt's local named pipe emulation deliver every byte exactly once, in order, under Mojo-like load?
 * (Chromium plan W2: the page renderer drops its IPC channel by itself while loading - malformed data would do that.)
 * usage: NPSTRESS <pairs> <seconds> <log>      runs the server side as a child process (NPSTRESS srv ...)
 * Each pair: one byte-mode duplex pipe, both sides overlapped. Each side has a writer thread sending framed messages
 * [magic, length, sequence, checksum, payload] of random length (16 B .. 40 KB, in 1..3 WriteFile pieces) and a reader
 * thread doing overlapped ReadFile into random-size buffers (64 B .. 8 KB) that reassembles and checks every frame.
 * Log: per side frames sent/received, bytes, and the first errors (bad magic, length, sequence, checksum, I/O errors).
 * Calls kexnt.dll's exports directly (Windows 95 program). */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef HANDLE (WINAPI *T_CNPW)(LPCWSTR, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, LPSECURITY_ATTRIBUTES);
typedef HANDLE (WINAPI *T_CFW)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef BOOL (WINAPI *T_CONN)(HANDLE, LPOVERLAPPED);
typedef BOOL (WINAPI *T_RF)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL (WINAPI *T_WF)(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL (WINAPI *T_GOR)(HANDLE, LPOVERLAPPED, LPDWORD, BOOL);
typedef BOOL (WINAPI *T_WNPW)(LPCWSTR, DWORD);
static T_CNPW pCNP; static T_CFW pCF; static T_CONN pConn; static T_RF pRF; static T_WF pWF; static T_GOR pGOR; static T_WNPW pWNP;

#define MAXP 16
#define MAGIC 0x4B58504DUL
typedef struct {
    HANDLE h; int side, idx; volatile LONG stop;
    DWORD sent, got, bytes_in, bytes_out, errs; char err[4][120]; DWORD seed;
} END;
static END g_end[MAXP]; static int g_pairs; static FILE *g_log;

static DWORD rnd(DWORD *s) { *s = *s * 1103515245u + 12345u; return *s >> 8; }
static void err(END *e, const char *what, DWORD a, DWORD b)
{
    if (e->errs < 4) _snprintf(e->err[e->errs], sizeof(e->err[0]), "%s (%lu, %lu) after %lu frames", what, a, b, e->got);
    e->errs++;
}
static BOOL io_wait(END *e, BOOL ok, OVERLAPPED *ov, DWORD *n)
{
    if (ok) return pGOR(e->h, ov, n, TRUE);
    if (GetLastError() != ERROR_IO_PENDING) return FALSE;
    return pGOR(e->h, ov, n, TRUE);
}
static DWORD WINAPI writer(LPVOID p)
{
    END *e = (END *)p; static BYTE bufs[MAXP * 2][45000]; BYTE *b = bufs[e->idx * 2 + e->side];
    DWORD seq = 0, s = e->seed ^ 0x1234;
    OVERLAPPED ov; memset(&ov, 0, sizeof(ov)); ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    while (!e->stop) {
        DWORD len = 16 + rnd(&s) % (rnd(&s) % 8 ? 600 : 40000), i, sum = 0, off = 0, pieces = 1 + rnd(&s) % 3;
        DWORD *h = (DWORD *)b;
        for (i = 16; i < len + 16; i++) { b[i] = (BYTE)(seq * 7 + i); sum += b[i]; }
        h[0] = MAGIC; h[1] = len; h[2] = seq; h[3] = sum;
        while (off < len + 16) {
            DWORD chunk = (len + 16 - off) / pieces + 1, n = 0; BOOL ok;
            if (chunk > len + 16 - off) chunk = len + 16 - off;
            ResetEvent(ov.hEvent);
            ok = pWF(e->h, b + off, chunk, &n, &ov);
            if (!io_wait(e, ok, &ov, &n)) { err(e, "WriteFile error", GetLastError(), chunk); e->stop = 1; break; }
            off += n; e->bytes_out += n; if (pieces > 1) pieces--;
        }
        seq++; e->sent = seq;
        if (!(rnd(&s) % 16)) Sleep(rnd(&s) % 3);
    }
    return 0;
}
static DWORD WINAPI reader(LPVOID p)
{
    END *e = (END *)p; static BYTE st[MAXP * 2][90000]; BYTE *acc = st[e->idx * 2 + e->side]; DWORD have = 0, seq = 0, s = e->seed ^ 0x9876;
    BYTE tmp[8192];
    OVERLAPPED ov; memset(&ov, 0, sizeof(ov)); ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    while (!e->stop) {
        DWORD want = 64 + rnd(&s) % 8128, n = 0; BOOL ok;
        ResetEvent(ov.hEvent);
        ok = pRF(e->h, tmp, want, &n, &ov);
        if (!io_wait(e, ok, &ov, &n)) { DWORD le = GetLastError(); if (!e->stop) err(e, "ReadFile error", le, want); e->stop = 1; break; }
        if (!n) { err(e, "ReadFile returned 0 bytes", 0, want); continue; }
        if (have + n > sizeof(st[0])) { err(e, "reassembly overflow", have, n); e->stop = 1; break; }
        memcpy(acc + have, tmp, n); have += n; e->bytes_in += n;
        for (;;) {
            DWORD *h = (DWORD *)acc, i, sum = 0;
            if (have < 16) break;
            if (h[0] != MAGIC) { err(e, "bad magic", h[0], seq); e->stop = 1; break; }
            if (h[1] > 41000) { err(e, "bad length", h[1], seq); e->stop = 1; break; }
            if (have < h[1] + 16) break;
            if (h[2] != seq) err(e, "bad sequence (got, want)", h[2], seq);
            for (i = 16; i < h[1] + 16; i++) sum += acc[i];
            if (sum != h[3]) {
                for (i = 16; i < h[1] + 16 && acc[i] == (BYTE)(h[2] * 7 + i); i++) ;
                err(e, "bad checksum: frame length, first bad offset", h[1], i);
            }
            seq = h[2] + 1; e->got = seq;
            {   DWORD fl = h[1] + 16; memmove(acc, acc + fl, have - fl); have -= fl; }
        }
    }
    return 0;
}
static int run(int side, int secs)
{
    HANDLE th[MAXP * 2]; int i, n = 0;
    for (i = 0; i < g_pairs; i++) {
        WCHAR name[64]; END *e = &g_end[i];
        _snwprintf(name, 64, L"\\\\.\\pipe\\npstress_%d", i);
        e->side = side; e->idx = i; e->seed = GetTickCount() * (i + 3) * (side + 5);
        if (side == 0) {
            OVERLAPPED ov; DWORD x;
            e->h = pCNP(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE, 1, 65536, 65536, 0, NULL);
            if (e->h == INVALID_HANDLE_VALUE) return 10;
            memset(&ov, 0, sizeof(ov)); ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            if (!pConn(e->h, &ov) && GetLastError() == ERROR_IO_PENDING) pGOR(e->h, &ov, &x, TRUE);
        } else {
            int t = 0;
            while ((e->h = pCF(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL)) == INVALID_HANDLE_VALUE && t++ < 500) Sleep(10);
            if (e->h == INVALID_HANDLE_VALUE) return 11;
        }
    }
    for (i = 0; i < g_pairs; i++) {
        DWORD tid;
        th[n++] = CreateThread(NULL, 0, writer, &g_end[i], 0, &tid);
        th[n++] = CreateThread(NULL, 0, reader, &g_end[i], 0, &tid);
    }
    Sleep(secs * 1000);
    for (i = 0; i < g_pairs; i++) g_end[i].stop = 1;
    Sleep(1500);
    for (i = 0; i < g_pairs; i++) {
        END *e = &g_end[i]; int k;
        fprintf(g_log, "%s pair %d: sent %lu frames (%lu KB), received %lu frames (%lu KB), errors %lu\n", side ? "client" : "server",
                i, e->sent, e->bytes_out >> 10, e->got, e->bytes_in >> 10, e->errs);
        for (k = 0; k < 4 && k < (int)e->errs; k++) fprintf(g_log, "    %s\n", e->err[k]);
    }
    fflush(g_log);
    return 0;
}
int main(int argc, char **argv)
{
    HMODULE k = LoadLibraryA("kexnt.dll"); int secs, r;
    if (!k) k = GetModuleHandleA("kernel32.dll");            /* reference run on NT / Wine */
#define R(v, n) (*(FARPROC *)&v = GetProcAddress(k, n))
    R(pCNP, "CreateNamedPipeW"); R(pCF, "CreateFileW"); R(pConn, "ConnectNamedPipe"); R(pRF, "ReadFile"); R(pWF, "WriteFile");
    R(pGOR, "GetOverlappedResult"); R(pWNP, "WaitNamedPipeW");
    if (!pCNP || !pCF || !pConn || !pRF || !pWF || !pGOR) return 3;
    if (argc >= 5 && !strcmp(argv[1], "srv")) {
        g_pairs = atoi(argv[2]); secs = atoi(argv[3]);
        if (!(g_log = fopen(argv[4], "a"))) return 1;
        return run(0, secs);
    }
    if (argc < 4) return 1;
    g_pairs = atoi(argv[1]); if (g_pairs > MAXP) g_pairs = MAXP; secs = atoi(argv[2]);
    if (!(g_log = fopen(argv[3], "a"))) return 1;
    fprintf(g_log, "npstress: %d pairs, %d s\n", g_pairs, secs); fflush(g_log);
    {   STARTUPINFOA si; PROCESS_INFORMATION pi; char self[MAX_PATH], cmd[MAX_PATH + 64];
        GetModuleFileNameA(NULL, self, sizeof(self)); sprintf(cmd, "\"%s\" srv %d %d %s.SRV", self, g_pairs, secs + 2, argv[3]);
        memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
        if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 4;
        Sleep(1500);
        r = run(1, secs);
        WaitForSingleObject(pi.hProcess, (secs + 20) * 1000);
    }
    return r;
}
