/* shmstress.c - are kexnt's shared-memory views (incl. KEXALIAS second views) coherent between processes? (W2 probe)
 * Chromium 159's IPC (ipcz) puts messages in shared memory that each process maps, often twice in one process (the
 * second view is a KEXALIAS alias on Windows 98). Stale or lost data there = "malformed message" = a child process
 * that drops its channel and ends itself.
 * usage: SHMSTRESS <rings> <seconds> <log>   (runs the peer as a child process: SHMSTRESS peer ...)
 * Each ring: a 256 KB page-file section. The parent maps it twice (A and B, B = second view of the same section) and
 * writes frames through A or B alternately; the child maps it once (or twice with mode 2) and reads, checking sequence
 * and checksum; the child answers through a second ring the same way. Head/tail counters use interlocked operations.
 * Calls kexnt.dll's exports directly (Windows 95 program); with no kexnt.dll, KERNEL32's (reference run on NT/Wine). */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef HANDLE (WINAPI *T_CFMW)(HANDLE, LPSECURITY_ATTRIBUTES, DWORD, DWORD, DWORD, LPCWSTR);
typedef HANDLE (WINAPI *T_OFMW)(DWORD, BOOL, LPCWSTR);
typedef LPVOID (WINAPI *T_MVOF)(HANDLE, DWORD, DWORD, DWORD, SIZE_T);
static T_CFMW pCFM; static T_OFMW pOFM; static T_MVOF pMV;

#define SZ (256 * 1024)
#define DATA (SZ - 64)
typedef struct { volatile LONG head, tail, stop, pad[13]; } HDR;   /* 64 bytes, then the ring */
#define MAXR 8
static FILE *g_log;
static DWORD rnd(DWORD *s) { *s = *s * 1103515245u + 12345u; return *s >> 8; }

/* producer: frames [len][seq][sum][payload] into ring r through view v[i&1] */
static DWORD produce(BYTE *v[2], DWORD *seq, DWORD *s)
{
    HDR *h = (HDR *)v[*seq & 1]; BYTE *d = v[*seq & 1] + 64;
    DWORD len = 12 + rnd(s) % 3000, head = h->head, tail = h->tail, i, sum = 0, pos;
    if (DATA - (head - tail) < len + 64) return 0;      /* full */
    for (i = 0; i < len; i++) {
        BYTE b = (BYTE)(*seq * 13 + i);
        if (i >= 12) sum += b;
        d[(head + i) % DATA] = b;
    }
    pos = head;
    for (i = 0; i < 4; i++) { d[(pos + i) % DATA] = (BYTE)(len >> (8 * i)); d[(pos + 4 + i) % DATA] = (BYTE)(*seq >> (8 * i)); d[(pos + 8 + i) % DATA] = (BYTE)(sum >> (8 * i)); }
    InterlockedExchange((LONG *)&h->head, (LONG)(head + len));   /* publish (full barrier) */
    (*seq)++;
    return len;
}
static DWORD rd32(BYTE *d, DWORD p) { DWORD v = 0; int i; for (i = 0; i < 4; i++) v |= (DWORD)d[(p + i) % DATA] << (8 * i); return v; }
/* consumer: returns frames read; *bad counts errors (first ones logged) */
static DWORD consume(BYTE *v[2], DWORD *seq, DWORD *bad, const char *who, int ring)
{
    HDR *h = (HDR *)v[*seq & 1]; BYTE *d = v[*seq & 1] + 64; DWORD n = 0;
    for (;;) {
        DWORD head = h->head, tail = h->tail, len, sq, sum, i, s2 = 0;
        if (head == tail) break;
        len = rd32(d, tail); sq = rd32(d, tail + 4); sum = rd32(d, tail + 8);
        if (len < 12 || len > 3012 || head - tail < len) { if ((*bad)++ < 5) fprintf(g_log, "  %s ring %d: bad length %lu (head %lu tail %lu seq %lu)\n", who, ring, len, head, tail, *seq); InterlockedExchange((LONG *)&h->tail, (LONG)head); break; }
        for (i = 12; i < len; i++) s2 += d[(tail + i) % DATA];
        if (sq != *seq || s2 != sum) { if ((*bad)++ < 5) fprintf(g_log, "  %s ring %d: bad frame seq %lu want %lu sum %lu want %lu len %lu\n", who, ring, sq, *seq, s2, sum, len); }
        *seq = sq + 1;
        InterlockedExchange((LONG *)&h->tail, (LONG)(tail + len));
        n++;
        h = (HDR *)v[*seq & 1]; d = v[*seq & 1] + 64;    /* next frame through the other view */
    }
    return n;
}
static int map2(HANDLE m, BYTE *v[2], int twice)
{
    v[0] = (BYTE *)pMV(m, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    v[1] = twice ? (BYTE *)pMV(m, FILE_MAP_ALL_ACCESS, 0, 0, 0) : v[0];
    return v[0] && v[1];
}
static int side(int peer, int rings, int secs, int twice)
{
    BYTE *out[MAXR][2], *in[MAXR][2]; DWORD so[MAXR] = {0}, si[MAXR] = {0}, sent = 0, got = 0, bad = 0, s = GetTickCount() | 1, t0; int r;
    for (r = 0; r < rings; r++) {
        WCHAR a[64], b[64]; HANDLE ma, mb;
        _snwprintf(a, 64, L"shmstress_%d_%d", r, peer ? 1 : 0); _snwprintf(b, 64, L"shmstress_%d_%d", r, peer ? 0 : 1);
        ma = pCFM(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, SZ, a);      /* my output ring */
        mb = pCFM(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, SZ, b);      /* my input ring */
        if (!ma || !mb || !map2(ma, out[r], twice) || !map2(mb, in[r], twice)) { fprintf(g_log, "%s: mapping failed (%lu)\n", peer ? "peer" : "main", GetLastError()); return 5; }
        fprintf(g_log, "%s ring %d: out views %p %p, in views %p %p\n", peer ? "peer" : "main", r, out[r][0], out[r][1], in[r][0], in[r][1]);
    }
    fflush(g_log);
    t0 = GetTickCount();
    while (GetTickCount() - t0 < (DWORD)secs * 1000) {
        int busy = 0;
        for (r = 0; r < rings; r++) {
            DWORD k;
            for (k = 0; k < 4; k++) if (produce(out[r], &so[r], &s)) { sent++; busy = 1; }
            if ((k = consume(in[r], &si[r], &bad, peer ? "peer" : "main", r))) { got += k; busy = 1; }
        }
        if (!busy) Sleep(0);
    }
    fprintf(g_log, "%s: frames sent %lu, received %lu, bad %lu\n", peer ? "peer" : "main", sent, got, bad);
    fflush(g_log);
    return 0;
}
int main(int argc, char **argv)
{
    HMODULE k = LoadLibraryA("kexnt.dll"); int rings, secs, twice;
    if (!k) k = GetModuleHandleA("kernel32.dll");
#define R(v, n) (*(FARPROC *)&v = GetProcAddress(k, n))
    R(pCFM, "CreateFileMappingW"); R(pOFM, "OpenFileMappingW"); R(pMV, "MapViewOfFile");
    if (!pCFM || !pMV) return 3;
    if (argc >= 6 && !strcmp(argv[1], "peer")) {
        rings = atoi(argv[2]); secs = atoi(argv[3]); twice = atoi(argv[5]);
        if (!(g_log = fopen(argv[4], "a"))) return 1;
        return side(1, rings, secs, twice);
    }
    if (argc < 4) return 1;
    rings = atoi(argv[1]); if (rings > MAXR) rings = MAXR; secs = atoi(argv[2]); twice = argc > 4 ? atoi(argv[4]) : 1;
    if (!(g_log = fopen(argv[3], "a"))) return 1;
    fprintf(g_log, "shmstress: %d rings, %d s, second views %d\n", rings, secs, twice);
    {   STARTUPINFOA si; PROCESS_INFORMATION pi; char self[MAX_PATH], cmd[MAX_PATH + 64]; int r;
        GetModuleFileNameA(NULL, self, sizeof(self)); sprintf(cmd, "\"%s\" peer %d %d %s.PEER %d", self, rings, secs, argv[3], twice);
        memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
        if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 4;
        r = side(0, rings, secs, twice);
        WaitForSingleObject(pi.hProcess, (secs + 20) * 1000);
        return r;
    }
}
