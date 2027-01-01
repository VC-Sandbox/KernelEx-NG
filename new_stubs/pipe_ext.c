/*
 * pipe_ext.c - KernelEx-NG: local named pipes for Windows 98 SE.
 *
 * Win9x can open named pipes on NT servers but cannot create them (CreateNamedPipe fails with
 * ERROR_CALL_NOT_IMPLEMENTED). Chromium needs pipe servers for Crashpad (crashpad_client_win.cc:331
 * CHECK(pipe_instance->is_valid())) and Mojo IPC. This module implements local pipes (\\.\pipe\name)
 * with the documented Win32 semantics, built only from things Win98 has.
 *
 * Handles. A pipe end is a NAMED EVENT ("KXNP<slot>S<gen>" server, "KXNP<slot>C<gen>" client), so the
 * handle is a real kernel handle: CloseHandle, DuplicateHandle and inheritance by child processes work
 * natively. A handle is recognised as a pipe end by its K32 object address (the same in every process on
 * 9x), compared with the addresses stored in the arena. ReadFile/WriteFile/... on anything that is not an
 * event take the normal path immediately.
 * Liveness. A named Win98 object exists while any handle to it is open, so "is the other end still open"
 * is OpenEvent(peer name) - this also covers processes that die without closing.
 *
 * Data. One named shared mapping ("KXNP_ARENA") holds NP_MAX instances, each with two ring buffers
 * (server->client, client->server) and a queue of message lengths, so message-mode pipes keep message
 * boundaries (PIPE_TYPE_MESSAGE / PIPE_READMODE_MESSAGE) and byte-mode readers ignore them. Only offsets
 * are stored. A global named mutex guards it. A state change wakes the process that has a queued request on
 * that pipe (ARENA.want, event "KXNPW<pid>"); threads that wait inside ReadFile/WriteFile are woken by a pulse
 * of a global event and re-check at least every 20 ms (so a missed pulse costs at most 20 ms).
 *
 * Overlapped I/O. Win98 has no overlapped I/O for this; a per-process worker thread completes queued
 * ConnectNamedPipe / ReadFile / WriteFile requests and then fills OVERLAPPED.Internal (NTSTATUS) and
 * .InternalHigh (bytes) and signals OVERLAPPED.hEvent - or the pipe handle itself when hEvent is NULL,
 * as NT signals the file handle. Requests that complete at once return TRUE and also signal (NT does).
 * GetOverlappedResult / CancelIo / CancelIoEx understand these requests.
 *
 * Passing through: CreateFileA/W, ReadFile, WriteFile and GetOverlappedResult replace KernelEx's
 * versions, so for everything that is not a pipe they reproduce what KernelEx 4.5 does (kexbases
 * file.c: NT access rights -> generic rights, no FILE_SHARE_DELETE, no template file, retry without
 * FILE_FLAG_OVERLAPPED; synchronous fallback for overlapped file reads/writes) on top of Win98's own calls.
 *
 * Limits (first version): NP_MAX instances system wide, NP_BUF bytes per direction (larger writes are
 * split, message-mode messages larger than NP_BUF arrive as ERROR_MORE_DATA pieces), no PIPE_NOWAIT,
 * no remote pipes (\\server\pipe\x still goes to Win98's redirector), no impersonation.
 */
#include "kexnt_common.h"
#include <string.h>

BYTE *kex_k32_object(HANDLE h, int type);
DWORD kex_k32_object_why(HANDLE h, int type);   /* chrome_ext.c, diagnostics */
#define K32_EVENT 2

#define NP_MAX   96                 /* build 62: was 48 (Chrome's audio sync sockets add pipes per stream) */
#define NP_BUF   32768
#define NP_MQ    256
#define NP_NAME  120
#define NP_LATE  2048               /* build 168: reply kept for a client read pending at DisconnectNamedPipe */

#define ST_FREE       0
#define ST_LISTENING  1     /* server waiting for a client */
#define ST_CONNECTED  2
#define ST_CLOSING    3     /* client gone; server must DisconnectNamedPipe */

typedef struct {
    DWORD head, tail, used;                 /* byte ring */
    DWORD mt[NP_MQ];                        /* build 127: tick each queued piece was written */
    DWORD mq[NP_MQ];                        /* message lengths; bit 31 = continued in the next entry */
    DWORD mq_head, mq_tail, mq_count;
    BYTE  data[NP_BUF];
} RING;

typedef struct {
    LONG  state;
    DWORD gen;                              /* server end generation (new CreateNamedPipe) */
    DWORD cgen;                             /* client connection serial (new client after Disconnect) */
    char  name[NP_NAME];                    /* lower case, without the \\.\pipe\ prefix */
    DWORD open_mode, pipe_mode, max_inst, out_size, in_size;
    DWORD srv_obj, cli_obj;                 /* K32 object addresses of the end events */
    DWORD srv_pid, cli_pid;
    DWORD readmode[2];                      /* [0] server, [1] client: PIPE_READMODE_MESSAGE or 0 */
    RING  ring[2];                          /* [0] to server (client writes), [1] to client (server writes) */
    LONG  cli_rd_pend;                      /* build 168: client reads pending on this connection (sync / Transact) */
    DWORD late_cgen, late_len;              /* build 168: reply saved at DisconnectNamedPipe for client connection late_cgen */
    BYTE  late[NP_LATE];
} NPI;

typedef struct { DWORD magic, version; NPI inst[NP_MAX]; DWORD want[NP_MAX][2]; LONG naps; } ARENA;   /* want: process with a queued request on that end (to be woken); naps: threads in nap() */
#define NP_MAGIC 0x504E584B                 /* 'KXNP' */

static ARENA *g_ar;
static HANDLE g_mtx, g_chg;                 /* per-process handles to the global mutex / change event */
static volatile LONG g_init_lock;

/* ------------------------------------------------------------------ NTSTATUS used in OVERLAPPED.Internal */
#define S_OK_K            0x00000000UL
#define S_PENDING_K       0x00000103UL
#define S_BUF_OVERFLOW_K  0x80000005UL
#define S_CANCELLED_K     0xC0000120UL
#define S_PIPE_BROKEN_K   0xC000014BUL
#define S_PIPE_DISC_K     0xC00000B0UL
#define S_PIPE_CLOSING_K  0xC00000B1UL
#define S_PIPE_LISTEN_K   0xC00000B3UL

static DWORD status_to_err(DWORD s)
{
    switch (s) {
    case S_OK_K: return 0;
    case S_BUF_OVERFLOW_K: return ERROR_MORE_DATA;
    case S_CANCELLED_K: return ERROR_OPERATION_ABORTED;
    case S_PIPE_BROKEN_K: return ERROR_BROKEN_PIPE;
    case S_PIPE_DISC_K: return ERROR_PIPE_NOT_CONNECTED;
    case S_PIPE_CLOSING_K: return ERROR_NO_DATA;
    case S_PIPE_LISTEN_K: return ERROR_PIPE_LISTENING;
    case S_PENDING_K: return ERROR_IO_INCOMPLETE;
    }
    return ERROR_GEN_FAILURE;
}

/* build 170 (W2): the last pipe results this process was given (no exceptions, so timing stays as in real use), written
 * to KEXCRASH when the process ends: what 1 queued request completed (a = type<<8|side, b = NTSTATUS, c = bytes),
 * 2 read done at once, 3 write done at once (b = NTSTATUS, c = bytes), 4 GetOverlappedResult FALSE (b = error),
 * 5 ReadFile/WriteFile on a non-pipe event handle, 6 read failed at once, 7 write failed at once (b = error). */
#define CR_N 64
static struct { DWORD tick, what, slot, a, b, c; BYTE d[48]; } g_cr[CR_N];
static volatile LONG g_cr_n;
static LONG g_cr_mask = -1;            /* KexNG\\PipeRing: bit (1 << what) = record it; default none (diagnostic) */
static void cr_note2(DWORD what, int slot, DWORD a, DWORD b, DWORD c, const BYTE *data);
static void cr_note(DWORD what, int slot, DWORD a, DWORD b, DWORD c) { cr_note2(what, slot, a, b, c, NULL); }
static void cr_note2(DWORD what, int slot, DWORD a, DWORD b, DWORD c, const BYTE *data)
{
    LONG i;
    if (g_cr_mask < 0) {
        HKEY hk; DWORD v = 0, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "PipeRing", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 0;
            RegCloseKey(hk);
        }
        g_cr_mask = (LONG)(v & 0x7FFFFFFF);
    }
    if (!(g_cr_mask & (1L << what))) return;
    i = (InterlockedIncrement(&g_cr_n) - 1) % CR_N;
    g_cr[i].tick = GetTickCount(); g_cr[i].what = what; g_cr[i].slot = (DWORD)slot; g_cr[i].a = a; g_cr[i].b = b; g_cr[i].c = c;
    if (data && c && !IsBadReadPtr(data, c < 48 ? c : 48)) memcpy(g_cr[i].d, data, c < 48 ? c : 48); else memset(g_cr[i].d, 0, 48);
}
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
void kex_pipe_ring_dump(void)
{
    LONG n = g_cr_n, i;
    if (!n) return;
    kex_crashnote("pipe result ring (last 64, oldest first): tick, what<<16|slot, a, b|c in the next note", (DWORD)n, 0, 0, 0);
    for (i = n > CR_N ? n - CR_N : 0; i < n; i++) {
        int k = i % CR_N;
        kex_crashnote("  pipe ring (tick, what<<16|slot, a, b) ", g_cr[k].tick, (g_cr[k].what << 16) | (g_cr[k].slot & 0xFFFF), g_cr[k].a, g_cr[k].b);
        if (g_cr[k].c) {
            const DWORD *w = (const DWORD *)g_cr[k].d;
            kex_crashnote("    bytes, data words 0-2", g_cr[k].c, w[0], w[1], w[2]);
            kex_crashnote("    data words 3-6", w[3], w[4], w[5], w[6]);
            kex_crashnote("    data words 7-10", w[7], w[8], w[9], w[10]);
        }
    }
}

/* ------------------------------------------------------------------ arena */
static BOOL arena(void)
{
    HANDLE m;
    if (g_ar) return TRUE;
    kex_spin_acquire((volatile LONG *)&g_init_lock);
    if (!g_ar) {
        g_mtx = CreateMutexA(NULL, FALSE, "KXNP_LOCK");
        g_chg = CreateEventA(NULL, TRUE, FALSE, "KXNP_CHANGE");
        m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(ARENA), "KXNP_ARENA");
        if (g_mtx && g_chg && m) {
            ARENA *a = (ARENA *)MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0);
            if (a) {
                kex_xlock(g_mtx, INFINITE);
                if (a->magic != NP_MAGIC || a->version != 6) {   /* a fresh mapping is zero: only an old layout is wiped */
                    if (a->magic || a->version) memset(a, 0, sizeof(*a));
                    a->magic = NP_MAGIC; a->version = 6;   /* build 127: RING.mt; build 168: late reply */
                }
                kex_xunlock(g_mtx);
                g_ar = a;                    /* mapping handle kept open for the life of the process */
            }
        }
    }
    InterlockedExchange((LONG *)&g_init_lock, 0);
    return g_ar != NULL;
}
/* build 127: IPC timing for the per-second timeline (prof_ext.c KEXTL_*.LOG) - this process's pipe traffic, the
 * longest time data sat in a pipe before this process read it, and the longest wait for the global pipe lock */
static volatile LONG g_tl_in, g_tl_out, g_tl_maxwait, g_tl_lockmax, g_tl_slow, g_tl_logged;
void kex_pipe_tl_stats(DWORD *in, DWORD *out, DWORD *maxwait, DWORD *lockmax, DWORD *slow)
{
    *in = (DWORD)InterlockedExchange(&g_tl_in, 0); *out = (DWORD)InterlockedExchange(&g_tl_out, 0);
    *maxwait = (DWORD)InterlockedExchange(&g_tl_maxwait, 0); *lockmax = (DWORD)InterlockedExchange(&g_tl_lockmax, 0);
    *slow = (DWORD)InterlockedExchange(&g_tl_slow, 0);
}
static void tl_max(volatile LONG *m, LONG v) { LONG o; while ((o = *m) < v && InterlockedCompareExchange(m, v, o) != o) {} }
static void lock(void)
{
    DWORD t0 = GetTickCount(), dt;
    kex_xlock(g_mtx, INFINITE);
    dt = GetTickCount() - t0;
    if (dt) tl_max(&g_tl_lockmax, (LONG)dt);
}
static void unlock(void) { kex_xunlock(g_mtx); }
/* Who has to know? Until now every change woke every process that ever used a pipe (one global event), and each of them
 * looked every 20 ms as well: a browser with seven processes switched threads thousands of times a second for that, and
 * Windows 98 reads the slow timer chip at every switch. Now the process with a queued request on one of the two ends is
 * woken by its own event "KXNPW<pid>"; threads that wait in ReadFile/WriteFile itself (nap) still use the global one. */
static HANDLE g_work;                       /* this process's own event */
static struct { DWORD pid; HANDLE h; } g_pev[64];
static volatile LONG g_pev_lock;
static void work_name(char *o, DWORD pid)
{
    static const char hx[] = "0123456789ABCDEF"; int k;
    lstrcpyA(o, "KXNPW"); for (k = 0; k < 8; k++) o[5 + k] = hx[(pid >> (28 - 4 * k)) & 15];
    o[13] = 0;
}
static void wake(DWORD pid)
{
    int i, f = -1; char n[16]; HANDLE h = NULL;
    if (!pid) return;
    if (pid == GetCurrentProcessId()) { if (g_work) SetEvent(g_work); return; }
    kex_spin_acquire(&g_pev_lock);
    for (i = 0; i < 64; i++) { if (g_pev[i].pid == pid) { h = g_pev[i].h; break; } if (!g_pev[i].pid && f < 0) f = i; }
    if (!h) {
        work_name(n, pid); h = OpenEventA(EVENT_MODIFY_STATE, FALSE, n);
        if (h) { if (f < 0) { f = (int)(pid >> 4) & 63; CloseHandle(g_pev[f].h); } g_pev[f].pid = pid; g_pev[f].h = h; }
    }
    if (h) SetEvent(h);
    InterlockedExchange(&g_pev_lock, 0);
}
static void changed(int slot)
{
    if (g_ar->naps > 0) PulseEvent(g_chg);
    if (slot >= 0) { wake(g_ar->want[slot][0]); if (g_ar->want[slot][1] != g_ar->want[slot][0]) wake(g_ar->want[slot][1]); }
}
/* Data moved, nothing else changed: only the process at end "to" can have something to do. What is written concerns the reader alone; room made by
 * reading concerns the writer, and only when there was none (tell). Before, both ends were woken by every write and by every read: three of four
 * times for nothing, as Chromium's processes always have a read waiting at each end. */
static void moved(int slot, int to, BOOL tell)
{
    if (g_ar->naps > 0) PulseEvent(g_chg);
    if (tell) wake(g_ar->want[slot][to]);
}
static void nap(void) { InterlockedIncrement(&g_ar->naps); WaitForSingleObject(g_chg, 20); InterlockedDecrement(&g_ar->naps); }

static void end_name(char *out, int slot, DWORD gen, int client)
{
    static const char hx[] = "0123456789ABCDEF";
    int i = 0, k;
    out[i++] = 'K'; out[i++] = 'X'; out[i++] = 'N'; out[i++] = 'P';
    out[i++] = hx[(slot >> 4) & 15]; out[i++] = hx[slot & 15];
    out[i++] = client ? 'C' : 'S';
    for (k = 28; k >= 0; k -= 4) out[i++] = hx[(gen >> k) & 15];
    out[i] = 0;
}
/* build 77: Chrome's renderers kept ending by themselves (exit code 0 from the renderer's own shutdown path = its
 * IPC pipe to the browser broke) while the system had 1 MB of memory free. OpenEvent failing for lack of memory
 * or handles is not "the other end is gone": only "no such name" (2) and its relatives count as gone. Any other
 * failure keeps the end alive and is noted in KEXCRASH (it was a broken Chrome IPC channel before). */
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
static BOOL end_alive(int slot, DWORD gen, int client)
{
    char n[24]; HANDLE h; DWORD e;
    end_name(n, slot, gen, client);
    SetLastError(0);
    if (!(h = OpenEventA(EVENT_ALL_ACCESS, FALSE, n))) {
        e = GetLastError();
        if (e == 0 || e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND || e == ERROR_INVALID_HANDLE ||
            e == ERROR_INVALID_NAME || e == ERROR_INVALID_PARAMETER) return FALSE;
        {   static LONG k; if (InterlockedIncrement(&k) <= 20)
                kex_crashnote("pipe: could not look at the other end (error) - taken as still open (error, slot, generation, client end)",
                              e, (DWORD)slot, gen, (DWORD)client); }
        return TRUE;
    }
    CloseHandle(h);
    return TRUE;
}

/* build 77: a connected pipe whose other end went away - one KEXCRASH line each (Chrome IPC: which process) */
static void note_broken(const NPI *p, int side)
{
    static LONG k; char t[256];
    if (InterlockedIncrement(&k) > 30) return;
    lstrcpyA(t, "pipe: other end gone (read side 0 server 1 client, other process, this process, its event: type|references<<16) "); lstrcpynA(t + lstrlenA(t), p->name, 60);
    {   DWORD obj = side ? p->srv_obj : p->cli_obj; const BYTE *o = (const BYTE *)(ULONG_PTR)obj;
        DWORD st = (obj >= 0x80000000UL && !IsBadReadPtr(o, 4)) ? (*(const DWORD *)o) : 0xFFFFFFFFUL;   /* type | refs<<16 */
        kex_crashnote(t, (DWORD)side, side ? p->srv_pid : p->cli_pid, GetCurrentProcessId(), st); }
}

/* name generation of an end: server = gen, client = cgen (each connection gets its own client event name,
 * so a stale client handle from before DisconnectNamedPipe can never alias the next client) */
static DWORD end_gen(const NPI *p, int client) { return client ? p->cgen : p->gen; }
/* build 81: Chrome's tab processes ended 1-2 s after start with their channel to the browser "broken" (KEXCRASH
 * "pipe: other end gone ... read side 1 ... other process <browser>") while the browser was alive and still wanted
 * them (the same RenderProcessHost relaunched on reload = the blank first pages). The name lookup said the
 * browser's end was gone. Second opinion before believing it: the end's own K32 event object (address kept in the
 * arena; K32OBJHEAD {WORD Type; WORD cReferences}) still an event with references, and the process that made
 * that end still running -> the end is alive. Each such disagreement is noted (with the numbers) in KEXCRASH. */
static BOOL pid_alive(DWORD pid)
{
    HANDLE h; DWORD code = 0;
    if (!pid) return FALSE;
    if (pid == GetCurrentProcessId()) return TRUE;
    if (!(h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid))) return FALSE;
    if (!GetExitCodeProcess(h, &code)) code = 0;
    CloseHandle(h);
    return code == STILL_ACTIVE;
}
static BOOL alive(const NPI *p, int slot, int client)
{
    DWORD obj, pid; const BYTE *o;
    if (end_alive(slot, end_gen(p, client), client)) return TRUE;
    /* build 121: no second opinion any more. A Windows 98 object keeps its name for as long as it exists, so "no
     * such name" means the end's event is destroyed. Build 120 data: the "event object still live" that builds
     * 81-120 believed was ANOTHER event that Windows had put at the freed address (renderer ff8c520b: object
     * d49ef7a0 "kept open", and the next CloseHandle of an unrelated event at that address was taken for the
     * pipe's server end; one renderer handle value was taken for a pipe end 34 times). Such a stale slot also
     * made new events - and new pipe ends - look like the dead pipe. Noted, then the end counts as gone. */
    obj = client ? p->cli_obj : p->srv_obj; pid = client ? p->cli_pid : p->srv_pid;
    o = (const BYTE *)(ULONG_PTR)obj;
    if (pid != GetCurrentProcessId() &&
        obj >= 0x80000000UL && !IsBadReadPtr(o, 4) && o[0] == K32_EVENT && *(const WORD *)(o + 2) != 0) {
        static LONG k; char t[256];
        if (InterlockedIncrement(&k) <= 20) {
            lstrcpyA(t, "pipe: end's name is gone, its old object address now holds another event - end taken as gone (object, references, its process alive, client end) ");
            lstrcpynA(t + lstrlenA(t), p->name, 40);
            kex_crashnote(t, obj, *(const WORD *)(o + 2), (DWORD)pid_alive(pid), (DWORD)client);
        }
    }
    return FALSE;
}

/* \\.\pipe\Name or \\?\pipe\Name -> "name" (lower case). Returns FALSE if not a local pipe path. Both prefixes lead to the same
 * place on NT; libuv (Node, Electron) uses the second. All functions that take a pipe name come through here. */
static BOOL pipe_name_a(const char *path, char *out)
{
    static const char pre[] = "\\\\.\\pipe\\";
    int i;
    if (!path) return FALSE;
    for (i = 0; pre[i]; i++) {
        char c = path[i]; if (c >= 'A' && c <= 'Z') c += 32;
        if (c != pre[i] && !(i == 2 && c == '?')) return FALSE;
    }
    path += i;
    for (i = 0; path[i] && i < NP_NAME - 1; i++) { char c = path[i]; out[i] = (c >= 'A' && c <= 'Z') ? c + 32 : c; }
    out[i] = 0;
    return i > 0 && !path[i];
}
static BOOL pipe_name_w(const WCHAR *path, char *out)
{
    char a[NP_NAME + 16]; int i;
    if (!path) return FALSE;
    for (i = 0; path[i] && i < (int)sizeof(a) - 1; i++) {
        if (path[i] > 0x7E) return FALSE;            /* pipe names Chromium uses are ASCII */
        a[i] = (char)path[i];
    }
    if (path[i]) return FALSE;
    a[i] = 0;
    return pipe_name_a(a, out);
}

/* Which pipe end is handle h? (caller holds the lock or accepts a racy answer) */
static int find_end(HANDLE h, int *side)
{
    DWORD o; int i;
    BYTE *obj = kex_k32_object(h, K32_EVENT);
    if (!obj || !arena()) return -1;
    o = (DWORD)obj;
    for (i = 0; i < NP_MAX; i++) {
        NPI *p = &g_ar->inst[i];
        if (p->state == ST_FREE) continue;
        if (p->srv_obj == o) { *side = 0; return i; }
        if (p->cli_obj == o && p->state == ST_CONNECTED) { *side = 1; return i; }
    }
    return -1;
}
static BOOL is_event_handle(HANDLE h) { return kex_k32_object(h, K32_EVENT) != NULL; }

/* build 121: a new pipe end's event can sit at the address of an end that is already destroyed (Windows 98 reuses
 * freed object memory at once). Any other slot still holding that address refers to the dead end: drop it there,
 * so find_end() can only ever answer the new end's slot. Lock held. */
static void drop_aliases(DWORD obj, int keep)
{
    int i;
    for (i = 0; i < NP_MAX; i++) {
        NPI *q = &g_ar->inst[i];
        if (i == keep || q->state == ST_FREE) continue;
        if (q->srv_obj == obj || q->cli_obj == obj) {
            static LONG k;
            if (InterlockedIncrement(&k) <= 20) {
                char t[200]; lstrcpyA(t, "pipe: new end's event is at a dead end's old address - dead end dropped (slot, server end, state, new slot) ");
                lstrcpynA(t + lstrlenA(t), q->name, 40);
                kex_crashnote(t, (DWORD)i, q->srv_obj == obj, (DWORD)q->state, (DWORD)keep);
            }
            if (q->srv_obj == obj) q->srv_obj = 0;
            if (q->cli_obj == obj) q->cli_obj = 0;
        }
    }
}

/* ------------------------------------------------------------------ rings */
static DWORD ring_free(RING *r) { return (r->mq_count >= NP_MQ - 1) ? 0 : NP_BUF - r->used; }

static void ring_put(RING *r, const BYTE *src, DWORD n, BOOL continued)
{
    InterlockedExchangeAdd(&g_tl_out, (LONG)n);
    r->mt[r->mq_head] = GetTickCount();
    DWORD first = NP_BUF - r->head; if (first > n) first = n;
    memcpy(r->data + r->head, src, first);
    memcpy(r->data, src + first, n - first);
    r->head = (r->head + n) % NP_BUF; r->used += n;
    r->mq[r->mq_head] = n | (continued ? 0x80000000UL : 0);
    r->mq_head = (r->mq_head + 1) % NP_MQ; r->mq_count++;
}

/* copy up to n bytes from the ring at the read position (+skip) without consuming */
static void ring_peek(RING *r, BYTE *dst, DWORD n, DWORD skip)
{
    DWORD pos = (r->tail + skip) % NP_BUF, first = NP_BUF - pos;
    if (first > n) first = n;
    memcpy(dst, r->data + pos, first);
    memcpy(dst + first, r->data, n - first);
}
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
static void ring_consume(RING *r, DWORD n)
{
    if (n) {                                 /* build 127: how long the oldest of this data waited */
        DWORD now = GetTickCount(), wt = r->mq_count ? now - r->mt[r->mq_tail] : 0;
        InterlockedExchangeAdd(&g_tl_in, (LONG)n);
        if (wt < 600000) {
            tl_max(&g_tl_maxwait, (LONG)wt);
            if (wt > 300) InterlockedIncrement(&g_tl_slow);
            if (wt > 1000 && InterlockedIncrement(&g_tl_logged) <= 40)
                kex_crashnote("IPC: pipe data waited over 1 s before this process read it (ms, bytes read, bytes still queued, ring)", wt, n, r->used - n, (DWORD)(ULONG_PTR)r);
        }
    }
    r->tail = (r->tail + n) % NP_BUF; r->used -= n;
    while (n && r->mq_count) {
        DWORD len = r->mq[r->mq_tail] & 0x7FFFFFFFUL, take = n < len ? n : len;
        if (take == len) { r->mq_tail = (r->mq_tail + 1) % NP_MQ; r->mq_count--; }
        else r->mq[r->mq_tail] -= take;
        n -= take;
    }
}

/* Read from ring. Message mode: at most one message (following continuation entries); *more set if
 * part of the message remains. Byte mode: whatever is there, up to n. Returns bytes copied. */
static DWORD ring_get(RING *r, BYTE *dst, DWORD n, BOOL msg, BOOL *more, BOOL consume)
{
    DWORD got = 0;
    *more = FALSE;
    if (!r->used) return 0;
    if (!msg) {
        got = r->used < n ? r->used : n;
        if (dst && got) ring_peek(r, dst, got, 0);
        if (consume) ring_consume(r, got);
        return got;
    }
    {
        DWORD idx = r->mq_tail, cnt = r->mq_count, total = 0;
        while (cnt) {                                     /* length of the logical message */
            DWORD e = r->mq[idx];
            total += e & 0x7FFFFFFFUL;
            if (!(e & 0x80000000UL)) break;
            idx = (idx + 1) % NP_MQ; cnt--;
        }
        got = total < n ? total : n;
        if (dst && got) ring_peek(r, dst, got, 0);
        *more = got < total;
        if (consume) ring_consume(r, got);
        return got;
    }
}

/* ------------------------------------------------------------------ state helpers (lock held) */
static void inst_reset_data(NPI *p) { memset(p->ring, 0, sizeof(p->ring)); }

/* build 168 (W1): Crashpad's browser pings its handler with TransactNamedPipe; the handler writes the reply and calls
 * DisconnectNamedPipe at once (exception_handler_server.cc:418-425, 520-531). On NT the client's read is already
 * pending inside the transceive, so the server's WriteFile completes it and the later disconnect cannot lose the reply.
 * Here the reply sat in the ring until the client polled, DisconnectNamedPipe wiped it, and the client got
 * ERROR_PIPE_LISTENING (0x218) - probe npxact.c: 1000 of 1000 pings failed on build 167, and Chrome logged "crash server
 * failed to launch" (no crash dumps ever). Now a client read that is pending (synchronous ReadFile, or TransactNamedPipe
 * from before its write) is counted on the instance; DisconnectNamedPipe keeps the first reply message for that client
 * connection, which the pending read then receives. A disconnected client end gets ERROR_PIPE_NOT_CONNECTED as on NT
 * (ERROR_PIPE_LISTENING is a server-end state). KexNG\PipeLateReply=0 restores the old behaviour (A/B). */
static BOOL late_on(void)
{
    static LONG on = -1;
    if (on < 0) {
        HKEY hk; DWORD v = 1, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "PipeLateReply", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 1;
            RegCloseKey(hk);
        }
        on = v != 0;
    }
    return on != 0;
}
/* the saved reply of client connection cg, if any: copied to buf (consumed). Lock held. */
static BOOL late_take(NPI *p, DWORD cg, BYTE *buf, DWORD n, DWORD *got, BOOL *more)
{
    DWORD k;
    if (!p->late_len || p->late_cgen != cg) return FALSE;
    k = p->late_len < n ? p->late_len : n;
    if (buf && k) memcpy(buf, p->late, k);
    *more = k < p->late_len;
    if (*more) { memmove(p->late, p->late + k, p->late_len - k); p->late_len -= k; } else p->late_len = 0;
    *got = k;
    return TRUE;
}

/* Garbage-collect instances whose server end is gone. */
static void reap(void)
{
    int i;
    for (i = 0; i < NP_MAX; i++) {
        NPI *p = &g_ar->inst[i];
        if (p->state != ST_FREE && !alive(p, i, 0)) {
            p->state = ST_FREE; p->srv_obj = p->cli_obj = 0;
        }
    }
}

/* ------------------------------------------------------------------ async requests (per process) */
#define OP_CONNECT 1
#define OP_READ    2
#define OP_WRITE   3

typedef struct op {
    struct op *next;
    int type, slot, side; DWORD gen, cgen;
    HANDLE h; LPOVERLAPPED ov;
    BYTE *buf; DWORD len, done;
    BOOL shared;                            /* another process waits on this end too, so this one has to look by itself */
} OP;

static HANDLE g_thread;
static OP *g_ops;
static CRITICAL_SECTION g_ops_cs;
/* taken inside a machine-wide lock: its holder must not be ended either (kex_mc_enter), or that lock is never given back */
#define CS_IN(c) kex_cs_in(&c)
#define CS_OUT(c) kex_cs_out(&c)
static BOOL g_ops_cs_ok;

void kex_iocp_done(HANDLE h, LPOVERLAPPED ov, DWORD bytes, DWORD err, BOOL immediate);   /* iocp_ext.c */
static DWORD status_to_err(DWORD s);
void kex_iocp_done2(HANDLE h, LPOVERLAPPED ov, HANDLE ev, DWORD bytes, DWORD err, BOOL immediate);
static void complete(OP *o, DWORD status)
{
    LPOVERLAPPED ov = o->ov; HANDLE ev;
    if (IsBadWritePtr(ov, sizeof(*ov))) { static LONG k; if (InterlockedIncrement(&k) <= 5) kex_crashnote("pipe: the OVERLAPPED of a queued request is gone (address, type, status)", (DWORD)ov, (DWORD)o->type, status, 0); return; }
    ev = ov->hEvent;                                   /* read everything first: once Internal/the event say done, */
    cr_note2(1, o->slot, ((DWORD)o->type << 8) | (DWORD)o->side, status, o->done, o->type == OP_READ ? o->buf : NULL);
    if ((status != S_OK_K && status != S_BUF_OVERFLOW_K) || (o->type == OP_READ && !o->done)) {   /* build 168 (W2) */
        static LONG k; char t[200];
        if (InterlockedIncrement(&k) <= 40 && g_ar) {
            lstrcpyA(t, "pipe: queued request ended with an error or 0 bytes (type 1 connect 2 read 3 write, status, bytes, side) ");
            lstrcpynA(t + lstrlenA(t), g_ar->inst[o->slot].name, 60);
            kex_crashnote(t, (DWORD)o->type, status, o->done, (DWORD)o->side);
        }
    }
    ov->InternalHigh = o->done;                         /* the program may free the OVERLAPPED (build 37) */
    ov->Internal = status;                    /* after InternalHigh: readers poll Internal */
    kex_iocp_done2(o->h, ov, ev, o->done, status_to_err(status), FALSE);   /* completion port packet */
    SetEvent(ev ? ev : o->h);
}

/* Try to make progress on one request; returns TRUE when finished (completion done). Lock held. */
static BOOL op_step(OP *o)
{
    NPI *p = &g_ar->inst[o->slot];
    int me = o->side, peer = !me;
    if (p->gen != o->gen || p->state == ST_FREE || (me == 1 && p->cgen != o->cgen) || !alive(p, o->slot, me)) {
        complete(o, S_CANCELLED_K); return TRUE;              /* our own handle was closed */
    }
    switch (o->type) {
    case OP_CONNECT:
        if (p->state == ST_CONNECTED) { complete(o, S_OK_K); return TRUE; }
        if (p->state == ST_CLOSING) { complete(o, S_PIPE_CLOSING_K); return TRUE; }
        return FALSE;
    case OP_READ: {
        RING *r = &p->ring[me]; BOOL more;
        if (r->used) {
            o->done = ring_get(r, o->buf, o->len, p->readmode[me] != 0, &more, TRUE);
            complete(o, more ? S_BUF_OVERFLOW_K : S_OK_K); return TRUE;
        }
        if (p->state != ST_CONNECTED || !alive(p, o->slot, peer)) {
            if (p->state == ST_CONNECTED) note_broken(p, me);
            complete(o, p->state == ST_LISTENING ? S_PIPE_LISTEN_K : S_PIPE_BROKEN_K); return TRUE;
        }
        return FALSE;
    }
    case OP_WRITE: {
        RING *r = &p->ring[peer];
        if (p->state != ST_CONNECTED || !alive(p, o->slot, peer)) {
            complete(o, p->state == ST_LISTENING ? S_PIPE_LISTEN_K : S_PIPE_CLOSING_K); return TRUE;
        }
        while (o->done < o->len) {
            DWORD f = ring_free(r), n = o->len - o->done;
            if (!f) break;
            if (n > f) n = f;
            ring_put(r, o->buf + o->done, n, o->done + n < o->len);
            o->done += n;
        }
        if (o->done == o->len) { complete(o, S_OK_K); return TRUE; }
        return FALSE;
    }
    }
    complete(o, S_CANCELLED_K);
    return TRUE;
}

/* never under the lock: a program's damaged heap faults here */
static void ops_free(OP *o) { while (o) { OP *n = o->next; HeapFree(GetProcessHeap(), 0, o); o = n; } }

/* no request of ours is left on that end: nobody has to wake us for it. Both locks held */
static void unwant(int slot, int side)
{
    OP *q; for (q = g_ops; q; q = q->next) if (q->slot == slot && q->side == side) return;
    if (g_ar->want[slot][side] == GetCurrentProcessId()) g_ar->want[slot][side] = 0;
}

BOOL kex_proc_ending(void);                       /* ntproc_ext.c */
/* How long the worker sleeps at most right now: it is woken when a pipe it waits for changes (changed()), the time limit is only for a peer that
 * ended without a word. While requests come and go it stays at 250 ms, so that a new request (which its caller has just found to have nothing to
 * do) need not wake it: that was two changes of threads for every message, and Windows 98 reads the slow clock chip at each of them. */
static volatile DWORD g_worker_ms;
static DWORD WINAPI worker(LPVOID unused)
{
    static BYTE hit[NP_MAX]; int i; DWORD busy_at = GetTickCount() - 60000;
    for (;;) {
        OP **pp, *o, *dead = NULL; BOOL any = FALSE, poll = FALSE, progressed = FALSE;
        if (g_ops) {                              /* lock order everywhere: arena mutex, then g_ops_cs */
            lock();
            CS_IN(g_ops_cs);
            for (pp = &g_ops; (o = *pp) != NULL; ) {
                DWORD d0 = o->done; int sl = o->slot, sd = o->side;
                /* whom progress concerns (bit 0: server end, bit 1: client end), see moved() */
                BYTE tell = o->type == OP_READ ? (ring_free(&g_ar->inst[sl].ring[sd]) ? 0 : (BYTE)(1 << !sd)) : o->type == OP_WRITE ? (BYTE)(1 << !sd) : 3;
                if (op_step(o)) { if (o->done == d0) tell = 3;     /* ended without data: closed, broken, cancelled */
                    *pp = o->next; o->next = dead; dead = o; hit[sl] |= 4 | tell; progressed = TRUE; unwant(sl, o->side); }
                else {
                    if (o->done != d0) { hit[sl] |= 4 | tell; progressed = TRUE; }     /* part of a write went: the reader has something to do */
                    if (o->shared) poll = TRUE;
                    pp = &o->next;
                }
            }
            any = g_ops != NULL;
            CS_OUT(g_ops_cs);
            unlock();
        }
        ops_free(dead);
        if (progressed) for (i = 0; i < NP_MAX; i++) if (hit[i]) {
            BYTE t = hit[i]; hit[i] = 0;
            if ((t & 3) == 3) changed(i); else moved(i, t & 2 ? 1 : 0, (t & 3) != 0);
        }
        /* the time limit is only for a peer that ended without a word */
        if (any || progressed) busy_at = GetTickCount();
        g_worker_ms = poll ? 20 : any || GetTickCount() - busy_at < 3000 ? 250 : 3000;
        if (WaitForSingleObject(g_work, g_worker_ms) == WAIT_TIMEOUT && kex_proc_ending()) TerminateThread(GetCurrentThread(), 0);   /* missed by TerminateProcess */
    }
    return 0;
}

static void ops_init(void)
{
    if (g_ops_cs_ok) return;
    kex_spin_acquire((volatile LONG *)&g_init_lock);
    if (!g_ops_cs_ok) {
        DWORD tid;
        InitializeCriticalSection(&g_ops_cs);
        {   char n[16]; work_name(n, GetCurrentProcessId()); g_work = CreateEventA(NULL, FALSE, FALSE, n); if (!g_work) g_work = CreateEventA(NULL, FALSE, FALSE, NULL); }
        g_thread = kex_service_thread(0x10000, worker, NULL, 0, &tid);
        g_ops_cs_ok = TRUE;
    }
    InterlockedExchange((LONG *)&g_init_lock, 0);
}

/* Queue a request: ERROR_IO_PENDING, OVERLAPPED.Internal = STATUS_PENDING. */
static BOOL queue_op(int type, int slot, int side, HANDLE h, LPOVERLAPPED ov, BYTE *buf, DWORD len, DWORD done)
{
    OP *o; BOOL o_shared;
    ops_init();
    if (!(o = (OP *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(OP)))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    o->type = type; o->slot = slot; o->side = side; o->gen = g_ar->inst[slot].gen; o->cgen = g_ar->inst[slot].cgen;
    o->h = h; o->ov = ov; o->buf = buf; o->len = len; o->done = done;
    ov->Internal = S_PENDING_K; ov->InternalHigh = done;
    ResetEvent(ov->hEvent ? ov->hEvent : h);
    CS_IN(g_ops_cs);
    {   DWORD me = GetCurrentProcessId(), *w = &g_ar->want[slot][side];      /* the caller holds the arena lock */
        if (*w && *w != me) { char nm[16]; HANDLE t; work_name(nm, *w); t = OpenEventA(EVENT_MODIFY_STATE, FALSE, nm); if (t) { CloseHandle(t); o->shared = TRUE; } }
        if (!o->shared) *w = me; }
    o_shared = o->shared;                                  /* the worker may finish and free it as soon as the lock is free */
    o->next = g_ops; g_ops = o;
    CS_OUT(g_ops_cs);
    if (!g_worker_ms || g_worker_ms > (o_shared ? 20UL : 250UL)) SetEvent(g_work);
    SetLastError(ERROR_IO_PENDING);
    return FALSE;
}

/* Finish an operation that completed at once (overlapped caller): NT returns TRUE and signals. */
static BOOL done_now(HANDLE h, LPOVERLAPPED ov, DWORD n, LPDWORD out, DWORD status)
{
    if (out) *out = n;
    if (ov) {
        HANDLE ev = ov->hEvent;
        ov->InternalHigh = n; ov->Internal = status;
        if (status == S_OK_K) kex_iocp_done2(h, ov, ev, n, 0, TRUE);
        else if (status == S_BUF_OVERFLOW_K) kex_iocp_done2(h, ov, ev, n, ERROR_MORE_DATA, FALSE);   /* a warning: NT queues it */
        SetEvent(ev ? ev : h);
    }
    if (status == S_OK_K) return TRUE;
    SetLastError(status_to_err(status));
    return FALSE;
}

/* ------------------------------------------------------------------ CreateNamedPipe */
/* build 62: Chrome died in base/sync_socket_win.cc:67 CHECK(handle_a.is_valid()) - CreateNamedPipeW failed with
 * an error other than ERROR_PIPE_BUSY (BUSY makes Chrome retry - forever, if every slot is taken). Every failure
 * now goes to KEXCRASH with the error, the slots in use and the pipe name. */
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
static HANDLE np_fail(DWORD err, const char *name, int line)
{
    static LONG n;
    if (InterlockedIncrement(&n) <= 40) {
        int i, used = 0; char t[160];
        if (g_ar) for (i = 0; i < NP_MAX; i++) if (g_ar->inst[i].state != ST_FREE) used++;
        kex_crashnote("CreateNamedPipe FAILED (error, slots in use, slots, source line)", err, (DWORD)used, NP_MAX, (DWORD)line);
        lstrcpyA(t, "  pipe name: "); lstrcpynA(t + 13, name ? name : "?", 140);
        kex_crashnote(t, 0, 0, 0, 0);
        if (used >= NP_MAX - 2 && g_ar && n <= 2)        /* full: which pipes hold the slots */
            for (i = 0; i < NP_MAX; i++) {
                NPI *q = &g_ar->inst[i];
                lstrcpyA(t, "  slot holds: "); lstrcpynA(t + 14, q->name, 100);
                kex_crashnote(t, (DWORD)q->state, q->srv_pid, q->cli_pid, (DWORD)i);
            }
    }
    SetLastError(err);
    return INVALID_HANDLE_VALUE;
}
HANDLE KEXAPI kex_CreateNamedPipeA(LPCSTR path, DWORD open_mode, DWORD pipe_mode, DWORD max_inst,
                                   DWORD out_size, DWORD in_size, DWORD timeout, LPSECURITY_ATTRIBUTES sa)
{
    char name[NP_NAME], ev[24]; int i, same = 0, slot = -1; HANDLE h; SECURITY_ATTRIBUTES s98;
    BYTE *obj; DWORD le, first = 0;
    if (!pipe_name_a(path, name)) return np_fail(ERROR_INVALID_NAME, path, __LINE__);
    if (!max_inst || (max_inst > 255 && max_inst != PIPE_UNLIMITED_INSTANCES) ||
        (!(pipe_mode & PIPE_TYPE_MESSAGE) && (pipe_mode & PIPE_READMODE_MESSAGE))) {
        return np_fail(ERROR_INVALID_PARAMETER, name, __LINE__);
    }
    if (!arena()) return np_fail(ERROR_NOT_ENOUGH_MEMORY, name, __LINE__);
    lock();
    reap();
    for (i = 0; i < NP_MAX; i++) {
        NPI *p = &g_ar->inst[i];
        if (p->state == ST_FREE) { if (slot < 0) slot = i; continue; }
        if (!strcmp(p->name, name)) { same++; if (!first) first = p->srv_obj; }
    }
    if (same && (open_mode & FILE_FLAG_FIRST_PIPE_INSTANCE)) { unlock(); return np_fail(ERROR_ACCESS_DENIED, name, __LINE__); }
    {   BOOL kex_tok_pipe_check(void *key, DWORD desired);   /* M5 (token_ext.c): another instance of an existing pipe */
        if (same && first && !kex_tok_pipe_check((void *)(ULONG_PTR)first, 4 /* FILE_CREATE_PIPE_INSTANCE */)) { unlock(); return np_fail(ERROR_ACCESS_DENIED, name, __LINE__); } }
    if (same && max_inst != PIPE_UNLIMITED_INSTANCES && same >= (int)max_inst) { unlock(); return np_fail(ERROR_PIPE_BUSY, name, __LINE__); }
    if (slot < 0) { unlock(); return np_fail(ERROR_PIPE_BUSY, name, __LINE__); }
    {
        NPI *p = &g_ar->inst[slot];
        p->gen++;
        end_name(ev, slot, p->gen, 0);
        s98.nLength = sizeof(s98); s98.lpSecurityDescriptor = NULL; s98.bInheritHandle = sa ? sa->bInheritHandle : FALSE;
        h = CreateEventA(&s98, TRUE, FALSE, ev);
        le = GetLastError();                              /* 183 = the end's event name already existed */
        if (!h || !(obj = kex_k32_object(h, K32_EVENT))) {
            DWORD why = h ? kex_k32_object_why(h, K32_EVENT) : 0;
            if (h) CloseHandle(h);
            unlock(); kex_crashnote("  CreateEvent / object lookup for the pipe end failed (handle, CreateEvent error, why: 2 refused 3 unreadable 1xx type, slot)",
                                    (DWORD)(ULONG_PTR)h, le, why, (DWORD)slot);
            return np_fail(ERROR_NOT_ENOUGH_MEMORY, name, __LINE__);
        }
        drop_aliases((DWORD)obj, slot);                   /* a recycled event address must not alias (build 121: server ends too) */
        lstrcpynA(p->name, name, NP_NAME);
        p->open_mode = open_mode; p->pipe_mode = pipe_mode; p->max_inst = max_inst;
        p->out_size = out_size; p->in_size = in_size;
        p->srv_obj = (DWORD)obj; p->cli_obj = 0;
        {   void kex_tok_pipe_created(void *key, void *first_key, LPSECURITY_ATTRIBUTES sa);   /* M5 (token_ext.c) */
            kex_tok_pipe_created(obj, same ? (void *)(ULONG_PTR)first : NULL, sa); }
        p->srv_pid = GetCurrentProcessId(); p->cli_pid = 0;
        p->readmode[0] = pipe_mode & PIPE_READMODE_MESSAGE; p->readmode[1] = 0;
        inst_reset_data(p);
        p->cli_rd_pend = 0; p->late_len = 0;              /* build 168 */
        g_ar->want[slot][0] = g_ar->want[slot][1] = 0;    /* whoever waited on the pipe that had this place before */
        p->state = ST_LISTENING;
    }
    unlock();
    changed(slot);
    SetLastError(0);
    return h;
}

HANDLE KEXAPI kex_CreateNamedPipeW(LPCWSTR path, DWORD open_mode, DWORD pipe_mode, DWORD max_inst,
                                   DWORD out_size, DWORD in_size, DWORD timeout, LPSECURITY_ATTRIBUTES sa)
{
    char a[NP_NAME + 16], name[NP_NAME]; int i;
    if (!pipe_name_w(path, name)) { SetLastError(ERROR_INVALID_NAME); return INVALID_HANDLE_VALUE; }
    for (i = 0; path[i] && i < (int)sizeof(a) - 1; i++) a[i] = (char)path[i];
    a[i] = 0;
    return kex_CreateNamedPipeA(a, open_mode, pipe_mode, max_inst, out_size, in_size, timeout, sa);
}

/* ------------------------------------------------------------------ server side */
BOOL KEXAPI kex_ConnectNamedPipe(HANDLE h, LPOVERLAPPED ov)
{
    int side, slot; NPI *p;
    if (!arena()) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    for (;;) {
        lock();
        slot = find_end(h, &side);
        if (slot < 0 || side != 0) { unlock(); SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
        p = &g_ar->inst[slot];
        if (p->state == ST_CONNECTED) {
            unlock();
            if (ov) { ov->Internal = 0; ov->InternalHigh = 0; }   /* NT: not pending, event not signalled */
            SetLastError(ERROR_PIPE_CONNECTED); return FALSE;
        }
        if (p->state == ST_CLOSING) { unlock(); SetLastError(ERROR_NO_DATA); return FALSE; }
        if (ov) { BOOL r = queue_op(OP_CONNECT, slot, 0, h, ov, NULL, 0, 0); unlock(); return r; }
        unlock();
        nap();
    }
}

BOOL KEXAPI kex_DisconnectNamedPipe(HANDLE h)
{
    int side, slot;
    if (!arena()) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    lock();
    slot = find_end(h, &side);
    if (slot < 0 || side != 0) { unlock(); SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    {
        NPI *p = &g_ar->inst[slot];
        if (late_on() && p->state == ST_CONNECTED && p->cli_rd_pend > 0 && p->ring[1].used) {   /* build 168 (W1) */
            BOOL more;
            p->late_len = ring_get(&p->ring[1], p->late, NP_LATE, p->readmode[1] != 0, &more, FALSE);
            p->late_cgen = p->cgen;
        }
        p->cli_rd_pend = 0;
        p->cli_obj = 0; p->cli_pid = 0; p->readmode[1] = 0;   /* the client handle stops being a pipe */
        inst_reset_data(p);
        p->state = ST_LISTENING;
    }
    unlock();
    changed(slot);
    return TRUE;
}

/* ------------------------------------------------------------------ client side */
static HANDLE open_client(const char *name, DWORD access, LPSECURITY_ATTRIBUTES sa)
{
    int i, found = 0; char ev[24]; SECURITY_ATTRIBUTES s98; HANDLE h; BYTE *obj; DWORD le;
    if (!arena()) { SetLastError(ERROR_FILE_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    lock();
    reap();
    for (i = 0; i < NP_MAX; i++) {
        NPI *p = &g_ar->inst[i];
        if (p->state == ST_FREE || strcmp(p->name, name)) continue;
        if (!found) {   /* M5 (token_ext.c): the pipe's descriptor, as NT checks the open */
            BOOL kex_tok_pipe_check(void *key, DWORD desired);
            if (!kex_tok_pipe_check((void *)(ULONG_PTR)p->srv_obj, access)) { unlock(); SetLastError(ERROR_ACCESS_DENIED); return INVALID_HANDLE_VALUE; }
        }
        found++;
        if (p->state != ST_LISTENING) continue;
        p->cgen++;
        end_name(ev, i, p->cgen, 1);
        s98.nLength = sizeof(s98); s98.lpSecurityDescriptor = NULL; s98.bInheritHandle = sa ? sa->bInheritHandle : FALSE;
        h = CreateEventA(&s98, TRUE, FALSE, ev);
        le = GetLastError();
        if (!h || !(obj = kex_k32_object(h, K32_EVENT))) {
            DWORD why = h ? kex_k32_object_why(h, K32_EVENT) : 0;   /* build 83: browser FATAL platform_channel.cc:112 came from here */
            if (h) CloseHandle(h);
            unlock();
            kex_crashnote("pipe client end: CreateEvent / object lookup failed (handle, CreateEvent error, why: 2 refused 3 unreadable 1xx type, slot)",
                          (DWORD)(ULONG_PTR)h, le, why, (DWORD)i);
            SetLastError(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE;
        }
        drop_aliases((DWORD)obj, i);                      /* build 121: server ends too */
        p->cli_obj = (DWORD)obj; p->cli_pid = GetCurrentProcessId(); p->readmode[1] = 0;
        p->cli_rd_pend = 0;                               /* build 168: a new connection has no pending reads */
        g_ar->want[i][1] = 0;
        p->state = ST_CONNECTED;
        unlock();
        changed(i);
        SetLastError(0);
        return h;
    }
    unlock();
    SetLastError(found ? ERROR_PIPE_BUSY : ERROR_FILE_NOT_FOUND);
    return INVALID_HANDLE_VALUE;
}

BOOL KEXAPI kex_WaitNamedPipeA(LPCSTR path, DWORD timeout)
{
    char name[NP_NAME]; DWORD start = GetTickCount();
    if (!pipe_name_a(path, name)) { SetLastError(ERROR_INVALID_NAME); return FALSE; }
    if (timeout == NMPWAIT_USE_DEFAULT_WAIT) timeout = 50;
    if (!arena()) { SetLastError(ERROR_FILE_NOT_FOUND); return FALSE; }
    for (;;) {
        int i, found = 0, listening = 0;
        lock();
        reap();
        for (i = 0; i < NP_MAX; i++) {
            NPI *p = &g_ar->inst[i];
            if (p->state == ST_FREE || strcmp(p->name, name)) continue;
            found++;
            if (p->state == ST_LISTENING) listening++;
        }
        unlock();
        if (listening) return TRUE;
        if (!found) { SetLastError(ERROR_FILE_NOT_FOUND); return FALSE; }
        if (timeout != NMPWAIT_WAIT_FOREVER && GetTickCount() - start >= timeout) { SetLastError(ERROR_SEM_TIMEOUT); return FALSE; }
        nap();
    }
}
BOOL KEXAPI kex_WaitNamedPipeW(LPCWSTR path, DWORD timeout)
{
    char a[NP_NAME + 16]; int i;
    if (!path) { SetLastError(ERROR_INVALID_NAME); return FALSE; }
    for (i = 0; path[i] && i < (int)sizeof(a) - 1; i++) a[i] = path[i] < 0x7F ? (char)path[i] : '?';
    a[i] = 0;
    return kex_WaitNamedPipeA(a, timeout);
}

/* ------------------------------------------------------------------ handle state / info */
BOOL KEXAPI kex_SetNamedPipeHandleState(HANDLE h, LPDWORD mode, LPDWORD max_coll, LPDWORD timeout)
{
    int side, slot;
    if (!arena()) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    lock();
    slot = find_end(h, &side);
    if (slot < 0) { unlock(); SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    if (mode) {
        NPI *p = &g_ar->inst[slot];
        if ((*mode & PIPE_READMODE_MESSAGE) && !(p->pipe_mode & PIPE_TYPE_MESSAGE)) { unlock(); SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
        p->readmode[side] = *mode & PIPE_READMODE_MESSAGE;
    }
    unlock();
    return TRUE;
}

BOOL KEXAPI kex_GetNamedPipeInfo(HANDLE h, LPDWORD flags, LPDWORD out_size, LPDWORD in_size, LPDWORD max_inst)
{
    int side, slot; NPI *p;
    if (!arena()) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    lock();
    slot = find_end(h, &side);
    if (slot < 0) { unlock(); SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    p = &g_ar->inst[slot];
    if (flags) *flags = (side ? PIPE_CLIENT_END : PIPE_SERVER_END) | (p->pipe_mode & PIPE_TYPE_MESSAGE);
    if (out_size) *out_size = NP_BUF;
    if (in_size) *in_size = NP_BUF;
    if (max_inst) *max_inst = p->max_inst;
    unlock();
    return TRUE;
}

BOOL KEXAPI kex_GetNamedPipeClientProcessId(HANDLE h, PULONG pid)
{
    int side, slot;
    if (!pid || !arena()) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    lock(); slot = find_end(h, &side);
    if (slot < 0) { unlock(); SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    { DWORD kex_pid_nt(DWORD real); *pid = kex_pid_nt(g_ar->inst[slot].cli_pid); } unlock();   /* build 131 */
    return TRUE;
}
BOOL KEXAPI kex_GetNamedPipeServerProcessId(HANDLE h, PULONG pid)
{
    int side, slot;
    if (!pid || !arena()) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    lock(); slot = find_end(h, &side);
    if (slot < 0) { unlock(); SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    { DWORD kex_pid_nt(DWORD real); *pid = kex_pid_nt(g_ar->inst[slot].srv_pid); } unlock();   /* build 131 */
    return TRUE;
}

BOOL KEXAPI kex_PeekNamedPipe(HANDLE h, LPVOID buf, DWORD size, LPDWORD read, LPDWORD avail, LPDWORD left)
{
    int side, slot; NPI *p; RING *r; BOOL more; DWORD n, total;
    if (!is_event_handle(h)) return PeekNamedPipe(h, buf, size, read, avail, left);
    if (!arena()) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    lock();
    slot = find_end(h, &side);
    if (slot < 0) { unlock(); SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    p = &g_ar->inst[slot]; r = &p->ring[side];
    if (!r->used && (p->state != ST_CONNECTED || !alive(p, slot, !side))) {
        unlock(); SetLastError(p->state == ST_LISTENING ? ERROR_BAD_PIPE : ERROR_BROKEN_PIPE); return FALSE;
    }
    n = ring_get(r, (BYTE *)buf, buf ? size : 0, p->readmode[side] != 0, &more, FALSE);
    total = ring_get(r, NULL, 0xFFFFFFFFUL, p->readmode[side] != 0, &more, FALSE);
    if (read) *read = n;
    if (avail) *avail = r->used;
    if (left) *left = (p->readmode[side] && total > n) ? total - n : 0;
    unlock();
    return TRUE;
}

/* ------------------------------------------------------------------ read / write on pipe ends */
/* counted: the caller (TransactNamedPipe) already counted this read as pending for client connection cg */
static BOOL pipe_read(HANDLE h, int slot, int side, BYTE *buf, DWORD n, LPDWORD out, LPOVERLAPPED ov, int counted, DWORD cg)
{
    int pend = counted;                       /* build 168: this read counted in cli_rd_pend */
    for (;;) {
        NPI *p; RING *r; BOOL more; DWORD got;
        lock();
        p = &g_ar->inst[slot]; r = &p->ring[side];
        if (side == 1 && !pend && !ov && late_on() && p->state == ST_CONNECTED) { p->cli_rd_pend++; cg = p->cgen; pend = 1; }
#define UNPEND() do { if (pend && p->cgen == cg && p->cli_rd_pend > 0) p->cli_rd_pend--; pend = 0; } while (0)
        if (pend && (p->cgen != cg || p->state != ST_CONNECTED)) {   /* our connection was disconnected */
            BOOL ok = late_take(p, cg, buf, n, &got, &more);
            UNPEND(); unlock();
            if (ok) {
                static LONG k; if (InterlockedIncrement(&k) <= 10)
                    kex_crashnote("pipe: reply saved at DisconnectNamedPipe delivered to the pending client read (bytes, slot, connection, more)", got, (DWORD)slot, cg, (DWORD)more);
                return done_now(h, ov, got, out, more ? S_BUF_OVERFLOW_K : S_OK_K);
            }
            if (out) *out = 0;
            SetLastError(ERROR_PIPE_NOT_CONNECTED); return FALSE;
        }
        if (r->used) {
            BOOL full = !ring_free(r);
            got = ring_get(r, buf, n, p->readmode[side] != 0, &more, TRUE);
            UNPEND(); unlock(); moved(slot, !side, full);
            cr_note2(2, slot, (DWORD)side | (ov ? 0x100 : 0), more ? S_BUF_OVERFLOW_K : S_OK_K, got, buf);
            return done_now(h, ov, got, out, more ? S_BUF_OVERFLOW_K : S_OK_K);
        }
        if (p->state == ST_LISTENING) {
            UNPEND(); unlock(); if (out) *out = 0;
            SetLastError(side == 1 && late_on() ? ERROR_PIPE_NOT_CONNECTED : ERROR_PIPE_LISTENING); return FALSE;
        }
        if (p->state != ST_CONNECTED || !alive(p, slot, !side)) {
            if (p->state == ST_CONNECTED) note_broken(p, side);
            if (side == 0 && p->state == ST_CONNECTED) p->state = ST_CLOSING;
            {   static LONG k; char t[200];     /* build 170 (W2) */
                if (InterlockedIncrement(&k) <= 30) {
                    lstrcpyA(t, "pipe: ReadFile -> ERROR_BROKEN_PIPE (slot state, side, overlapped, -) "); lstrcpynA(t + lstrlenA(t), p->name, 60);
                    kex_crashnote(t, (DWORD)p->state, (DWORD)side, ov != NULL, 0);
                }
            }
            UNPEND(); unlock(); if (out) *out = 0; cr_note(6, slot, (DWORD)side, ERROR_BROKEN_PIPE, 0); SetLastError(ERROR_BROKEN_PIPE); return FALSE;
        }
        if (ov) { BOOL r2; UNPEND(); r2 = queue_op(OP_READ, slot, side, h, ov, buf, n, 0); unlock(); if (out) *out = 0; return r2; }
#undef UNPEND
        unlock();
        nap();
    }
}

/* build 80: the last pipe writes of this process, for the crash log. A renderer died at
 * child_process_sandbox_support_impl_win.cc:41 because the browser refused its LcidAndFirstDayOfWeek request
 * ("Locale larger than LOCALE_NAME_MAX_LENGTH", chrome.dll 13bdeb25: locale > 85 or default language > 85
 * UTF-16 characters) - the request is the renderer's last message before the CHECK, so it is in this ring. */
#define RW_N 4
#define RW_B 512
static struct { DWORD tick, n; int slot; BYTE b[RW_B]; } g_rw[RW_N];
static volatile LONG g_rw_lock, g_rw_next;
static void remember_write(int slot, const BYTE *buf, DWORD n)
{
    LONG i;
    if (!buf || !n || IsBadReadPtr(buf, n < RW_B ? n : RW_B)) return;
    kex_spin_acquire(&g_rw_lock);
    i = g_rw_next; g_rw_next = (i + 1) % RW_N;
    g_rw[i].tick = GetTickCount(); g_rw[i].n = n; g_rw[i].slot = slot;
    memcpy(g_rw[i].b, buf, n < RW_B ? n : RW_B);
    InterlockedExchange(&g_rw_lock, 0);
}
static int udec(char *d, DWORD v) { char t[12]; int i = 11, o = 0; t[i] = 0; do { t[--i] = (char)('0' + v % 10); v /= 10; } while (v); while (t[i]) d[o++] = t[i++]; d[o] = 0; return o; }
/* crashlog_ext.c: oldest first; each as UTF-16 text runs (>= 2 characters) and ASCII runs (>= 4) */
void kex_pipe_recent(void (*put)(const char *))
{
    LONG k, i; char t[640];
    for (k = 0; k < RW_N; k++) {
        DWORD n, j, m; int o = 0, run;
        i = (g_rw_next + k) % RW_N;
        if (!g_rw[i].n) continue;
        n = g_rw[i].n < RW_B ? g_rw[i].n : RW_B;
        o = 0; lstrcpyA(t, "    pipe write: slot "); o = lstrlenA(t); o += udec(t + o, (DWORD)g_rw[i].slot);
        lstrcpyA(t + o, ", bytes "); o += 8; o += udec(t + o, g_rw[i].n); lstrcpyA(t + o, ", tick "); o += 7;
        o += udec(t + o, g_rw[i].tick); lstrcpyA(t + o, "\r\n      utf16:"); put(t);
        for (j = 0; j + 1 < n; ) {          /* UTF-16LE printable runs */
            for (m = j; m + 1 < n && g_rw[i].b[m] >= 32 && g_rw[i].b[m] < 127 && !g_rw[i].b[m + 1]; m += 2) ;
            run = (int)(m - j) / 2;
            if (run >= 2) {
                o = 0; t[o++] = ' '; t[o++] = '"';
                for (; j < m && o < 600; j += 2) t[o++] = (char)g_rw[i].b[j];
                t[o++] = '"'; t[o++] = '('; o += udec(t + o, (DWORD)run); t[o++] = ')'; t[o] = 0; put(t);
            }
            j = m > j ? m : j + 1;
        }
        put("\r\n      ascii:");
        for (j = 0; j < n; ) {
            for (m = j; m < n && g_rw[i].b[m] >= 32 && g_rw[i].b[m] < 127; m++) ;
            if (m - j >= 4) {
                o = 0; t[o++] = ' '; t[o++] = '"';
                for (; j < m && o < 600; j++) t[o++] = (char)g_rw[i].b[j];
                t[o++] = '"'; t[o] = 0; put(t);
            }
            j = m > j ? m : j + 1;
        }
        put("\r\n");
    }
}

static BOOL pipe_write(HANDLE h, int slot, int side, const BYTE *buf, DWORD n, LPDWORD out, LPOVERLAPPED ov)
{
    DWORD done = 0;
    remember_write(slot, buf, n);
    for (;;) {
        NPI *p; RING *r;
        lock();
        p = &g_ar->inst[slot]; r = &p->ring[!side];
        if (p->state != ST_CONNECTED || !alive(p, slot, !side)) {
            DWORD e = p->state == ST_LISTENING ? ERROR_PIPE_LISTENING : ERROR_NO_DATA;
            if (side == 0 && p->state == ST_CONNECTED) p->state = ST_CLOSING;
            {   static LONG k; char t[200];     /* build 170 (W2): a write Mojo sees fail = its channel error */
                if (InterlockedIncrement(&k) <= 30) {
                    lstrcpyA(t, "pipe: WriteFile failed (error, slot state, side, bytes) "); lstrcpynA(t + lstrlenA(t), p->name, 60);
                    kex_crashnote(t, e, (DWORD)p->state, (DWORD)side, n);
                }
            }
            unlock(); if (out) *out = done; cr_note(7, slot, (DWORD)side, e, n); SetLastError(e); return FALSE;
        }
        while (done < n) {
            DWORD f = ring_free(r), k = n - done;
            if (!f) break;
            if (k > f) k = f;
            ring_put(r, buf + done, k, done + k < n);
            done += k;
        }
        if (done == n || n == 0) {
            if (n == 0 && (p->pipe_mode & PIPE_TYPE_MESSAGE) && ring_free(r)) ring_put(r, buf, 0, FALSE);  /* empty message */
            unlock(); moved(slot, !side, TRUE);
            cr_note2(3, slot, (DWORD)side | (ov ? 0x100 : 0), S_OK_K, done, buf);
            return done_now(h, ov, done, out, S_OK_K);
        }
        if (ov) { BOOL r2 = queue_op(OP_WRITE, slot, side, h, ov, (BYTE *)buf, n, done); unlock(); moved(slot, !side, TRUE); if (out) *out = 0; return r2; }
        unlock(); moved(slot, !side, TRUE);
        nap();
    }
}

BOOL KEXAPI kex_TransactNamedPipe(HANDLE h, LPVOID in, DWORD in_size, LPVOID out, DWORD out_size,
                                  LPDWORD read, LPOVERLAPPED ov)
{
    int side, slot, counted = 0; DWORD w, cg = 0; BOOL ok;
    if (!arena()) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    lock(); slot = find_end(h, &side);
    if (slot >= 0 && side == 1 && g_ar->inst[slot].readmode[side] && late_on()) {   /* build 168: the read is pending */
        NPI *p = &g_ar->inst[slot];                                                   /* from before the write (NT) */
        p->cli_rd_pend++; cg = p->cgen; counted = 1;
    }
    unlock();
    if (slot < 0) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    if (!g_ar->inst[slot].readmode[side]) { SetLastError(ERROR_BAD_PIPE); return FALSE; }   /* NT: message read mode required */
    if (!pipe_write(h, slot, side, (const BYTE *)in, in_size, &w, NULL)) {
        if (counted) { DWORD e = GetLastError(); NPI *p = &g_ar->inst[slot];
            lock(); if (p->cgen == cg && p->cli_rd_pend > 0) p->cli_rd_pend--; unlock(); SetLastError(e); }
        return FALSE;
    }
    ok = pipe_read(h, slot, side, (BYTE *)out, out_size, read, NULL, counted, cg);   /* synchronous, as Crashpad uses it */
    if (ov) {
        DWORD e = ok ? 0 : GetLastError();
        ov->InternalHigh = read ? *read : 0;
        ov->Internal = ok ? S_OK_K : (e == ERROR_MORE_DATA ? S_BUF_OVERFLOW_K : S_PIPE_BROKEN_K);
        SetEvent(ov->hEvent ? ov->hEvent : h);
        if (!ok) SetLastError(e);
    }
    return ok;
}

/* CallNamedPipe: open, one message out, one back, close. Windows 98's own knows only pipes of servers in the network, not ours
 * (probes/pipename.c). As on NT: a pipe in use is waited for, a byte pipe gives ERROR_INVALID_PARAMETER, an answer longer
 * than the buffer ERROR_MORE_DATA. */
BOOL KEXAPI kex_CallNamedPipeA(LPCSTR path, LPVOID in, DWORD in_size, LPVOID out, DWORD out_size, LPDWORD read, DWORD timeout)
{
    char name[NP_NAME]; HANDLE h; DWORD mode = PIPE_READMODE_MESSAGE, start = GetTickCount(), le; BOOL ok;
    if (!pipe_name_a(path, name)) return CallNamedPipeA(path, in, in_size, out, out_size, read, timeout);   /* \\server\pipe\x */
    for (;;) {
        DWORD left = timeout, gone;
        if (!arena()) { SetLastError(ERROR_FILE_NOT_FOUND); return FALSE; }
        if ((h = open_client(name, GENERIC_READ | GENERIC_WRITE, NULL)) != INVALID_HANDLE_VALUE) break;
        if (GetLastError() != ERROR_PIPE_BUSY) return FALSE;
        if (timeout != NMPWAIT_WAIT_FOREVER && timeout != NMPWAIT_USE_DEFAULT_WAIT) {     /* another client may be faster */
            gone = GetTickCount() - start;
            left = gone < timeout ? timeout - gone : NMPWAIT_NOWAIT;
        }
        if (!kex_WaitNamedPipeA(path, left)) return FALSE;
        if (left == NMPWAIT_NOWAIT && timeout != NMPWAIT_NOWAIT) { SetLastError(ERROR_SEM_TIMEOUT); return FALSE; }
    }
    ok = kex_SetNamedPipeHandleState(h, &mode, NULL, NULL) && kex_TransactNamedPipe(h, in, in_size, out, out_size, read, NULL);
    le = GetLastError();
    CloseHandle(h);
    SetLastError(le);
    return ok;
}
BOOL KEXAPI kex_CallNamedPipeW(LPCWSTR path, LPVOID in, DWORD in_size, LPVOID out, DWORD out_size, LPDWORD read, DWORD timeout)
{
    char a[MAX_PATH];
    if (!path || !WideCharToMultiByte(CP_ACP, 0, path, -1, a, sizeof(a), NULL, NULL)) { SetLastError(ERROR_INVALID_NAME); return FALSE; }
    return kex_CallNamedPipeA(a, in, in_size, out, out_size, read, timeout);
}

/* ------------------------------------------------------------------ KERNEL32 replacements */
/* KernelEx 4.5 CreateFileA_fix behaviour for ordinary files (kexbases/Kernel32/file.c). */
void kex_fview_file_opened(HANDLE h, DWORD access);       /* fview_ext.c */
void kex_fview_written(HANDLE h, const BYTE *buf, DWORD n, DWORD off_lo, DWORD off_hi);
BOOL kex_fview_any(void);
/* after a successful WriteFile on an ordinary file: keep private read-only views of it current (fview_ext.c) */
static void file_written(HANDLE h, const BYTE *buf, DWORD n, LPOVERLAPPED ov)
{
    DWORD le;
    if (!n || !kex_fview_any()) return;
    le = GetLastError();
    if (ov) kex_fview_written(h, buf, n, ov->Offset, ov->OffsetHigh);
    else {
        LONG hi = 0; DWORD lo = SetFilePointer(h, 0, &hi, FILE_CURRENT);     /* position after the write */
        if (lo != 0xFFFFFFFF || GetLastError() == NO_ERROR) {
            unsigned __int64 pos = (((unsigned __int64)(DWORD)hi) << 32 | lo) - n;
            kex_fview_written(h, buf, n, (DWORD)pos, (DWORD)(pos >> 32));
        }
    }
    SetLastError(le);
}

/* build 125: "\\?\C:\..." (Win32 long-path prefix; Qt 5 puts it on every absolute path). Measured with
 * LPATH.EXE / FREAD.EXE: Windows 98's GetFileAttributes, FindFirstFile, CreateDirectory, MoveFile, DeleteFile and
 * GetFullPathName accept the prefix, but CreateFile returns a strange handle: GetFileType 0, no size, no file
 * pointer, and every ReadFile returns the file from its start again. Qt's QSettings read loop (read until 0
 * bytes) then never ended - VLC 3's Qt interface read vlc-qt-interface.ini forever, growing its buffer by about
 * 300 KB/s (SAMPLE.EXE + PEEK.EXE in the test VM: the buffer held "[General] updatedate=..." over and over) until
 * memory ran out. CreateFile now drops the prefix ("\\?\UNC\server\share" -> "\\server\share"). */
static LPCSTR strip_long_prefix(LPCSTR name, char *buf, int cb)
{
    if (!name || name[0] != '\\' || name[1] != '\\' || name[2] != '?' || name[3] != '\\') return name;
    if ((name[4] | 32) == 'u' && (name[5] | 32) == 'n' && (name[6] | 32) == 'c' && name[7] == '\\') {
        if (lstrlenA(name + 8) + 3 > cb) return name;
        buf[0] = '\\'; buf[1] = '\\'; lstrcpyA(buf + 2, name + 8);
        return buf;
    }
    return name + 4;
}

/* build 173: "C:\\name" - doubled separators after a drive letter. NT's path parsing collapses them; Windows 98 fails
 * with error 53 (network path not found). HotSpot writes its crash report to <current folder> + "\\" + hs_err_pid*.log,
 * and in the root folder that is "C:\\hs_err_pid....log": the report was never written (KEXCRASH: CreateFileW error 53). */
static LPCSTR collapse_seps(LPCSTR in, char *buf, int cap)
{
    int i, o = 0, dbl = 0;
    if (!in || !in[0] || in[1] != ':' || !((in[0] | 0x20) >= 'a' && (in[0] | 0x20) <= 'z')) return in;
    for (i = 2; in[i]; i++) if ((in[i] == '\\' || in[i] == '/') && (in[i + 1] == '\\' || in[i + 1] == '/')) { dbl = 1; break; }
    if (!dbl || lstrlenA(in) >= cap) return in;
    for (i = 0; in[i]; i++) {
        if (i >= 2 && (in[i] == '\\' || in[i] == '/') && o > 0 && (buf[o - 1] == '\\' || buf[o - 1] == '/')) continue;
        buf[o++] = in[i];
    }
    buf[o] = 0;
    return buf;
}
static HANDLE create_file_a_kex(LPCSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa,
                                DWORD disp, DWORD flags, HANDLE templ)
{
    char unc[MAX_PATH * 2], lk[MAX_PATH], cs[MAX_PATH * 2];
    name = strip_long_prefix(name, unc, sizeof(unc));
    name = collapse_seps(name, cs, sizeof(cs));
    {   /* build 149: junctions and symbolic links (link_ext.c): the target, or the link itself with OPEN_REPARSE_POINT */
        LPCSTR kex_link_open_path(LPCSTR name, DWORD flags, char *buf);
        name = kex_link_open_path(name, flags, lk);
        flags &= ~0x00200000UL;                        /* FILE_FLAG_OPEN_REPARSE_POINT: unknown to Windows 98 */
    }
    if (access & ~0xF0010100UL) {
        DWORD old = access;
        access &= 0xF0010100UL;
        if (old & FILE_READ_DATA) access |= GENERIC_READ;
        if (old & (FILE_WRITE_DATA | FILE_APPEND_DATA)) access |= GENERIC_WRITE;
        if (old & FILE_EXECUTE) access |= GENERIC_EXECUTE;
        /* FILE_APPEND_DATA alone ("append only", Chromium's --log-file, base/logging.cc): 9x has no such right, so the
         * handle had no write access at all and the log stayed empty. Write access, positioned at the end. */
        if ((old & FILE_APPEND_DATA) && !(old & FILE_WRITE_DATA) && !(flags & (FILE_FLAG_OVERLAPPED | FILE_FLAG_BACKUP_SEMANTICS))) {
            HANDLE h = CreateFileA(name, access, share & ~FILE_SHARE_DELETE, sa, disp, flags, NULL);
            if (h != INVALID_HANDLE_VALUE) { DWORD le = GetLastError(); SetFilePointer(h, 0, NULL, FILE_END); SetLastError(le); }
            return h;
        }
    }
    share &= ~FILE_SHARE_DELETE;
    templ = NULL;
    /* build 189: FILE_FLAG_NO_BUFFERING. Windows 98 refuses SetEndOfFile at a size that is not a whole number of
     * sectors on such a handle (error 5, also in a plain Windows 98 program: probes/ufw2.c); NT allows it, and NT
     * programs write whole sectors and then cut the file to its real size that way. Chromium's unpacker does
     * (installer/util/unbuffered_file_writer.cc, SetFileInformationByHandle(FileEndOfFileInfo)): Google Chrome's
     * setup stopped with "Setup error: UNPACKING_FAILED". The flag only bypasses the file cache; the sector-aligned
     * reads and writes such a program makes work the same through the cache. FILE_FLAG_WRITE_THROUGH is kept.
     * KexNG\KeepNoBuffering=1: pass the flag to Windows 98 as before (A/B). */
    if (flags & FILE_FLAG_NO_BUFFERING) {
        static LONG keep = -1;
        if (keep < 0) {
            HKEY hk; DWORD v = 0, n = sizeof(v);
            if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
                if (RegQueryValueExA(hk, "KeepNoBuffering", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 0;
                RegCloseKey(hk);
            }
            keep = v != 0;
        }
        if (!keep) flags &= ~FILE_FLAG_NO_BUFFERING;
    }
    {   /* directories (FILE_FLAG_BACKUP_SEMANTICS): see dirhandle_ext.c */
        HANDLE kex_dir_open(LPCSTR name, DWORD disp, DWORD flags);
        HANDLE d = kex_dir_open(name, disp, flags);
        if (d) return d;
    }
    if (flags & FILE_FLAG_OVERLAPPED) {
        DWORD le = GetLastError();
        HANDLE h = CreateFileA(name, access, share, sa, disp, flags, templ);
        if (h != INVALID_HANDLE_VALUE) return h;
        SetLastError(le);
        flags &= ~FILE_FLAG_OVERLAPPED;
    }
    {   HANDLE h = CreateFileA(name, access, share, sa, disp, flags, templ);
        /* build 50: Windows 98 refuses GENERIC_EXECUTE on files (error 87); NT programs open DLLs with
         * GENERIC_READ | GENERIC_EXECUTE (Chromium: its own chrome.dll). Reading is what they do with it. */
        if (h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER && (access & (GENERIC_EXECUTE | GENERIC_ALL))) {
            DWORD a2 = (access & ~(GENERIC_EXECUTE | GENERIC_ALL)) | GENERIC_READ | ((access & GENERIC_ALL) ? GENERIC_WRITE : 0);
            h = CreateFileA(name, a2, share, sa, disp, flags, templ);
        }
        return h; }
}

void kex_async_opened(HANDLE h, DWORD flags);               /* below: opened for overlapped I/O? */
HANDLE KEXAPI kex_CreateFileA_0(LPCSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa,
                              DWORD disp, DWORD flags, HANDLE templ)
{
    char pn[NP_NAME];
    if (pipe_name_a(name, pn) && arena())            /* \\.\pipe\x is always local; \\server\pipe\x goes to Win98 */
        return open_client(pn, access, sa);         /* M5: checked against the pipe's own descriptor there */
    {   /* M5 S2: through a sandbox broker's patched NtCreateFile (ntroute_ext.c) */
        int kex_ntroute_createfile(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE, HANDLE *); HANDLE rh; WCHAR w[MAX_PATH];
        if (name && MultiByteToWideChar(AreFileApisANSI() ? CP_ACP : CP_OEMCP, 0, name, -1, w, MAX_PATH) &&
            kex_ntroute_createfile(w, access, share, sa, disp, flags, templ, &rh)) return rh; }
    { BOOL kex_tok_file_ok(const char *, LPCWSTR, DWORD, DWORD); if (!kex_tok_file_ok(name, NULL, access, flags)) return INVALID_HANDLE_VALUE; }   /* M5 S1 (token_ext.c) */
    {
        HANDLE h = create_file_a_kex(name, access, share, sa, disp, flags, templ);
        DWORD le = GetLastError();
        if (h != INVALID_HANDLE_VALUE && (le != ERROR_ALREADY_EXISTS || (disp != CREATE_ALWAYS && disp != OPEN_ALWAYS))) le = 0;   /* build 190/191: as NT (see CreateFileW) */
        { void kex_fpath_note(HANDLE h, LPCSTR name); BOOL kex_dir_is(HANDLE h); if (h != INVALID_HANDLE_VALUE && !kex_dir_is(h)) kex_fpath_note(h, name); }   /* build 149: also files opened with BACKUP_SEMANTICS */
        kex_async_opened(h, flags); kex_fview_file_opened(h, access);                  /* fview_ext.c: can this handle write? */
        SetLastError(le);
        return h;
    }
}

HANDLE KEXAPI kex_CreateFileW_0(LPCWSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa,
                              DWORD disp, DWORD flags, HANDLE templ)
{
    char stack[MAX_PATH * 2], *a = stack; int n; HANDLE h; DWORD le; char pn[NP_NAME];
    UINT cp = AreFileApisANSI() ? CP_ACP : CP_OEMCP;
    if (!name) { SetLastError(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    if (pipe_name_w(name, pn) && arena())
        return open_client(pn, access, sa);         /* M5: checked against the pipe's own descriptor there */
    {   /* M5 S2: through a sandbox broker's patched NtCreateFile (ntroute_ext.c) */
        int kex_ntroute_createfile(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE, HANDLE *); HANDLE rh;
        if (kex_ntroute_createfile(name, access, share, sa, disp, flags, templ, &rh)) return rh; }
    { BOOL kex_tok_file_ok(const char *, LPCWSTR, DWORD, DWORD); if (!kex_tok_file_ok(NULL, name, access, flags)) return INVALID_HANDLE_VALUE; }   /* M5 S1 (token_ext.c) */
    n = WideCharToMultiByte(cp, 0, name, -1, NULL, 0, NULL, NULL);
    if (n <= 0) { SetLastError(ERROR_INVALID_NAME); return INVALID_HANDLE_VALUE; }
    if (n > (int)sizeof(stack) && !(a = (char *)HeapAlloc(GetProcessHeap(), 0, n))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    WideCharToMultiByte(cp, 0, name, -1, a, n, NULL, NULL);
    h = create_file_a_kex(a, access, share, sa, disp, flags, templ);
    le = GetLastError();
    /* build 190: on success NT always sets the last error - ERROR_ALREADY_EXISTS when CREATE_ALWAYS / OPEN_ALWAYS met an
     * existing file, otherwise 0. Windows 98 leaves the previous value: OneNote 2007 creates a test file in My Documents
     * (CREATE_NEW, success), then reads GetLastError and takes 2 / 3 as "folder not found" - it still held 2 from the
     * GetFileAttributesW that checked the file did not exist yet ("OneNote was unable to find your documents folder or
     * the folder was read-only", proven with KexNG\FileTrace: CreateFileW r 000000b0 e=2). */
    /* build 191: ERROR_ALREADY_EXISTS only for CREATE_ALWAYS / OPEN_ALWAYS (an existing file was overwritten / opened);
     * Windows 98 can leave a stale 183 after a CREATE_NEW or OPEN_EXISTING success, and OneNote's unique-file loop then
     * took its new file as "exists" and threw CFileSystemException(ERROR_FILE_EXISTS) on a worker thread. */
    if (h != INVALID_HANDLE_VALUE && (le != ERROR_ALREADY_EXISTS || (disp != CREATE_ALWAYS && disp != OPEN_ALWAYS))) le = 0;
    /* build 51: also "not found" when the program wanted to CREATE the file (a missing folder) */
    if (h == INVALID_HANDLE_VALUE && ((le != ERROR_FILE_NOT_FOUND && le != ERROR_PATH_NOT_FOUND && le != ERROR_FILE_EXISTS && le != ERROR_ALREADY_EXISTS) ||
                                      ((le == ERROR_FILE_NOT_FOUND || le == ERROR_PATH_NOT_FOUND) && disp != OPEN_EXISTING && disp != TRUNCATE_EXISTING)))
    { void kex_filefail(const char *api, const char *path, DWORD err, DWORD a, DWORD b); kex_filefail("CreateFileW (access, share | disposition << 24)", a, le, access, share | (disp << 24)); }
    { void kex_fpath_note(HANDLE h, LPCSTR name); BOOL kex_dir_is(HANDLE h); if (h != INVALID_HANDLE_VALUE && !kex_dir_is(h)) kex_fpath_note(h, a); }
    { void kex_sd_opened(HANDLE h, const char *path, DWORD share, DWORD flags); if (h != INVALID_HANDLE_VALUE) kex_sd_opened(h, a, share, flags); }   /* build 147 */
    { void kex_sd_created(const char *path, DWORD access, DWORD disp); if (h != INVALID_HANDLE_VALUE) kex_sd_created(a, access, disp); }   /* build 152 */
    { void kex_dl_note(const char *api, const char *path, BOOL ok, DWORD err, DWORD x); kex_dl_note("CreateFileW", a, h != INVALID_HANDLE_VALUE, le, disp); }
    kex_async_opened(h, flags); kex_fview_file_opened(h, access);                      /* fview_ext.c */
    if (a != stack) HeapFree(GetProcessHeap(), 0, a);
    SetLastError(le);
    return h;
}

/* Build 85: Windows 98 has no positional file I/O (OVERLAPPED offsets on disk files), so an NT read/write "at
 * offset X" is done here as SetFilePointer + ReadFile/WriteFile. Those two steps were not atomic: Chromium reads
 * one file handle from several threads at once (disk cache, extension and script files) and a second thread could
 * move the file pointer between the seek and the read - the read then returned bytes from the wrong place
 * (build 84 log: "SyntaxError: Invalid or unexpected token" / "Unexpected EOF" in scripts that are valid,
 * uBlock Origin Lite's background.js unreadable). Every seek+I/O pair on a handle now runs under a lock
 * chosen by the handle value (32 locks; handles that share a lock just wait for each other). */
#define FPOS_LOCKS 32
static CRITICAL_SECTION g_fpos[FPOS_LOCKS];
static volatile LONG g_fpos_state, g_fpos_busy[FPOS_LOCKS], g_fpos_contended;
/* Build 99: the lock is chosen by the FILE OBJECT, not the handle value. A DuplicateHandle copy (Chromium's
 * base::File::Duplicate) is another handle to the same Windows 98 file object and so shares its one file pointer;
 * keyed by handle value the two copies took different locks and a seek on one could land between the seek and the
 * read of the other. Which lock a thread took is remembered (per thread, nested) so unlock never has to look the
 * handle up again (it may have been closed meanwhile). */
BYTE *kex_k32_object(HANDLE h, int type);            /* chrome_ext.c */
#define K32OBJ_FILE_ 8
/* Build 102: ONE lock for every disk file. kextest (builds 99, 101) still read the wrong bytes through a
 * DuplicateHandle copy - "read at 269800: word 0 holds 160092" - with the file pointer where it should be
 * afterwards: on Windows 98 a duplicated file handle is not (always) the same K32 object, yet both reach the same
 * file underneath, so two locks let two reads of the same file run at once. There is no reliable way to tell from
 * a handle which other handles share its file, so all seek+read/write pairs on disk files are serialised. One disk,
 * one CPU: nothing is lost. */
static int fpos_ix(HANDLE h)
{
    (void)h; (void)kex_k32_object; return 0;
}
#define FPOS_HELD 256
static struct { DWORD tid; int ix; } g_held[FPOS_HELD];
static volatile LONG g_held_lk;
static void held_push(int i)
{
    DWORD me = GetCurrentThreadId(); int k;
    kex_spin_acquire(&g_held_lk);
    for (k = 0; k < FPOS_HELD; k++) if (!g_held[k].tid) { g_held[k].tid = me; g_held[k].ix = i; break; }
    InterlockedExchange(&g_held_lk, 0);
}
static int held_pop(void)
{
    DWORD me = GetCurrentThreadId(); int k, last = -1, i = -1;
    kex_spin_acquire(&g_held_lk);
    for (k = 0; k < FPOS_HELD; k++) if (g_held[k].tid == me) last = k;   /* the innermost = the last one pushed */
    if (last >= 0) { i = g_held[last].ix; g_held[last].tid = 0; }
    InterlockedExchange(&g_held_lk, 0);
    return i;
}
void kex_fpos_lock(HANDLE h)
{
    int i = fpos_ix(h);
    if (g_fpos_state != 2) {
        if (InterlockedCompareExchange(&g_fpos_state, 1, 0) == 0) {
            int k; for (k = 0; k < FPOS_LOCKS; k++) InitializeCriticalSection(&g_fpos[k]);
            InterlockedExchange(&g_fpos_state, 2);
        } else while (g_fpos_state != 2) Sleep(0);
    }
    if (InterlockedIncrement(&g_fpos_busy[i]) > 1) {       /* someone else is between seek and I/O on this lock */
        LONG n = InterlockedIncrement(&g_fpos_contended);
        if (n <= 5 || n == 100 || n == 1000) {
            void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
            kex_crashnote("positional file I/O: another thread was using the same file lock at once (handle, times so far)",
                          (DWORD)(ULONG_PTR)h, (DWORD)n, 0, 0);
        }
    }
    EnterCriticalSection(&g_fpos[i]);
    held_push(i);
}
void kex_fpos_unlock(HANDLE h)
{
    int i = held_pop();
    if (i < 0) i = fpos_ix(h);                             /* table full when it was taken (not expected) */
    LeaveCriticalSection(&g_fpos[i]);
    InterlockedDecrement(&g_fpos_busy[i]);
}

/* build 218: handles opened with FILE_FLAG_OVERLAPPED, and copies of them. NT does not touch their file pointer when it reads or writes at an offset;
 * Windows 98 has no such call, so kexnt moves the pointer, which all copies of the handle share. Outlook 2010 sets the pointer of its mail file to the
 * new size and calls SetEndOfFile while another thread writes mails through a copy: the file was cut in the middle of the mails (trace: all 513
 * writes behind the cut lost, all 545 others there; probes/growrace.c). The pointer is put back now after each such transfer, moving
 * it waits for a transfer under way, and SetEndOfFile is one step (fview_ext.c). One bit per handle value. */
static volatile LONG g_async[2048];                    /* handles up to 40000h */
static void async_set(HANDLE h, BOOL on)
{
    DWORD v = (DWORD)(ULONG_PTR)h >> 2; LONG o, b;
    if (v >= sizeof(g_async) * 8) return;
    b = (LONG)(1UL << (v & 31));
    do o = g_async[v >> 5]; while (InterlockedCompareExchange(&g_async[v >> 5], on ? o | b : o & ~b, o) != o);
}
BOOL kex_async_file(HANDLE h) { DWORD v = (DWORD)(ULONG_PTR)h >> 2; return v < sizeof(g_async) * 8 && ((g_async[v >> 5] >> (v & 31)) & 1); }
void kex_async_opened(HANDLE h, DWORD flags) { async_set(h, (flags & FILE_FLAG_OVERLAPPED) != 0); }
void kex_async_copy(HANDLE from, HANDLE to) { async_set(to, kex_async_file(from)); }       /* shm_ext.c DuplicateHandle */
void kex_async_close(HANDLE h) { if (kex_async_file(h)) async_set(h, FALSE); }             /* sec_ext.c CloseHandle */
DWORD KEXAPI kex_SetFilePointer(HANDLE h, LONG lo, PLONG hi, DWORD how)
{
    DWORD r, e;
    if (!kex_async_file(h)) return SetFilePointer(h, lo, hi, how);
    kex_fpos_lock(h); r = SetFilePointer(h, lo, hi, how); e = GetLastError(); kex_fpos_unlock(h); SetLastError(e);
    return r;
}
/* Not through KernelEx's own SetFilePointerEx: it turns every error into 87. Windows 98's SetFilePointer gives NT's 131 (ERROR_NEGATIVE_SEEK)
 * for a place before the start, and Microsoft's C runtime needs it: fopen("w+", "r+", "a+") looks at the last byte of the file and takes any
 * other error as its own. No modern program could make an empty text file that way (Steam: "Failed to save package manifest"; probes/negseek.c). */
BOOL KEXAPI kex_SetFilePointerEx(HANDLE h, LARGE_INTEGER to, PLARGE_INTEGER now, DWORD how)
{
    BOOL r, a = kex_async_file(h); DWORD e = GetLastError(), lo; LONG hi = to.HighPart;
    if (a) kex_fpos_lock(h);
    SetLastError(NO_ERROR); lo = SetFilePointer(h, (LONG)to.LowPart, &hi, how);
    r = lo != INVALID_SET_FILE_POINTER || GetLastError() == NO_ERROR; if (!r) e = GetLastError();
    if (r && now) { now->LowPart = lo; now->HighPart = hi; }
    if (a) kex_fpos_unlock(h);
    SetLastError(e); return r;
}
/* around a transfer at an offset, under the lock */
static DWORD async_save(HANDLE h, LONG *hi) { *hi = 0; return kex_async_file(h) ? SetFilePointer(h, 0, hi, FILE_CURRENT) : INVALID_SET_FILE_POINTER; }
static void async_back(HANDLE h, DWORD lo, LONG hi) { DWORD e = GetLastError(); if (lo != INVALID_SET_FILE_POINTER) SetFilePointer(h, (LONG)lo, &hi, FILE_BEGIN); SetLastError(e); }

/* Build 99: proof, not assumption. After every emulated read/write at an offset (still under the lock) the file
 * pointer must stand exactly at offset + bytes moved. If it does not, someone moved it while we were using it -
 * the bytes came from (or went to) the wrong place. Logged with the file's path. */
static void fpos_check(HANDLE h, DWORD off, DWORD offhi, DWORD moved, int write)
{
    LONG hi = 0; DWORD cur, le = GetLastError();
    static volatile LONG n;
    cur = SetFilePointer(h, 0, &hi, FILE_CURRENT);
    if ((cur == INVALID_SET_FILE_POINTER && GetLastError() != NO_ERROR) || (cur == off + moved && (DWORD)hi == offhi)) { SetLastError(le); return; }
    if (InterlockedIncrement(&n) <= 40) {
        void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d); void kex_crashlog_text(const char *s);
        BOOL kex_fpath_get(HANDLE h, char *buf, DWORD cb); char t[MAX_PATH + 16];
        kex_crashnote(write ? "positional file I/O: FILE POINTER MOVED BY SOMEONE ELSE during a write - data went to the wrong place (handle, offset, bytes, pointer after)"
                            : "positional file I/O: FILE POINTER MOVED BY SOMEONE ELSE during a read - data came from the wrong place (handle, offset, bytes, pointer after)",
                      (DWORD)(ULONG_PTR)h, off, moved, cur);
        lstrcpyA(t, "    file: "); if (!kex_fpath_get(h, t + 10, MAX_PATH)) lstrcpyA(t + 10, "(path unknown)");
        kex_crashlog_text(t);
    }
    SetLastError(le);
}
void kex_fpos_check(HANDLE h, DWORD off, DWORD offhi, DWORD moved, int write) { fpos_check(h, off, offhi, moved, write); }
static int is_disk(HANDLE h)
{
    DWORD le = GetLastError(); int d = GetFileType(h) == FILE_TYPE_DISK;
    SetLastError(le); return d;
}

/* Build 92: NT fills the space between a file's old end and a write (or SetEndOfFile, or a file mapping)
 * further out with zeros. Windows 98 does not: the new part of the file holds whatever was on the disk
 * before (SetEndOfFile on 9x: "the contents ... between the old end and the new end are not defined").
 * Chromium relies on the zeros - its metrics files (BrowserMetrics .pma: "Corruption detected in
 * shared-memory segment", build 91 log) and disk cache entries are made by growing a file and then filling
 * parts of it. Old disk contents inside them read back as garbage (scripts: "SyntaxError: Invalid or
 * unexpected token" at line 1, build 91 log, every discord.com script and uBlock's background.js).
 * kex_zero_gap: if (lo,hi) is past the end of the disk file h, write zeros from the end up to it.
 * The caller holds kex_fpos_lock(h). The file pointer is left at (lo,hi) when it returns 1. */
static const BYTE g_zeros[16384];
static volatile LONG g_zero_notes;
int kex_zero_gap(HANDLE h, DWORD lo, DWORD hi)
{
    DWORD shi = 0, size, gap, le = GetLastError();
    if (hi) return 0;                                     /* FAT32: 4 GB files at most */
    if (GetFileType(h) != FILE_TYPE_DISK) { SetLastError(le); return 0; }
    size = GetFileSize(h, &shi);
    if ((size == 0xFFFFFFFF && GetLastError() != NO_ERROR) || shi || lo <= size) { SetLastError(le); return 0; }
    gap = lo - size;
    {   LONG n = InterlockedIncrement(&g_zero_notes);
        if (n <= 6 || n == 100 || n == 1000 || n == 10000) {
            void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
            kex_crashnote("file grown: the new part filled with zeros as on NT (handle, old size, new size, times so far)",
                          (DWORD)(ULONG_PTR)h, size, lo, (DWORD)n);
        }
    }
    if (gap > (256u << 20)) { SetLastError(le); return 0; }    /* not a real case: leave it to Windows */
    if (SetFilePointer(h, (LONG)size, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER) { SetLastError(le); return 0; }
    while (gap) {
        DWORD w = gap > sizeof(g_zeros) ? sizeof(g_zeros) : gap, put = 0;
        if (!WriteFile(h, g_zeros, w, &put, NULL) || !put) break;
        if (kex_fview_any()) kex_fview_written(h, g_zeros, put, lo - gap, 0);
        gap -= put;
    }
    SetFilePointer(h, (LONG)lo, NULL, FILE_BEGIN);
    SetLastError(le);
    return 1;
}
/* the same at the file pointer (sequential writes after a seek past the end, SetEndOfFile) */
void kex_zero_to_pos(HANDLE h)
{
    LONG hi = 0; DWORD lo, le = GetLastError();
    if (GetFileType(h) != FILE_TYPE_DISK) { SetLastError(le); return; }
    kex_fpos_lock(h);
    lo = SetFilePointer(h, 0, &hi, FILE_CURRENT);
    if (lo != INVALID_SET_FILE_POINTER || GetLastError() == NO_ERROR) kex_zero_gap(h, lo, (DWORD)hi);
    kex_fpos_unlock(h);
    SetLastError(le);
}

/* KernelEx 4.5 ReadFile_fix / WriteFile_fix for ordinary handles: Win98 rejects OVERLAPPED on disk files,
 * so seek to the requested offset, do it synchronously and complete the OVERLAPPED. */
/* build 168 (W2): an event handle used for ReadFile/WriteFile that is no pipe end (any more) - Mojo then sees its channel
 * as disconnected. Which handle, which object, and whether any slot still knows that object as an end (state). */
static void note_not_end(const char *op, HANDLE h)
{
    static LONG k; BYTE *obj = kex_k32_object(h, K32_EVENT); int i, st = -1, sd = -1; char t[200];
    cr_note(5, -1, (DWORD)(ULONG_PTR)h, (DWORD)(ULONG_PTR)obj, 0);
    if (InterlockedIncrement(&k) > 30) return;
    if (obj && g_ar) for (i = 0; i < NP_MAX; i++) {
        NPI *p = &g_ar->inst[i];
        if (p->srv_obj == (DWORD)obj) { st = p->state; sd = 0; break; }
        if (p->cli_obj == (DWORD)obj) { st = p->state; sd = 1; break; }
    }
    lstrcpyA(t, "pipe: "); lstrcatA(t, op);
    lstrcatA(t, " on an event handle that is no pipe end -> ERROR_PIPE_NOT_CONNECTED (handle, object, slot state or -1, side)");
    kex_crashnote(t, (DWORD)(ULONG_PTR)h, (DWORD)(ULONG_PTR)obj, (DWORD)st, (DWORD)sd);
}

/* build 214: large transfers whose memory address and file position do not match modulo 4. Windows 98 moves the whole sectors
 * of a request straight between the program's memory and the disk; when those sectors then start at an address that is not a
 * multiple of 4 the disk driver cannot use DMA and works in pieces of about 1 KB by programmed I/O. Measured with probe
 * randcopy.c (64 KB blocks): 14-90 MB/s when they match, 1.3-1.6 MB/s when the file position is odd, 0.2 MB/s after a while
 * (rep outsw in ESDI_506). Windows Installer 2.0 copies a patch file with a block of 0xDD7B bytes in between, so the rest of
 * Office 2010 SP2's 631 MB patch went at that speed: 45 minutes with setup's progress bar full. Such a transfer goes through
 * a buffer that starts at the file position's offset within a page. h's position lock is held by the caller. */
#define RWB 0x10000U
static BYTE *g_rwb; static volatile LONG g_rwlk;
static BOOL disk_rw(HANDLE h, BYTE *buf, DWORD n, LPDWORD got, int wr)
{
    DWORD pos, done = 0, e = GetLastError(); LONG hi = 0; BYTE *b; BOOL r = TRUE;
    if (n < 0x2000 || !got) goto direct;
    pos = SetFilePointer(h, 0, &hi, FILE_CURRENT);
    if (pos == INVALID_SET_FILE_POINTER || !((pos - (DWORD)(ULONG_PTR)buf) & 3)) goto direct;
    if (wr ? IsBadReadPtr(buf, n) : IsBadWritePtr(buf, n)) goto direct;      /* Windows reports a bad buffer itself */
    if (InterlockedExchange((LONG *)&g_rwlk, 1)) goto direct;                /* another thread is using it: only slower */
    if (!g_rwb) g_rwb = (BYTE *)VirtualAlloc(NULL, RWB + 0x1000, MEM_COMMIT, PAGE_READWRITE);
    if (!g_rwb) { InterlockedExchange((LONG *)&g_rwlk, 0); goto direct; }
    SetLastError(e);
    while (done < n) {
        DWORD k = n - done, m = 0;
        if (k > RWB) k = RWB;
        b = g_rwb + ((pos + done) & 0xFFF);
        if (wr) memcpy(b, buf + done, k);
        r = wr ? WriteFile(h, b, k, &m, NULL) : ReadFile(h, b, k, &m, NULL);
        if (m > k) m = 0;
        if (!wr && m) memcpy(buf + done, b, m);
        done += m;
        if (!r || m < k) break;
    }
    e = GetLastError(); InterlockedExchange((LONG *)&g_rwlk, 0); SetLastError(e);
    *got = done;
    return r;
direct:
    SetLastError(e);
    return wr ? WriteFile(h, buf, n, got, NULL) : ReadFile(h, buf, n, got, NULL);
}
BOOL KEXAPI kex_ReadFile_0(HANDLE h, LPVOID buf, DWORD n, LPDWORD got, LPOVERLAPPED ov)
{
    DWORD le = GetLastError();
    if (is_event_handle(h) && arena()) {
        int side, slot;
        lock(); slot = find_end(h, &side); unlock();
        if (slot >= 0) return pipe_read(h, slot, side, (BYTE *)buf, n, got, ov, 0, 0);
        note_not_end("ReadFile", h);
        SetLastError(ERROR_PIPE_NOT_CONNECTED);          /* a disconnected client end */
        return FALSE;
    }
    if (!ov && is_disk(h)) {                             /* build 99: a sequential read may not split a seek+read pair */
        BOOL r; kex_fpos_lock(h); r = disk_rw(h, (BYTE *)buf, n, got, 0);
        { DWORD e = GetLastError(); kex_fpos_unlock(h); SetLastError(e); }
        return r;
    }
    if (ReadFile(h, buf, n, got, ov)) {
        if (ov) kex_iocp_done(h, ov, got ? *got : (DWORD)ov->InternalHigh, 0, TRUE);
        return TRUE;
    }
    if (ov && GetLastError() == ERROR_INVALID_PARAMETER) {
        LONG high = (LONG)ov->OffsetHigh, phi; BOOL r; DWORD plo;
        kex_fpos_lock(h);
        plo = async_save(h, &phi);
        SetLastError(le);
        if (SetFilePointer(h, ov->Offset, &high, FILE_BEGIN) == INVALID_SET_FILE_POINTER && GetLastError() != NO_ERROR) {
            le = GetLastError(); async_back(h, plo, phi); kex_fpos_unlock(h); SetLastError(le);
            return FALSE;
        }
        if (ov->hEvent) ResetEvent(ov->hEvent);
        ov->Internal = S_PENDING_K; ov->InternalHigh = 0;
        r = disk_rw(h, (BYTE *)buf, n, (LPDWORD)&ov->InternalHigh, 0);
        le = GetLastError();
        if (r) fpos_check(h, ov->Offset, ov->OffsetHigh, (DWORD)ov->InternalHigh, 0);
        async_back(h, plo, phi);
        kex_fpos_unlock(h);
        ov->Internal = 0;
        if (ov->hEvent) SetEvent(ov->hEvent);
        if (r) kex_iocp_done(h, ov, (DWORD)ov->InternalHigh, 0, TRUE);   /* completion port packet, as on NT */
        SetLastError(le);
        if (got) *got = (DWORD)ov->InternalHigh;
        return r;
    }
    return FALSE;
}

BOOL KEXAPI kex_WriteFile_0(HANDLE h, LPCVOID buf, DWORD n, LPDWORD put, LPOVERLAPPED ov)
{
    DWORD le = GetLastError();
    if (is_event_handle(h) && arena()) {
        int side, slot;
        lock(); slot = find_end(h, &side); unlock();
        if (slot >= 0) return pipe_write(h, slot, side, (const BYTE *)buf, n, put, ov);
        note_not_end("WriteFile", h);
        SetLastError(ERROR_PIPE_NOT_CONNECTED);
        return FALSE;
    }
    if (!ov && is_disk(h)) {                             /* build 99: zero-fill + write as one step under the lock */
        BOOL r; kex_fpos_lock(h);
        kex_zero_to_pos(h);                              /* build 92 */
        r = disk_rw(h, (BYTE *)buf, n, put, 1);
        { DWORD e = GetLastError(); kex_fpos_unlock(h); SetLastError(e); }
        if (r) file_written(h, (const BYTE *)buf, put ? *put : n, NULL);
        return r;
    }
    if (WriteFile(h, buf, n, put, ov)) {
        if (ov) kex_iocp_done(h, ov, put ? *put : (DWORD)ov->InternalHigh, 0, TRUE);
        file_written(h, (const BYTE *)buf, put ? *put : n, ov);
        return TRUE;
    }
    if (ov && GetLastError() == ERROR_INVALID_PARAMETER) {
        LONG high = (LONG)ov->OffsetHigh, phi; BOOL r; DWORD pos, plo;
        /* Offset and OffsetHigh both 0xFFFFFFFF = "write at the end of the file" (documented for WriteFile). Java's
         * append mode (FileOutputStream(f, true), FileWriter(f, true)) writes that way; taken as a position it failed
         * with "The parameter is incorrect" and the file stayed empty. */
        BOOL append = ov->Offset == 0xFFFFFFFF && ov->OffsetHigh == 0xFFFFFFFF;
        OVERLAPPED at = *ov;                            /* where the data really goes; the program's structure keeps its -1 */
        kex_fpos_lock(h);
        plo = async_save(h, &phi);
        SetLastError(le);
        if (append) high = 0;
        else kex_zero_gap(h, ov->Offset, ov->OffsetHigh);    /* build 92: a write past the end - zeros in between */
        SetLastError(NO_ERROR);
        pos = SetFilePointer(h, append ? 0 : (LONG)ov->Offset, &high, append ? FILE_END : FILE_BEGIN);
        if (pos == INVALID_SET_FILE_POINTER && GetLastError() != NO_ERROR) {
            le = GetLastError(); async_back(h, plo, phi); kex_fpos_unlock(h); SetLastError(le);
            return FALSE;
        }
        at.Offset = pos; at.OffsetHigh = (DWORD)high;
        if (ov->hEvent) ResetEvent(ov->hEvent);
        ov->Internal = S_PENDING_K; ov->InternalHigh = 0;
        r = disk_rw(h, (BYTE *)buf, n, (LPDWORD)&ov->InternalHigh, 1);
        le = GetLastError();
        if (r) fpos_check(h, at.Offset, at.OffsetHigh, (DWORD)ov->InternalHigh, 1);
        async_back(h, plo, phi);
        kex_fpos_unlock(h);
        ov->Internal = 0;
        if (ov->hEvent) SetEvent(ov->hEvent);
        if (r) kex_iocp_done(h, ov, (DWORD)ov->InternalHigh, 0, TRUE);   /* completion port packet, as on NT */
        if (r) file_written(h, (const BYTE *)buf, (DWORD)ov->InternalHigh, &at);
        SetLastError(le);
        if (put) *put = (DWORD)ov->InternalHigh;
        return r;
    }
    return FALSE;
}

BOOL KEXAPI kex_GetOverlappedResult_0(HANDLE h, LPOVERLAPPED ov, LPDWORD n, BOOL wait)
{
    DWORD st;
    if (!is_event_handle(h)) {
        /* build 190: Windows 98 has no overlapped I/O on disk files - kexnt's ReadFile/WriteFile above (and LockFileEx)
         * do those calls synchronously and fill in the OVERLAPPED as NT does (Internal = status, InternalHigh = bytes).
         * Windows 98's GetOverlappedResult then refuses the file handle: FALSE, error 6, measured with KexNG\FileTrace
         * after Outlook 2007's MSPST32 wrote its new .pst header (WriteFile TRUE, 0x200 bytes; GetOverlappedResult
         * FALSE, e=6, OVERLAPPED 0/0x200). Outlook took that as a failed write and deleted the new mail file
         * ("Properties for this information service must be defined prior to use"). For a disk file the answer is
         * in the OVERLAPPED itself. */
        DWORD le = GetLastError(), e; BOOL kex_dir_is(HANDLE h);
        if (ov && kex_dir_is(h)) e = ERROR_INVALID_HANDLE;   /* kexnt's directory handles: ReadDirectoryChangesW is ours too */
        else {
            if (GetOverlappedResult(h, ov, n, wait)) return TRUE;
            e = GetLastError();
            if (!ov || e != ERROR_INVALID_HANDLE || GetFileType(h) != FILE_TYPE_DISK) { SetLastError(e); return FALSE; }
        }
        while ((st = (DWORD)ov->Internal) == S_PENDING_K) {
            if (!wait) { SetLastError(ERROR_IO_INCOMPLETE); return FALSE; }
            WaitForSingleObject(ov->hEvent ? ov->hEvent : h, 50);
        }
        if (n) *n = (DWORD)ov->InternalHigh;
        if (st == S_OK_K) { SetLastError(le); return TRUE; }
        SetLastError(status_to_err(st));
        return FALSE;
    }
    if (!ov) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    while ((st = (DWORD)ov->Internal) == S_PENDING_K) {
        if (!wait) { cr_note(4, -1, (DWORD)(ULONG_PTR)ov, ERROR_IO_INCOMPLETE, 0); SetLastError(ERROR_IO_INCOMPLETE); return FALSE; }
        WaitForSingleObject(ov->hEvent ? ov->hEvent : h, 50);
    }
    if (n) *n = (DWORD)ov->InternalHigh;
    if (st == S_OK_K) return TRUE;
    cr_note(4, -1, (DWORD)(ULONG_PTR)ov, status_to_err(st), (DWORD)ov->InternalHigh);
    SetLastError(status_to_err(st));
    return FALSE;
}

/* 2026-12-20: CloseHandle of a pipe end with requests still queued on it (sec_ext.c, before the handle's completion
 * port association is dropped). NT ends them with STATUS_CANCELLED and still queues their packets to the port. Here
 * the worker used to end them only after the close - kex_iocp_done2 then found no association and the packet was lost
 * (and the worker signalled the closed handle value). Gecko's Channel::ChannelImpl::Close() (Mypal 78) does
 * CancelIo + CloseHandle and then waits INFINITE on the port for the cancelled read: every content process's
 * "Chrome_ChildThread" hung there when it closed its PProfiler channel at shutdown, so FinishShutdown was never sent
 * and the parent killed the tabs after 20 s (KEXHANG dumps + pipe ring, real PC). Now they are ended here, while the
 * handle and its association still exist. A duplicate of the end would keep the request going on NT; kexnt ties
 * requests and completion packets to the handle value, so ending them with that handle is the only way they reach
 * the program. */
/* ends the requests before it returns: Firefox's crashhelper.exe asks CancelIoEx, does not wait when the request has no event, and
 * frees the OVERLAPPED. NT has written the status by then; the worker here wrote it later, into the free heap block (2026-12-29). */
static int cancel_ops(HANDLE h, LPOVERLAPPED ov)
{
    OP **pp, *o, *dead = NULL; int n = 0, sl = -1;
    if (!g_ops_cs_ok || !g_ops || !g_ar) return 0;
    lock();                                       /* lock order everywhere: arena mutex, then g_ops_cs */
    CS_IN(g_ops_cs);
    for (pp = &g_ops; (o = *pp) != NULL; ) {
        if (o->h == h && (!ov || o->ov == ov)) { sl = o->slot; complete(o, S_CANCELLED_K); *pp = o->next; unwant(sl, o->side); o->next = dead; dead = o; n++; }
        else pp = &o->next;
    }
    CS_OUT(g_ops_cs);
    unlock();
    if (n) { ops_free(dead); changed(sl); }
    return n;
}
void kex_pipe_close_ops(HANDLE h)
{
    if (is_event_handle(h)) cancel_ops(h, NULL);
}

/* build 183: ReadFileEx / WriteFileEx on our pipe ends. Qt 5.15 (QWindowsPipeReader/Writer, so QProcess) reads child
 * output only this way: ReadFileEx + an alertable wait. Win98's own ReadFileEx on the event handle that is our pipe end
 * fails with ERROR_ACCESS_DENIED (probe qpipe.c), Qt took that as end of output, and Prism Launcher got empty stdout from
 * every Java it checked ("No versions are currently available"). Now the request runs as an overlapped read/write on an
 * OVERLAPPED of our own; a waiter thread sees it finish, copies the result into the program's OVERLAPPED and queues the
 * completion routine to the calling thread (QueueUserAPC), which runs it in its next alertable wait, as on NT. */
typedef struct exr {
    struct exr *next;
    OVERLAPPED in;                              /* ours: the event the worker signals */
    LPOVERLAPPED user; LPOVERLAPPED_COMPLETION_ROUTINE cr;
    HANDLE h, thr;
} EXR;
static EXR *g_exr;                              /* pending, guarded by g_exr_cs */
static CRITICAL_SECTION g_exr_cs;
static HANDLE g_exr_wake;
static volatile LONG g_exr_init;

static VOID CALLBACK exr_apc(ULONG_PTR p)
{
    EXR *e = (EXR *)p; DWORD st = (DWORD)e->in.Internal, n = (DWORD)e->in.InternalHigh;
    LPOVERLAPPED_COMPLETION_ROUTINE cr = e->cr; LPOVERLAPPED u = e->user;
    CloseHandle(e->in.hEvent); CloseHandle(e->thr);
    HeapFree(GetProcessHeap(), 0, e);
    cr(st == S_OK_K ? 0 : status_to_err(st), n, u);
}

static DWORD WINAPI exr_waiter(LPVOID unused)
{
    for (;;) {
        HANDLE w[MAXIMUM_WAIT_OBJECTS]; int n = 1; EXR **pp, *e, *done = NULL;
        w[0] = g_exr_wake;
        EnterCriticalSection(&g_exr_cs);
        for (pp = &g_exr; (e = *pp) != NULL; ) {
            if (WaitForSingleObject(e->in.hEvent, 0) == WAIT_OBJECT_0 && (DWORD)e->in.Internal != S_PENDING_K) {
                *pp = e->next; e->next = done; done = e;
            } else {
                if (n < MAXIMUM_WAIT_OBJECTS) w[n++] = e->in.hEvent;
                pp = &e->next;
            }
        }
        LeaveCriticalSection(&g_exr_cs);
        while (done) {
            e = done; done = e->next;
            e->user->InternalHigh = e->in.InternalHigh; e->user->Internal = e->in.Internal;
            if (!QueueUserAPC(exr_apc, e->thr, (ULONG_PTR)e)) {   /* the thread is gone: nobody can run the routine */
                CloseHandle(e->in.hEvent); CloseHandle(e->thr); HeapFree(GetProcessHeap(), 0, e);
            }
        }
        WaitForMultipleObjects(n, w, FALSE, n == MAXIMUM_WAIT_OBJECTS ? 20 : INFINITE);
    }
    return 0;
}

static BOOL pipe_io_ex(BOOL wr, HANDLE h, LPVOID buf, DWORD n, LPOVERLAPPED ov, LPOVERLAPPED_COMPLETION_ROUTINE cr)
{
    EXR *e; BOOL r; DWORD err;
    if (!ov || !cr) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!g_exr_init) {
        kex_spin_acquire((volatile LONG *)&g_init_lock);
        if (!g_exr_init) {
            DWORD tid;
            InitializeCriticalSection(&g_exr_cs);
            g_exr_wake = CreateEventA(NULL, FALSE, FALSE, NULL);
            CloseHandle(kex_service_thread(0x10000, exr_waiter, NULL, 0, &tid));
            g_exr_init = 1;
        }
        InterlockedExchange((LONG *)&g_init_lock, 0);
    }
    if (!(e = (EXR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(EXR)))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    e->user = ov; e->cr = cr; e->h = h;
    e->in.Offset = ov->Offset; e->in.OffsetHigh = ov->OffsetHigh;
    e->in.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!e->in.hEvent || !DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &e->thr, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
        err = GetLastError(); if (e->in.hEvent) CloseHandle(e->in.hEvent); HeapFree(GetProcessHeap(), 0, e); SetLastError(err); return FALSE;
    }
    ov->Internal = S_PENDING_K; ov->InternalHigh = 0;
    r = wr ? kex_WriteFile_0(h, buf, n, NULL, &e->in) : kex_ReadFile_0(h, buf, n, NULL, &e->in);
    err = GetLastError();
    if (!r && err != ERROR_IO_PENDING && err != ERROR_MORE_DATA) {   /* failed at once: no completion routine (NT) */
        ov->Internal = e->in.Internal;
        CloseHandle(e->in.hEvent); CloseHandle(e->thr); HeapFree(GetProcessHeap(), 0, e);
        SetLastError(err); return FALSE;
    }
    EnterCriticalSection(&g_exr_cs);
    e->next = g_exr; g_exr = e;
    LeaveCriticalSection(&g_exr_cs);
    SetEvent(g_exr_wake);
    SetLastError(ERROR_SUCCESS);
    return TRUE;
}

/* ... and on disk files: Windows 98 answers ERROR_NOT_SUPPORTED (50). The transfer is done at once (as every overlapped one here) and the
 * routine queued to the calling thread. Steam writes its downloads only this way: "Disk write failure" for every game (probes/filex.c).
 * hEvent belongs to the program in these two calls and is not touched. */
typedef struct { LPOVERLAPPED user; LPOVERLAPPED_COMPLETION_ROUTINE cr; DWORD n; } DXR;
static VOID CALLBACK dxr_apc(ULONG_PTR p) { DXR d = *(DXR *)p; HeapFree(GetProcessHeap(), 0, (void *)p); d.cr(0, d.n, d.user); }
static BOOL disk_io_ex(BOOL wr, HANDLE h, LPVOID buf, DWORD n, LPOVERLAPPED ov, LPOVERLAPPED_COMPLETION_ROUTINE cr)
{
    OVERLAPPED in; DXR *d; HANDLE t; DWORD e; BOOL r;
    if (!ov || !cr) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!(d = (DXR *)HeapAlloc(GetProcessHeap(), 0, sizeof(*d)))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &t, 0, FALSE, DUPLICATE_SAME_ACCESS)) { e = GetLastError(); HeapFree(GetProcessHeap(), 0, d); SetLastError(e); return FALSE; }
    ZeroMemory(&in, sizeof(in)); in.Offset = ov->Offset; in.OffsetHigh = ov->OffsetHigh;
    r = wr ? kex_WriteFile_0(h, buf, n, NULL, &in) : kex_ReadFile_0(h, buf, n, NULL, &in); e = r ? 0 : GetLastError();
    if (r && !wr && n && !in.InternalHigh) { r = FALSE; e = ERROR_HANDLE_EOF; }
    ov->InternalHigh = r ? in.InternalHigh : 0; ov->Internal = r ? 0 : e == ERROR_HANDLE_EOF ? 0xC0000011UL : 0xC0000001UL;
    d->user = ov; d->cr = cr; d->n = (DWORD)in.InternalHigh;
    if (r && !QueueUserAPC(dxr_apc, t, (ULONG_PTR)d)) { r = FALSE; e = GetLastError(); }
    if (!r) HeapFree(GetProcessHeap(), 0, d);
    CloseHandle(t); SetLastError(e);
    return r;
}

BOOL KEXAPI kex_ReadFileEx(HANDLE h, LPVOID buf, DWORD n, LPOVERLAPPED ov, LPOVERLAPPED_COMPLETION_ROUTINE cr)
{
    if (is_event_handle(h) && arena()) return pipe_io_ex(FALSE, h, buf, n, ov, cr);
    if (is_disk(h)) return disk_io_ex(FALSE, h, buf, n, ov, cr);
    return ReadFileEx(h, buf, n, ov, cr);
}
BOOL KEXAPI kex_WriteFileEx(HANDLE h, LPCVOID buf, DWORD n, LPOVERLAPPED ov, LPOVERLAPPED_COMPLETION_ROUTINE cr)
{
    if (is_event_handle(h) && arena()) return pipe_io_ex(TRUE, h, (LPVOID)buf, n, ov, cr);
    if (is_disk(h)) return disk_io_ex(TRUE, h, (LPVOID)buf, n, ov, cr);
    return WriteFileEx(h, buf, n, ov, cr);
}
/* the request of ours behind a program's ReadFileEx/WriteFileEx OVERLAPPED, for CancelIoEx */
static LPOVERLAPPED exr_inner(HANDLE h, LPOVERLAPPED ov)
{
    EXR *e; LPOVERLAPPED in = NULL;
    if (!g_exr_init || !ov) return NULL;
    EnterCriticalSection(&g_exr_cs);
    for (e = g_exr; e; e = e->next) if (e->h == h && e->user == ov) { in = &e->in; break; }
    LeaveCriticalSection(&g_exr_cs);
    return in;
}

BOOL KEXAPI kex_CancelIo_0(HANDLE h)
{
    int kex_dir_cancel(HANDLE h);                /* build 190: directory watches (dirhandle_ext.c) */
    if (is_event_handle(h)) { cancel_ops(h, NULL); return TRUE; }
    if (kex_dir_cancel(h) >= 0) { SetLastError(0); return TRUE; }
    return CancelIo(h);
}

BOOL KEXAPI kex_CancelIoEx(HANDLE h, LPOVERLAPPED ov)
{
    if (is_event_handle(h)) {
        LPOVERLAPPED in = exr_inner(h, ov);
        if (cancel_ops(h, in ? in : ov)) return TRUE;
        SetLastError(ERROR_NOT_FOUND); return FALSE;
    }
    return CancelIo(h);                          /* 9x: no per-request cancel; cancel all on h */
}

/* name of one of our pipe ends ("crashpad_123", lower case, without \\.\pipe\) - for
 * GetFileInformationByHandleEx(FileNameInfo), which Crashpad's handler uses on its pipe (2026-11-02:
 * "exception_handler_server.cc:280 GetFileInformationByHandleEx: The network request is not supported") */
/* build 82 diagnostics (sec_ext.c CloseHandle, shm_ext.c DuplicateHandle): is h a pipe end of this process?
 * out: name; *server: 1 server end, 0 client end */
BOOL kex_pipe_end_info(HANDLE h, char *out, int cb, int *server)
{
    int side, slot; BOOL ok = FALSE;
    if (!g_ar || !is_event_handle(h)) return FALSE;
    lock(); slot = find_end(h, &side);
    if (slot >= 0) { lstrcpynA(out, g_ar->inst[slot].name, cb); *server = side == 0; ok = TRUE; }
    unlock();
    return ok;
}
/* build 189 diagnostics: why a handle is not one of our pipe ends (object lookup, and any slot - also a free one - that
 * names its event object) -> KEXCRASH. Google Chrome's crashpad handler could not name its inherited first pipe. */
void kex_pipe_why(HANDLE h)
{
    BYTE *obj = kex_k32_object(h, K32_EVENT); int i; char t[200];
    kex_crashnote("pipe lookup: handle, event object, lookup reason (0 = found), arena", (DWORD)(ULONG_PTR)h, (DWORD)obj,
                  obj ? 0 : kex_k32_object_why(h, K32_EVENT), (DWORD)(arena() != NULL));
    {   /* the raw Windows 98 handle table entry (PDB98+44h: count, then {flags, object} per handle) */
        BYTE *pdb; DWORD *t, i = (DWORD)(ULONG_PTR)h / 4, fl = 0, o = 0, ty = 0, cnt = 0;
        __asm__ volatile("movl %%fs:0x30, %0" : "=r"(pdb));
        if (pdb && !IsBadReadPtr(pdb + 0x44, 4) && (t = *(DWORD **)(pdb + 0x44)) && !IsBadReadPtr(t, 4)) {
            cnt = t[0];
            if (i < cnt && !IsBadReadPtr(&t[1 + 2 * i], 8)) {
                fl = t[1 + 2 * i]; o = t[2 + 2 * i];
                if (o && !IsBadReadPtr((void *)o, 1)) ty = *(BYTE *)o;
            }
        }
        kex_crashnote("pipe lookup: handle table entry (count, flags, object, object type)", cnt, fl, o, ty);
    }
    if (!obj || !arena()) return;
    for (i = 0; i < NP_MAX; i++) {
        NPI *p = &g_ar->inst[i];
        if (p->srv_obj == (DWORD)obj || p->cli_obj == (DWORD)obj) {
            lstrcpyA(t, "pipe lookup: a slot names this object (slot, state, server side, -) "); lstrcpynA(t + lstrlenA(t), p->name, 60);
            kex_crashnote(t, (DWORD)i, (DWORD)p->state, p->srv_obj == (DWORD)obj, 0);
        }
    }
}

BOOL kex_pipe_name(HANDLE h, char *out, int cb)
{
    int side, slot; BOOL ok = FALSE;
    if (!is_event_handle(h) || !arena()) return FALSE;
    lock(); slot = find_end(h, &side);
    if (slot >= 0) { lstrcpynA(out, g_ar->inst[slot].name, cb); ok = TRUE; }
    unlock();
    return ok;
}

/* build 190: kexnt's own handle checks (directory handles, pipe ends) left ERROR_INVALID_HANDLE (6) behind for an
 * ordinary file. Office 2007's MSO calls GetFileType right after CreateFile, and OneNote then reads GetLastError for
 * its My Documents write test: 6 -> "unable to find your documents folder or the folder was read-only" (gdbstub:
 * GetLastError = 6 at ONMAIN after the test file was created). The caller's last error is kept unless Windows' own
 * GetFileType reports a failure (FILE_TYPE_UNKNOWN with an error). */
DWORD KEXAPI kex_GetFileType(HANDLE h)
{
    DWORD le = GetLastError(), t;
    { BOOL kex_dir_is(HANDLE h); if (kex_dir_is(h)) { SetLastError(le); return FILE_TYPE_DISK; } }
    if (is_event_handle(h) && arena()) {
        int side, slot; lock(); slot = find_end(h, &side); unlock();
        if (slot >= 0) { SetLastError(le); return FILE_TYPE_PIPE; }
    }
    SetLastError(le);
    t = GetFileType(h);
    if (t != FILE_TYPE_UNKNOWN) SetLastError(le);
    return t;
}

BOOL KEXAPI kex_FlushFileBuffers_0(HANDLE h)
{
    if (is_event_handle(h) && arena()) {             /* pipes: wait until the peer has read everything */
        int side, slot; lock(); slot = find_end(h, &side); unlock();
        if (slot >= 0) {
            for (;;) {
                NPI *p; BOOL busy;
                lock(); p = &g_ar->inst[slot];
                busy = p->state == ST_CONNECTED && p->ring[!side].used && alive(p, slot, !side);
                unlock();
                if (!busy) return TRUE;
                nap();
            }
        }
    }
    return FlushFileBuffers(h);
}

/* build 121: CloseHandle of a pipe end (sec_ext.c). Before the close: which end it is. After a successful close: if
 * that end's name is gone (the last handle to its event closed), the slot forgets the event's address - Windows 98
 * hands that memory to the next object made, and a slot still holding it would claim that object as this pipe. */
BOOL kex_pipe_close_begin(HANDLE h, int *slot, int *side, DWORD *gen)
{
    int sd, sl;
    if (!g_ar || !is_event_handle(h)) return FALSE;
    lock(); sl = find_end(h, &sd);
    if (sl >= 0) { *slot = sl; *side = sd; *gen = end_gen(&g_ar->inst[sl], sd); }
    unlock();
    return sl >= 0;
}
void kex_pipe_close_end(int slot, int side, DWORD gen)
{
    NPI *p; BOOL gone = FALSE;
    if (!g_ar || slot < 0 || slot >= NP_MAX) return;
    lock(); p = &g_ar->inst[slot];
    if (p->state != ST_FREE && end_gen(p, side) == gen && !end_alive(slot, gen, side)) {
        if (side == 0) p->srv_obj = 0; else p->cli_obj = 0;
        gone = TRUE;
    }
    unlock();
    if (gone) changed(slot);
}


/* build 183: our pipe ends as a child's standard handles. Windows 98's CreateProcess passes STARTF_USESTDHANDLES handles
 * only when they are files, pipes or consoles of its own; our pipe end (an event) is inherited under the same value, but
 * the child's stdin/stdout/stderr slot is set to INVALID_HANDLE_VALUE, and SetStdHandle refuses an event (error 5) (probes qpipe.c + qpchild.c: child stdout ffffffff,
 * the inherited 0x24 valid). Qt's QProcess, so Prism Launcher's Java check, got no output from any child. The parent
 * starts such a child suspended and leaves the three values in a small named mapping "KXSTD<pid>"; kexnt in the child
 * (only programs kexnt runs in; 9x programs are not touched) keeps them before the program starts and answers
 * GetStdHandle / SetStdHandle for those slots. The mapping handle duplicated into the child keeps it alive until then; the child closes that copy. */
typedef struct { DWORD magic; HANDLE std[3]; HANDLE self; } KXSTD;
static HANDLE g_std[3];                         /* our pipe ends as stdin/stdout/stderr of this process */
#define KXSTD_MAGIC 0x4454534BUL
DWORD kex_pid_nt(DWORD real);
static void std_name(char *t, DWORD pid)
{
    static const char hx[] = "0123456789ABCDEF"; int i;
    lstrcpyA(t, "KXSTD"); pid = kex_pid_nt(pid);
    for (i = 0; i < 8; i++) t[5 + i] = hx[(pid >> (28 - 4 * i)) & 15];
    t[13] = 0;
}
static BOOL is_pipe_end(HANDLE h)
{
    int side, slot;
    if (!h || h == INVALID_HANDLE_VALUE || !is_event_handle(h) || !arena()) return FALSE;
    lock(); slot = find_end(h, &side); unlock();
    return slot >= 0;
}
/* before CreateProcess: does this start pass one of our pipe ends as a standard handle? */
BOOL kex_std_pipes(BOOL inherit, DWORD flags_si, HANDLE in, HANDLE out, HANDLE err)
{
    if (!inherit || !(flags_si & STARTF_USESTDHANDLES)) return FALSE;
    return is_pipe_end(in) || is_pipe_end(out) || is_pipe_end(err);
}
/* after CreateProcess (child still suspended; pid = the id Windows 98 gave it) */
void kex_std_pass(HANDLE proc, DWORD pid, HANDLE in, HANDLE out, HANDLE err)
{
    char nm[16]; HANDLE m; KXSTD *v;
    std_name(nm, pid);
    if (!(m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(KXSTD), nm))) return;
    if ((v = (KXSTD *)MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, sizeof(KXSTD))) != NULL) {
        v->std[0] = is_pipe_end(in) ? in : NULL;
        v->std[1] = is_pipe_end(out) ? out : NULL;
        v->std[2] = is_pipe_end(err) ? err : NULL;
        if (!DuplicateHandle(GetCurrentProcess(), m, proc, &v->self, 0, FALSE, DUPLICATE_SAME_ACCESS)) v->self = NULL;
        v->magic = KXSTD_MAGIC;
        kex_crashnote("child gets pipe ends as standard handles (child, stdin, stdout, stderr)", kex_pid_nt(pid), (DWORD)(ULONG_PTR)v->std[0], (DWORD)(ULONG_PTR)v->std[1], (DWORD)(ULONG_PTR)v->std[2]);
        UnmapViewOfFile(v);
    }
    CloseHandle(m);
}
/* in the child, at kexnt start-up */
void kex_std_adopt(void)
{
    char nm[16]; HANDLE m; KXSTD *v;
    std_name(nm, GetCurrentProcessId());
    if (!(m = OpenFileMappingA(FILE_MAP_WRITE, FALSE, nm))) return;
    if ((v = (KXSTD *)MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, sizeof(KXSTD))) != NULL) {
        if (v->magic == KXSTD_MAGIC) {
            int i; HANDLE self = v->self;
            for (i = 0; i < 3; i++) if (v->std[i]) g_std[i] = v->std[i];   /* Windows 98's SetStdHandle refuses events (5) */
            v->magic = 0;
            UnmapViewOfFile(v);
            if (self) CloseHandle(self);
        } else UnmapViewOfFile(v);
    }
    CloseHandle(m);
}

static int std_index(DWORD n)
{
    return n == STD_INPUT_HANDLE ? 0 : n == STD_OUTPUT_HANDLE ? 1 : n == STD_ERROR_HANDLE ? 2 : -1;
}
HANDLE KEXAPI kex_GetStdHandle(DWORD n)
{
    int i = std_index(n);
    if (i >= 0 && g_std[i]) return g_std[i];
    return GetStdHandle(n);
}
BOOL KEXAPI kex_SetStdHandle(DWORD n, HANDLE h)
{
    int i = std_index(n);
    if (i >= 0 && is_pipe_end(h)) { g_std[i] = h; return TRUE; }
    if (i >= 0) g_std[i] = NULL;
    return SetStdHandle(n, h);
}
