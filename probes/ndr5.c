/* ndr5.c - NDR5 [out file] [server|client]: RPC over ncalrpc with widl-generated stubs in the NT 5 format (stub
 * Version 0x50002, Oi2 header extensions - what MIDL 6 /robust writes, e.g. Office 2007's OSE interface).
 * Windows 98's RPCRT4 refuses such stubs (RPC_X_WRONG_STUB_VERSION 1829); kexnt translates them (rpc_ext.c).
 * No mode: server + client in this process (endpoint kexndr5a), then a second NDR5.EXE as server (kexndr5b) and
 * this one as its client.
 * Expected: every call returns the right values (1829 = RPC_X_WRONG_STUB_VERSION, the unpatched Windows 98 answer).
 * Build: widl --win32 -Oicf --prefix-server=s_ -h -c -s ndr5.idl
 *        i686-w64-mingw32-gcc -O2 -o NDR5.EXE ndr5.c ndr5_c.c ndr5_s.c -lrpcrt4
 *          -Wl,--major-subsystem-version,5,--minor-subsystem-version,1,--major-os-version,5 */
#include <windows.h>
#include <stdio.h>
#include <setjmp.h>
#include "ndr5.h"

static FILE *out;
#define P(...) do { fprintf(out, __VA_ARGS__); fflush(out); } while (0)

void *__RPC_USER MIDL_user_allocate(size_t n) { return HeapAlloc(GetProcessHeap(), 0, n); }
void __RPC_USER MIDL_user_free(void *p) { HeapFree(GetProcessHeap(), 0, p); }

LONG s_Ping(handle_t h, LONG x) { return x + 1; }
LONG s_Twice(handle_t h, LONG x, LONG *y) { *y = 2 * x; return 7; }
LONG s_StrLen(handle_t h, const WCHAR *s, LONG *n) { *n = lstrlenW(s); return s[0]; }
LONG s_Sum(handle_t h, LONG n, const LONG *a, LONG *s) { LONG i; *s = 0; for (i = 0; i < n; i++) *s += a[i]; return n; }
LONG s_Range(handle_t h, LONG v, LONG *w) { *w += v; return v; }
LONG s_Bogus(handle_t h, KN_BOGUS *b, LONG *total)
{ LONG i; *total = 1000 * lstrlenW(b->name) + 100000 * b->r; for (i = 0; i < b->n; i++) *total += b->a[i]; return b->n; }
LONG s_Conf(handle_t h, KN_CONF *c) { LONG i, t = 0; for (i = 0; i < c->n; i++) t += c->a[i]; return t; }
LONG s_Union(handle_t h, LONG k, KN_UNION *u) { return k == 1 ? u->l : k == 2 ? u->s : k == 3 ? u->b->n + u->b->r : -1; }
LONG s_Fill(handle_t h, LONG n, LONG *a, WCHAR *s) { LONG i; for (i = 0; i < n; i++) a[i] = i * i; lstrcpyW(s, L"filled"); return n; }

/* a minimal SEH frame (no compiler __try in gcc): an RPC failure is an exception */
typedef struct REG { struct REG *prev; void *handler; jmp_buf *jb; DWORD code; } REG;
static EXCEPTION_DISPOSITION __cdecl seh(EXCEPTION_RECORD *er, void *frame, CONTEXT *c, void *dc)
{
    REG *r = (REG *)frame;
    if (er->ExceptionFlags & 6) return ExceptionContinueSearch;   /* unwinding */
    r->code = er->ExceptionCode;
    longjmp(*r->jb, 1);
}
#define TRY(code) { jmp_buf jb; REG reg; reg.handler = (void *)seh; reg.jb = &jb; reg.code = 0; \
    __asm__ volatile("movl %%fs:0, %0" : "=r"(reg.prev)); __asm__ volatile("movl %0, %%fs:0" :: "r"(&reg) : "memory"); \
    if (!setjmp(jb)) {
#define EXCEPT(code) } __asm__ volatile("movl %0, %%fs:0" :: "r"(reg.prev) : "memory"); code = reg.code; }

#define CHK(c) ((c) ? "ok" : (bad++, "BAD"))
static int client(const char *who, const WCHAR *ep)
{
    RPC_WSTR sb = NULL; handle_t h = NULL; RPC_STATUS st; int bad = 0;
    LONG r, y, n, s, arr[4] = { 1, 2, 3, 4 }; DWORD code;
    st = RpcStringBindingComposeW(NULL, (RPC_WSTR)L"ncalrpc", NULL, (RPC_WSTR)ep, NULL, &sb);
    if (!st) st = RpcBindingFromStringBindingW(sb, &h);
    P("%s: bind %lu\n", who, st);
    if (st) return 1;
    r = y = n = s = -1;
    TRY(code) r = Ping(h, 41); EXCEPT(code) P("%s: Ping(41) = %ld exc %lu %s\n", who, r, code, r == 42 ? "ok" : "BAD"); bad += r != 42;
    TRY(code) r = Twice(h, 21, &y); EXCEPT(code) P("%s: Twice(21) = %ld y %ld exc %lu %s\n", who, r, y, code, r == 7 && y == 42 ? "ok" : "BAD"); bad += !(r == 7 && y == 42);
    TRY(code) r = StrLen(h, L"Office 2007", &n); EXCEPT(code) P("%s: StrLen = %ld n %ld exc %lu %s\n", who, r, n, code, r == 'O' && n == 11 ? "ok" : "BAD"); bad += !(r == 'O' && n == 11);
    r = -1;
    TRY(code) r = Sum(h, 4, arr, &s); EXCEPT(code) P("%s: Sum (size_is) = %ld s %ld exc %lu %s\n", who, r, s, code, CHK(r == 4 && s == 10));
    {
        LONG w = 5, tot = -1, fa[6] = { -1, -1, -1, -1, -1, -1 }; WCHAR fs[64] = L"?";
        KN_BOGUS b; KN_UNION u; KN_CONF *c = (KN_CONF *)HeapAlloc(GetProcessHeap(), 0, sizeof(LONG) * 4);
        b.n = 3; b.a = arr; b.name = (WCHAR *)L"abc"; b.r = 7;
        c->n = 3; c->a[0] = 10; c->a[1] = 20; c->a[2] = 30;
        r = -1; TRY(code) r = Range(h, 42, &w); EXCEPT(code) P("%s: Range(42) = %ld w %ld exc %lu %s\n", who, r, w, code, CHK(r == 42 && w == 47));
        r = -1; TRY(code) r = Range(h, 101, &w); EXCEPT(code) P("%s: Range(101, outside the range: NT refuses, 98 passes) = %ld exc %lu %s\n", who, r, code, CHK(r == 101 || code == 1783 || code == 0x6f7));
        r = -1; TRY(code) r = Bogus(h, &b, &tot); EXCEPT(code) P("%s: Bogus = %ld total %ld exc %lu %s\n", who, r, tot, code, CHK(r == 3 && tot == 703006));
        r = -1; TRY(code) r = Conf(h, c); EXCEPT(code) P("%s: Conf = %ld exc %lu %s\n", who, r, code, CHK(r == 60));
        u.l = 1234; r = -1; TRY(code) r = Union(h, 1, &u); EXCEPT(code) P("%s: Union(long) = %ld exc %lu %s\n", who, r, code, CHK(r == 1234));
        u.s = 77; r = -1; TRY(code) r = Union(h, 2, &u); EXCEPT(code) P("%s: Union(short) = %ld exc %lu %s\n", who, r, code, CHK(r == 77));
        u.b = &b; r = -1; TRY(code) r = Union(h, 3, &u); EXCEPT(code) P("%s: Union(struct) = %ld exc %lu %s\n", who, r, code, CHK(r == 10));
        r = -1; TRY(code) r = Fill(h, 6, fa, fs); EXCEPT(code) P("%s: Fill = %ld a5 %ld s %ls exc %lu %s\n", who, r, fa[5], fs, code, CHK(r == 6 && fa[5] == 25 && !lstrcmpW(fs, L"filled")));
    }
    r = -1;
    TRY(code) r = Ping(h, 1); EXCEPT(code) P("%s: Ping(1) after Sum = %ld exc %lu %s\n", who, r, code, r == 2 ? "ok" : "BAD"); bad += r != 2;
    RpcBindingFree(&h); RpcStringFreeW(&sb);
    return bad;
}

int main(int argc, char **argv)
{
    RPC_STATUS st; int bad = 0; const char *mode = argc > 2 ? argv[2] : "";
    out = argc > 1 ? fopen(argv[1], !strcmp(mode, "server") ? "a" : "w") : stdout;
    if (!out) return 9;
    if (!strcmp(mode, "client")) return client("2-process client", L"kexndr5b");
    st = RpcServerUseProtseqEpW((RPC_WSTR)L"ncalrpc", RPC_C_PROTSEQ_MAX_REQS_DEFAULT, (RPC_WSTR)(mode[0] ? L"kexndr5b" : L"kexndr5a"), NULL);
    if (!st) st = RpcServerRegisterIf(s_KexNdr5_v1_0_s_ifspec, NULL, NULL);
    if (!st) st = RpcServerListen(1, 20, TRUE);
    P("%s: server %lu\n", mode[0] ? mode : "1-process", st);
    if (!strcmp(mode, "server")) { Sleep(15000); return 0; }
    bad += client("1-process client", L"kexndr5a");
    RpcMgmtStopServerListening(NULL); RpcMgmtWaitServerListen(); RpcServerUnregisterIf(NULL, NULL, FALSE);
    {   /* second process as the server */
        char me[MAX_PATH], cmd[2 * MAX_PATH]; STARTUPINFOA si = { sizeof(si) }; PROCESS_INFORMATION pi;
        GetModuleFileNameA(NULL, me, MAX_PATH);
        fclose(out);
        sprintf(cmd, "\"%s\" %s server", me, argc > 1 ? argv[1] : "NUL");
        if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 8;
        Sleep(3000);
        out = argc > 1 ? fopen(argv[1], "a") : stdout;
        bad += client("2-process client", L"kexndr5b");
        fclose(out); WaitForSingleObject(pi.hProcess, 20000);
        out = argc > 1 ? fopen(argv[1], "a") : stdout;
    }
    P("RESULT %s (%d bad)\n", bad ? "FAIL" : "PASS", bad);
    return bad;
}
