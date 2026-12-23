/* ndrasync.c - NDRASYNC [out file] [tcp]: asynchronous RPC (NdrAsyncClientCall, RpcAsync...) against a server in the same process.
 * Windows 98 has no asynchronous RPC; kexnt supplies it (rpcasync_ext.c). Build (widl of the MinGW-w64 tools):
 *   widl --win32 -Oicf -DASYNC --prefix-client=c_ -h -H ndrasync_c.h -c -C ndrasync_c.c ndrasync.idl
 *   widl --win32 -Oicf --prefix-server=s_ -h -H ndrasync_s.h -s -S ndrasync_s.c ndrasync.idl
 *   gcc -O2 -o NDRASYNC.EXE ndrasync.c ndrasync_s.c -lrpcrt4 -Wl,--major-subsystem-version,5
 * The client part (ndrasync_c.c) is included below: its format strings are needed. Every line must end in "ok". */
#include <windows.h>
#include <stdio.h>
#include <setjmp.h>
#include "ndrasync_c.c"
#include <rpcasync.h>

static FILE *out; static int bad;
#define CHECK(name, cond, ...) do { int ok_ = (cond); if (!ok_) bad++; fprintf(out, "%-34s ", name); fprintf(out, __VA_ARGS__); \
    fprintf(out, "  %s\n", ok_ ? "ok" : "WRONG"); fflush(out); } while (0)
void *__RPC_USER MIDL_user_allocate(size_t n) { return HeapAlloc(GetProcessHeap(), 0, n); }
void __RPC_USER MIDL_user_free(void *p) { HeapFree(GetProcessHeap(), 0, p); }

/* the server */
extern RPC_IF_HANDLE s_KexNdrA_v1_0_s_ifspec;
LONG s_Ping(handle_t h, LONG ms, LONG x) { if (ms) Sleep(ms); return x + 1; }
LONG s_Text(handle_t h, const WCHAR *s, short *v, KA_PLAIN *p) { if (s[0] == 'X') RpcRaiseException(1234); p->a = lstrlenW(s); p->b = s[0]; *v = (short)(*v * 2); return 77; }
LONG s_Sum(handle_t h, LONG n, const LONG *a, hyper *s) { LONG i; *s = 0; for (i = 0; i < n; i++) *s += a[i]; *s <<= 33; return n; }
LONG s_Open(handle_t h, LONG start, CTX *c) { LONG *p = MIDL_user_allocate(8); p[0] = start; *c = p; return 0; }
LONG s_Add(CTX c, LONG v, KA_BOGUS *b) { LONG i; *(LONG *)c += v; for (i = 0; i < b->n; i++) *(LONG *)c += b->a[i]; *(LONG *)c += lstrlenW(b->name); return *(LONG *)c; }
LONG s_Fill(CTX c, LONG *n, unsigned char *buf, WCHAR **s)
{ LONG i; for (i = 0; i < *n - 1; i++) buf[i] = (unsigned char)(i * 3); (*n)--; *s = MIDL_user_allocate(40); lstrcpyW(*s, L"filled"); return *(LONG *)c; }
LONG s_Close(CTX *c) { LONG v = *(LONG *)*c; MIDL_user_free(*c); *c = NULL; return v; }
void __RPC_USER CTX_rundown(CTX c) { MIDL_user_free(c); }

/* a procedure format string without the first parameter, marked asynchronous (see ndrasync.idl) */
static unsigned char *mk_async(int k)
{
    const unsigned char *p = &__MIDL_ProcFormatString.Format[0]; unsigned char *d; unsigned i, np, ext; 
    for (;; k--) {
        i = 2 + ((p[1] & 8) ? 4 : 0) + 4; if (!p[0]) i += p[i] == 0x32 ? 4 : 6;
        np = p[i + 5]; ext = (p[i + 4] & 0x40) ? p[i + 6] : 0;
        if (!k) break;
        p += i + 6 + ext + np * 6;
    }
    d = calloc(1, 400); memcpy(d, p, i + 6 + ext);
    d[i + 4] |= 0x80; d[i + 5] = (unsigned char)(np - 1);
    memcpy(d + i + 6 + ext, p + i + 6 + ext + 6, (np - 1) * 6);
    return d;
}
static unsigned char *F[8];

static __thread jmp_buf jb; static __thread DWORD excode;
static EXCEPTION_DISPOSITION __cdecl handler(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d)
{ if (((r->ExceptionCode >= 5 && r->ExceptionCode < 2000) || r->ExceptionCode == 0xC0000005) && !(r->ExceptionFlags & 6)) { excode = r->ExceptionCode; longjmp(jb, 1); } return ExceptionContinueSearch; }
/* one asynchronous call (or, with k < 0, the completion of `args`); returns the exception code, 0 = none */
static long c_rc; static LONG c_v;
static DWORD start(int k, void *args)
{
    struct { void *next, *h; } reg; void *old; DWORD r = 0;
    __asm__ volatile ("movl %%fs:0, %0" : "=r"(old)); reg.next = old; reg.h = (void *)handler;
    __asm__ volatile ("movl %0, %%fs:0" : : "r"(&reg) : "memory");
    if (setjmp(jb)) r = excode; else if (k < 0) c_rc = RpcAsyncCompleteCall(args, &c_v); else NdrAsyncClientCall((PMIDL_STUB_DESC)&KexNdrA_StubDesc, F[k], args);
    __asm__ volatile ("movl %0, %%fs:0" : : "r"(old) : "memory");
    return r;
}
static RPC_ASYNC_STATE st; static HANDLE ev;
static void init_ev(void) { RpcAsyncInitializeHandle(&st, sizeof(st)); st.NotificationType = RpcNotificationTypeEvent; st.u.hEvent = ev; ResetEvent(ev); }
static LONG finish(DWORD *rc) { LONG v = -1; DWORD w = WaitForSingleObject(ev, 10000); *rc = w ? 0xdead : (DWORD)RpcAsyncCompleteCall(&st, &v); return v; }

static DWORD top_handle(void) { HANDLE h[64]; DWORD m = 0; int i; for (i = 0; i < 64; i++) { h[i] = CreateEventA(NULL, 0, 0, NULL); if ((DWORD)(ULONG_PTR)h[i] > m) m = (DWORD)(ULONG_PTR)h[i]; } for (i = 0; i < 64; i++) CloseHandle(h[i]); return m; }
static volatile LONG cb_n; static DWORD cb_tid;
static void RPC_ENTRY cb(PRPC_ASYNC_STATE a, void *ctx, RPC_ASYNC_EVENT e) { cb_tid = GetCurrentThreadId(); if (a == &st && e == RpcCallComplete) InterlockedIncrement(&cb_n); }

int main(int argc, char **argv)
{
    int tcp = argc > 2 && !lstrcmpiA(argv[2], "tcp"), i; RPC_STATUS r; unsigned char *sb; handle_t h, dead; DWORD rc, e, t; LONG v;
    const char *prot = tcp ? "ncacn_ip_tcp" : "ncalrpc", *ep = tcp ? "4711" : "kexndra";
    out = argc > 1 ? fopen(argv[1], "w") : stdout; if (!out) return 9;
    ev = CreateEventA(NULL, TRUE, FALSE, NULL); for (i = 0; i < 7; i++) F[i] = mk_async(i);
    r = RpcServerUseProtseqEpA((unsigned char *)prot, 10, (unsigned char *)ep, NULL); fprintf(out, "server: protocol %ld", r);
    r = RpcServerRegisterIf(s_KexNdrA_v1_0_s_ifspec, NULL, NULL); fprintf(out, " interface %ld", r);
    r = RpcServerListen(1, 10, TRUE); fprintf(out, " listen %ld\n", r); fflush(out);
    RpcStringBindingComposeA(NULL, (unsigned char *)prot, tcp ? (unsigned char *)"127.0.0.1" : NULL, (unsigned char *)ep, NULL, &sb);
    r = RpcBindingFromStringBindingA(sb, &h); fprintf(out, "binding %s %ld\n", sb, r); fflush(out);

    init_ev(); t = GetTickCount();
    { struct { void *a; handle_t h; LONG ms, x; LONG ret; } a = { &st, h, 700, 41, 0 };
      e = start(0, &a); rc = RpcAsyncCompleteCall(&st, &v); CHECK("Ping returns before the server", !e && GetTickCount() - t < 500 && rc == RPC_S_ASYNC_CALL_PENDING && RpcAsyncGetCallStatus(&st) == RPC_S_ASYNC_CALL_PENDING, "exception %lu, %lu ms, complete %lu", e, GetTickCount() - t, rc);
      v = finish(&rc); CHECK("Ping result (event)", !rc && v == 42 && GetTickCount() - t >= 600, "%lu %ld", rc, v);
      rc = RpcAsyncCompleteCall(&st, &v); CHECK("completed twice", rc == RPC_S_INVALID_ASYNC_HANDLE, "%lu", rc); }
    init_ev();
    { WCHAR s[] = L"asynchronous"; short w = -1200; KA_PLAIN p = { 5, 6 }; struct { void *a; handle_t h; const WCHAR *s; short *v; KA_PLAIN *p; LONG ret; } a = { &st, h, s, &w, &p, 0 };
      e = start(1, &a); memset(s, 0x55, sizeof(s) - 2); v = finish(&rc);
      CHECK("Text (in string freed at once)", !e && !rc && v == 77 && w == -2400 && p.a == 12 && p.b == 'a', "%lu %lu ret %ld v %d p %ld %lc", e, rc, v, w, p.a, (int)p.b); }
    init_ev();
    { LONG n[100]; hyper s = 1; struct { void *a; handle_t h; LONG n; const LONG *p; hyper *s; LONG ret; } a = { &st, h, 100, n, &s, 0 };
      for (i = 0; i < 100; i++) n[i] = i; 
      e = start(2, &a); v = finish(&rc); CHECK("Sum (size_is, hyper)", !e && !rc && v == 100 && s == (hyper)4950 << 33, "%lu %lu ret %ld sum %ld", e, rc, v, (LONG)(s >> 33)); }
    { CTX c = (CTX)0x1234; struct { void *a; handle_t h; LONG s; CTX *c; LONG ret; } o = { &st, h, 1000, &c, 0 };
      init_ev(); e = start(3, &o); v = finish(&rc); CHECK("Open (context handle out)", !e && !rc && !v && c && c != (CTX)0x1234, "%lu %lu ret %ld ctx %d", e, rc, v, c != NULL);
      if (!e && !rc) {
        LONG q[3] = { 1, 2, 3 }; KA_BOGUS b = { 3, q, L"four" }; struct { void *a; CTX c; LONG v; KA_BOGUS *b; LONG ret; } a = { &st, c, 100, &b, 0 };
        unsigned char buf[64]; LONG n = 10; WCHAR *s = (WCHAR *)0x5678; struct { void *a; CTX c; LONG *n; unsigned char *b; WCHAR **s; LONG ret; } f = { &st, c, &n, buf, &s, 0 };
        struct { void *a; CTX *c; LONG ret; } z = { &st, &c, 0 };
        init_ev(); e = start(4, &a); v = finish(&rc); CHECK("Add (context in, struct)", !e && !rc && v == 1110, "%lu %lu ret %ld", e, rc, v);
        memset(buf, 0xee, 64);
        init_ev(); e = start(5, &f); v = finish(&rc); CHECK("Fill (varying array, string out)", !e && !rc && v == 1110 && n == 9 && buf[8] == 24 && buf[9] == 0xee && s && s != (WCHAR *)0x5678 && !lstrcmpW(s, L"filled"), "%lu %lu ret %ld n %ld buf %d %d", e, rc, v, n, buf[8], buf[9]);
        init_ev(); e = start(6, &z); v = finish(&rc); CHECK("Close (context in/out)", !e && !rc && v == 1110 && !c, "%lu %lu ret %ld ctx %p", e, rc, v, c);
      } }
    { struct { void *a; handle_t h; LONG ms, x; LONG ret; } a = { &st, h, 100, 1, 0 };
      RpcAsyncInitializeHandle(&st, sizeof(st)); st.NotificationType = RpcNotificationTypeCallback; st.u.NotificationRoutine = cb;
      e = start(0, &a); for (i = 0; i < 100 && !cb_n; i++) Sleep(50); v = -1; rc = RpcAsyncCompleteCall(&st, &v); CHECK("callback", !e && !rc && v == 2 && cb_n == 1, "%lu %lu ret %ld calls %ld", e, rc, v, cb_n);
      RpcAsyncInitializeHandle(&st, sizeof(st)); st.NotificationType = RpcNotificationTypeApc; st.u.APC.NotificationRoutine = cb; st.u.APC.hThread = NULL; cb_n = 0; cb_tid = 0;
      e = start(0, &a); for (i = 0; i < 100 && !cb_n; i++) SleepEx(50, TRUE); v = -1; rc = RpcAsyncCompleteCall(&st, &v); CHECK("APC on this thread", !e && !rc && v == 2 && cb_n == 1 && cb_tid == GetCurrentThreadId(), "%lu %lu ret %ld calls %ld", e, rc, v, cb_n);
      init_ev(); a.ms = 1500; t = GetTickCount(); e = start(0, &a); Sleep(200); r = RpcAsyncCancelCall(&st, TRUE); v = finish(&rc); CHECK("cancel with abort", !e && !r && rc == RPC_S_CALL_CANCELLED && GetTickCount() - t < 1200, "%lu cancel %ld complete %lu after %lu ms", e, r, rc, GetTickCount() - t); }
    Sleep(1700);
    { static RPC_ASYNC_STATE m[8]; HANDLE me[8]; int good = 0; t = GetTickCount();
      for (i = 0; i < 8; i++) { struct { void *a; handle_t h; LONG ms, x; LONG ret; } a = { &m[i], h, 400, i, 0 }; me[i] = CreateEventA(NULL, TRUE, FALSE, NULL);
          RpcAsyncInitializeHandle(&m[i], sizeof(m[i])); m[i].NotificationType = RpcNotificationTypeEvent; m[i].u.hEvent = me[i]; start(0, &a); }
      for (i = 0; i < 8; i++) { v = -1; if (!WaitForSingleObject(me[i], 20000) && !RpcAsyncCompleteCall(&m[i], &v) && v == i + 1) good++; }
      CHECK("8 calls at once on one binding", good == 8 && GetTickCount() - t < 3000, "%d good, %lu ms", good, GetTickCount() - t); }
    { struct { void *a; handle_t h; LONG ms, x; LONG ret; } a = { &st, NULL, 0, 1, 0 };
      RpcStringBindingComposeA(NULL, (unsigned char *)prot, tcp ? (unsigned char *)"127.0.0.1" : NULL, (unsigned char *)(tcp ? "4712" : "nosuchport"), NULL, &sb); RpcBindingFromStringBindingA(sb, &dead); a.h = dead;
      init_ev(); t = GetTickCount(); e = start(0, &a); if (!e) finish(&rc); else rc = e; CHECK("no server", rc == RPC_S_SERVER_UNAVAILABLE && GetTickCount() - t < (tcp ? 60000 : 7500), "exception %lu status %lu, %lu ms", e, rc, GetTickCount() - t);   /* Windows 98 looks for 6 s */
      init_ev(); t = GetTickCount(); e = start(0, &a); if (!e) finish(&rc); else rc = e; CHECK("no server, again", rc == RPC_S_SERVER_UNAVAILABLE && GetTickCount() - t < (tcp ? 60000 : 2500), "exception %lu status %lu, %lu ms", e, rc, GetTickCount() - t);
      if (!tcp) { r = RpcServerUseProtseqEpA((unsigned char *)prot, 10, (unsigned char *)"nosuchport", NULL); init_ev(); t = GetTickCount(); e = start(0, &a); v = finish(&rc); CHECK("the server started meanwhile", !r && !e && !rc && v == 2 && GetTickCount() - t < 1000, "%ld %lu %lu value %ld, %lu ms", r, e, rc, v, GetTickCount() - t); } }
    { static RPC_ASYNC_STATE m[300]; int good = 0, n; struct { void *a; handle_t h; LONG ms, x; LONG ret; } a = { NULL, h, 0, 0, 0 };   /* many at once, none completed until all are answered */
      t = GetTickCount(); for (i = 0; i < 300; i++) { RpcAsyncInitializeHandle(&m[i], sizeof(m[i])); m[i].NotificationType = RpcNotificationTypeNone; a.a = &m[i]; a.x = i; start(0, &a); }
      for (n = 0; n < 300 && GetTickCount() - t < 60000; ) { for (n = i = 0; i < 300; i++) n += RpcAsyncGetCallStatus(&m[i]) != RPC_S_ASYNC_CALL_PENDING; Sleep(10); }
      for (i = 0; i < 300; i++) { v = -1; if (!RpcAsyncCompleteCall(&m[i], &v) && v == i + 1) good++; } CHECK("300 calls at once", good == 300, "%d good, %lu ms", good, GetTickCount() - t); }
    /* build NEXT, second round: cancelled calls, handles, memory */
    { RPC_ASYNC_STATE *s = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); handle_t h2 = NULL; struct { void *a; handle_t h; LONG ms, x; LONG ret; } a = { s, NULL, 700, 41, 0 };
      RpcBindingCopy(h, &h2); a.h = h2; v = -1;
      RpcAsyncInitializeHandle(s, sizeof(*s)); s->NotificationType = RpcNotificationTypeEvent; s->u.hEvent = ev; ResetEvent(ev);
      e = start(0, &a); Sleep(100); r = RpcAsyncCancelCall(s, TRUE); rc = RpcAsyncCompleteCall(s, &v); RpcBindingFree(&h2); i = VirtualFree(s, 4096, MEM_DECOMMIT); Sleep(1200);
      CHECK("cancel, state and binding freed", !e && !r && rc == RPC_S_CALL_CANCELLED && v == -1 && i, "%lu cancel %ld complete %lu, alive after the late reply", e, r, rc); }
    { struct { void *a; handle_t h; LONG ms, x; LONG ret; } a = { &st, h, 500, 41, 0 }; long s1, s2; v = -1;
      init_ev(); e = start(0, &a); Sleep(100); RpcAsyncCancelCall(&st, TRUE); s1 = RpcAsyncGetCallStatus(&st); Sleep(1000); s2 = RpcAsyncGetCallStatus(&st); rc = RpcAsyncCompleteCall(&st, &v); r = RpcAsyncCompleteCall(&st, &v);
      CHECK("cancel, completed after the reply", !e && s1 == RPC_S_CALL_CANCELLED && s2 == s1 && rc == RPC_S_CALL_CANCELLED && v == -1 && r == RPC_S_INVALID_ASYNC_HANDLE, "status %ld, later %ld, complete %lu value %ld, again %ld", s1, s2, rc, v, r); }
    { int ok = 0, can = 0, wrong = 0, twice = 0;           /* the reply and the cancel at the same moment */
      for (i = 0; i < 400; i++) { HANDLE e2 = CreateEventA(NULL, FALSE, FALSE, NULL); struct { void *a; handle_t h; LONG ms, x; LONG ret; } a = { &st, h, i % 5, i, 0 };
          RpcAsyncInitializeHandle(&st, sizeof(st)); st.NotificationType = RpcNotificationTypeEvent; st.u.hEvent = e2; v = -1; start(0, &a);
          if (i % 7) Sleep(i % 7 - 1); RpcAsyncCancelCall(&st, TRUE); if (WaitForSingleObject(e2, 5000)) wrong++; if (!WaitForSingleObject(e2, 0)) twice++;
          rc = RpcAsyncCompleteCall(&st, &v); if (!rc && v == i + 1) ok++; else if (rc == RPC_S_CALL_CANCELLED && v == -1) can++; else wrong++; CloseHandle(e2); }
      CHECK("400 cancels against replies", !wrong && !twice && ok + can == 400, "%d answered, %d cancelled, %d wrong, %d told twice", ok, can, wrong, twice); }
    { struct { void *a; handle_t h; LONG ms, x; LONG ret; } a = { &st, h, 0, 1, 0 }; DWORD h0, h1; int kept = 0, good = 0; Sleep(300);
      h0 = top_handle();
      for (i = 0; i < 200; i++) { RpcAsyncInitializeHandle(&st, sizeof(st)); st.NotificationType = RpcNotificationTypeApc; st.u.APC.NotificationRoutine = cb; st.u.APC.hThread = NULL; cb_n = 0;
          start(0, &a); if (st.u.APC.hThread) kept++; for (t = 0; t < 200 && !cb_n; t++) SleepEx(20, TRUE); if (!RpcAsyncCompleteCall(&st, &v) && v == 2 && cb_n == 1) good++; }
      Sleep(300); h1 = top_handle();
      CHECK("200 APC calls: handles", good == 200 && !kept && h1 < h0 + 80, "%d good, program's hThread changed %d times, highest of 64 new handles %lx -> %lx", good, kept, h0, h1); }
    { struct { void *a; handle_t h; LONG ms, x; LONG ret; } a = { &st, h, 50, 6, 0 }; HMODULE kx = GetModuleHandleA("KEXNT.DLL"); /* its ports: a compatibility mode can leave the import with KERNEL32 */
      HANDLE (WINAPI *mkp)(HANDLE, HANDLE, ULONG_PTR, DWORD) = (void *)GetProcAddress(kx, "CreateIoCompletionPort"); BOOL (WINAPI *gqs)(HANDLE, DWORD *, ULONG_PTR *, OVERLAPPED **, DWORD) = (void *)GetProcAddress(kx, "GetQueuedCompletionStatus");
      HANDLE port = mkp ? mkp(INVALID_HANDLE_VALUE, NULL, 0, 1) : NULL; DWORD n = 0; ULONG_PTR key = 0; OVERLAPPED ov, *po = NULL; MSG m; long r1, r2; LONG v1 = -1, v2 = -1; HWND w;
      RpcAsyncInitializeHandle(&st, sizeof(st)); st.NotificationType = RpcNotificationTypeIoc; st.u.IOC.hIOPort = port; st.u.IOC.dwNumberOfBytesTransferred = 11; st.u.IOC.dwCompletionKey = 22; st.u.IOC.lpOverlapped = &ov;
      e = start(0, &a); i = port && gqs && gqs(port, &n, &key, &po, 5000); r1 = RpcAsyncCompleteCall(&st, &v1);
      CHECK("completion port", !e && i && n == 11 && key == 22 && po == &ov && !r1 && v1 == 7, "%lu packet %d %lu %lu, complete %ld value %ld", e, i, n, (DWORD)key, r1, v1); CloseHandle(port);
      w = CreateWindowA("STATIC", "", 0, 0, 0, 9, 9, NULL, NULL, NULL, NULL); RpcAsyncInitializeHandle(&st, sizeof(st)); st.NotificationType = RpcNotificationTypeHwnd; st.u.HWND.hWnd = w; st.u.HWND.Msg = WM_APP + 5; memset(&m, 0, sizeof m);
      e = start(0, &a); for (i = 0; i < 100 && !PeekMessageA(&m, w, WM_APP + 5, WM_APP + 5, PM_REMOVE); i++) Sleep(20); r2 = RpcAsyncCompleteCall(&st, &v2);
      CHECK("window message", !e && m.message == WM_APP + 5 && m.lParam == (LPARAM)&st && !r2 && v2 == 7, "%lu message %x, complete %ld value %ld", e, m.message, r2, v2); DestroyWindow(w); }
    { int good = 0;                                        /* polling, and everything freed as soon as the call is complete */
      for (i = 0; i < 200; i++) { RPC_ASYNC_STATE *s = HeapAlloc(GetProcessHeap(), 0, sizeof(*s)); HANDLE e2 = CreateEventA(NULL, TRUE, FALSE, NULL); struct { void *a; handle_t h; LONG ms, x; LONG ret; } a = { s, h, i % 3, i, 0 };
          RpcAsyncInitializeHandle(s, sizeof(*s)); s->NotificationType = RpcNotificationTypeEvent; s->u.hEvent = e2; v = -1; start(0, &a);
          while ((rc = RpcAsyncCompleteCall(s, &v)) == RPC_S_ASYNC_CALL_PENDING) Sleep(i & 1); CloseHandle(e2); memset(s, 0xcc, sizeof(*s)); HeapFree(GetProcessHeap(), 0, s); if (!rc && v == i + 1) good++; }
      CHECK("200 polled calls", good == 200, "%d good", good); }
    { static WCHAR big[30001]; short w = 1; KA_PLAIN p; struct { void *a; handle_t h; const WCHAR *s; short *v; KA_PLAIN *p; LONG ret; } a = { &st, h, big, &w, &p, 0 }; MEMORYSTATUS m; LONG k0; int n[4] = {0};
      struct { void *a; CTX c; LONG v; KA_BOGUS *b; LONG ret; } z = { &st, NULL, 100, NULL, 0 }; WCHAR *junk = NULL; unsigned char *f = F[1], *g = F[5]; int fi, gi;
      for (i = 0; i < 30000; i++) big[i] = 'y'; m.dwLength = sizeof m;
#define FREE_KB (GlobalMemoryStatus(&m), (LONG)(m.dwAvailVirtual / 1024))
      a.s = L"y"; init_ev(); start(1, &a); finish(&rc); a.s = big; k0 = FREE_KB;
      for (i = 0; i < 20000; i++) { init_ev(); if (start(4, &z) != 0) n[0]++; }                                /* no context handle: before the buffer exists */
      CHECK("20000 calls refused early", n[0] == 20000 && k0 - FREE_KB < 1024, "%d exceptions (last %lu), address space used %ld KB", n[0], excode, k0 - FREE_KB); k0 = FREE_KB;
      { typedef long (WINAPI *T)(RPC_MESSAGE *); HMODULE rt = GetModuleHandleA("RPCRT4.DLL"); T gb = (T)GetProcAddress(rt, "I_RpcGetBuffer"), fb = (T)GetProcAddress(rt, "I_RpcFreeBuffer"); LONG ref;
        /* 60 KB each, refused with the buffer in hand. Windows 98's runtime itself keeps a connection (2 MB of address space for its server thread) for
         * every buffer given back without a send: the same is done with RPCRT4 alone, and only the difference counts */
        for (i = 0; i < 120; i++) { RPC_MESSAGE q; if (i == 20) k0 = FREE_KB;            /* the first ones use up what is idle */
             memset(&q, 0, sizeof q); q.Handle = h; q.BufferLength = 60000; q.RpcInterfaceInformation = (void *)KexNdrA_StubDesc.RpcInterfaceInformation; if (!gb(&q)) fb(&q); }
        ref = k0 - FREE_KB; k0 = FREE_KB; a.v = NULL; for (i = 0; i < 100; i++) { init_ev(); if (start(1, &a) != 0) n[1]++; } a.v = &w;
        CHECK("100 calls refused late", n[1] == 100 && k0 - FREE_KB < ref + 2048, "%d exceptions (last %lx), address space used %ld KB (RPCRT4 alone %ld)", n[1], excode, k0 - FREE_KB, ref); k0 = FREE_KB; }
      big[0] = 'X'; for (i = 0; i < 20; i++) { init_ev(); start(1, &a); finish(&rc); } k0 = FREE_KB; for (i = 0; i < 300; i++) { init_ev(); if (!start(1, &a) && (finish(&rc), rc == 1234)) n[2]++; } big[0] = 'y';
      CHECK("300 calls the server refuses", n[2] == 300 && k0 - FREE_KB < 2048, "%d with its code (last %lu), address space used %ld KB", n[2], rc, k0 - FREE_KB); k0 = FREE_KB;
      /* the reply read with a wrong description: [out] KA_PLAIN * taken for Fill's [out, string] wchar_t ** */
      fi = 2 + ((f[1] & 8) ? 4 : 0) + 4 + 4; fi += 6 + ((f[fi + 4] & 0x40) ? f[fi + 6] : 0) + 6 * 2; gi = 2 + ((g[1] & 8) ? 4 : 0) + 4 + 6; gi += 6 + ((g[gi + 4] & 0x40) ? g[gi + 6] : 0) + 6 * 2;
      F[7] = calloc(1, 400); memcpy(F[7], f, 400); memcpy(F[7] + fi, g + gi, 2); memcpy(F[7] + fi + 4, g + gi + 4, 2); a.p = (KA_PLAIN *)&junk; a.s = L"yes";
      for (i = 0; i < 2000; i++) { init_ev(); junk = NULL; c_rc = 0; if (start(7, &a)) break; WaitForSingleObject(ev, 5000); if ((e = start(-1, &st)) != 0 || c_rc) n[3]++; if (RpcAsyncGetCallStatus(&st) != RPC_S_INVALID_ASYNC_HANDLE) break; }
      CHECK("2000 bad replies", n[3] == 2000 && k0 - FREE_KB < 1024, "%d noticed (exception %lu, code %ld), address space used %ld KB", n[3], e, c_rc, k0 - FREE_KB); }
    { const unsigned char *ty = &__MIDL_TypeFormatString.Format[0]; int k, n = 0; short w = 1; KA_PLAIN p; struct { void *a; handle_t h; const WCHAR *s; short *v; KA_PLAIN *p; LONG ret; } a = { &st, h, L"yes", &w, &p, 0 }; MEMORYSTATUS m; LONG k0;
      /* a type RpcAsyncCompleteCall cannot read: it raises an exception while it holds the reply */
      for (k = 0; k < 60 && ty[k] != 0x5b; k += 2) ; i = 2 + ((F[1][1] & 8) ? 4 : 0) + 4 + 4; i += 6 + ((F[1][i + 4] & 0x40) ? F[1][i + 6] : 0) + 6 * 2;
      F[7] = calloc(1, 400); memcpy(F[7], F[1], 400); *(short *)(F[7] + i + 4) = (short)k; m.dwLength = sizeof m; k0 = FREE_KB;
      for (i = 0; i < 20000; i++) { init_ev(); if ((e = start(7, &a)) != 0) break; WaitForSingleObject(ev, 5000); if ((e = start(-1, &st)) == 1764) n++; if (RpcAsyncGetCallStatus(&st) != RPC_S_INVALID_ASYNC_HANDLE) break; }
      CHECK("exception in RpcAsyncCompleteCall", n == 20000 && k0 - FREE_KB < 1024, "%d (exception %lu, format %d), address space used %ld KB", n, e, k, k0 - FREE_KB); }
    init_ev(); { struct { void *a; handle_t h; LONG ms, x; LONG ret; } a = { &st, h, 0, 41, 0 }; e = start(0, &a); v = finish(&rc); CHECK("a last ordinary call", !e && !rc && v == 42, "%lu %lu %ld", e, rc, v); }
    fprintf(out, "%d wrong\n", bad); fclose(out);
    ExitProcess(bad != 0);
}
