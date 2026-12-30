/* cowait.c [log] - what CoWaitForMultipleHandles dispatches while an STA thread waits (flags 0).
 * NT: calls from other apartments, sent messages, WM_PAINT and DDE - not WM_TIMER, not other posted messages, not input.
 * Lists the hidden windows of the waiting thread too. Default log C:\COWAIT.LOG; exit code = wrong answers */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <stdio.h>
typedef HRESULT (WINAPI *T_CW)(DWORD, DWORD, ULONG, HANDLE *, DWORD *);
static FILE *f; static int timers, posted, sent, paints, called, bad; static HANDLE done; static IStream *stm; static HWND wnd; static DWORD sta;
static LRESULT CALLBACK wp(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_TIMER) timers++; else if (m == WM_USER + 1) posted++; else if (m == WM_USER + 2) { sent++; return 7; }
    else if (m == WM_PAINT) paints++;
    return DefWindowProcA(h, m, w, l);
}
static HRESULT WINAPI qi(IClassFactory *t, REFIID r, void **o) { if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) { *o = t; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ar(IClassFactory *t) { return 2; }
static ULONG WINAPI re(IClassFactory *t) { return 1; }
static HRESULT WINAPI ci(IClassFactory *t, IUnknown *u, REFIID r, void **o) { if (GetCurrentThreadId() == sta) called++; *o = NULL; return CLASS_E_CLASSNOTAVAILABLE; }
static HRESULT WINAPI ls(IClassFactory *t, BOOL b) { return S_OK; }
static IClassFactoryVtbl vt = { qi, ar, re, ci, ls }; static IClassFactory obj = { &vt };
static DWORD WINAPI worker(void *p)
{
    IClassFactory *c = NULL; HRESULT r; int i;
    CoInitializeEx(NULL, (DWORD)(ULONG_PTR)p);
    r = CoGetInterfaceAndReleaseStream(stm, &IID_IClassFactory, (void **)&c);
    Sleep(300); PostMessageA(wnd, WM_USER + 1, 0, 0);
    i = (int)SendMessageA(wnd, WM_USER + 2, 0, 0);
    fprintf(f, "  unmarshal %08lx, SendMessage answered %d\n", r, i);
    if (c) { IUnknown *u = NULL; r = IClassFactory_CreateInstance(c, NULL, &IID_IUnknown, (void **)&u); fprintf(f, "  call into the waiting thread %08lx\n", r); IClassFactory_Release(c); }
    Sleep(300); SetEvent(done); CoUninitialize(); return 0;
}
static BOOL CALLBACK en(HWND h, LPARAM l) { char c[80] = ""; GetClassNameA(h, c, 80); fprintf(f, "  window %p class \"%s\"\n", (void *)h, c); return TRUE; }
#define CHECK(x, t) do { int ok = (x); fprintf(f, "%s %s\n", ok ? "ok  " : "BAD ", t); if (!ok) bad++; } while (0)
static void run(T_CW cw, DWORD flags, DWORD coinit, const char *what)
{
    HANDLE t; DWORD id, ix = 99, tk; HRESULT r; MSG m;
    timers = posted = sent = paints = called = 0; ResetEvent(done);
    fprintf(f, "%s\n", what);
    CoMarshalInterThreadInterfaceInStream(&IID_IClassFactory, (IUnknown *)&obj, &stm);
    InvalidateRect(wnd, NULL, TRUE); tk = GetTickCount(); t = CreateThread(NULL, 0, worker, (void *)(ULONG_PTR)coinit, 0, &id);
    r = cw(flags, 10000, 1, &done, &ix); tk = GetTickCount() - tk;
    fprintf(f, "  result %08lx index %lu after %lu ms: timers %d posted %d sent %d paints %d COM calls %d\n", r, ix, tk, timers, posted, sent, paints, called);
    CHECK(r == S_OK && ix == 0, "wait ended by the event"); CHECK(called == 1, "call from the other apartment served"); CHECK(sent == 1, "sent message delivered");
    if (flags & 0x10) CHECK(timers > 0 && posted == 1, "COWAIT_DISPATCH_WINDOW_MESSAGES: timer and posted message dispatched");
    else { CHECK(!timers, "no WM_TIMER dispatched"); CHECK(!posted, "posted message left in the queue"); }
    WaitForSingleObject(t, 5000); CloseHandle(t); EnumThreadWindows(GetCurrentThreadId(), en, 0);
    while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m);
    CHECK(posted == 1 && timers > 0, "both arrive in the program's own loop");
}
static DWORD WINAPI mta64(void *p)
{
    T_CW cw = (T_CW)GetProcAddress(GetModuleHandleA("OLE32.DLL"), "CoWaitForMultipleHandles"); HANDLE h[64]; int i; DWORD *o = p;
    CoInitializeEx(NULL, COINIT_MULTITHREADED); for (i = 0; i < 64; i++) h[i] = CreateEventA(NULL, TRUE, i == 63, NULL);
    o[0] = (DWORD)cw(0, 500, 64, h, &o[1]); for (i = 0; i < 64; i++) CloseHandle(h[i]); CoUninitialize(); return 0;
}
static volatile LONG spin, stop;
static DWORD WINAPI idler(void *p) { while (!stop) spin++; return 0; }
int main(int argc, char **argv)
{
    WNDCLASSA c = {0}; T_CW cw = (T_CW)GetProcAddress(GetModuleHandleA("OLE32.DLL"), "CoWaitForMultipleHandles"); DWORD ix = 99, tk; HRESULT r; HANDLE two[2];
    f = fopen(argc > 1 ? argv[1] : "C:\\COWAIT.LOG", "w"); if (!cw) { fprintf(f, "no CoWaitForMultipleHandles\n"); return 1; }
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED); sta = GetCurrentThreadId(); done = CreateEventA(NULL, TRUE, FALSE, NULL);
    c.lpfnWndProc = wp; c.lpszClassName = "cowait"; c.hbrBackground = (HBRUSH)6; c.hInstance = GetModuleHandleA(NULL); RegisterClassA(&c);
    wnd = CreateWindowA("cowait", "cowait", WS_POPUP | WS_VISIBLE, 10, 10, 100, 50, NULL, NULL, c.hInstance, NULL); SetTimer(wnd, 1, 60, NULL);
    run(cw, 0, COINIT_MULTITHREADED, "flags 0, caller in the MTA"); run(cw, 0, COINIT_APARTMENTTHREADED, "flags 0, caller in another STA");
    run(cw, 0x10, COINIT_MULTITHREADED, "flags 10h (COWAIT_DISPATCH_WINDOW_MESSAGES)");
    ResetEvent(done); tk = GetTickCount(); r = cw(0, 200, 1, &done, &ix); tk = GetTickCount() - tk; fprintf(f, "timeout: %08lx after %lu ms\n", r, tk);
    CHECK(r == (HRESULT)0x80010115 && tk >= 180 && tk < 1000, "RPC_S_CALLPENDING after the timeout");
    two[0] = done; two[1] = CreateEventA(NULL, TRUE, TRUE, NULL); r = cw(0, 200, 2, two, &ix); CHECK(r == S_OK && ix == 1, "two handles: index of the signalled one");
    r = cw(1, 200, 2, two, &ix); CHECK(r == (HRESULT)0x80010115, "COWAIT_WAITALL: one of two is not enough"); SetEvent(done); r = cw(1, 200, 2, two, &ix); CHECK(r == S_OK, "COWAIT_WAITALL: both");
    { LONG a, b; DWORD id; HANDLE t = CreateThread(NULL, 0, idler, NULL, 0, &id); SetThreadPriority(t, THREAD_PRIORITY_IDLE); Sleep(100);   /* a waiting thread uses no processor time */
      ResetEvent(done); a = spin; Sleep(1000); a = spin - a; PostMessageA(wnd, WM_USER + 1, 0, 0); b = spin; cw(0, 1000, 1, &done, &ix); b = spin - b; stop = 1; WaitForSingleObject(t, 3000);
      fprintf(f, "  idle counter: Sleep %ld, wait with messages pending %ld\n", a, b); CHECK(b > a / 2, "the wait does not keep the processor busy"); }
    { MSG m; while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) ; }
    PostQuitMessage(5); ResetEvent(done); r = cw(0, 100, 1, &done, &ix); { MSG m = {0}; int q = 0; while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) if (m.message == WM_QUIT) { q = (int)m.wParam; break; } CHECK(q == 5, "WM_QUIT kept for the program's loop"); }
    { HANDLE t; DWORD id; MSG m; int fl, seen; fprintf(f, "WM_QUIT pending: calls from the MTA are still served, the program gets it afterwards\n");
      for (fl = 0; fl <= 0x10; fl += 0x10) { called = 0; ResetEvent(done); CoMarshalInterThreadInterfaceInStream(&IID_IClassFactory, (IUnknown *)&obj, &stm);
        PostQuitMessage(5); t = CreateThread(NULL, 0, worker, 0, 0, &id); tk = GetTickCount(); r = cw(fl, 6000, 1, &done, &ix); tk = GetTickCount() - tk; WaitForSingleObject(t, 5000);
        for (seen = 0; PeekMessageA(&m, NULL, 0, 0, PM_REMOVE); ) if (m.message == WM_QUIT) { seen += (int)m.wParam; } else DispatchMessageA(&m);
        fprintf(f, "  flags %x: result %08lx after %lu ms, COM calls %d, WM_QUIT codes seen %d\n", fl, r, tk, called, seen); CHECK(r == S_OK && called == 1 && tk < 3000, "wait with WM_QUIT pending"); CHECK(seen == 5, "WM_QUIT arrives once in the program's own loop"); } }
    { HANDLE t; DWORD id, o[2] = { 1, 1 }; t = CreateThread(NULL, 0, mta64, o, 0, &id); WaitForSingleObject(t, 5000); fprintf(f, "64 handles in the MTA: %08lx index %lu\n", o[0], o[1]); CHECK(!o[0] && o[1] == 63, "64 handles in the MTA"); }
    fprintf(f, "wrong %d\n", bad); fclose(f); return bad;
}
