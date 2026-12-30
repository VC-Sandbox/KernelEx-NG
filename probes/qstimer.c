/* qstimer.c - probe: does GetQueueStatus keep QS_TIMER in its high word ("now in the queue") although PeekMessage finds nothing?
 * A window with a timer and a caret (WM_SYSTIMER); loops for 6 s as OneNote 2010's main thread does. QSTIMER.EXE > out.txt */
#include <windows.h>
#include <stdio.h>
static LRESULT CALLBACK wp(HWND w, UINT m, WPARAM a, LPARAM l) { return DefWindowProcA(w, m, a, l); }
static void run(const char *n, HWND w, int remove_direct, int caret, int timer)
{
    DWORD t = GetTickCount(), s, loops = 0, stuck = 0, got = 0, maxrun = 0, cur = 0; MSG m;
    if (caret) { SetFocus(w); CreateCaret(w, NULL, 2, 12); ShowCaret(w); }
    if (timer) SetTimer(w, 7, 700, NULL);
    while (GetTickCount() - t < 4000) {
        BOOL p; loops++;
        s = HIWORD(GetQueueStatus(0xFF));
        p = PeekMessageA(&m, NULL, 0, 0, remove_direct ? PM_REMOVE : PM_NOREMOVE);
        if (p) { if (!remove_direct) PeekMessageA(&m, NULL, 0, 0, PM_REMOVE); if (got++ < 6) printf("   message %04x wParam %x, status before %lx\n", m.message, m.wParam, s); DispatchMessageA(&m); cur = 0; }
        else { if (s & QS_TIMER) { stuck++; if (++cur > maxrun) maxrun = cur; } else cur = 0; Sleep(1); }
    }
    if (timer) KillTimer(w, 7);
    if (caret) DestroyCaret();
    printf("%s: %lu loops, %lu messages, %lu times QS_TIMER without a message (longest run %lu), status now %08lx\n", n, loops, got, stuck, maxrun, GetQueueStatus(0xFF)); fflush(stdout);
}
/* SetTimer by one thread for a window of another: whose queue gets it? */
static HWND g_w2; static volatile LONG g_stop, g_got;
static DWORD WINAPI th(LPVOID a)
{
    MSG m; (void)a; g_w2 = CreateWindowA("QST", "other", WS_POPUP, 0, 0, 5, 5, NULL, NULL, GetModuleHandleA(NULL), NULL);
    while (!g_stop) { while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) { if (m.message == WM_TIMER) g_got++; DispatchMessageA(&m); } Sleep(5); }
    DestroyWindow(g_w2); return 0;
}
static void other(void)
{
    DWORD id; MSG m; int i, st = 0, mine = 0; HANDLE h = CreateThread(NULL, 0, th, NULL, 0, &id);
    while (!g_w2) Sleep(10);
    printf("SetTimer for another thread's window: %u\n", SetTimer(g_w2, 11, 200, NULL));
    for (i = 0; i < 400; i++) { DWORD s = HIWORD(GetQueueStatus(0xFF)); if (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) { if (m.message == WM_TIMER) mine++; DispatchMessageA(&m); } else if (s & QS_TIMER) st++; Sleep(5); }
    printf("   the window's thread got %ld, this thread got %d, QS_TIMER here without a message %d of 400 times\n", g_got, mine, st);
    KillTimer(g_w2, 11); g_stop = 1; WaitForSingleObject(h, 2000); printf("   after KillTimer: status %08lx\n", GetQueueStatus(0xFF)); fflush(stdout);
}
/* a timer / caret that expires and is removed before its message is fetched: does the bit stay, and what clears it? */
static void left(const char *n, HWND w, int how)
{
    MSG m; int i, k; DWORD s0, s1; HWND c = NULL;
    while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m);
    if (how == 0) { SetTimer(w, 9, 100, NULL); Sleep(400); GetQueueStatus(0xFF); KillTimer(w, 9); }
    if (how == 1) { CreateCaret(w, NULL, 2, 12); ShowCaret(w); Sleep(900); GetQueueStatus(0xFF); DestroyCaret(); }
    if (how == 2) { c = CreateWindowA("QST", "x", WS_POPUP, 0, 0, 5, 5, NULL, NULL, GetModuleHandleA(NULL), NULL); SetTimer(c, 9, 100, NULL); Sleep(400); GetQueueStatus(0xFF); DestroyWindow(c); }
    if (how == 3) { UINT id = SetTimer(NULL, 0, 100, NULL); Sleep(400); GetQueueStatus(0xFF); KillTimer(NULL, id); }
    if (how == 4) { CreateCaret(w, NULL, 2, 12); ShowCaret(w); Sleep(900); GetQueueStatus(0xFF); HideCaret(w); }
    if (how == 5) { SetTimer(w, 9, 50, NULL); Sleep(300); SetTimer(w, 9, 60000, NULL); }
    if (how == 6) { for (i = 0; i < 20; i++) { SetTimer(w, 9, 1, NULL); Sleep(30); SetTimer(w, 9, 50, NULL); Sleep(5); } KillTimer(w, 9); }
    if (how == 7) { SetTimer(w, 9, 50, NULL); Sleep(300); SetTimer(w, 9, 60000, NULL); KillTimer(w, 9); }
    if (how == 8) { SetTimer(w, 9, 50, NULL); Sleep(300); PeekMessageA(&m, NULL, WM_TIMER, WM_TIMER, PM_NOREMOVE); SetTimer(w, 9, 60000, NULL); }
    s0 = GetQueueStatus(0xFF); for (i = k = 0; i < 200; i++) { if (PeekMessageA(&m, NULL, 0, 0, PM_NOREMOVE)) { k++; PeekMessageA(&m, NULL, 0, 0, PM_REMOVE); DispatchMessageA(&m); } Sleep(2); }
    s1 = GetQueueStatus(0xFF); i = PeekMessageA(&m, NULL, 0, 0, PM_REMOVE);
    printf("%s: status %08lx; after 200 looks (%d messages) %08lx; ", n, s0, k, s1); printf("PM_REMOVE found %d, status %08lx; ", i, GetQueueStatus(0xFF));
    PeekMessageA(&m, NULL, WM_TIMER, WM_TIMER, PM_REMOVE); printf("after PM_REMOVE WM_TIMER only %08lx\n", GetQueueStatus(0xFF)); fflush(stdout);
    if (how == 4) DestroyCaret();
}
int main(void)
{
    WNDCLASSA c; HWND w; memset(&c, 0, sizeof c); c.lpfnWndProc = wp; c.hInstance = GetModuleHandleA(NULL); c.lpszClassName = "QST"; RegisterClassA(&c);
    w = CreateWindowA("QST", "qst", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 50, 50, 200, 100, NULL, NULL, c.hInstance, NULL); SetForegroundWindow(w);
    other();
    left("timer killed after it expired", w, 0); left("caret destroyed", w, 1); left("window destroyed", w, 2); left("thread timer killed", w, 3); left("caret hidden", w, 4);
    left("timer set again after it expired", w, 5); KillTimer(w, 9); left("set again 20 times", w, 6); left("set again, killed", w, 7); left("seen, set again", w, 8); KillTimer(w, 9);
    run("no timer", w, 0, 0, 0); run("timer, NOREMOVE first", w, 0, 0, 1); run("timer, REMOVE", w, 1, 0, 1); run("caret, NOREMOVE first", w, 0, 1, 0); run("caret, REMOVE", w, 1, 1, 0);
    return 0;
}
