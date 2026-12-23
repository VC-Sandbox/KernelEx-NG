/* selleak.c - SELLEAK.EXE <kind> [threads] [stay]: which end of a program costs Windows 98 LDT selectors? Plain Windows 95 program; run it under
 * SOAKCYC and look at "ldt". Each of <threads> threads does <kind>, then sleeps; the program ends with ExitProcess (stay: it waits for
 * SOAKCYC to end it).
 *   n nothing   u a USER call (GetDC)   w a window   k a message hook   m waits in GetMessage   g the same with a window   M waits in MsgWaitForMultipleObjects   e threads end by themselves after GetDC   t they are ended with TerminateThread */
#include <windows.h>
#include <stdlib.h>
#include <string.h>
static char k; static volatile LONG up;
static LRESULT CALLBACK hk(int c, WPARAM w, LPARAM l) { return CallNextHookEx(0, c, w, l); }
static DWORD WINAPI th(LPVOID p)
{
    HDC d; MSG m; (void)p;
    if (k == 'u' || k == 'e' || k == 't') { d = GetDC(0); ReleaseDC(0, d); }
    if (k == 'w') CreateWindowA("STATIC", "x", WS_POPUP, 0, 0, 9, 9, 0, 0, 0, 0);
    if (k == 'k') { SetWindowsHookExA(WH_GETMESSAGE, hk, 0, GetCurrentThreadId()); PeekMessageA(&m, 0, 0, 0, 0); }
    if (k == 'g') CreateWindowA("STATIC", "x", WS_POPUP, 0, 0, 9, 9, 0, 0, 0, 0);
    InterlockedIncrement(&up);
    if (k == 'g' || k == 'm') while (GetMessageA(&m, 0, 0, 0)) DispatchMessageA(&m);
    if (k == 'M') MsgWaitForMultipleObjects(0, NULL, FALSE, INFINITE, QS_ALLINPUT);
    if (k != 'e') Sleep(INFINITE);
    return 0;
}
int main(int c, char **v)
{
    int n = c > 2 ? atoi(v[2]) : 1, i; HANDLE h[64]; DWORD t; k = c > 1 ? v[1][0] : 'n'; if (n > 64) n = 64;
    for (i = 0; i < n; i++) h[i] = CreateThread(0, 0, th, 0, 0, &t);
    while (up < n) Sleep(10);
    if (k == 't') for (i = 0; i < n; i++) TerminateThread(h[i], 0);
    if (k == 't' || k == 'e') WaitForMultipleObjects(n, h, TRUE, 10000);
    if (strchr("gmM", k)) Sleep(200);
    if (c > 3) Sleep(60000);
    ExitProcess(0);
}
