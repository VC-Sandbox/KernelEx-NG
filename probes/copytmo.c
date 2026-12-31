/* copytmo.c: a window answers WM_COPYDATA late; the sender has given up (SendMessageTimeout), ended or been ended by then. On Windows 98 USER.EXE
 * then copies from memory it has freed: "OUTLOOK caused a general protection fault in module USER.EXE at 001e:1dd7" (Outlook 2007, closing).
 * copytmo MODE: 0 answered in time, 1 time-out and the sender stays, 2 time-out and the sender ends, 3 plain SendMessage and the sender is ended.
 * i686-w64-mingw32-gcc -O1 -o copytmo.exe copytmo.c -luser32 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static int mode, got; static int role; static DWORD delay;
static LRESULT CALLBACK wp(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_COPYDATA) { COPYDATASTRUCT *c = (void *)l; got++; if (mode == 3) ExitProcess(5); if (mode == 4) TerminateProcess(GetCurrentProcess(), 6); if (mode == 5) DestroyWindow(h); if (mode == 6) ExitThread(7); Sleep(delay); printf("  receiver: %lu bytes, \"%.12s\", answers after %lu ms\n", c->cbData, (char *)c->lpData, delay); fflush(stdout); return 77; }
    return DefWindowProcA(h, m, w, l);
}
int main(int c, char **v)
{
    WNDCLASSA k = { 0 }; HWND h; MSG m; char cmd[MAX_PATH + 20]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD t;
    mode = c > 1 ? atoi(v[1]) : 0;
    if (c > 2 && v[2][0] == 'r') goto recv;
    if (c > 2) {
        static char b[4000]; COPYDATASTRUCT d = { 1, sizeof b, b }; DWORD r = 0; LRESULT q; strcpy(b, "hello copy"); h = FindWindowA("copytmo", 0);
        SetLastError(0); q = mode == 3 ? SendMessageA(h, WM_COPYDATA, 0, (LPARAM)&d) : SendMessageTimeoutA(h, WM_COPYDATA, 0, (LPARAM)&d, SMTO_NORMAL, 1000, &r);
        printf("  sender: returned %ld, answer %lu, error %lu\n", (long)q, r, GetLastError()); fflush(stdout); if (mode == 1) Sleep(5000); return 0;
    }
    if (mode >= 3) {   /* here the sender is the parent and survives, the receiver ends inside the message: 3 ExitProcess, 4 TerminateProcess, 5 window destroyed, 6 ExitThread */
        extern int receiver_first(int, char **); return receiver_first(c, v);
    }
    delay = mode ? 3000 : 100; k.lpfnWndProc = wp; k.lpszClassName = "copytmo"; RegisterClassA(&k); h = CreateWindowA("copytmo", "", WS_POPUP, 0, 0, 9, 9, 0, 0, 0, 0);
    printf("mode %d, version %08lx\n", mode, GetVersion()); fflush(stdout); GetModuleFileNameA(0, cmd, MAX_PATH); sprintf(cmd + strlen(cmd), " %d s", mode);
    if (0) { recv: delay = 100; k.lpfnWndProc = wp; k.lpszClassName = "copytmo"; RegisterClassA(&k); h = CreateWindowA("copytmo", "", WS_POPUP, 0, 0, 9, 9, 0, 0, 0, 0); while (GetMessageA(&m, 0, 0, 0) > 0) DispatchMessageA(&m); return 0; }
    if (!CreateProcessA(0, cmd, 0, 0, 0, 0, 0, 0, &si, &pi)) return 1; t = GetTickCount();
    if (mode == 3) { DWORD x = 0; HANDLE th; (void)x; (void)th; }
    while (GetTickCount() - t < 8000) { if (mode == 3 && !got && 0) break; while (PeekMessageA(&m, 0, 0, 0, 1)) DispatchMessageA(&m); Sleep(20); }
    printf("  still alive, %d messages\n", got); return 0;
}
int receiver_first(int c, char **v)
{
    static char b[4000]; COPYDATASTRUCT d = { 1, sizeof b, b }; char cmd[MAX_PATH + 20]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; HWND h = 0; int i, n; LRESULT q;
    printf("mode %d, version %08lx\n", mode, GetVersion()); fflush(stdout); GetModuleFileNameA(0, cmd, MAX_PATH); sprintf(cmd + strlen(cmd), " %d r", mode);
    for (n = 0; n < 5; n++) {
        if (!CreateProcessA(0, cmd, 0, 0, 0, 0, 0, 0, &si, &pi)) return 1; for (i = 0; i < 100 && !(h = FindWindowA("copytmo", 0)); i++) Sleep(30);
        strcpy(b, "hello copy"); SetLastError(0); q = SendMessageA(h, WM_COPYDATA, 0, (LPARAM)&d); printf("  %d: SendMessage returned %ld, error %lu, data \"%.10s\" %lu\n", n, (long)q, GetLastError(), b, d.cbData); fflush(stdout);
        TerminateProcess(pi.hProcess, 1); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); Sleep(200);
    }
    printf("  still alive\n"); return 0;
}
