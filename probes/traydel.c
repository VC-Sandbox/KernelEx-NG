/* traydel.c N: adds and deletes a tray icon N times, for several cbSize; also with the window destroyed first and with a second thread sending
 * messages meanwhile. Outlook 2007 faulted in USER.EXE 001e:1dd7 while its icon was deleted. Build twice: subsystem 4.0 and 5.1.
 * i686-w64-mingw32-gcc -O1 -Wl,--subsystem,windows:5.01 ... -luser32 -lshell32 -mconsole */
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
static HWND w; static volatile LONG stop, sent;
static LRESULT CALLBACK wp(HWND h, UINT m, WPARAM a, LPARAM b) { if (m == WM_APP + 1) return 5; return DefWindowProcA(h, m, a, b); }
static DWORD WINAPI th(void *p) { while (!stop) { SendMessageA(w, WM_APP + 1, 0, 0); sent++; Sleep(1); } return 0; }
int main(int c, char **v)
{
    static const int sz[] = { 88, 488, 504 }; int n = c > 1 ? atoi(v[1]) : 100, k, i, m; static BYTE buf[1024]; NOTIFYICONDATAA *d = (void *)buf; WNDCLASSA kc = { 0 }; DWORD t; MSG ms;
    typedef BOOL (WINAPI *T)(DWORD, void *); T sn = (T)GetProcAddress(LoadLibraryA("shell32.dll"), "Shell_NotifyIconA"), sw = (T)GetProcAddress(GetModuleHandleA("shell32.dll"), "Shell_NotifyIconW");
    kc.lpfnWndProc = wp; kc.lpszClassName = "traydel"; RegisterClassA(&kc); printf("version %08lx\n", GetVersion()); fflush(stdout);
    for (m = 0; m < 4; m++) for (k = 0; k < 3; k++) {
        int bad = 0, add = 0; HANDLE h = 0; t = GetTickCount(); w = CreateWindowA("traydel", "", WS_POPUP, 0, 0, 9, 9, 0, 0, 0, 0); stop = 0; sent = 0; if (m == 2) h = CreateThread(0, 0, th, 0, 0, &t), t = GetTickCount();
        for (i = 0; i < n; i++) {
            ZeroMemory(buf, sizeof buf); d->cbSize = m == 3 ? (k == 0 ? 152 : k == 1 ? 936 : 952) : sz[k]; d->hWnd = w; d->uID = 12345; d->uFlags = NIF_ICON | NIF_MESSAGE; d->uCallbackMessage = WM_APP; d->hIcon = LoadIconA(0, (LPCSTR)IDI_APPLICATION);
            add += (m == 3 ? sw : sn)(NIM_ADD, buf) != 0; while (PeekMessageA(&ms, 0, 0, 0, 1)) DispatchMessageA(&ms);
            if (m == 1) DestroyWindow(w); if (!(m == 3 ? sw : sn)(NIM_DELETE, buf)) bad++; if (m == 1) w = CreateWindowA("traydel", "", WS_POPUP, 0, 0, 9, 9, 0, 0, 0, 0);
        }
        stop = 1; if (h) { while (MsgWaitForMultipleObjects(1, &h, 0, 3000, QS_ALLINPUT) == 1) while (PeekMessageA(&ms, 0, 0, 0, 1)) DispatchMessageA(&ms); CloseHandle(h); }
        printf("%-22s size %3lu: %d added, %d deletes failed, %lu ms, %ld messages\n", m == 0 ? "plain" : m == 1 ? "window destroyed first" : m == 2 ? "messages meanwhile" : "Unicode", (DWORD)d->cbSize, add, bad, GetTickCount() - t, sent); fflush(stdout); DestroyWindow(w);
    }
    printf("done\n"); return 0;
}
