/* fadelock.c - Windows 98 freeze: the first AnimateWindow(AW_BLEND) of a process while another thread runs a DLL's start-up code.
 * 16-bit USER, holding the Win16 lock, calls USER32, which does LoadLibrary("MSIMG32.DLL") for AlphaBlend the first time (needs
 * the process's loader lock); a DllMain (runs under the loader lock) that calls USER needs the Win16 lock. Both wait for good, and with the
 * Win16 lock taken the whole desktop stands still. Writes C:\FADELOCK.TXT; the last line is "no deadlock" when all is well.
 * i686-w64-mingw32-gcc -O1 -s -mwindows -o FADELOCK.EXE fadelock.c
 * i686-w64-mingw32-gcc -O1 -s -shared -DDLL -o FADEDLL.DLL fadelock.c */
#include <windows.h>
#ifdef DLL
BOOL WINAPI DllMain(HINSTANCE h, DWORD why, LPVOID r)
{
    if (why == DLL_PROCESS_ATTACH) { HANDLE e = OpenEventA(EVENT_ALL_ACCESS, FALSE, "FADELOCK_IN"); SetEvent(e); Sleep(1000); DestroyWindow(CreateWindowExA(0, "STATIC", "", WS_POPUP, 0, 0, 1, 1, NULL, NULL, h, NULL)); }
    return TRUE;
}
#else
static void say(const char *s)
{
    DWORD n; HANDLE f = CreateFileA("C:\\FADELOCK.TXT", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, 0, NULL);
    SetFilePointer(f, 0, NULL, FILE_END); WriteFile(f, s, lstrlenA(s), &n, NULL); WriteFile(f, "\r\n", 2, &n, NULL); FlushFileBuffers(f); CloseHandle(f);
}
static HANDLE g_go;
static DWORD WINAPI loader(LPVOID p) { WaitForSingleObject(g_go, 8000); say(LoadLibraryA("FADEDLL.DLL") ? "DLL loaded" : "FADEDLL.DLL not found"); return 0; }
static HANDLE g_in; static int g_done;
/* the window is asked to draw itself for the fade: now let the other thread enter the DLL's start-up code, then go on */
static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM a, LPARAM b)
{
    if (m == WM_PRINT || m == WM_PRINTCLIENT) {        /* without an answer AnimateWindow gives up (error 87) */
        RECT r; GetClientRect(w, &r); FillRect((HDC)a, &r, (HBRUSH)GetStockObject(LTGRAY_BRUSH));
        if (!g_done) { g_done = m; SetEvent(g_go); WaitForSingleObject(g_in, 5000); }    /* last: no loader lock needed after it */
        return 1;
    }
    return DefWindowProcA(w, m, a, b);
}
int WINAPI WinMain(HINSTANCE hi, HINSTANCE hp, LPSTR cmd, int show)
{
    DWORD id; HANDLE t; HWND w; MSG m; WNDCLASSA c = {0}; char b[120]; DWORD t0, e; BOOL ok;
    DeleteFileA("C:\\FADELOCK.TXT"); say("start");
    g_go = CreateEventA(NULL, TRUE, FALSE, NULL); g_in = CreateEventA(NULL, TRUE, FALSE, "FADELOCK_IN");
    c.lpfnWndProc = proc; c.hInstance = hi; c.lpszClassName = "fadelock"; c.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1); RegisterClassA(&c);
    w = CreateWindowExA(WS_EX_TOOLWINDOW, "fadelock", "fadelock", WS_POPUP | WS_BORDER, 100, 100, 300, 200, NULL, NULL, hi, NULL);   /* hidden */
    t = CreateThread(NULL, 0, loader, NULL, 0, &id);
    Sleep(1000); say("first fade");
    t0 = GetTickCount(); SetLastError(0); ok = AnimateWindow(w, 400, 0x80000); e = GetLastError(); t0 = GetTickCount() - t0;     /* AW_BLEND */
    while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m);
    wsprintfA(b, "faded in: %d error %d, %d ms (first message %x, msimg32 %x)", ok, e, t0, g_done, GetModuleHandleA("MSIMG32.DLL")); say(b); WaitForSingleObject(t, 10000); say("no deadlock");
    return 0;
}
#endif
