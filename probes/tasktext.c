/* tasktext.c - TASKTEXT.EXE out: does the taskbar button follow a new window title? Two windows: one with Windows' caption, one that draws its
 * own (WM_NCCALCSIZE answered 0). The picture of its button must change with the title and come back with the old title.
 * i686-w64-mingw32-gcc -O2 tasktext.c -o TASKTEXT.EXE -mwindows -luser32 -lgdi32 -Wl,--major-subsystem-version,6 -Wl,--minor-subsystem-version,0 */
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
static FILE *t; static int own;
static LRESULT CALLBACK wp(HWND w, UINT m, WPARAM a, LPARAM l)
{
    if (m == WM_NCCALCSIZE && a && GetPropA(w, "own")) return 0;
    return DefWindowProcW(w, m, a, l);
}
static void pump(DWORD ms) { DWORD t0 = GetTickCount(); MSG m; while (GetTickCount() - t0 < ms) { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); Sleep(10); } }
/* the picture of the last button (the taskbar draws the texts itself); 0 = no button */
static DWORD look(void)
{
    HWND tray = FindWindowA("Shell_TrayWnd", NULL), r = FindWindowExA(tray, NULL, "ReBarWindow32", NULL), k, c; int n, x, y; DWORD h = 5381; POINT p = { 0, 0 }; HDC d; RECT q;
    HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, "tasktext"); RECT *v = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    k = FindWindowExA(r ? r : tray, NULL, "MSTaskSwWClass", NULL); c = FindWindowExA(k, NULL, "SysTabControl32", NULL);
    n = (int)SendMessageA(c, TCM_GETITEMCOUNT, 0, 0); if (!n || !SendMessageA(c, TCM_GETITEMRECT, n - 1, (LPARAM)v)) h = 0;
    q = *v; UnmapViewOfFile(v); CloseHandle(m); if (!h) return 0;
    ClientToScreen(c, &p); d = GetDC(NULL);
    for (y = q.top + 3; y < q.bottom - 3; y++) for (x = q.left + 22; x < q.right - 4; x++) h = h * 33 + GetPixel(d, p.x + x, p.y + y);
    ReleaseDC(NULL, d); return h;
}
int main(int c, char **v)
{
    WNDCLASSW k = { 0 }; int bad = 0, r; HWND w; t = fopen(c > 1 ? v[1] : "C:\\TASKTEXT.TXT", "w"); k.lpfnWndProc = wp; k.lpszClassName = L"tasktext"; k.hInstance = GetModuleHandleW(NULL); RegisterClassW(&k);
    for (own = 0; own < 2; own++) {
        w = CreateWindowExW(0, L"tasktext", own ? L"own first" : L"std first", WS_OVERLAPPEDWINDOW, 100, 100, 300, 150, NULL, NULL, k.hInstance, NULL);
        if (own) SetPropA(w, "own", (HANDLE)1);
        SetWindowPos(w, NULL, 100, 100, 300, 150, SWP_FRAMECHANGED | SWP_SHOWWINDOW | SWP_NOZORDER); SetForegroundWindow(w); pump(1500);
        { DWORD a = look(), b, e; const char *n = own ? "own caption" : "Windows' caption";
          SetWindowTextW(w, L"XXXXXXXX"); pump(1500); b = look(); SetWindowTextW(w, own ? L"own first" : L"std first"); pump(1500); e = look();
          r = a && b != a && e == a; fprintf(t, "%s %s: button %08lx, new title %08lx, old title again %08lx\n", r ? "PASS" : "FAIL", n, a, b, e); bad += !r; }
        DestroyWindow(w); pump(500);
    }
    fprintf(t, "failed %d\n", bad); fclose(t); return bad;
}
