/* iconstale.c: DestroyIcon with a handle that was destroyed before. On NT: FALSE, nothing happens. On Windows 98 an icon handle is a 16-bit memory block;
 * does the second call free the block that has the number now? Part 1: icon A destroyed, icon B gets the number, A destroyed again: is B gone?
 * Part 2: the same with the block of a WM_COPYDATA message on its way to another process (Outlook 2007's fault in USER.EXE 001e:1dd7).
 * i686-w64-mingw32-gcc -O1 -Wl,--subsystem,console:5.01 -o iconstale.exe iconstale.c -luser32 -lgdi32 */
#include <windows.h>
#include <stdio.h>
static HICON old[400]; static int n; static volatile LONG go; static HWND w; static int ok, no;
static HICON mk(void) { static BYTE a[128], x[128]; return CreateIcon(0, 32, 32, 1, 1, a, x); }
static LRESULT CALLBACK wp(HWND h, UINT m, WPARAM a, LPARAM b) { if (m == WM_COPYDATA) { Sleep(300); return 9; } return DefWindowProcA(h, m, a, b); }
static DWORD WINAPI th(void *p) { int i; while (!go) Sleep(1); Sleep(100); for (i = 0; i < n; i++) if (DestroyIcon(old[i])) ok++; else no++; return 0; }
int main(int c, char **v)
{
    ICONINFO ii; HICON a, b; int i, same = 0, killed = 0, r2 = 0; DWORD t; WNDCLASSA k = { 0 }; char cmd[MAX_PATH + 9]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    if (c > 1) { MSG m; k.lpfnWndProc = wp; k.lpszClassName = "iconstale"; RegisterClassA(&k); CreateWindowA("iconstale", "", WS_POPUP, 0, 0, 9, 9, 0, 0, 0, 0); while (GetMessageA(&m, 0, 0, 0) > 0) DispatchMessageA(&m); return 0; }
    printf("version %08lx\n", GetVersion());
    for (i = 0; i < 50; i++) { a = mk(); DestroyIcon(a); b = mk(); if (a == b) { same++; r2 += DestroyIcon(a) != 0; if (!GetIconInfo(b, &ii)) killed++; else { DeleteObject(ii.hbmMask); if (ii.hbmColor) DeleteObject(ii.hbmColor); DestroyIcon(b); } } else DestroyIcon(b); }
    printf("part 1: number used again %d of 50, second DestroyIcon true %d, new icon gone %d (same handle, so expected)\n", same, r2, killed);
    a = mk(); DestroyIcon(a); SetLastError(0); i = DestroyIcon(a); printf("part 1b: DestroyIcon again, nothing took the number: %d error %lu, handle %p\n", i, GetLastError(), a); fflush(stdout);
    GetModuleFileNameA(0, cmd, MAX_PATH); strcat(cmd, " r"); CreateProcessA(0, cmd, 0, 0, 0, 0, 0, 0, &si, &pi); for (i = 0; i < 100 && !(w = FindWindowA("iconstale", 0)); i++) Sleep(30);
    for (n = 0; n < 400; n++) old[n] = mk(); for (i = 0; i < 400; i++) DestroyIcon(old[i]);
    for (i = 0; i < 10; i++) { static char d[88]; COPYDATASTRUCT cd = { 1, 88, d }; HANDLE h; LRESULT q; go = 0; ok = no = 0; h = CreateThread(0, 0, th, 0, 0, &t); go = 1; q = SendMessageA(w, WM_COPYDATA, 0, (LPARAM)&cd); WaitForSingleObject(h, 5000);
        printf("part 2, %d: SendMessage %ld, stale DestroyIcon true %d, false %d\n", i, (long)q, ok, no); fflush(stdout); }
    TerminateProcess(pi.hProcess, 0); printf("done\n"); return 0;
}
