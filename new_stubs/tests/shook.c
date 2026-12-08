/*
 * shook.c - SHOOK.DLL: Zen 2 crash hunt, part of MSHELL. A global WH_SHELL hook procedure like the Windows 98 shell's:
 * called back from 16-bit USER inside the thread that creates/shows/hides a top-level window, it forwards the
 * notification to the mini-shell window ("MShellWnd") with PostMessage and calls the next hook.
 */
#include <windows.h>
static HHOOK g_hook;
__declspec(dllexport) LRESULT CALLBACK ShellProc(int code, WPARAM w, LPARAM l)
{
    HWND t = FindWindowA("MShellWnd", NULL);
    if (t && code >= 0) PostMessageA(t, WM_USER + 100 + (code & 0xFF), w, l);
    return CallNextHookEx(g_hook, code, w, l);
}
__declspec(dllexport) void WINAPI SetHookHandle(HHOOK h) { g_hook = h; }
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) { (void)h; (void)r; (void)p; return TRUE; }
