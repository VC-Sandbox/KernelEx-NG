/*
 * kexdisc.c - KEXDISC.EXE: keeps the KernelEx settings of programs on CDs with their disc (cdrule.h).
 *
 * Runs only while such a setting exists: the KernelEx tab starts it, RunServices starts it with Windows (before anybody can
 * start a program from a disc), and it ends and removes that entry when no setting is left. Measured on Windows 98 SE:
 * WM_DEVICECHANGE says "removed" as soon as Windows sees the change and "arrived" 4-6 s later, though the new disc can be read
 * at once - so after either message it looks once a second for 15 s. With "Auto insert notification" switched off there is no
 * message at all: while a setting is switched on (its disc is in the drive) it looks every 2 s, so that the next disc never gets
 * it. While none is, it does not touch the drive: people switch the notification off to burn CDs. Such a setting then comes back
 * when the KernelEx tab of a file on the disc is opened, or at the next Windows start.
 */
#include "cdrule.h"
static cdr_set_t g_set; static cdr_reset_t g_reset; static cdr_state g_st; static int g_soon, g_n;

static LRESULT CALLBACK wp(HWND w, UINT m, WPARAM p, LPARAM l)
{
    if (m == WM_DEVICECHANGE && (p == 0x8000 || p == 0x8004)) { g_soon = 15; return TRUE; }
    return DefWindowProcA(w, m, p, l);
}
static void run_entry_off(void)
{
    HKEY k;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, CDR_RUN, 0, KEY_SET_VALUE, &k) == ERROR_SUCCESS) { RegDeleteValueA(k, CDR_RUNV); RegCloseKey(k); }
}
void kexdisc_entry(void)
{
    WNDCLASSA c; MSG m; HANDLE ev; HMODULE kx = GetModuleHandleA("KERNELEX.DLL"); HWND w; BYTE *z = (BYTE *)&c; int i;
    typedef DWORD (WINAPI *T_RSP)(DWORD, DWORD); T_RSP rsp = (T_RSP)(void *)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), "RegisterServiceProcess");
    ev = CreateEventA(NULL, FALSE, FALSE, CDR_EVENT);
    if (!ev || GetLastError() == ERROR_ALREADY_EXISTS) { if (ev) SetEvent(ev); ExitProcess(0); }      /* one is enough: it looks again */
    if (!kx) kx = LoadLibraryA("KERNELEX.DLL");
    if (kx) { g_set = (cdr_set_t)(void *)GetProcAddress(kx, "kexSetModuleSettings"); g_reset = (cdr_reset_t)(void *)GetProcAddress(kx, "kexResetModuleSettings"); }
    if (!g_set || !g_reset) ExitProcess(1);
    if (rsp) rsp(0, 1);                                      /* stays when the user logs off */
    for (i = 0; i < (int)sizeof(c); i++) ((volatile BYTE *)z)[i] = 0;
    c.lpfnWndProc = wp; c.hInstance = GetModuleHandleA(NULL); c.lpszClassName = "KexNGDisc"; RegisterClassA(&c);
    w = CreateWindowA("KexNGDisc", "", WS_POPUP, 0, 0, 0, 0, NULL, NULL, c.hInstance, NULL);
    if (w) SetTimer(w, 1, 1000, NULL);
    cdr_sync(g_set, g_reset, &g_st);
    while (w && g_st.total) {
        DWORD r = MsgWaitForMultipleObjects(1, &ev, FALSE, INFINITE, QS_ALLINPUT);
        if (r == WAIT_OBJECT_0) { cdr_sync(g_set, g_reset, &g_st); continue; }
        while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) {
            if (m.message == WM_QUIT) ExitProcess(0);
            if (m.message != WM_TIMER) { DispatchMessageA(&m); continue; }
            g_n++;
            if (g_soon > 0) g_soon--; else if ((!g_st.active && !g_st.held) || (g_n & 1)) continue;
            cdr_sync(g_set, g_reset, &g_st);
        }
    }
    if (w && !g_st.total) run_entry_off();
    ExitProcess(0);
}
