/* cdwatch.c SECONDS - logs WM_DEVICECHANGE as a hidden top-level window gets it, and what a look at each CD drive costs. C:\CDWATCH.TXT */
#include <windows.h>
static HANDLE g; static void put(const char *s) { DWORD n; WriteFile(g, s, lstrlenA(s), &n, NULL); }
static LRESULT CALLBACK wp(HWND w, UINT m, WPARAM p, LPARAM l)
{
    if (m == WM_DEVICECHANGE) {
        char b[200]; DWORD *d = (DWORD *)l;
        wsprintfA(b, "%lu WM_DEVICECHANGE %lx type %lx mask %lx flags %lx\r\n", GetTickCount(), (DWORD)p, l ? d[1] : 0, l && d[1] == 2 ? d[3] : 0, l && d[1] == 2 ? d[4] & 0xffff : 0); put(b); return TRUE;
    }
    return DefWindowProcA(w, m, p, l);
}
static void look(void)
{
    char r[4] = "C:\\", l[32], b[200]; int i; DWORD t, sn; BOOL ok; UINT em = SetErrorMode(SEM_FAILCRITICALERRORS);
    for (i = 2; i < 26; i++) { r[0] = (char)('A' + i); if (GetDriveTypeA(r) != DRIVE_CDROM) continue;
        l[0] = 0; sn = 0; t = GetTickCount(); ok = GetVolumeInformationA(r, l, 32, &sn, NULL, NULL, NULL, 0);
        wsprintfA(b, "%lu look %s ok %d label '%s' serial %08lx error %lu, %lu ms\r\n", GetTickCount(), r, ok, l, sn, ok ? 0 : GetLastError(), GetTickCount() - t); put(b); }
    SetErrorMode(em);
}
void entry(void)
{
    WNDCLASSA c; MSG m; DWORD t0 = GetTickCount(), sec = 0; char *p = GetCommandLineA(); while (*p) p++; while (p[-1] >= '0' && p[-1] <= '9') p--; while (*p) sec = sec * 10 + *p++ - '0';
    ZeroMemory(&c, sizeof(c)); c.lpfnWndProc = wp; c.hInstance = GetModuleHandleA(NULL); c.lpszClassName = "cdwatch"; RegisterClassA(&c);
    g = CreateFileA("C:\\CDWATCH.TXT", GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_FLAG_WRITE_THROUGH, NULL);
    CreateWindowA("cdwatch", "", WS_OVERLAPPED, 0, 0, 0, 0, NULL, NULL, c.hInstance, NULL); SetTimer(NULL, 0, 5000, NULL); look();
    while (GetTickCount() - t0 < sec * 1000 && GetMessageA(&m, NULL, 0, 0)) { if (m.message == WM_TIMER) look(); DispatchMessageA(&m); }
    ExitProcess(0);
}
