/*
 * killexp.c - KILLEXP.EXE: terminate the shell (Explorer) process that owns Shell_TrayWnd, for test runs that must
 * run without Explorer. Writes C:\KILLEXP.TXT. Test VMs only.
 */
#include <windows.h>
#include <stdio.h>
int main(void)
{
    FILE *o = fopen("C:\\KILLEXP.TXT", "w"); HWND t = FindWindowA("Shell_TrayWnd", NULL); DWORD pid = 0; HANDLE h; BOOL ok = FALSE;
    if (t) GetWindowThreadProcessId(t, &pid);
    h = pid ? OpenProcess(PROCESS_TERMINATE, FALSE, pid) : NULL;
    if (h) { ok = TerminateProcess(h, 0); CloseHandle(h); }
    Sleep(5000);
    fprintf(o, "tray %p pid %08lx terminate %d; tray after 5 s: %p\n", (void *)t, pid, ok, (void *)FindWindowA("Shell_TrayWnd", NULL));
    fclose(o);
    return 0;
}
