/* setup.c - test CD program: appends which disc it came from and the Windows version it is told to C:\CDV.TXT */
#include <windows.h>
void entry(void)
{
    OSVERSIONINFOA v; char b[200], d[32] = "?", me[MAX_PATH]; DWORD n, sn = 0; HANDLE h;
    v.dwOSVersionInfoSize = sizeof(v); GetVersionExA(&v); GetModuleFileNameA(NULL, me, MAX_PATH);
    me[3] = 0; GetVolumeInformationA(me, d, sizeof(d), &sn, NULL, NULL, NULL, 0);
    wsprintfA(b, "%s disc %s %08lx: platform %lu version %lu.%lu %s\r\n", me, d, sn, v.dwPlatformId, v.dwMajorVersion, v.dwMinorVersion, v.szCSDVersion);
    h = CreateFileA("C:\\CDV.TXT", GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_ALWAYS, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) { SetFilePointer(h, 0, NULL, FILE_END); WriteFile(h, b, lstrlenA(b), &n, NULL); CloseHandle(h); }
    { char *c = GetCommandLineA(); while (*c) c++; if (c[-1] == 'w') { SetCurrentDirectoryA("C:\\"); Sleep(20000); } }   /* "w": stay for 20 s */
    ExitProcess(0);
}
