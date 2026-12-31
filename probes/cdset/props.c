/* props.c FILE - the file's Properties window as Explorer opens it (for the KernelEx tab); ends when that window is closed */
#include <windows.h>
#include <shellapi.h>
void entry(void)
{
    SHELLEXECUTEINFOA s; char *p = GetCommandLineA(); int i; MSG m; DWORD t = GetTickCount(); while (*p && *p != ' ') p++; while (*p == ' ') p++;
    for (i = 0; i < (int)sizeof(s); i++) ((volatile char *)&s)[i] = 0;
    s.cbSize = sizeof(s); s.fMask = SEE_MASK_INVOKEIDLIST; s.lpVerb = "properties"; s.lpFile = p; s.nShow = SW_SHOW; ShellExecuteExA(&s);
    SetTimer(NULL, 0, 500, NULL);
    while (GetMessageA(&m, NULL, 0, 0)) { DispatchMessageA(&m); if (GetTickCount() - t > 5000 && !FindWindowA("#32770", NULL)) break; }
    ExitProcess(0);
}
