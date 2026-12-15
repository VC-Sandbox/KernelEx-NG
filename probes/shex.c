/* shex.c: ShellExecuteExW(open, https URL, SEE_MASK_NOASYNC) - how Google Chrome's uninstaller opens its survey page
 * (chrome/installer/setup/google_chrome_behaviors.cc NavigateToUrlWithHttps). On Windows 98 the setup process then
 * waited forever (a 16-bit thunk in WaitForSingleObject) after an "not enough free memory" box. SHEX <mask hex> runs it
 * with that mask (default 100h) and writes the result and the time it took to C:\SHEX.TXT. */
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    SHELLEXECUTEINFOW i; DWORD t0 = GetTickCount(), m = argc > 1 ? strtoul(argv[1], 0, 16) : 0x100; BOOL r; FILE *f;
    memset(&i, 0, sizeof i); i.cbSize = sizeof i; i.fMask = m; i.lpVerb = L"open";
    i.lpFile = L"https://support.google.com/chrome?p=chrome_uninstall_survey"; i.nShow = SW_SHOWNORMAL;
    CoInitialize(NULL);
    if (argc > 2 && argv[2][0] == 'A') {   /* the ANSI call, same arguments */
        SHELLEXECUTEINFOA a; memset(&a, 0, sizeof a); a.cbSize = sizeof a; a.fMask = m; a.lpVerb = "open";
        a.lpFile = argc > 3 ? argv[3] : "https://support.google.com/chrome?p=chrome_uninstall_survey"; a.nShow = SW_SHOWNORMAL;
        r = ShellExecuteExA(&a); i.hInstApp = a.hInstApp;
    } else
    r = ShellExecuteExW(&i);
    f = fopen("C:\\SHEX.TXT", "a"); fprintf(f, "%s %s mask %lx: ShellExecuteEx %d error %lu hInstApp %p, %lu ms\n", argc > 2 ? argv[2] : "W", argc > 3 ? argv[3] : "url", m, r, GetLastError(), (void *)i.hInstApp, GetTickCount() - t0); fclose(f);
    return 0;
}
