/* kexmsi.c - KEXMSI.EXE "<package.msi>": the program of the .msi Open verb (double-click) after KEXSETUP (build 174).
 *
 * Windows 98's Windows Installer 2.0 cannot open packages made for Windows Installer 3+ (version-4 compound files,
 * summary asking for a newer installer) and refuses packages whose launch conditions need Windows NT. kexnt
 * (msicompat_ext.c) converts such packages when a MODERN program installs them, so they install - but a double-click
 * ran msiexec, a Windows 98 program. KEXMSI asks kexnt (KexNG_MsiCheck) whether Windows Installer 2.0 handles the
 * package as it is:
 *   yes -> the original Open command KEXSETUP saved (HKLM\Software\KernelEx\KexNG MsiOpenCmd, normally
 *          msiexec /i "%1") runs unchanged, so packages that always worked are installed exactly as before;
 *   no  -> KEXMSI installs it itself with Windows Installer's full user interface (MsiInstallProductW from a modern
 *          program, where kexnt's conversion applies). KEXSETUP gives KEXMSI.EXE a Windows 10 profile, so launch
 *          conditions answer as on Windows 8.1 / 10 (Windows Installer 5 reports 6.3).
 * The decision is noted in %WINDIR%\KEXMSI.LOG. */
#include <windows.h>
#include <msi.h>

typedef DWORD (WINAPI *T_CHECK)(LPCSTR);

static void run_original(const char *pkg)
{
    char cmd[2 * MAX_PATH + 512], tpl[MAX_PATH + 256] = "", *o = cmd; const char *t;
    STARTUPINFOA si; PROCESS_INFORMATION pi; HKEY k; DWORD n = sizeof(tpl), type;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_READ, &k) == ERROR_SUCCESS) {
        if (RegQueryValueExA(k, "MsiOpenCmd", NULL, &type, (BYTE *)tpl, &n) != ERROR_SUCCESS || type != REG_SZ) tpl[0] = 0;
        RegCloseKey(k);
    }
    if (!tpl[0]) lstrcpyA(tpl, "msiexec.exe /i \"%1\"");          /* Windows 98's own default */
    for (t = tpl; *t && o < cmd + sizeof(cmd) - MAX_PATH - 2; t++) {
        if (t[0] == '%' && (t[1] == '1' || t[1] == 'L' || t[1] == 'l')) { lstrcpyA(o, pkg); o += lstrlenA(pkg); t++; }
        else if (t[0] == '%' && t[1] == '*') { t++; while (o > cmd && o[-1] == ' ') o--; }   /* "the other arguments": none here */
        else *o++ = *t;
    }
    *o = 0;
    ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si);
    if (CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
    else {
        char m[MAX_PATH + 128];
        wsprintfA(m, "Could not start Windows Installer (error %lu):\n%s", GetLastError(), cmd);
        MessageBoxA(NULL, m, "Windows Installer", MB_ICONERROR);
    }
}

int WINAPI WinMain(HINSTANCE hi, HINSTANCE hp, LPSTR cl, int show)
{
    char pkg[MAX_PATH], full[MAX_PATH], *fp; WCHAR w[MAX_PATH]; const char *p = cl; int i = 0; HMODULE kn; T_CHECK check; DWORD why = 0; UINT r;
    (void)hi; (void)hp; (void)show;
    while (*p == ' ') p++;
    if ((p[0] == '/' || p[0] == '-') && (p[1] == 'i' || p[1] == 'I') && p[2] == ' ') { p += 3; while (*p == ' ') p++; }   /* "/i <package>" too */
    if (*p == '"') { p++; while (*p && *p != '"' && i < MAX_PATH - 1) pkg[i++] = *p++; }
    else while (*p && i < MAX_PATH - 1) pkg[i++] = *p++;
    while (i && pkg[i - 1] == ' ') i--;
    pkg[i] = 0;
    if (!pkg[0]) { MessageBoxA(NULL, "Usage: KEXMSI <package.msi>", "KernelEx-NG", MB_ICONINFORMATION); return 87; }
    if (!GetFullPathNameA(pkg, MAX_PATH, full, &fp)) lstrcpyA(full, pkg);
    kn = GetModuleHandleA("KEXNT.DLL");
    check = kn ? (T_CHECK)GetProcAddress(kn, "KexNG_MsiCheck") : NULL;
    if (check) why = check(full);
    if (!check || why == 0 || why == 0xFFFFFFFFUL) { run_original(full); return 0; }
    MultiByteToWideChar(CP_ACP, 0, full, -1, w, MAX_PATH);
    MsiSetInternalUI(INSTALLUILEVEL_FULL, NULL);
    r = MsiInstallProductW(w, L"");
    if (r != ERROR_SUCCESS && r != ERROR_INSTALL_USEREXIT && r != ERROR_SUCCESS_REBOOT_REQUIRED && r != 1641 /* reboot initiated */ &&
        r != ERROR_INSTALL_FAILURE /* the installer's own dialog said why */) {
        char m[MAX_PATH + 128];
        wsprintfA(m, "Windows Installer could not install\n%s\n(error %u).", full, r);
        MessageBoxA(NULL, m, "Windows Installer", MB_ICONERROR);
    }
    return (int)r;
}
