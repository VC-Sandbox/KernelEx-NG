/* userenv_ng.c - KernelEx-NG build 131: added to KernelEx's userenv.dll (../auxiliary/userenv, unchanged).
 * Google's Chrome standalone setup imports EnterCriticalPolicySection statically; KernelEx's resolver never
 * extends a DLL outside SYSTEM, so kexnt's versions could not reach it. No Group Policy on Windows 98:
 * a private critical section stands in for the policy lock. */
#include <windows.h>
static CRITICAL_SECTION g_cs[2]; static LONG g_init;
HANDLE WINAPI EnterCriticalPolicySection(BOOL machine)
{
    int i = machine ? 1 : 0;
    if (InterlockedExchange(&g_init, 1) == 0) { InitializeCriticalSection(&g_cs[0]); InitializeCriticalSection(&g_cs[1]); g_init = 2; }
    while (g_init != 2) Sleep(1);
    EnterCriticalSection(&g_cs[i]);
    return (HANDLE)&g_cs[i];
}
BOOL WINAPI LeaveCriticalPolicySection(HANDLE h)
{
    if (!h || (h != (HANDLE)&g_cs[0] && h != (HANDLE)&g_cs[1])) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    LeaveCriticalSection((CRITICAL_SECTION *)h);
    return TRUE;
}

/* build 152: the private shortcut helpers of Windows 2000/XP's userenv.dll (ordinals 119, 121, 138; names and argument
 * sizes from ReactOS userenv.spec, which mirrors Windows' export table). Windows XP's hotfix installer update.exe imports
 * them statically, so update packages (Windows Imaging Component, XPS Essentials Pack from the .NET 3.5 setup) could
 * not start. A shortcut in a special folder (CSIDL) + subfolder, made through IShellLink as Windows does. */
#include <shlobj.h>
static BOOL link_path(INT csidl, LPCSTR sub, LPCSTR name, char *dir, char *out)
{
    LPITEMIDLIST pidl = NULL; int n;
    if (!name || SHGetSpecialFolderLocation(NULL, csidl & 0xFF, &pidl) != S_OK || !SHGetPathFromIDListA(pidl, dir)) {
        if (pidl) CoTaskMemFree(pidl); SetLastError(ERROR_PATH_NOT_FOUND); return FALSE;
    }
    CoTaskMemFree(pidl);
    if (sub && *sub) { lstrcatA(dir, "\\"); lstrcatA(dir, sub); }
    lstrcpyA(out, dir); lstrcatA(out, "\\"); lstrcatA(out, name);
    n = lstrlenA(out);
    if (n < 4 || lstrcmpiA(out + n - 4, ".lnk")) lstrcatA(out, ".lnk");
    return TRUE;
}
static BOOL make_dirs(char *dir)
{
    char *p;
    for (p = dir + 3; *p; p++) if (*p == '\\') { *p = 0; CreateDirectoryA(dir, NULL); *p = '\\'; }
    return CreateDirectoryA(dir, NULL) || GetLastError() == ERROR_ALREADY_EXISTS;
}
BOOL WINAPI CreateLinkFileExA(INT csidl, LPCSTR sub, LPCSTR name, LPCSTR cmd, LPCSTR icon, INT iconidx, LPCSTR workdir,
                              WORD hotkey, INT show, LPCSTR desc, LPCSTR mui_dll, INT mui_id)
{
    char dir[MAX_PATH * 2], path[MAX_PATH * 2], exe[MAX_PATH], *args = NULL; WCHAR w[MAX_PATH * 2];
    IShellLinkA *sl = NULL; IPersistFile *pf = NULL; HRESULT hr; BOOL init;
    (void)mui_dll; (void)mui_id;
    if (!cmd || !link_path(csidl, sub, name, dir, path)) return FALSE;
    make_dirs(dir);
    lstrcpynA(exe, cmd, MAX_PATH);                                    /* "program" args -> path + arguments */
    if (exe[0] == '"') { char *q = exe + 1; while (*q && *q != '"') q++; if (*q) { *q = 0; args = q + 1; } memmove(exe, exe + 1, lstrlenA(exe)); }
    else { char *q = exe; while (*q && *q != ' ') q++; if (*q) { *q = 0; args = q + 1; } }
    if (args) while (*args == ' ') args++;
    init = SUCCEEDED(CoInitialize(NULL));
    hr = CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkA, (void **)&sl);
    if (SUCCEEDED(hr)) {
        sl->lpVtbl->SetPath(sl, exe);
        if (args && *args) sl->lpVtbl->SetArguments(sl, args);
        if (icon && *icon) sl->lpVtbl->SetIconLocation(sl, icon, iconidx);
        if (workdir && *workdir) sl->lpVtbl->SetWorkingDirectory(sl, workdir);
        if (hotkey) sl->lpVtbl->SetHotkey(sl, hotkey);
        if (show) sl->lpVtbl->SetShowCmd(sl, show);
        if (desc && *desc) sl->lpVtbl->SetDescription(sl, desc);
        hr = sl->lpVtbl->QueryInterface(sl, &IID_IPersistFile, (void **)&pf);
        if (SUCCEEDED(hr)) {
            MultiByteToWideChar(CP_ACP, 0, path, -1, w, MAX_PATH * 2);
            hr = pf->lpVtbl->Save(pf, w, TRUE);
            pf->lpVtbl->Release(pf);
        }
        sl->lpVtbl->Release(sl);
    }
    if (init) CoUninitialize();
    if (FAILED(hr)) { SetLastError(ERROR_CANNOT_MAKE); return FALSE; }
    return TRUE;
}
BOOL WINAPI CreateLinkFileA(INT csidl, LPCSTR sub, LPCSTR name, LPCSTR cmd, LPCSTR icon, INT iconidx, LPCSTR workdir,
                            WORD hotkey, INT show, LPCSTR desc)
{
    return CreateLinkFileExA(csidl, sub, name, cmd, icon, iconidx, workdir, hotkey, show, desc, NULL, 0);
}
BOOL WINAPI DeleteLinkFileA(INT csidl, LPCSTR sub, LPCSTR name, BOOL delete_subdir)
{
    char dir[MAX_PATH * 2], path[MAX_PATH * 2];
    if (!link_path(csidl, sub, name, dir, path)) return FALSE;
    if (!DeleteFileA(path)) return FALSE;
    if (delete_subdir && sub && *sub) RemoveDirectoryA(dir);         /* only when empty, as Windows */
    return TRUE;
}
