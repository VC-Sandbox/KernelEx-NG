/* userenv_ng.c - KernelEx-NG build 131: added to KernelEx's userenv.dll (../auxiliary/userenv, unchanged).
 * Google's Chrome standalone setup imports EnterCriticalPolicySection statically; KernelEx's resolver never
 * extends a DLL outside SYSTEM, so kexnt's versions could not reach it. No Group Policy on Windows 98:
 * a private critical section stands in for the policy lock. */
/* compat.h renames these two for userenv.c */
#undef CreateEnvironmentBlock
#undef DestroyEnvironmentBlock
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

/* build 217: CreateEnvironmentBlock / DestroyEnvironmentBlock (KernelEx's versions only returned FALSE). Office 2010's
 * Protected View makes the environment of its sandboxed process with it, puts the process' own TEMP folder in and
 * passes the block to CreateProcessAsUserW; without a block the file did not open ("Word experienced an error trying
 * to open the file"). Windows 98 has one environment for everything, so the block holds this process' variables
 * (whatever the token and `inherit` say), plus the variables every NT environment has when kexnt answers them
 * (env_ext.c), as Unicode strings sorted by name, ended by an empty string. */
static int env_name_cmp(const char *a, const char *b)
{
    for (;; a++, b++) {
        unsigned char x = (unsigned char)*a, y = (unsigned char)*b;
        if (x == '=') x = 0;
        if (y == '=') y = 0;
        if (x >= 'a' && x <= 'z') x -= 32;
        if (y >= 'a' && y <= 'z') y -= 32;
        if (x != y) return (int)x - (int)y;
        if (!x) return 0;
    }
}
BOOL WINAPI CreateEnvironmentBlock_NG(LPVOID *out, HANDLE token, BOOL inherit)
{
    static const char *const nt[] = { "ALLUSERSPROFILE", "APPDATA", "CommonProgramFiles", "LOCALAPPDATA", "PROCESSOR_ARCHITECTURE",
                                      "ProgramFiles", "SystemDrive", "SystemRoot" };
    typedef DWORD (WINAPI *T_GEV)(LPCSTR, LPSTR, DWORD);
    char *env, *p, *extra, *x; const char **v; WCHAR *w; HANDLE heap = GetProcessHeap(); HMODULE kx; T_GEV gev;
    int n = 0, i, j; DWORD chars = 1, pos = 0, le = ERROR_NOT_ENOUGH_MEMORY; BOOL ok = FALSE;
    (void)token; (void)inherit;
    if (!out) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    *out = NULL;
    if (!(env = GetEnvironmentStringsA())) return FALSE;
    for (p = env; *p; p += lstrlenA(p) + 1) n++;
    v = (const char **)HeapAlloc(heap, 0, (n + 8) * sizeof(*v));
    extra = (char *)HeapAlloc(heap, 0, 8 * (MAX_PATH + 32));
    if (v && extra) {
        for (n = 0, p = env; *p; p += lstrlenA(p) + 1) if (*p != '=') v[n++] = p;
        kx = GetModuleHandleA("KEXNT.DLL");
        gev = kx ? (T_GEV)(void *)GetProcAddress(kx, "GetEnvironmentVariableA") : NULL;
        for (i = 0, x = extra; gev && i < 8; i++) {
            for (j = 0; j < n && env_name_cmp(v[j], nt[i]); j++) ;
            if (j < n) continue;                                  /* set: never changed */
            lstrcpyA(x, nt[i]); lstrcatA(x, "=");
            j = lstrlenA(x);
            *(x + j) = 0;
            { DWORD r = gev(nt[i], x + j, MAX_PATH); if (!r || r >= MAX_PATH) continue; }
            v[n++] = x; x += lstrlenA(x) + 1;
        }
        for (i = 1; i < n; i++) {
            const char *t = v[i];
            for (j = i; j > 0 && env_name_cmp(v[j - 1], t) > 0; j--) v[j] = v[j - 1];
            v[j] = t;
        }
        for (i = 0; i < n; i++) chars += (DWORD)MultiByteToWideChar(CP_ACP, 0, v[i], -1, NULL, 0);
        if (n == 0) chars++;
        if ((w = (WCHAR *)HeapAlloc(heap, HEAP_ZERO_MEMORY, chars * sizeof(WCHAR))) != NULL) {
            for (i = 0; i < n; i++) pos += (DWORD)MultiByteToWideChar(CP_ACP, 0, v[i], -1, w + pos, (int)(chars - pos));
            *out = w; ok = TRUE;
        }
    }
    if (v) HeapFree(heap, 0, (void *)v);
    if (extra) HeapFree(heap, 0, extra);
    FreeEnvironmentStringsA(env);
    SetLastError(ok ? ERROR_SUCCESS : le);
    return ok;
}
BOOL WINAPI DestroyEnvironmentBlock_NG(LPVOID env)
{
    if (!env) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    return HeapFree(GetProcessHeap(), 0, env);
}

/* AppContainer profiles for DLLs that import them statically (CEF's libcef.dll, Steam's steamwebhelper.exe): "linked to missing
 * export USERENV.DLL:CreateAppContainerProfile". Chrome and Edge ask with GetProcAddress and get kexnt's functions
 * (appcont_ext.c); these hand over to the same ones. */
static FARPROC kx(const char *n) { static HMODULE m; if (!m) m = LoadLibraryA("KEXNT.DLL"); return m ? GetProcAddress(m, n) : NULL; }
HRESULT WINAPI ng_CreateAppContainerProfile(PCWSTR name, PCWSTR display, PCWSTR desc, PVOID caps, DWORD ncaps, PVOID *sid)
{ typedef HRESULT (WINAPI *T)(PCWSTR, PCWSTR, PCWSTR, PVOID, DWORD, PVOID *); T f = (T)(void *)kx("CreateAppContainerProfile"); return f ? f(name, display, desc, caps, ncaps, sid) : E_NOTIMPL; }
HRESULT WINAPI ng_DeleteAppContainerProfile(PCWSTR name)
{ typedef HRESULT (WINAPI *T)(PCWSTR); T f = (T)(void *)kx("DeleteAppContainerProfile"); return f ? f(name) : E_NOTIMPL; }
HRESULT WINAPI ng_DeriveAppContainerSidFromAppContainerName(PCWSTR name, PVOID *sid)
{ typedef HRESULT (WINAPI *T)(PCWSTR, PVOID *); T f = (T)(void *)kx("DeriveAppContainerSidFromAppContainerName"); return f ? f(name, sid) : E_NOTIMPL; }
HRESULT WINAPI ng_DeriveRestricted(PVOID parent, PCWSTR name, PVOID *sid)
{ typedef HRESULT (WINAPI *T)(PVOID, PCWSTR, PVOID *); T f = (T)(void *)kx("DeriveRestrictedAppContainerSidFromAppContainerSidAndRestrictedName"); return f ? f(parent, name, sid) : E_NOTIMPL; }
