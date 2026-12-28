/*
 * actctx_ext.c - activation contexts and a few shell/COM functions Firefox 52 imports (KernelEx-NG build 126).
 *
 * Measured (Firefox 52.9 ESR as installed by its setup, KEXCRASH_firefox.LOG): "Couldn't load XPCOM" -
 * LoadLibrary(xul.dll) error 31, "linked to missing export KERNEL32.DLL:CreateActCtxW". GPA.EXE over all 804
 * imports of firefox.exe / xul / mozglue / nss3 / lgpllibs: missing were CreateActCtxW, ActivateActCtx,
 * DeactivateActCtx, ReleaseActCtx (KERNEL32), SHParseDisplayName (SHELL32, already in sysdll_ext.c), CoGetContextToken, CoGetInterceptor,
 * CoGetInterceptorFromTypeInfo (OLE32); VerSetConditionMask / VerifyVersionInfo come from the version profiles.
 *
 * Activation contexts select side-by-side assemblies; Windows 98 has none, so every DLL load finds the one copy
 * there is. A context is accepted (a small object with a reference count), activating it changes nothing and
 * returns a cookie, as on XP for a manifest that names no assemblies. FindActCtxSectionString is NOT provided, so
 * code that asks which assembly a name maps to still sees "not available" (the VC++ 2008 CRT's manifest check).
 */
#include "kexnt_common.h"
#ifndef SEE_MASK_NOCLOSEPROCESS
#define SEE_MASK_NOCLOSEPROCESS 0x40
#endif

typedef struct { DWORD magic; volatile LONG ref; } KACTCTX;
#define ACT_MAGIC 0x4354434BUL       /* "KCTC" */
static KACTCTX g_default = { ACT_MAGIC, 0x40000000 };
static volatile LONG g_cookie;

static BOOL valid_ctx(HANDLE h) { return h && h != INVALID_HANDLE_VALUE && !IsBadReadPtr(h, sizeof(KACTCTX)) && ((KACTCTX *)h)->magic == ACT_MAGIC; }

static HANDLE make_ctx(DWORD cb, const void *src)
{
    KACTCTX *c;
    if (!src || IsBadReadPtr(src, 4) || *(const DWORD *)src < 8 || cb < 8) { SetLastError(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    if (!(c = (KACTCTX *)HeapAlloc(GetProcessHeap(), 0, sizeof(*c)))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    c->magic = ACT_MAGIC; c->ref = 1;
    return (HANDLE)c;
}
HANDLE KEXAPI kex_CreateActCtxW(const void *ac) { return make_ctx(ac && !IsBadReadPtr(ac, 4) ? *(const DWORD *)ac : 0, ac); }
HANDLE KEXAPI kex_CreateActCtxA(const void *ac) { return make_ctx(ac && !IsBadReadPtr(ac, 4) ? *(const DWORD *)ac : 0, ac); }
VOID KEXAPI kex_AddRefActCtx(HANDLE h) { if (valid_ctx(h) && h != (HANDLE)&g_default) InterlockedIncrement(&((KACTCTX *)h)->ref); }
VOID KEXAPI kex_ReleaseActCtx(HANDLE h)
{
    if (!valid_ctx(h) || h == (HANDLE)&g_default) return;
    if (InterlockedDecrement(&((KACTCTX *)h)->ref) == 0) { ((KACTCTX *)h)->magic = 0; HeapFree(GetProcessHeap(), 0, h); }
}
BOOL KEXAPI kex_ActivateActCtx(HANDLE h, ULONG_PTR *cookie)
{
    if (!cookie) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (h && h != INVALID_HANDLE_VALUE && !valid_ctx(h)) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    *cookie = (ULONG_PTR)(InterlockedIncrement(&g_cookie) | 0x10000);
    return TRUE;
}
BOOL KEXAPI kex_DeactivateActCtx(DWORD flags, ULONG_PTR cookie) { (void)flags; (void)cookie; return TRUE; }
BOOL KEXAPI kex_GetCurrentActCtx(HANDLE *h)
{
    if (!h) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    *h = NULL;                                       /* the process default (no context active) */
    return TRUE;
}

/* COM+ contexts and interceptors (Windows 2000+ COM): not there on Windows 98 */
/* CoGetContextToken: nt61_ext.c (build 144, with CoGetObjectContext) */
HRESULT KEXAPI kex_CoGetInterceptor(REFIID a, void *b, REFIID c, void **d) { (void)a; (void)b; (void)c; if (d) *d = NULL; return E_NOTIMPL; }
HRESULT KEXAPI kex_CoGetInterceptorFromTypeInfo(REFIID a, void *b, void *c, REFIID d, void **e) { (void)a; (void)b; (void)c; (void)d; if (e) *e = NULL; return E_NOTIMPL; }

/* ---- the "runas" verb (build 126) ----
 * Measured (VC++ 2015-2022 setup, Burn 3.14, run as Windows 7): to start its per-machine part Burn calls
 * ShellExecuteEx with the verb "runas" (elevation, Vista+). Windows 98 has no such verb -> ERROR_NO_ASSOCIATION
 * (0x80070483 "Failed to launch elevated child process"). Every Windows 98 user already has full rights, so
 * "runas" is carried out as the default verb, the way an administrator without UAC gets it. */
typedef BOOL (WINAPI *T_SEEW)(void *);
typedef HINSTANCE (WINAPI *T_SEW)(HWND, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, INT);
typedef HINSTANCE (WINAPI *T_SEA)(HWND, LPCSTR, LPCSTR, LPCSTR, LPCSTR, INT);
FARPROC kex_prev_impl(const char *dll, const char *name);
FARPROC kex_sysproc(const char *dll, const char *name);
static BOOL kex_ShellExecuteExW_0(void *info); static BOOL kex_ShellExecuteExA_0(void *info);
static HINSTANCE kex_ShellExecuteW_0(HWND, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, INT); static HINSTANCE kex_ShellExecuteA_0(HWND, LPCSTR, LPCSTR, LPCSTR, LPCSTR, INT);
static BOOL is_runas_w(LPCWSTR v) { return v && !IsBadStringPtrW(v, 16) && (v[0] | 32) == 'r' && (v[1] | 32) == 'u' && (v[2] | 32) == 'n' && (v[3] | 32) == 'a' && (v[4] | 32) == 's' && !v[5]; }
static BOOL is_runas_a(LPCSTR v) { return v && !IsBadStringPtrA(v, 16) && !lstrcmpiA(v, "runas"); }
/* build 206: KernelEx 4.5's ShellExecuteExA_fix (apilibs/kexbases/shell32/shexec.c; ShellExecuteA, ShellExecuteW and
 * ShellExecuteExW reach it too) means to start ".exe" files itself with CreateProcess, but tests
 * strpbrk(lpFile, ".exe") - true for any name with '.', 'e' or 'x'. Every "open" of a URL or document from a program
 * KernelEx runs became CreateProcess(that name): failure SE_ERR_FNF (2), and with SEE_MASK_NOASYNC (98's
 * SEE_MASK_FLAG_DDEWAIT) the call never returned after its error box. Measured (probes/shex.c): the same ShellExecuteExW
 * of an https URL succeeds in a plain Windows 98 program (hInstApp 2Ah) and fails under every KernelEx profile; Google
 * Chrome's uninstaller hung opening its survey page. An "open" (or default verb) of anything but an .exe goes to Windows
 * 98's own SHELL32 function. KexNG\NoShellExecFix=1: KernelEx's path (A/B). */
static int shx_off(void)
{
    static LONG off = -1;
    if (off < 0) {
        HKEY hk; DWORD v = 0, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "NoShellExecFix", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 0;
            RegCloseKey(hk);
        }
        off = v != 0;
    }
    return (int)off;
}
static BOOL open_verb_w(LPCWSTR v) { return !v || IsBadStringPtrW(v, 8) || !v[0] || ((v[0] | 32) == 'o' && (v[1] | 32) == 'p' && (v[2] | 32) == 'e' && (v[3] | 32) == 'n' && !v[4]); }
static BOOL open_verb_a(LPCSTR v) { return !v || IsBadStringPtrA(v, 8) || !v[0] || !lstrcmpiA(v, "open"); }
static BOOL is_exe_w(LPCWSTR f) { int n; if (!f || IsBadStringPtrW(f, 4096)) return TRUE; n = lstrlenW(f); while (n && (f[n - 1] == '"' || f[n - 1] == ' ')) n--;
    return n >= 4 && f[n - 4] == '.' && (f[n - 3] | 32) == 'e' && (f[n - 2] | 32) == 'x' && (f[n - 1] | 32) == 'e'; }
static BOOL is_cmd_w(LPCWSTR f) { int n; if (!f || IsBadStringPtrW(f, 4096)) return FALSE; n = lstrlenW(f); while (n && (f[n - 1] == '"' || f[n - 1] == ' ')) n--;
    return n >= 4 && f[n - 4] == '.' && (f[n - 3] | 32) == 'c' && (f[n - 2] | 32) == 'm' && (f[n - 1] | 32) == 'd'; }
static BOOL is_exe_a(LPCSTR f) { int n; if (!f || IsBadStringPtrA(f, 4096)) return TRUE; n = lstrlenA(f); while (n && (f[n - 1] == '"' || f[n - 1] == ' ')) n--;
    return n >= 4 && f[n - 4] == '.' && (f[n - 3] | 32) == 'e' && (f[n - 2] | 32) == 'x' && (f[n - 1] | 32) == 'e'; }
/* build 206: URLs. Windows 98's shell opens a URL by starting the browser and talking to it by DDE (IE: WWW_OpenURL).
 * Inside a program KernelEx runs with a profile, 98's SHELL32 is resolved with that profile (core/resolver.cpp
 * get_config, LDR_OVERRIDE_PROC_MOD) and the DDE part fails: the page opens, but ShellExecuteEx reports
 * SE_ERR_FNF after an error box ("not enough free memory"), and with SEE_MASK_NOASYNC (98: SEE_MASK_FLAG_DDEWAIT)
 * it never returns - Google Chrome's uninstaller hung opening its survey page. Measured (probes/shex.c): the same call
 * in a plain Windows 98 process succeeds (hInstApp 2Ah) under KernelEx's Default mode; under NT40 .. WIN10 profiles
 * it fails. So the URL is handed to a Windows 98 process: rundll32 url.dll,FileProtocolHandler <url> (the
 * shell's documented URL handler; KEXSETUP gives RUNDLL32.EXE KernelEx's Default mode so it does not inherit the
 * program's profile). KexNG\NoUrlHelper=1: in-process (A/B). */
static int urlh_off(void)
{
    static LONG off = -1;
    if (off < 0) {
        HKEY hk; DWORD v = 0, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "NoUrlHelper", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 0;
            RegCloseKey(hk);
        }
        off = v != 0;
    }
    return (int)off;
}
/* "scheme:..." with a scheme of 2+ letters (not "C:\"), no spaces before the colon */
static BOOL is_url_a(const char *f)
{
    int i;
    if (!f || IsBadStringPtrA(f, 4096)) return FALSE;
    for (i = 0; f[i] && f[i] != ':'; i++) if (!((f[i] | 32) >= 'a' && (f[i] | 32) <= 'z') && !(i && ((f[i] >= '0' && f[i] <= '9') || f[i] == '+' || f[i] == '-' || f[i] == '.'))) return FALSE;
    return f[i] == ':' && i >= 2;
}
/* returns 1 when handled; *proc gets the helper's process handle if wanted */
static int url_helper(const char *url, HANDLE *proc)
{
    char cmd[2300], sys[MAX_PATH]; STARTUPINFOA si; PROCESS_INFORMATION pi; int n;
    if (urlh_off() || !is_url_a(url) || (n = lstrlenA(url)) > 2048) return 0;
    if (!GetWindowsDirectoryA(sys, sizeof sys)) return 0;
    lstrcpyA(cmd, "\""); lstrcatA(cmd, sys); lstrcatA(cmd, "\\RUNDLL32.EXE\" url.dll,FileProtocolHandler "); lstrcatA(cmd, url);
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 0;
    CloseHandle(pi.hThread);
    if (proc) *proc = pi.hProcess; else CloseHandle(pi.hProcess);
    {   static LONG k; if (InterlockedIncrement(&k) <= 3) { void kex_crashnote(const char *, DWORD, DWORD, DWORD, DWORD); kex_crashnote("ShellExecute of a URL: opened through rundll32 url.dll,FileProtocolHandler (Windows 98 process)", 0, 0, 0, 0); } }
    return 1;
}
static void shx_note(void) { static LONG n; if (InterlockedIncrement(&n) <= 3) { void kex_crashnote(const char *, DWORD, DWORD, DWORD, DWORD); kex_crashnote("ShellExecute(Ex) open of a non-program: Windows 98's SHELL32 (KernelEx 4.5's strpbrk test bypassed)", 0, 0, 0, 0); } }
/* build 216: "open" (or the default verb, or "runas" - Windows 98 has no elevation) of a program: started with
 * CreateProcess as Windows NT's shell does, "file" + parameters, the directory, the show state and SEE_MASK_NOCLOSEPROCESS
 * honoured. Windows 98's ShellExecuteEx refuses a program whose parameters are long (measured, probes/shexe.c: 20
 * characters start it, 600 give "Access to the specified device, path, or file is denied", error 5), and KernelEx 4.5's
 * ShellExecuteExA_fix passes the parameters to CreateProcess without the program name. Microsoft Edge's updater hands
 * the install over to its installed copy with ShellExecuteEx("...\MicrosoftEdgeUpdate.exe", "/handoff ..." of 540
 * characters): "Failed to ::ShellExecuteEx", the install was rolled back (0x80040708). Not used with an ID list or a
 * class (masks 01/02/0C). KexNG\NoShellExecCreate=1: as before. */
BOOL KEXAPI kex_CreateProcessW(LPCWSTR app, LPWSTR cmd, LPSECURITY_ATTRIBUTES pa, LPSECURITY_ATTRIBUTES ta, BOOL inh, DWORD fl,
                               LPVOID env, LPCWSTR dir, LPSTARTUPINFOW si, LPPROCESS_INFORMATION pi);
static int shx_create_off(void)
{
    static LONG off = -1;
    if (off < 0) {
        HKEY hk; DWORD v = 0, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "NoShellExecCreate", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 0;
            RegCloseKey(hk);
        }
        off = v != 0;
    }
    return (int)off;
}
/* returns -1 when not handled here; else TRUE/FALSE */
static int shx_create_w(void *info)
{
    DWORD cb = *(DWORD *)info, mask = *(DWORD *)((BYTE *)info + 4);
    LPCWSTR verb = *(LPCWSTR *)((BYTE *)info + 12), file = *(LPCWSTR *)((BYTE *)info + 16),
            par = *(LPCWSTR *)((BYTE *)info + 20), dir = *(LPCWSTR *)((BYTE *)info + 24);
    int show = *(int *)((BYTE *)info + 28), fl, pl; WCHAR *cmd; STARTUPINFOW si; PROCESS_INFORMATION pi; BOOL r; DWORD e;
    if (cb < 60 || shx_create_off() || (mask & 0x0F) || !file || IsBadStringPtrW(file, MAX_PATH) || !file[0] ||
        !(open_verb_w(verb) || is_runas_w(verb)) || !(is_exe_w(file) || is_cmd_w(file))) return -1;   /* .cmd: KEXCMD.EXE (procspawn_ext.c) */
    if (par && IsBadStringPtrW(par, 32768)) par = NULL;
    if (dir && (IsBadStringPtrW(dir, MAX_PATH) || !dir[0])) dir = NULL;
    fl = lstrlenW(file); pl = par ? lstrlenW(par) : 0;
    if (!(cmd = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (fl + pl + 4) * sizeof(WCHAR)))) return -1;
    if (file[0] == '"') lstrcpyW(cmd, file); else { cmd[0] = '"'; lstrcpyW(cmd + 1, file); lstrcatW(cmd, L"\""); }
    if (pl) { lstrcatW(cmd, L" "); lstrcatW(cmd, par); }
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si); si.dwFlags = STARTF_USESHOWWINDOW; si.wShowWindow = (WORD)show;
    r = kex_CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, dir, &si, &pi); e = GetLastError();
    HeapFree(GetProcessHeap(), 0, cmd);
    if (!r) {
        DWORD se = e == ERROR_FILE_NOT_FOUND ? 2 : e == ERROR_PATH_NOT_FOUND ? 3 : e == ERROR_ACCESS_DENIED ? 5 : e == ERROR_BAD_EXE_FORMAT ? 11 : 31;
        *(DWORD *)((BYTE *)info + 32) = se; SetLastError(e); return FALSE;
    }
    CloseHandle(pi.hThread);
    if (mask & SEE_MASK_NOCLOSEPROCESS) *(HANDLE *)((BYTE *)info + 56) = pi.hProcess; else CloseHandle(pi.hProcess);
    *(DWORD *)((BYTE *)info + 32) = 42;
    {   static LONG k; if (InterlockedIncrement(&k) <= 5) { void kex_crashnote(const char *, DWORD, DWORD, DWORD, DWORD); kex_crashnote("ShellExecuteEx of a program: started with CreateProcess as NT does (parameter length, mask)", (DWORD)pl, mask, 0, 0); } }
    SetLastError(0);
    return TRUE;
}
BOOL KEXAPI kex_ShellExecuteExW(void *info)
{
    if (info && !IsBadReadPtr(info, 60)) { int r = shx_create_w(info); if (r >= 0) return (BOOL)r; }
    if (info && !IsBadReadPtr(info, 20) && *(DWORD *)info >= 20 && !shx_off() && open_verb_w(*(LPCWSTR *)((BYTE *)info + 12)) &&
        !is_exe_w(*(LPCWSTR *)((BYTE *)info + 16))) {
        /* Windows 98's own ShellExecuteExW is a stub (FALSE at once, measured): the ANSI call with converted strings */
        static T_SEEW sys; if (!sys) sys = (T_SEEW)(void *)kex_sysproc("SHELL32.DLL", "ShellExecuteExA");
        if (sys) {
            BYTE a[64]; DWORD cb = *(DWORD *)info; char sv[64], sf[1024], sp[2048], sd[MAX_PATH], sc[256]; BOOL r; int k;
            LPCWSTR const *w = (LPCWSTR const *)((BYTE *)info + 12);   /* verb, file, parameters, directory */
            char *const out[4] = { sv, sf, sp, sd }; const int cap[4] = { sizeof sv, sizeof sf, sizeof sp, sizeof sd };
            if (cb > sizeof a) cb = sizeof a;
            memcpy(a, info, cb); *(DWORD *)a = 60;
            for (k = 0; k < 4; k++) {
                if (!w[k] || IsBadStringPtrW(w[k], 4096)) { *(LPCSTR *)(a + 12 + 4 * k) = NULL; continue; }
                if (!WideCharToMultiByte(CP_ACP, 0, w[k], -1, out[k], cap[k], NULL, NULL)) return kex_ShellExecuteExW_0(info);
                *(LPCSTR *)(a + 12 + 4 * k) = out[k];
            }
            if ((*(DWORD *)(a + 4) & 1 /* SEE_MASK_CLASSNAME */) && cb >= 44 && *(LPCWSTR *)(a + 40) &&
                WideCharToMultiByte(CP_ACP, 0, *(LPCWSTR *)(a + 40), -1, sc, sizeof sc, NULL, NULL)) *(LPCSTR *)(a + 40) = sc;
            if (url_helper(*(LPCSTR *)(a + 16), (*(DWORD *)(a + 4) & SEE_MASK_NOCLOSEPROCESS) && cb >= 60 ? (HANDLE *)((BYTE *)info + 56) : NULL)) {
                *(DWORD *)((BYTE *)info + 32) = 42; SetLastError(0); return TRUE;              /* hInstApp > 32: success */
            }
            shx_note();
            r = sys(a);
            *(DWORD *)((BYTE *)info + 32) = *(DWORD *)(a + 32);                       /* hInstApp */
            if (cb >= 60) *(DWORD *)((BYTE *)info + 56) = *(DWORD *)(a + 56);         /* hProcess */
            return r;
        }
    }
    return kex_ShellExecuteExW_0(info);
}
BOOL KEXAPI kex_ShellExecuteExA(void *info)
{
    if (info && !IsBadReadPtr(info, 20) && *(DWORD *)info >= 20 && !shx_off() && open_verb_a(*(LPCSTR *)((BYTE *)info + 12)) &&
        !is_exe_a(*(LPCSTR *)((BYTE *)info + 16))) {
        static T_SEEW sys; if (!sys) sys = (T_SEEW)(void *)kex_sysproc("SHELL32.DLL", "ShellExecuteExA");
        if (url_helper(*(LPCSTR *)((BYTE *)info + 16), (*(DWORD *)((BYTE *)info + 4) & SEE_MASK_NOCLOSEPROCESS) && *(DWORD *)info >= 60 ? (HANDLE *)((BYTE *)info + 56) : NULL)) {
            *(DWORD *)((BYTE *)info + 32) = 42; SetLastError(0); return TRUE;
        }
        if (sys) { shx_note(); return sys(info); }
    }
    return kex_ShellExecuteExA_0(info);
}
HINSTANCE KEXAPI kex_ShellExecuteW(HWND h, LPCWSTR verb, LPCWSTR file, LPCWSTR params, LPCWSTR dir, INT show)
{
    if (!shx_off() && open_verb_w(verb) && !is_exe_w(file)) {
        static T_SEA sys; if (!sys) sys = (T_SEA)(void *)kex_sysproc("SHELL32.DLL", "ShellExecuteA");   /* 98's W: a stub */
        if (sys) {
            char sv[64], sf[1024], sp[2048], sd[MAX_PATH];
            LPCWSTR in[4] = { verb, file, params, dir }; char *out[4] = { sv, sf, sp, sd }; const int cap[4] = { sizeof sv, sizeof sf, sizeof sp, sizeof sd }; int k;
            for (k = 0; k < 4; k++) {
                if (!in[k] || IsBadStringPtrW(in[k], 4096)) { out[k] = NULL; continue; }
                if (!WideCharToMultiByte(CP_ACP, 0, in[k], -1, out[k], cap[k], NULL, NULL)) return kex_ShellExecuteW_0(h, verb, file, params, dir, show);
            }
            if (url_helper(out[1], NULL)) return (HINSTANCE)42;
            shx_note(); return sys(h, out[0], out[1], out[2], out[3], show);
        }
    }
    return kex_ShellExecuteW_0(h, verb, file, params, dir, show);
}
HINSTANCE KEXAPI kex_ShellExecuteA(HWND h, LPCSTR verb, LPCSTR file, LPCSTR params, LPCSTR dir, INT show)
{
    if (!shx_off() && open_verb_a(verb) && !is_exe_a(file)) {
        static T_SEA sys; if (!sys) sys = (T_SEA)(void *)kex_sysproc("SHELL32.DLL", "ShellExecuteA");
        if (url_helper(file, NULL)) return (HINSTANCE)42;
        if (sys) { shx_note(); return sys(h, verb, file, params, dir, show); }
    }
    return kex_ShellExecuteA_0(h, verb, file, params, dir, show);
}
static BOOL kex_ShellExecuteExW_0(void *info)
{
    static T_SEEW prev; BYTE copy[64]; DWORD cb;
    if (!prev) prev = (T_SEEW)(void *)kex_prev_impl("SHELL32.DLL", "ShellExecuteExW");
    if (!prev) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    /* SHELLEXECUTEINFOW: cbSize, fMask, hwnd, lpVerb (offset 12) ... hProcess (offset 56); 60 bytes */
    if (!info || IsBadReadPtr(info, 16) || (cb = *(DWORD *)info) < 16 || cb > sizeof(copy) || !is_runas_w(*(LPCWSTR *)((BYTE *)info + 12)))
        return prev(info);
    {   BOOL r; memcpy(copy, info, cb); *(LPCWSTR *)(copy + 12) = NULL;
        r = prev(copy);
        memcpy((BYTE *)info + 32, copy + 32, cb - 32);              /* hInstApp and the outputs after it */
        return r; }
}
static BOOL kex_ShellExecuteExA_0(void *info)
{
    static T_SEEW prev; BYTE copy[64]; DWORD cb;
    if (!prev) prev = (T_SEEW)(void *)kex_prev_impl("SHELL32.DLL", "ShellExecuteExA");
    if (!prev) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (!info || IsBadReadPtr(info, 16) || (cb = *(DWORD *)info) < 16 || cb > sizeof(copy) || !is_runas_a(*(LPCSTR *)((BYTE *)info + 12)))
        return prev(info);
    {   BOOL r; memcpy(copy, info, cb); *(LPCSTR *)(copy + 12) = NULL;
        r = prev(copy);
        memcpy((BYTE *)info + 32, copy + 32, cb - 32);
        return r; }
}
static HINSTANCE kex_ShellExecuteW_0(HWND h, LPCWSTR verb, LPCWSTR file, LPCWSTR params, LPCWSTR dir, INT show)
{
    static T_SEW prev;
    if (!prev) prev = (T_SEW)(void *)kex_prev_impl("SHELL32.DLL", "ShellExecuteW");
    if (!prev) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return (HINSTANCE)0; }
    return prev(h, is_runas_w(verb) ? NULL : verb, file, params, dir, show);
}
static HINSTANCE kex_ShellExecuteA_0(HWND h, LPCSTR verb, LPCSTR file, LPCSTR params, LPCSTR dir, INT show)
{
    static T_SEA prev;
    if (!prev) prev = (T_SEA)(void *)kex_prev_impl("SHELL32.DLL", "ShellExecuteA");
    if (!prev) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return (HINSTANCE)0; }
    return prev(h, is_runas_a(verb) ? NULL : verb, file, params, dir, show);
}

/* build 144: QueryActCtxW (the .NET Framework 4.8 runtime imports it). Answers as Windows does for a context whose
 * manifest names no assemblies: basic information (the handle, no flags), detailed information (format 1, no
 * assemblies, no paths), run level "unspecified", compatibility information with no elements. Other classes:
 * ERROR_INVALID_PARAMETER. Sizes follow NT: a buffer too small -> ERROR_INSUFFICIENT_BUFFER with the size needed. */
BOOL KEXAPI kex_QueryActCtxW(DWORD flags, HANDLE ctx, PVOID sub, ULONG cls, PVOID buf, SIZE_T cb, SIZE_T *got)
{
    BYTE tmp[48]; SIZE_T need;
    (void)sub;
    memset(tmp, 0, sizeof tmp);
    switch (cls) {
    /* ActivationContextBasicInformation. Build 149: with QUERY_ACTCTX_FLAG_USE_ACTIVE_ACTCTX (4), _ACTCTX_IS_HMODULE (8)
     * or _ACTCTX_IS_ADDRESS (0x10) "ctx" is not a context but a module or an address in one; a Windows 98 module has no
     * context of its own -> NULL (none is active either). Answering with the address itself made the SDK's
     * IsolationAware code (winbase.inl, statically linked into Java's deploy.dll) activate that address: kexnt's
     * ActivateActCtx refused it (ERROR_INVALID_HANDLE) and every isolation-aware LoadLibrary / ATL registry update of
     * the JRE setup failed with error 6 -> "RegisterDeployEx return: FALSE", the JRE install rolled back. */
    case 1: need = 8; *(HANDLE *)tmp = (flags & 0x1C) ? NULL : ctx; break;
    case 2: need = 48; ((DWORD *)tmp)[1] = 1; break;                   /* ActivationContextDetailedInformation */
    case 5: need = 12; break;                                          /* RunlevelInformationInActivationContext */
    case 6: need = 4; break;                                           /* CompatibilityInformationInActivationContext */
    default: SetLastError(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (got) *got = need;
    if (!buf || cb < need) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(buf, tmp, need);
    return TRUE;
}

/* CoInitializeSecurity: svcrun_ext.c (Chromium's service host and Office 2010 setup). */
