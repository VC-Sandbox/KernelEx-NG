/*
 * sbxvxd_ext.c - M5 / S3: registers a locked-down process with KXSBX.VXD (vxd_sbx/kxsbx.c), which then makes kexnt's
 * file verdict in ring 0 for it as well: code that bypasses kexnt (Windows 98's own KERNEL32, int 21h) meets the same
 * rule there.
 *
 * When: with KexNG\SandboxEnforce=1, once the process's primary token is restricted and no thread of it impersonates
 * any more - at kexnt's process start (a child started with a restricted token and no thread token) or at the
 * RevertToSelf that ends the last impersonation (Chromium's LowerToken). From then on the registration cannot be
 * loosened (the VxD refuses a second one); it ends when the process ends. Which rules: those of the fixed file
 * descriptors kexnt's AccessCheck uses (token_ext.c) for files and registry keys: reads denied -> reads only in the system folders the Windows 98
 * loader needs (SYSTEM and KernelEx folders with subfolders, files directly in the Windows folder, FONTS, the program's
 * own install folder - Windows 98 reopens an already loaded DLL's file); writes
 * denied -> writes only to KernelEx's own log files (KEX*.LOG beside KEXCRASH_<program>.LOG); HKEY_DYN_DATA (Windows 98's
 * performance counters, kexnt's NT system information) stays readable. Children of a registered process are registered
 * with the same rules by the VxD.
 * An AppContainer may also write where a program gave its package or a capability access (SetNamedSecurityInfo): such
 * folders are passed at the registration, later ones by the process that sets them; the VxD takes them only from a
 * process that is not registered itself.
 * Switches: KexNG\NoSbxVxd=1 (no registration), KexNG\SbxVxdAudit=1 (the VxD logs its verdicts, refuses nothing).
 */
#include "kexnt_common.h"

int kex_tok_on(void); int kex_tok_lock_state(void);       /* token_ext.c */
const char *kex_crashlog_path(int which);                   /* crashlog_ext.c: 0 KEXCRASH, 1 KEXTRACE */
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);

static volatile LONG g_done;
static HANDLE g_dev = INVALID_HANDLE_VALUE;

static DWORD sw(const char *name)
{
    HKEY k; DWORD v = 0, t, n = sizeof(v);
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
        if (RegQueryValueExA(k, name, NULL, &t, (BYTE *)&v, &n) != ERROR_SUCCESS || t != REG_DWORD) v = 0;
        RegCloseKey(k);
    }
    return v;
}
HANDLE kex_sbx_dev(void)
{
    static volatile LONG tried;
    if (!InterlockedExchange(&tried, 1)) {
        char path[MAX_PATH + 8], *slash = NULL; int i; MEMORY_BASIC_INFORMATION m; HMODULE me = NULL;
        if (VirtualQuery((LPCVOID)kex_sbx_dev, &m, sizeof(m))) me = (HMODULE)m.AllocationBase;
        lstrcpyA(path, "\\\\.\\");
        if (me && GetModuleFileNameA(me, path + 4, MAX_PATH - 20)) {
            for (i = 4; path[i]; i++) if (path[i] == '\\') slash = path + i;
            if (slash) { lstrcpyA(slash + 1, "KXSBX.VXD"); g_dev = CreateFileA(path, 0, 0, NULL, 0, 0, NULL); }
        }
        if (g_dev == INVALID_HANDLE_VALUE) g_dev = CreateFileA("\\\\.\\KXSBX.VXD", 0, 0, NULL, 0, 0, NULL);
    }
    return g_dev;
}

/* appends an uppercase UTF-16 string; returns the new end or NULL */
static WCHAR *put(WCHAR *o, WCHAR *end, const char *s, const char *tail)
{
    WCHAR w[MAX_PATH + 16]; int n, i;
    char t[MAX_PATH + 16];
    if (!s || !*s) return o;
    lstrcpynA(t, s, MAX_PATH); if (tail) lstrcatA(t, tail);
    if (!(n = MultiByteToWideChar(CP_ACP, 0, t, -1, w, MAX_PATH + 16))) return NULL;
    if (o + n > end) return NULL;
    for (i = 0; i < n; i++) o[i] = (w[i] >= 'a' && w[i] <= 'z') ? (WCHAR)(w[i] - 32) : w[i];
    return o + n;
}
static void strip_slash(char *d) { int n = lstrlenA(d); if (n > 3 && d[n - 1] == '\\') d[n - 1] = 0; }

/* KXSBX resumes a thread here when it refused the thread's int 31h from 32-bit code (it can never return there) */
static void sbx_end(void)
{
    kex_crashnote("--- sandbox: KXSBX refused int 31h from 32-bit code; process ended (0xC0000005)", 0, 0, 0, 0);
    TerminateProcess(GetCurrentProcess(), 0xC0000005);
    for (;;) Sleep(INFINITE);
}
void kex_sbx_lock(void)
{
    DWORD blob[1024], got = 0, flags; WCHAR *o, *end = (WCHAR *)(blob + 1024); int st, nr = 0, nw = 0; BOOL ok;
    char d[MAX_PATH], h[MAX_PATH + 16]; HKEY k; HANDLE dev;
    if (g_done || !kex_tok_on()) return;
    if (!(st = kex_tok_lock_state())) return;
    if (InterlockedExchange(&g_done, 1)) return;
    if (sw("NoSbxVxd")) { kex_crashnote("--- sandbox: KXSBX registration off (KexNG\\NoSbxVxd)", 0, 0, 0, 0); return; }
    /* 1 reads / 2 writes (files), 4 enforce, 8 children, 16 DOS disk access, 32 int 31h from 32-bit code, 64 / 128 registry */
    flags = ((st & 2) ? 1 : 0) | ((st & 4) ? 2 : 0) | (sw("SbxVxdAudit") ? 0 : 4) | 8 | 16 | 32 | ((st & 16) ? 128 : 0);
    /* No 64 (registry reads): Windows 98's KERNEL32 and kexnt's NT layer read the registry inside the process for the
     * program (NT's kernel does that outside it) and ring 0 cannot tell those reads from the program's own; measured:
     * sandboxed Chromium died when they were refused. Registry reads stay checked where the program asks (layer 1). */
    o = (WCHAR *)(blob + 5);
    if (GetSystemDirectoryA(d, MAX_PATH)) { strip_slash(d); o = put(o, end, d, "\\"); nr++; }
    if (o && GetWindowsDirectoryA(d, MAX_PATH)) { strip_slash(d); o = put(o, end, d, "\\*"); nr++; if (o) { o = put(o, end, d, "\\FONTS\\"); nr++; } }
    {   /* the program's own install folder: Windows 98's KERNEL32 opens and queries the file of a DLL the program has
         * loaded already when it is asked for again (measured: chrome.dll), which NT never does */
        char e[MAX_PATH]; int i, sl = -1;
        if (o && GetModuleFileNameA(NULL, e, MAX_PATH)) { for (i = 0; e[i]; i++) if (e[i] == '\\') sl = i; if (sl > 2) { e[sl] = 0; o = put(o, end, e, "\\"); nr++; } }
    }
    if (o && RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx", 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
        DWORD t, n = MAX_PATH - 1;
        if (RegQueryValueExA(k, "InstallDir", NULL, &t, (BYTE *)d, &n) == ERROR_SUCCESS && t == REG_SZ) { d[n < MAX_PATH ? n : MAX_PATH - 1] = 0; strip_slash(d); o = put(o, end, d, "\\"); nr++; }
        RegCloseKey(k);
    }
    {   /* kexnt's own log files beside KEXCRASH_<program>.LOG: KEXCRASH, KEXTRACE, KEXTL, KEXPROF, KEXHANG ... */
        const char *c = kex_crashlog_path(0); int i, sl = -1;
        if (o && c && *c) {
            lstrcpynA(h, c, MAX_PATH);
            for (i = 0; h[i]; i++) if (h[i] == '\\') sl = i;
            if (sl >= 0) { lstrcpyA(h + sl + 1, "KEX*.LOG"); o = put(o, end, h, NULL); nw++; }
        }
    }
    {   /* build 216: folders this process's AppContainer was given write access to (token_ext.c); later ones come from the
         * process that sets them (IOCTL 9) */
        int kex_fgrant_own(int i, char *out); int i = 0; char g[MAX_PATH + 2];
        while (o && nr + nw < 60 && (i = kex_fgrant_own(i, g)) >= 0) { o = put(o, end, g, NULL); nw++; }
    }
    if (!o) { kex_crashnote("--- sandbox: KXSBX registration: paths too long", 0, 0, 0, 0); return; }
    blob[0] = flags; blob[1] = (DWORD)nr; blob[2] = (DWORD)nw; blob[3] = GetCurrentProcessId();   /* Windows 98's own id */
    blob[4] = (DWORD)(ULONG_PTR)sbx_end;
    if ((dev = kex_sbx_dev()) == INVALID_HANDLE_VALUE) { kex_crashnote("--- sandbox: KXSBX.VXD not loaded (error)", GetLastError(), 0, 0, 0); return; }
    ok = DeviceIoControl(dev, 2, blob, (DWORD)((BYTE *)o - (BYTE *)blob), NULL, 0, &got, NULL);
    kex_crashnote("--- sandbox: process registered with KXSBX.VXD (ok, error, flags 1/2 file reads/writes, 4 enforce, 8 children, 16 DOS disk, 32 int 31h, 64/128 registry reads/writes, read prefixes << 16 | write paths)",
                  ok, ok ? 0 : GetLastError(), flags, (DWORD)(nr << 16 | nw));
}
