/*
 * dispdev_ext.c - EnumDisplayDevicesA/W for modern programs: DeviceKey in NT's form (build 208).
 *
 * NT's DISPLAY_DEVICE.DeviceKey is a full registry path, "\Registry\Machine\System\CurrentControlSet\Control\Video\
 * {...}\0000". Windows 98 gives a path relative to HKEY_LOCAL_MACHINE, "System\CurrentControlSet\Services\Class\
 * Display\0001" (measured on a real Windows 98 SE PC with a Radeon 9000, probes/gpuid.c). Gecko's GfxInfo::Init (UXP widget/windows/GfxInfo.cpp)
 * requires the "\Registry\Machine\" prefix and otherwise stops before it reads the adapter's PCI IDs, so Basilisk
 * reported "unknown device vendor" and blocked every GPU feature. Here the same key gets the NT prefix: programs that
 * strip it (as Gecko does) open exactly the key Windows 98 named. DeviceID, DeviceString, DeviceName and StateFlags are
 * Windows 98's (DeviceID already "PCI\VEN_1002&DEV_4C66&SUBSYS_...").
 */
#include "kexnt_common.h"
int kex_wcmp(const WCHAR *a, const WCHAR *b, int nocase);   /* sysdll_ext.c; lstrcmpW / lstrcmpiW are stubs on Windows 98 */

FARPROC kex_prev_impl(const char *dll, const char *name);   /* gdiguard_ext.c */

typedef BOOL (WINAPI *T_EDDA)(LPCSTR, DWORD, PDISPLAY_DEVICEA, DWORD);
typedef BOOL (WINAPI *T_EDDW)(LPCWSTR, DWORD, PDISPLAY_DEVICEW, DWORD);

static const char g_pre[] = "\\Registry\\Machine\\";
#define NPRE 18

BOOL KEXAPI kex_EnumDisplayDevicesA(LPCSTR dev, DWORD i, PDISPLAY_DEVICEA d, DWORD flags)
{
    static T_EDDA f; int n, k;
    if (!f) f = (T_EDDA)(void *)kex_prev_impl("USER32.DLL", "EnumDisplayDevicesA");
    if (!f || (void *)f == (void *)kex_EnumDisplayDevicesA) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (!f(dev, i, d, flags)) return FALSE;
    if (d->cb >= sizeof(DISPLAY_DEVICEA) && d->DeviceKey[0] && d->DeviceKey[0] != '\\' &&
        (n = lstrlenA(d->DeviceKey)) + NPRE < (int)sizeof(d->DeviceKey)) {
        for (k = n; k >= 0; k--) d->DeviceKey[k + NPRE] = d->DeviceKey[k];
        for (k = 0; k < NPRE; k++) d->DeviceKey[k] = g_pre[k];
    }
    return TRUE;
}
BOOL KEXAPI kex_EnumDisplayDevicesW(LPCWSTR dev, DWORD i, PDISPLAY_DEVICEW d, DWORD flags)
{
    static T_EDDW f; int n, k;
    if (!f) f = (T_EDDW)(void *)kex_prev_impl("USER32.DLL", "EnumDisplayDevicesW");
    if (!f || (void *)f == (void *)kex_EnumDisplayDevicesW) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (!f(dev, i, d, flags)) return FALSE;
    if (d->cb >= sizeof(DISPLAY_DEVICEW) && d->DeviceKey[0] && d->DeviceKey[0] != L'\\' &&
        (n = lstrlenW(d->DeviceKey)) + NPRE < (int)(sizeof(d->DeviceKey) / sizeof(WCHAR))) {
        for (k = n; k >= 0; k--) d->DeviceKey[k + NPRE] = d->DeviceKey[k];
        for (k = 0; k < NPRE; k++) d->DeviceKey[k] = (WCHAR)g_pre[k];
    }
    return TRUE;
}

/* ---- device class keys (build 208)
 * NT keeps each device's driver key under HKLM\System\CurrentControlSet\Control\Class\<SPDRP_DRIVER>; Windows 98 keeps
 * the same key under ...\Services\Class\<SPDRP_DRIVER> ("Display\0001") and has no Control\Class at all (error 2).
 * Gecko and Chromium build the NT path from SPDRP_DRIVER. A modern program's RegOpenKeyExW of a Control\Class path
 * that does not exist now opens the Services\Class key of the same name. */
typedef LONG (WINAPI *T_ROEW2)(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY);
static const WCHAR g_ctl[] = L"System\\CurrentControlSet\\Control\\Class\\";
static const WCHAR g_svc[] = L"System\\CurrentControlSet\\Services\\Class\\";
static int prefix_i(const WCHAR *s, const WCHAR *p)
{
    for (; *p; s++, p++) { WCHAR a = *s, b = *p; if (a >= 'a' && a <= 'z') a -= 32; if (b >= 'a' && b <= 'z') b -= 32; if (a != b) return 0; }
    return 1;
}
/* called by kex_RegOpenKeyExW after Windows answered ERROR_FILE_NOT_FOUND; 1 = handled (*err set) */
int kex_devclass_alias(void *open, HKEY k, LPCWSTR sub, DWORD opt, REGSAM sam, PHKEY out, LONG *err)
{
    WCHAR p[MAX_PATH]; int n = (int)(sizeof(g_ctl) / sizeof(WCHAR)) - 1, m = (int)(sizeof(g_svc) / sizeof(WCHAR)) - 1;
    if (k != HKEY_LOCAL_MACHINE || !sub || !open || !prefix_i(sub, g_ctl) || lstrlenW(sub + n) + m >= MAX_PATH) return 0;
    lstrcpyW(p, g_svc); lstrcatW(p, sub + n);
    *err = ((T_ROEW2)open)(k, p, opt, sam, out);
    return *err == ERROR_SUCCESS;
}

/* ---- DriverVersion (build 208)
 * NT writes the INF's DriverVer version into every driver key as "DriverVersion"; Gecko's blocklist needs it (no
 * version -> FEATURE_FAILURE_PARSE_DRIVER). Windows 98 keeps only InfPath/InfSection there. For a key that has an
 * InfPath, kexnt answers DriverVersion from that INF's [Version] DriverVer line, as NT would have stored it (Radeon 9000 driver:
 * "DriverVer=05/13/2004, 4.14.01.9129", the same as ATI2DRAG.DRV's file version). Nothing is written. */
typedef LONG (WINAPI *T_RQVA2)(HKEY, LPCSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
static int inf_driver_version(HKEY h, char *ver, int cap)
{
    T_RQVA2 q = (T_RQVA2)kex_sysproc("ADVAPI32.DLL", "RegQueryValueExA");
    char inf[MAX_PATH], path[MAX_PATH + 32], line[128]; DWORD cb = sizeof(inf), t = 0; int w, i, s, e;
    static const char *const sub[] = { "\\INF\\", "\\INF\\OTHER\\" };
    if (!q || q(h, "InfPath", NULL, &t, (LPBYTE)inf, &cb) || t != REG_SZ || !inf[0]) return 0;
    inf[sizeof(inf) - 1] = 0;
    for (i = 0; i < 2; i++) {
        if (!(w = (int)GetWindowsDirectoryA(path, MAX_PATH)) || w + lstrlenA(sub[i]) + lstrlenA(inf) >= (int)sizeof(path)) return 0;
        lstrcatA(path, sub[i]); lstrcatA(path, inf);
        if (GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES) continue;
        if (!GetPrivateProfileStringA("Version", "DriverVer", "", line, sizeof(line), path)) return 0;
        for (s = 0; line[s] && line[s] != ','; s++) ;                  /* "mm/dd/yyyy, a.b.c.d" */
        if (!line[s]) return 0;
        for (s++; line[s] == ' ' || line[s] == '\t'; s++) ;
        for (e = s; (line[e] >= '0' && line[e] <= '9') || line[e] == '.'; e++) ;
        if (e == s || e - s >= cap) return 0;
        memcpy(ver, line + s, e - s); ver[e - s] = 0;
        return 1;
    }
    return 0;
}
/* called by kex_RegQueryValueExW after Windows answered ERROR_FILE_NOT_FOUND; 1 = handled (*r set) */
int kex_drvver_value(HKEY h, LPCWSTR name, LPDWORD type, LPBYTE data, LPDWORD cb, LONG *r)
{
    char v[64]; int n; DWORD need;
    if (!name || kex_wcmp(name, L"DriverVersion", 1) || !inf_driver_version(h, v, sizeof(v))) return 0;
    n = lstrlenA(v); need = (DWORD)(n + 1) * sizeof(WCHAR);
    if (type) *type = REG_SZ;
    if (data) {
        if (!cb) { *r = ERROR_INVALID_PARAMETER; return 1; }
        if (*cb < need) { *cb = need; *r = ERROR_MORE_DATA; return 1; }
        MultiByteToWideChar(CP_ACP, 0, v, -1, (LPWSTR)data, n + 1);
    }
    if (cb) *cb = need;
    *r = ERROR_SUCCESS;
    return 1;
}
