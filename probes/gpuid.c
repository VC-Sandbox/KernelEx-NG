/* gpuid: what a modern program learns about the display adapter, step by step as Gecko's GfxInfo::Init
   (widget/windows/GfxInfo.cpp) asks: EnumDisplayDevicesW -> DeviceID/DeviceKey, SetupDiGetClassDevsW(enumerator =
   DeviceID) -> SPDRP_DRIVER -> HKLM\System\CurrentControlSet\Control\Class\<driver> DriverVersion/DriverDate,
   DeviceKey -> HardwareInformation.MemorySize / InstalledDisplayDrivers.
   Build with subsystem 5.0 (modern program). Output: gpuid.txt next to the exe, or argv[1]. */
#include <windows.h>
#include <initguid.h>
#include <setupapi.h>
#include <devguid.h>
#include <stdio.h>

static FILE *o;

static void pw(const char *label, const WCHAR *s)
{
    fprintf(o, "%s \"", label);
    for (; s && *s; s++) fputc(*s < 128 ? (char)*s : '?', o);
    fprintf(o, "\"\n");
}

static void regw(HKEY root, const WCHAR *path, const WCHAR *name)
{
    HKEY k; LONG r = RegOpenKeyExW(root, path, 0, KEY_QUERY_VALUE, &k); WCHAR v[256]; DWORD cb = sizeof v, t = 0;
    char lab[300];
    if (r) { pw("  open failed", path); fprintf(o, "    error %ld\n", r); return; }
    r = RegQueryValueExW(k, name, NULL, &t, (BYTE *)v, &cb);
    sprintf(lab, "  value err %ld type %lu cb %lu", r, t, cb);
    if (!r && (t == REG_SZ || t == REG_MULTI_SZ)) { v[255] = 0; pw(lab, v); }
    else if (!r && t == REG_DWORD) fprintf(o, "%s dword %lu\n", lab, *(DWORD *)v);
    else fprintf(o, "%s\n", lab);
    RegCloseKey(k);
}

int main(int argc, char **argv)
{
    DISPLAY_DEVICEW dw; DISPLAY_DEVICEA da; int i; WCHAR devid[128] = L"", devkey[128] = L"";
    char path[MAX_PATH];
    if (argc > 1) lstrcpynA(path, argv[1], MAX_PATH);
    else { char *s; GetModuleFileNameA(NULL, path, MAX_PATH); s = strrchr(path, '\\'); lstrcpyA(s ? s + 1 : path, "gpuid.txt"); }
    o = fopen(path, "w");
    if (!o) return 1;
    for (i = 0; i < 4; i++) {
        memset(&da, 0, sizeof da); da.cb = sizeof da;
        if (!EnumDisplayDevicesA(NULL, i, &da, 0)) { fprintf(o, "A[%d] none (err %lu)\n", i, GetLastError()); break; }
        fprintf(o, "A[%d] name \"%s\" string \"%s\" flags %08lx id \"%s\" key \"%s\"\n", i, da.DeviceName, da.DeviceString,
                da.StateFlags, da.DeviceID, da.DeviceKey);
    }
    for (i = 0; i < 4; i++) {
        memset(&dw, 0, sizeof dw); dw.cb = sizeof dw;
        if (!EnumDisplayDevicesW(NULL, i, &dw, 0)) { fprintf(o, "W[%d] none (err %lu)\n", i, GetLastError()); break; }
        fprintf(o, "W[%d] flags %08lx\n", i, dw.StateFlags);
        pw("  name", dw.DeviceName); pw("  string", dw.DeviceString); pw("  id", dw.DeviceID); pw("  key", dw.DeviceKey);
        if ((dw.StateFlags & DISPLAY_DEVICE_PRIMARY_DEVICE) && !devid[0]) { lstrcpynW(devid, dw.DeviceID, 128); lstrcpynW(devkey, dw.DeviceKey, 128); }
    }
    pw("primary id", devid); pw("primary key", devkey);
    {
        HDEVINFO di = SetupDiGetClassDevsW(NULL, devid, NULL, DIGCF_PRESENT | DIGCF_PROFILE | DIGCF_ALLCLASSES);
        fprintf(o, "SetupDiGetClassDevsW(enum=id) %p err %lu\n", di, GetLastError());
        if (di != INVALID_HANDLE_VALUE) {
            SP_DEVINFO_DATA dd; DWORD n = 0; WCHAR v[256];
            dd.cbSize = sizeof dd;
            while (SetupDiEnumDeviceInfo(di, n++, &dd)) {
                BOOL ok = SetupDiGetDeviceRegistryPropertyW(di, &dd, SPDRP_DRIVER, NULL, (BYTE *)v, sizeof v, NULL);
                fprintf(o, " member %lu SPDRP_DRIVER ok %d err %lu\n", n - 1, ok, ok ? 0 : GetLastError());
                if (ok) {
                    WCHAR key[300] = L"System\\CurrentControlSet\\Control\\Class\\";
                    lstrcatW(key, v); pw("  driver key", key);
                    regw(HKEY_LOCAL_MACHINE, key, L"DriverVersion");
                    regw(HKEY_LOCAL_MACHINE, key, L"DriverDate");
                    regw(HKEY_LOCAL_MACHINE, key, L"DriverDesc");
                }
            }
            fprintf(o, " enum ended at %lu err %lu\n", n - 1, GetLastError());
            SetupDiDestroyDeviceInfoList(di);
        }
    }
    {   /* the same through Windows 98's ANSI SETUPAPI */
        char ida[128]; HDEVINFO di; WideCharToMultiByte(CP_ACP, 0, devid, -1, ida, 128, NULL, NULL);
        di = SetupDiGetClassDevsA(NULL, ida, NULL, DIGCF_PRESENT | DIGCF_PROFILE | DIGCF_ALLCLASSES);
        fprintf(o, "SetupDiGetClassDevsA(enum=id) %p err %lu\n", di, GetLastError());
        if (di != INVALID_HANDLE_VALUE) {
            SP_DEVINFO_DATA dd; DWORD n = 0, t, need; char v[512];
            dd.cbSize = sizeof dd;
            while (SetupDiEnumDeviceInfo(di, n++, &dd)) {
                static const DWORD props[] = {SPDRP_DEVICEDESC, SPDRP_HARDWAREID, SPDRP_CLASS, SPDRP_CLASSGUID, SPDRP_DRIVER, SPDRP_MFG, SPDRP_FRIENDLYNAME};
                int j;
                for (j = 0; j < 7; j++) {
                    BOOL ok = SetupDiGetDeviceRegistryPropertyA(di, &dd, props[j], &t, (BYTE *)v, sizeof v, &need);
                    fprintf(o, " A member %lu prop %lu ok %d err %lu type %lu need %lu \"%s\"\n", n - 1, props[j], ok, ok ? 0 : GetLastError(), t, need, ok ? v : "");
                }
                if (SetupDiGetDeviceInstanceIdA(di, &dd, v, sizeof v, &need)) fprintf(o, " A instance id \"%s\"\n", v);
                else fprintf(o, " A instance id err %lu\n", GetLastError());
                {   HKEY k = SetupDiOpenDevRegKey(di, &dd, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_READ);
                    fprintf(o, " OpenDevRegKey(DRV) %p err %lu\n", (void *)k, GetLastError());
                    if (k != INVALID_HANDLE_VALUE) RegCloseKey(k); }
            }
            fprintf(o, " A enum ended at %lu err %lu\n", n - 1, GetLastError());
            SetupDiDestroyDeviceInfoList(di);
        }
        di = SetupDiGetClassDevsA(&GUID_DEVCLASS_DISPLAY, NULL, NULL, DIGCF_PRESENT);
        fprintf(o, "SetupDiGetClassDevsA(DISPLAY class) %p err %lu\n", di, GetLastError());
        if (di != INVALID_HANDLE_VALUE) { SP_DEVINFO_DATA dd; DWORD n = 0; char v[256]; dd.cbSize = sizeof dd;
            while (SetupDiEnumDeviceInfo(di, n++, &dd)) { if (!SetupDiGetDeviceInstanceIdA(di, &dd, v, sizeof v, NULL)) lstrcpyA(v, "?"); fprintf(o, " class member %lu \"%s\"\n", n - 1, v); }
            SetupDiDestroyDeviceInfoList(di); }
    }
    regw(HKEY_LOCAL_MACHINE, L"System\\CurrentControlSet\\Control\\Class", L"x");
    if (!_wcsnicmp(devkey, L"\\Registry\\Machine\\", 18)) {
        regw(HKEY_LOCAL_MACHINE, devkey + 18, L"HardwareInformation.MemorySize");
        regw(HKEY_LOCAL_MACHINE, devkey + 18, L"InstalledDisplayDrivers");
    } else fprintf(o, "DeviceKey has no \\Registry\\Machine\\ prefix\n");
    /* Windows 98's own places */
    regw(HKEY_LOCAL_MACHINE, L"System\\CurrentControlSet\\Services\\Class\\DISPLAY\\0000", L"DriverDesc");
    regw(HKEY_LOCAL_MACHINE, L"System\\CurrentControlSet\\Services\\Class\\DISPLAY\\0000", L"Ver");
    regw(HKEY_LOCAL_MACHINE, L"System\\CurrentControlSet\\Services\\Class\\DISPLAY\\0000", L"DriverDate");
    regw(HKEY_LOCAL_MACHINE, L"System\\CurrentControlSet\\Services\\Class\\DISPLAY\\0000", L"MatchingDeviceId");
    regw(HKEY_LOCAL_MACHINE, L"System\\CurrentControlSet\\Services\\Class\\DISPLAY\\0000\\DEFAULT", L"drv");
    regw(HKEY_LOCAL_MACHINE, L"System\\CurrentControlSet\\Services\\Class\\DISPLAY\\0000\\INFO", L"VideoMemory");
    fclose(o);
    return 0;
}
