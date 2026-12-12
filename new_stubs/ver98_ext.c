/*
 * ver98_ext.c - VerifyVersionInfoA/W for KernelEx's Default mode (build 182): the real Windows 98, for modules built
 * for NT.
 *
 * KernelEx's Default mode hid VerifyVersionInfoA/W (core.ini "=none"), so that Windows 98 programs which test for the
 * function do not take Windows 98 for NT - measured in build 149: exposing it made Windows Installer 2.0 take its NT
 * path (msiexec 1601). But a modern program that ships Microsoft's runtime beside itself (ucrtbase.dll and the
 * api-ms-win-core-* forwarders) cannot even start in Default mode: api-ms-win-core-kernel32-legacy-l1-1-1 forwards
 * VerifyVersionInfoW to KERNEL32, KernelEx resolves forwarders with the program's configuration, and the loader stopped
 * with a system-modal "kernel32.dll!VerifyVersionInfoW is not available" (measured: Temurin 17's javac.exe; the box hung
 * the VM). Until now such programs needed a KernelEx rule (WIN98VER) each.
 * Now Default mode resolves VerifyVersionInfoA/W to these functions, which answer for the real system exactly as the
 * WIN98VER profile does (verinfo_impl.h: GetVersionEx's own values, Windows 9x platform, no NT product type), and a
 * GetProcAddress for them made by a module built for Windows 9x still answers "not found" (ntfacade_ext.c
 * kex_ntdll9x_gpa), as Windows 98's KERNEL32 does - Windows Installer 2.0 keeps its Windows 98 path.
 */
#include "kexnt_common.h"
#include "verinfo_impl.h"

static kex_profile g_sys;
static const kex_profile *sys98(void)
{
    if (!g_sys.major) {
        OSVERSIONINFOA v; v.dwOSVersionInfoSize = sizeof(v);
        if (!GetVersionExA(&v)) { v.dwMajorVersion = 4; v.dwMinorVersion = 10; v.dwBuildNumber = 2222; }
        g_sys.build = v.dwBuildNumber & 0xFFFF; g_sys.minor = v.dwMinorVersion; g_sys.csd = "";
        g_sys.major = v.dwMajorVersion;
    }
    return &g_sys;
}
BOOL KEXAPI kex_VerifyVersionInfoA(LPOSVERSIONINFOEXA v, DWORD type, ULONGLONG mask) { return verify_version_ex(sys98(), v, FALSE, type, mask); }
BOOL KEXAPI kex_VerifyVersionInfoW(LPOSVERSIONINFOEXW v, DWORD type, ULONGLONG mask) { return verify_version_ex(sys98(), v, TRUE, type, mask); }
