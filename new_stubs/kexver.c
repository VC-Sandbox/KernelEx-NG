/*
 * kexver.c - KernelEx-NG version profiles (api library KEXVER.DLL).
 *
 * Works exactly like KernelEx's own version spoofing (apilibs/kexbases/Kernel32/version.c + CORE.INI):
 * the api table holds several implementations of the same name, and a configuration picks one by index:
 *     KERNEL32.GetVersionExA=kexver.4      ; -> the 5th GetVersionExA = Windows 8.1
 * Every profile index is the same for all functions, see PROFILES below and kexver_core.ini.
 *
 * Functions per profile:
 *   KERNEL32: GetVersion, GetVersionExA, GetVersionExW, VerifyVersionInfoA, VerifyVersionInfoW, GetProductInfo
 *   NTDLL:    RtlGetVersion, RtlVerifyVersionInfo, RtlGetNtVersionNumbers
 * The values are those of the real releases (RTM build of each version; Windows 11 / Server 2025 = 24H2 26100).
 * Build 149: profile 16 = the real Windows 98 with VerifyVersionInfo (see "profile 16" below).
 * Build 132: profile 15 = Windows XP SP3 (5.1.2600 SP 3.0). KernelEx's own WINXP reports Service Pack 2, and the
 * .NET Framework 4.0 setup (SetupEngine, ParameterInfo.xml) then requires the Windows Imaging Component
 * ("WICNotFound_x86": TargetOS 5.1.0-5.1.2 and no windowscodecs.dll) -> exit 5100; with SP3 that rule does not apply.
 * Like KernelEx, the profile is reported to every caller: no Windows 8.1+ "manifest lie" (6.2).
 * Imports: KERNEL32 only (rule for api libraries, see kexnt_crt.c).
 */
#include "kexnt_common.h"

#include "verinfo_impl.h"

#define WS VER_NT_WORKSTATION
#define SV VER_NT_SERVER
#define SUITE_WS 0x0100                         /* VER_SUITE_SINGLEUSERTS */
#define SUITE_SV 0x0110                         /* VER_SUITE_SINGLEUSERTS | VER_SUITE_TERMINAL */
/* index:                major minor  build  SP          type suite     product (GetProductInfo)    CSD */
static const kex_profile PROFILES[] = {
    /*  0 WIN7       */ { 6, 1,  7601, 1, 0, WS, SUITE_WS, 0x00000030 /* PROFESSIONAL */,    "Service Pack 1" },
    /*  1 WIN2K8R2   */ { 6, 1,  7601, 1, 0, SV, SUITE_SV, 0x00000007 /* STANDARD_SERVER */, "Service Pack 1" },
    /*  2 WIN8       */ { 6, 2,  9200, 0, 0, WS, SUITE_WS, 0x00000030, "" },
    /*  3 WIN2K12    */ { 6, 2,  9200, 0, 0, SV, SUITE_SV, 0x00000007, "" },
    /*  4 WIN81      */ { 6, 3,  9600, 0, 0, WS, SUITE_WS, 0x00000030, "" },
    /*  5 WIN2K12R2  */ { 6, 3,  9600, 0, 0, SV, SUITE_SV, 0x00000007, "" },
    /*  6 WIN10_1511 */ { 10, 0, 10586, 0, 0, WS, SUITE_WS, 0x00000030, "" },
    /*  7 WIN10_1607 */ { 10, 0, 14393, 0, 0, WS, SUITE_WS, 0x00000030, "" },
    /*  8 WIN2K16    */ { 10, 0, 14393, 0, 0, SV, SUITE_SV, 0x00000007, "" },
    /*  9 WIN10_1809 */ { 10, 0, 17763, 0, 0, WS, SUITE_WS, 0x00000030, "" },
    /* 10 WIN2K19    */ { 10, 0, 17763, 0, 0, SV, SUITE_SV, 0x00000007, "" },
    /* 11 WIN10_21H2 */ { 10, 0, 19044, 0, 0, WS, SUITE_WS, 0x00000030, "" },
    /* 12 WIN2K22    */ { 10, 0, 20348, 0, 0, SV, SUITE_SV, 0x00000007, "" },
    /* 13 WIN11      */ { 10, 0, 26100, 0, 0, WS, SUITE_WS, 0x00000030, "" },   /* 24H2 */
    /* 14 WIN2K25    */ { 10, 0, 26100, 0, 0, SV, SUITE_SV, 0x00000007, "" },
    /* 15 WINXPSP3   */ { 5, 1,  2600, 3, 0, WS, SUITE_WS, 0x00000000 /* no GetProductInfo on XP */, "Service Pack 3" },
};
#define NPROF (sizeof(PROFILES) / sizeof(PROFILES[0]))


/* ---------------------------------------------------------------- common implementations */
static DWORD get_version(const kex_profile *p)
{
    return (p->build << 16) | (p->minor << 8) | p->major;       /* NT: bit 31 clear */
}

static BOOL get_version_ex(const kex_profile *p, void *vi, BOOL wide)
{
    DWORD size;
    if (!vi || IsBadWritePtr(vi, sizeof(DWORD))) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    size = *(DWORD *)vi;
    if (wide) {
        OSVERSIONINFOEXW *v = (OSVERSIONINFOEXW *)vi;
        if (size != sizeof(OSVERSIONINFOW) && size != sizeof(OSVERSIONINFOEXW)) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        v->dwMajorVersion = p->major; v->dwMinorVersion = p->minor; v->dwBuildNumber = p->build;
        v->dwPlatformId = VER_PLATFORM_WIN32_NT;
        memset(v->szCSDVersion, 0, sizeof(v->szCSDVersion));
        MultiByteToWideChar(CP_ACP, 0, p->csd, -1, v->szCSDVersion, 128);
        if (size == sizeof(OSVERSIONINFOEXW)) {
            v->wServicePackMajor = p->sp_major; v->wServicePackMinor = p->sp_minor;
            v->wSuiteMask = p->suite; v->wProductType = p->product_type; v->wReserved = 0;
        }
    } else {
        OSVERSIONINFOEXA *v = (OSVERSIONINFOEXA *)vi;
        if (size != sizeof(OSVERSIONINFOA) && size != sizeof(OSVERSIONINFOEXA)) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        v->dwMajorVersion = p->major; v->dwMinorVersion = p->minor; v->dwBuildNumber = p->build;
        v->dwPlatformId = VER_PLATFORM_WIN32_NT;
        memset(v->szCSDVersion, 0, sizeof(v->szCSDVersion));
        lstrcpynA(v->szCSDVersion, p->csd, 128);
        if (size == sizeof(OSVERSIONINFOEXA)) {
            v->wServicePackMajor = p->sp_major; v->wServicePackMinor = p->sp_minor;
            v->wSuiteMask = p->suite; v->wProductType = p->product_type; v->wReserved = 0;
        }
    }
    return TRUE;
}

static NTSTATUS rtl_get_version(const kex_profile *p, void *vi)
{
    DWORD size = vi ? *(DWORD *)vi : 0;
    if (size != sizeof(OSVERSIONINFOW) && size != sizeof(OSVERSIONINFOEXW)) return STATUS_INVALID_PARAMETER;
    get_version_ex(p, vi, TRUE);
    return STATUS_SUCCESS;
}

static BOOL get_product_info(const kex_profile *p, DWORD maj, DWORD min, DWORD spmaj, DWORD spmin, PDWORD type)
{
    if (!type) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    *type = maj >= 6 ? p->product_info : 0 /* PRODUCT_UNDEFINED */;
    return TRUE;
}

/* build 207: the Universal CRT (ucrtbase 10.0.2xxxx, shipped beside Basilisk/Mypal, Temurin ... or in SYSTEM) asks ONE
 * question once, at its start: VerifyVersionInfoW(>= 10.0). Yes -> it keeps its per-thread data pointer in the Windows 10
 * TEB at +0xFE8 (ReservedForCrt; ucrtbase+a9601/a95ef read fs:[18h]+0xFE8) and skips FlsGetValue. Windows 98's thread
 * block is a few hundred bytes, so every such read faults (Basilisk in Windows 10/11 mode: "invalid page fault in
 * UCRTBASE.DLL", EDX = TIB, fault address TIB+0xFE8; the Windows 8.1 and XP SP3 profiles answer no and take the
 * FlsGetValue path, which is why only they ran). The answer is "no" for the CRT's own call and only for it: the program
 * and every other module still see Windows 10/11. */
#ifndef ERROR_OLD_WIN_VERSION
#define ERROR_OLD_WIN_VERSION 1150
#endif
static int ucrt_caller(void *ra)
{
    static void *last_base; static int last_is;
    MEMORY_BASIC_INFORMATION m; char f[MAX_PATH], *b, *p;
    if (!VirtualQuery(ra, &m, sizeof(m)) || !m.AllocationBase) return 0;
    if (m.AllocationBase == last_base) return last_is;
    last_is = 0;
    if (GetModuleFileNameA((HMODULE)m.AllocationBase, f, MAX_PATH)) {
        for (b = p = f; *p; p++) if (*p == '\\' || *p == ':') b = p + 1;
        last_is = (b[0] | 0x20) == 'u' && (b[1] | 0x20) == 'c' && (b[2] | 0x20) == 'r' && (b[3] | 0x20) == 't' &&
                  (b[4] | 0x20) == 'b' && (b[5] | 0x20) == 'a' && (b[6] | 0x20) == 's' && (b[7] | 0x20) == 'e' && b[8] == '.';
    }
    last_base = m.AllocationBase;
    return last_is;
}
static BOOL ucrt_teb_probe(const kex_profile *p, DWORD major, void *ra)
{
    if (p->major < 10 || major < 10 || !ucrt_caller(ra)) return FALSE;
    SetLastError(ERROR_OLD_WIN_VERSION);
    return TRUE;
}

/* ---------------------------------------------------------------- one stdcall set per profile */
#define PROFILE_FUNCS(i)                                                                                         \
static DWORD WINAPI GetVersion_##i(void) { return get_version(&PROFILES[i]); }                                  \
static BOOL WINAPI GetVersionExA_##i(LPOSVERSIONINFOA v) { return get_version_ex(&PROFILES[i], v, FALSE); }     \
static BOOL WINAPI GetVersionExW_##i(LPOSVERSIONINFOW v) { return get_version_ex(&PROFILES[i], v, TRUE); }      \
static BOOL WINAPI VerifyVersionInfoA_##i(LPOSVERSIONINFOEXA v, DWORD t, ULONGLONG m)                           \
    { if (v && ucrt_teb_probe(&PROFILES[i], v->dwMajorVersion, __builtin_return_address(0))) return FALSE;       \
      return verify_version_ex(&PROFILES[i], v, FALSE, t, m); }                                                  \
static BOOL WINAPI VerifyVersionInfoW_##i(LPOSVERSIONINFOEXW v, DWORD t, ULONGLONG m)                           \
    { if (v && ucrt_teb_probe(&PROFILES[i], v->dwMajorVersion, __builtin_return_address(0))) return FALSE;       \
      return verify_version_ex(&PROFILES[i], v, TRUE, t, m); }                                                   \
static BOOL WINAPI GetProductInfo_##i(DWORD a, DWORD b, DWORD c, DWORD d, PDWORD t)                             \
    { return get_product_info(&PROFILES[i], a, b, c, d, t); }                                                    \
static NTSTATUS WINAPI RtlGetVersion_##i(PVOID v) { return rtl_get_version(&PROFILES[i], v); }                  \
static NTSTATUS WINAPI RtlVerifyVersionInfo_##i(PVOID v, ULONG t, ULONGLONG m)                                  \
{                                                                                                                \
    const OSVERSIONINFOEXW *w = (const OSVERSIONINFOEXW *)v;                                                    \
    if (!w) return STATUS_INVALID_PARAMETER;                                                                     \
    return verify_version(&PROFILES[i], w->dwMajorVersion, w->dwMinorVersion, w->dwBuildNumber,                  \
        w->dwPlatformId, w->wServicePackMajor, w->wServicePackMinor, w->wSuiteMask, w->wProductType, t, m);     \
}                                                                                                                \
static VOID WINAPI RtlGetNtVersionNumbers_##i(PDWORD maj, PDWORD min, PDWORD build)                            \
{                                                                                                                \
    if (maj) *maj = PROFILES[i].major;                                                                           \
    if (min) *min = PROFILES[i].minor;                                                                           \
    if (build) *build = PROFILES[i].build | 0xF0000000UL;   /* free build flag, as on real NT */            \
}
PROFILE_FUNCS(0) PROFILE_FUNCS(1) PROFILE_FUNCS(2) PROFILE_FUNCS(3) PROFILE_FUNCS(4)
PROFILE_FUNCS(5) PROFILE_FUNCS(6) PROFILE_FUNCS(7) PROFILE_FUNCS(8) PROFILE_FUNCS(9)
PROFILE_FUNCS(10) PROFILE_FUNCS(11) PROFILE_FUNCS(12) PROFILE_FUNCS(13) PROFILE_FUNCS(14)
/* profile 15 (WINXPSP3) is written out after profile 16: the .NET Framework inside a Windows 98 process sees 98 */

/* ---------------------------------------------------------------- profile 16: the real Windows 98 (build 149)
 * KernelEx's Default mode hides VerifyVersionInfo and VerSetConditionMask so that Windows 98 programs see exactly
 * Windows 98 - but a few NT-built modules import them and then cannot load at all (Java's deploy.dll: "linked to missing
 * export KERNEL32.DLL:VerifyVersionInfoW" -> the JRE setup rolled back). Profile WIN98VER, given to such modules by
 * KEXSETUP's module rules, reports the truth: GetVersion(Ex) are the system's own, and VerifyVersionInfo compares with
 * the real version on the Windows 9x platform (so "is this XP or later?" answers no). */
static kex_profile g_real98;
static const kex_profile *real98(void)
{
    if (!g_real98.major) {
        OSVERSIONINFOA v; v.dwOSVersionInfoSize = sizeof(v);
        if (!GetVersionExA(&v)) { v.dwMajorVersion = 4; v.dwMinorVersion = 10; v.dwBuildNumber = 2222; }
        g_real98.build = v.dwBuildNumber & 0xFFFF; g_real98.minor = v.dwMinorVersion;
        g_real98.product_type = 0; g_real98.suite = 0; g_real98.product_info = 0; g_real98.csd = "";
        g_real98.major = v.dwMajorVersion;
    }
    return &g_real98;
}
/* build 168: Java 9 and later run only on the NT platform. KEXSETUP gives Java's launchers and tools this profile (right
 * for Java 7/8, which support Windows 98); Eclipse Temurin JDK 17 then stopped at once: "fatal error: Unknown platform"
 * (os_windows.cpp:4017, "Windows 4.10" in its error report). When the process's program is a Java 9+ launcher, this
 * profile answers as Windows 8.1 (profile 4), in every module of that process; Java 7/8 and all other WIN98VER users keep
 * the real Windows 98. A Java 9+ launcher: jli.dll (the launcher library) beside the program and "..\lib\modules" (the
 * runtime image of Java 9 and later; Java 7/8 have lib\rt.jar) - java.exe, javaw.exe, javac.exe, jshell.exe, ... of
 * any vendor. Not Windows 10: the UCRT Temurin 17 ships (ucrtbase 10.0.26100.1742) asks VerifyVersionInfoW(>= 10.0) and
 * then keeps per-thread data in the Windows 10 TEB at +0xFE8 (code at ucrtbase+a980f/a9821, gate flag set at +7e9ed);
 * Windows 98's thread block is far shorter -> access violation in every DLL_THREAD_ATTACH (measured: UCRTBASE+a9828
 * reading TIB+0xFE8). */
static int java9_runtime(char *path, int dirlen, const char *up)   /* path[0..dirlen) = "...\bin\" or "...\bin\server\" */
{
    DWORD a;
    lstrcpyA(path + dirlen, up);
    a = GetFileAttributesA(path);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}
static int dir_of(char *path, HMODULE m)
{
    char *b, *p;
    if (!GetModuleFileNameA(m, path, MAX_PATH)) return -1;
    for (b = p = path; *p; p++) if (*p == '\\' || *p == '/' || *p == ':') b = p + 1;
    return (int)(b - path);
}
/* build 184: also a program that runs Java inside its own process (jpackage, exe4j, WinRun4J ... launchers: MyApp.exe
 * loads runtime\bin\server\jvm.dll and calls JNI_CreateJavaVM). Its EXE has no jli.dll beside it, so Temurin 17 saw
 * Windows 98: "fatal error: Unknown platform" (probe jembed.c). Now a loaded jvm.dll whose runtime has the Java 9+
 * image (..\..\lib\modules from bin\server or bin\client) counts too. Decided once jvm.dll is loaded; before that
 * only the EXE test answers (the profile reaches this code only from java launchers and jvm.dll's own modules). */
static int java9_process(void)
{
    static int v = -1;
    if (v < 0) {
        char path[MAX_PATH + 32]; int dirlen; HMODULE j;
        if ((dirlen = dir_of(path, NULL)) >= 0 && java9_runtime(path, dirlen, "jli.dll")
            && java9_runtime(path, dirlen, "..\\lib\\modules")) return v = 1;
        if (!(j = GetModuleHandleA("jvm.dll"))) return 0;                 /* not decided yet */
        v = (dirlen = dir_of(path, j)) >= 0 && java9_runtime(path, dirlen, "..\\..\\lib\\modules");
    }
    return v;
}
/* build 189: an MSI custom action (rule *\MSI*.TMP -> this profile) inside a MODERN process answers as that process.
 * Office 2007's setup.exe (profile WINXPSP3) runs Windows Installer in its own process; its ProcessBranding action
 * (OCFXCA, extracted to TEMP\MSIxxxx.TMP) asked GetVersion, got Windows 98 (probe gvexe.c: EXE 0a280105, the TMP DLL
 * c0000a04), took its Windows 9x string path and failed "XmlSignature Verification failed for branding.xml" -> 1603.
 * Custom actions inside Windows 98's own msiexec (Java's) keep the real Windows 98, as do Java's own modules. */
static const char *const PNAMES[] = { "WIN7", "WIN2K8R2", "WIN8", "WIN2K12", "WIN81", "WIN2K12R2", "WIN10_1511",
    "WIN10_1607", "WIN2K16", "WIN10_1809", "WIN2K19", "WIN10_21H2", "WIN2K22", "WIN11", "WIN2K25", "WINXPSP3" };
static FARPROC kexnt_proc(const char *n);
static int process_modern(void);
static int msi_ca(void *ra)
{
    MEMORY_BASIC_INFORMATION m; char f[MAX_PATH], *b, *p; int n;
    if (!VirtualQuery(ra, &m, sizeof(m)) || !m.AllocationBase) return 0;
    if (!(n = (int)GetModuleFileNameA((HMODULE)m.AllocationBase, f, MAX_PATH))) return 0;
    for (b = p = f; *p; p++) { if (*p == '\\' || *p == ':') b = p + 1; else if (*p >= 'a' && *p <= 'z') *p -= 32; }
    return n > 7 && b[0] == 'M' && b[1] == 'S' && b[2] == 'I' && lstrlenA(b) > 7 && !lstrcmpA(b + lstrlenA(b) - 4, ".TMP");
}
static int host_profile(void)
{
    static int h = -2;
    if (h == -2) {
        typedef VOID (WINAPI *T_GP)(LPSTR, DWORD); T_GP gp; char c[32] = ""; int i;
        h = -1;
        if (process_modern() && (gp = (T_GP)(void *)kexnt_proc("KexGateProfile"))) {
            gp(c, sizeof(c));
            for (i = 0; i < (int)(sizeof(PNAMES) / sizeof(PNAMES[0])) && i < (int)NPROF; i++)
                if (!lstrcmpiA(c, PNAMES[i])) { h = i; break; }
        }
    }
    return h;
}
/* the profile a WIN98VER caller answers with: -1 = the real Windows 98 */
static int pick(void *ra)
{
    if (java9_process()) return 4;
    return msi_ca(ra) ? host_profile() : -1;
}
static DWORD WINAPI GetVersion_16(void)
    { int i = pick(__builtin_return_address(0)); return i >= 0 ? get_version(&PROFILES[i]) : GetVersion(); }
static BOOL WINAPI GetVersionExA_16(LPOSVERSIONINFOA v)
    { int i = pick(__builtin_return_address(0)); return i >= 0 ? get_version_ex(&PROFILES[i], v, FALSE) : GetVersionExA(v); }
static BOOL real98_versionexw(LPOSVERSIONINFOW v)
{
    OSVERSIONINFOEXA a; DWORD size = v ? v->dwOSVersionInfoSize : 0;
    if (size != sizeof(OSVERSIONINFOW) && size != sizeof(OSVERSIONINFOEXW)) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    ZeroMemory(&a, sizeof(a)); a.dwOSVersionInfoSize = sizeof(OSVERSIONINFOA);
    if (!GetVersionExA((LPOSVERSIONINFOA)&a)) return FALSE;
    v->dwMajorVersion = a.dwMajorVersion; v->dwMinorVersion = a.dwMinorVersion; v->dwBuildNumber = a.dwBuildNumber;
    v->dwPlatformId = a.dwPlatformId;
    MultiByteToWideChar(CP_ACP, 0, a.szCSDVersion, -1, v->szCSDVersion, 128);
    if (size == sizeof(OSVERSIONINFOEXW)) {
        OSVERSIONINFOEXW *x = (OSVERSIONINFOEXW *)v;
        x->wServicePackMajor = 0; x->wServicePackMinor = 0; x->wSuiteMask = 0; x->wProductType = 0; x->wReserved = 0;
    }
    return TRUE;
}
static BOOL WINAPI GetVersionExW_16(LPOSVERSIONINFOW v)
    { int i = pick(__builtin_return_address(0)); return i >= 0 ? get_version_ex(&PROFILES[i], v, TRUE) : real98_versionexw(v); }
static BOOL WINAPI VerifyVersionInfoA_16(LPOSVERSIONINFOEXA v, DWORD t, ULONGLONG m)
    { int i = pick(__builtin_return_address(0)); return verify_version_ex(i >= 0 ? &PROFILES[i] : real98(), v, FALSE, t, m); }
static BOOL WINAPI VerifyVersionInfoW_16(LPOSVERSIONINFOEXW v, DWORD t, ULONGLONG m)
    { int i = pick(__builtin_return_address(0)); return verify_version_ex(i >= 0 ? &PROFILES[i] : real98(), v, TRUE, t, m); }
static BOOL WINAPI GetProductInfo_16(DWORD a, DWORD b, DWORD c, DWORD d, PDWORD t)
{
    int i = pick(__builtin_return_address(0));
    if (i >= 0) return get_product_info(&PROFILES[i], a, b, c, d, t);
    (void)a; (void)b; (void)c; (void)d; if (t) *t = 0; SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE;
}
static NTSTATUS WINAPI RtlGetVersion_16(PVOID v)
{
    int i = pick(__builtin_return_address(0));
    if (i >= 0) return rtl_get_version(&PROFILES[i], v);
    return real98_versionexw((LPOSVERSIONINFOW)v) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}
static NTSTATUS WINAPI RtlVerifyVersionInfo_16(PVOID v, ULONG t, ULONGLONG m)
{
    int i = pick(__builtin_return_address(0));
    const OSVERSIONINFOEXW *w = (const OSVERSIONINFOEXW *)v;
    if (!w) return STATUS_INVALID_PARAMETER;
    return verify_version(i >= 0 ? &PROFILES[i] : real98(), w->dwMajorVersion, w->dwMinorVersion, w->dwBuildNumber,
                          w->dwPlatformId, w->wServicePackMajor, w->wServicePackMinor, w->wSuiteMask, w->wProductType, t, m);
}
static VOID WINAPI RtlGetNtVersionNumbers_16(PDWORD maj, PDWORD min, PDWORD build)
{
    int i = pick(__builtin_return_address(0));
    const kex_profile *p = i >= 0 ? &PROFILES[i] : real98();
    if (maj) *maj = p->major;
    if (min) *min = p->minor;
    if (build) *build = p->build | (i >= 0 ? 0xF0000000UL : 0);
}

/* ---------------------------------------------------------------- profile 15: Windows XP SP3 (build 132)
 * 2026-12-19: KEXSETUP's module rules give the .NET Framework's own DLLs (*\MICROSOFT.NET\FRAMEWORK\*,
 * *\MICROSOFT.NET\ASSEMBLY\*, *\MSCOREE.DLL) this profile, for .NET programs - modern processes, where kexnt
 * repairs the CLR's NT-only thread-block reads. A Windows 98 program that loads the CLR in-process got it too: the
 * DirectX 9.0c (December 2006) setup installs Managed DirectX through fusion/mscorwks 2.0, which, told "Windows XP",
 * read its thread data at fs:[0xE10 + slot * 4] (NT's TEB TlsSlots) - general protection fault in DXSETUP on a real
 * Windows 98 SE PC. .NET 2.0 supports Windows 98; inside a Windows 98 process its modules now get the real Windows 98
 * (as profile 16 answers), so it runs as designed there. Every other WINXPSP3 caller is unchanged. */
static int clr_module(void *ra)
{
    /* Only the runtimes that support Windows 9x get the truth: CLR 1.x/2.0 (Framework\v1.*, v2.0.*, and the v3.x
     * folders that run on CLR 2.0) and the 2.0 loader SYSTEM\mscoree.dll. The .NET 4 loader shim (an mscoree.dll that
     * exports CLRCreateInstance), its mscoreei.dll in Framework\v4.0.30319 and the .NET 4 assembly cache keep Windows
     * XP: they do not run on Windows 9x and stop the process when told so - measured in the VM (.NET 4.8 installed):
     * with every .NET module on Windows 98, DXSETUP ended right at its CLR version query (exit code 0xBAD1BAD1). */
    MEMORY_BASIC_INFORMATION m; char f[MAX_PATH], *p; int n;
    if (!VirtualQuery(ra, &m, sizeof(m)) || !m.AllocationBase) return 0;
    if (!(n = (int)GetModuleFileNameA((HMODULE)m.AllocationBase, f, MAX_PATH))) return 0;
    for (p = f; *p; p++) if (*p >= 'a' && *p <= 'z') *p -= 32;
    for (p = f; p + 27 <= f + n; p++)
        if (!memcmp(p, "\\MICROSOFT.NET\\FRAMEWORK\\V", 26))
            return p[26] == '1' || p[26] == '2' || p[26] == '3';
    if (n >= 12 && !lstrcmpA(f + n - 12, "\\MSCOREE.DLL"))
        return GetProcAddress((HMODULE)m.AllocationBase, "CLRCreateInstance") == NULL;
    return 0;
}
/* 15 = Windows XP SP3, -1 = the real Windows 98 */
static int pick15(void *ra) { return !process_modern() && clr_module(ra) ? -1 : 15; }
static DWORD WINAPI GetVersion_15(void)
    { int i = pick15(__builtin_return_address(0)); return i >= 0 ? get_version(&PROFILES[i]) : GetVersion(); }
static BOOL WINAPI GetVersionExA_15(LPOSVERSIONINFOA v)
    { int i = pick15(__builtin_return_address(0)); return i >= 0 ? get_version_ex(&PROFILES[i], v, FALSE) : GetVersionExA(v); }
static BOOL WINAPI GetVersionExW_15(LPOSVERSIONINFOW v)
    { int i = pick15(__builtin_return_address(0)); return i >= 0 ? get_version_ex(&PROFILES[i], v, TRUE) : real98_versionexw(v); }
static BOOL WINAPI VerifyVersionInfoA_15(LPOSVERSIONINFOEXA v, DWORD t, ULONGLONG m)
{
    int i = pick15(__builtin_return_address(0));
    if (i >= 0 && v && ucrt_teb_probe(&PROFILES[i], v->dwMajorVersion, __builtin_return_address(0))) return FALSE;
    return verify_version_ex(i >= 0 ? &PROFILES[i] : real98(), v, FALSE, t, m);
}
static BOOL WINAPI VerifyVersionInfoW_15(LPOSVERSIONINFOEXW v, DWORD t, ULONGLONG m)
{
    int i = pick15(__builtin_return_address(0));
    if (i >= 0 && v && ucrt_teb_probe(&PROFILES[i], v->dwMajorVersion, __builtin_return_address(0))) return FALSE;
    return verify_version_ex(i >= 0 ? &PROFILES[i] : real98(), v, TRUE, t, m);
}
static BOOL WINAPI GetProductInfo_15(DWORD a, DWORD b, DWORD c, DWORD d, PDWORD t)
{
    int i = pick15(__builtin_return_address(0));
    if (i >= 0) return get_product_info(&PROFILES[i], a, b, c, d, t);
    (void)a; (void)b; (void)c; (void)d; if (t) *t = 0; SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE;
}
static NTSTATUS WINAPI RtlGetVersion_15(PVOID v)
{
    int i = pick15(__builtin_return_address(0));
    if (i >= 0) return rtl_get_version(&PROFILES[i], v);
    return real98_versionexw((LPOSVERSIONINFOW)v) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}
static NTSTATUS WINAPI RtlVerifyVersionInfo_15(PVOID v, ULONG t, ULONGLONG m)
{
    int i = pick15(__builtin_return_address(0));
    const OSVERSIONINFOEXW *w = (const OSVERSIONINFOEXW *)v;
    if (!w) return STATUS_INVALID_PARAMETER;
    return verify_version(i >= 0 ? &PROFILES[i] : real98(), w->dwMajorVersion, w->dwMinorVersion, w->dwBuildNumber,
                          w->dwPlatformId, w->wServicePackMajor, w->wServicePackMinor, w->wSuiteMask, w->wProductType, t, m);
}
static VOID WINAPI RtlGetNtVersionNumbers_15(PDWORD maj, PDWORD min, PDWORD build)
{
    int i = pick15(__builtin_return_address(0));
    const kex_profile *p = i >= 0 ? &PROFILES[i] : real98();
    if (maj) *maj = p->major;
    if (min) *min = p->minor;
    if (build) *build = p->build | (i >= 0 ? 0xF0000000UL : 0);
}

/* Profile 16 also has CreateProcessAsUserA/W (ADVAPI32): Windows 98 has one user and no tokens, so the child is made
 * with CreateProcessA and the token is ignored - as kexnt does for NT programs (procspawn_ext.c). Java's deploy.dll
 * (RunAsDesktopUser: below Vista always CreateProcessAsUserW, looked up with GetProcAddress) runs inside msiexec, a
 * Windows 98 program, where the name resolves to Windows 98's stub (ERROR_CALL_NOT_IMPLEMENTED) -> "RegisterDeployEx
 * return: FALSE" and the JRE setup rolled back. Only modules with the WIN98VER rule get this one. */
static char *w2a(LPCWSTR w)
{
    int n; char *a;
    if (!w) return NULL;
    n = WideCharToMultiByte(CP_ACP, 0, w, -1, NULL, 0, NULL, NULL);
    if (n <= 0 || !(a = (char *)HeapAlloc(GetProcessHeap(), 0, (DWORD)n + 1))) return NULL;
    WideCharToMultiByte(CP_ACP, 0, w, -1, a, n, NULL, NULL);
    return a;
}
static void hfree(void *p) { if (p) HeapFree(GetProcessHeap(), 0, p); }
static BOOL WINAPI CreateProcessAsUserA_0(HANDLE tok, LPCSTR app, LPSTR cmd, LPSECURITY_ATTRIBUTES pa, LPSECURITY_ATTRIBUTES ta,
                                          BOOL inherit, DWORD flags, LPVOID env, LPCSTR dir, LPSTARTUPINFOA si, LPPROCESS_INFORMATION pi)
{
    (void)tok;
    return CreateProcessA(app, cmd, pa, ta, inherit, flags, env, dir, si, pi);
}
static BOOL WINAPI CreateProcessAsUserW_0(HANDLE tok, LPCWSTR app, LPWSTR cmd, LPSECURITY_ATTRIBUTES pa, LPSECURITY_ATTRIBUTES ta,
                                          BOOL inherit, DWORD flags, LPVOID env, LPCWSTR dir, LPSTARTUPINFOW si, LPPROCESS_INFORMATION pi)
{
    char *a = w2a(app), *c = w2a(cmd), *d = w2a(dir), *desk = NULL, *title = NULL, *e = NULL; STARTUPINFOA sa; BOOL r; DWORD le;
    (void)tok;
    ZeroMemory(&sa, sizeof(sa)); sa.cb = sizeof(sa);
    if (si) {
        sa.dwX = si->dwX; sa.dwY = si->dwY; sa.dwXSize = si->dwXSize; sa.dwYSize = si->dwYSize;
        sa.dwXCountChars = si->dwXCountChars; sa.dwYCountChars = si->dwYCountChars; sa.dwFillAttribute = si->dwFillAttribute;
        sa.dwFlags = si->dwFlags; sa.wShowWindow = si->wShowWindow;
        sa.hStdInput = si->hStdInput; sa.hStdOutput = si->hStdOutput; sa.hStdError = si->hStdError;
        sa.lpDesktop = desk = w2a(si->lpDesktop); sa.lpTitle = title = w2a(si->lpTitle);
    }
    if (env && (flags & CREATE_UNICODE_ENVIRONMENT)) {           /* a Unicode environment block -> ANSI */
        const WCHAR *w = (const WCHAR *)env; int n = 0, k;
        while (w[n] || w[n + 1]) n++;
        n += 2;
        k = WideCharToMultiByte(CP_ACP, 0, w, n, NULL, 0, NULL, NULL);
        if (k > 0 && (e = (char *)HeapAlloc(GetProcessHeap(), 0, (DWORD)k))) WideCharToMultiByte(CP_ACP, 0, w, n, e, k, NULL, NULL);
        env = e; flags &= ~CREATE_UNICODE_ENVIRONMENT;
    }
    r = CreateProcessA(a, c, pa, ta, inherit, flags, env, d, &sa, pi);
    le = GetLastError();
    hfree(a); hfree(c); hfree(d); hfree(desk); hfree(title); hfree(e);
    SetLastError(le);
    return r;
}

/* ... and OpenProcessToken: Windows 98's is a stub. deploy.dll launches jqs.exe -register through
 * OpenProcessToken + CreateProcessAsUserW and gave up when the token could not be opened (registerJQS -> 0 ->
 * RegisterDeployEx FALSE). The "token" is a duplicate of the process handle - a real handle the caller can close;
 * CreateProcessAsUser above ignores it. */
static BOOL WINAPI OpenProcessToken_0(HANDLE proc, DWORD access, PHANDLE tok)
{
    (void)access;
    if (!tok) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    return DuplicateHandle(GetCurrentProcess(), proc, GetCurrentProcess(), tok, 0, FALSE, DUPLICATE_SAME_ACCESS);
}

/* The NT service calls for WIN98VER modules (build 149): the same service records as NT programs (kexnt svc_ext.c).
 * In a Windows 98 process (msiexec) the kexnt gate hands these names to Windows 98's stubs; kexnt.dll also exports each
 * kex_ function under its plain name, so these forward to those exports. Java's deploy.dll registers JQS and then
 * checks OpenServiceW("JavaQuickStarterService") - it failed (stub), registerJQS -> 0, the JRE setup rolled back. */
static FARPROC kexnt_proc(const char *n)
{
    HMODULE k = GetModuleHandleA("KEXNT.DLL");
    if (!k) k = LoadLibraryA("KEXNT.DLL");
    return k ? GetProcAddress(k, n) : NULL;
}
/* build 149: a module built for Windows 9x that has this profile (an MSI custom action extracted to TEMP\MSI*.TMP)
 * keeps Windows 98's own function. */
static int caller_nt(void *ra)
{
    MEMORY_BASIC_INFORMATION m; BYTE *b; IMAGE_NT_HEADERS *nt;
    if (!VirtualQuery(ra, &m, sizeof(m)) || !(b = (BYTE *)m.AllocationBase)) return 1;
    if (IsBadReadPtr(b, 0x40) || ((IMAGE_DOS_HEADER *)b)->e_magic != IMAGE_DOS_SIGNATURE) return 1;
    nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    if (IsBadReadPtr(nt, sizeof(*nt)) || nt->Signature != IMAGE_NT_SIGNATURE) return 1;
    return nt->OptionalHeader.MajorSubsystemVersion >= 5;
}
/* build 152: in a modern process (kexnt's gate decided "NT program") every module already gets kexnt's functions;
 * only inside a Windows 9x process does a module built for 9x keep Windows 98's own. .NET 3.0 SP2's WiX custom
 * action DLL (subsystem 4.0) runs inside the modern .NET 3.5 setup.exe. */
static int process_modern(void)
{
    static int m = -1;
    if (m < 0) {
        typedef VOID (WINAPI *T_GI)(PDWORD, PDWORD); T_GI gi = (T_GI)(void *)kexnt_proc("KexGateInfo"); DWORD st = 0, why = 0;
        if (gi) gi(&st, &why);
        m = st == 2;
    }
    return m;
}
#define SVCFWD(name, n, params, args) \
static ULONG_PTR WINAPI name##_0 params \
{ \
    static FARPROC f, w; typedef ULONG_PTR (WINAPI *T) params; \
    if (!process_modern() && !caller_nt(__builtin_return_address(0))) { \
        if (!w) w = GetProcAddress(LoadLibraryA("ADVAPI32.DLL"), #name); \
        if (!w) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return 0; } \
        return ((T)(void *)w) args; \
    } \
    if (!f) f = kexnt_proc(#name); \
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return 0; } \
    return ((T)(void *)f) args; \
}
SVCFWD(OpenServiceA, 3, (ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2), (a0, a1, a2))
SVCFWD(OpenServiceW, 3, (ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2), (a0, a1, a2))
SVCFWD(CloseServiceHandle, 1, (ULONG_PTR a0), (a0))
SVCFWD(QueryServiceStatus, 2, (ULONG_PTR a0, ULONG_PTR a1), (a0, a1))
SVCFWD(QueryServiceStatusEx, 5, (ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4), (a0, a1, a2, a3, a4))
SVCFWD(StartServiceA, 3, (ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2), (a0, a1, a2))
SVCFWD(StartServiceW, 3, (ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2), (a0, a1, a2))
SVCFWD(ControlService, 3, (ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2), (a0, a1, a2))
SVCFWD(CreateServiceA, 13, (ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8, ULONG_PTR a9, ULONG_PTR a10, ULONG_PTR a11, ULONG_PTR a12), (a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12))
SVCFWD(CreateServiceW, 13, (ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8, ULONG_PTR a9, ULONG_PTR a10, ULONG_PTR a11, ULONG_PTR a12), (a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12))
SVCFWD(DeleteService, 1, (ULONG_PTR a0), (a0))
SVCFWD(QueryServiceConfigA, 4, (ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3), (a0, a1, a2, a3))
SVCFWD(QueryServiceConfigW, 4, (ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3), (a0, a1, a2, a3))
SVCFWD(ChangeServiceConfigA, 11, (ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8, ULONG_PTR a9, ULONG_PTR a10), (a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10))
SVCFWD(ChangeServiceConfigW, 11, (ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8, ULONG_PTR a9, ULONG_PTR a10), (a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10))
SVCFWD(ChangeServiceConfig2A, 3, (ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2), (a0, a1, a2))
SVCFWD(ChangeServiceConfig2W, 3, (ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2), (a0, a1, a2))
SVCFWD(QueryServiceConfig2A, 5, (ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4), (a0, a1, a2, a3, a4))
SVCFWD(QueryServiceConfig2W, 5, (ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4), (a0, a1, a2, a3, a4))
SVCFWD(GetServiceKeyNameA, 4, (ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3), (a0, a1, a2, a3))
SVCFWD(GetServiceKeyNameW, 4, (ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3), (a0, a1, a2, a3))
SVCFWD(GetServiceDisplayNameA, 4, (ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3), (a0, a1, a2, a3))
SVCFWD(GetServiceDisplayNameW, 4, (ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3), (a0, a1, a2, a3))
SVCFWD(EnumServicesStatusA, 8, (ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7), (a0, a1, a2, a3, a4, a5, a6, a7))
SVCFWD(EnumServicesStatusW, 8, (ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7), (a0, a1, a2, a3, a4, a5, a6, a7))

/* ---------------------------------------------------------------- KernelEx api table */
/* build 149: junctions and symbolic links for NT modules in Windows 98 processes (kexnt link_ext.c). msiexec is a
 * Windows 98 program; the JRE's custom action DLL (built for NT) creates the junction "Java\latest\jre-1.8". These
 * thunks JUMP to kexnt's KexLink_<name> so the program's return address stays on the stack: kexnt checks that the
 * caller is a module built for NT and otherwise calls the function the module had before. */
__attribute__((used)) FARPROC lnk_resolve(const char *n)
{
    char k[64]; FARPROC f;
    lstrcpyA(k, "KexLink_"); lstrcatA(k, n);
    if ((f = kexnt_proc(k))) return f;
    return GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), n);
}
#define LNK(n) \
__attribute__((used)) FARPROC lnkp_##n; \
__attribute__((used)) const char lnkn_##n[] = #n; \
__attribute__((naked)) static void n##_0(void) \
{ \
    __asm__ volatile("movl _lnkp_" #n ", %eax\n\t" \
                     "testl %eax, %eax\n\t" \
                     "jnz 1f\n\t" \
                     "pushl $_lnkn_" #n "\n\t" \
                     "call _lnk_resolve\n\t" \
                     "addl $4, %esp\n\t" \
                     "movl %eax, _lnkp_" #n "\n" \
                     "1:\n\t" \
                     "jmp *%eax\n\t"); \
}
LNK(CloseHandle) LNK(CreateFileA) LNK(CreateFileW) LNK(CreateSymbolicLinkA) LNK(CreateSymbolicLinkW) LNK(DeviceIoControl)
LNK(GetFileAttributesA) LNK(GetFileAttributesExA) LNK(GetFileAttributesExW) LNK(GetFileAttributesW)
LNK(RemoveDirectoryA) LNK(RemoveDirectoryW)

/* Layout must match common/kexcoresdk.h (apilib_named_api / apilib_api_table). Names sorted (strcmp);
 * equal names are consecutive and ordered by profile index = the ".N" in core.ini. */
typedef struct { const char *name; unsigned long addr; } apilib_named_api;
typedef struct { unsigned short ord; unsigned long addr; } apilib_unnamed_api;
typedef struct { const char *target_library; const apilib_named_api *named_apis; int named_apis_count;
                 const apilib_unnamed_api *ordinal_apis; int ordinal_apis_count; } apilib_api_table;

#define E(n, i) { #n, (unsigned long)n##_##i }
#define ALL(n) E(n,0), E(n,1), E(n,2), E(n,3), E(n,4), E(n,5), E(n,6), E(n,7), E(n,8), E(n,9), \
               E(n,10), E(n,11), E(n,12), E(n,13), E(n,14), E(n,15), E(n,16)
static const apilib_named_api k32_apis[] = {
    E(CloseHandle, 0), E(CreateFileA, 0), E(CreateFileW, 0), E(CreateSymbolicLinkA, 0), E(CreateSymbolicLinkW, 0),
    E(DeviceIoControl, 0), E(GetFileAttributesA, 0), E(GetFileAttributesExA, 0), E(GetFileAttributesExW, 0),
    E(GetFileAttributesW, 0),
    ALL(GetProductInfo), ALL(GetVersion), ALL(GetVersionExA), ALL(GetVersionExW),
    E(RemoveDirectoryA, 0), E(RemoveDirectoryW, 0),
    ALL(VerifyVersionInfoA), ALL(VerifyVersionInfoW),
};
static const apilib_named_api ntdll_apis[] = {
    ALL(RtlGetNtVersionNumbers), ALL(RtlGetVersion), ALL(RtlVerifyVersionInfo),
};
static const apilib_named_api adv_apis[] = {
    E(ChangeServiceConfig2A, 0), E(ChangeServiceConfig2W, 0), E(ChangeServiceConfigA, 0), E(ChangeServiceConfigW, 0), E(CloseServiceHandle, 0), E(ControlService, 0), E(CreateProcessAsUserA, 0), E(CreateProcessAsUserW, 0), E(CreateServiceA, 0), E(CreateServiceW, 0), E(DeleteService, 0), E(EnumServicesStatusA, 0), E(EnumServicesStatusW, 0), E(GetServiceDisplayNameA, 0), E(GetServiceDisplayNameW, 0), E(GetServiceKeyNameA, 0), E(GetServiceKeyNameW, 0), E(OpenProcessToken, 0), E(OpenServiceA, 0), E(OpenServiceW, 0), E(QueryServiceConfig2A, 0), E(QueryServiceConfig2W, 0), E(QueryServiceConfigA, 0), E(QueryServiceConfigW, 0), E(QueryServiceStatus, 0), E(QueryServiceStatusEx, 0), E(StartServiceA, 0), E(StartServiceW, 0),
};
static const apilib_api_table api_table[] = {
    { "ADVAPI32.DLL", adv_apis, sizeof(adv_apis) / sizeof(adv_apis[0]), NULL, 0 },
    { "KERNEL32.DLL", k32_apis, sizeof(k32_apis) / sizeof(k32_apis[0]), NULL, 0 },
    { "NTDLL.DLL", ntdll_apis, sizeof(ntdll_apis) / sizeof(ntdll_apis[0]), NULL, 0 },
    { NULL, NULL, 0, NULL, 0 }
};

__declspec(dllexport) const apilib_api_table *get_api_table(void) { return api_table; }

/* For tests: the profile table size and a direct call into one profile without KernelEx. */
__declspec(dllexport) DWORD WINAPI KexVerProfileCount(void) { return NPROF; }
__declspec(dllexport) PVOID WINAPI KexVerProfileFunc(DWORD profile, LPCSTR target, LPCSTR name)
{
    const apilib_api_table *t;
    int i, k = 0;
    for (t = api_table; t->target_library; t++) {
        if (lstrcmpiA(t->target_library, target)) continue;
        for (i = 0; i < t->named_apis_count; i++)
            if (!lstrcmpA(t->named_apis[i].name, name) && k++ == (int)profile) return (PVOID)t->named_apis[i].addr;
    }
    return NULL;
}

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID reserved)
{
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(inst);
    return TRUE;
}
