/*
 * gate_ext.c - KernelEx-NG build 89: kexnt only for programs built for newer Windows.
 *
 * KEXNT is in every core.ini configuration, including KernelEx's "Default mode" (DCFG1) that every 32-bit
 * program gets unless KernelEx is disabled for it - so Windows 98 programs went through kexnt's versions of
 * ReadFile, CreateFileMapping, the USER32/GDI32 calls, ... too. Now every function kexnt publishes through the
 * KernelEx resolver is a small gate (gen_apitable.py):
 *   - a program built for Windows NT 5 or later (the EXE's subsystem version 5.0+, as Chromium, Firefox, Mypal),
 *     or one the user gave an NT profile on the KernelEx tab (AppSettings\Configs, anything but Default mode /
 *     Windows 95 / 98 / ME / Disable custom heap): kexnt's function, as before (one compare and a jump);
 *   - any other program (Windows 98 programs: subsystem 4.x): what KernelEx gives WITHOUT kexnt - kexbasen,
 *     kexbases or the system DLL itself. Only a function that exists nowhere else (an NT-only call such a
 *     program looked up by name) still reaches kexnt; kexnt then sets itself up on that first call.
 * In a Windows 98 program kexnt's DllMain does nothing: no TLS slots, no hooks, no logs.
 * Override for tests: HKLM\Software\KernelEx\KexNG "Gate" = DWORD 0 (every program counts as modern).
 * KEXTEST.EXE exports "KexNG_ModernProcess" so it is always tested as a modern program.
 * MS-DOS and 16-bit Windows programs are never touched by KernelEx at all.
 */
#include "kexnt_common.h"
#include <tlhelp32.h>

typedef struct { const char *dll, *name; void (*real)(void); } kexgate_entry;
extern const kexgate_entry kexgate_tab[];     /* kexnt_apitable.c (generated) */
extern const int kexgate_count;
FARPROC kex_prev_impl(const char *dll, const char *name);   /* gdiguard_ext.c */

volatile LONG kex_gate_state;                  /* 0 not decided, 1 Windows 9x program, 2 modern program */
static FARPROC *g_prev;                        /* per gate: the function without kexnt (lazily) */
static int g_why;                              /* for the KEXCRASH note: 1 subsystem, 2 profile, 3 marker, 4 override, 5 .NET, 6 inherited profile, 7 RUNDLL32 with a newer Windows' .cpl */
static int g_clr;                              /* build 132: the EXE is a .NET program */
int kex_gate_is_clr(void) { return g_clr; }

/* build 145: native programs that host the runtime themselves - ngen.exe, mscorsvw.exe, aspnet_regiis.exe, regtlibv12,
 * setup tools - have no CLR header, so g_clr stayed 0 and the runtime's critical sections kept the Windows 98 layout:
 * clr.dll CrstBase::Enter reads LockCount (NT: -1 = free) and spins its whole budget on every lock (ntcs_ext.c, build
 * 132). Measured: ngen install never finished (mscorsvw main thread always in CrstBase::Enter -> __SwitchToThread
 * under LoaderHeap::RealAllocMemUnsafe, public clr.pdb + OMAP), aspnet_regiis -u ran for minutes. When a modern
 * process loads the runtime DLL itself, it counts as a .NET process from then on - set before the load, so the
 * runtime's own DllMain already makes NT-layout sections. Returns 1 the first time. */
int kex_gate_note_load(const char *name)
{
    static const char *const rt[] = { "CLR.DLL", "MSCORWKS.DLL", "MSCORSVR.DLL", NULL };
    const char *b = name, *p; char u[32]; int i;
    if (g_clr || !name) return 0;
    for (p = name; *p; p++) if (*p == '\\' || *p == '/') b = p + 1;
    for (i = 0; b[i] && i < 31; i++) u[i] = (b[i] >= 'a' && b[i] <= 'z') ? b[i] - 32 : b[i];
    u[i] = 0;
    for (i = 0; rt[i]; i++) if (!lstrcmpA(u, rt[i])) { g_clr = 1; return 1; }
    return 0;
}

static void upc(char *s) { for (; *s; s++) if (*s >= 'a' && *s <= 'z') *s -= 32; }

/* KernelEx wildcard (* and ?), both strings upper case */
static BOOL wild(const char *p, const char *s)
{
    if (!*p) return !*s;
    if (*p == '*') { do { if (wild(p + 1, s)) return TRUE; } while (*s++); return FALSE; }
    if (*s && (*p == '?' || *p == *s)) return wild(p + 1, s + 1);
    return FALSE;
}

/* the KernelEx rule for an EXE path (upper case): 0 none, 1 a Windows 9x configuration, 2 an NT profile.
 * *noinh = its AppSettings\Flags value has LDR_NO_INHERIT (16). */
static char g_conf[32];   /* build 189: the NT profile that made this a modern process (own or inherited rule) */
static int profile_rule_c(const char *exe, BOOL *noinh, char *confout);
static int profile_rule(const char *exe, BOOL *noinh) { return profile_rule_c(exe, noinh, NULL); }
static int nt_conf(const char *conf)
{
    return (lstrcmpA(conf, "DCFG1") && lstrcmpA(conf, "WIN95") && lstrcmpA(conf, "WIN98") &&
            lstrcmpA(conf, "WINME") && lstrcmpA(conf, "NOHEAP") &&
            lstrcmpA(conf, "WIN98VER")) ? 2 : 1;           /* build 149: Default mode + version API (Java): a 9x program stays one */
}
static int profile_rule_c(const char *exe, BOOL *noinh, char *confout)
{
    HKEY k; DWORD i, nl, dl, t; char nm[MAX_PATH], ex[MAX_PATH], conf[64]; int r = 0;
    if (noinh) *noinh = FALSE;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\AppSettings\\Configs", 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
        for (i = 0; !r; i++) {
            nl = sizeof(nm); dl = sizeof(conf) - 1;
            if (!i) {                                      /* build 216: the exact path first, as core/SettingsDB.cpp does */
                if (RegQueryValueExA(k, exe, NULL, &t, (BYTE *)conf, &dl) != ERROR_SUCCESS || t != REG_SZ) dl = 0;
                conf[dl < sizeof(conf) ? dl : sizeof(conf) - 1] = 0;
                if (dl > 1) { upc(conf); r = nt_conf(conf); if (r == 2 && confout) lstrcpynA(confout, conf, sizeof(g_conf)); break; }
                nl = sizeof(nm); dl = sizeof(conf) - 1;
            }
            if (RegEnumValueA(k, i, nm, &nl, NULL, &t, (BYTE *)conf, &dl) != ERROR_SUCCESS) break;
            if (t != REG_SZ) continue;
            conf[dl < sizeof(conf) ? dl : sizeof(conf) - 1] = 0;
            if (!ExpandEnvironmentStringsA(nm, ex, MAX_PATH)) continue;
            upc(ex); upc(conf);
            if (lstrcmpA(ex, exe) && !wild(ex, exe)) continue;
            r = nt_conf(conf);
            if (r == 2 && confout) lstrcpynA(confout, conf, sizeof(g_conf));
        }
        RegCloseKey(k);
    }
    if (noinh && RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\AppSettings\\Flags", 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
        for (i = 0; ; i++) {
            DWORD f = 0;
            nl = sizeof(nm); dl = sizeof(f);
            if (RegEnumValueA(k, i, nm, &nl, NULL, &t, (BYTE *)&f, &dl) != ERROR_SUCCESS) break;
            if (t != REG_DWORD || !ExpandEnvironmentStringsA(nm, ex, MAX_PATH)) continue;
            upc(ex);
            if (lstrcmpA(ex, exe) && !wild(ex, exe)) continue;
            *noinh = (f & 16) != 0;
            break;
        }
        RegCloseKey(k);
    }
    return r;
}

/* build 152: a program without a rule of its own runs with its parent's KernelEx configuration (core/resolver.cpp:
 * process settings "take them from parent process ... unless parent disallows us to inherit them"). The gate followed
 * only the program's own rule, so a child of an NT-profile program got the NT version answers but none of kexnt's
 * NT functions: the WIC package (WIC_x86_enu.exe, started by the .NET 3.5 setup under its Windows XP SP3 rule) runs
 * update.exe, which then found no pSetupStringTableInitializeEx ("InitializeCustomStringTable: Failed", exit 1603)
 * and also died in a stack overflow (2026-12-06). Now the ancestors are followed the same way, up to the first one
 * with a rule. Windows 98's own programs (in the Windows or SYSTEM folder: regsvr32, rundll32, msiexec ...) stay
 * Windows 9x programs whatever started them. */
static BOOL in_windows_dirs(const char *exe)
{
    char d[MAX_PATH]; int n, i;
    const char *slash = NULL, *p;
    for (p = exe; *p; p++) if (*p == '\\') slash = p;
    if (!slash) return FALSE;
    for (i = 0; i < 2; i++) {
        n = (int)(i ? GetSystemDirectoryA(d, MAX_PATH) : GetWindowsDirectoryA(d, MAX_PATH));
        if (n <= 0 || n >= MAX_PATH) continue;
        upc(d);
        if (slash - exe == n && !memcmp(exe, d, n)) return TRUE;
    }
    return FALSE;
}
static BOOL inherited_nt_profile(void)
{
    PROCESSENTRY32 pe; HANDLE sn; DWORD pid = GetCurrentProcessId(), parent; int depth; BOOL noinh;
    char exe[MAX_PATH];
    for (depth = 0; depth < 8; depth++) {
        parent = 0; exe[0] = 0;
        if ((sn = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)) == INVALID_HANDLE_VALUE) return FALSE;
        pe.dwSize = sizeof(pe);
        if (Process32First(sn, &pe)) do {
            if (pe.th32ProcessID == pid) { parent = pe.th32ParentProcessID; break; }
        } while (Process32Next(sn, &pe));
        if (parent) {
            pe.dwSize = sizeof(pe);
            if (Process32First(sn, &pe)) do {
                if (pe.th32ProcessID == parent) { lstrcpynA(exe, pe.szExeFile, MAX_PATH); break; }
            } while (Process32Next(sn, &pe));
        }
        CloseHandle(sn);
        if (!parent || !exe[0]) return FALSE;              /* no living parent: KernelEx's defaults */
        upc(exe);
        switch (profile_rule_c(exe, &noinh, g_conf)) {
        case 2: if (noinh) g_conf[0] = 0; return !noinh;
        case 1: return FALSE;
        }
        if (noinh) return FALSE;
        pid = parent;                                      /* no rule: it ran with its own parent's settings */
    }
    return FALSE;
}

/* build 217: a Control Panel item made for newer Windows. Such items run inside Windows 98's RUNDLL32.EXE (shell32.dll,Control_RunDLL
 * <file.cpl>), a Windows 9x process, so everything the item loads went without kexnt: the Mail item of Office 2010
 * (MLCFG32.CPL -> OLMAPI32.DLL) said "Your system needs more memory or system resources". RUNDLL32 counts as a modern program when
 * the .cpl on its command line is built for Windows NT 5 or later and lies outside the Windows folders. */
static BOOL newer_cpl(const char *exe)
{
    const char *c = GetCommandLineA(), *p; char f[MAX_PATH], full[MAX_PATH], *fp; BYTE b[1024]; HANDLE h; DWORD n = 0, o; int i, q; BOOL r = FALSE;
    static const char fn[] = "CONTROL_RUNDLL";
    for (p = exe + lstrlenA(exe); p > exe && p[-1] != '\\'; p--) ;
    if (lstrcmpA(p, "RUNDLL32.EXE") || !c) return FALSE;
    for (p = c; *p; p++) {
        for (i = 0; fn[i] && ((p[i] >= 'a' && p[i] <= 'z') ? p[i] - 32 : p[i]) == fn[i]; i++) ;
        if (!fn[i]) break;
    }
    if (!*p) return FALSE;
    for (p += i; *p && *p != ' ' && *p != '\t'; p++) ;                             /* ..._RunDLLA, _RunDLLAsUser */
    while (*p == ' ' || *p == '\t') p++;
    if ((q = *p == '"') != 0) p++;
    for (i = 0; *p && i < MAX_PATH - 1 && (q ? *p != '"' : *p != ','); ) f[i++] = *p++;
    while (i && f[i - 1] == ' ') i--;
    f[i] = 0;
    if (!f[0] || !SearchPathA(NULL, f, ".cpl", MAX_PATH, full, &fp)) return FALSE;
    upc(full);
    if (in_windows_dirs(full)) return FALSE;
    if ((h = CreateFileA(full, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL)) == INVALID_HANDLE_VALUE) return FALSE;
    if (ReadFile(h, b, sizeof(b), &n, NULL) && n >= 64 && *(WORD *)b == IMAGE_DOS_SIGNATURE &&
        (o = (DWORD)((IMAGE_DOS_HEADER *)b)->e_lfanew) <= n - 64 && n - o >= sizeof(IMAGE_NT_HEADERS32) - sizeof(((IMAGE_OPTIONAL_HEADER32 *)0)->DataDirectory) &&
        *(DWORD *)(b + o) == IMAGE_NT_SIGNATURE)
        r = ((IMAGE_NT_HEADERS32 *)(b + o))->OptionalHeader.MajorSubsystemVersion >= 5;
    CloseHandle(h);
    return r;
}

/* build 216: an EXE custom action of a Windows Installer package. Windows Installer 2.0 writes it to TEMP\\MSIxxxx.TMP and starts
 * it from there, where the rule *\\MSI*.TMP = WIN98VER (Java's custom action DLLs) applies: started from KEXMSI (Windows 10),
 * Microsoft Edge's setup ran in plain Windows 98 mode and said it needs Windows 2000 SP4. Such a program runs with the
 * configuration of the process that installs the package, as on Windows: just before the start that process gives the exact path
 * its own NT profile through KernelEx's core (an exact path goes before a wildcard), and the child, which has read it by
 * then, removes the entry again. Inside Windows 98's own msiexec (no NT profile) nothing changes. */
typedef void (__cdecl *T_SETMS)(const char *, const char *, DWORD);
typedef void (__cdecl *T_RESETMS)(const char *);
static char g_msitmp[MAX_PATH];
static BOOL is_msitmp(const char *p)
{
    const char *b = p; int n;
    for (; *p; p++) if (*p == '\\') b = p + 1;
    n = lstrlenA(b);
    return n > 7 && b[0] == 'M' && b[1] == 'S' && b[2] == 'I' && !lstrcmpA(b + n - 4, ".TMP");
}
static void msitmp_forget(const char *exe)
{
    T_RESETMS r = (T_RESETMS)(void *)GetProcAddress(GetModuleHandleA("KERNELEX.DLL"), "kexResetModuleSettings");
    if (r) r(exe);
}
void kex_msitmp_before(const char *path)                   /* procspawn_ext.c, before every CreateProcess of a modern process */
{
    char exe[MAX_PATH], me[MAX_PATH], conf[sizeof(g_conf)]; BOOL noinh; int r; T_SETMS s;
    if (g_msitmp[0]) { msitmp_forget(g_msitmp); g_msitmp[0] = 0; }      /* the last one, if its child never got that far */
    if (!path || !path[0]) return;
    lstrcpynA(exe, path, MAX_PATH); upc(exe);
    if (!is_msitmp(exe) || !GetModuleFileNameA(NULL, me, MAX_PATH)) return;
    upc(me); lstrcpynA(conf, g_conf, sizeof(conf));
    r = profile_rule_c(me, &noinh, g_conf);
    if (!r && !in_windows_dirs(me) && inherited_nt_profile()) r = 2;
    if (r == 2 && g_conf[0] && (s = (T_SETMS)(void *)GetProcAddress(GetModuleHandleA("KERNELEX.DLL"), "kexSetModuleSettings")) != NULL) {
        void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
        s(exe, g_conf, 0); lstrcpyA(g_msitmp, exe);
        kex_crashnote("--- MSI custom action program: runs with this process's KernelEx configuration", 0, 0, 0, 0);
        kex_crashnote(g_conf, 0, 0, 0, 0);
    }
    lstrcpynA(g_conf, conf, sizeof(g_conf));
}
void kex_msitmp_child(void)                                /* kexnt.c, process attach */
{
    char me[MAX_PATH]; HKEY k; DWORD t, n = 0; BOOL mine = FALSE;
    if (!GetModuleFileNameA(NULL, me, MAX_PATH)) return;
    upc(me);
    if (!is_msitmp(me)) return;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\AppSettings\\Configs", 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
        mine = RegQueryValueExA(k, me, NULL, &t, NULL, &n) == ERROR_SUCCESS; RegCloseKey(k);
    }
    if (mine) msitmp_forget(me);
}

static LONG decide(void)
{
    BYTE *b = (BYTE *)GetModuleHandleA(NULL); char exe[MAX_PATH]; LONG st = 1;
    HKEY k; DWORD v = 1, t, n = sizeof(v);
    /* build 90: the EXE header first - no registry or loader call for the programs kexnt is for */
    if (b && ((IMAGE_DOS_HEADER *)b)->e_magic == IMAGE_DOS_SIGNATURE) {
        IMAGE_NT_HEADERS32 *nt = (IMAGE_NT_HEADERS32 *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
        if (nt->Signature == IMAGE_NT_SIGNATURE && nt->OptionalHeader.MajorSubsystemVersion >= 5) { g_why = 1; return 2; }
        /* build 132: a .NET program (CLR header). C# compilers mark their EXEs subsystem 4.0, but the runtime they need
         * (mscoree.dll -> clr.dll, built for XP) needs kexnt in the process (measured: HELLO.EXE, subsystem 4.0, died
         * in the runtime's first NT-only TEB read; with kexnt that read is fixed up - veh_ext.c teb_tls_fix). */
        if (nt->Signature == IMAGE_NT_SIGNATURE && nt->OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR &&
            nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].VirtualAddress) { g_why = 5; g_clr = 1; return 2; }
    }
    if (!kex_is_win9x()) { g_why = 4; return 2; }
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_READ, &k) == ERROR_SUCCESS) {
        if (RegQueryValueExA(k, "Gate", NULL, &t, (BYTE *)&v, &n) != ERROR_SUCCESS || t != REG_DWORD) v = 1;
        RegCloseKey(k);
    }
    if (!v) { g_why = 4; return 2; }
    if (st == 1 && b && GetProcAddress((HMODULE)b, "KexNG_ModernProcess")) { g_why = 3; st = 2; }
    if (st == 1 && GetModuleFileNameA(NULL, exe, MAX_PATH)) {
        BOOL noinh; int r;
        upc(exe);
        if ((r = profile_rule_c(exe, &noinh, g_conf)) == 2) { g_why = 2; st = 2; }
        else if (!r && !in_windows_dirs(exe) && inherited_nt_profile()) { g_why = 6; st = 2; }
        else if (!r && newer_cpl(exe)) { lstrcpyA(g_conf, "WINXPSP3"); g_why = 7; st = 2; }
    }
    return st;
}

LONG kex_gate_decide(void)
{
    if (kex_gate_state == 0) InterlockedCompareExchange(&kex_gate_state, decide(), 0);
    return kex_gate_state;
}
BOOL kex_gate_modern(void) { return kex_gate_decide() == 2; }
int kex_gate_reason(void) { kex_gate_decide(); return g_why; }

void kex_full_init(void);                      /* kexnt.c: kexnt's own start-up, run once */

/* cdecl, from kexgate_slow: the address the call continues at */
/* build 124: functions whose kexnt version every program gets, Windows 9x programs included - only W functions
 * Windows 98 does not really have (KernelEx's addition answered differently from NT and broke programs):
 *   GetPrivateProfileStringW  default value as on NT (installer_ext.c) - NSIS 3 installers looped forever
 *   GetPrivateProfileIntW, WritePrivateProfileStringW  (build 126, uini_ext.c) UTF-16 INI files as on NT; every
 *                             other file goes to the previous implementation unchanged
 *   SHGetFolderPathA/W  (build 149, sysdll_ext.c) the x86 folders Windows 2000 added (CSIDL_PROGRAM_FILESX86,
 *                             _PROGRAM_FILES_COMMONX86, _SYSTEMX86), which Windows 98 refuses; for a Windows 9x program every
 *                             other folder goes to the previous implementation unchanged. Measured: Java 8's JDK setup asks
 *                             for CSIDL_PROGRAM_FILES_COMMONX86 from msiexec (a Windows 98 program) and rolled back (1603).
 */
static const char *const g_always[] = { "GetPrivateProfileStringW", "GetPrivateProfileIntW", "WritePrivateProfileStringW",
                                        "SHGetFolderPathW", "SHGetFolderPathA", NULL };
static BOOL always_kexnt(int i)
{
    int k;
    for (k = 0; g_always[k]; k++) if (!lstrcmpA(kexgate_tab[i].name, g_always[k])) return TRUE;
    return FALSE;
}

/* build 131: Windows 98 programs keep Windows 98's LoadLibrary, with one addition: a DLL loaded by its full path
 * that fails because a DLL it needs is missing (126 / 1157) is tried once more with its own folder searched first
 * (LOAD_WITH_ALTERED_SEARCH_PATH). Modern DLLs keep their own DLLs beside them and name them in a side-by-side
 * manifest, which Windows 98 cannot read: REGSVR32 registering K-Lite's LAV filters failed with exit code 3. */
typedef HMODULE (WINAPI *T_LLA)(LPCSTR); typedef HMODULE (WINAPI *T_LLW)(LPCWSTR);
typedef HMODULE (WINAPI *T_LLEA)(LPCSTR, HANDLE, DWORD); typedef HMODULE (WINAPI *T_LLEW)(LPCWSTR, HANDLE, DWORD);
static T_LLA p_lla; static T_LLW p_llw; static T_LLEA p_llea; static T_LLEW p_llew;
static BOOL has_dir_a(LPCSTR n) { for (; n && *n; n++) if (*n == '\\' || *n == '/' || *n == ':') return TRUE; return FALSE; }
static BOOL has_dir_w(LPCWSTR n) { for (; n && *n; n++) if (*n == L'\\' || *n == L'/' || *n == L':') return TRUE; return FALSE; }
static BOOL retry_err(void) { DWORD e = GetLastError(); return e == ERROR_DLL_NOT_FOUND || e == ERROR_MOD_NOT_FOUND; }
/* build 205: the thread that is loading a DLL for a module built for Windows NT 5+ (subsystem version 5.0 or later)
 * inside a Windows 98 program. Measured: Explorer loads Office 2010's Web Folders extension MSONSEXT.DLL (subsystem 5.1);
 * it loads UxTheme.DLL, ignores a failed load and jumps through its unfilled function table (Explorer: invalid page fault
 * at 0000:00000007). KernelEx's uxtheme.dll refuses a dynamic load in Windows 98 programs; it asks KexNtCallerLoad and
 * loads for such a caller. A Windows 98 module calling LoadLibrary is not affected. */
static volatile DWORD g_ntload_tid; static volatile LONG g_ntload_depth;
static BOOL caller_is_nt5(void *ret)
{
    MEMORY_BASIC_INFORMATION mb; BYTE *b; IMAGE_NT_HEADERS *nt;
    if (!ret || !VirtualQuery(ret, &mb, sizeof mb) || !mb.AllocationBase) return FALSE;
    b = (BYTE *)mb.AllocationBase;
    if (IsBadReadPtr(b, 0x40) || ((IMAGE_DOS_HEADER *)b)->e_magic != IMAGE_DOS_SIGNATURE) return FALSE;
    nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    if (IsBadReadPtr(nt, sizeof *nt) || nt->Signature != IMAGE_NT_SIGNATURE) return FALSE;
    return nt->OptionalHeader.MajorSubsystemVersion >= 5;
}
#define NTLOAD_BEGIN(ret) BOOL ntl = caller_is_nt5(ret); DWORD ntl_prev = 0; \
    if (ntl) { ntl_prev = g_ntload_tid; g_ntload_tid = GetCurrentThreadId(); InterlockedIncrement((LONG *)&g_ntload_depth); }
#define NTLOAD_END() if (ntl) { InterlockedDecrement((LONG *)&g_ntload_depth); g_ntload_tid = ntl_prev; }
BOOL KEXAPI kex_KexNtCallerLoad(void) { return g_ntload_depth > 0 && g_ntload_tid == GetCurrentThreadId(); }
/* A DLL built for Windows Vista or later with static TLS, about to be loaded into a Windows 98 program (Steam's overlay in a game for Windows 98:
 * page fault at its first thread-safe static). Windows 98 sets up static TLS only for the modules a program starts with; kexnt does it for later
 * ones (tls_ext.c kex_tls_foreign), but sleeps in such a program. It is woken for this DLL; the program's own calls still go to Windows 98
 * (probes/latetls.c). */
static void modern_tls_dll(LPCSTR n)
{
    static BOOL awake; char p[MAX_PATH], *fp; BYTE h[0x400]; DWORD got = 0, e = GetLastError(); HANDLE f; IMAGE_NT_HEADERS32 *nt; void kex_ent_ensure(void);
    if (awake || !n || !SearchPathA(NULL, n, ".dll", MAX_PATH, p, &fp)) { SetLastError(e); return; }
    f = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        if (ReadFile(f, h, sizeof(h), &got, NULL) && got == sizeof(h) && *(WORD *)h == IMAGE_DOS_SIGNATURE && *(DWORD *)(h + 0x3C) <= sizeof(h) - sizeof(*nt)) {
            nt = (IMAGE_NT_HEADERS32 *)(h + *(DWORD *)(h + 0x3C));
            if (nt->Signature == IMAGE_NT_SIGNATURE && nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC && nt->OptionalHeader.MajorOperatingSystemVersion >= 6 &&
                nt->OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_TLS && nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress) awake = TRUE;
        }
        CloseHandle(f);
    }
    if (awake) { kex_full_init(); kex_ent_ensure(); }
    SetLastError(e);
}
static void modern_tls_dll_w(LPCWSTR n) { char a[MAX_PATH]; if (n && WideCharToMultiByte(CP_ACP, 0, n, -1, a, MAX_PATH, NULL, NULL)) modern_tls_dll(a); }
static HMODULE WINAPI g9_LoadLibraryExA(LPCSTR n, HANDLE f, DWORD fl)
{
    HMODULE h; DWORD e; NTLOAD_BEGIN(__builtin_return_address(0))
    if (!(fl & 0x63)) modern_tls_dll(n);
    h = p_llea(n, f, fl);
    if (!h && has_dir_a(n) && !(fl & 0x0A) && retry_err()) { e = GetLastError(); if (!(h = p_llea(n, f, fl | 8))) SetLastError(e); }
    NTLOAD_END() return h;
}
static HMODULE WINAPI g9_LoadLibraryA(LPCSTR n)
{
    HMODULE h; DWORD e; NTLOAD_BEGIN(__builtin_return_address(0))
    modern_tls_dll(n);
    h = p_lla(n);
    if (!h && has_dir_a(n) && retry_err() && p_llea) { e = GetLastError(); if (!(h = p_llea(n, NULL, 8))) SetLastError(e); }
    NTLOAD_END() return h;
}
static HMODULE WINAPI g9_LoadLibraryExW(LPCWSTR n, HANDLE f, DWORD fl)
{
    HMODULE h; DWORD e; NTLOAD_BEGIN(__builtin_return_address(0))
    if (!(fl & 0x63)) modern_tls_dll_w(n);
    h = p_llew(n, f, fl);
    if (!h && has_dir_w(n) && !(fl & 0x0A) && retry_err()) { e = GetLastError(); if (!(h = p_llew(n, f, fl | 8))) SetLastError(e); }
    NTLOAD_END() return h;
}
static HMODULE WINAPI g9_LoadLibraryW(LPCWSTR n)
{
    HMODULE h; DWORD e; NTLOAD_BEGIN(__builtin_return_address(0))
    modern_tls_dll_w(n);
    h = p_llw(n);
    if (!h && has_dir_w(n) && retry_err() && p_llew) { e = GetLastError(); if (!(h = p_llew(n, NULL, 8))) SetLastError(e); }
    NTLOAD_END() return h;
}
static FARPROC loadlib_9x(const char *name, FARPROC prev)
{
    if (!prev || lstrcmpiA(name, "LoadLibraryA") && lstrcmpiA(name, "LoadLibraryW") && lstrcmpiA(name, "LoadLibraryExA") && lstrcmpiA(name, "LoadLibraryExW"))
        return prev;
    if (!p_llea) p_llea = (T_LLEA)(void *)kex_prev_impl("KERNEL32.DLL", "LoadLibraryExA");
    if (!p_llew) p_llew = (T_LLEW)(void *)kex_prev_impl("KERNEL32.DLL", "LoadLibraryExW");
    if (!lstrcmpiA(name, "LoadLibraryA")) { p_lla = (T_LLA)(void *)prev; return (FARPROC)g9_LoadLibraryA; }
    if (!lstrcmpiA(name, "LoadLibraryW")) { p_llw = (T_LLW)(void *)prev; return p_llew ? (FARPROC)g9_LoadLibraryW : prev; }
    if (!lstrcmpiA(name, "LoadLibraryExA")) { p_llea = (T_LLEA)(void *)prev; return (FARPROC)g9_LoadLibraryExA; }
    p_llew = (T_LLEW)(void *)prev; return (FARPROC)g9_LoadLibraryExW;
}

/* build 154: Windows 9x programs get the MSLU rule of kex_ntdll9x_gpa too (ntfacade_ext.c). In such a process the
 * gate sends GetProcAddress to KernelEx's own resolver, which applies the caller's API configuration - and every
 * configuration contains kexnt's NTDLL functions. Microsoft's Layer for Unicode asks GetProcAddress(ntdll,
 * "LdrUnloadDll") to decide whether it runs on NT; since build 152 published LdrUnloadDll (for XP's update.exe) the
 * answer was yes, MSLU passed its W calls to the "real" W functions, KernelEx sent those back into MSLU, and the
 * thread died in a stack fault. Measured 2026-12-06: Mypal's setup (a Windows 9x program), "SETUP caused a stack
 * fault in module UNICOWS.DLL" in unicows!wsprintfW calling USER32!wsprintfW; with build 151 it runs.
 * KernelEx's GetProcAddress picks the API configuration by its caller's return address, so the previous implementation
 * is entered by a jump with the caller's frame as it was (a C wrapper made kexnt the caller: no KernelEx functions). */
FARPROC WINAPI kex_ntdll9x_gpa(HMODULE h, LPCSTR name, void *ra);   /* ntfacade_ext.c */
void *kex_g9_gpa_prev;
extern char g9_GetProcAddress[] __asm__("_g9_GetProcAddress");
__asm__(".text\n"
        "_g9_GetProcAddress:\n"
        "    pushl (%esp)\n"                   /* return address */
        "    pushl 12(%esp)\n"                 /* name */
        "    pushl 12(%esp)\n"                 /* module */
        "    call _kex_ntdll9x_gpa@12\n"
        "    cmpl $-1, %eax\n"
        "    je 1f\n"
        "    ret $8\n"
        "1:  jmp *_kex_g9_gpa_prev\n");

/* Modern DLLs inside a Windows 98 program (Steam puts its overlay and steamclient.dll into every game). The gate decides for the program; for
 * these DLLs it decides by the caller: a call that returns into one of them gets kexnt's function, the program's own calls stay Windows 98's.
 * Without it steamclient.dll stopped in its start-up inside Plants vs. Zombies (no completion port: "m_hIOCP"). The list is kept by the DLL-entry
 * hook (veh_ext.c), which runs once modern_tls_dll() has woken kexnt; a program without such a DLL never gets past the first test. */
static struct { DWORD lo, hi; } g_mdll[64]; static volatile LONG g_mdll_n;
void kex_gate_dll(BYTE *base, const IMAGE_NT_HEADERS32 *nt, BOOL come)
{
    int i; DWORD lo = (DWORD)(ULONG_PTR)base;
    if (kex_gate_state != 1 || lo >= 0x80000000UL) return;
    if (come) {
        if (nt->OptionalHeader.MajorOperatingSystemVersion < 6) return;
        for (i = 0; i < 64; i++) if (!g_mdll[i].hi || g_mdll[i].lo == lo) { g_mdll[i].lo = lo; g_mdll[i].hi = lo + nt->OptionalHeader.SizeOfImage; if (i >= g_mdll_n) InterlockedExchange((LONG *)&g_mdll_n, i + 1); return; }
    } else for (i = 0; i < g_mdll_n; i++) if (g_mdll[i].hi && g_mdll[i].lo == lo) g_mdll[i].hi = 0;
}
static BOOL from_modern_dll(DWORD ret)
{
    int i;
    for (i = 0; i < g_mdll_n; i++) if (ret >= g_mdll[i].lo && ret < g_mdll[i].hi) return TRUE;
    return FALSE;
}
void *__cdecl kexgate_resolve(int i, DWORD ret)
{
    FARPROC p;
    if (i < 0 || i >= kexgate_count) return NULL;
    if (kex_gate_decide() == 2) return (void *)kexgate_tab[i].real;
    if (g_mdll_n && from_modern_dll(ret)) return (void *)kexgate_tab[i].real;
    if (g_prev && (p = g_prev[i]) != NULL) return (void *)p;
    if (always_kexnt(i)) { if (g_prev) g_prev[i] = (FARPROC)kexgate_tab[i].real; return (void *)kexgate_tab[i].real; }
    if (!g_prev) {
        FARPROC *t = (FARPROC *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(FARPROC) * (SIZE_T)kexgate_count);
        if (t && InterlockedCompareExchange((volatile LONG *)&g_prev, (LONG)(ULONG_PTR)t, 0) != 0) HeapFree(GetProcessHeap(), 0, t);
    }
    if (g_prev && (p = g_prev[i]) != NULL) return (void *)p;
    if (kexgate_tab[i].name[0] == '#') {   /* build 217: an ordinal that is another function on Windows 98 (WINSPOOL 201-204) */
        const char *d; WORD o = 0;
        for (d = kexgate_tab[i].name + 1; *d; d++) o = (WORD)(o * 10 + (*d - '0'));
        p = kex_sysproc(kexgate_tab[i].dll, (LPCSTR)(ULONG_PTR)o);
    } else
    /* KernelEx's Default mode names Windows 98's own function here ("=std"), not KernelEx's imitation; the setup took that line
     * out so that programs built for NT reach kexnt's, and a Windows 98 program must see no difference */
    if (!lstrcmpA(kexgate_tab[i].name, "CreateIoCompletionPort")) p = kex_sysproc(kexgate_tab[i].dll, kexgate_tab[i].name);
    else p = kex_prev_impl(kexgate_tab[i].dll, kexgate_tab[i].name);
    {   /* build 131: a "previous" implementation inside kexnt itself is kexnt too (regsvr32 registering K-Lite's
         * VSFilter: FlsAlloc ran with kexnt never started -> page fault on its uninitialised lock) */
        extern IMAGE_DOS_HEADER __ImageBase; BYTE *b = (BYTE *)&__ImageBase;
        DWORD sz = ((IMAGE_NT_HEADERS *)(b + __ImageBase.e_lfanew))->OptionalHeader.SizeOfImage;
        if (p && (BYTE *)p >= b && (BYTE *)p < b + sz) p = NULL;
    }
    if (!p) { kex_full_init(); p = (FARPROC)kexgate_tab[i].real; }   /* exists only in kexnt */
    else if (!lstrcmpiA(kexgate_tab[i].dll, "KERNEL32.DLL")) {
        if (!lstrcmpA(kexgate_tab[i].name, "GetProcAddress")) { kex_g9_gpa_prev = (void *)p; p = (FARPROC)(void *)g9_GetProcAddress; }   /* build 154 */
        else p = loadlib_9x(kexgate_tab[i].name, p);
    }
    if (g_prev) g_prev[i] = p;
    return (void *)p;
}

/* [esp] = gate index, [esp+4] = return address, arguments above: resolve, drop the index, jump with the
 * caller's stack untouched. EAX/ECX/EDX are free at a call boundary (stdcall and cdecl). */
/* build 90: EAX, ECX, EDX and the flags are kept too - a few MSVCRT helpers take arguments in registers
 * (__CxxFrameHandler3: EAX = function info), and a call can come before kexnt's DllMain decided the state. */
__asm__(".text\n"
        ".globl _kexgate_slow\n_kexgate_slow:\n"
        "  pushfl\n"
        "  pushl %eax\n  pushl %ecx\n  pushl %edx\n"
        "  pushl 20(%esp)\n"               /* the return address: who calls */
        "  pushl 20(%esp)\n"
        "  call _kexgate_resolve\n"
        "  addl $8, %esp\n"
        "  movl %eax, 16(%esp)\n"          /* the index slot now holds the target */
        "  popl %edx\n  popl %ecx\n  popl %eax\n"
        "  popfl\n"
        "  ret\n");                         /* jump to the target; the caller's return address is on top again */

/* for kextest: this process's gate state (1 Windows 9x program, 2 modern) and why */
VOID KEXAPI kex_KexGateInfo(PDWORD state, PDWORD why)
{
    LONG s = kex_gate_decide();
    if (state) *state = (DWORD)s;
    if (why) *why = (DWORD)g_why;
}

/* build 189: the name of the NT profile (KernelEx configuration) that made this process modern - its own rule or the
 * one it inherited - or "" (no such rule: an NT-built EXE, a .NET program, ...). kexver.c answers the version calls of
 * an MSI custom action (WIN98VER rule *\MSI*.TMP) in a modern process with this profile (Office 2007's ProcessBranding). */
VOID KEXAPI kex_KexGateProfile(LPSTR buf, DWORD cb)
{
    kex_gate_decide();
    if (buf && cb) lstrcpynA(buf, g_conf, (int)cb);
}

/* build 132: what Windows XP's loader does for an EXE with a CLR header before it starts the process: it calls
 * mscoree!_CorValidateImage(&ImageBase, FileName) (and starts the program at _CorExeMain). Windows 98's loader knows
 * nothing about it. Measured: .NET programs hosted through ICLRRuntimeHost run (probe clrhost.c), but an EXE started
 * directly stopped in the runtime's start-up with COR_E_BADIMAGEFORMAT (0x8007000B). kexnt's process attach runs
 * where XP's loader makes the call - after the EXE's imports (mscoree.dll) are loaded, before its entry point. */
void kex_clr_validate(void)
{
    typedef HRESULT (WINAPI *T_CVI)(PVOID *, LPCWSTR);
    void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
    HMODULE m = GetModuleHandleA("MSCOREE.DLL"); T_CVI f; PVOID base = GetModuleHandleA(NULL); WCHAR path[MAX_PATH]; char a[MAX_PATH]; HRESULT hr;
    if (!m || !(f = (T_CVI)GetProcAddress(m, "_CorValidateImage"))) { kex_crashnote("CLR: _CorValidateImage not found (mscoree loaded, -, -, -)", (DWORD)(ULONG_PTR)m, 0, 0, 0); return; }
    if (!GetModuleFileNameA(NULL, a, MAX_PATH) || !MultiByteToWideChar(CP_ACP, 0, a, -1, path, MAX_PATH)) return;
    {   /* Measured (MIN.EXE, the loaded image compared with its file): besides the bound IAT entry, Windows 98's loader
         * writes into the import descriptor itself - TimeDateStamp 0 -> 4AF3AF84 and ForwarderChain 0 -> 79000000
         * (mscoree's base) - marking it bound. NT's loader leaves descriptors as they are in the file, and the runtime's
         * IL-only image check (_CorValidateImage, and again at start-up) rejects such a descriptor: STATUS_INVALID_IMAGE_
         * FORMAT / COR_E_BADIMAGEFORMAT. Both fields are put back to the file's values. */
        HANDLE h = CreateFileA(a, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        BYTE *img = (BYTE *)base; IMAGE_NT_HEADERS32 *nt = (IMAGE_NT_HEADERS32 *)(img + ((IMAGE_DOS_HEADER *)img)->e_lfanew);
        DWORD irva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress, fixed = 0;
        if (h != INVALID_HANDLE_VALUE && irva) {
            IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt); int i; DWORD foff = 0;
            for (i = 0; i < nt->FileHeader.NumberOfSections; i++)
                if (irva >= sec[i].VirtualAddress && irva < sec[i].VirtualAddress + sec[i].SizeOfRawData) foff = irva - sec[i].VirtualAddress + sec[i].PointerToRawData;
            if (foff) {
                IMAGE_IMPORT_DESCRIPTOR fd[16], *md = (IMAGE_IMPORT_DESCRIPTOR *)(img + irva); DWORD got = 0, old;
                SetFilePointer(h, foff, NULL, FILE_BEGIN); ReadFile(h, fd, sizeof(fd), &got, NULL);
                for (i = 0; i < 16 && (DWORD)(i + 1) * sizeof(fd[0]) <= got && fd[i].Name; i++)
                    if (md[i].Name == fd[i].Name && (md[i].TimeDateStamp != fd[i].TimeDateStamp || md[i].ForwarderChain != fd[i].ForwarderChain) &&
                        VirtualProtect(&md[i], sizeof(md[i]), PAGE_READWRITE, &old)) {
                        md[i].TimeDateStamp = fd[i].TimeDateStamp; md[i].ForwarderChain = fd[i].ForwarderChain; fixed++;
                        VirtualProtect(&md[i], sizeof(md[i]), old, &old);
                    }
            }
        }
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        if (fixed) kex_crashnote("CLR: import descriptors put back as in the file (Windows 98 had marked them bound) (count, -, -, -)", fixed, 0, 0, 0);
    }
    hr = f(&base, path);
    kex_crashnote("CLR: _CorValidateImage called as Windows XP's loader does (result, image base after, -, -)", (DWORD)hr, (DWORD)(ULONG_PTR)base, 0, 0);
}
