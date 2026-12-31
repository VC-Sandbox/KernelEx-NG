/*
 * cdrule.h - KernelEx tab settings for a program on a CD belong to that CD, not to the drive letter.
 *
 * KernelEx keeps its settings by full path (AppSettings\Configs and \Flags) and KERNELEX.DLL reads them itself when a
 * program starts, by path only. A mode chosen for E:\SETUP.EXE of one disc was so applied to the setup.exe of every later
 * disc in that drive (VMware Tools' setup was told it runs on Windows XP SP3 and refused, 2026-12-31). KERNELEX.DLL stays as it
 * is: the setting is remembered with the disc it was made for in HKLM\Software\KernelEx\KexNG\Discs, value name
 * "<path>|<volume serial>|<label>" = "<flags hex> <configuration>", and KernelEx's own rule for the path exists only while that
 * disc is in the drive. The KernelEx tab (sheet.cpp) and KEXDISC.EXE (kexdisc.c) both call cdr_sync, which does that, through
 * KernelEx's own functions, so it holds for the next program start at once.
 *  - CD-ROM drives only, by exact path; everything else is not looked at.
 *  - A rule stays while a program with that path runs (a setup that asks for disc 2: its child processes look it up).
 *  - "<path>|old" = a setting from before this existed, its disc unknown: kept, not applied (kexsetup.c disc_rules).
 * Plain C, KERNEL32/ADVAPI32/USER32 only; included by sheet.cpp and kexdisc.c.
 */
#ifndef CDRULE_H
#define CDRULE_H
#include <windows.h>
#include <tlhelp32.h>
#define CDR_KEY   "Software\\KernelEx\\KexNG\\Discs"
#define CDR_CONFS "Software\\KernelEx\\AppSettings\\Configs"
#define CDR_FLAGS "Software\\KernelEx\\AppSettings\\Flags"
#define CDR_RUN   "Software\\Microsoft\\Windows\\CurrentVersion\\RunServices"
#define CDR_RUNV  "KexNGDisc"
#define CDR_EVENT "KexNG_DiscLook"
#define CDR_MAX   200                     /* rules looked at */
#define CDR_NAME  256                     /* longest registry value name on Windows 98: 255 */
typedef void (*cdr_set_t)(const char *, const char *, DWORD);
typedef void (*cdr_reset_t)(const char *);

static BOOL cdr_is_cd(const char *p)
{
    char r[4];
    if (!p || !p[0] || p[1] != ':' || p[2] != '\\') return FALSE;
    r[0] = p[0]; r[1] = ':'; r[2] = '\\'; r[3] = 0;
    return GetDriveTypeA(r) == DRIVE_CDROM;                  /* does not touch the disc */
}
/* "<serial>|<label>" of the disc in the drive; FALSE: none (and no "insert a disk" box) */
static BOOL cdr_disc(char drive, char *id)
{
    char r[4], l[64]; DWORD sn = 0; BOOL ok; UINT em;
    r[0] = drive; r[1] = ':'; r[2] = '\\'; r[3] = 0; l[0] = 0;
    em = SetErrorMode(SEM_FAILCRITICALERRORS); SetErrorMode(em | SEM_FAILCRITICALERRORS);
    ok = GetVolumeInformationA(r, l, sizeof(l), &sn, NULL, NULL, NULL, 0);
    SetErrorMode(em);
    if (!ok) return FALSE;
    l[32] = 0; CharUpperA(l); wsprintfA(id, "%08lX|%s", sn, l);
    return TRUE;
}
/* KernelEx's own rule for exactly this path, from the registry (kexGetModuleSettings would also give a wildcard rule) */
static BOOL cdr_exact(const char *path, char *conf, DWORD *flags)
{
    HKEY k; DWORD t, n; BOOL any = FALSE;
    conf[0] = 0; *flags = 0;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, CDR_CONFS, 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
        n = 63; if (RegQueryValueExA(k, path, NULL, &t, (BYTE *)conf, &n) == ERROR_SUCCESS && t == REG_SZ) { conf[n < 63 ? n : 63] = 0; any = TRUE; } else conf[0] = 0;
        RegCloseKey(k);
    }
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, CDR_FLAGS, 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
        n = sizeof(DWORD); if (RegQueryValueExA(k, path, NULL, &t, (BYTE *)flags, &n) == ERROR_SUCCESS && t == REG_DWORD) any = TRUE; else *flags = 0;
        RegCloseKey(k);
    }
    return any;
}
static BOOL cdr_running(const char *path)
{
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); PROCESSENTRY32 e; BOOL r = FALSE;
    if (s == INVALID_HANDLE_VALUE) return FALSE;
    e.dwSize = sizeof(e);
    if (Process32First(s, &e)) do r = !lstrcmpiA(e.szExeFile, path); while (!r && Process32Next(s, &e));
    CloseHandle(s);
    return r;
}
static HANDLE cdr_lock(void)
{
    HANDLE m = CreateMutexA(NULL, FALSE, "KexNG_DiscRules");
    if (m) WaitForSingleObject(m, 5000);
    return m;
}
static void cdr_unlock(HANDLE m) { if (m) { ReleaseMutex(m); CloseHandle(m); } }
static DWORD cdr_hex(const char **p)
{
    DWORD v = 0; const char *s = *p;
    for (;; s++) { char c = *s; if (c >= '0' && c <= '9') v = v * 16 + c - '0'; else if (c >= 'A' && c <= 'F') v = v * 16 + c - 'A' + 10; else if (c >= 'a' && c <= 'f') v = v * 16 + c - 'a' + 10; else break; }
    if (*s == ' ') s++;
    *p = s; return v;
}

typedef struct { char name[CDR_NAME], val[80]; char *disc; BOOL done; } cdr_ent;   /* name = path, 0, disc */
typedef struct { DWORD total, active, held; } cdr_state;    /* remembered settings; now switched on; to be switched off when their program ends */

/* make KernelEx's rules match the discs in the drives now */
static void cdr_sync(cdr_set_t set, cdr_reset_t reset, cdr_state *st)
{
    HANDLE m = cdr_lock(), heap = GetProcessHeap(); HKEY k; cdr_ent *e; DWORD n = 0, i, j; char id[26][48]; BYTE have[26];
    st->total = st->active = st->held = 0;
    e = (cdr_ent *)HeapAlloc(heap, HEAP_ZERO_MEMORY, CDR_MAX * sizeof(cdr_ent));
    for (i = 0; i < 26; i++) have[i] = 2;                    /* not looked yet: at most one look per drive */
    if (e && RegOpenKeyExA(HKEY_LOCAL_MACHINE, CDR_KEY, 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
        for (i = 0; n < CDR_MAX; i++) {
            DWORD nl = CDR_NAME, vl = sizeof(e[n].val) - 1, t; LONG r = RegEnumValueA(k, i, e[n].name, &nl, NULL, &t, (BYTE *)e[n].val, &vl); char *p;
            if (r == ERROR_NO_MORE_ITEMS || (r != ERROR_SUCCESS && r != ERROR_MORE_DATA)) break;
            if (r != ERROR_SUCCESS || t != REG_SZ) continue;
            e[n].val[vl] = 0;
            for (p = e[n].name; *p && *p != '|'; p++) ;
            if (*p != '|' || !cdr_is_cd(e[n].name)) continue;
            *p = 0; e[n].disc = p + 1;
            if (!lstrcmpA(e[n].disc, "old")) continue;
            n++;
        }
        RegCloseKey(k);
    }
    st->total = n;
    for (i = 0; i < n; i++) {                                /* each path once: which of its settings is the one for the disc in the drive */
        cdr_ent *want = NULL; char conf[64]; DWORD fl; BOOL on; int d = (e[i].name[0] & 0xDF) - 'A';
        if (e[i].done || d < 0 || d > 25) continue;
        if (have[d] == 2) have[d] = (BYTE)cdr_disc(e[i].name[0], id[d]);
        for (j = i; j < n; j++) if (!lstrcmpiA(e[j].name, e[i].name)) { e[j].done = TRUE; if (have[d] && !lstrcmpA(e[j].disc, id[d])) want = &e[j]; }
        on = cdr_exact(e[i].name, conf, &fl);
        if (want) {
            const char *c = want->val; DWORD wf = cdr_hex(&c);
            /* a configuration that core.ini does not have (any more): KernelEx writes only the flags - once, not at every look */
            if (!(on && !conf[0] && c[0] && (fl & 0x7F) == (wf & 0x7F)) &&
                (!on || lstrcmpA(conf, c) || (fl & 0x7F) != (wf & 0x7F))) set(e[i].name, c, wf & 0x7F);
            st->active++;
        } else if (on) {
            if (cdr_running(e[i].name)) st->held++; else reset(e[i].name);
        }
    }
    if (e) HeapFree(heap, 0, e);
    cdr_unlock(m);
}

/* the tab: remember (val) or forget (val NULL) the setting of this path for the disc in the drive. FALSE: not possible, nothing done */
static BOOL cdr_remember(const char *path, const char *conf, DWORD flags)
{
    char nm[MAX_PATH + 64], id[48], v[80]; HKEY k; HANDLE m; BOOL ok = FALSE;
    if (!cdr_is_cd(path) || !cdr_disc(path[0], id) || lstrlenA(path) + 1 + lstrlenA(id) >= CDR_NAME) return FALSE;
    lstrcpyA(nm, path); CharUpperA(nm); lstrcatA(nm, "|"); lstrcatA(nm, id);
    m = cdr_lock();
    if (RegCreateKeyA(HKEY_LOCAL_MACHINE, CDR_KEY, &k) == ERROR_SUCCESS) {
        if (conf) { wsprintfA(v, "%02lX %.60s", flags & 0x7F, conf); ok = RegSetValueExA(k, nm, 0, REG_SZ, (const BYTE *)v, lstrlenA(v) + 1) == ERROR_SUCCESS; }
        else { RegDeleteValueA(k, nm); ok = TRUE; }
        RegCloseKey(k);
    }
    cdr_unlock(m);
    return ok;
}
/* start KEXDISC.EXE now and at every Windows start (it ends, and takes the start-up entry out, when no setting is left), or have it look again */
static void cdr_helper(void)
{
    HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, CDR_EVENT); HKEY k; char p[MAX_PATH + 16]; DWORD t, n = MAX_PATH;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx", 0, KEY_QUERY_VALUE, &k) != ERROR_SUCCESS) { if (ev) CloseHandle(ev); return; }
    if (RegQueryValueExA(k, "InstallDir", NULL, &t, (BYTE *)p, &n) != ERROR_SUCCESS || t != REG_SZ) p[0] = 0;
    RegCloseKey(k);
    if (p[0]) {
        lstrcatA(p, "\\KEXDISC.EXE");
        if (GetFileAttributesA(p) != 0xFFFFFFFF) {
            if (RegCreateKeyA(HKEY_LOCAL_MACHINE, CDR_RUN, &k) == ERROR_SUCCESS) { RegSetValueExA(k, CDR_RUNV, 0, REG_SZ, (const BYTE *)p, lstrlenA(p) + 1); RegCloseKey(k); }
            if (!ev) WinExec(p, SW_HIDE);
        }
    }
    if (ev) { SetEvent(ev); CloseHandle(ev); }
}
#endif
