/*
 * svc_ext.c - an NT service database on Windows 98, records only (build 149).
 *
 * Windows 98 has no service manager: KernelEx's OpenSCManager hands out a placeholder (0xCAFE) and CreateService was
 * Windows 98's stub (ERROR_CALL_NOT_IMPLEMENTED). Installers that register a service then stop. Measured: Java 7's JRE
 * setup runs "jqs.exe -register" (Java Quick Starter, deploy.dll registerJQS), which said "Unable to install JQS
 * service" -> RegisterDeployEx FALSE -> the JRE install rolled back.
 *
 * Here kexnt keeps the service records an NT service manager keeps, under
 *     HKLM\Software\KernelEx\KexNG\Services\<name>
 *         DisplayName, ImagePath, Group, ObjectName, Description (strings), Type, Start, ErrorControl (DWORD),
 *         DependOnService (the double-NUL list, binary)
 * - NOT under System\CurrentControlSet\Services, where Windows 98 keeps its own VxD and driver entries.
 * CreateService / OpenService / DeleteService / ChangeServiceConfig(2) / QueryServiceConfig(2) / GetServiceKeyName /
 * GetServiceDisplayName / EnumServicesStatus / CloseServiceHandle work on them as on NT. A recorded service never runs
 * in this mode: StartService is accepted and the service reports SERVICE_STOPPED with exit code 0 (as one that started
 * and stopped at once); installers that start what they installed carry on. Running services (a later, optional mode)
 * will use the same records.
 * MSIServer stays the special case of stubfix_ext.c (Windows Installer, started on demand).
 */
#include "kexnt_common.h"

#define SVC_ROOT "Software\\KernelEx\\KexNG\\Services"
#define SVC_MAGIC 0x4356534BUL                         /* "KSVC" */
typedef struct { DWORD magic; char name[256]; } KSVC;

static void w2a(LPCWSTR w, char *a, int n) { if (!w) { a[0] = 0; return; } if (!WideCharToMultiByte(CP_ACP, 0, w, -1, a, n, NULL, NULL)) a[0] = 0; a[n - 1] = 0; }
static int a2w(const char *a, WCHAR *w, int n) { int r = MultiByteToWideChar(CP_ACP, 0, a, -1, w, n); if (!r && n) w[0] = 0; return r; }

const char *kex_svc_name(ULONG_PTR h);
int kex_svc_is(ULONG_PTR h) { return h && h != 0xCAFE && !IsBadReadPtr((void *)h, sizeof(KSVC)) && ((KSVC *)h)->magic == SVC_MAGIC; }

const char *kex_svc_name(ULONG_PTR h) { return kex_svc_is(h) ? ((KSVC *)h)->name : NULL; }
static HKEY svc_key(const char *name, BOOL create)
{
    HKEY k = NULL; char path[300];
    {   const char *q;                                  /* kexnt has no strchr (KERNEL32/ADVAPI32 imports only) */
        if (!name || !name[0] || lstrlenA(name) > 255) return NULL;
        for (q = name; *q; q++) if (*q == '\\' || *q == '/') return NULL;
    }
    lstrcpyA(path, SVC_ROOT "\\"); lstrcatA(path, name);
    if (create) { if (RegCreateKeyA(HKEY_LOCAL_MACHINE, path, &k) != ERROR_SUCCESS) return NULL; return k; }
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, path, 0, KEY_ALL_ACCESS, &k) == ERROR_SUCCESS) return k;
    return NULL;
}
static ULONG_PTR new_handle(const char *name)
{
    KSVC *s = (KSVC *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(KSVC));
    if (!s) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    s->magic = SVC_MAGIC; lstrcpynA(s->name, name, sizeof(s->name));
    return (ULONG_PTR)s;
}
static void put_s(HKEY k, const char *v, const char *s) { if (s) RegSetValueExA(k, v, 0, REG_SZ, (const BYTE *)s, lstrlenA(s) + 1); }
static void put_d(HKEY k, const char *v, DWORD d) { RegSetValueExA(k, v, 0, REG_DWORD, (const BYTE *)&d, 4); }
static DWORD get_d(HKEY k, const char *v, DWORD def) { DWORD d = def, t, n = 4; if (RegQueryValueExA(k, v, NULL, &t, (BYTE *)&d, &n) != ERROR_SUCCESS || n != 4) d = def; return d; }
static void get_s(HKEY k, const char *v, char *out, DWORD cb) { DWORD t, n = cb; out[0] = 0; if (RegQueryValueExA(k, v, NULL, &t, (BYTE *)out, &n) != ERROR_SUCCESS) out[0] = 0; out[cb - 1] = 0; }
/* dependencies: a double-NUL list; stored as ANSI binary */
static void put_deps_a(HKEY k, const char *d)
{
    const char *p = d; if (!d) return;
    while (*p) p += lstrlenA(p) + 1;
    RegSetValueExA(k, "DependOnService", 0, REG_BINARY, (const BYTE *)d, (DWORD)(p - d) + 1);
}
static void put_deps_w(HKEY k, LPCWSTR d)
{
    char buf[1024]; int o = 0; LPCWSTR p = d; if (!d) return;
    while (*p && o < (int)sizeof(buf) - 260) { w2a(p, buf + o, 260); o += lstrlenA(buf + o) + 1; p += lstrlenW(p) + 1; }
    buf[o] = 0; RegSetValueExA(k, "DependOnService", 0, REG_BINARY, (const BYTE *)buf, (DWORD)o + 1);
}

/* ---------------------------------------------------------------- create / open / delete */
static ULONG_PTR create_a(const char *name, const char *disp, DWORD type, DWORD start, DWORD err, const char *path,
                          const char *grp, DWORD *tag, const char *user)
{
    HKEY k = NULL;
    if (!name || !name[0] || !path || !path[0]) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    if (!lstrcmpiA(name, "MSIServer") || (k = svc_key(name, FALSE)) != NULL) {
        if (k) RegCloseKey(k);
        SetLastError(1073 /* ERROR_SERVICE_EXISTS */); return 0;
    }
    if (!(k = svc_key(name, TRUE))) { SetLastError(ERROR_INVALID_NAME); return 0; }
    put_s(k, "DisplayName", disp && disp[0] ? disp : name); put_s(k, "ImagePath", path); put_s(k, "Group", grp ? grp : "");
    put_s(k, "ObjectName", user && user[0] ? user : "LocalSystem");
    put_d(k, "Type", type); put_d(k, "Start", start); put_d(k, "ErrorControl", err);
    RegCloseKey(k);
    if (tag) *tag = 0;
    {   void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d); static LONG n;
        if (InterlockedIncrement(&n) <= 10) { void kex_crashlog_text(const char *s); char t[400];
            lstrcpyA(t, "--- NT service recorded (Windows 98 runs none): "); lstrcatA(t, name); lstrcatA(t, " = "); lstrcpynA(t + lstrlenA(t), path, 300);
            kex_crashlog_text(t); } }
    return new_handle(name);
}
ULONG_PTR KEXAPI kex_CreateServiceA(ULONG_PTR scm, LPCSTR name, LPCSTR disp, DWORD access, DWORD type, DWORD start, DWORD err,
                                    LPCSTR path, LPCSTR grp, DWORD *tag, LPCSTR deps, LPCSTR user, LPCSTR pwd)
{
    ULONG_PTR h = create_a(name, disp, type, start, err, path, grp, tag, user);
    (void)scm; (void)access; (void)pwd;
    if (h && deps) { HKEY k = svc_key(name, FALSE); if (k) { put_deps_a(k, deps); RegCloseKey(k); } }
    return h;
}
ULONG_PTR KEXAPI kex_CreateServiceW(ULONG_PTR scm, LPCWSTR name, LPCWSTR disp, DWORD access, DWORD type, DWORD start, DWORD err,
                                    LPCWSTR path, LPCWSTR grp, DWORD *tag, LPCWSTR deps, LPCWSTR user, LPCWSTR pwd)
{
    char n[256], d[256], p[1024], g[256], u[256]; ULONG_PTR h;
    (void)scm; (void)access; (void)pwd;
    w2a(name, n, sizeof n); w2a(disp, d, sizeof d); w2a(path, p, sizeof p); w2a(grp, g, sizeof g); w2a(user, u, sizeof u);
    h = create_a(name ? n : NULL, d, type, start, err, path ? p : NULL, g, tag, u);
    if (h && deps) { HKEY k = svc_key(n, FALSE); if (k) { put_deps_w(k, deps); RegCloseKey(k); } }
    return h;
}
/* stubfix_ext.c OpenService: a recorded service, or 0 + ERROR_SERVICE_DOES_NOT_EXIST */
ULONG_PTR kex_svc_open_a(LPCSTR name)
{
    HKEY k = name ? svc_key(name, FALSE) : NULL;
    if (!k) { SetLastError(1060 /* ERROR_SERVICE_DOES_NOT_EXIST */); return 0; }
    RegCloseKey(k);
    {   char real[256]; DWORD i = 0, n; HKEY r;   /* the stored spelling of the name */
        lstrcpynA(real, name, sizeof real);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, SVC_ROOT, 0, KEY_READ, &r) == ERROR_SUCCESS) {
            for (;; i++) { char nm[256]; n = sizeof nm; if (RegEnumKeyExA(r, i, nm, &n, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
                           if (!lstrcmpiA(nm, name)) { lstrcpyA(real, nm); break; } }
            RegCloseKey(r);
        }
        return new_handle(real);
    }
}
ULONG_PTR kex_svc_open_w(LPCWSTR name) { char n[256]; if (!name) { SetLastError(ERROR_INVALID_PARAMETER); return 0; } w2a(name, n, sizeof n); return kex_svc_open_a(n); }
BOOL KEXAPI kex_DeleteService(ULONG_PTR h)
{
    HKEY r; LONG e;
    if (!kex_svc_is(h)) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, SVC_ROOT, 0, KEY_ALL_ACCESS, &r) != ERROR_SUCCESS) { SetLastError(1072 /* ERROR_SERVICE_MARKED_FOR_DELETE */); return FALSE; }
    e = RegDeleteKeyA(r, ((KSVC *)h)->name); RegCloseKey(r);
    if (e != ERROR_SUCCESS) { SetLastError(1072); return FALSE; }
    return TRUE;
}
BOOL kex_svc_close(ULONG_PTR h)
{
    if (!kex_svc_is(h)) return FALSE;
    ((KSVC *)h)->magic = 0; HeapFree(GetProcessHeap(), 0, (void *)h);
    return TRUE;
}

/* ---------------------------------------------------------------- status: recorded, never running */
static DWORD svc_type(ULONG_PTR h) { HKEY k = svc_key(((KSVC *)h)->name, FALSE); DWORD t = 0x10; if (k) { t = get_d(k, "Type", 0x10); RegCloseKey(k); } return t; }
BOOL kex_svc_status(ULONG_PTR h, DWORD *st)        /* SERVICE_STATUS (7 DWORDs) */
{
    BOOL kex_svc_run_status(const char *name, DWORD *st);
    if (!kex_svc_is(h)) return FALSE;
    memset(st, 0, 28); st[0] = svc_type(h); st[1] = 1 /* SERVICE_STOPPED */;   /* exit code 0: started and stopped */
    kex_svc_run_status(((KSVC *)h)->name, st);       /* build 206: started for COM (svcrun_ext.c) and still running */
    return TRUE;
}
/* StartService on a recorded service: accepted. Installers start the service they have just installed and fail when
 * that fails (Java's deploy.dll registerJQS: StartServiceW("JavaQuickStarterService") -> the JRE setup rolled back
 * with ERROR_SERVICE_DISABLED). In records-only mode the service is reported as having started and stopped at once
 * (SERVICE_STOPPED, exit code 0); nothing runs. Returns 1 = handled and accepted, 0 = not a recorded service. */
BOOL kex_svc_start(ULONG_PTR h)
{
    if (!kex_svc_is(h)) return FALSE;
    {   void kex_crashlog_text(const char *s); static LONG n; char t[320];
        if (InterlockedIncrement(&n) <= 10) {
            lstrcpyA(t, "--- StartService of a recorded NT service accepted, not run (records-only mode): ");
            lstrcatA(t, ((KSVC *)h)->name); kex_crashlog_text(t);
        }
    }
    SetLastError(0);
    return TRUE;
}

/* ---------------------------------------------------------------- configuration */
/* QUERY_SERVICE_CONFIG{A,W}: type, start, error, binary path, group, tag, dependencies, start name, display name */
BOOL kex_svc_query_config(ULONG_PTR h, BYTE *buf, DWORD cb, DWORD *need, BOOL wide)
{
    HKEY k; char path[1024], grp[256], user[256], disp[256], deps[1024]; DWORD t, nd = sizeof deps, n, cs = wide ? 2 : 1, *c = (DWORD *)buf;
    int lp, lg, lu, ld, ldep; BYTE *p;
    if (!kex_svc_is(h)) return FALSE;
    if (!(k = svc_key(((KSVC *)h)->name, FALSE))) { SetLastError(1072); return TRUE; }
    get_s(k, "ImagePath", path, sizeof path); get_s(k, "Group", grp, sizeof grp); get_s(k, "ObjectName", user, sizeof user);
    get_s(k, "DisplayName", disp, sizeof disp);
    if (RegQueryValueExA(k, "DependOnService", NULL, &t, (BYTE *)deps, &nd) != ERROR_SUCCESS || nd < 2) { deps[0] = deps[1] = 0; nd = 2; }
    deps[sizeof deps - 1] = deps[sizeof deps - 2] = 0;
    lp = lstrlenA(path) + 1; lg = lstrlenA(grp) + 1; lu = lstrlenA(user) + 1; ld = lstrlenA(disp) + 1; ldep = (int)nd;
    n = 36 + (DWORD)(lp + lg + lu + ld + ldep) * cs;
    if (need) *need = n;
    if (!buf || cb < n) { RegCloseKey(k); SetLastError(ERROR_INSUFFICIENT_BUFFER); return TRUE; }
    c[0] = get_d(k, "Type", 0x10); c[1] = get_d(k, "Start", 3); c[2] = get_d(k, "ErrorControl", 1); c[5] = 0;
    RegCloseKey(k);
    p = buf + 36;
#define PUTS(idx, s, len) do { c[idx] = (DWORD)(ULONG_PTR)p; if (wide) a2w(s, (WCHAR *)p, len); else memcpy(p, s, len); p += (len) * cs; } while (0)
    PUTS(3, path, lp); PUTS(4, grp, lg);
    c[6] = (DWORD)(ULONG_PTR)p;
    if (wide) { const char *q = deps; WCHAR *w = (WCHAR *)p; while (*q) { int l = lstrlenA(q) + 1; a2w(q, w, l); w += l; q += l; } *w = 0; }
    else memcpy(p, deps, ldep);
    p += ldep * cs;
    PUTS(7, user, lu); PUTS(8, disp, ld);
#undef PUTS
    SetLastError(0);
    return TRUE;
}
BOOL kex_svc_change_config(ULONG_PTR h, DWORD type, DWORD start, DWORD err, const char *path, const char *grp, const char *user, const char *disp)
{
    HKEY k;
    if (!kex_svc_is(h)) return FALSE;
    if (!(k = svc_key(((KSVC *)h)->name, FALSE))) { SetLastError(1072); return TRUE; }
    if (type != 0xFFFFFFFF) put_d(k, "Type", type);
    if (start != 0xFFFFFFFF) put_d(k, "Start", start);
    if (err != 0xFFFFFFFF) put_d(k, "ErrorControl", err);
    put_s(k, "ImagePath", path); put_s(k, "Group", grp); put_s(k, "ObjectName", user); put_s(k, "DisplayName", disp);
    RegCloseKey(k);
    SetLastError(0);
    return TRUE;
}
BOOL KEXAPI kex_ChangeServiceConfigA(ULONG_PTR h, DWORD type, DWORD start, DWORD err, LPCSTR path, LPCSTR grp, DWORD *tag,
                                     LPCSTR deps, LPCSTR user, LPCSTR pwd, LPCSTR disp)
{
    (void)pwd;
    if (h == 0xCAFF /* MSIServer */) return TRUE;
    if (!kex_svc_is(h)) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    kex_svc_change_config(h, type, start, err, path, grp, user, disp);
    if (deps) { HKEY k = svc_key(((KSVC *)h)->name, FALSE); if (k) { put_deps_a(k, deps); RegCloseKey(k); } }
    if (tag) *tag = 0;
    return GetLastError() == 0;
}
BOOL kex_svc_change_config_w(ULONG_PTR h, DWORD type, DWORD start, DWORD err, LPCWSTR path, LPCWSTR grp, DWORD *tag,
                             LPCWSTR deps, LPCWSTR user, LPCWSTR disp)
{
    char p[1024], g[256], u[256], d[256];
    if (!kex_svc_is(h)) return FALSE;
    w2a(path, p, sizeof p); w2a(grp, g, sizeof g); w2a(user, u, sizeof u); w2a(disp, d, sizeof d);
    kex_svc_change_config(h, type, start, err, path ? p : NULL, grp ? g : NULL, user ? u : NULL, disp ? d : NULL);
    if (deps) { HKEY k = svc_key(((KSVC *)h)->name, FALSE); if (k) { put_deps_w(k, deps); RegCloseKey(k); } }
    if (tag) *tag = 0;
    return TRUE;
}
/* ChangeServiceConfig2 / QueryServiceConfig2: SERVICE_CONFIG_DESCRIPTION (1) is kept; other levels (failure actions,
 * delayed auto-start, ...) are accepted and read back as their empty structure */
BOOL kex_svc_change_config2(ULONG_PTR h, DWORD level, LPVOID info, BOOL wide)
{
    if (!kex_svc_is(h)) return FALSE;
    if (level == 1 && info) {
        HKEY k = svc_key(((KSVC *)h)->name, FALSE); char d[1024];
        if (k) {
            void *s = *(void **)info;
            if (wide) w2a((LPCWSTR)s, d, sizeof d); else lstrcpynA(d, s ? (const char *)s : "", sizeof d);
            if (s) put_s(k, "Description", d);
            RegCloseKey(k);
        }
    }
    SetLastError(0);
    return TRUE;
}
BOOL kex_svc_query_config2(ULONG_PTR h, DWORD level, BYTE *buf, DWORD cb, DWORD *need, BOOL wide)
{
    DWORD n;
    if (!kex_svc_is(h)) return FALSE;
    if (level == 1) {
        char d[1024] = ""; HKEY k = svc_key(((KSVC *)h)->name, FALSE); int l;
        if (k) { get_s(k, "Description", d, sizeof d); RegCloseKey(k); }
        l = lstrlenA(d) + 1; n = 4 + (DWORD)l * (wide ? 2 : 1);
        if (need) *need = n;
        if (!buf || cb < n) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return TRUE; }
        *(void **)buf = buf + 4;
        if (wide) a2w(d, (WCHAR *)(buf + 4), l); else memcpy(buf + 4, d, l);
        SetLastError(0); return TRUE;
    }
    n = level == 2 ? 20 : level == 3 || level == 4 || level == 7 ? 4 : 0;   /* failure actions, delayed auto-start, ... */
    if (!n) { SetLastError(ERROR_INVALID_LEVEL); return TRUE; }
    if (need) *need = n;
    if (!buf || cb < n) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return TRUE; }
    memset(buf, 0, n); SetLastError(0); return TRUE;
}
BOOL KEXAPI kex_QueryServiceConfigA(ULONG_PTR h, BYTE *buf, DWORD cb, DWORD *need)
{
    if (!kex_svc_is(h)) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    kex_svc_query_config(h, buf, cb, need, FALSE);
    return GetLastError() == 0;
}

/* ---------------------------------------------------------------- names */
static BOOL find_by_display(const char *disp, char *key, DWORD cb)
{
    HKEY r; DWORD i; BOOL f = FALSE;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, SVC_ROOT, 0, KEY_READ, &r) != ERROR_SUCCESS) return FALSE;
    for (i = 0; !f; i++) {
        char nm[256], d[256]; DWORD n = sizeof nm; HKEY k;
        if (RegEnumKeyExA(r, i, nm, &n, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
        if (RegOpenKeyExA(r, nm, 0, KEY_READ, &k) != ERROR_SUCCESS) continue;
        get_s(k, "DisplayName", d, sizeof d); RegCloseKey(k);
        if (!lstrcmpiA(d, disp)) { lstrcpynA(key, nm, cb); f = TRUE; }
    }
    RegCloseKey(r);
    return f;
}
BOOL kex_svc_key_name(const char *disp, char *key, DWORD cb) { return disp && find_by_display(disp, key, cb); }
BOOL kex_svc_display_name(const char *key, char *disp, DWORD cb)
{
    HKEY k = key ? svc_key(key, FALSE) : NULL;
    if (!k) return FALSE;
    get_s(k, "DisplayName", disp, cb); RegCloseKey(k);
    return TRUE;
}

/* ---------------------------------------------------------------- EnumServicesStatus{A,W}: the recorded services */
static BOOL enum_services(DWORD type, DWORD state, BYTE *buf, DWORD cb, DWORD *need, DWORD *count, DWORD *resume, BOOL wide)
{
    HKEY r; DWORD i, start = resume ? *resume : 0, total = 0, used = 0, nret = 0, cs = wide ? 2 : 1; BOOL more = FALSE;
    BYTE *strs = buf ? buf + cb : NULL;                 /* strings fill the buffer from the end */
    if (!need || !count) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    *need = 0; *count = 0;
    if (!(state & 1 /* SERVICE_INACTIVE */) ||
        RegOpenKeyExA(HKEY_LOCAL_MACHINE, SVC_ROOT, 0, KEY_READ, &r) != ERROR_SUCCESS) { if (resume) *resume = 0; return TRUE; }
    for (i = start;; i++) {
        char nm[256], d[256]; DWORD n = sizeof nm, t, sz; HKEY k;
        if (RegEnumKeyExA(r, i, nm, &n, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
        if (RegOpenKeyExA(r, nm, 0, KEY_READ, &k) != ERROR_SUCCESS) continue;
        t = get_d(k, "Type", 0x10); get_s(k, "DisplayName", d, sizeof d); RegCloseKey(k);
        if (!(t & type)) continue;
        sz = 36 + (DWORD)(lstrlenA(nm) + 1 + lstrlenA(d) + 1) * cs;
        total += sz;
        if (more || !buf || used + sz > cb) { more = TRUE; continue; }
        {   DWORD *e = (DWORD *)(buf + nret * 36); int ln = lstrlenA(nm) + 1, ld = lstrlenA(d) + 1;
            strs -= ld * cs; if (wide) a2w(d, (WCHAR *)strs, ld); else memcpy(strs, d, ld); e[1] = (DWORD)(ULONG_PTR)strs;
            strs -= ln * cs; if (wide) a2w(nm, (WCHAR *)strs, ln); else memcpy(strs, nm, ln); e[0] = (DWORD)(ULONG_PTR)strs;
            memset(e + 2, 0, 28); e[2] = t; e[3] = 1 /* STOPPED */;
            used += sz; nret++; if (resume) *resume = i + 1;
        }
    }
    RegCloseKey(r);
    *count = nret;
    if (more) { *need = total - used; SetLastError(ERROR_MORE_DATA); return FALSE; }
    if (resume) *resume = 0;
    return TRUE;
}
BOOL KEXAPI kex_EnumServicesStatusA(ULONG_PTR scm, DWORD type, DWORD state, BYTE *buf, DWORD cb, DWORD *need, DWORD *count, DWORD *resume)
{ (void)scm; return enum_services(type, state, buf, cb, need, count, resume, FALSE); }
BOOL KEXAPI kex_EnumServicesStatusW(ULONG_PTR scm, DWORD type, DWORD state, BYTE *buf, DWORD cb, DWORD *need, DWORD *count, DWORD *resume)
{ (void)scm; return enum_services(type, state, buf, cb, need, count, resume, TRUE); }
