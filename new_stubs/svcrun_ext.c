/*
 * svcrun_ext.c - running a recorded NT service when COM asks for one of its classes (build 206).
 *
 * svc_ext.c keeps the NT service records installers create (HKLM\Software\KernelEx\KexNG\Services\<name>); until now
 * none of them ever ran. Google Chrome's installer (the Chromium updater, system scope - every Windows 98 user is an
 * administrator) registers its COM classes the NT way: HKCR\CLSID\{c}\AppID -> HKCR\AppID\{a}\LocalService=<service>,
 * ServiceParameters=--com-service, and no LocalServer32. NT's COM service manager starts that service and waits until
 * it registers its class objects. Windows 98's OLE32 knows no LocalService and answers REGDB_E_CLASSNOTREG
 * (updater.log: "::CoCreateInstance failed: {8018F647-...}: 80040154" -> "Updater registration failed: 75035" ->
 * "Startup error: 0x124fb").
 *
 * Measured (probes/comlsvc.c): Windows 98's OLE32 hands a CLSCTX_LOCAL_SERVER client the class object another process
 * registered with CoRegisterClassObject, also when the registry has no LocalServer32 for the class. So the missing part
 * is only what NT's service manager does:
 * - client side (kex_svc_com_create, called by kex_CoCreateInstance when OLE32 said REGDB_E_CLASSNOTREG for a local
 *   server): the class's AppID names a LocalService that is a recorded service -> start its ImagePath (if it is not
 *   running) and ask OLE32 again until the service has registered its classes (30 s, as NT's activation timeout);
 * - service side: StartServiceCtrlDispatcher, RegisterServiceCtrlHandler(Ex), SetServiceStatus for a process kexnt
 *   started this way. ServiceMain runs on its own thread with the service name and the AppID's ServiceParameters as
 *   its arguments (what NT passes for a COM start); the dispatcher returns when the service reports SERVICE_STOPPED.
 *   A process not started by kexnt gets NT's answer for a program started outside the service manager
 *   (ERROR_FAILED_SERVICE_CONTROLLER_CONNECT).
 * QueryServiceStatus reports such a service as running while its process lives; ControlService(STOP) reaches its
 * handler.
 * StartService runs a recorded service too (Office 2010: setup starts its Source Engine "ose" and waits for
 * SERVICE_RUNNING - records-only failed with "Cannot start local OSE service" (30088); its licensing service osppsvc is
 * started the same way). As on NT it returns once the service's dispatcher has connected (30 s), 1056 when it runs.
 * KexNG\NoSvcRun=1: no service is started (records only, as before).
 * Run state per service record: KexPid (the process), KexArgs (start arguments), KexState (last SetServiceStatus),
 * KexDisp (1 once StartServiceCtrlDispatcher took the process), KexAck (1: started by StartService - handshake events
 * KXSVCHT_/KXSVCHA_<pid> make StartService return before ServiceMain runs, as on NT).
 */
#include "kexnt_common.h"
FARPROC kex_sysproc(const char *dll, const char *name);

#ifndef REGDB_E_CLASSNOTREG
#define REGDB_E_CLASSNOTREG ((HRESULT)0x80040154L)
#endif
#define SVC_ROOT "Software\\KernelEx\\KexNG\\Services"
void kex_crashlog_text(const char *s);
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
HANDLE KEXAPI kex_CreateThread(LPSECURITY_ATTRIBUTES sa, SIZE_T stack, LPTHREAD_START_ROUTINE fn, LPVOID arg, DWORD flags, LPDWORD tid);

static int run_off(void)
{
    static LONG off = -1;
    if (off < 0) {
        HKEY hk; DWORD v = 0, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "NoSvcRun", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 0;
            RegCloseKey(hk);
        }
        off = v != 0;
    }
    return (int)off;
}
static HKEY rec(const char *name)
{
    HKEY k = NULL; char p[300]; const char *q;
    if (!name || !name[0] || lstrlenA(name) > 255) return NULL;
    for (q = name; *q; q++) if (*q == '\\' || *q == '/') return NULL;
    lstrcpyA(p, SVC_ROOT "\\"); lstrcatA(p, name);
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, p, 0, KEY_ALL_ACCESS, &k) != ERROR_SUCCESS) return NULL;
    return k;
}
static DWORD get_d(HKEY k, const char *v, DWORD def) { DWORD d = def, t, n = 4; if (RegQueryValueExA(k, v, NULL, &t, (BYTE *)&d, &n) != ERROR_SUCCESS || n != 4) d = def; return d; }
static void get_s(HKEY k, const char *v, char *out, DWORD cb) { DWORD t, n = cb; out[0] = 0; if (RegQueryValueExA(k, v, NULL, &t, (BYTE *)out, &n) != ERROR_SUCCESS) out[0] = 0; out[cb - 1] = 0; }
static void put_d(HKEY k, const char *v, DWORD d) { RegSetValueExA(k, v, 0, REG_DWORD, (const BYTE *)&d, 4); }
static void put_s(HKEY k, const char *v, const char *s) { RegSetValueExA(k, v, 0, REG_SZ, (const BYTE *)s, lstrlenA(s) + 1); }
static void note2(const char *a, const char *b) { char t[600]; lstrcpynA(t, a, 280); lstrcatA(t, b ? b : ""); t[599] = 0; kex_crashlog_text(t); }

static char *hexn(char *o, DWORD v, int digits) { int i; for (i = digits - 1; i >= 0; i--) *o++ = "0123456789ABCDEF"[(v >> (i * 4)) & 15]; *o = 0; return o; }
static void stop_event_name(char *ev, DWORD pid) { lstrcpyA(ev, "KXSVCSTOP_"); hexn(ev + 10, pid, 8); }
/* build 208: StartService handshake events of the service process `pid`: T = its dispatcher took the start, A = the
 * starter saw that (ServiceMain may run now) */
static void hs_event_name(char *ev, char kind, DWORD pid) { lstrcpyA(ev, "KXSVCH?_"); ev[6] = kind; hexn(ev + 8, pid, 8); }
static BOOL pid_alive(DWORD pid)
{
    HANDLE h; DWORD w;
    if (!pid) return FALSE;
    h = OpenProcess(SYNCHRONIZE, FALSE, pid);
    if (!h) return FALSE;
    w = WaitForSingleObject(h, 0); CloseHandle(h);
    return w == WAIT_TIMEOUT;
}
/* the recorded service's process while it runs, else 0 */
DWORD kex_svc_run_pid(const char *name)
{
    HKEY k = rec(name); DWORD pid;
    if (!k) return 0;
    pid = get_d(k, "KexPid", 0); RegCloseKey(k);
    return pid_alive(pid) ? pid : 0;
}
/* svc_ext.c kex_svc_status: state of a running service (SERVICE_STATUS), 0 = not running */
BOOL kex_svc_run_status(const char *name, DWORD *st)
{
    HKEY k; DWORD pid;
    if (!(pid = kex_svc_run_pid(name)) || !(k = rec(name))) return FALSE;
    st[1] = get_d(k, "KexState", 4 /* RUNNING */); st[2] = get_d(k, "KexAccept", 1 /* ACCEPT_STOP */);
    RegCloseKey(k);
    return TRUE;
}

/* ---------------------------------------------------------------- client side: COM start */
static void guid_str(const GUID *g, char *s)
{
    int i; char *o = s; *o++ = '{'; o = hexn(o, g->Data1, 8); *o++ = '-'; o = hexn(o, g->Data2, 4); *o++ = '-';
    o = hexn(o, g->Data3, 4); *o++ = '-';
    for (i = 0; i < 8; i++) { if (i == 2) *o++ = '-'; o = hexn(o, g->Data4[i], 2); }
    *o++ = '}'; *o = 0;
}
static BOOL hkcr_s(const char *path, const char *val, char *out, DWORD cb)
{
    HKEY k; DWORD t, n = cb; LONG e;
    out[0] = 0;
    if (RegOpenKeyExA(HKEY_CLASSES_ROOT, path, 0, KEY_READ, &k) != ERROR_SUCCESS) return FALSE;
    e = RegQueryValueExA(k, val, NULL, &t, (BYTE *)out, &n); RegCloseKey(k);
    out[cb - 1] = 0;
    return e == ERROR_SUCCESS && out[0];
}
/* start the recorded service `name` with start arguments `args`; returns its process id (0 = could not) */
static DWORD start_service(const char *name, const char *args, DWORD ack)
{
    char img[1100], mx[300], sysdir[MAX_PATH]; HKEY k; DWORD pid; HANDLE m;
    STARTUPINFOA si; PROCESS_INFORMATION pi;
    lstrcpyA(mx, "KXSVCL_"); lstrcatA(mx, name);
    m = CreateMutexA(NULL, FALSE, mx);                  /* one starter at a time per service */
    if (m) WaitForSingleObject(m, 30000);
    pid = kex_svc_run_pid(name);
    if (pid || !(k = rec(name))) goto out;
    get_s(k, "ImagePath", img, sizeof img);
    if (!img[0] || !(get_d(k, "Type", 0x10) & 0x30)) { RegCloseKey(k); goto out; }   /* own/share process only */
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    GetSystemDirectoryA(sysdir, sizeof sysdir);
    if (!CreateProcessA(NULL, img, NULL, NULL, FALSE, CREATE_SUSPENDED | DETACHED_PROCESS, NULL, sysdir, &si, &pi)) {
        kex_crashnote("service start for COM: CreateProcess failed (error)", GetLastError(), 0, 0, 0);
        note2("--- service not started: ", img); RegCloseKey(k); goto out;
    }
    put_d(k, "KexPid", pi.dwProcessId); put_s(k, "KexArgs", args ? args : ""); put_d(k, "KexState", 2 /* START_PENDING */);
    put_d(k, "KexAccept", 0); put_d(k, "KexDisp", 0); put_d(k, "KexAck", ack);
    RegCloseKey(k);
    ResumeThread(pi.hThread); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    pid = pi.dwProcessId;
    note2("--- NT service started (kexnt runs it): ", name);
out:
    if (m) { ReleaseMutex(m); CloseHandle(m); }
    return pid;
}
typedef HRESULT (WINAPI *T_CCI)(const GUID *, void *, DWORD, const GUID *, void **);
/* kex_CoCreateInstance: OLE32 answered `hr` (REGDB_E_CLASSNOTREG) for a local-server request. If the class belongs to a
 * recorded service, start it and ask again; otherwise return `hr` unchanged. */
HRESULT kex_svc_com_create(const GUID *clsid, void *outer, DWORD ctx, const GUID *riid, void **out, void *prevfn, HRESULT hr)
{
    char cs[40], path[120], appid[64], svc[260], args[600]; DWORD pid, t0; HRESULT h2; int again;
    T_CCI prev = (T_CCI)prevfn;
    if (!clsid || !(ctx & 4 /* CLSCTX_LOCAL_SERVER */) || run_off()) return hr;
    guid_str(clsid, cs);
    lstrcpyA(path, "CLSID\\"); lstrcatA(path, cs);
    if (!hkcr_s(path, "AppID", appid, sizeof appid)) return hr;
    lstrcpyA(path, "AppID\\"); lstrcatA(path, appid);
    if (!hkcr_s(path, "LocalService", svc, sizeof svc)) return hr;
    hkcr_s(path, "ServiceParameters", args, sizeof args);
    { DWORD had = kex_svc_run_pid(svc); if (!(pid = had) && !(pid = start_service(svc, args, 0))) return hr; again = had != 0; }
    for (t0 = GetTickCount(); GetTickCount() - t0 < 30000;) {
        h2 = prev(clsid, outer, ctx, riid, out);
        if (h2 != REGDB_E_CLASSNOTREG && h2 != (HRESULT)0x80080005L /* CO_E_SERVER_EXEC_FAILURE */) {
            static LONG n; if (InterlockedIncrement(&n) <= 10) kex_crashnote("CoCreateInstance of a service's class after its start (result, ms, class)", (DWORD)h2, GetTickCount() - t0, clsid->Data1, 0);
            return h2;
        }
        /* build NEXT: it was on its way out already when we found it (Edge Update's service ends at once after its last client): once anew */
        if (!pid_alive(pid) && again) { again = 0; if ((pid = start_service(svc, args, 0)) != 0) continue; return hr; }
        if (!pid_alive(pid)) { kex_crashnote("service process ended before it registered its class (class)", clsid->Data1, 0, 0, 0); break; }
        Sleep(100);
    }
    return hr;
}

/* ---------------------------------------------------------------- service side */
typedef void (WINAPI *T_MAINW)(DWORD, LPWSTR *);
typedef DWORD (WINAPI *T_HANDLER_EX)(DWORD, DWORD, LPVOID, LPVOID);
typedef void (WINAPI *T_HANDLER)(DWORD);
#define KSS_MAGIC 0x5353584BUL   /* "KXSS" */
typedef struct {
    DWORD magic; char name[256]; T_MAINW mainw; void *maina; DWORD argc; LPWSTR *argvw; LPSTR *argva;
    T_HANDLER_EX hex; T_HANDLER h; LPVOID ctx; HANDLE stopped, stopreq; volatile LONG state, accept;
} KSS;
static KSS g_ss;                                       /* one service per process (SERVICE_WIN32_OWN_PROCESS) */

/* is this process a service kexnt started? -> its name */
static BOOL started_as(char *name, DWORD cb)
{
    HKEY r; DWORD i, me = GetCurrentProcessId(); BOOL f = FALSE;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, SVC_ROOT, 0, KEY_READ, &r) != ERROR_SUCCESS) return FALSE;
    for (i = 0; !f; i++) {
        char nm[256]; DWORD n = sizeof nm; HKEY k;
        if (RegEnumKeyExA(r, i, nm, &n, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
        if (RegOpenKeyExA(r, nm, 0, KEY_READ, &k) != ERROR_SUCCESS) continue;
        if (get_d(k, "KexPid", 0) == me) { lstrcpynA(name, nm, cb); f = TRUE; }
        RegCloseKey(k);
    }
    RegCloseKey(r);
    return f;
}
BOOL kex_svc_self(void)                                /* token_ext.c CheckTokenMembership */
{ static LONG c = -1; char nm[256]; if (c < 0) c = started_as(nm, sizeof nm); return c; }
/* argv = service name + the start arguments (split like CommandLineToArgvW: spaces, double quotes) */
static DWORD split_args(const char *name, const char *args, LPWSTR **outw, LPSTR **outa)
{
    char buf[700]; LPSTR *va; LPWSTR *vw; DWORD n = 1, i; const char *p = args; char *o = buf;
    va = (LPSTR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 34 * sizeof(LPSTR));
    vw = (LPWSTR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 34 * sizeof(LPWSTR));
    if (!va || !vw) return 0;
    va[0] = (LPSTR)name;
    while (*p && n < 32) {
        int q = 0; char *s;
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        s = o;
        while (*p && (q || (*p != ' ' && *p != '\t')) && o < buf + sizeof buf - 2) { if (*p == '"') q = !q; else *o++ = *p; p++; }
        *o++ = 0; va[n] = (LPSTR)HeapAlloc(GetProcessHeap(), 0, lstrlenA(s) + 1); if (va[n]) lstrcpyA(va[n], s); n++;
    }
    for (i = 0; i < n; i++) {
        int c = MultiByteToWideChar(CP_ACP, 0, va[i] ? va[i] : "", -1, NULL, 0);
        vw[i] = (LPWSTR)HeapAlloc(GetProcessHeap(), 0, (c + 1) * sizeof(WCHAR));
        if (vw[i]) MultiByteToWideChar(CP_ACP, 0, va[i] ? va[i] : "", -1, vw[i], c + 1);
    }
    *outw = vw; *outa = va;
    return n;
}
static DWORD WINAPI main_thread(LPVOID unused)
{
    if (g_ss.mainw) g_ss.mainw(g_ss.argc, g_ss.argvw);
    else ((void (WINAPI *)(DWORD, LPSTR *))g_ss.maina)(g_ss.argc, g_ss.argva);
    return 0;
}
static void set_state(DWORD st, DWORD acc)
{
    HKEY k = rec(g_ss.name);
    InterlockedExchange(&g_ss.state, (LONG)st); InterlockedExchange(&g_ss.accept, (LONG)acc);
    if (k) { put_d(k, "KexState", st); put_d(k, "KexAccept", acc); RegCloseKey(k); }
}
/* build 208: Windows shutting down. NT's service control manager sends every running service SERVICE_CONTROL_SHUTDOWN
 * (or nothing, if it does not accept it) and waits up to 20 s (WaitToKillServiceTimeout) before the processes are ended.
 * Windows 98 only sends WM_QUERYENDSESSION / WM_ENDSESSION to top-level windows, and a service has none: its process was
 * simply ended. Office 2010's licensing service then never wrote its token store - after the restart tokens.dat was
 * 0 bytes, OSPPSVC logged "Token Store found to be corrupt. Recreating empty Token Store" and every Office program said
 * it could not verify its license (measured in the test VM). The dispatcher now keeps a hidden top-level window; on
 * WM_ENDSESSION the service gets SERVICE_CONTROL_SHUTDOWN (accept flag 4), else STOP (accept flag 1), and Windows waits
 * until it reports SERVICE_STOPPED, at most 20 s. */
typedef LRESULT (WINAPI *T_DWP)(HWND, UINT, WPARAM, LPARAM);
static T_DWP g_dwp;
static LRESULT WINAPI shutdown_wndproc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_QUERYENDSESSION) return TRUE;
    if (m == WM_ENDSESSION && wp && g_ss.magic == KSS_MAGIC && g_ss.state != 1 /* STOPPED */) {
        DWORD acc = (DWORD)g_ss.accept, ctl = (acc & 4) ? 5 /* SHUTDOWN */ : (acc & 1) ? 1 /* STOP */ : 0;
        if (ctl) {
            note2("--- service: Windows is shutting down, control sent to ", g_ss.name);
            if (g_ss.hex) g_ss.hex(ctl, 0, NULL, g_ss.ctx); else if (g_ss.h) g_ss.h(ctl);
            WaitForSingleObject(g_ss.stopped, 20000);
        }
        return 0;
    }
    return g_dwp ? g_dwp(w, m, wp, lp) : 0;
}
static DWORD WINAPI shutdown_thread(LPVOID unused)
{
    typedef ATOM (WINAPI *T_RC)(const WNDCLASSA *); typedef HWND (WINAPI *T_CW)(DWORD, LPCSTR, LPCSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
    typedef BOOL (WINAPI *T_GM)(LPMSG, HWND, UINT, UINT); typedef LRESULT (WINAPI *T_DM)(const MSG *);
    T_RC rc; T_CW cw; T_GM gm; T_DM dm; WNDCLASSA wc; MSG msg;
    LoadLibraryA("USER32.DLL");
    rc = (T_RC)(void *)kex_sysproc("USER32.DLL", "RegisterClassA"); cw = (T_CW)(void *)kex_sysproc("USER32.DLL", "CreateWindowExA");
    gm = (T_GM)(void *)kex_sysproc("USER32.DLL", "GetMessageA"); dm = (T_DM)(void *)kex_sysproc("USER32.DLL", "DispatchMessageA");
    g_dwp = (T_DWP)(void *)kex_sysproc("USER32.DLL", "DefWindowProcA");
    if (!rc || !cw || !gm || !dm || !g_dwp) return 0;
    memset(&wc, 0, sizeof wc); wc.lpfnWndProc = shutdown_wndproc; wc.hInstance = GetModuleHandleA(NULL); wc.lpszClassName = "KexNGServiceShutdown";
    rc(&wc);
    if (!cw(0, wc.lpszClassName, g_ss.name, WS_POPUP, 0, 0, 0, 0, NULL, NULL, wc.hInstance, NULL)) return 0;
    while (gm(&msg, NULL, 0, 0) > 0) dm(&msg);
    return 0;
}
static BOOL dispatcher(const char *first, void *mainfn, BOOL wide)
{
    char name[256], args[700]; HKEY k; HANDLE th, w[3]; char ev[64]; DWORD ack;
    if (run_off() || !started_as(name, sizeof name)) {
        SetLastError(1063 /* ERROR_FAILED_SERVICE_CONTROLLER_CONNECT */); return FALSE;
    }
    if (g_ss.magic) { SetLastError(1056 /* ERROR_SERVICE_ALREADY_RUNNING */); return FALSE; }
    k = rec(name); args[0] = 0; ack = 0;
    if (k) { get_s(k, "KexArgs", args, sizeof args); ack = get_d(k, "KexAck", 0); put_d(k, "KexDisp", 1); RegCloseKey(k); }
    if (ack) {                                          /* build 208: StartService returns before ServiceMain runs */
        HANDLE t, a;
        hs_event_name(ev, 'T', GetCurrentProcessId()); t = CreateEventA(NULL, TRUE, FALSE, ev);
        hs_event_name(ev, 'A', GetCurrentProcessId()); a = CreateEventA(NULL, TRUE, FALSE, ev);
        if (t && a) { SetEvent(t); WaitForSingleObject(a, 5000); }
        if (t) CloseHandle(t);
        if (a) CloseHandle(a);
    }
    memset(&g_ss, 0, sizeof g_ss);
    lstrcpynA(g_ss.name, name, sizeof g_ss.name);
    if (wide) g_ss.mainw = (T_MAINW)mainfn; else g_ss.maina = mainfn;
    g_ss.argc = split_args(g_ss.name, args, &g_ss.argvw, &g_ss.argva);
    g_ss.stopped = CreateEventA(NULL, TRUE, FALSE, NULL);
    stop_event_name(ev, GetCurrentProcessId());
    g_ss.stopreq = CreateEventA(NULL, FALSE, FALSE, ev);
    g_ss.magic = KSS_MAGIC; g_ss.state = 2;
    note2("--- service dispatcher: running ServiceMain of ", name); note2("    arguments: ", args);
    {   HANDLE st = kex_CreateThread(NULL, 0, shutdown_thread, NULL, 0, NULL); if (st) CloseHandle(st); }
    th = kex_CreateThread(NULL, 0, main_thread, NULL, 0, NULL);
    if (!th) { set_state(1, 0); SetLastError(ERROR_SERVICE_NO_THREAD); return FALSE; }
    w[0] = g_ss.stopped; w[1] = g_ss.stopreq; w[2] = th;
    for (;;) {
        DWORD r = WaitForMultipleObjects(th ? 3 : 2, w, FALSE, INFINITE);
        if (r == WAIT_OBJECT_0) break;
        if (r == WAIT_OBJECT_0 + 1) {                  /* ControlService(STOP) from another process */
            if (g_ss.hex) g_ss.hex(1 /* SERVICE_CONTROL_STOP */, 0, NULL, g_ss.ctx); else if (g_ss.h) g_ss.h(1);
            continue;
        }
        if (r == WAIT_OBJECT_0 + 2) {                  /* ServiceMain returned */
            CloseHandle(th); th = NULL;
            if (g_ss.state == 1 || g_ss.state == 2) break;   /* stopped, or never reported running */
            continue;
        }
        break;
    }
    set_state(1, 0);
    {   HKEY k2 = rec(name); if (k2) { put_d(k2, "KexPid", 0); RegCloseKey(k2); } }
    note2("--- service dispatcher: service stopped: ", name);
    (void)first;
    return TRUE;
}
typedef struct { LPCWSTR name; void *fn; } TEW;
typedef struct { LPCSTR name; void *fn; } TEA;
BOOL KEXAPI kex_StartServiceCtrlDispatcherW(const TEW *t)
{
    char n[256] = "";
    if (!t || !t[0].fn) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (t[0].name) WideCharToMultiByte(CP_ACP, 0, t[0].name, -1, n, sizeof n, NULL, NULL);
    return dispatcher(n, t[0].fn, TRUE);
}
BOOL KEXAPI kex_StartServiceCtrlDispatcherA(const TEA *t)
{
    if (!t || !t[0].fn) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    return dispatcher(t[0].name, t[0].fn, FALSE);
}
static ULONG_PTR reg_handler(void *h, BOOL ex, LPVOID ctx)
{
    if (g_ss.magic != KSS_MAGIC) { SetLastError(1060 /* ERROR_SERVICE_DOES_NOT_EXIST */); return 0; }
    if (ex) g_ss.hex = (T_HANDLER_EX)h; else g_ss.h = (T_HANDLER)h;
    g_ss.ctx = ctx;
    return (ULONG_PTR)&g_ss;
}
ULONG_PTR KEXAPI kex_RegisterServiceCtrlHandlerW(LPCWSTR n, void *h) { return reg_handler(h, FALSE, NULL); }
ULONG_PTR KEXAPI kex_RegisterServiceCtrlHandlerA(LPCSTR n, void *h) { return reg_handler(h, FALSE, NULL); }
ULONG_PTR KEXAPI kex_RegisterServiceCtrlHandlerExW(LPCWSTR n, void *h, LPVOID c) { return reg_handler(h, TRUE, c); }
ULONG_PTR KEXAPI kex_RegisterServiceCtrlHandlerExA(LPCSTR n, void *h, LPVOID c) { return reg_handler(h, TRUE, c); }
BOOL KEXAPI kex_SetServiceStatus(ULONG_PTR h, const DWORD *st)   /* SERVICE_STATUS */
{
    if (h != (ULONG_PTR)&g_ss || g_ss.magic != KSS_MAGIC) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    if (!st) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    set_state(st[1], st[2]);
    if (st[1] == 1 /* SERVICE_STOPPED */) SetEvent(g_ss.stopped);
    return TRUE;
}
/* stubfix_ext.c ControlService(STOP) on a running recorded service */
BOOL kex_svc_run_stop(const char *name)
{
    char ev[64]; HANDLE e; DWORD pid = kex_svc_run_pid(name);
    if (!pid) return FALSE;
    stop_event_name(ev, pid);
    if (!(e = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev))) return FALSE;
    SetEvent(e); CloseHandle(e);
    return TRUE;
}

/* ---------------------------------------------------------------- StartService (stubfix_ext.c) */
/* run the recorded service `name` with the StartService arguments; TRUE once its dispatcher connected */
BOOL kex_svc_run_start(const char *name, DWORD argc, const LPCWSTR *argv)
{
    char args[700]; DWORD i, pid, t0; HKEY k;
    if (run_off()) { SetLastError(0); return TRUE; }   /* records only: started and stopped at once */
    if (kex_svc_run_pid(name)) { SetLastError(1056 /* ERROR_SERVICE_ALREADY_RUNNING */); return FALSE; }
    args[0] = 0;
    for (i = 1; argv && i < argc; i++) {                /* argv[0] is the service name on NT too, not passed again */
        char a[300]; int n;
        if (!argv[i]) continue;
        n = WideCharToMultiByte(CP_ACP, 0, argv[i], -1, a, sizeof a, NULL, NULL); if (n <= 0) continue;
        if (lstrlenA(args) + lstrlenA(a) + 4 >= (int)sizeof args) break;
        if (args[0]) lstrcatA(args, " ");
        lstrcatA(args, "\""); lstrcatA(args, a); lstrcatA(args, "\"");
    }
    if (!(pid = start_service(name, args, 1))) { SetLastError(2 /* ERROR_FILE_NOT_FOUND: no image */); return FALSE; }
    {   /* build 208: the dispatcher signals T once it took the process and waits (5 s at most) for A before it starts
         * ServiceMain - NT's StartService also returns when the dispatcher took the start, before the service can report
         * SERVICE_RUNNING. Polling KexDisp every 50 ms returned too late: Office 2010's licensing client polls
         * QueryServiceStatus right after StartService and then once a second; it saw RUNNING at once (the service
         * reports it 30 ms after START_PENDING, ~300 ms before its worker has loaded the token store) and its first call
         * crashed the service (NULL store, access violation in its RPC handler) -> "Microsoft Office cannot verify the
         * license for this product" on the first Office start after each boot (measured in the test VM). */
        char ev[64]; HANDLE t, a; BOOL ok = FALSE, dead = FALSE;
        hs_event_name(ev, 'T', pid); t = CreateEventA(NULL, TRUE, FALSE, ev);
        hs_event_name(ev, 'A', pid); a = CreateEventA(NULL, TRUE, FALSE, ev);
        for (t0 = GetTickCount(); GetTickCount() - t0 < 30000;) {
            DWORD d = 0;
            if (t && WaitForSingleObject(t, 50) == WAIT_OBJECT_0) { ok = TRUE; break; }
            if (!t) Sleep(50);
            if ((k = rec(name))) { d = get_d(k, "KexDisp", 0); RegCloseKey(k); }
            if (d && !t) { ok = TRUE; break; }
            if (!pid_alive(pid)) { dead = TRUE; break; }
        }
        if (a) { SetEvent(a); CloseHandle(a); }
        if (t) CloseHandle(t);
        if (ok) { SetLastError(0); return TRUE; }
        if (dead) { SetLastError(1067 /* ERROR_PROCESS_ABORTED */); return FALSE; }
    }
    SetLastError(1053 /* ERROR_SERVICE_REQUEST_TIMEOUT */); return FALSE;
}

/* ---------------------------------------------------------------- CoInitializeSecurity (build 206)
 * Chromium's service host (chrome/windows_services/service_program/service.cc InitializeComSecurity: the updater's
 * services, Chrome's elevation service) calls CoInitializeSecurity with an absolute security descriptor (DACL System,
 * Administrators, Interactive) and EOAC_DYNAMIC_CLOAKING | EOAC_DISABLE_AAA | EOAC_SECURE_REFS | EOAC_NO_CUSTOM_MARSHAL,
 * and stops (service exit 1066) when that fails. Measured (probes/comsec.c, Windows 98 DCOM): E_INVALIDARG for any
 * security descriptor, and for each of DYNAMIC_CLOAKING, DISABLE_AAA, NO_CUSTOM_MARSHAL; NULL + SECURE_REFS succeeds.
 * Windows 98 checks no NT access rights and has no cloaking, so none of them can be applied here; on E_INVALIDARG the
 * call is made again without the security descriptor and with only the capabilities Windows 98 accepts, and the KEXCRASH
 * log says so. A program that passes an AppID or IAccessControl (EOAC_APPID / EOAC_ACCESS_CONTROL) is not changed.
 * Office 2010's setup builds a security descriptor for its COM server and stopped with "CoInitializeSecurity falied,
 * errorcode: 0x80070057" (return code 30023) (measured: SD with owner/group SYSTEM and an Everyone DACL -> 80070057).
 * KexNG\NoComSecRetry=1: the first answer stands (A/B). */
typedef HRESULT (WINAPI *T_CIS)(PVOID, LONG, PVOID, PVOID, DWORD, DWORD, PVOID, DWORD, PVOID);
FARPROC kex_prev_impl(const char *dll, const char *name);
static int comsec_off(void)
{
    static LONG off = -1;
    if (off < 0) {
        HKEY hk; DWORD v = 0, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "NoComSecRetry", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 0;
            RegCloseKey(hk);
        }
        off = v != 0;
    }
    return (int)off;
}
HRESULT KEXAPI kex_CoInitializeSecurity(PVOID sd, LONG nsvc, PVOID svc, PVOID r1, DWORD authn, DWORD imp, PVOID auth, DWORD caps, PVOID r3)
{
    static T_CIS prev; HRESULT hr, h2;
    if (!prev) prev = (T_CIS)(void *)kex_prev_impl("OLE32.DLL", "CoInitializeSecurity");
    if (!prev || (void *)prev == (void *)kex_CoInitializeSecurity) return E_NOTIMPL;
    hr = prev(sd, nsvc, svc, r1, authn, imp, auth, caps, r3);
    if (hr != E_INVALIDARG || comsec_off() || (caps & 0xC /* EOAC_APPID | EOAC_ACCESS_CONTROL */)) return hr;
    h2 = prev(NULL, nsvc, svc, r1, authn, imp, auth, caps & 0x2 /* EOAC_SECURE_REFS */, r3);
    kex_crashnote("CoInitializeSecurity: Windows 98 refused the security descriptor / NT 5 capabilities; set again without them (first result, had SD, capabilities, second result)",
                  (DWORD)hr, sd != NULL, caps, (DWORD)h2);
    return SUCCEEDED(h2) ? h2 : hr;
}
