/*
 * gdiguard_ext.c - KernelEx-NG: stack/register guard around a few GDI32 calls Mypal's drawing code makes.
 *
 * Mypal (cairo in gkmedias.dll) crashed at the same instruction three times (2026-11-02, YouTube): right after
 * _cairo_win32_surface_create_for_dc - CreateCompatibleDC, CreateDIBSection, GdiFlush, SelectObject - its
 * ESI/EDI held garbage (2, 0x332a). That function saves and restores them correctly; its epilogue pops them with
 * ESP-relative pops, so one of the GDI calls in between must have come back with ESP off (one earlier crash even
 * returned to 000016FB right after SelectObject). kexnt now makes these calls through a guard: it calls the
 * implementation that would have run anyway (KernelEx's own fix in kexbasen/kexbases if there is one, else
 * GDI32 itself), then puts ESP, EBX, ESI, EDI and EBP back as the caller left them and writes a line to
 * KEXTRACE_<program>.LOG ("gdi guard: <name> ...") whenever the callee had changed them.
 */
#include "kexnt_common.h"
int kex_wcmp(const WCHAR *a, const WCHAR *b, int nocase);   /* sysdll_ext.c; lstrcmpW / lstrcmpiW are stubs on Windows 98 */
int kex_ui_hwnd_ok(HWND w); int kex_ui_limit(DWORD bit, const char *what); DWORD kex_job_ui(void);   /* uilimit_ext.c / job_ext.c (M5 S5b) */

void kex_trace(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
LONG kex_prof_enabled(void);                                   /* prof_ext.c */
void kex_prof_call(const char *name, unsigned __int64 cyc);
#include <intrin.h>

typedef struct { DWORD ebp, esp_before, esp_after, result, old14, ebx, esi, edi, ebx2, esi2, edi2, ebp2;
                 DWORD magic, retries; const char *name; DWORD seh, seh2; } GSAVE;   /* 55c: magic/retries/name for guard_recover; 108: FS:[0] before/after */
#define GSAVE_MAGIC 0x4452474Bu   /* "KGRD" */

/* cdecl DWORD guard_call(void *fn, int nargs, const DWORD *args, GSAVE *s): pushes the args (stdcall callee),
 * calls, then restores everything from TIB+0x14 (pvArbitrary), which survives a wrecked stack and registers. */
DWORD guard_call(void *fn, int nargs, const DWORD *args, GSAVE *s);
__asm__(
    ".text\n.globl _guard_call\n_guard_call:\n"
    "  pushl %ebp\n  movl %esp, %ebp\n  pushl %ebx\n  pushl %esi\n  pushl %edi\n"
    "  movl 20(%ebp), %eax\n"
    "  movl %fs:0x14, %ecx\n  movl %ecx, 16(%eax)\n  movl %eax, %fs:0x14\n"
    "  movl %ebp, 0(%eax)\n  movl %ebx, 20(%eax)\n  movl %esi, 24(%eax)\n  movl %edi, 28(%eax)\n"
    "  movl %fs:0, %edx\n  movl %edx, 60(%eax)\n"            /* build 108: exception-frame chain head on entry (a retry keeps it) */
    "  movl 12(%ebp), %ecx\n  movl 16(%ebp), %edx\n"
    "1: testl %ecx, %ecx\n  jz 2f\n  pushl -4(%edx,%ecx,4)\n  decl %ecx\n  jmp 1b\n"
    "2: movl %esp, 4(%eax)\n"
    "  call *8(%ebp)\n"
    "  jmp 5f\n"
    /* build 55c: guard_recover() resumes here (EBP = this frame, ESP = EBP-12, TIB+0x14 = our save area) when
     * the call jumped to a junk address: push the arguments again and call once more */
    ".globl _guard_retry\n_guard_retry:\n"
    "  movl %fs:0x14, %eax\n  movl 12(%ebp), %ecx\n  movl 16(%ebp), %edx\n  jmp 1b\n"
    "5:\n"
    "  movl %fs:0x14, %ecx\n"
    /* skip save areas left behind by inner guarded calls that an exception unwound past: they lie below the
     * current ESP, ours lies above it (in guarded_in's frame) */
    "3: cmpl %esp, %ecx\n  jae 4f\n  testl %ecx, %ecx\n  jz 4f\n  movl 16(%ecx), %ecx\n  jmp 3b\n"
    "4:\n"
    "  movl %esp, 8(%ecx)\n  movl %eax, 12(%ecx)\n"
    "  movl %ebx, 32(%ecx)\n  movl %esi, 36(%ecx)\n  movl %edi, 40(%ecx)\n  movl %ebp, 44(%ecx)\n"
    /* build 108: a stdcall callee always leaves FS:[0] as it found it; a 16-bit thunk that came back abnormally
     * (ESP off) may leave it at a frame below our restored ESP -> the next thunk's unlink crashes (build 91:
     * GDI32+4b79 "pop fs:[0]" in CreateRectRgnIndirect right after three bad GetWindowDC). Put it back. */
    "  movl %fs:0, %edx\n  movl %edx, 64(%ecx)\n  movl 60(%ecx), %edx\n  movl %edx, %fs:0\n"
    "  movl 0(%ecx), %ebp\n"
    "  movl 16(%ecx), %edx\n  movl %edx, %fs:0x14\n"
    "  leal -12(%ebp), %esp\n  popl %edi\n  popl %esi\n  popl %ebx\n  popl %ebp\n  ret\n");

/* the implementation that would run without kexnt: an earlier KernelEx api library's entry (kexbasen, then
 * kexbases), else the system DLL's own export. Also used by tls_ext.c (TlsAlloc). */
typedef struct { const char *name; unsigned long addr; } NAPI;
typedef struct { const char *lib; const NAPI *named; int nnamed; const void *ord; int nord; } ATAB;
typedef const ATAB *(*T_GAT)(void);

FARPROC kex_prev_impl(const char *dll, const char *name)
{
    static const char *libs[] = { "KEXBASEN.DLL", "KEXBASES.DLL" };
    char path[MAX_PATH], *slash; int l, i, k;
    for (l = 0; l < 2; l++) {
        HMODULE h = GetModuleHandleA(libs[l]);
        T_GAT gat;
        if (!h) {   /* KernelEx's folder from its InstallDir (kexnt may be a test copy elsewhere, e.g. C:\\KEXTEST) */
            HKEY k; DWORD t, n = MAX_PATH - 16;
            path[0] = 0;
            if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx", 0, KEY_READ, &k) == ERROR_SUCCESS) {
                if (RegQueryValueExA(k, "InstallDir", NULL, &t, (BYTE *)path, &n) != ERROR_SUCCESS || t != REG_SZ) path[0] = 0;
                RegCloseKey(k);
            }
            if (!path[0]) continue;
            path[MAX_PATH - 17] = 0;
            for (slash = NULL, i = 0; path[i]; i++) slash = path + i;
            if (slash && *slash != '\\') lstrcatA(path, "\\");
            lstrcatA(path, libs[l]);
            h = LoadLibraryA(path);
        }
        if (!h || !(gat = (T_GAT)(void *)GetProcAddress(h, "get_api_table"))) continue;
        {
            const ATAB *t = gat();
            for (; t && t->lib; t++) {
                if (lstrcmpiA(t->lib, dll)) continue;
                for (k = 0; k < t->nnamed; k++)
                    if (t->named[k].name && !lstrcmpA(t->named[k].name, name) && t->named[k].addr)
                        return (FARPROC)t->named[k].addr;
            }
        }
    }
    return kex_sysproc(dll, name);
}

void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);   /* crashlog_ext.c */
/* ---- build 55c: recovery. Windows 98's 16-bit USER thunks sometimes come back with EBP/ESP wrong; when the
 * code that made the call then returns through the wrong slot it jumps to a junk address (CHRVAR 5, build 55b:
 * KernelEx's GetAncestor wrapper (KEXBASES+8490) -> USER32 GetAncestor came back 8 bytes low -> "ret 8" took the
 * caller's saved ESI = 2 -> EIP 00000002). If that happens inside a guarded call, this vectored handler puts the
 * thread back into guard_call's frame and makes the call again (at most twice per call), with a KEXCRASH line. */
void guard_retry(void);
static LONG CALLBACK guard_recover(PEXCEPTION_POINTERS ep)
{
    PCONTEXT c = ep->ContextRecord; GSAVE *s; DWORD top, eip = c->Eip; MEMORY_BASIC_INFORMATION m;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION &&
        ep->ExceptionRecord->ExceptionCode != EXCEPTION_ILLEGAL_INSTRUCTION) return EXCEPTION_CONTINUE_SEARCH;
    if (eip >= 0x10000 && VirtualQuery((LPCVOID)(ULONG_PTR)eip, &m, sizeof(m)) && m.State == MEM_COMMIT) return EXCEPTION_CONTINUE_SEARCH;
    s = (GSAVE *)(ULONG_PTR)__readfsdword(0x14);
    top = __readfsdword(0x04);
    while (s && (DWORD)(ULONG_PTR)s < c->Esp && !IsBadReadPtr(s, sizeof(*s))) s = (GSAVE *)(ULONG_PTR)s->old14;   /* areas below ESP are dead */
    if (!s || IsBadReadPtr(s, sizeof(*s)) || s->magic != GSAVE_MAGIC || (DWORD)(ULONG_PTR)s >= top || s->ebp <= c->Esp || s->ebp >= top)
        return EXCEPTION_CONTINUE_SEARCH;
    if (s->retries >= 2) { kex_crashnote("guard: call jumped to a junk address again - not retried (EIP, ESP, EBP, name follows)", eip, c->Esp, c->Ebp, 0); if (s->name) kex_crashnote(s->name, 0, 0, 0, 0); return EXCEPTION_CONTINUE_SEARCH; }
    s->retries++;
    {
        static LONG n; if (InterlockedIncrement(&n) <= 30) {
            kex_crashnote("guard RECOVERED: Windows call came back to a junk address, made again (EIP, ESP, guard EBP, try)", eip, c->Esp, s->ebp, s->retries);
            if (s->name) kex_crashnote(s->name, 0, 0, 0, 0);
        }
    }
    __writefsdword(0x14, (DWORD)(ULONG_PTR)s);
    c->Ebp = s->ebp; c->Esp = s->ebp - 12; c->Eip = (DWORD)(ULONG_PTR)guard_retry;
    return EXCEPTION_CONTINUE_EXECUTION;
}
PVOID KEXAPI kex_AddVectoredExceptionHandler(ULONG first, PVECTORED_EXCEPTION_HANDLER fn);
static void guard_recover_register(void) { kex_AddVectoredExceptionHandler(1, (PVECTORED_EXCEPTION_HANDLER)guard_recover); }

static void stat_tick(void);
extern volatile LONG kex_st_paint;
static LONG g_guard_logs;
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);   /* crashlog_ext.c */
static DWORD guarded_at(const char *dll, const char *name, FARPROC *cache, int nargs, const DWORD *args, DWORD caller);
#define EM_RAW 1                                                  /* as caller: em_a's text, its transform is already in it (build 217) */
static DWORD guarded_in(const char *dll, const char *name, FARPROC *cache, int nargs, const DWORD *args)
{
    return guarded_at(dll, name, cache, nargs, args, 0);
}
/* ---- build 109: focus history. Chrome's browser crashed at chrome.dll+c2c3064 (build 108, 21:55:51): ui::InputMethod
 * handed a key to its TextInputClient, and that client had already been freed (0xEF fill). Which window had the
 * keyboard focus, and in what order did activation / focus / show / destroy messages arrive? Each GUI thread gets a
 * WH_CALLWNDPROC hook (in-process, on that thread only) at its first DispatchMessage; activation and focus messages
 * and key / button messages go into a 96-entry ring that the crash report prints ("focus history"), and the first
 * 300 activation / focus messages are also KEXCRASH notes. Records only - nothing is changed. */
typedef struct { DWORD tick, msg, hwnd, wp, lp, ex, tid, atom; } KFEV;
static KFEV g_fev[96]; static volatile LONG g_fev_n;
static DWORD g_fev_tid[32]; static volatile LONG g_fev_ntid;
typedef LONG (WINAPI *T_GWL)(HWND, int); typedef DWORD (WINAPI *T_GCL)(HWND, int);
static T_GWL g_fev_gwl; static T_GCL g_fev_gcl;
static void fev_add(DWORD msg, DWORD hwnd, DWORD wp, DWORD lp)
{
    LONG i = InterlockedIncrement(&g_fev_n) - 1; KFEV *e = &g_fev[i % 96];
    if (!g_fev_gwl) { g_fev_gwl = (T_GWL)(void *)kex_sysproc("USER32.DLL", "GetWindowLongA"); g_fev_gcl = (T_GCL)(void *)kex_sysproc("USER32.DLL", "GetClassLongA"); }
    e->tick = GetTickCount(); e->msg = msg; e->hwnd = hwnd; e->wp = wp; e->lp = lp; e->tid = GetCurrentThreadId();
    e->ex = (g_fev_gwl && hwnd) ? (DWORD)g_fev_gwl((HWND)(ULONG_PTR)hwnd, GWL_EXSTYLE) : 0;
    e->atom = (g_fev_gcl && hwnd) ? (g_fev_gcl((HWND)(ULONG_PTR)hwnd, -32 /* GCW_ATOM */) & 0xFFFF) : 0;
}
static const char *fev_name(DWORD m)
{
    switch (m) {
    case 0x0001: return "WM_CREATE"; case 0x0002: return "WM_DESTROY"; case 0x0006: return "WM_ACTIVATE";
    case 0x0007: return "WM_SETFOCUS"; case 0x0008: return "WM_KILLFOCUS"; case 0x0018: return "WM_SHOWWINDOW";
    case 0x001C: return "WM_ACTIVATEAPP"; case 0x0021: return "WM_MOUSEACTIVATE"; case 0x0086: return "WM_NCACTIVATE";
    case 0x0281: return "WM_IME_SETCONTEXT"; case 0x0100: return "WM_KEYDOWN"; case 0x0101: return "WM_KEYUP";
    case 0x0102: return "WM_CHAR"; case 0x0104: return "WM_SYSKEYDOWN"; case 0x0105: return "WM_SYSKEYUP";
    case 0x0201: return "WM_LBUTTONDOWN"; case 0x0202: return "WM_LBUTTONUP"; case 0x0204: return "WM_RBUTTONDOWN";
    }
    return "message";
}
/* build 113: the hook handles of each thread, passed on to CallNextHookEx (Windows 95/98 use the handle to find
 * the next hook in the chain; build 109-112 passed NULL) */
static HHOOK g_fev_hk[32][2];
static HHOOK fev_my_hook(int which)
{
    DWORD t = GetCurrentThreadId(); LONG i, n = g_fev_ntid;
    for (i = 0; i < n && i < 32; i++) if (g_fev_tid[i] == t) return g_fev_hk[i][which];
    return NULL;
}
/* build 132: a top-level window Windows is moving/sizing right now (between WM_WINDOWPOSCHANGING and ..CHANGED,
 * seen by fev_hook before the window procedure). Measured (Basilisk, WinPosTrace): its compositor thread keeps
 * blitting into the window during the move; Windows 98 does not serialise other threads' drawing against a move
 * (NT does), so a blit that lands between the move's copy of the window pixels and the new visible region leaves
 * stale pixels at the window's old edges - the "smearing" on Restore and drag. Such blits now wait for the move. */
static volatile LONG g_mv_hwnd, g_mv_tick, g_mv_tid;
static LONG g_gct_armed; static void gct_line(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);   /* GdiCallTrace, below */
static LRESULT CALLBACK fev_hook(int code, WPARAM wp, LPARAM lp)
{
    typedef LRESULT (WINAPI *T_CNH)(HHOOK, int, WPARAM, LPARAM);
    static T_CNH cnh;
    if (code >= 0 && lp) {
        const DWORD *c = (const DWORD *)lp;                   /* CWPSTRUCT: lParam, wParam, message, hwnd */
        DWORD m = c[2];
        if (m == WM_WINDOWPOSCHANGING && c[0] && (((const WINDOWPOS *)(ULONG_PTR)c[0])->flags & (SWP_NOMOVE | SWP_NOSIZE)) != (SWP_NOMOVE | SWP_NOSIZE)) {
            InterlockedExchange(&g_mv_tick, (LONG)GetTickCount()); InterlockedExchange(&g_mv_tid, (LONG)GetCurrentThreadId());
            InterlockedExchange(&g_mv_hwnd, (LONG)c[3]);
        } else if (m == WM_WINDOWPOSCHANGED && (LONG)c[3] == g_mv_hwnd) InterlockedExchange(&g_mv_hwnd, 0);
        if ((m == WM_WINDOWPOSCHANGING || m == WM_WINDOWPOSCHANGED) && c[0] && g_gct_armed > 0) {
            const WINDOWPOS *p = (const WINDOWPOS *)(ULONG_PTR)c[0]; DWORD le = GetLastError();
            gct_line(m == WM_WINDOWPOSCHANGING ? "gct MOVE CHANGING (hwnd, flags, x, y)" : "gct MOVE CHANGED (hwnd, flags, x, y)", c[3], p->flags, (DWORD)p->x, (DWORD)p->y);
            SetLastError(le);
        }
        if ((m == 0x0201 || m == 0x0202) && c[3]) {          /* build 115: a button message SENT to a window (the legacy child forwards to the frame) */
            static LONG ns2; DWORD le = GetLastError();
            if (InterlockedIncrement(&ns2) <= 300)
                kex_crashnote(m == 0x0201 ? "click: WM_LBUTTONDOWN sent (window, x|y<<16, tick, wParam)" : "click: WM_LBUTTONUP sent (window, x|y<<16, tick, wParam)",
                              c[3], c[0], GetTickCount(), c[1]);
            SetLastError(le);
        }
        if (m == 0x0002 || m == 0x0006 || m == 0x0007 || m == 0x0008 || m == 0x0018 || m == 0x001C || m == 0x0021 || m == 0x0086 || m == 0x0281) {
            DWORD le = GetLastError();
            fev_add(m, c[3], c[1], c[0]);
            if (m != 0x0002 && m != 0x0018) {
                static LONG nn; char t[96];
                if (InterlockedIncrement(&nn) <= 300) {
                    lstrcpyA(t, "focus: "); lstrcatA(t, fev_name(m)); lstrcatA(t, " (window, wParam, window exstyle, tick)");
                    kex_crashnote(t, c[3], c[1], g_fev[(g_fev_n - 1) % 96].ex, GetTickCount());
                }
            }
            SetLastError(le);
        }
    }
    if (!cnh) cnh = (T_CNH)(void *)kex_sysproc("USER32.DLL", "CallNextHookEx");
    return cnh ? cnh(fev_my_hook(0), code, wp, lp) : 0;
}
/* ---- build 112: WS_EX_NOACTIVATE (0x08000000, Windows 2000+). Windows 98 drops the bit: a window that asked
 * for it still becomes the active window when clicked. On NT a click on such a top-level window does not
 * activate it (programmatic SetActiveWindow / SetForegroundWindow still do). Build 111's focus history: a
 * layered tool window (exstyle 80080080 as Windows 98 reports it) took activation and keyboard focus from
 * Chrome's frame on a click. kexnt remembers every window created with the bit, and a per-thread WH_CBT hook
 * refuses HCBT_ACTIVATE for such a window when the activation comes from the mouse (CBTACTIVATESTRUCT.fMouse),
 * as NT does. Only windows whose creator asked for the bit are affected. */
static volatile LONG g_noact[64]; static volatile LONG g_noact_n;
static void noact_record(DWORD hwnd, DWORD exstyle, DWORD caller)
{
    LONG i;
    if (!hwnd || !(exstyle & 0x08000000UL)) return;
    for (i = 0; i < 64; i++) if (g_noact[i] == 0 || g_noact[i] == (LONG)hwnd) { g_noact[i] = (LONG)hwnd; break; }
    if (i == 64) g_noact[(InterlockedIncrement(&g_noact_n) - 1) & 63] = (LONG)hwnd;
    { static LONG n; if (InterlockedIncrement(&n) <= 40) kex_crashnote("WS_EX_NOACTIVATE window made (window, exstyle asked, caller)", hwnd, exstyle, caller, 0); }
}
static int noact_has(DWORD hwnd) { int i; for (i = 0; i < 64; i++) if (g_noact[i] == (LONG)hwnd) return 1; return 0; }
static LRESULT CALLBACK cbt_hook(int code, WPARAM wp, LPARAM lp)
{
    typedef LRESULT (WINAPI *T_CNH)(HHOOK, int, WPARAM, LPARAM);
    static T_CNH cnh;
    if (code == 5 /* HCBT_ACTIVATE */ && lp && noact_has((DWORD)wp)) {
        const DWORD *a = (const DWORD *)lp;                  /* CBTACTIVATESTRUCT: fMouse, hWndActive */
        if (a[0]) {
            static LONG n; if (InterlockedIncrement(&n) <= 40) kex_crashnote("WS_EX_NOACTIVATE: click activation refused as on NT (window, active window)", (DWORD)wp, a[1], 0, 0);
            return 1;
        }
    }
    if (!cnh) cnh = (T_CNH)(void *)kex_sysproc("USER32.DLL", "CallNextHookEx");
    return cnh ? cnh(fev_my_hook(1), code, wp, lp) : 0;
}

/* build 132: KexNG "WinPosTrace" (DWORD 1): window moves of top-level windows, AFTER the window procedure ran
 * (WH_CALLWNDPROCRET: the WINDOWPOS the program may have changed in WM_WINDOWPOSCHANGING) -> KEXCRASH, first 600.
 * Basilisk investigation: the desktop it uncovers on Restore / drag is not repainted (stale edge lines). */
static HHOOK g_pos_hk[32]; static LONG g_pos_on = -1, g_pos_n;
static volatile LONG g_pos_moving;   /* hwnd between WM_WINDOWPOSCHANGING (after the proc) and WM_WINDOWPOSCHANGED */
static LRESULT CALLBACK pos_hook(int code, WPARAM wp, LPARAM lp)
{
    typedef LRESULT (WINAPI *T_CNH)(HHOOK, int, WPARAM, LPARAM);
    typedef HWND (WINAPI *T_GP)(HWND); typedef LONG (WINAPI *T_GWL)(HWND, int);
    static T_CNH cnh; static T_GP gp; static T_GWL gwl;
    DWORD t = GetCurrentThreadId(); LONG i; HHOOK me = NULL;
    for (i = 0; i < 32; i++) if (g_fev_tid[i] == t) { me = g_pos_hk[i]; break; }
    if (!cnh) { cnh = (T_CNH)(void *)kex_sysproc("USER32.DLL", "CallNextHookEx"); gp = (T_GP)(void *)kex_sysproc("USER32.DLL", "GetParent");
                gwl = (T_GWL)(void *)kex_sysproc("USER32.DLL", "GetWindowLongA"); }
    if (code >= 0 && lp && gwl) {
        const CWPRETSTRUCT *c = (const CWPRETSTRUCT *)lp;
        UINT m = c->message;
        if ((m == WM_WINDOWPOSCHANGING || m == WM_WINDOWPOSCHANGED || m == WM_NCCALCSIZE || m == 0x231 || m == 0x232 ||
             m == WM_SYSCOMMAND || m == WM_ERASEBKGND || m == WM_NCPAINT || m == WM_MOVE || m == WM_SIZE) &&
            !(gwl(c->hwnd, GWL_STYLE) & WS_CHILD) && InterlockedIncrement(&g_pos_n) <= 600) {
            DWORD le = GetLastError();
            if (m == WM_WINDOWPOSCHANGING && c->lParam && !(((const WINDOWPOS *)c->lParam)->flags & SWP_NOMOVE & SWP_NOSIZE))
                InterlockedExchange(&g_pos_moving, (LONG)(ULONG_PTR)c->hwnd);
            if (m == WM_WINDOWPOSCHANGED) InterlockedExchange(&g_pos_moving, 0);
            if ((m == WM_WINDOWPOSCHANGING || m == WM_WINDOWPOSCHANGED) && c->lParam) {
                const WINDOWPOS *p = (const WINDOWPOS *)c->lParam;
                kex_crashnote(m == WM_WINDOWPOSCHANGING ? "winpos: CHANGING after proc (hwnd, flags, x|y<<16, cx|cy<<16)"
                                                        : "winpos: CHANGED (hwnd, flags, x|y<<16, cx|cy<<16)",
                              (DWORD)(ULONG_PTR)c->hwnd, p->flags, (DWORD)(p->x & 0xFFFF) | ((DWORD)p->y << 16), (DWORD)(p->cx & 0xFFFF) | ((DWORD)p->cy << 16));
            } else if (m == WM_NCCALCSIZE && c->lParam) {
                const RECT *r = (const RECT *)c->lParam;           /* rgrc[0] = the new client rect, after the proc */
                kex_crashnote("winpos: NCCALCSIZE result (hwnd, wParam|result<<8, left|top<<16, right|bottom<<16)", (DWORD)(ULONG_PTR)c->hwnd,
                              (DWORD)c->wParam | ((DWORD)c->lResult << 8), (DWORD)(r->left & 0xFFFF) | ((DWORD)r->top << 16), (DWORD)(r->right & 0xFFFF) | ((DWORD)r->bottom << 16));
            } else
                kex_crashnote("winpos: message (hwnd, msg, wParam, result)", (DWORD)(ULONG_PTR)c->hwnd, m, (DWORD)c->wParam, (DWORD)c->lResult);
            SetLastError(le);
        }
    }
    return cnh ? cnh(me, code, wp, lp) : 0;
}
static void pos_trace_thread(LONG slot, DWORD t)
{
    typedef HHOOK (WINAPI *T_SWH)(int, HOOKPROC, HINSTANCE, DWORD);
    if (g_pos_on < 0) {
        HKEY k; DWORD v = 0, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
            if (RegQueryValueExA(k, "WinPosTrace", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 0;
            RegCloseKey(k);
        }
        g_pos_on = v == 1;
    }
    if (g_pos_on == 1) { T_SWH swh = (T_SWH)(void *)kex_sysproc("USER32.DLL", "SetWindowsHookExA"); if (swh) g_pos_hk[slot] = swh(12 /* WH_CALLWNDPROCRET */, pos_hook, NULL, t); }
}

static void fev_thread(void)
{
    DWORD t = GetCurrentThreadId(); LONG i, n = g_fev_ntid;
    for (i = 0; i < n && i < 32; i++) if (g_fev_tid[i] == t) return;
    i = InterlockedIncrement(&g_fev_ntid) - 1;
    if (i >= 32) return;
    g_fev_tid[i] = t;
    {   typedef HHOOK (WINAPI *T_SWH)(int, HOOKPROC, HINSTANCE, DWORD);
        T_SWH swh = (T_SWH)(void *)kex_sysproc("USER32.DLL", "SetWindowsHookExA");
        DWORD le = GetLastError();
        if (swh) { g_fev_hk[i][0] = swh(4 /* WH_CALLWNDPROC */, fev_hook, NULL, t); g_fev_hk[i][1] = swh(5 /* WH_CBT */, cbt_hook, NULL, t); }
        pos_trace_thread(i, t);                                   /* build 132: optional, registry WinPosTrace */
        SetLastError(le);
    }
}
/* crashlog_ext.c: the ring, oldest first; returns how many */
int kex_focus_history(DWORD (*out)[8], int max)
{
    LONG n = g_fev_n, first = n > 96 ? n - 96 : 0, i; int k = 0;
    for (i = first; i < n && k < max; i++, k++) {
        const KFEV *e = &g_fev[i % 96];
        out[k][0] = e->tick; out[k][1] = e->msg; out[k][2] = e->hwnd; out[k][3] = e->wp; out[k][4] = e->lp; out[k][5] = e->ex; out[k][6] = e->tid; out[k][7] = e->atom;
    }
    return k;
}
const char *kex_focus_msgname(DWORD m) { return fev_name(m); }

/* build 132 (WinPosTrace): a frame drawn into a top-level window - does the DC still match the window (origin = the
 * client area's screen position, clip box inside the client)? A stale DC paints where the window no longer is. */
static void pos_check_dc(const char *name, HDC dc)
{
    typedef HWND (WINAPI *T_WFDC)(HDC); typedef BOOL (WINAPI *T_GDO)(HDC, LPPOINT); typedef int (WINAPI *T_GCB)(HDC, LPRECT);
    typedef BOOL (WINAPI *T_CTS)(HWND, LPPOINT); typedef BOOL (WINAPI *T_GCR)(HWND, LPRECT); typedef LONG (WINAPI *T_GWL)(HWND, int);
    static T_WFDC wfdc; static T_GDO gdo; static T_GCB gcb; static T_CTS cts; static T_GCR gcr; static T_GWL gwl; static LONG nok, nbad;
    HWND w; POINT o = {0, 0}, c = {0, 0}; RECT cb, cr; DWORD le;
    if (!wfdc) { wfdc = (T_WFDC)(void *)kex_sysproc("USER32.DLL", "WindowFromDC"); gdo = (T_GDO)(void *)kex_sysproc("GDI32.DLL", "GetDCOrgEx");
                 gcb = (T_GCB)(void *)kex_sysproc("GDI32.DLL", "GetClipBox"); cts = (T_CTS)(void *)kex_sysproc("USER32.DLL", "ClientToScreen");
                 gcr = (T_GCR)(void *)kex_sysproc("USER32.DLL", "GetClientRect"); gwl = (T_GWL)(void *)kex_sysproc("USER32.DLL", "GetWindowLongA"); }
    if (!wfdc || !gdo || !gcb || !cts || !gcr || !gwl || !dc) return;
    le = GetLastError();
    if ((w = wfdc(dc)) != NULL && g_pos_moving == (LONG)(ULONG_PTR)w) {   /* drawn while Windows is moving/sizing it */
        static LONG nm; RECT b = {0, 0, 0, 0}; POINT oo = {0, 0}; gdo(dc, &oo); gcb(dc, &b);
        if (InterlockedIncrement(&nm) <= 60) kex_crashnote("winpos: DRAWN DURING MOVE (hwnd, DC origin x|y<<16, clip right|bottom<<16, call)",
            (DWORD)(ULONG_PTR)w, (DWORD)(oo.x & 0xFFFF) | ((DWORD)oo.y << 16), (DWORD)(b.right & 0xFFFF) | ((DWORD)b.bottom << 16), (DWORD)name[0] | ((DWORD)name[1] << 8));
    }
    if ((w = wfdc(dc)) != NULL && !(gwl(w, GWL_STYLE) & WS_CHILD) && gdo(dc, &o) && cts(w, &c) && gcr(w, &cr) && gcb(dc, &cb) != ERROR) {
        BOOL bad = o.x != c.x || o.y != c.y || cb.right > cr.right || cb.bottom > cr.bottom;
        if (bad ? InterlockedIncrement(&nbad) <= 60 : InterlockedIncrement(&nok) <= 6)
            kex_crashnote(bad ? "winpos: STALE DC drawn into (hwnd, DC origin x|y<<16, client origin x|y<<16, clip right|bottom<<16)"
                              : "winpos: DC matches window (hwnd, DC origin x|y<<16, client origin x|y<<16, clip right|bottom<<16)",
                          (DWORD)(ULONG_PTR)w, (DWORD)(o.x & 0xFFFF) | ((DWORD)o.y << 16), (DWORD)(c.x & 0xFFFF) | ((DWORD)c.y << 16),
                          (DWORD)(cb.right & 0xFFFF) | ((DWORD)cb.bottom << 16));
        if (bad && nbad <= 60) kex_crashnote(name, (DWORD)(ULONG_PTR)dc, (DWORD)(cr.right & 0xFFFF) | ((DWORD)cr.bottom << 16), 0, 0);
    }
    SetLastError(le);
}

/* build 132: KexNG "TextTrace" (DWORD 1): what a program asks GDI to draw / measure as text (first 400 calls) ->
 * KEXCRASH. Basilisk investigation: every UI label lost its last character ("Cu" for "Cut"). */
static LONG g_txt_on = -1, g_txt_n, g_txt_max = 400;   /* KexNG "TextTraceMax" (DWORD): another limit (Outlook 2010: its
                                                          * ribbon used the first 400 calls before the reading pane drew) */
static void txt_init(void)
{
    HKEY k; DWORD v = 0, n = sizeof(v), mx = 0;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
        if (RegQueryValueExA(k, "TextTrace", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 0;
        n = sizeof(mx); if (RegQueryValueExA(k, "TextTraceMax", NULL, NULL, (BYTE *)&mx, &n) == ERROR_SUCCESS && mx) g_txt_max = (LONG)mx;
        RegCloseKey(k);
    }
    g_txt_on = v == 1;
}
/* "text": the UTF-16 string as ASCII ('?' for others), or the glyph indices as hex */
static void txt_note(const char *what, const WCHAR *w, int n, BOOL glyphs, DWORD a, DWORD b, DWORD c)
{
    char t[200]; int i, l;
    if (InterlockedIncrement(&g_txt_n) > g_txt_max) return;
    lstrcpynA(t, what, 60); l = lstrlenA(t); t[l++] = ' '; t[l++] = '"';
    for (i = 0; w && i < n && l < 180; i++) {
        if (glyphs) { static const char hx[] = "0123456789abcdef"; WORD g = w[i]; if (l > 170) break;
            t[l++] = hx[(g >> 12) & 15]; t[l++] = hx[(g >> 8) & 15]; t[l++] = hx[(g >> 4) & 15]; t[l++] = hx[g & 15]; t[l++] = ' '; }
        else t[l++] = (w[i] >= 32 && w[i] < 127) ? (char)w[i] : '?';
    }
    t[l++] = '"'; t[l] = 0;
    kex_crashnote(t, (DWORD)n, a, b, c);
}
static void txt_before(const char *name, const DWORD *args, int nargs)
{
    if (!lstrcmpA(name, "ExtTextOutW") && nargs == 8) {   /* hdc, x, y, options, rect, string, count, dx */
        const RECT *rc = (const RECT *)(ULONG_PTR)args[4]; const INT *dx = (const INT *)(ULONG_PTR)args[7]; int i, sum = 0, n = (int)args[6];
        if (dx && n > 0 && n < 4096 && !IsBadReadPtr(dx, n * sizeof(INT))) for (i = 0; i < n; i++) sum += dx[i];
        txt_note((args[3] & 0x10) ? "text: ExtTextOutW glyphs (count, x|y<<16, options|clipright<<16, sum of dx)" : "text: ExtTextOutW (count, x|y<<16, options|clipright<<16, sum of dx)",
                 (const WCHAR *)(ULONG_PTR)args[5], n, (args[3] & 0x10) != 0, (args[1] & 0xFFFF) | (args[2] << 16),
                 (args[3] & 0xFFFF) | (rc && !IsBadReadPtr(rc, sizeof(RECT)) ? ((DWORD)rc->right << 16) : 0), (DWORD)sum);
        if (dx && n > 0 && n < 4096 && !IsBadReadPtr(dx, n * sizeof(INT))) {   /* the advances themselves */
            char t[200]; int l, k; lstrcpyA(t, "text:   dx"); l = lstrlenA(t);
            for (k = 0; k < n && l < 185; k++) { int v = dx[k]; t[l++] = ' '; if (v < 0) { t[l++] = '-'; v = -v; } if (v >= 100) t[l++] = (char)('0' + v / 100 % 10); if (v >= 10) t[l++] = (char)('0' + v / 10 % 10); t[l++] = (char)('0' + v % 10); }
            t[l] = 0; if (g_txt_n <= g_txt_max) kex_crashnote(t, 0, 0, 0, 0);
        }
        {   typedef int (WINAPI *T_GTF)(HDC, int, LPSTR); typedef BOOL (WINAPI *T_GTM)(HDC, LPTEXTMETRICA);
            T_GTF gtf = (T_GTF)(void *)kex_sysproc("GDI32.DLL", "GetTextFaceA"); T_GTM gtm = (T_GTM)(void *)kex_sysproc("GDI32.DLL", "GetTextMetricsA");
            char face[64] = "", t[100]; TEXTMETRICA tm; memset(&tm, 0, sizeof(tm));
            if (gtf) gtf((HDC)(ULONG_PTR)args[0], sizeof(face), face);
            if (gtm) gtm((HDC)(ULONG_PTR)args[0], &tm);
            lstrcpyA(t, "text:   font (height, avg width, pitch|family, charset) "); lstrcatA(t, face);
            if (g_txt_n <= g_txt_max) kex_crashnote(t, (DWORD)tm.tmHeight, (DWORD)tm.tmAveCharWidth, tm.tmPitchAndFamily, tm.tmCharSet);
        }
    }
}
static void txt_after(const char *name, const DWORD *args, int nargs, DWORD r)
{
    if (!lstrcmpA(name, "GetTextExtentPoint32W") && nargs == 4 && r) {
        const SIZE *sz = (const SIZE *)(ULONG_PTR)args[3];
        txt_note("text: GetTextExtentPoint32W (count, cx, cy, -)", (const WCHAR *)(ULONG_PTR)args[1], (int)args[2], FALSE, sz ? (DWORD)sz->cx : 0, sz ? (DWORD)sz->cy : 0, 0);
    } else if (!lstrcmpA(name, "GetTextExtentExPointW") && nargs == 7 && r) {   /* hdc, str, n, max, fit*, dx*, size* */
        const INT *fit = (const INT *)(ULONG_PTR)args[4]; const SIZE *sz = (const SIZE *)(ULONG_PTR)args[6];
        txt_note("text: GetTextExtentExPointW (count, max, fit, cx)", (const WCHAR *)(ULONG_PTR)args[1], (int)args[2], FALSE, args[3], fit ? (DWORD)*fit : 0xFFFFFFFF, sz ? (DWORD)sz->cx : 0);
    }
}

/* build 132: KexNG "DrawTrace" (DWORD 1): classic-theme drawing calls that touch the top 32 pixels of their target
 * (title bar investigation, Basilisk) -> KEXCRASH, first 500: call, target (window / memory bitmap WxH), rect, extra. */
static LONG g_drw_on = -1, g_drw_n;
static void drw_note(const char *name, const DWORD *a, int nargs)
{
    typedef DWORD (WINAPI *T_GOT)(HGDIOBJ); typedef HGDIOBJ (WINAPI *T_GCO)(HDC, UINT); typedef int (WINAPI *T_GOA)(HGDIOBJ, int, LPVOID);
    typedef HWND (WINAPI *T_WFDC)(HDC);
    static T_GOT got; static T_GCO gco; static T_GOA goa; static T_WFDC wfdc;
    HDC dc; int x = 0, y = 0, w = 0, h = 0; DWORD extra = 0; const RECT *rc = NULL; char t[160], *p; DWORD kind; BITMAP bm;
    if (!got) { got = (T_GOT)(void *)kex_sysproc("GDI32.DLL", "GetObjectType"); gco = (T_GCO)(void *)kex_sysproc("GDI32.DLL", "GetCurrentObject");
                goa = (T_GOA)(void *)kex_sysproc("GDI32.DLL", "GetObjectA"); wfdc = (T_WFDC)(void *)kex_sysproc("USER32.DLL", "WindowFromDC"); }
    if (!got || !gco || !goa || !wfdc) return;
    if (!lstrcmpA(name, "DrawCaption")) { dc = (HDC)(ULONG_PTR)a[1]; rc = (const RECT *)(ULONG_PTR)a[2]; extra = a[3]; }
    else if (!lstrcmpA(name, "DrawFrameControl") || !lstrcmpA(name, "DrawEdge")) { dc = (HDC)(ULONG_PTR)a[0]; rc = (const RECT *)(ULONG_PTR)a[1]; extra = a[2] | (a[3] << 16); }
    else if (!lstrcmpA(name, "FillRect")) { dc = (HDC)(ULONG_PTR)a[0]; rc = (const RECT *)(ULONG_PTR)a[1]; extra = a[2]; }
    else { dc = (HDC)(ULONG_PTR)a[0]; x = (int)a[1]; y = (int)a[2]; w = (int)a[3]; h = (int)a[4];
           extra = !lstrcmpA(name, "PatBlt") ? a[5] : !lstrcmpA(name, "BitBlt") ? a[8] : !lstrcmpA(name, "StretchBlt") ? a[10] : a[nargs - 1]; }
    if (rc) { if (IsBadReadPtr(rc, sizeof(RECT))) return; x = rc->left; y = rc->top; w = rc->right - rc->left; h = rc->bottom - rc->top; }
    if (y >= 32) return;
    if (InterlockedIncrement(&g_drw_n) > 500) return;
    kind = got(dc);
    lstrcpyA(t, "draw: "); lstrcatA(t, name);
    p = t + lstrlenA(t);
    if (kind == OBJ_MEMDC) { HGDIOBJ b = gco(dc, OBJ_BITMAP); memset(&bm, 0, sizeof(bm)); if (b) goa(b, sizeof(bm), &bm);
        lstrcpyA(p, " -> memory bitmap (x|y<<16, w|h<<16, extra, bitmap w|h<<16)");
        kex_crashnote(t, (DWORD)(x & 0xFFFF) | ((DWORD)y << 16), (DWORD)(w & 0xFFFF) | ((DWORD)h << 16), extra, (DWORD)(bm.bmWidth & 0xFFFF) | ((DWORD)bm.bmHeight << 16));
    } else {
        lstrcpyA(p, " -> window DC (x|y<<16, w|h<<16, extra, hwnd)");
        kex_crashnote(t, (DWORD)(x & 0xFFFF) | ((DWORD)y << 16), (DWORD)(w & 0xFFFF) | ((DWORD)h << 16), extra, (DWORD)(ULONG_PTR)wfdc(dc));
    }
}

/* build 164: KexNG "GdiFailTrace" (DWORD 1): drawing calls that FAILED -> KEXCRASH (first 600, 40 per function): the
 * call, its first four arguments and GetLastError. Diagnostic only (Basilisk's cairo content path, html5test). */
static LONG g_gft_on = -1, g_gft_n;
static const struct { const char *n; DWORD fail; } g_gft[] = {
    { "ExtTextOutW", 0 }, { "ExtTextOutA", 0 }, { "BitBlt", 0 }, { "StretchBlt", 0 }, { "StretchDIBits", 0 },
    { "SetDIBitsToDevice", 0 }, { "PatBlt", 0 }, { "SelectClipRgn", 0 }, { "ExtSelectClipRgn", 0 }, { "IntersectClipRect", 0 },
    { "ExcludeClipRect", 0 }, { "GetClipBox", 0 }, { "SaveDC", 0 }, { "RestoreDC", 0 }, { "SetWorldTransform", 0 },
    { "ModifyWorldTransform", 0 }, { "GetWorldTransform", 0 }, { "SetGraphicsMode", 0 }, { "CreateDIBSection", 0 },
    { "CreateCompatibleDC", 0 }, { "CreateCompatibleBitmap", 0 }, { "SelectObject", 0 }, { "ExtCreateRegion", 0 },
    { "CreateRectRgn", 0 }, { "CombineRgn", 0 }, { "FillRgn", 0 }, { "FillRect", 0 }, { "Polygon", 0 }, { "PolyBezier", 0 },
    { "GetGlyphOutlineW", GDI_ERROR }, { "GetGlyphIndicesW", GDI_ERROR }, { "GetFontData", GDI_ERROR }, { "SetViewportOrgEx", 0 },
    { "SetWindowOrgEx", 0 }, { "OffsetViewportOrgEx", 0 }, { "GetDIBits", 0 }, { "SetDIBits", 0 }, { "GetTextMetricsW", 0 },
    { "GetCharWidthI", 0 }, { "GetCharABCWidthsI", 0 }, { "CreateFontIndirectW", 0 }, { "SetTextAlign", GDI_ERROR },
    { "SetTextColor", CLR_INVALID }, { "SetBkMode", 0 }, { "SetMapMode", 0 }, { "GetObjectW", 0 }, { "GetObjectA", 0 },
};
static LONG g_gft_cnt[sizeof(g_gft) / sizeof(g_gft[0])];
static void gft_check(const char *name, const DWORD *args, int nargs, DWORD r)
{
    int i;
    if (g_gft_on < 0) {
        HKEY k; DWORD v = 0, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
            if (RegQueryValueExA(k, "GdiFailTrace", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 0;
            RegCloseKey(k);
        }
        g_gft_on = v == 1;
    }
    if (g_gft_on != 1) return;
    for (i = 0; i < (int)(sizeof(g_gft) / sizeof(g_gft[0])); i++) if (!lstrcmpA(name, g_gft[i].n)) break;
    if (i == (int)(sizeof(g_gft) / sizeof(g_gft[0])) || r != g_gft[i].fail) return;
    if ((!lstrcmpA(name, "StretchDIBits") || !lstrcmpA(name, "SetDIBitsToDevice")) && nargs >= 9 && args[4] == 0) return;   /* 0 lines asked */
    if (InterlockedIncrement(&g_gft_cnt[i]) > 40 || InterlockedIncrement(&g_gft_n) > 600) return;
    {   DWORD le = GetLastError(); char t[96];
        lstrcpyA(t, "gdifail: "); lstrcatA(t, name); lstrcatA(t, " failed (arg1, arg2, arg3, GetLastError)");
        kex_crashnote(t, nargs > 0 && args ? args[0] : 0, nargs > 1 && args ? args[1] : 0, nargs > 2 && args ? args[2] : 0, le);
        if (nargs > 3 && args) kex_crashnote("gdifail:   arg4..arg7", args[3], nargs > 4 ? args[4] : 0, nargs > 5 ? args[5] : 0, nargs > 6 ? args[6] : 0);
        SetLastError(le);
    }
}

/* build 164: KexNG "GdiCallTrace" (DWORD 1): while the file C:\GT.ON exists (looked for every 250 ms), every guarded
 * GDI32/USER32 call -> C:\GCT_<pid>.LOG (first 300000): name, result, first six arguments; for clip-region calls the region's box and
 * the DC's clip box afterwards. Diagnostic only (Basilisk content painting). */
static LONG g_gct_on = -1, g_gct_n, g_gct_armed; static DWORD g_gct_tick; static volatile DWORD g_gct_dcw[8][2];
static HANDLE g_gct_f = INVALID_HANDLE_VALUE; static volatile LONG g_gct_lk;
static void gct_put(char *b, int *l, const char *s) { while (*s && *l < 250) b[(*l)++] = *s++; }
static void gct_hex(char *b, int *l, DWORD v) { int i; for (i = 28; i >= 0; i -= 4) b[(*l)++] = "0123456789abcdef"[(v >> i) & 15]; }
static void gct_line(const char *what, DWORD a, DWORD b, DWORD c, DWORD d)   /* own file: KEXCRASH stops at 1200 notes */
{
    char t[320]; int l = 0; DWORD w;
    if (g_gct_f == INVALID_HANDLE_VALUE) {
        char fn[40]; int k = 0; lstrcpyA(fn, "C:\\GCT_"); k = lstrlenA(fn); gct_hex(fn, &k, GetCurrentProcessId()); fn[k] = 0; lstrcatA(fn, ".LOG");
        g_gct_f = CreateFileA(fn, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, 0, NULL);
        if (g_gct_f == INVALID_HANDLE_VALUE) return;
        SetFilePointer(g_gct_f, 0, NULL, FILE_END);
    }
    gct_hex(t, &l, GetTickCount()); t[l++] = ' '; gct_hex(t, &l, GetCurrentThreadId()); t[l++] = ' ';
    gct_put(t, &l, what); t[l++] = ' '; gct_hex(t, &l, a); t[l++] = ' '; gct_hex(t, &l, b); t[l++] = ' '; gct_hex(t, &l, c); t[l++] = ' '; gct_hex(t, &l, d);
    t[l++] = '\r'; t[l++] = '\n';
    kex_spin_acquire(&g_gct_lk);
    WriteFile(g_gct_f, t, (DWORD)l, &w, NULL);
    InterlockedExchange(&g_gct_lk, 0);
}
/* GdiCallTrace=1 also dumps, for a BitBlt between DIB sections, the source and (after the call) the destination
 * bitmap as C:\GCTD\<seq>S.BMP / <seq>D.BMP (first 120 dumps; the folder must exist) */
static LONG g_gct_dumps;
static void gct_dump(HDC dc, DWORD seq, char tag)
{
    typedef HGDIOBJ (WINAPI *T_GCO)(HDC, UINT); typedef int (WINAPI *T_GOA)(HGDIOBJ, int, LPVOID); typedef DWORD (WINAPI *T_GOT)(HGDIOBJ);
    static T_GCO gco; static T_GOA goa; static T_GOT got; DIBSECTION ds; HGDIOBJ b; char fn[40]; int k; HANDLE f; DWORD w, sz, stride;
    BITMAPFILEHEADER fh; BITMAPINFOHEADER ih;
    if (!gco) { gco = (T_GCO)(void *)kex_sysproc("GDI32.DLL", "GetCurrentObject"); goa = (T_GOA)(void *)kex_sysproc("GDI32.DLL", "GetObjectA");
                got = (T_GOT)(void *)kex_sysproc("GDI32.DLL", "GetObjectType"); }
    if (!gco || !goa || !got || got(dc) != OBJ_MEMDC) return;
    b = gco(dc, OBJ_BITMAP); memset(&ds, 0, sizeof(ds));
    if (!b || goa(b, sizeof(ds), &ds) != sizeof(ds) || !ds.dsBm.bmBits || ds.dsBm.bmBitsPixel != 32) return;
    stride = (DWORD)ds.dsBm.bmWidthBytes; sz = stride * (DWORD)ds.dsBm.bmHeight;
    if (IsBadReadPtr(ds.dsBm.bmBits, sz) || InterlockedIncrement(&g_gct_dumps) > 120) return;
    lstrcpyA(fn, "C:\\GCTD\\"); k = lstrlenA(fn); gct_hex(fn, &k, seq); fn[k++] = tag; fn[k] = 0; lstrcatA(fn, ".BMP");
    f = CreateFileA(fn, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); if (f == INVALID_HANDLE_VALUE) return;
    memset(&fh, 0, sizeof(fh)); memset(&ih, 0, sizeof(ih));
    fh.bfType = 0x4D42; fh.bfOffBits = sizeof(fh) + sizeof(ih); fh.bfSize = fh.bfOffBits + sz;
    ih.biSize = sizeof(ih); ih.biWidth = ds.dsBm.bmWidth; ih.biPlanes = 1; ih.biBitCount = 32; ih.biCompression = BI_RGB;
    ih.biHeight = ds.dsBmih.biHeight < 0 ? -ds.dsBm.bmHeight : ds.dsBm.bmHeight;   /* same row order as the DIB */
    WriteFile(f, &fh, sizeof(fh), &w, NULL); WriteFile(f, &ih, sizeof(ih), &w, NULL); WriteFile(f, ds.dsBm.bmBits, sz, &w, NULL);
    CloseHandle(f);
}
/* a LOGFONT: face, height, weight, charset | pitch and family << 8 | quality << 16 | italic << 24, extra */
static void gct_font(const char *what, const void *lf, int wide, DWORD extra)
{
    char t[120]; const BYTE *b = (const BYTE *)lf; int i, l;
    if (!lf || IsBadReadPtr(lf, wide ? sizeof(LOGFONTW) : sizeof(LOGFONTA))) return;
    lstrcpyA(t, "gct   "); lstrcatA(t, what); lstrcatA(t, " '"); l = lstrlenA(t);
    for (i = 0; i < 31; i++) { WCHAR c = wide ? ((const LOGFONTW *)lf)->lfFaceName[i] : ((const BYTE *)((const LOGFONTA *)lf)->lfFaceName)[i]; if (!c) break; t[l++] = c > 31 && c < 127 ? (char)c : '?'; }
    t[l++] = '\''; t[l] = 0;
    gct_line(t, *(const DWORD *)b, *(const DWORD *)(b + 16), b[23] | b[27] << 8 | b[26] << 16 | (DWORD)b[20] << 24, extra);
}
static void gct_note(const char *name, const DWORD *a, int nargs, DWORD r, DWORD caller)
{
    typedef int (WINAPI *T_GRB)(HRGN, LPRECT); typedef int (WINAPI *T_GCB)(HDC, LPRECT);
    static T_GRB grb; static T_GCB gcb; char t[160]; int i;
    if (g_gct_on < 0) {
        HKEY k; DWORD v = 0, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
            if (RegQueryValueExA(k, "GdiCallTrace", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 0;
            RegCloseKey(k);
        }
        g_gct_on = v == 1;
    }
    if (g_gct_on != 1) return;
    if (GetTickCount() - g_gct_tick > 250) { g_gct_tick = GetTickCount(); g_gct_armed = GetFileAttributesA("C:\\GT.ON") != INVALID_FILE_ATTRIBUTES; }
    if (!g_gct_armed || InterlockedIncrement(&g_gct_n) > 300000) return;
    if (!grb) { grb = (T_GRB)(void *)kex_sysproc("GDI32.DLL", "GetRgnBox"); gcb = (T_GCB)(void *)kex_sysproc("GDI32.DLL", "GetClipBox"); }
    lstrcpyA(t, "gct "); lstrcatA(t, name); lstrcatA(t, " = (r, a1, a2, a3)");
    gct_line(t, r, nargs > 0 && a ? a[0] : 0, nargs > 1 && a ? a[1] : 0, nargs > 2 && a ? a[2] : 0);
    if (nargs > 3 && a) gct_line("gct   a4..a7", a[3], nargs > 4 ? a[4] : 0, nargs > 5 ? a[5] : 0, nargs > 6 ? a[6] : 0);
    if (nargs > 7 && a) gct_line("gct   a8..a11 / caller", a[7], nargs > 8 ? a[8] : 0, nargs > 9 ? a[9] : 0, caller);
    {   unsigned short cw = 0; static unsigned short last_cw[8]; static DWORD last_tid[8]; int i, slot = -1;   /* per thread, 8 threads */
        __asm__ __volatile__("fnstcw %0" : "=m"(cw));
        for (i = 0; i < 8 && slot < 0; i++) if (last_tid[i] == GetCurrentThreadId()) slot = i;
        for (i = 0; i < 8 && slot < 0; i++) if (!last_tid[i]) { slot = i; last_tid[i] = GetCurrentThreadId(); last_cw[i] = 0xFFFF; }
        if (slot >= 0 && last_cw[slot] != cw) { gct_line("gct   FPU control word changed (thread, old, new, caller)", GetCurrentThreadId(), last_cw[slot], cw, caller); last_cw[slot] = cw; }
    }
    if (a && nargs == 1 && name[0] == 'C' && (!lstrcmpA(name, "CreateFontIndirectW") || !lstrcmpA(name, "CreateFontIndirectA"))) gct_font("asked for", (const void *)(ULONG_PTR)a[0], name[18] == 'W', r);
    if (a && nargs == 5 && name[0] == 'E' && (!lstrcmpA(name, "EnumFontFamiliesExW") || !lstrcmpA(name, "EnumFontFamiliesExA"))) gct_font("enumerated", (const void *)(ULONG_PTR)a[1], name[18] == 'W', r);
    if (a && nargs == 3 && !lstrcmpA(name, "FillRect")) {
        const RECT *pr = (const RECT *)(ULONG_PTR)a[1];
        if (pr && !IsBadReadPtr(pr, sizeof(RECT))) gct_line("gct   FillRect rect l t r b", (DWORD)pr->left, (DWORD)pr->top, (DWORD)pr->right, (DWORD)pr->bottom);
    }
    if (a && ((nargs == 3 && !lstrcmpA(name, "InvalidateRect")) || (nargs == 2 && !lstrcmpA(name, "BeginPaint")))) {   /* build 215 */
        const RECT *pr = (const RECT *)(ULONG_PTR)a[1]; if (pr && nargs == 2) pr = (const RECT *)((const BYTE *)pr + 8);        /* PAINTSTRUCT.rcPaint */
        if (pr && !IsBadReadPtr(pr, sizeof(RECT))) gct_line(nargs == 3 ? "gct   InvalidateRect rect l t r b" : "gct   BeginPaint rcPaint l t r b", (DWORD)pr->left, (DWORD)pr->top, (DWORD)pr->right, (DWORD)pr->bottom);
    }
    if (a && nargs == 1 && !lstrcmpA(name, "CreateRectRgnIndirect")) {
        const RECT *pr = (const RECT *)(ULONG_PTR)a[0]; if (pr && !IsBadReadPtr(pr, sizeof(RECT))) gct_line("gct   CreateRectRgnIndirect rect l t r b", (DWORD)pr->left, (DWORD)pr->top, (DWORD)pr->right, (DWORD)pr->bottom);
    }
    if (a && nargs == 3 && !lstrcmpA(name, "InvalidateRgn") && a[1]) { RECT q; if (grb((HRGN)(ULONG_PTR)a[1], &q)) gct_line("gct   InvalidateRgn box l t r b", (DWORD)q.left, (DWORD)q.top, (DWORD)q.right, (DWORD)q.bottom); }
    if (a && nargs == 3 && !lstrcmpA(name, "Polyline")) {
        const POINT *q = (const POINT *)(ULONG_PTR)a[1]; int n = (int)a[2];
        if (n > 1 && n < 64 && !IsBadReadPtr(q, n * sizeof(POINT))) gct_line("gct   Polyline first x y, last x y", (DWORD)q[0].x, (DWORD)q[0].y, (DWORD)q[n - 1].x, (DWORD)q[n - 1].y);
    }
    if (a && nargs == 3 && !lstrcmpA(name, "ExtCreateRegion")) {
        const RGNDATA *d = (const RGNDATA *)(ULONG_PTR)a[2]; DWORD k;
        if (d && !IsBadReadPtr(d, sizeof(RGNDATAHEADER)) && d->rdh.nCount < 64 && !IsBadReadPtr(d, sizeof(RGNDATAHEADER) + d->rdh.nCount * sizeof(RECT)))
            for (k = 0; k < d->rdh.nCount; k++) { const RECT *q = (const RECT *)d->Buffer + k; gct_line("gct   region rect l t r b", (DWORD)q->left, (DWORD)q->top, (DWORD)q->right, (DWORD)q->bottom); }
    }
    if (a && nargs == 1 && !lstrcmpA(name, "GetDC") && r) {   /* remember which window a GetDC DC belongs to (8 slots) */
        static LONG k; LONG j = InterlockedIncrement(&k) & 7; g_gct_dcw[j][0] = r; g_gct_dcw[j][1] = a[0];
    }
    if (a && ((nargs == 9 && !lstrcmpA(name, "BitBlt")) || (nargs == 13 && !lstrcmpA(name, "StretchDIBits")))) {   /* window DC: its origin vs the window now */
        typedef HWND (WINAPI *T_WFDC)(HDC); typedef BOOL (WINAPI *T_GDO)(HDC, LPPOINT); typedef BOOL (WINAPI *T_C2S)(HWND, LPPOINT);
        typedef BOOL (WINAPI *T_GWR)(HWND, LPRECT);
        static T_WFDC wfdc; static T_GDO gdo; static T_C2S c2s; static T_GWR gwr; HWND w = NULL; POINT o = { 0, 0 }, c = { 0, 0 }; RECT cb, wr; int j;
        if (!wfdc) { wfdc = (T_WFDC)(void *)kex_sysproc("USER32.DLL", "WindowFromDC"); gdo = (T_GDO)(void *)kex_sysproc("GDI32.DLL", "GetDCOrgEx");
                     c2s = (T_C2S)(void *)kex_sysproc("USER32.DLL", "ClientToScreen"); gwr = (T_GWR)(void *)kex_sysproc("USER32.DLL", "GetWindowRect"); }
        for (j = 0; j < 8; j++) if (g_gct_dcw[j][0] == a[0]) w = (HWND)(ULONG_PTR)g_gct_dcw[j][1];
        if (w && wfdc && gdo && c2s && gwr && gcb) {
            HWND f = wfdc((HDC)(ULONG_PTR)a[0]); gdo((HDC)(ULONG_PTR)a[0], &o); c2s(w, &c); gcb((HDC)(ULONG_PTR)a[0], &cb); gwr(w, &wr);
            gct_line(o.x == c.x && o.y == c.y ? "gct   wdc origin x|y<<16 = client origin; WindowFromDC, hwnd" : "gct   wdc origin x|y<<16 STALE vs client origin x|y<<16; WindowFromDC, hwnd",
                     (DWORD)(o.x & 0xFFFF) | ((DWORD)o.y << 16), (DWORD)(c.x & 0xFFFF) | ((DWORD)c.y << 16), (DWORD)(ULONG_PTR)f, (DWORD)(ULONG_PTR)w);
            gct_line("gct   wdc clip box l t r b", (DWORD)cb.left, (DWORD)cb.top, (DWORD)cb.right, (DWORD)cb.bottom);
            gct_line("gct   wdc window rect l t r b", (DWORD)wr.left, (DWORD)wr.top, (DWORD)wr.right, (DWORD)wr.bottom);
        }
    }
    if (a && nargs == 9 && !lstrcmpA(name, "BitBlt")) {
        DWORD seq = (DWORD)g_gct_n; gct_line("gct   dump seq", seq, 0, 0, 0);
        gct_dump((HDC)(ULONG_PTR)a[5], seq, 'S'); gct_dump((HDC)(ULONG_PTR)a[0], seq, 'D');
    }
    if (a && grb && gcb && (!lstrcmpA(name, "SelectClipRgn") || !lstrcmpA(name, "ExtSelectClipRgn") || !lstrcmpA(name, "ExtCreateRegion") ||
                            !lstrcmpA(name, "CombineRgn") || !lstrcmpA(name, "IntersectClipRect") || !lstrcmpA(name, "GetClipBox") ||
                            !lstrcmpA(name, "RestoreDC") || !lstrcmpA(name, "SetViewportOrgEx") || !lstrcmpA(name, "SetWindowOrgEx"))) {
        RECT rb = { 0, 0, 0, 0 }, cb = { 0, 0, 0, 0 }; int k1 = 0, k2;
        HRGN h = !lstrcmpA(name, "ExtCreateRegion") ? (HRGN)(ULONG_PTR)r : !lstrcmpA(name, "CombineRgn") ? (HRGN)(ULONG_PTR)a[0] :
                 (!lstrcmpA(name, "SelectClipRgn") || !lstrcmpA(name, "ExtSelectClipRgn")) ? (HRGN)(ULONG_PTR)a[1] : NULL;
        HDC dc = (!lstrcmpA(name, "ExtCreateRegion") || !lstrcmpA(name, "CombineRgn")) ? NULL : (HDC)(ULONG_PTR)a[0];
        if (h) k1 = grb(h, &rb);
        k2 = dc ? gcb(dc, &cb) : 0;
        gct_line("gct   region box l|t<<16 r|b<<16 kind, clip box l|t<<16 r|b<<16 kind",
                      (DWORD)(rb.left & 0xFFFF) | ((DWORD)rb.top << 16), (DWORD)(rb.right & 0xFFFF) | ((DWORD)rb.bottom << 16) , (DWORD)k1 | ((DWORD)k2 << 8),
                      dc ? ((DWORD)(cb.left & 0xFFFF) | ((DWORD)cb.top << 16)) ^ 0 : 0);
        if (dc) gct_line("gct   clip box r|b<<16", (DWORD)(cb.right & 0xFFFF) | ((DWORD)cb.bottom << 16), 0, 0, 0);
    }
    (void)i;
}

/* build 164: 16-bit coordinate clamp (see guarded_at) */
static int r16_out(int v) { return v > 32767 || v < -32767; }
static int r16(int v) { return v > 32767 ? 32767 : v < -32767 ? -32767 : v; }

/* build 217: a window origin beyond 16 bits. Windows 98 keeps the low 16 bits and draws rightly all the same, because it takes the
 * program's coordinates modulo 65536 too (probes/bigorg.c); only what it answers is short of the high part: GetWindowOrgEx, GetClipBox,
 * DPtoLP. Publisher 2010 prints pictures after SetWindowOrgEx(69900, 69150); its GDI+ asked for the origin, got (4364, 3614), found
 * the picture outside the clip box and drew nothing. kexnt remembers the origins it was given and completes the answers. The low words
 * alone do not tell 0, 65536 from 0, 0, so an entry also knows how many times the DC was saved when it was set: the deepest one counts,
 * RestoreDC drops those below it, ReleaseDC and EndPaint all of them (bo_after). */
typedef struct { volatile DWORD dc; int x, y, depth; } BIGORG;
static BIGORG g_bo[32]; static volatile LONG g_bo_any, g_bo_next;
static int bo_depth(DWORD dc)                                       /* the number SaveDC would answer now */
{
    typedef int (WINAPI *T_S)(HDC); typedef BOOL (WINAPI *T_R)(HDC, int); static T_S sv; static T_R rs; int d;
    if (!rs) { sv = (T_S)(void *)kex_sysproc("GDI32.DLL", "SaveDC"); rs = (T_R)(void *)kex_sysproc("GDI32.DLL", "RestoreDC"); }
    d = sv && rs ? sv((HDC)(ULONG_PTR)dc) : 0; if (d) rs((HDC)(ULONG_PTR)dc, -1);
    return d;
}
static int bo_find(DWORD dc) { int i, b = -1; for (i = 0; i < 32; i++) if (dc && g_bo[i].dc == dc && (b < 0 || g_bo[i].depth > g_bo[b].depth)) b = i; return b; }
static void bo_set(DWORD dc, int x, int y)
{
    int i, others = 0, at = -1, big = x != (short)x || y != (short)y, d;
    if (!big && bo_find(dc) < 0) return;
    d = bo_depth(dc);
    for (i = 0; i < 32; i++) if (g_bo[i].dc == dc) { if (g_bo[i].depth == d) at = i; else if (g_bo[i].depth > d) g_bo[i].dc = 0; else others = 1; }
    if (!big && !others) { if (at >= 0) g_bo[at].dc = 0; return; }
    if (at < 0) for (i = 0; i < 32; i++) if (!g_bo[i].dc) { at = i; break; }
    if (at < 0) at = (int)(InterlockedIncrement(&g_bo_next) & 31);
    g_bo[at].dc = 0; g_bo[at].x = x; g_bo[at].y = y; g_bo[at].depth = d; g_bo[at].dc = dc; g_bo_any = 1;
}
static void bo_gone(DWORD dc) { int i; for (i = 0; i < 32; i++) if (g_bo[i].dc == dc) g_bo[i].dc = 0; }
/* after RestoreDC, ReleaseDC, EndPaint: a window or class with its own DC keeps the origin */
static void bo_after(const char *name, int nargs, const DWORD *args)
{
    typedef DWORD (WINAPI *T)(HWND, int); static T gcl; DWORD dc; int i, d;
    if (nargs != 2) return;
    if (name[0] == 'R' && !lstrcmpA(name, "RestoreDC")) {
        if (bo_find(args[0]) < 0) return;
        d = bo_depth(args[0]); for (i = 0; i < 32; i++) if (g_bo[i].dc == args[0] && g_bo[i].depth > d) g_bo[i].dc = 0;
        return;
    }
    if (name[0] == 'R' && !lstrcmpA(name, "ReleaseDC")) dc = args[1];
    else if (name[0] == 'E' && !lstrcmpA(name, "EndPaint") && args[1] && !IsBadReadPtr((const void *)(ULONG_PTR)args[1], sizeof(PAINTSTRUCT))) dc = (DWORD)(ULONG_PTR)((const PAINTSTRUCT *)(ULONG_PTR)args[1])->hdc;
    else return;
    if (bo_find(dc) < 0) return;
    if (!gcl) gcl = (T)(void *)kex_sysproc("USER32.DLL", "GetClassLongA");
    if (!args[0] || !gcl || !(gcl((HWND)(ULONG_PTR)args[0], GCL_STYLE) & (CS_OWNDC | CS_CLASSDC))) bo_gone(dc);
}
/* the origin Windows 98 has (o) and the high part that is missing from it (hi, multiples of 65536) */
static int bo_high(DWORD dc, POINT *o, POINT *hi)
{
    typedef BOOL (WINAPI *T)(HDC, LPPOINT); static T f; int i, k, d;
    if ((i = bo_find(dc)) < 0) return 0;
    if (!f) f = (T)(void *)kex_sysproc("GDI32.DLL", "GetWindowOrgEx");
    if (!f || !f((HDC)(ULONG_PTR)dc, o)) return 0;
    o->x = (short)o->x; o->y = (short)o->y;                         /* already whole when another kexnt answers below (kextest has its own copy) */
    hi->x = g_bo[i].x - o->x; hi->y = g_bo[i].y - o->y;
    if (((hi->x | hi->y) & 0xFFFF) && g_bo[i].depth > 1) {          /* a RestoreDC that did not come through here (a Windows DLL's): drop what was set below it */
        d = bo_depth(dc); for (k = 0; k < 32; k++) if (g_bo[k].dc == dc && g_bo[k].depth > d) g_bo[k].dc = 0;
        if ((i = bo_find(dc)) < 0) return 0;
        hi->x = g_bo[i].x - o->x; hi->y = g_bo[i].y - o->y;
    }
    return !(hi->x & 0xFFFF) && !(hi->y & 0xFFFF) && (hi->x || hi->y);       /* else the origin was changed past kexnt */
}
static int bo_near(int v, int o, int hi) { return o + hi + (short)(v - o); }          /* the value of v modulo 65536 that is closest to the full origin */
static int bo_cut(int v, int o, int hi)                                                /* a coordinate for Windows 98, not farther than 32767 from the origin */
{
    int lo = o - 32767 < -32767 ? -32767 : o - 32767, up = o + 32767 > 32767 ? 32767 : o + 32767;
    v -= hi;
    return v < lo ? lo : v > up ? up : v;
}
/* 1 = 4 ints at args[0], 2 = 4 ints at args[1], 3 = RECT * at args[0], 4 = RECT * at args[1], 5 = ExtCreateRegion */
static int rect16_kind(const char *name, int nargs)
{
    switch (name[0]) {
    case 'C': if (nargs == 4 && !lstrcmpA(name, "CreateRectRgn")) return 1;
              if (nargs == 1 && !lstrcmpA(name, "CreateRectRgnIndirect")) return 3; break;
    case 'S': if (nargs == 5 && !lstrcmpA(name, "SetRectRgn")) return 2; break;
    case 'I': if (nargs == 5 && !lstrcmpA(name, "IntersectClipRect")) return 2; break;
    case 'E': if (nargs == 5 && !lstrcmpA(name, "ExcludeClipRect")) return 2;
              if (nargs == 3 && !lstrcmpA(name, "ExtCreateRegion")) return 5; break;
    case 'F': if (nargs == 3 && !lstrcmpA(name, "FillRect")) return 4; break;
    }
    return 0;
}

/* build 165: a cache DC used after ReleaseDC. Windows 98 has a handful of cached window DCs shared by every program
 * and does not reset a cached DC's clipping when it hands it out again (NT resets the DC state). Cairo (Basilisk / Mypal
 * compositor thread: WinCompositorWidget::EndRemoteDrawing releases the window DC, then cairo_surface_finish restores
 * the "initial clip" on the same handle: SelectClipRgn(NULL) + IntersectClipRect(saved clip box), GdiCallTrace
 * measured) changes the clip of a DC that the next user already owns or will get: Explorer painting the desktop, the
 * program's own BeginPaint. Their paint is clipped away while Windows counts the area as painted - stale copies of the
 * window stay on the desktop after a move ("smearing"), parts of the window are never repainted. With off-main-thread
 * compositing switched off (no release-then-restore) the same drags stay clean. A thread's clip / origin / mode
 * changes on a cache DC it released are ignored until that handle is handed out again through GetDC, GetDCEx,
 * GetWindowDC or BeginPaint; CS_OWNDC / CS_CLASSDC windows keep their DC and are not affected. */
static volatile DWORD g_rel[16][2];   /* released cache DC, releasing thread */
static volatile LONG g_rel_n;
static int rel_state_call(const char *n)
{
    static const char *const l[] = { "SelectClipRgn", "ExtSelectClipRgn", "IntersectClipRect", "ExcludeClipRect", "OffsetClipRgn",
        "SetViewportOrgEx", "SetWindowOrgEx", "SetGraphicsMode", "SetMapMode", "RestoreDC", "SetWorldTransform", "ModifyWorldTransform", 0 };
    int i; for (i = 0; l[i]; i++) if (!lstrcmpA(n, l[i])) return i + 1;
    return 0;
}
static void rel_forget(DWORD dc) { int i; for (i = 0; i < 16; i++) if (g_rel[i][0] == dc) { g_rel[i][0] = 0; g_rel[i][1] = 0; } }
static void wx_gone(DWORD dc); static volatile LONG g_wx_any;
static int own_dc(DWORD w)                                    /* a window that keeps its DC and the DC's state */
{
    typedef DWORD (WINAPI *T_GCL)(HWND, int); static T_GCL gcl;
    if (!gcl) gcl = (T_GCL)(void *)kex_sysproc("USER32.DLL", "GetClassLongA");
    return gcl && (gcl((HWND)(ULONG_PTR)w, GCL_STYLE) & (CS_OWNDC | CS_CLASSDC));
}
static void rel_after(const char *name, int nargs, const DWORD *args, DWORD r)
{
    if (!args) return;
    if (r && ((nargs == 1 && !lstrcmpA(name, "GetDC")) || (nargs == 1 && !lstrcmpA(name, "GetWindowDC")) ||
              (nargs == 3 && !lstrcmpA(name, "GetDCEx")) || (nargs == 2 && !lstrcmpA(name, "BeginPaint")))) {
        if (g_wx_any && (!args[0] || !own_dc(args[0]))) wx_gone(r);   /* build 215: the handle's last user may have left a transform */
        rel_forget(r); return; }
    if (r && nargs == 2 && args[1] && !lstrcmpA(name, "ReleaseDC")) {
        typedef DWORD (WINAPI *T_GCL)(HWND, int); static T_GCL gcl; LONG j;
        if (!gcl) gcl = (T_GCL)(void *)kex_sysproc("USER32.DLL", "GetClassLongA");
        if (args[0] && (!gcl || (gcl((HWND)(ULONG_PTR)args[0], GCL_STYLE) & (CS_OWNDC | CS_CLASSDC)))) return;
        rel_forget(args[1]);
        j = InterlockedIncrement(&g_rel_n) & 15; g_rel[j][1] = GetCurrentThreadId(); g_rel[j][0] = args[1];
    }
}
static int rel_skip(const char *name, int nargs, const DWORD *args, DWORD *r)
{
    int i, k; DWORD t = GetCurrentThreadId(); static LONG on = -1;
    if (!args || nargs < 1 || !g_rel_n || !(k = rel_state_call(name))) return 0;
    if (on < 0) {                                             /* KexNG "CacheDcGuard" = 0 switches this off (A/B tests) */
        HKEY hk; DWORD v = 1, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "CacheDcGuard", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 1;
            RegCloseKey(hk);
        }
        on = v != 0;
    }
    if (!on) return 0;
    for (i = 0; i < 16; i++) if (g_rel[i][0] == args[0] && g_rel[i][1] == t) break;
    if (i == 16) return 0;
    { static LONG nn; if (InterlockedIncrement(&nn) <= 6) {
        char m[96]; lstrcpyA(m, "gdi: "); lstrcatA(m, name); lstrcatA(m, " on a cache DC after ReleaseDC ignored (DC, a2, a3, thread)");
        kex_crashnote(m, args[0], nargs > 1 ? args[1] : 0, nargs > 2 ? args[2] : 0, t); } }
    if ((k == 6 || k == 7) && nargs == 4 && args[3] && !IsBadWritePtr((void *)(ULONG_PTR)args[3], sizeof(POINT))) {
        ((POINT *)(ULONG_PTR)args[3])->x = 0; ((POINT *)(ULONG_PTR)args[3])->y = 0; }
    *r = k <= 5 ? SIMPLEREGION : (k == 8 ? GM_COMPATIBLE : (k == 9 ? MM_TEXT : (k >= 11 ? 0 : 1)));
    return 1;
}

/* build 166: SetWorldTransform with rotation. Cairo (Basilisk / Pale Moon / Mypal content painting) selects every font
 * with SetGraphicsMode(GM_ADVANCED) + SetWorldTransform(the font's device matrix) and treats a FALSE as an error that
 * sticks to the drawing context: every later drawing call of that paint is dropped. Windows 98 GDI has no world
 * transforms; KernelEx's SetWorldTransform_NT emulates scale + offset with the mapping mode and refuses any rotation or
 * shear ("no rotating for you"). One CSS-rotated glyph (html5test's expander arrows) then wiped the rest of the paint:
 * rows without labels and icons, missing section headings, leftovers of earlier scroll positions in the retained
 * buffer. kexnt takes the NT-profile route (KEXSETUP: GDI32.SetWorldTransform=KEXNT.0) and keeps KernelEx's emulation;
 * a rotated or sheared matrix is reduced to its axis scales (signs kept) and accepted, so the glyph is drawn upright
 * instead of the whole paint being lost. KexNG\NoRotateXform=0 restores the refusal (A/B tests). */
static FARPROC kex_prev_impl_nth(const char *dll, const char *name, int nth)
{
    static const char *libs[] = { "KEXBASEN.DLL", "KEXBASES.DLL" };
    int l, k, seen;
    for (l = 0; l < 2; l++) {
        HMODULE h = GetModuleHandleA(libs[l]); T_GAT gat; const ATAB *t;
        if (!h || !(gat = (T_GAT)(void *)GetProcAddress(h, "get_api_table"))) continue;
        for (seen = 0, t = gat(); t && t->lib; t++) {
            if (lstrcmpiA(t->lib, dll)) continue;
            for (k = 0; k < t->nnamed; k++)
                if (t->named[k].name && !lstrcmpA(t->named[k].name, name) && t->named[k].addr && seen++ == nth)
                    return (FARPROC)t->named[k].addr;
        }
    }
    return NULL;
}
static double x87_sqrt(double v) { double r; __asm__("fsqrt" : "=t"(r) : "0"(v)); return r; }   /* no SSE needed */
/* build 167: rotated text. Windows 98 GDI cannot rotate through a world transform, but it rotates TrueType text drawn
 * with a font whose lfEscapement is set (probes/escape.c: glyph-index text in all four directions, lpDx advances along
 * the rotated baseline). swt_call remembers a rotated matrix per DC; ExtTextOutW on that DC (cairo: SaveDC, select font
 * + SetWorldTransform, ExtTextOutW at logical coordinates, RestoreDC) is drawn at the matrix-mapped device position
 * with an escapement copy of the selected font, sized by the matrix's scales. Forgotten at RestoreDC / DeleteDC / the
 * next unrotated SetWorldTransform on that DC. */
/* build 217: every transform a program sets is recorded, also one the DC's mapping holds exactly (plain: text needs no help). in: the
 * transform sits in the DC's mapping, with its offset (vx, vy) added to the viewport origin; the rest of that origin is the program's own.
 * hw, cls, lx, ly, ext: the DC's window (and its class, for a CS_CLASSDC one) and mapping as the program last set it - by them wx_live sees
 * that a handle now belongs to another DC. */
typedef struct { volatile DWORD dc; float m[6]; int vx, vy, wx, wy; char plain, in; WORD cls; HWND hw; int lx, ly, ext[4]; } WXREC;   /* vx..wy: the viewport / window origins that belong to the matrix itself */
typedef struct { volatile DWORD dc; int level; WXREC r; } WXSAVE;
/* Records in blocks of 64; a new block when all are in use by living DCs, so none is lost. A slot is taken with one compare-exchange (0 ->
 * WX_BUSY) and stays marked until the record is complete. There is no lock: looking for dead DCs asks GDI, which waits for the Win16 lock,
 * and a thread that holds that one (a DirectDraw surface's GetDC) would have waited for ours - all of Windows stood still. */
#define WXB 64
#define WXBN 64
#define WX_BUSY 0xFFFFFFFF
static WXREC g_wx0[WXB], *g_wxb[WXBN] = { g_wx0 }; static volatile LONG g_wxn = WXB, g_wx_turn;
static WXSAVE g_wxs0[WXB], *g_wxsb[WXBN] = { g_wxs0 }; static volatile LONG g_wxsn = WXB;
#define WXR(i) (&g_wxb[(i) / WXB][(i) % WXB])
#define WXSV(i) (&g_wxsb[(i) / WXB][(i) % WXB])
static DWORD wx_type(DWORD h)                                  /* Windows' own answer */
{
    typedef DWORD (WINAPI *T_GOT)(HGDIOBJ); static T_GOT got; DWORD t, le = GetLastError();
    if (!got) got = (T_GOT)(void *)kex_sysproc("GDI32.DLL", "GetObjectType");
    t = got ? got((HGDIOBJ)(ULONG_PTR)h) : 0; SetLastError(le);
    return t;
}
/* With some 200 DCs in a program GDI moves idle ones to its upper heap. KernelEx looks into the DC itself (kexbases GetGDIObjectPtr) and takes a
 * tenth of the moved ones for invalid (their handle in the upper heap is below the local heap's address): its GetObjectType said 0 and its
 * SetWorldTransform failed. Using the DC brings it back; asking it does not. */
static void wx_here(DWORD dc)
{
    typedef BOOL (WINAPI *T_PV)(HDC, int, int); static T_PV pv; DWORD t = wx_type(dc);
    if (!pv) pv = (T_PV)(void *)kex_sysproc("GDI32.DLL", "PtVisible");     /* changes nothing; SetTextColor and SetMapMode with the same value do not reach the DC */
    if (pv && (t == OBJ_DC || t == OBJ_MEMDC)) pv((HDC)(ULONG_PTR)dc, 0, 0);
}
static int wx_is_dc(DWORD dc)                                  /* a living DC? */
{
    DWORD t = wx_type(dc);
    return t == OBJ_DC || t == OBJ_MEMDC || t == OBJ_METADC || t == OBJ_ENHMETADC;
}
static void wx_origins(DWORD dc, int *vx, int *vy, int *wx, int *wy);
static void wx_exts(DWORD dc, int *e)                         /* viewport x, y, window x, y */
{
    typedef BOOL (WINAPI *T_E)(HDC, SIZE *); static T_E gv, gw; SIZE v = { 1, 1 }, w = { 1, 1 };
    if (!gv) gv = (T_E)(void *)kex_sysproc("GDI32.DLL", "GetViewportExtEx");
    if (!gw) gw = (T_E)(void *)kex_sysproc("GDI32.DLL", "GetWindowExtEx");
    if (gv) gv((HDC)(ULONG_PTR)dc, &v);
    if (gw) gw((HDC)(ULONG_PTR)dc, &w);
    e[0] = v.cx; e[1] = v.cy; e[2] = w.cx; e[3] = w.cy;
}
static int wx_ext_same(const int *e) { return e[0] == e[2] && e[1] == e[3]; }   /* nobody has scaled this DC */
static HWND wx_window(DWORD dc)
{
    typedef HWND (WINAPI *T_WFDC)(HDC); static T_WFDC f;
    if (!f) f = (T_WFDC)(void *)kex_sysproc("USER32.DLL", "WindowFromDC");
    return f ? f((HDC)(ULONG_PTR)dc) : NULL;
}
static WXREC *wx_raw(DWORD dc) { int i, n = g_wxn; if (!g_wx_any || !dc || dc == WX_BUSY) return NULL; for (i = 0; i < n; i++) if (WXR(i)->dc == dc) return WXR(i); return NULL; }
static void wx_forget(DWORD dc) { WXREC *w; while ((w = wx_raw(dc)) != NULL) InterlockedCompareExchange((volatile LONG *)&w->dc, 0, (LONG)dc); }
/* Not every end of a DC is seen here (a destroyed window that owns its DC, ReleaseDC in a system DLL), and Windows 98 gives the next DC the
 * same handle. The record is that DC's only while its window is the same and its mapping is not the untouched one of a new DC. */
static WORD wx_class(HWND h)                                  /* the class of a window whose class has one DC for all its windows, else 0 */
{
    typedef DWORD (WINAPI *T_GCL)(HWND, int); static T_GCL gcl; DWORD st;
    if (!gcl) gcl = (T_GCL)(void *)kex_sysproc("USER32.DLL", "GetClassLongA");
    if (!h || !gcl || !((st = gcl(h, GCL_STYLE)) & CS_CLASSDC) || (st & CS_OWNDC)) return 0;
    return (WORD)gcl(h, GCW_ATOM);
}
static int wx_live(WXREC *w)
{
    int e[4], x, y, wx, wy; HWND h = wx_window(w->dc);
    if (h != w->hw) {
        if (!w->cls || (h && wx_class(h) != w->cls)) return 0;
        if (h) w->hw = h;                                     /* the class's DC, now with another window of it */
    }
    if (!w->in) return 1;
    wx_exts(w->dc, e);
    if (!wx_ext_same(e)) return 1;
    if (!w->lx && !w->ly) return wx_ext_same(w->ext);
    wx_origins(w->dc, &x, &y, &wx, &wy);
    if (!wx_ext_same(w->ext)) return x == w->lx && y == w->ly;     /* a scale is gone but not the origin: SetMapMode(MM_TEXT), which does not come through here */
    return x || y || wx || wy;
}
static WXREC *wx_rec(DWORD dc)
{
    WXREC *w = wx_raw(dc); DWORD le; int ok;
    if (!w) return NULL;
    le = GetLastError(); ok = wx_live(w); SetLastError(le);
    if (ok) return w;
    wx_gone(dc); return NULL;
}
static int wx_begins(const char *n, const char *p) { while (*p && *n == *p) { n++; p++; } return !*p; }
static WXREC *wx_find(DWORD dc) { WXREC *w = wx_rec(dc); return w && !w->plain ? w : NULL; }        /* text must be drawn with the matrix */
/* a free slot of a table (size: of one record; its first DWORD is the DC), marked WX_BUSY */
static void *wx_take(BYTE **tab, volatile LONG *cnt, DWORD size)
{
    static struct { WXSAVE s; DWORD more[8]; } none; int i, pass, n = 0; volatile LONG *p; LONG d; BYTE *b;
#define WX_AT(i) ((volatile LONG *)(tab[(i) / WXB] + ((i) % WXB) * size))
    for (pass = 0; pass < 2; pass++) {
        for (i = 0, n = *cnt; i < n; i++) if (!*WX_AT(i) && !InterlockedCompareExchange(WX_AT(i), (LONG)WX_BUSY, 0)) return (void *)WX_AT(i);
        if (!pass) for (i = 0; i < n; i++) if ((d = *(p = WX_AT(i))) != 0 && d != (LONG)WX_BUSY && !wx_is_dc((DWORD)d)) InterlockedCompareExchange(p, 0, d);     /* its DC is gone */
    }
    for (; n < WXB * WXBN; n = *cnt) {                         /* another block; of two threads that bring one, the second takes the first one's */
        if (!tab[n / WXB]) {
            if (!(b = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, WXB * size))) break;
            if (InterlockedCompareExchange((volatile LONG *)&tab[n / WXB], (LONG)(ULONG_PTR)b, 0)) HeapFree(GetProcessHeap(), 0, b);
        }
        InterlockedCompareExchange(cnt, n + WXB, n);
        for (i = n; i < n + WXB; i++) if (!InterlockedCompareExchange(WX_AT(i), (LONG)WX_BUSY, 0)) return (void *)WX_AT(i);
    }
    for (i = 0; i < 64; i++) {                                 /* all full: the next in turn loses its record */
        p = WX_AT((unsigned)InterlockedIncrement(&g_wx_turn) % n); d = *p;
        if (d != (LONG)WX_BUSY && InterlockedCompareExchange(p, (LONG)WX_BUSY, d) == d) return (void *)p;
    }
    return &none;                                              /* not in the table: this record is lost, nobody waits */
#undef WX_AT
}
static WXREC *wx_slot(void) { return (WXREC *)wx_take((BYTE **)g_wxb, &g_wxn, sizeof(WXREC)); }
static WXSAVE *wx_save_slot(void) { return (WXSAVE *)wx_take((BYTE **)g_wxsb, &g_wxsn, sizeof(WXSAVE)); }
/* a window is gone, and with it a DC of its own; the next window may get both handles */
static void wx_windows_gone(void)
{
    typedef BOOL (WINAPI *T_IW)(HWND); static T_IW iw; int i; DWORD d;
    if (!iw) iw = (T_IW)(void *)kex_sysproc("USER32.DLL", "IsWindow");
    for (i = 0; iw && i < g_wxn; i++) if ((d = WXR(i)->dc) != 0 && d != WX_BUSY && WXR(i)->hw && !WXR(i)->cls && !iw(WXR(i)->hw)) wx_gone(d);     /* a class's DC outlives the window */
}
static void wx_origins(DWORD dc, int *vx, int *vy, int *wx, int *wy)
{
    typedef BOOL (WINAPI *T_O)(HDC, POINT *); static T_O gv, gw; POINT v = { 0, 0 }, w = { 0, 0 };
    if (!gv) gv = (T_O)(void *)kex_sysproc("GDI32.DLL", "GetViewportOrgEx");
    if (!gw) gw = (T_O)(void *)kex_sysproc("GDI32.DLL", "GetWindowOrgEx");
    if (gv) gv((HDC)(ULONG_PTR)dc, &v);
    if (gw) gw((HDC)(ULONG_PTR)dc, &w);
    *vx = v.x; *vy = v.y; *wx = w.x; *wy = w.y;
}
static void wx_note(WXREC *w)                                 /* the DC's origin as the last call left it */
{
    int a, b;
    wx_origins(w->dc, &w->lx, &w->ly, &a, &b);
}
static void wx_mapped(WXREC *w) { DWORD le = GetLastError(); wx_exts(w->dc, w->ext); wx_note(w); SetLastError(le); }     /* the program has set the mapping itself: that is no new DC */
static int wx_map_call(const char *n)
{
    static const char *const l[] = { "SetMapMode", "SetWindowExtEx", "SetViewportExtEx", "ScaleWindowExtEx", "ScaleViewportExtEx", "SetWindowOrgEx", "OffsetWindowOrgEx", 0 }; int i;
    if (*n != 'S' && *n != 'O') return 0;
    for (i = 0; l[i]; i++) if (!lstrcmpA(n, l[i])) return 1;
    return 0;
}
static WXREC *wx_remember(DWORD dc, const XFORM *x)
{
    WXREC *w = wx_raw(dc), *n = NULL;
    if (!w) { w = n = wx_slot(); w->in = 0; w->hw = wx_window(dc); w->cls = wx_class(w->hw); wx_origins(dc, &w->vx, &w->vy, &w->wx, &w->wy); w->lx = w->vx; w->ly = w->vy; }   /* ModifyWorldTransform: the DC's origins as they are now */
    w->plain = 0;
    w->m[0] = x->eM11; w->m[1] = x->eM12; w->m[2] = x->eM21; w->m[3] = x->eM22; w->m[4] = x->eDx; w->m[5] = x->eDy;
    if (n) w->dc = dc;
    g_wx_any = 1;
    return w;
}
/* build 215: the record follows SaveDC / RestoreDC. It used to end at any RestoreDC, also one back to a level where the transform is
 * still in force (transform, then SaveDC - clip - text - RestoreDC for each block: only the first block was scaled). */
static void wx_saved(DWORD dc, int level)                     /* SaveDC returned level */
{
    WXREC *w = wx_rec(dc); WXSAVE *v; int i;
    for (i = 0; i < g_wxsn; i++) if (WXSV(i)->dc == dc && WXSV(i)->level >= level) WXSV(i)->dc = 0;
    v = wx_save_slot(); v->level = level;
    if (w) { if (w->in) wx_note(w); v->r = *w; } else memset(&v->r, 0, sizeof(WXREC));
    v->dc = dc;
}
static void wx_restored(DWORD dc, int n)                      /* RestoreDC(dc, n) worked */
{
    int i, top = 0, to; WXREC r;
    for (i = 0; i < g_wxsn; i++) if (WXSV(i)->dc == dc && WXSV(i)->level > top) top = WXSV(i)->level;
    to = n < 0 ? top + 1 + n : n; memset(&r, 0, sizeof(r));
    for (i = 0; i < g_wxsn; i++) if (WXSV(i)->dc == dc && to > 0 && WXSV(i)->level >= to) { if (WXSV(i)->level == to) r = WXSV(i)->r; WXSV(i)->dc = 0; }
    wx_forget(dc);
    if (r.dc) { WXREC *w = wx_slot(); r.dc = WX_BUSY; *w = r; w->dc = dc; }
}
static void wx_gone(DWORD dc) { int i; wx_forget(dc); for (i = 0; i < g_wxsn; i++) if (WXSV(i)->dc == dc) WXSV(i)->dc = 0; }
static double x87_atan2(double y, double x) { double r; __asm__("fpatan" : "=t"(r) : "0"(x), "u"(y) : "st(1)"); return r; }
static double x87_sqrt(double v);
static int wx_round(double v) { return (int)(v < 0 ? v - 0.5 : v + 0.5); }
int kex_any_emf(HDC dc); static DWORD em_text(const DWORD *a);
static BOOL em_glyphs(HDC dc, const WCHAR *w, int n, WORD *g, INT *dx);
static int wx_text(const WXREC *w, const DWORD *a, DWORD *r)   /* ExtTextOutW(dc, x, y, opt, rect, str, n, dx) */
{
    typedef HGDIOBJ (WINAPI *T_GCO)(HDC, UINT); typedef int (WINAPI *T_GOA)(HGDIOBJ, int, LPVOID); typedef HFONT (WINAPI *T_CFI)(const LOGFONTA *);
    typedef HGDIOBJ (WINAPI *T_SO)(HDC, HGDIOBJ); typedef BOOL (WINAPI *T_DO)(HGDIOBJ); typedef int (WINAPI *T_SDC)(HDC); typedef BOOL (WINAPI *T_RDC)(HDC, int);
    typedef BOOL (WINAPI *T_ORG)(HDC, int, int, LPPOINT); typedef BOOL (WINAPI *T_ETO)(HDC, int, int, UINT, const RECT *, LPCWSTR, UINT, const INT *);
    static T_GCO gco; static T_GOA goa; static T_CFI cfi; static T_SO so; static T_DO dlo; static T_SDC sdc; static T_RDC rdc; static T_ORG vorg, worg; static T_ETO eto; typedef int (WINAPI *T_SMM)(HDC, int); static T_SMM smm;
    static LONG nn;
    HDC dc = (HDC)(ULONG_PTR)a[0]; UINT opt = (UINT)a[3], n = (UINT)a[6]; const INT *dx = (const INT *)(ULONG_PTR)a[7];
    double x = (double)(int)a[1], y = (double)(int)a[2], sx, sy, ang, X, Y; LOGFONTA lf; HFONT f, of; INT *ndx = NULL, sdx[64]; UINT i;
    RECT wrc; const RECT *prc = NULL; int ox = 0, oy = 0, upd = 0, pen = 0; UINT al = 0; POINT cp = { 0, 0 };
    if (!gco) { smm = (T_SMM)(void *)kex_sysproc("GDI32.DLL", "SetMapMode"); gco = (T_GCO)(void *)kex_sysproc("GDI32.DLL", "GetCurrentObject"); goa = (T_GOA)(void *)kex_sysproc("GDI32.DLL", "GetObjectA");
                cfi = (T_CFI)(void *)kex_sysproc("GDI32.DLL", "CreateFontIndirectA"); so = (T_SO)(void *)kex_sysproc("GDI32.DLL", "SelectObject");
                dlo = (T_DO)(void *)kex_sysproc("GDI32.DLL", "DeleteObject"); sdc = (T_SDC)(void *)kex_sysproc("GDI32.DLL", "SaveDC");
                rdc = (T_RDC)(void *)kex_sysproc("GDI32.DLL", "RestoreDC"); vorg = (T_ORG)(void *)kex_sysproc("GDI32.DLL", "SetViewportOrgEx");
                worg = (T_ORG)(void *)kex_sysproc("GDI32.DLL", "SetWindowOrgEx"); eto = (T_ETO)(void *)kex_sysproc("GDI32.DLL", "ExtTextOutW"); }
    if (!gco || !goa || !cfi || !so || !dlo || !sdc || !rdc || !vorg || !worg || !eto || !smm) return 0;
    if (n == 0 || n > 4096) return 0;
    {   typedef UINT (WINAPI *T_GTA)(HDC); static T_GTA gta; int vx, vy, wx, wy;         /* build 215 */
        if (!gta) gta = (T_GTA)(void *)kex_sysproc("GDI32.DLL", "GetTextAlign");
        if (gta && ((al = gta(dc)) & TA_UPDATECP)) {                      /* drawn at the current position (build 217) */
            /* Uniscribe draws the pieces of a line with several fonts so. The DC does not have the transform: left to Windows, PowerPoint's
             * Greek and Cyrillic words and Excel's chart titles were printed off the page and the euro sign on another line. */
            typedef BOOL (WINAPI *T_GCP)(HDC, POINT *); T_GCP gcp = (T_GCP)(void *)kex_sysproc("GDI32.DLL", "GetCurrentPositionEx");
            if (!gcp || !gcp(dc, &cp)) return 0;
            if (dx) { int st = (opt & 0x2000) ? 2 : 1; if (IsBadReadPtr(dx, n * st * sizeof(INT))) return 0; for (i = 0; i < n; i++) pen += dx[i * st]; }
            else {
                INT *wd = (INT *)HeapAlloc(GetProcessHeap(), 0, n * (sizeof(INT) + sizeof(WORD))); int gl = (opt & ETO_GLYPH_INDEX) != 0; BOOL ok = wd && !IsBadReadPtr((const void *)(ULONG_PTR)a[5], n * sizeof(WCHAR)) &&
                    em_glyphs(dc, gl ? NULL : (const WCHAR *)(ULONG_PTR)a[5], (int)n, gl ? (WORD *)(ULONG_PTR)a[5] : (WORD *)(wd + n), wd);
                for (i = 0; ok && i < n; i++) pen += wd[i];
                if (wd) HeapFree(GetProcessHeap(), 0, wd);
                if (!ok) return 0;
            }
            x = cp.x; y = cp.y; upd = 1;
        }
        wx_origins(a[0], &vx, &vy, &wx, &wy); ox = (vx - w->vx) - (wx - w->wx); oy = (vy - w->vy) - (wy - w->wy);   /* a scrolled page moves its text, too */
    }
    if (opt & (ETO_OPAQUE | ETO_CLIPPED)) {            /* build 208: a rect only matters with these; map it when unrotated */
        const RECT *rc = (const RECT *)(ULONG_PTR)a[4];
        if (!rc || IsBadReadPtr(rc, sizeof(RECT)) || w->m[1] > 1e-4f || w->m[1] < -1e-4f || w->m[2] > 1e-4f || w->m[2] < -1e-4f) return 0;
        wrc.left = wx_round(rc->left * w->m[0] + w->m[4]) + ox; wrc.right = wx_round(rc->right * w->m[0] + w->m[4]) + ox;
        wrc.top = wx_round(rc->top * w->m[3] + w->m[5]) + oy; wrc.bottom = wx_round(rc->bottom * w->m[3] + w->m[5]) + oy;
        prc = &wrc;
    }
    if ((f = (HFONT)gco(dc, OBJ_FONT)) == NULL || goa(f, sizeof(lf), &lf) != sizeof(lf)) return 0;
    sx = x87_sqrt((double)w->m[0] * w->m[0] + (double)w->m[1] * w->m[1]); sy = x87_sqrt((double)w->m[2] * w->m[2] + (double)w->m[3] * w->m[3]);
    if (sx < 1e-6 || sy < 1e-6) return 0;
    ang = x87_atan2(-(double)w->m[1], (double)w->m[0]) * 1800.0 / 3.14159265358979323846;   /* x axis, counter-clockwise on screen */
    { int e = lf.lfEscapement + wx_round(ang); while (e < 0) e += 3600; while (e >= 3600) e -= 3600; lf.lfEscapement = lf.lfOrientation = e; }   /* build 215: + the font's own angle */
    if (!lf.lfHeight || (!lf.lfWidth && (sx > sy * 1.01 || sx < sy * 0.99))) {      /* build 215: default height; unequal scales need a width */
        typedef BOOL (WINAPI *T_GTM)(HDC, TEXTMETRICA *); static T_GTM gtm; TEXTMETRICA tm; int ok;
        if (!gtm) gtm = (T_GTM)(void *)kex_sysproc("GDI32.DLL", "GetTextMetricsA");
        sdc(dc); smm(dc, MM_TEXT); memset(&tm, 0, sizeof(tm)); ok = gtm && gtm(dc, &tm); rdc(dc, -1);
        if (ok) { if (!lf.lfHeight) lf.lfHeight = tm.tmHeight; if (!lf.lfWidth && (sx > sy * 1.01 || sx < sy * 0.99)) lf.lfWidth = tm.tmAveCharWidth; }
    }
    if (lf.lfHeight) { lf.lfHeight = wx_round(lf.lfHeight * sy); if (!lf.lfHeight) lf.lfHeight = -1; }
    if (lf.lfWidth) { lf.lfWidth = wx_round(lf.lfWidth * sx); if (!lf.lfWidth) lf.lfWidth = 1; }
    X = x * w->m[0] + y * w->m[2] + w->m[4] + ox; Y = x * w->m[1] + y * w->m[3] + w->m[5] + oy;
    if (dx) {
        int stride = (opt & 0x2000) ? 2 : 1;                                     /* ETO_PDY pairs: x part is the advance */
        if (IsBadReadPtr(dx, n * stride * sizeof(INT))) return 0;
        ndx = n <= 64 ? sdx : (INT *)HeapAlloc(GetProcessHeap(), 0, n * sizeof(INT));
        if (!ndx) return 0;
        { double at = 0; int was = 0, now; for (i = 0; i < n; i++) { at += dx[i * stride]; now = wx_round(at * sx); ndx[i] = now - was; was = now; } }   /* build 215: rounding errors do not add up */
    }
    if ((f = cfi(&lf)) == NULL) { if (ndx && ndx != sdx) HeapFree(GetProcessHeap(), 0, ndx); return 0; }
    sdc(dc); smm(dc, MM_TEXT); vorg(dc, 0, 0, NULL); worg(dc, 0, 0, NULL);                         /* device coordinates for this call */
    of = (HFONT)so(dc, f);
    if (upd) { typedef UINT (WINAPI *T_STA)(HDC, UINT); T_STA sta = (T_STA)(void *)kex_sysproc("GDI32.DLL", "SetTextAlign"); if (sta) sta(dc, al & ~TA_UPDATECP); }   /* until RestoreDC below */
    if (kex_any_emf(dc)) {                                       /* build 217: a metafile for a printer: Windows 98 dies on ExtTextOutW there */
        DWORD b[8]; b[0] = a[0]; b[1] = (DWORD)wx_round(X); b[2] = (DWORD)wx_round(Y); b[3] = opt & ~0x2000u; b[4] = (DWORD)(ULONG_PTR)prc; b[5] = a[5]; b[6] = n; b[7] = (DWORD)(ULONG_PTR)ndx;
        *r = em_text(b);
    } else
    *r = (DWORD)eto(dc, wx_round(X), wx_round(Y), opt & ~0x2000u, prc, (LPCWSTR)(ULONG_PTR)a[5], n, ndx);
    so(dc, of); rdc(dc, -1); dlo(f);
    if (upd) {                                                  /* the position moves on by the widths, as Windows does it */
        T_ORG mv = (T_ORG)(void *)kex_sysproc("GDI32.DLL", "MoveToEx");
        if (mv) mv(dc, cp.x + ((al & TA_CENTER) == TA_RIGHT ? -pen : (al & TA_CENTER) == TA_CENTER ? 0 : pen), cp.y, NULL);
    }
    if (ndx && ndx != sdx) HeapFree(GetProcessHeap(), 0, ndx);
    if (InterlockedIncrement(&nn) <= 12) {
        typedef HGDIOBJ (WINAPI *T_GCO2)(HDC, UINT); BITMAP bm; HGDIOBJ b = gco(dc, OBJ_BITMAP); memset(&bm, 0, sizeof(bm)); if (b) goa(b, sizeof(bm), &bm);
        kex_crashnote("ExtTextOutW: world-transformed text drawn in device space (escapement, height, device x|y<<16, glyphs)",
                      (DWORD)lf.lfEscapement, (DWORD)lf.lfHeight, (DWORD)(wx_round(X) & 0xFFFF) | ((DWORD)wx_round(Y) << 16), n);
        kex_crashnote("  rotated text input (logical x|y<<16, matrix dx|dy<<16, bitmap w|h<<16, options)",
                      (a[1] & 0xFFFF) | (a[2] << 16), ((DWORD)wx_round(w->m[4]) & 0xFFFF) | ((DWORD)wx_round(w->m[5]) << 16),
                      ((DWORD)bm.bmWidth & 0xFFFF) | ((DWORD)bm.bmHeight << 16), opt);
    }
    return 1;
}
/* build 167: GetGlyphOutline(GGO_METRICS) on a DC with a remembered rotation. NT answers in rotated device space and
 * cairo relies on it for 90-degree text (its "swap axes" case: it builds the glyph mask from these numbers); Windows 98
 * answers unrotated (only the scale reached the DC). The box, origin and advance are rotated by the remembered matrix
 * (GDI convention: origin and advance y point up). */
static void wx_metrics(const WXREC *w, GLYPHMETRICS *gm)
{
    double sx = x87_sqrt((double)w->m[0] * w->m[0] + (double)w->m[1] * w->m[1]), sy = x87_sqrt((double)w->m[2] * w->m[2] + (double)w->m[3] * w->m[3]);
    double r11, r12, r21, r22, cx[4], cy[4], minx, maxx, miny, maxy, ax, ay; int i;
    if (sx < 1e-6 || sy < 1e-6) return;
    r11 = w->m[0] / sx; r12 = w->m[1] / sx; r21 = w->m[2] / sy; r22 = w->m[3] / sy;
    cx[0] = cx[3] = gm->gmptGlyphOrigin.x; cx[1] = cx[2] = gm->gmptGlyphOrigin.x + (double)gm->gmBlackBoxX;   /* y down */
    cy[0] = cy[1] = -gm->gmptGlyphOrigin.y; cy[2] = cy[3] = -gm->gmptGlyphOrigin.y + (double)gm->gmBlackBoxY;
    for (i = 0; i < 4; i++) { double x = cx[i] * r11 + cy[i] * r21, y = cx[i] * r12 + cy[i] * r22; cx[i] = x; cy[i] = y; }
    minx = maxx = cx[0]; miny = maxy = cy[0];
    for (i = 1; i < 4; i++) { if (cx[i] < minx) minx = cx[i]; if (cx[i] > maxx) maxx = cx[i]; if (cy[i] < miny) miny = cy[i]; if (cy[i] > maxy) maxy = cy[i]; }
    ax = gm->gmCellIncX * r11 - gm->gmCellIncY * r21; ay = gm->gmCellIncX * r12 - gm->gmCellIncY * r22;          /* advance, y down */
    gm->gmptGlyphOrigin.x = wx_round(minx); gm->gmptGlyphOrigin.y = -wx_round(miny);
    gm->gmBlackBoxX = (UINT)wx_round(maxx - minx); gm->gmBlackBoxY = (UINT)wx_round(maxy - miny);
    gm->gmCellIncX = (short)wx_round(ax); gm->gmCellIncY = (short)-wx_round(ay);
}
/* build 217: GetGlyphOutlineW for a character when the function underneath failed. KernelEx finds the glyph with USP10's ScriptGetCMap,
 * and a program that brings its own USP10 gets that one: Office 2010's asks GDI32 for GdiRealizationInfo (Windows XP), which Windows 98
 * does not have, and refuses every DC without it. PowerPoint 2010 draws text from 24 points on by its outlines when it saves a slide as
 * a picture, so the export failed ("An error occurred while PowerPoint was saving the file") and left an empty file. The glyph is
 * looked up in the font's own character table (cmap, format 4) and Windows' GetGlyphOutlineA is asked for it by number. */
static UINT outline_be16(const BYTE *p) { return ((UINT)p[0] << 8) | p[1]; }
static DWORD outline_be32(const BYTE *p) { return ((DWORD)outline_be16(p) << 16) | outline_be16(p + 2); }
static int outline_glyph(const BYTE *t, UINT len, UINT ch, UINT *glyph)
{
    UINT n, i, ends = 14, starts, deltas, ranges;
    *glyph = 0;
    if (len < 16 || outline_be16(t) != 4) return 0;
    n = outline_be16(t + 6) / 2;
    starts = ends + 2 * n + 2; deltas = starts + 2 * n; ranges = deltas + 2 * n;
    if (!n || ranges + 2 * n > len) return 0;
    for (i = 0; i < n && outline_be16(t + ends + 2 * i) < ch; i++) ;
    if (i < n && outline_be16(t + starts + 2 * i) <= ch) {
        UINT first = outline_be16(t + starts + 2 * i), delta = outline_be16(t + deltas + 2 * i), at = ranges + 2 * i, off = outline_be16(t + at);
        if (!off) *glyph = (ch + delta) & 0xFFFF;
        else {
            at += off + 2 * (ch - first);
            if (at + 2 <= len && (*glyph = outline_be16(t + at)) != 0) *glyph = (*glyph + delta) & 0xFFFF;
        }
    }
    return 1;
}
typedef DWORD (WINAPI *T_GFD)(HDC, DWORD, DWORD, LPVOID, DWORD);
static T_GFD font_data(void) { static T_GFD gfd; if (!gfd) gfd = (T_GFD)(void *)kex_sysproc("GDI32.DLL", "GetFontData"); return gfd; }
/* the character table (cmap format 4, Unicode or symbol) of the font in the DC, HeapFree it; NULL: none */
static BYTE *font_cmap(HDC dc, UINT *size, int *symbol)
{
    const DWORD tag = 0x70616D63;                                                /* 'cmap' */
    T_GFD gfd = font_data(); BYTE head[4 + 8 * 32], sub[4], *t; DWORD got, at = 0; UINT i, n, len;
    *symbol = 0;
    if (!gfd || gfd(dc, tag, 0, head, 4) != 4) return NULL;                       /* not a TrueType font */
    n = outline_be16(head + 2); if (n > 32) n = 32;
    got = 4 + 8 * n;
    if (!n || gfd(dc, tag, 0, head, got) != got) return NULL;
    for (i = 0; i < n; i++) {
        const BYTE *e = head + 4 + 8 * i;
        if (outline_be16(e) != 3) continue;
        if (outline_be16(e + 2) == 1) { at = outline_be32(e + 4); *symbol = 0; break; }
        if (outline_be16(e + 2) == 0) { at = outline_be32(e + 4); *symbol = 1; }
    }
    if (!at || gfd(dc, tag, at, sub, 4) != 4) return NULL;
    len = outline_be16(sub + 2);
    if (len < 16 || !(t = (BYTE *)HeapAlloc(GetProcessHeap(), 0, len))) return NULL;
    if (gfd(dc, tag, at, t, len) != len) { HeapFree(GetProcessHeap(), 0, t); return NULL; }
    *size = len;
    return t;
}
static DWORD outline_by_glyph(const DWORD *args)
{
    typedef DWORD (WINAPI *T_GGO)(HDC, UINT, UINT, LPGLYPHMETRICS, DWORD, LPVOID, const MAT2 *);
    static T_GGO ggo; HDC dc = (HDC)(ULONG_PTR)args[0]; BYTE *t; DWORD r = GDI_ERROR; UINT len, glyph; int symbol;
    if (!ggo) ggo = (T_GGO)(void *)kex_sysproc("GDI32.DLL", "GetGlyphOutlineA");
    if (!ggo || args[1] > 0xFFFF || !(t = font_cmap(dc, &len, &symbol))) return GDI_ERROR;
    if (outline_glyph(t, len, args[1], &glyph)) {
        if (!glyph && symbol) {                                                  /* symbol fonts: F000 + the character's code in 1252 */
            WCHAR w = (WCHAR)args[1], back = 0; UINT code = args[1]; char c = 0;       /* and back: not a character that only looks alike */
            if (code > 0xFF) code = WideCharToMultiByte(1252, 0, &w, 1, &c, 1, NULL, NULL) == 1 &&
                                    MultiByteToWideChar(1252, 0, &c, 1, &back, 1) == 1 && back == w ? (BYTE)c : 0;
            if (code) outline_glyph(t, len, 0xF000 + code, &glyph);
        }
        r = ggo(dc, glyph, args[2] | GGO_GLYPH_INDEX, (LPGLYPHMETRICS)(ULONG_PTR)args[3], args[4], (LPVOID)(ULONG_PTR)args[5], (const MAT2 *)(ULONG_PTR)args[6]);
    }
    HeapFree(GetProcessHeap(), 0, t);
    return r;
}
/* build 217: GetKerningPairs for a font with 32768 or more pairs. Windows 98 reads the number of pairs as a signed word, runs on
 * behind the end of the font file and faults; GDI then marks the font bad, for all programs until the next start: characters 0 wide,
 * or a fault inside a text function while Windows' 16-bit lock is held, and with that a frozen Windows. Cambria Italic, Cambria Bold
 * Italic and Constantia of Office 2010 are such fonts (36452, 35714, 36740 pairs). Those are answered here from the font's 'kern'
 * table; every other font goes to Windows. Same characters (the DC's code page), order and rounding. probes/kernpair.c */
#ifndef KERN_FROM
#define KERN_FROM 0x8000
#endif
/* the first horizontal list of pairs, as GDI32 takes it: its number of pairs, 0 when the font has none; *at: the pairs' place */
static DWORD kern_count(HDC dc, T_GFD gfd, DWORD *at)
{
    BYTE h[14]; UINT n;
    if (!gfd || gfd(dc, 0x6E72656B, 0, h, 4) != 4 || outline_be16(h)) return 0;                  /* 'kern' */
    for (*at = 4, n = outline_be16(h + 2); n; n--) {
        if (gfd(dc, 0x6E72656B, *at, h, 14) != 14) return 0;
        if (outline_be16(h + 4) == 1) { *at += 14; return outline_be16(h + 6); }
        *at += outline_be16(h + 2);
    }
    return 0;
}
static int kern_big(const DWORD *args, int wide, DWORD *result)
{
    typedef int (WINAPI *T_GTC)(HDC); typedef BOOL (WINAPI *T_TCI)(DWORD *, LPCHARSETINFO, DWORD); typedef BOOL (WINAPI *T_GTM)(HDC, LPTEXTMETRICA);
    typedef HGDIOBJ (WINAPI *T_GCO)(HDC, UINT); typedef int (WINAPI *T_GOA)(HGDIOBJ, int, LPVOID);
    static T_GTC gtc; static T_TCI tci; static T_GTM gtm; static T_GCO gco; static T_GOA goa;
    const DWORD tag = 0x6E72656B;                                                /* 'kern' */
    T_GFD gfd = font_data(); HDC dc = (HDC)(ULONG_PTR)args[0]; DWORD room = args[1]; KERNINGPAIR *out = (KERNINGPAIR *)(ULONG_PTR)args[2];
    BYTE w2[2], *k, *t; DWORD size, at = 0, pairs = 0, found = 0; UINT i, j, len, em; int symbol, across; CHARSETINFO ci; TEXTMETRICA tm; LOGFONTA lf; HGDIOBJ f;
    WCHAR ch[256]; WORD glyph[256];
    if ((pairs = kern_count(dc, gfd, &at)) < KERN_FROM) return 0;
    size = gfd(dc, tag, 0, NULL, 0);
    if (size == GDI_ERROR || size <= at) return 0;
    if (pairs > (size - at) / 6) pairs = (size - at) / 6;
    if (!gtc) {
        gtm = (T_GTM)(void *)kex_sysproc("GDI32.DLL", "GetTextMetricsA"); gco = (T_GCO)(void *)kex_sysproc("GDI32.DLL", "GetCurrentObject");
        goa = (T_GOA)(void *)kex_sysproc("GDI32.DLL", "GetObjectA"); tci = (T_TCI)(void *)kex_sysproc("GDI32.DLL", "TranslateCharsetInfo");
        gtc = (T_GTC)(void *)kex_sysproc("GDI32.DLL", "GetTextCharset");
    }
    *result = 0;                                                                 /* from here on Windows is not asked any more */
    if (!gtc || !tci || !gtm || !gco || !goa || !gtm(dc, &tm) || gfd(dc, 0x64616568, 18, w2, 2) != 2 || !(em = outline_be16(w2))) return 1;   /* 'head' */
    across = tm.tmHeight - tm.tmInternalLeading; f = gco(dc, OBJ_FONT);
    if (f && goa(f, sizeof(lf), &lf) && lf.lfWidth && gfd(dc, 0x322F534F, 2, w2, 2) == 2 && outline_be16(w2)) {   /* 'OS/2': a width of its own */
        across = lf.lfWidth < 0 ? -lf.lfWidth : lf.lfWidth; em = outline_be16(w2);
    }
    if (!(t = font_cmap(dc, &len, &symbol))) return 1;
    if (!(k = (BYTE *)HeapAlloc(GetProcessHeap(), 0, pairs * 6)) || gfd(dc, tag, at, k, pairs * 6) != pairs * 6) {
        if (k) HeapFree(GetProcessHeap(), 0, k);
        HeapFree(GetProcessHeap(), 0, t);
        return 1;
    }
    if (!tci((DWORD *)(ULONG_PTR)(DWORD)gtc(dc), &ci, TCI_SRCCHARSET)) ci.ciACP = CP_ACP;
    for (i = 0; i < 256; i++) {
        char c = (char)i; UINT g = 0; ch[i] = 0;
        if (symbol) outline_glyph(t, len, 0xF000 + (ch[i] = (WCHAR)i), &g);
        else if (MultiByteToWideChar(ci.ciACP, MB_ERR_INVALID_CHARS, &c, 1, &ch[i], 1) == 1) outline_glyph(t, len, ch[i], &g);
        glyph[i] = (WORD)g;
    }
    if (glyph[0x20] == glyph[0xA0]) glyph[0x20] = 0;                             /* one of two that look the same */
    if (glyph[0x2D] == glyph[0xAD]) glyph[0x2D] = 0;
    for (i = 0; i < 256; i++) {
        DWORD lo = 0, hi = pairs, end, from;
        if (!glyph[i]) continue;
        while (lo < hi) { DWORD m = (lo + hi) / 2; if (outline_be16(k + 6 * m) < glyph[i]) lo = m + 1; else hi = m; }
        from = lo; hi = pairs;
        while (lo < hi) { DWORD m = (lo + hi) / 2; if (outline_be16(k + 6 * m) <= glyph[i]) lo = m + 1; else hi = m; }
        end = lo;
        for (j = 0; j < 256 && from < end; j++) {
            if (!glyph[j]) continue;
            for (lo = from, hi = end; lo < hi; ) { DWORD m = (lo + hi) / 2; if (outline_be16(k + 6 * m + 2) < glyph[j]) lo = m + 1; else hi = m; }
            if (lo == end || outline_be16(k + 6 * lo + 2) != glyph[j]) continue;
            if (out) {
                int v = (short)outline_be16(k + 6 * lo + 4) * across * 2;
                if (found >= room) goto full;
                out[found].wFirst = wide ? ch[i] : (WORD)i; out[found].wSecond = wide ? ch[j] : (WORD)j;
                out[found].iKernAmount = (v + (v < 0 ? -(int)em : (int)em)) / (int)(2 * em);
            }
            found++;
        }
    }
full:
    HeapFree(GetProcessHeap(), 0, k); HeapFree(GetProcessHeap(), 0, t);
    *result = found;
    return 1;
}
/* build 217: GetCharacterPlacement with GCP_USEKERNING reads the same pairs in the same way and loses the font, too. For such a font
 * Windows is asked without kerning, and the amounts are added here: each character's width takes in the pair with the next one.
 * GCP_MAXEXTENT cuts the text by the widths without kerning, as Windows does. A justified line stays without kerning; its width is
 * right. probes/kernpair.c */
#define KEX_KERN 0x0008      /* GCP_USEKERNING */
#define KEX_JUST 0x10000     /* GCP_JUSTIFY */
static int place_big(void *fn, const DWORD *args, int wide, DWORD *result)
{
    HDC dc = (HDC)(ULONG_PTR)args[0]; GCP_RESULTSW *out = (GCP_RESULTSW *)(ULONG_PTR)args[4], g;     /* A and W: the same but for the text's type */
    DWORD at, a[6], got = 0, r, n = args[2], m, lo, hi; KERNINGPAIR *p = NULL; int *dx = NULL, sum = 0; UINT i, fit; GSAVE s;
    if ((int)n <= 0 || n > 0x8000 || kern_count(dc, font_data(), &at) < KERN_FROM) return 0;
    memcpy(a, args, sizeof(a)); a[1] = a[2] = 0;
    if (!(args[5] & KEX_JUST) && kern_big(a, wide, &got) && got && (p = (KERNINGPAIR *)HeapAlloc(GetProcessHeap(), 0, got * sizeof(*p)))) {
        a[1] = got; a[2] = (DWORD)(ULONG_PTR)p; kern_big(a, wide, &got);
        dx = (int *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n * sizeof(int));
    }
    memcpy(a, args, sizeof(a)); a[5] &= ~KEX_KERN;
    if (dx) {
        if (out) g = *out; else { ZeroMemory(&g, sizeof(g)); g.lStructSize = sizeof(g); g.nGlyphs = n; }
        if (g.nGlyphs > n) g.nGlyphs = n;                                        /* Windows checks this many places */
        g.lpDx = dx; a[4] = (DWORD)(ULONG_PTR)&g;
    }
    r = guard_call(fn, 6, a, &s);
    if (r && dx) {
        fit = min((DWORD)g.nMaxFit, n);
#define KEX_CHAR(i) (wide ? ((const WCHAR *)(ULONG_PTR)args[1])[i] : ((const BYTE *)(ULONG_PTR)args[1])[i])
        for (i = 0; i < fit; i++) {
            if (i + 1 < n) {                                                     /* the pairs are in the order of their first characters' codes */
                WORD c = KEX_CHAR(i), d = KEX_CHAR(i + 1);
                for (lo = 0, hi = got; lo < hi; ) { m = (lo + hi) / 2; if (p[m].wFirst < c) lo = m + 1; else hi = m; }
                for (; lo < got && p[lo].wFirst == c; lo++) if (p[lo].wSecond == d) { dx[i] += p[lo].iKernAmount; break; }
            }
            if (out && out->lpDx) out->lpDx[i] = dx[i];
            if (out && out->lpCaretPos) out->lpCaretPos[i] = sum;
            sum += dx[i];
        }
#undef KEX_CHAR
        if (out) { if (fit) out->nGlyphs = g.nGlyphs; out->nMaxFit = g.nMaxFit; }
        r = (r & 0xFFFF0000UL) | (WORD)sum;
    }
    if (p) HeapFree(GetProcessHeap(), 0, p);
    if (dx) HeapFree(GetProcessHeap(), 0, dx);
    *result = r;
    return 1;
}
static int scale_kept(float f)   /* what SetWorldTransform_NT makes of f: (int)f or 1/(int)(1/f) - close enough? */
{
    double g = f >= 1 ? (double)(int)f : 1.0 / (int)(1.0 / f + 1e-6), e = g / f - 1;
    return e < 0.002 && e > -0.002;
}
static int wx_is_identity(const XFORM *x)
{
    #define WX_NEAR(v, w) ((v) - (w) < 1e-5f && (v) - (w) > -1e-5f)
    return WX_NEAR(x->eM11, 1) && WX_NEAR(x->eM22, 1) && WX_NEAR(x->eM12, 0) && WX_NEAR(x->eM21, 0) && WX_NEAR(x->eDx, 0) && WX_NEAR(x->eDy, 0);
    #undef WX_NEAR
}
/* build 217: the transform and the viewport origin are two things. KernelEx's emulation keeps the transform's offset in the viewport
 * origin, answered GetWorldTransform with whatever origin the program itself had set, and "identity" set that origin to 0. Office 2010's
 * drawing code (MSO.DLL) reads both and adds them: contact cards, drawn into a bitmap of the changed part only (origin -8, -10),
 * came out shifted by the origin a second time, with black strips where nothing was drawn. As on NT now: no transform = identity,
 * an offset is added to the DC's own origin, and identity gives that origin back. The program's own origin is the DC's without the
 * recorded offset, whoever moved it meanwhile; Get/Set/OffsetViewportOrgEx (guarded_at) speak of the program's own origin only. */
static DWORD swt_nt(const DWORD *args); int kex_own_emf(HDC dc);
static DWORD swt_call(const DWORD *args)
{
    const XFORM *x = (const XFORM *)(ULONG_PTR)args[1]; XFORM y; DWORD a[2], dc = args[0], r; WXREC *w = wx_rec(dc); int bx, by, wx, wy, e[4];
    if (!wx_is_dc(dc)) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    if (!x || IsBadReadPtr(x, sizeof(XFORM))) return swt_nt(args);
    if (!w) wx_exts(dc, e);
    if (wx_is_identity(x) && (w ? !w->in : wx_ext_same(e))) { wx_forget(dc); return TRUE; }   /* nothing of a transform in the DC */
    wx_origins(dc, &bx, &by, &wx, &wy);
    if (w && w->in) { bx -= w->vx; by -= w->vy; }
    y = *x; y.eDx = (FLOAT)((int)x->eDx + bx); y.eDy = (FLOAT)((int)x->eDy + by);
    a[0] = dc; a[1] = (DWORD)(ULONG_PTR)&y;
    if (kex_any_emf((HDC)(ULONG_PTR)dc)) {   /* KernelEx sets the map mode behind Windows' back: the metafile had the extents without it, and a scale was lost */
        typedef int (WINAPI *T_SMM)(HDC, int); static T_SMM smm;
        if (!smm) smm = (T_SMM)(void *)kex_sysproc("GDI32.DLL", "SetMapMode");
        if (smm) smm((HDC)(ULONG_PTR)dc, MM_ANISOTROPIC);
    }
    if (!(r = swt_nt(a)) || wx_is_identity(x)) return r;
    if (!(w = wx_raw(dc))) { w = wx_remember(dc, x); w->plain = 1; }
    w->m[4] = x->eDx; w->m[5] = x->eDy; w->vx = (int)x->eDx; w->vy = (int)x->eDy; w->wx = w->wy = 0; w->in = 1; wx_exts(dc, w->ext); wx_note(w);
    return r;
}
static DWORD swt_nt(const DWORD *args)                        /* the emulation in the DC's mapping: replaces its viewport origin */
{
    typedef BOOL (WINAPI *T_SWT)(HDC, const XFORM *);
    static T_SWT nt; static LONG on = -1, nn;
    const XFORM *x = (const XFORM *)(ULONG_PTR)args[1]; XFORM y;
    if (!nt) { nt = (T_SWT)(void *)kex_prev_impl_nth("GDI32.DLL", "SetWorldTransform", 1);         /* SetWorldTransform_NT */
               if (!nt) nt = (T_SWT)(void *)kex_prev_impl("GDI32.DLL", "SetWorldTransform"); }
    if (!nt) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    wx_here(args[0]);
    if (on < 0) {
        HKEY hk; DWORD v = 1, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "NoRotateXform", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 1;
            RegCloseKey(hk);
        }
        on = v != 0;
    }
    if (on && x && !IsBadReadPtr(x, sizeof(XFORM)) && (x->eM12 > 1e-4f || x->eM12 < -1e-4f || x->eM21 > 1e-4f || x->eM21 < -1e-4f)) {
        double a = x87_sqrt((double)x->eM11 * x->eM11 + (double)x->eM12 * x->eM12), b = x87_sqrt((double)x->eM21 * x->eM21 + (double)x->eM22 * x->eM22);
        if (InterlockedIncrement(&nn) <= 6)
            kex_crashnote("SetWorldTransform: rotation/shear dropped, Windows 98 GDI cannot rotate (m11, m12, m21, m22 x 65536)",
                          (DWORD)(LONG)(x->eM11 * 65536.0f), (DWORD)(LONG)(x->eM12 * 65536.0f), (DWORD)(LONG)(x->eM21 * 65536.0f), (DWORD)(LONG)(x->eM22 * 65536.0f));
        y.eM11 = (FLOAT)(x->eM11 < 0 && x->eM11 * x->eM11 >= x->eM12 * x->eM12 ? -a : a);
        y.eM22 = (FLOAT)(x->eM22 < 0 && x->eM22 * x->eM22 >= x->eM21 * x->eM21 ? -b : b);
        y.eM12 = y.eM21 = 0; y.eDx = x->eDx; y.eDy = x->eDy;
        wx_remember(args[0], x);                                                /* build 167: text drawn rotated */
        {   DWORD rr = nt((HDC)(ULONG_PTR)args[0], &y); WXREC *w = wx_raw(args[0]);
            if (w) { w->vx = (int)y.eDx; w->vy = (int)y.eDy; w->wx = w->wy = 0; }
            return rr; }
    }
    wx_forget(args[0]);
    /* build 215: a scale KernelEx's emulation cannot hold. It keeps whole numbers and 1/n only: 0.64 became 1 (probe wxscale.c), so
     * OneNote 2010 drew a zoomed page's text at full size, cut off at the scaled edges. The exact matrix is remembered and
     * ExtTextOutW draws with it in device space (wx_text), as for ModifyWorldTransform; everything else stays as it was. */
    if (nt((HDC)(ULONG_PTR)args[0], x)) {
        if (x && x->eM11 > 0.01f && x->eM22 > 0.01f && (!scale_kept(x->eM11) || !scale_kept(x->eM22))) {
            WXREC *w; wx_remember(args[0], x);
            if ((w = wx_raw(args[0])) != NULL) { w->vx = (int)x->eDx; w->vy = (int)x->eDy; w->wx = w->wy = 0; }   /* what SetWorldTransform_NT put into the DC */
        }
        return TRUE;
    }
    return FALSE;
}

/* build 217: StartPage. A printer whose pages Windows 98 records itself (HP LaserJet) starts each page with an untouched DC; on NT the
 * transform and the program's origin stay. */
static void wx_page(DWORD dc)
{
    typedef BOOL (WINAPI *T_SO)(HDC, int, int, POINT *); static T_SO so; WXREC *w = wx_raw(dc), c; DWORD a[2], le = GetLastError();
    if (w && w->in && !wx_live(w)) {
        c = *w; wx_gone(dc); if (!so) so = (T_SO)(void *)kex_sysproc("GDI32.DLL", "SetViewportOrgEx");
        if (so) so((HDC)(ULONG_PTR)dc, c.lx - c.vx, c.ly - c.vy, NULL);
        a[0] = dc; a[1] = (DWORD)(ULONG_PTR)c.m; swt_call(a);
    }
    SetLastError(le);
}
/* build 217: USER takes the 32-bit rectangle of DrawText modulo 65536. That is right for coordinates near a scrolled origin (y = 39910 with the
 * origin at 39900), but a rectangle wider than 16 bits is cut to nonsense: .NET's TextRenderer.DrawText at a point passes 0x7FFFFFFF for "no
 * limit", and nothing was drawn. Such a rectangle is cut to what lies around the DC's origin; all others are passed on as they are. */
static void dt_axis(LONG a, LONG b, LONG o, int al, int narrow, LONG *x, LONG *y)     /* o: the origin; al: text at 0 the start, 1 the middle, 2 the end */
{
    LONGLONG w = (LONGLONG)b - a, base = o, ra, rb, k, c;
    *x = a; *y = b;
    if (w < 0 || (w <= 32767 && (SHORT)a <= (SHORT)b)) return;
    /* Windows 98 gives origins modulo 65536, too: the one meant is where the text starts, or where the rectangle is at all */
    c = (a < 0 ? -(LONGLONG)a : a) <= (b < 0 ? -(LONGLONG)b : b) ? a : b; k = (c - base + 32768) >> 16; c -= base + k * 65536;
    if (c > 4096 || c < -4096) k = a > base + 32767 || b < base - 32767 ? ((a > base ? a : b) - base + 32768) >> 16 : 0;
    if (k > -1024 && k < 1024) base += k * 65536;
    ra = a - base; rb = b - base; c = (ra + rb) >> 1;
    ra = ra < -32767 ? -32767 : ra > 32767 ? 32767 : ra; rb = rb < -32767 ? -32767 : rb > 32767 ? 32767 : rb;
    if (narrow && rb - ra > 32767) {                           /* USER's own sums are 16-bit, too */
        if (al == 2) ra = rb - 32767; else if (al == 0) rb = ra + 32767; else if (c >= -16383 && c <= 16383) { ra = c - 16383; rb = c + 16383; }
    }
    *x = (SHORT)(ra + base); *y = (SHORT)(rb + base);
    if (*x > *y) { if (al == 2) *x = -32768; else *y = 32767; }
}
static int dt_fit(DWORD dc, const RECT *q, UINT fl, RECT *t)  /* 1: draw with t instead of q; for DT_CALCRECT t starts at 0,0 */
{
    typedef BOOL (WINAPI *T_DL)(HDC, POINT *, int); static T_DL dl; POINT o = { 0, 0 }; LONGLONG w, h;
#define DT_FAR(v) ((v) != (SHORT)(v))
    if (!DT_FAR(q->left) && !DT_FAR(q->top) && !DT_FAR(q->right) && !DT_FAR(q->bottom) && !((fl & DT_CALCRECT) && (q->left > 16383 || q->top > 16383)) && q->right - q->left <= 32767 && q->bottom - q->top <= 32767) return 0;
#undef DT_FAR
    if (fl & DT_CALCRECT) {
        w = (LONGLONG)q->right - q->left; h = (LONGLONG)q->bottom - q->top; t->left = t->top = 0;
        t->right = w > 32767 ? 32767 : w < -32767 ? -32767 : (LONG)w; t->bottom = h > 32767 ? 32767 : h < -32767 ? -32767 : (LONG)h; return 1;
    }
    if (!dl) dl = (T_DL)(void *)kex_sysproc("GDI32.DLL", "DPtoLP");
    if (!dl || !dl((HDC)(ULONG_PTR)dc, &o, 1)) o.x = o.y = 0;
    dt_axis(q->left, q->right, o.x, fl & DT_CENTER ? 1 : fl & DT_RIGHT ? 2 : 0, fl & (DT_WORDBREAK | DT_CENTER | DT_END_ELLIPSIS | DT_PATH_ELLIPSIS | DT_WORD_ELLIPSIS), &t->left, &t->right);
    dt_axis(q->top, q->bottom, o.y, fl & DT_VCENTER ? 1 : fl & DT_BOTTOM ? 2 : 0, fl & DT_VCENTER, &t->top, &t->bottom);
    return 1;
}

/* build 208: ModifyWorldTransform with MWT_LEFTMULTIPLY / MWT_RIGHTMULTIPLY. KernelEx 4.5.2 accepts only MWT_IDENTITY
 * and fails the others with ERROR_CALL_NOT_IMPLEMENTED. Office 2010 (MSO.DLL) draws every text run that way: SaveDC,
 * ModifyWorldTransform(LEFTMULTIPLY, the run's zoom and position), CreateFont + ExtTextOutW at local coordinates,
 * RestoreDC (its shapes are drawn in device coordinates with an identity transform). With the call refused,
 * PowerPoint 2010 drew slide text unscaled at the slide's top left corner (measured with GdiCallTrace). KernelEx's own
 * scale emulation (SetWorldTransform_NT, the DC's mapping extents) keeps only 1/n or whole-number scales (0.27 became 1/3),
 * so when the DC has no transform yet the product is not given to the DC at all: kexnt remembers the exact matrix and
 * ExtTextOutW on that DC is drawn in device space with a font scaled by the matrix (wx_text, which also serves rotated
 * text), GetWorldTransform answers with the matrix. RestoreDC / DeleteDC / MWT_IDENTITY forget it. On a DC that
 * already has a transform the product goes through SetWorldTransform as before. */
static void wx_combine(XFORM *r, const XFORM *a, const XFORM *b)   /* r = a then b (CombineTransform) */
{
    XFORM t;
    t.eM11 = a->eM11 * b->eM11 + a->eM12 * b->eM21; t.eM12 = a->eM11 * b->eM12 + a->eM12 * b->eM22;
    t.eM21 = a->eM21 * b->eM11 + a->eM22 * b->eM21; t.eM22 = a->eM21 * b->eM12 + a->eM22 * b->eM22;
    t.eDx = a->eDx * b->eM11 + a->eDy * b->eM21 + b->eDx; t.eDy = a->eDx * b->eM12 + a->eDy * b->eM22 + b->eDy;
    *r = t;
}
/* build 214: CombineTransform. Windows 98's GDI32 has a stub (returns 0, result untouched) and KernelEx has none. The ink engine
 * (INKOBJ.DLL) makes its ink-to-pixel matrix with it and does not look at the result: stored strokes were drawn at 1 ink unit =
 * 1 pixel, far outside the page - OneNote 2010 showed a stroke only while it was being drawn. The result may be one of the operands. */
BOOL KEXAPI kex_CombineTransform(XFORM *r, const XFORM *a, const XFORM *b)
{
    if (!r || !a || !b) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    wx_combine(r, a, b);
    return TRUE;
}
static DWORD mwt_call(const DWORD *args)
{
    typedef BOOL (WINAPI *T_MWT)(HDC, const XFORM *, DWORD); typedef BOOL (WINAPI *T_GWT)(HDC, XFORM *);
    static T_MWT prev; static T_GWT gwt; static LONG nn;
    DWORD dc = args[0], mode = args[2]; const XFORM *x = (const XFORM *)(ULONG_PTR)args[1];
    WXREC *w; XFORM cur, res; DWORD a2[2]; int moved = 0;
    if (!wx_is_dc(dc)) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    if (!prev) prev = (T_MWT)(void *)kex_prev_impl("GDI32.DLL", "ModifyWorldTransform");
    if (!gwt) gwt = (T_GWT)(void *)kex_prev_impl("GDI32.DLL", "GetWorldTransform");
    if (mode == MWT_IDENTITY) {
        static const XFORM one = { 1, 0, 0, 1, 0, 0 };
        a2[0] = dc; a2[1] = (DWORD)(ULONG_PTR)&one; return swt_call(a2);
    }
    if (mode != MWT_LEFTMULTIPLY && mode != MWT_RIGHTMULTIPLY) {
        if (!prev) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
        return prev((HDC)(ULONG_PTR)dc, x, mode);
    }
    if (!x || IsBadReadPtr(x, sizeof(XFORM))) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if ((w = wx_rec(dc)) != NULL) {
        cur.eM11 = w->m[0]; cur.eM12 = w->m[1]; cur.eM21 = w->m[2]; cur.eM22 = w->m[3]; cur.eDx = w->m[4]; cur.eDy = w->m[5];
    } else if (!gwt || !gwt((HDC)(ULONG_PTR)dc, &cur)) {
        cur.eM11 = cur.eM22 = 1; cur.eM12 = cur.eM21 = cur.eDx = cur.eDy = 0;
    } else {                                           /* the DC's own mapping: its origin stays out of the transform (swt_call adds it) */
        moved = cur.eDx != 0 || cur.eDy != 0; cur.eDx = cur.eDy = 0;
    }
    if (mode == MWT_LEFTMULTIPLY) wx_combine(&res, x, &cur); else wx_combine(&res, &cur, x);
    if (InterlockedIncrement(&nn) <= 6)
        kex_crashnote("ModifyWorldTransform multiply (mode, m11 x 65536, m22 x 65536, dx|dy<<16)", mode,
                      (DWORD)(LONG)(res.eM11 * 65536.0f), (DWORD)(LONG)(res.eM22 * 65536.0f),
                      ((DWORD)(LONG)res.eDx & 0xFFFF) | ((DWORD)(LONG)res.eDy << 16));
    if (w || (!moved && wx_is_identity(&cur))) {       /* the DC itself keeps no transform: remember the exact one */
        if (w && !wx_is_identity(&cur)) { a2[0] = dc; a2[1] = (DWORD)(ULONG_PTR)&res; return swt_call(a2); }
        wx_remember(dc, &res);
        return TRUE;
    }
    a2[0] = dc; a2[1] = (DWORD)(ULONG_PTR)&res;
    return swt_call(a2);
}


/* build 217: glyph numbers a font does not have, recorded into a metafile. Windows 98 looks up their widths past the end of its table and GDI.EXE faults, with
 * every font (probes/rasgl.c); into a bitmap or window it draws nothing. NT records the missing glyph. A program gets there with a substitute's numbers and the
 * wrong font selected: Word 2010 ended when Chinese text was fetched from the clipboard as a picture. */
static WORD *glyph_limit(const DWORD *a, WORD *tmp, UINT max)       /* ExtTextOutW's arguments; NULL: they are all right */
{
    typedef DWORD (WINAPI *T_OT)(HGDIOBJ); typedef HDC (WINAPI *T_CD)(HDC); typedef HGDIOBJ (WINAPI *T_CO)(HDC, UINT); typedef HGDIOBJ (WINAPI *T_SO)(HDC, HGDIOBJ); typedef BOOL (WINAPI *T_DD)(HDC); typedef DWORD (WINAPI *T_FD)(HDC, DWORD, DWORD, LPVOID, DWORD); typedef BOOL (WINAPI *T_TM)(HDC, TEXTMETRICA *);
    static T_OT ot; static T_CD cd; static T_CO co; static T_SO so; static T_DD dd; static T_FD fd; static T_TM tm; const WORD *g = (const WORD *)(ULONG_PTR)a[5]; UINT n = a[6], i; WORD top = 0, *o; DWORD cnt; BYTE b[2]; WORD miss = 0; HDC m; HGDIOBJ f, old; TEXTMETRICA t; DWORD le = GetLastError();
    if (!(a[3] & ETO_GLYPH_INDEX) || !g || !n || n > 8192 || IsBadReadPtr(g, n * sizeof(WORD))) return NULL;
    for (i = 0; i < n; i++) if (g[i] > top) top = g[i];
    if (top < 256) return NULL;
    if (!tm) { ot = (T_OT)(void *)kex_sysproc("GDI32.DLL", "GetObjectType"); cd = (T_CD)(void *)kex_sysproc("GDI32.DLL", "CreateCompatibleDC"); co = (T_CO)(void *)kex_sysproc("GDI32.DLL", "GetCurrentObject"); so = (T_SO)(void *)kex_sysproc("GDI32.DLL", "SelectObject");
               dd = (T_DD)(void *)kex_sysproc("GDI32.DLL", "DeleteDC"); fd = (T_FD)(void *)kex_sysproc("GDI32.DLL", "GetFontData"); tm = (T_TM)(void *)kex_sysproc("GDI32.DLL", "GetTextMetricsA"); }
    if (!ot || !cd || !co || !so || !dd || !fd || !tm || ot((HGDIOBJ)(ULONG_PTR)a[0]) != OBJ_ENHMETADC) { SetLastError(le); return NULL; }
    cnt = 256; if ((f = co((HDC)(ULONG_PTR)a[0], OBJ_FONT)) != NULL && (m = cd(NULL)) != NULL) {    /* asked in a memory DC, as in em_glyphs */
        if ((old = so(m, f)) != NULL) { if (fd(m, 0x7078616D /* maxp */, 4, b, 2) == 2) cnt = b[0] << 8 | b[1]; else if (tm(m, &t)) miss = t.tmDefaultChar; so(m, old); }
        dd(m);
    }
    SetLastError(le); if (top < cnt) return NULL;
    o = n <= max ? tmp : (WORD *)HeapAlloc(GetProcessHeap(), 0, n * sizeof(WORD)); if (!o) return NULL;
    for (i = 0; i < n; i++) o[i] = g[i] < cnt ? g[i] : miss;
    return o;
}
/* build 225: GetRandomRgn for programs with an NT rule (KEXSETUP: GDI32.GetRandomRgn=KEXNT.0). On NT only the system region (4) is in
 * screen coordinates; the clip region (1), the meta region (2) and both together (3) are relative to the DC, as on Windows 98.
 * KernelEx's GetRandomRgn_NT moved every one of them by the DC's origin. Office's own GDI+ (OGL.DLL) reads the clip region this way when
 * it draws on a window: its fills were cut by a region moved to the right and down, and OneNote 2007's page kept what was on the
 * screen before. Probes rndrgn.c, oglclr.c. */
static DWORD random_rgn(const DWORD *args)
{
    typedef int (WINAPI *T_GRR)(HDC, HRGN, int); typedef BOOL (WINAPI *T_GDO)(HDC, POINT *); typedef int (WINAPI *T_OR)(HRGN, int, int);
    static T_GRR grr; static T_GDO gdo; static T_OR ofs; POINT p; int r;
    if (!ofs) { gdo = (T_GDO)(void *)kex_sysproc("GDI32.DLL", "GetDCOrgEx"); grr = (T_GRR)(void *)kex_sysproc("GDI32.DLL", "GetRandomRgn"); ofs = (T_OR)(void *)kex_sysproc("GDI32.DLL", "OffsetRgn"); }
    if (!grr || !gdo || !ofs) { SetLastError(ERROR_PROC_NOT_FOUND); return (DWORD)-1; }
    r = grr((HDC)(ULONG_PTR)args[0], (HRGN)(ULONG_PTR)args[1], (int)args[2]);
    if (r > 0 && args[2] == 4 && gdo((HDC)(ULONG_PTR)args[0], &p)) ofs((HRGN)(ULONG_PTR)args[1], p.x, p.y);
    return (DWORD)r;
}
/* build NEXT: DestroyIcon / DestroyCursor with a handle the program has destroyed before. NT answers FALSE and nothing happens. A Windows 98 icon
 * handle is a 16-bit memory block, and the call frees whatever has that number by now, and says TRUE: when it is the block of a message on its
 * way between two programs, USER.EXE faults on it (Outlook 2007 while it closed: 001e:1dd7, WM_COPYDATA to the taskbar for its tray icon; probe
 * iconstale.c). A handle that was destroyed here is only passed on when its block is an icon again. */
static volatile LONG g_dead[256];                 /* one bit per selector */
static int is_icon_now(DWORD h)                   /* CURSORICONINFO: hot spot, width, height, bytes per line, planes, bits per pixel */
{
    typedef BOOL (WINAPI *T_GTSE)(HANDLE, DWORD, LDT_ENTRY *); static T_GTSE gtse; LDT_ENTRY d; const WORD *p; DWORD w, n, bpp;
    if (!gtse) gtse = (T_GTSE)(void *)kex_sysproc("KERNEL32.DLL", "GetThreadSelectorEntry");
    if (!gtse || !gtse(GetCurrentThread(), h | 7, &d)) return 1;                               /* cannot tell: as before */
    if (!d.HighWord.Bits.Pres || d.HighWord.Bits.Type < 0x10) return 0;                        /* a free selector */
    p = (const WORD *)(ULONG_PTR)(d.BaseLow | (DWORD)d.HighWord.Bits.BaseMid << 16 | (DWORD)d.HighWord.Bits.BaseHi << 24);
    if (IsBadReadPtr(p, 12)) return 0;
    w = p[2]; n = p[3]; bpp = p[5] >> 8;
    return w && n && w <= 1024 && n <= 1024 && p[0] <= w && p[1] <= n && (p[5] & 255) == 1 && (bpp == 1 || bpp == 4 || bpp == 8 || bpp == 15 || bpp == 16 || bpp == 24 || bpp == 32) &&
           p[4] >= (w + 15) / 16 * 2 && p[4] <= (w + 15) / 16 * 2 * 32;
}
static int icon_gone(DWORD h, DWORD caller)       /* 1: destroyed before and not an icon now */
{
    static LONG n; DWORD i = h >> 3;
    if (h >= 0x10000 || !(g_dead[i >> 5] & (1L << (i & 31))) || is_icon_now(h)) return 0;
    if (InterlockedIncrement(&n) <= 20) kex_crashnote("DestroyIcon: this one was destroyed before, not passed on (handle, caller)", h, caller, 0, 0);
    return 1;
}
static void icon_dead(DWORD h) { DWORD i = h >> 3; if (h && h < 0x10000) __sync_fetch_and_or(&g_dead[i >> 5], 1L << (i & 31)); }
static DWORD guarded_at1(const char *dll, const char *name, FARPROC *cache, int nargs, const DWORD *args, DWORD caller);
static DWORD guarded_at(const char *dll, const char *name, FARPROC *cache, int nargs, const DWORD *args, DWORD caller)
{
    if (nargs == 8 && args && name[0] == 'E' && (args[3] & ETO_GLYPH_INDEX) && !lstrcmpA(name, "ExtTextOutW")) {
        WORD t[64], *g = glyph_limit(args, t, 64); DWORD b[9], r;
        if (g) { b[0] = args[-1]; memcpy(b + 1, args, 8 * sizeof(DWORD)); b[6] = (DWORD)(ULONG_PTR)g; r = guarded_at1(dll, name, cache, nargs, b + 1, caller); if (g != t) HeapFree(GetProcessHeap(), 0, g); return r; }
    }
    return guarded_at1(dll, name, cache, nargs, args, caller);
}
static DWORD guarded_at1(const char *dll, const char *name, FARPROC *cache, int nargs, const DWORD *args, DWORD caller)
{
    GSAVE s; DWORD r, va[6]; FARPROC fn = *cache; WXREC *vr = NULL, *vm = NULL; RECT tr, *tro = NULL; UINT tfl = 0; int dying = 0;
    { void kex_hang_note_call(const char *n); LONG kex_hang_drawn(void); if (!kex_hang_drawn()) kex_hang_note_call(name); }
    if (g_mv_hwnd && args && nargs >= 1 && (DWORD)g_mv_tid != GetCurrentThreadId() &&
        (!lstrcmpA(name, "BitBlt") || !lstrcmpA(name, "StretchDIBits") || !lstrcmpA(name, "SetDIBitsToDevice"))) {
        typedef HWND (WINAPI *T_WFDC)(HDC); static T_WFDC wfdc;     /* build 132: wait for a move of this window */
        DWORD le = GetLastError(), t0 = GetTickCount(); static LONG nw;
        if (!wfdc) wfdc = (T_WFDC)(void *)kex_sysproc("USER32.DLL", "WindowFromDC");
        if (wfdc && (LONG)(ULONG_PTR)wfdc((HDC)(ULONG_PTR)args[0]) == g_mv_hwnd && GetTickCount() - (DWORD)g_mv_tick < 1000) {
            while (g_mv_hwnd && GetTickCount() - t0 < 200) Sleep(1);
            if (g_pos_on == 1 && InterlockedIncrement(&nw) <= 40) kex_crashnote("winpos: blit from another thread waited for a move (ms, -, -, -)", GetTickCount() - t0, 0, 0, 0);
        }
        SetLastError(le);
    }
    if (rel_skip(name, nargs, args, &r)) return r;                /* build 165: cache DC after ReleaseDC */
    if (args && nargs == 3 && name[0] == 'M' && !lstrcmpA(name, "ModifyWorldTransform")) {   /* build 208 */
        r = mwt_call(args);
        if (g_gct_on > 0) { DWORD le = GetLastError(); gct_note(name, args, nargs, r, caller); SetLastError(le); }
        return r;
    }
    if (args && nargs == 1 && name[0] == 'D' && (!lstrcmpA(name, "DestroyIcon") || !lstrcmpA(name, "DestroyCursor"))) {
        dying = 1;
        if (icon_gone(args[0], caller)) { SetLastError(ERROR_INVALID_CURSOR_HANDLE); return FALSE; }
    }
    if (args && nargs == 3 && name[0] == 'G' && !lstrcmpA(name, "GetRandomRgn")) {
        r = random_rgn(args);
        if (g_gct_on > 0) { DWORD le = GetLastError(); gct_note(name, args, nargs, r, caller); SetLastError(le); }
        return r;
    }
    if (args && nargs == 2 && name[0] == 'G' && !lstrcmpA(name, "GetWorldTransform")) {   /* build 208; 225: identity when none was set */
        WXREC *w = wx_rec(args[0]); XFORM *o = (XFORM *)(ULONG_PTR)args[1];
        if (!o || IsBadWritePtr(o, sizeof(XFORM)) || !wx_is_dc(args[0])) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
        if (w) { o->eM11 = w->m[0]; o->eM12 = w->m[1]; o->eM21 = w->m[2]; o->eM22 = w->m[3]; o->eDx = w->m[4]; o->eDy = w->m[5]; }
        else { o->eM11 = o->eM22 = 1; o->eM12 = o->eM21 = o->eDx = o->eDy = 0; }
        if (g_gct_on > 0) { DWORD le = GetLastError(); gct_note(name, args, nargs, TRUE, caller); SetLastError(le); }
        return TRUE;
    }
    if (g_wx_any && args && (nargs == 2 || nargs == 4) && (name[0] == 'G' || name[0] == 'S' || name[0] == 'O') &&      /* NEXT: the program's own origin */
        (!lstrcmpA(name, "GetViewportOrgEx") || !lstrcmpA(name, "SetViewportOrgEx") || !lstrcmpA(name, "OffsetViewportOrgEx")) && (vr = wx_rec(args[0])) != NULL) {
        if (!vr->in) vr = NULL;
        else if (name[0] == 'S') { va[0] = args[0]; va[1] = args[1] + vr->vx; va[2] = args[2] + vr->vy; va[3] = args[3]; args = va; }
    }
    if (args && (nargs == 5 || nargs == 6) && name[0] == 'D' && name[4] == 'T' && args[3] &&         /* NEXT */
        (!lstrcmpA(name, "DrawTextW") || !lstrcmpA(name, "DrawTextA") || !lstrcmpA(name, "DrawTextExW") || !lstrcmpA(name, "DrawTextExA"))) {
        RECT *q = (RECT *)(ULONG_PTR)args[3]; int i;
        /* DrawTextA/W with DT_TABSTOP: bits 8-15 are the tab width, so 0x400 is a width of 4 and no DT_CALCRECT */
        tfl = nargs == 5 && (args[4] & DT_TABSTOP) ? args[4] & ~0xFF00u : args[4];
        if (!IsBadWritePtr(q, sizeof(RECT)) && dt_fit(args[0], q, tfl, &tr)) {      /* see dt_axis */
            tro = q; for (i = 0; i < nargs; i++) va[i] = args[i];
            va[3] = (DWORD)(ULONG_PTR)&tr; args = va;
        }
    }
    if (g_wx_any && args && (nargs == 2 || nargs == 4 || nargs == 6) && !vr && wx_map_call(name)) {
        if ((vm = wx_rec(args[0])) != NULL && !vm->in) vm = NULL;
    }
    if (g_wx_any && args && nargs == 1 && (!lstrcmpA(name, "DeleteDC") ||             /* build 167 */
        !lstrcmpA(name, "CloseEnhMetaFile") || !lstrcmpA(name, "CloseMetaFile"))) wx_gone(args[0]);   /* NEXT: the next metafile often gets the same handle */
    if (g_wx_any && args && nargs == 8 && caller != EM_RAW && name[0] == 'E' && !lstrcmpA(name, "ExtTextOutW")) {
        WXREC *w = wx_find(args[0]); DWORD le = GetLastError();
        if (w && wx_text(w, args, &r)) return r;
        SetLastError(le);
    }
    if (args && nargs == 2 && name[0] == 'S' && !lstrcmpA(name, "SetWorldTransform")) {   /* build 166 */
        r = swt_call(args);
        if (g_gct_on > 0) { DWORD le = GetLastError(); gct_note(name, args, nargs, r, caller); SetLastError(le); }
        return r;
    }
    if (g_pos_on == 1 && args && nargs >= 1 && (!lstrcmpA(name, "BitBlt") || !lstrcmpA(name, "StretchDIBits") || !lstrcmpA(name, "SetDIBitsToDevice")))
        pos_check_dc(name, (HDC)(ULONG_PTR)args[0]);              /* build 132: WinPosTrace */
    { extern volatile LONG kex_glass_pending; void kex_glass_apply_pending(void); if (kex_glass_pending) kex_glass_apply_pending(); }   /* layered_ext.c (build 51) */
    if (!fn) { fn = kex_prev_impl(dll, name); if (!fn) { SetLastError(ERROR_PROC_NOT_FOUND); return 0; } *cache = fn; }
    if (name[0] == 'D' && nargs == 1 && args && (!lstrcmpA(name, "DispatchMessageW") || !lstrcmpA(name, "DispatchMessageA"))) {
        const MSG *m = (const MSG *)(ULONG_PTR)args[0];
        if (m && m->message == WM_PAINT) InterlockedIncrement(&kex_st_paint);
        stat_tick();
        fev_thread();
        if (m && ((m->message >= 0x0100 && m->message <= 0x0105) || m->message == 0x0201 || m->message == 0x0202 || m->message == 0x0204))
            fev_add(m->message, (DWORD)(ULONG_PTR)m->hwnd, (DWORD)m->wParam, (DWORD)m->lParam);
        if (m && (m->message == 0x0201 || m->message == 0x0202 || m->message == 0x0204)) {   /* build 127: timeline (prof_ext.c) */
            void kex_tl_event(const char *what, DWORD a, DWORD b, DWORD c);
            kex_tl_event(m->message == 0x0201 ? "CLICK left down dispatched (window, x|y<<16, message age ms)" :
                         m->message == 0x0202 ? "CLICK left up dispatched (window, x|y<<16, message age ms)" : "CLICK right down dispatched (window, x|y<<16, message age ms)",
                         (DWORD)(ULONG_PTR)m->hwnd, (DWORD)m->lParam, GetTickCount() - m->time);
        }
        if (m && (m->message == 0x0201 || m->message == 0x0202)) {   /* build 114: every left click Chrome dispatches */
            static LONG nc; if (InterlockedIncrement(&nc) <= 400)
                kex_crashnote(m->message == 0x0201 ? "click: WM_LBUTTONDOWN dispatched (window, x|y<<16, tick, thread)" : "click: WM_LBUTTONUP dispatched (window, x|y<<16, tick, thread)",
                              (DWORD)(ULONG_PTR)m->hwnd, (DWORD)m->lParam, GetTickCount(), GetCurrentThreadId());
        }
    }
    s.ebx = s.esi = s.edi = 0; s.magic = GSAVE_MAGIC; s.retries = 0; s.name = name; s.seh = s.seh2 = 0;
    { static volatile LONG reg; if (!reg && !InterlockedExchange(&reg, 1)) guard_recover_register(); }
    if (g_drw_on < 0) {                                       /* build 132: DrawTrace */
        HKEY k; DWORD v = 0, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
            if (RegQueryValueExA(k, "DrawTrace", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 0;
            RegCloseKey(k);
        }
        g_drw_on = v == 1;
    }
    if (g_drw_on == 1 && args && (!lstrcmpA(name, "DrawCaption") || !lstrcmpA(name, "DrawFrameControl") || !lstrcmpA(name, "DrawEdge") ||
        !lstrcmpA(name, "FillRect") || !lstrcmpA(name, "PatBlt") || !lstrcmpA(name, "BitBlt") || !lstrcmpA(name, "StretchBlt") ||
        !lstrcmpA(name, "StretchDIBits") || !lstrcmpA(name, "SetDIBitsToDevice"))) { DWORD le = GetLastError(); drw_note(name, args, nargs); SetLastError(le); }
    if (g_txt_on < 0) txt_init();
    if (g_txt_on == 1 && args && name[0] == 'E') txt_before(name, args, nargs);   /* build 132: TextTrace */
    /* build 164: Windows 98 keeps region / rectangle coordinates as 16-bit values and wraps anything outside
     * -32768..32767 without failing (probe rgnbig.c: a clip rect with bottom 32768 or top -40000 -> empty region, bottom
     * 65686 -> 150, x 40000 -> -25536); NT keeps 32 bits. Cairo (Basilisk / Pale Moon content painting) builds clip
     * regions from page-sized rects it does not cut to the surface -> on long pages elements vanished, were cut off at
     * straight edges or landed at wrapped positions. The coordinates are clamped to +-32767 in a copy: the same result as
     * NT on every surface Windows 98 can have (all smaller than 32767 pixels). */
    if (g_bo_any && args && nargs >= 1 && name[0] != 'G' && (rect16_kind(name, nargs) == 2 || rect16_kind(name, nargs) == 4)) {   /* build 217 */
        DWORD a2[8], le = GetLastError(); RECT rc; POINT o, hi; int k4 = rect16_kind(name, nargs) == 4, i; const int *v = k4 ? (const int *)(ULONG_PTR)args[1] : (const int *)&args[1];
        if (nargs <= 8 && bo_high(args[0], &o, &hi) && v && !(k4 && IsBadReadPtr(v, sizeof rc)) && (r16_out(v[0]) || r16_out(v[1]) || r16_out(v[2]) || r16_out(v[3]))) {
            memcpy(a2, args, nargs * sizeof(DWORD));
            for (i = 0; i < 4; i++) { int c = i & 1 ? bo_cut(v[i], o.y, hi.y) : bo_cut(v[i], o.x, hi.x); if (k4) ((int *)&rc)[i] = c; else a2[1 + i] = (DWORD)c; }
            if (k4) a2[1] = (DWORD)(ULONG_PTR)&rc;
            SetLastError(le);
            return guarded_at(dll, name, cache, nargs, a2, caller);
        }
        SetLastError(le);
    }
    if (args && nargs >= 1 && name[0] != 'G' && (rect16_kind(name, nargs) > 0)) {
        int kind = rect16_kind(name, nargs); DWORD a2[8]; RECT rc; char *copy = NULL; int need = 0, i;
        DWORD le = GetLastError();
        memcpy(a2, args, (nargs > 8 ? 8 : nargs) * sizeof(DWORD));
        if (kind == 1 || kind == 2) {                     /* 4 ints at args[0..3] / args[1..4] */
            int o = kind == 1 ? 0 : 1;
            for (i = 0; i < 4; i++) if (r16_out((int)args[o + i])) { a2[o + i] = (DWORD)r16((int)args[o + i]); need = 1; }
        } else if (kind == 3 || kind == 4) {              /* RECT * at args[0] (CreateRectRgnIndirect) / args[1] (FillRect) */
            const RECT *pr = (const RECT *)(ULONG_PTR)args[kind == 3 ? 0 : 1];
            if (pr && !IsBadReadPtr(pr, sizeof(RECT)) && (r16_out(pr->left) || r16_out(pr->top) || r16_out(pr->right) || r16_out(pr->bottom))) {
                rc.left = r16(pr->left); rc.top = r16(pr->top); rc.right = r16(pr->right); rc.bottom = r16(pr->bottom);
                a2[kind == 3 ? 0 : 1] = (DWORD)(ULONG_PTR)&rc; need = 1;
            }
        } else if (kind == 5) {                           /* ExtCreateRegion(xform, size, RGNDATA *) */
            const RGNDATA *d = (const RGNDATA *)(ULONG_PTR)args[2]; DWORD sz = args[1];
            if (d && sz >= sizeof(RGNDATAHEADER) && sz < 0x1000000 && !IsBadReadPtr(d, sz) && d->rdh.iType == RDH_RECTANGLES &&
                sizeof(RGNDATAHEADER) + (DWORD)d->rdh.nCount * sizeof(RECT) <= sz) {
                const RECT *rs = (const RECT *)d->Buffer; DWORD k;
                for (k = 0; k < d->rdh.nCount && !need; k++) need = r16_out(rs[k].left) || r16_out(rs[k].top) || r16_out(rs[k].right) || r16_out(rs[k].bottom);
                need = need || r16_out(d->rdh.rcBound.left) || r16_out(d->rdh.rcBound.top) || r16_out(d->rdh.rcBound.right) || r16_out(d->rdh.rcBound.bottom);
                if (need && (copy = (char *)HeapAlloc(GetProcessHeap(), 0, sz)) != NULL) {
                    RGNDATA *c = (RGNDATA *)copy; RECT *cr = (RECT *)c->Buffer; memcpy(copy, d, sz);
                    for (k = 0; k < c->rdh.nCount; k++) { cr[k].left = r16(cr[k].left); cr[k].top = r16(cr[k].top); cr[k].right = r16(cr[k].right); cr[k].bottom = r16(cr[k].bottom); }
                    c->rdh.rcBound.left = r16(c->rdh.rcBound.left); c->rdh.rcBound.top = r16(c->rdh.rcBound.top);
                    c->rdh.rcBound.right = r16(c->rdh.rcBound.right); c->rdh.rcBound.bottom = r16(c->rdh.rcBound.bottom);
                    a2[2] = (DWORD)(ULONG_PTR)copy;
                } else need = 0;
            }
        }
        if (need) {
            static LONG nn;
            if (InterlockedIncrement(&nn) <= 8) {
                char t[96]; lstrcpyA(t, "gdi 16-bit: coordinates clamped to +-32767 for "); lstrcatA(t, name); lstrcatA(t, " (a1..a4)");
                kex_crashnote(t, args[0], nargs > 1 ? args[1] : 0, nargs > 2 ? args[2] : 0, nargs > 3 ? args[3] : 0);
            }
            SetLastError(le);
            r = guarded_at(dll, name, cache, nargs, a2, caller);
            if (copy) { le = GetLastError(); HeapFree(GetProcessHeap(), 0, copy); SetLastError(le); }
            return r;
        }
        SetLastError(le);
    }
    /* build 132: ETO_PDY (0x2000, Windows 2000+): lpDx holds an x AND a y advance per glyph. Windows 98 does not know
     * the flag and reads the pairs as x advances - every second glyph got the y value (0) as its advance: Basilisk /
     * Pale Moon drew "7 0 5 0 4 0 ..." -> tab titles in pieces ("Restore   S"), labels without their last character
     * ("Cop"), and Windows 98 does not draw a bitmap-font glyph whose advance is 0 at all (probe etog.c). Measured
     * with KexNG\TextTrace: options 0x2010 (glyph indices + ETO_PDY). The pairs become plain x advances and the flag is
     * cleared; a non-zero y advance (vertical offsets, rare in horizontal text) is noted, its x part is kept. */
    if (args && nargs == 8 && (args[3] & 0x2000) && args[7] && (int)args[6] > 0 && (int)args[6] <= 4096 && name[0] == 'E' &&
        (!lstrcmpA(name, "ExtTextOutW") || !lstrcmpA(name, "ExtTextOutA"))) {
        const INT *pdx = (const INT *)(ULONG_PTR)args[7]; int n = (int)args[6], k, ny = 0; DWORD le = GetLastError();
        if (!IsBadReadPtr(pdx, 2 * n * sizeof(INT))) {
            INT *dx = (INT *)HeapAlloc(GetProcessHeap(), 0, n * sizeof(INT));
            if (dx) {
                DWORD a2[8];
                for (k = 0; k < n; k++) { dx[k] = pdx[2 * k]; if (pdx[2 * k + 1]) ny++; }
                if (ny) { static LONG nn; if (InterlockedIncrement(&nn) <= 10) kex_crashnote("ExtTextOut ETO_PDY with y advances - x kept, y dropped (glyphs, with y, -, -)", (DWORD)n, (DWORD)ny, 0, 0); }
                memcpy(a2, args, sizeof(a2)); a2[3] &= ~0x2000UL; a2[7] = (DWORD)(ULONG_PTR)dx;
                SetLastError(le);
                r = guarded_at(dll, name, cache, nargs, a2, caller);
                le = GetLastError(); HeapFree(GetProcessHeap(), 0, dx); SetLastError(le);
                return r;
            }
        }
        SetLastError(le);
    }
    /* build 132: plain x advances (after the ETO_PDY conversion above) whose LAST value is 0: NT draws the last glyph
     * whole (the last advance only moves the pen afterwards); Windows 98 does not draw a bitmap-font glyph whose
     * advance is 0 (probe etog.c: MS Serif "Copy", dx 7 5 5 0 -> ink ends after "Cop"; TrueType is not affected).
     * Gecko ends every run with 0 -> labels in bitmap fonts lost their last character ("Cop", "Restore Sessio").
     * Raster fonts only; the last advance becomes the font's widest character in a private copy (not with TA_UPDATECP,
     * where it moves the current position); every glyph stays where the program put it. */
    if (args && nargs == 8 && !(args[3] & 0x2000) && args[7] && (int)args[6] > 0 && (int)args[6] <= 4096 && name[0] == 'E' &&
        (!lstrcmpA(name, "ExtTextOutW") || !lstrcmpA(name, "ExtTextOutA"))) {
        typedef UINT (WINAPI *T_GTA)(HDC); typedef BOOL (WINAPI *T_GTM)(HDC, LPTEXTMETRICA);
        static T_GTA gta; static T_GTM gtm; const INT *dx = (const INT *)(ULONG_PTR)args[7]; int n = (int)args[6];
        if (!gta) { gta = (T_GTA)(void *)kex_sysproc("GDI32.DLL", "GetTextAlign"); gtm = (T_GTM)(void *)kex_sysproc("GDI32.DLL", "GetTextMetricsA"); }
        if (gta && gtm && !IsBadReadPtr(dx, n * sizeof(INT)) && dx[n - 1] == 0) {
            DWORD le = GetLastError(); TEXTMETRICA tm;
            if (!(gta((HDC)(ULONG_PTR)args[0]) & TA_UPDATECP) && gtm((HDC)(ULONG_PTR)args[0], &tm) &&
                !(tm.tmPitchAndFamily & (TMPF_TRUETYPE | TMPF_VECTOR)) && tm.tmMaxCharWidth > 0) {
                INT *ndx = (INT *)HeapAlloc(GetProcessHeap(), 0, n * sizeof(INT));
                if (ndx) {
                    DWORD a2[8]; memcpy(ndx, dx, n * sizeof(INT)); ndx[n - 1] = tm.tmMaxCharWidth;
                    memcpy(a2, args, sizeof(a2)); a2[7] = (DWORD)(ULONG_PTR)ndx;
                    SetLastError(le);
                    r = guarded_at(dll, name, cache, nargs, a2, caller);
                    le = GetLastError(); HeapFree(GetProcessHeap(), 0, ndx); SetLastError(le);
                    return r;
                }
            }
            SetLastError(le);
        }
    }
    if (args && nargs == 3 && name[0] == 'G' && name[3] == 'K' &&   /* build 217 */
        (!lstrcmpA(name, "GetKerningPairsW") || !lstrcmpA(name, "GetKerningPairsA") || !lstrcmpA(name, "GetKerningPairs")) &&
        (!args[2] || !IsBadWritePtr((void *)(ULONG_PTR)args[2], args[1] < 65536 ? args[1] * sizeof(KERNINGPAIR) : 1))) {
        if (kern_big(args, name[15] == 'W', &r)) return r;
        if (!args[2] && args[1]) {      /* a number but no place: NT counts the pairs; Windows 98 faults and the font is lost for all programs */
            DWORD a2[3]; a2[0] = args[0]; a2[1] = a2[2] = 0;
            return guarded_at(dll, name, cache, nargs, a2, caller);
        }
    }
    if (args && nargs == 6 && (args[5] & KEX_KERN) && name[0] == 'G' && name[3] == 'C' &&   /* build 217 */
        (!lstrcmpA(name, "GetCharacterPlacementW") || !lstrcmpA(name, "GetCharacterPlacementA")) &&
        place_big((void *)fn, args, name[21] == 'W', &r)) return r;
    if (kex_prof_enabled()) {
        unsigned __int64 t0 = kex_rdtsc();
        r = guard_call((void *)fn, nargs, args, &s);
        kex_prof_call(name, kex_rdtsc() - t0);
    } else r = guard_call((void *)fn, nargs, args, &s);
    if (dying && r) icon_dead(args[0]);
    if (!r && nargs == 1 && args && args[0] && name[3] == 'O' && !lstrcmpA(name, "GetObjectType")) r = wx_type(args[0]);   /* see wx_here */
    if (tro && (tfl & DT_CALCRECT)) { tro->right = tro->left + tr.right; tro->bottom = tro->top + tr.bottom; tro->left += tr.left; tro->top += tr.top; }
    if (vm && r && vm->dc == args[0]) wx_mapped(vm);
    if (vr) {
        POINT *o = (POINT *)(ULONG_PTR)args[nargs - 1];
        if (r && o && !IsBadWritePtr(o, sizeof(POINT))) { o->x -= vr->vx; o->y -= vr->vy; }
        if (r && nargs == 4) wx_note(vr);
    }
    if (g_wx_any && args && r) {                              /* build 215 */
        if (nargs == 1 && name[0] == 'S' && (LONG)r > 0 && !lstrcmpA(name, "StartPage")) wx_page(args[0]);
        if (name[0] == 'D' && nargs == 1 && !lstrcmpA(name, "DestroyWindow")) wx_windows_gone();
        else if (name[0] == 'C' && (wx_begins(name, "CreateDC") || wx_begins(name, "CreateIC") || !lstrcmpA(name, "CreateCompatibleDC") ||
                 wx_begins(name, "CreateEnhMetaFile") || wx_begins(name, "CreateMetaFile"))) wx_gone(r);
        if (name[0] == 'S' && nargs == 1 && !lstrcmpA(name, "SaveDC")) wx_saved(args[0], (int)r);
        else if (name[0] == 'R' && nargs == 2 && !lstrcmpA(name, "RestoreDC")) wx_restored(args[0], (int)args[1]);
    }
    if (g_bo_any && args && r && (name[0] == 'R' || name[0] == 'E')) { DWORD le = GetLastError(); bo_after(name, nargs, args); SetLastError(le); }   /* build 217 */
    if (args && (name[0] == 'R' || name[0] == 'G' || name[0] == 'B')) rel_after(name, nargs, args, r);   /* build 165 */
    if (args && nargs == 7 && r == GDI_ERROR && name[0] == 'G' && !(args[2] & GGO_GLYPH_INDEX) && !lstrcmpA(name, "GetGlyphOutlineW")) {   /* build 217 */
        DWORD le = GetLastError(); r = outline_by_glyph(args); SetLastError(le);
    }
    if (g_wx_any && args && nargs == 7 && r != GDI_ERROR && (args[2] & 0x7F) == GGO_METRICS && args[3] && name[0] == 'G' &&
        (!lstrcmpA(name, "GetGlyphOutlineW") || !lstrcmpA(name, "GetGlyphOutlineA"))) {   /* build 167 */
        WXREC *w = wx_find(args[0]);
        if (w && !IsBadWritePtr((void *)(ULONG_PTR)args[3], sizeof(GLYPHMETRICS))) wx_metrics(w, (GLYPHMETRICS *)(ULONG_PTR)args[3]);
    }
    if (g_gft_on) gft_check(name, args, nargs, r);   /* build 164: GdiFailTrace */
    if (g_gct_on) { DWORD le = GetLastError(); gct_note(name, args, nargs, r, caller); SetLastError(le); }   /* build 164: GdiCallTrace */
    if (g_txt_on == 1 && args && name[0] == 'G' && name[1] == 'e' && name[3] == 'T') { DWORD le = GetLastError(); txt_after(name, args, nargs, r); SetLastError(le); }
    if (s.seh2 != s.seh) {
        static LONG n3; DWORD le = GetLastError();
        if (InterlockedIncrement(&n3) <= 20) {
            kex_crashnote("guard repaired: exception-frame chain (FS:[0]) the call left / the caller had / caller", s.seh2, s.seh, caller, 0);
            kex_crashnote(name, 0, 0, 0, 0);
        }
        SetLastError(le);
    }
    if (s.esp_after != s.esp_before + 4UL * nargs || s.ebx2 != s.ebx || s.esi2 != s.esi || s.edi2 != s.edi || s.ebp2 != s.ebp) {
        if (InterlockedIncrement(&g_guard_logs) <= 50) {
            DWORD le = GetLastError();
            kex_trace(name, (DWORD)(s.esp_after - s.esp_before), 4UL * nargs, 0, 0);
            kex_trace("guard: ESP moved by / should; ESI EDI EBX after", (DWORD)(s.esp_after - s.esp_before), s.esi2, s.edi2, s.ebx2);
            SetLastError(le);
        }
        /* build 55: always in KEXCRASH - Windows 98 USER/GDI calls that came back with the stack or registers
         * changed are the suspects of the GPU-mode crashes (OPENGL32 after GetDC / WindowFromDC) */
        {
            static LONG n2; DWORD le = GetLastError();
            if (InterlockedIncrement(&n2) <= 40) {
                kex_crashnote(name, (DWORD)(s.esp_after - s.esp_before), 4UL * nargs, caller, 0);
                kex_crashnote("  guard repaired: ESP moved by / should be, ESI EDI EBX the call left", (DWORD)(s.esp_after - s.esp_before), s.esi2, s.edi2, s.ebx2);
                kex_crashnote("  guard repaired: ESI EDI EBX EBP the caller had", s.esi, s.edi, s.ebx, s.ebp);
            }
            SetLastError(le);
        }
    }
    return r;
}

#define guarded(name, cache, n, a) guarded_in("GDI32.DLL", name, cache, n, a)
static FARPROC c_sel, c_dib, c_flush, c_cdc;
HGDIOBJ KEXAPI kex_SelectObject(HDC dc, HGDIOBJ o)
{
  DWORD a[2]; a[0] = (DWORD)(ULONG_PTR)dc; a[1] = (DWORD)(ULONG_PTR)o; return (HGDIOBJ)(ULONG_PTR)guarded("SelectObject", &c_sel, 2, a); }
/* build 217: rows of descriptors. Windows 98 maps the pixels of each DIB section with a row of 64 KB selectors, in one table (the LDT) of 8192 for
 * the whole system. A slide at the resolution of a laser printer takes 412 in a row, a page bitmap of Word 2010 2021. Deleted, they go to
 * the 16-bit kernel's own free list, which hands out those freed last first: the next small object breaks the row, the next large bitmap finds
 * none and Windows makes the table longer, for good. At 8192 large bitmaps fail (PowerPoint 2010 left the pictures out of its notes pages), and
 * new threads, which need an entry that was never in that list, as well: 42 instead of over 1000, for every program. Plain Windows 98
 * programs do the same to it (probes/ldtdib.c).
 * So a program that deletes a bitmap of 8 MB or more first takes entries with BD_PAD tiny sections, and lets them go after it: these are at the head
 * of the list then, and the row stays whole. Twenty large bitmaps one after another: 3072 entries instead of 8192 (probes/ldtpad.c). */
#define BD_MIN 0x800000UL
#define BD_PAD 60
typedef struct { HBITMAP b; void *bits; LONG w, h; DWORD fmt, mask[3]; } BDENT;
static BDENT g_bdl[32];                                             /* the program's large sections, for bd_delete and bd_copy */
static volatile LONG g_bd_live; static LONG g_bd_lock;
static ULONGLONG bd_bytes(LONG w, LONG h, DWORD bpp) { return ((((ULONGLONG)w * bpp + 31) >> 5) * 4) * (DWORD)(h < 0 ? -h : h); }
static DWORD bd_size(const BITMAPINFO *bi, UINT use, HANDLE sec)
{
    const BITMAPINFOHEADER *h = &bi->bmiHeader; ULONGLONG z;
    if (sec || use != DIB_RGB_COLORS || !bi || IsBadReadPtr(bi, sizeof *h) || h->biSize < sizeof *h || (h->biCompression != BI_RGB && (h->biCompression != BI_BITFIELDS || IsBadReadPtr(h + 1, 12))) || h->biBitCount < 16 || h->biWidth <= 0 || !h->biHeight) return 0;
    z = bd_bytes(h->biWidth, h->biHeight, h->biBitCount);
    return z >= BD_MIN && z < 0x7FFFFFFF ? (DWORD)z : 0;
}
/* Is it still the bitmap that was written down? Windows deletes one itself (EmptyClipboard), and the number goes to another object. */
static BOOL bd_same(const BDENT *e)
{
    typedef int (WINAPI *T_GO)(HGDIOBJ, int, void *); T_GO go = (T_GO)(void *)kex_sysproc("GDI32.DLL", "GetObjectA"); DIBSECTION ds; LONG h = e->h < 0 ? -e->h : e->h;
    return e->b && go && go(e->b, sizeof ds, &ds) == sizeof ds && ds.dsBm.bmBits == e->bits && ds.dsBm.bmWidth == e->w && ds.dsBm.bmHeight == h && ds.dsBm.bmBitsPixel == e->fmt;
}
static void bd_mask(const BITMAPINFO *bi, DWORD m[3])              /* 0 0 0: BI_RGB */
{
    if (bi->bmiHeader.biCompression == BI_BITFIELDS) memcpy(m, &bi->bmiHeader + 1, 12); else m[0] = m[1] = m[2] = 0;
}
static void bd_note(HBITMAP b, const BITMAPINFO *bi, void *bits)
{
    int i, k = -1;
    if (InterlockedExchange(&g_bd_lock, 1)) return;
    for (i = 0; i < 32; i++) if (g_bdl[i].b == b) { k = i; break; } else if (k < 0 && !g_bdl[i].b) k = i;
    if (k >= 0) { g_bdl[k].b = b; g_bdl[k].bits = bits; g_bdl[k].w = bi->bmiHeader.biWidth; g_bdl[k].h = bi->bmiHeader.biHeight; g_bdl[k].fmt = bi->bmiHeader.biBitCount; bd_mask(bi, g_bdl[k].mask); g_bd_live = 1; }
    InterlockedExchange(&g_bd_lock, 0);
}
static BOOL bd_delete(HBITMAP b)                                    /* a large section: keeps its row whole */
{
    typedef HBITMAP (WINAPI *T_CD)(HDC, const BITMAPINFO *, UINT, void **, HANDLE, DWORD); typedef BOOL (WINAPI *T_D)(HGDIOBJ);
    T_CD cd = (T_CD)(void *)kex_sysproc("GDI32.DLL", "CreateDIBSection"); T_D del = (T_D)(void *)kex_sysproc("GDI32.DLL", "DeleteObject");
    HBITMAP pad[BD_PAD]; BITMAPINFO bi; void *p; int n = 0; BOOL r; DWORD le, was = GetLastError();
    if (!del) return FALSE;
    ZeroMemory(&bi, sizeof bi); bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER); bi.bmiHeader.biWidth = bi.bmiHeader.biHeight = 4; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    while (cd && n < BD_PAD && (pad[n] = cd(NULL, &bi, DIB_RGB_COLORS, &p, NULL, 0)) != NULL) n++;
    SetLastError(0); r = del(b); le = GetLastError();
    while (n) del(pad[--n]);
    SetLastError(r ? was : le);
    return r;
}
HBITMAP KEXAPI kex_CreateDIBSection(HDC dc, const BITMAPINFO *bi, UINT use, VOID **bits, HANDLE sec, DWORD off)
{ VOID *own = NULL; DWORD a[6];
  if (!bits) bits = &own;                            /* build 214: cleared below for a caller that does not want the pointer, too */
   a[0] = (DWORD)(ULONG_PTR)dc; a[1] = (DWORD)(ULONG_PTR)bi; a[2] = use; a[3] = (DWORD)(ULONG_PTR)bits; a[4] = (DWORD)(ULONG_PTR)sec; a[5] = off;
  { DWORD big = bd_size(bi, use, sec); HBITMAP r;
    r = (HBITMAP)(ULONG_PTR)guarded("CreateDIBSection", &c_dib, 6, a);
    if (r && big) bd_note(r, bi, *bits);               /* build 217: see bd_delete, bd_copy */
    void kex_shm_note_dib(HBITMAP b, const BITMAPINFO *bi, void *bits, HANDLE sec);   /* shm_ext.c (build 37) */
    /* build 132: NT hands out a new DIB section's pixels zero-filled; Windows 98 does not for small ones (probe
     * probes/dibz.c: 16x16 and 24x24 32-bit DIBs came back full of old data, 64x64+ zeroed). Gecko/cairo
     * draw an icon into a fresh 32-bit DIB and take the untouched pixels as transparent (premultiplied 0): on 98 they
     * carried leftover colour, added by AlphaBlend - white / noise around Basilisk's "+" tab button, grey lines at the
     * tab-strip edge. Pixels GDI allocated (no section handle) are zeroed here; a caller's own section is untouched. */
    if (r && bits && *bits && !sec && bi && !IsBadReadPtr(bi, sizeof(BITMAPINFOHEADER))) {
        const BITMAPINFOHEADER *h = &bi->bmiHeader;
        LONG w = h->biWidth, ht = h->biHeight < 0 ? -h->biHeight : h->biHeight;
        if ((h->biCompression == BI_RGB || h->biCompression == BI_BITFIELDS) && w > 0 && ht > 0 && h->biBitCount && h->biBitCount <= 32) {
            DWORD stride = (((DWORD)w * h->biBitCount + 31) / 32) * 4, size = stride * (DWORD)ht;
            if (size / stride == (DWORD)ht && !IsBadWritePtr(*bits, size)) memset(*bits, 0, size);
        }
    }
    if (r && bits) kex_shm_note_dib(r, bi, *bits, sec);
    return r; } }
BOOL KEXAPI kex_GdiFlush(void) { return (BOOL)guarded("GdiFlush", &c_flush, 0, NULL); }
static void md_note(DWORD mem, DWORD prn);
HDC KEXAPI kex_CreateCompatibleDC(HDC dc)
{
    DWORD a[1], r; a[0] = (DWORD)(ULONG_PTR)dc; r = guarded("CreateCompatibleDC", &c_cdc, 1, a);
    if (r && dc) { DWORD le = GetLastError(); md_note(r, a[0]); SetLastError(le); }   /* build 217: a printer's memory DC as reference of a metafile */
    return (HDC)(ULONG_PTR)r;
}

/* ---- USER32 message functions (2026-11-02): Mypal's main thread crashed at XUL+14c8305 - first seen while dragging
 * the window, now after five minutes of YouTube - right after nsAppShell::ProcessNextNativeEvent returned with EBX
 * pointing into nss3's code: the same "callee came back with a register changed" pattern the GDI guard caught in
 * CreateCompatibleDC (ESP not popped, 2026-11-02 trace). The message calls it makes go through the guard too. */
#define UG(ret, name, n, params, ...) \
    static FARPROC c_##name; \
    ret KEXAPI kex_##name params { DWORD a[n + 1] = { __VA_ARGS__ }; return (ret)(ULONG_PTR)guarded_in("USER32.DLL", #name, &c_##name, n, a); }
#define D(x) (DWORD)(ULONG_PTR)(x)
/* build 63: Windows 98 knows wake bits 0x00FF only. NT 5.1+ headers make QS_ALLINPUT 0x1CFF (QS_RAWINPUT 0x400,
 * QS_TOUCH 0x800, QS_POINTER 0x1000) - Chromium's COM thread-pool threads wait with
 * MsgWaitForMultipleObjectsEx(1, &wake_event, ..., QS_ALLINPUT, 0); the Save As thread never woke up for its task.
 * The extra bits are dropped (they can never be set on 98 anyway); PM_QS_* in PeekMessage's high word likewise. */
#define QS98(x) ((x) & 0x00FFu)
#define PM98(x) ((x) & 0x00FFFFFFu)
/* build 214: a stale QS_TIMER. Windows 98 can go on reporting "a timer message is in the queue" (GetQueueStatus = 00100000: in the
 * queue, nothing new) while PeekMessage for every message finds none; MsgWaitForMultipleObjectsEx with MWMO_INPUTAVAILABLE
 * then returns at once, every time. The idle loops of OneNote 2010 and Outlook 2010 believe both: 31000 rounds a second, the
 * processor never rests (measured; Word 2010 is not affected). So a thread is remembered while its last look at the queue was an
 * unfiltered PeekMessage that found nothing; the bit alone, with nothing new, is then dropped. As soon as anything
 * new is reported to the program (or it looks at the queue in another way) the thread is forgotten and every answer
 * passes unchanged until the next empty PeekMessage, so a timer that expires later is never hidden. */
static volatile DWORD g_pm_empty[256];
#define PMSLOT(t) (((t) >> 4 ^ (t) >> 12) & 255)
static int pm_is_empty(void) { DWORD t = GetCurrentThreadId(); return g_pm_empty[PMSLOT(t)] == t; }
static void pm_forget(void) { DWORD t = GetCurrentThreadId(); if (g_pm_empty[PMSLOT(t)] == t) g_pm_empty[PMSLOT(t)] = 0; }
static void pm_note(BOOL got, HWND w, UINT a1, UINT a2, UINT r)
{
    DWORD t = GetCurrentThreadId();
    if (!got && !w && !a1 && !a2 && !(r & 0xFFFF0000u)) g_pm_empty[PMSLOT(t)] = t; else pm_forget();
}
static FARPROC c_PeekMessageA;
/* GetQueueStatus said q: is it the stale timer bit alone? PeekMessage has the last word (GetMessage or a modal loop of USER may
 * have read the "new" half of a real timer since the thread's own last look) */
static int qs_is_stale(DWORD q)
{
    MSG m; DWORD a[5];
    if (q != 0x00100000UL /* QS_TIMER in the queue, nothing else and nothing new */ || !pm_is_empty()) return 0;
    a[0] = D(&m); a[1] = a[2] = a[3] = a[4] = 0;
    if (!guarded_in("USER32.DLL", "PeekMessageA", &c_PeekMessageA, 5, a)) return 1;
    pm_forget();
    return 0;
}
static DWORD qs_stale(DWORD q)
{
    if (qs_is_stale(q)) return 0;
    if (q & 0xFFFFu) pm_forget();
    return q;
}
static FARPROC c_PeekMessageW;
BOOL KEXAPI kex_PeekMessageW(LPMSG m, HWND w, UINT a1, UINT a2, UINT r)
{ DWORD a[5]; BOOL g; a[0] = D(m); a[1] = D(w); a[2] = a1; a[3] = a2; a[4] = PM98(r); g = (BOOL)guarded_in("USER32.DLL", "PeekMessageW", &c_PeekMessageW, 5, a); pm_note(g, w, a1, a2, r); return g; }
BOOL KEXAPI kex_PeekMessageA(LPMSG m, HWND w, UINT a1, UINT a2, UINT r)
{ DWORD a[5]; BOOL g; a[0] = D(m); a[1] = D(w); a[2] = a1; a[3] = a2; a[4] = PM98(r); g = (BOOL)guarded_in("USER32.DLL", "PeekMessageA", &c_PeekMessageA, 5, a); pm_note(g, w, a1, a2, r); return g; }
UG(BOOL, GetMessageW, 4, (LPMSG m, HWND w, UINT a1, UINT a2), D(m), D(w), a1, a2)
UG(BOOL, GetMessageA, 4, (LPMSG m, HWND w, UINT a1, UINT a2), D(m), D(w), a1, a2)
UG(LRESULT, DispatchMessageW, 1, (const MSG *m), D(m))
UG(LRESULT, DispatchMessageA, 1, (const MSG *m), D(m))
UG(BOOL, TranslateMessage, 1, (const MSG *m), D(m))
/* build 214: the same object twice in a wait-any (wait_ext.c, build 194) - for the two message waits as well. Outlook 2010's
 * MSO.DLL worker thread waits with MsgWaitForMultipleObjects for six handles of which two (3c0, 648) were one event: Windows
 * 98 fails that with ERROR_INVALID_PARAMETER at once, the worker asked again without a pause, and the processor never
 * rested (measured; probe dupwait.c). */
DWORD kex_wait_distinct(DWORD n, const HANDLE *h, HANDLE *u, DWORD *first);
static DWORD msgwait(const char *name, FARPROC *cache, DWORD *a, int waitall)
{
    DWORD r = guarded_in("USER32.DLL", name, cache, 5, a), n = a[0];
    if (r == WAIT_FAILED && !waitall && n > 1 && a[1] && GetLastError() == ERROR_INVALID_PARAMETER) {
        HANDLE u[MAXIMUM_WAIT_OBJECTS]; DWORD first[MAXIMUM_WAIT_OBJECTS], b[5], nu = kex_wait_distinct(n, (const HANDLE *)(ULONG_PTR)a[1], u, first);
        if (!nu) { SetLastError(ERROR_INVALID_PARAMETER); return r; }
        memcpy(b, a, sizeof b); b[0] = nu; b[1] = D(u);
        r = guarded_in("USER32.DLL", name, cache, 5, b);
        if (r == WAIT_OBJECT_0 + nu) return WAIT_OBJECT_0 + n;                      /* input in the queue */
        if (r < WAIT_OBJECT_0 + nu) return WAIT_OBJECT_0 + first[r - WAIT_OBJECT_0];
        if (r >= WAIT_ABANDONED_0 && r < WAIT_ABANDONED_0 + nu) return WAIT_ABANDONED_0 + first[r - WAIT_ABANDONED_0];
    }
    return r;
}
static FARPROC c_MsgWaitForMultipleObjects;
DWORD KEXAPI kex_MsgWaitForMultipleObjects(DWORD n, const HANDLE *h, BOOL all, DWORD ms, DWORD mask)
{
    DWORD a[5], r; a[0] = n; a[1] = D(h); a[2] = all; a[3] = ms; a[4] = QS98(mask);
    r = msgwait("MsgWaitForMultipleObjects", &c_MsgWaitForMultipleObjects, a, all);
    if (r == WAIT_OBJECT_0 + n) pm_forget();
    return r;
}
/* build 64: the Save As thread ("ThreadPoolSingleThreadCOMSTAForeground...", Chromium's dedicated COM runner)
 * sits in this wait and never calls CoCreateInstance. kextest proved Windows 98 wakes such a wait fine. So: for
 * threads with that name, every wait and its result goes to KEXCRASH (first 60) - does it ever wake after the
 * click, and does it go straight back to sleep? */
static FARPROC c_MsgWaitForMultipleObjectsEx;
DWORD KEXAPI kex_MsgWaitForMultipleObjectsEx(DWORD n, const HANDLE *h, DWORD ms, DWORD mask, DWORD fl)
{
    DWORD a[5], r, t0 = 0; int watch = 0;
    const char *kex_thread_name(DWORD tid);
    static LONG notes;
    a[0] = n; a[1] = D(h); a[2] = ms; a[3] = QS98(mask); a[4] = fl & 7u;
    if (notes < 60) {
        const char *nm = kex_thread_name(GetCurrentThreadId());
        static const char want[] = "ThreadPoolSingleThreadCOMSTAForeground";
        int i = 0;
        if (nm) { while (want[i] && nm[i] == want[i]) i++; }
        if (nm && !want[i]) { watch = 1; t0 = GetTickCount(); }
    }
    {
        DWORD t1 = GetTickCount();
        r = msgwait("MsgWaitForMultipleObjectsEx", &c_MsgWaitForMultipleObjectsEx, a, fl & 1u /* MWMO_WAITALL */);
        /* build 214: woken by nothing but the stale QS_TIMER (see qs_stale): wait on for something new */
        if (r == n && (fl & 4u /* MWMO_INPUTAVAILABLE */) && (mask & QS_TIMER) && pm_is_empty()) {
            static FARPROC c_gqs; DWORD qa[1], pr[5]; qa[0] = 0xFF;
            pr[0] = pr[1] = pr[2] = pr[4] = 0; pr[3] = a[3];
            /* first a look that leaves the "new" bits alone: they belong to the program's next GetQueueStatus or wait */
            if (guarded_in("USER32.DLL", "MsgWaitForMultipleObjectsEx", &c_MsgWaitForMultipleObjectsEx, 5, pr) == WAIT_TIMEOUT &&
                qs_is_stale(guarded_in("USER32.DLL", "GetQueueStatus", &c_gqs, 1, qa))) {
                DWORD gone = GetTickCount() - t1;
                a[2] = ms == INFINITE ? INFINITE : gone < ms ? ms - gone : 0; a[4] = fl & 3u;
                r = msgwait("MsgWaitForMultipleObjectsEx", &c_MsgWaitForMultipleObjectsEx, a, fl & 1u /* MWMO_WAITALL */);
            }
        }
        if (r == n) pm_forget();
    }
    if (watch && InterlockedIncrement(&notes) <= 60) {
        DWORD le = GetLastError();
        kex_crashnote("COM dialog thread: MsgWaitForMultipleObjectsEx (result, waited ms, timeout, first handle)",
                      r, GetTickCount() - t0, ms, (n && h) ? (DWORD)(ULONG_PTR)h[0] : 0);
        SetLastError(le);
    }
    return r;
}
/* M5 S5b: JOB_OBJECT_UILIMIT_HANDLES (uilimit_ext.c) */
int kex_ui_hwnd_ok(HWND w); int kex_ui_limit(DWORD bit, const char *what); DWORD kex_job_ui(void);
/* build 195: WM_MEASUREITEM.itemData for an owner-draw list box / combo box with LBS_HASSTRINGS / CBS_HASSTRINGS.
 * NT passes the pointer the program gave with LB_ADDSTRING / LB_INSERTSTRING / CB_ADDSTRING / CB_INSERTSTRING. Windows
 * 98's 16-bit list box passes a 16:16 pointer to its own (ANSI) copy instead (probe lbmeas.c: itemData 1b270000 for
 * a passed 0040a144; without HASSTRINGS the program's value). Outlook 2007 measures its Send/Receive error text
 * (WM_MEASUREITEM, control 1221) with DrawTextW(itemData, DT_CALCRECT) at OUTLOOK+27d06f and crashed reading
 * 110f0000. For the duration of such a call from a program kexnt serves, a WH_CALLWNDPROC hook on the calling thread
 * puts the program's pointer back when the item data it sees is not it (WM_MEASUREITEM is sent within the call). */
typedef struct { LPARAM want; HHOOK hk; } MEASFIX;
static DWORD g_meas_tls = TLS_OUT_OF_INDEXES;
static LRESULT CALLBACK meas_hook(int code, WPARAM wp, LPARAM lp)
{
    typedef LRESULT (WINAPI *T_CNH)(HHOOK, int, WPARAM, LPARAM);
    static T_CNH cnh; MEASFIX *f = g_meas_tls != TLS_OUT_OF_INDEXES ? (MEASFIX *)TlsGetValue(g_meas_tls) : NULL;
    if (code >= 0 && lp && f) {
        const CWPSTRUCT *c = (const CWPSTRUCT *)lp;
        if (c->message == WM_MEASUREITEM && c->lParam) {
            MEASUREITEMSTRUCT *mi = (MEASUREITEMSTRUCT *)c->lParam;
            if ((mi->CtlType == ODT_LISTBOX || mi->CtlType == ODT_COMBOBOX) && mi->itemData != (ULONG_PTR)f->want
                    && !(mi->itemData & 0xFFFF) && mi->itemData) {
                static LONG nl; if (InterlockedIncrement(&nl) <= 5) kex_trace("WM_MEASUREITEM: 16:16 item data of a HASSTRINGS list replaced by the program's pointer (was, now, control id)", (DWORD)mi->itemData, (DWORD)f->want, mi->CtlID, 0);
                mi->itemData = (ULONG_PTR)f->want;
            }
        }
    }
    if (!cnh) cnh = (T_CNH)(void *)kex_sysproc("USER32.DLL", "CallNextHookEx");
    return cnh ? cnh(f ? f->hk : NULL, code, wp, lp) : 0;
}
/* the control gets strings and owner-draw items: an add/insert of one sends WM_MEASUREITEM (variable height) */
static BOOL meas_needed(HWND ctl, UINT m, LPARAM lp)
{
    typedef LONG (WINAPI *T_GWL)(HWND, int); typedef int (WINAPI *T_GCN)(HWND, LPSTR, int);
    static T_GWL gwl; static T_GCN gcn; char cls[16]; LONG st; int lb;
    if (!lp || !ctl || (m != LB_ADDSTRING && m != LB_INSERTSTRING && m != CB_ADDSTRING && m != CB_INSERTSTRING)) return FALSE;
    if (!gwl) { gwl = (T_GWL)(void *)kex_sysproc("USER32.DLL", "GetWindowLongA"); gcn = (T_GCN)(void *)kex_sysproc("USER32.DLL", "GetClassNameA"); }
    if (!gwl || !gcn || !gcn(ctl, cls, sizeof(cls))) return FALSE;
    lb = !lstrcmpiA(cls, "ListBox") || !lstrcmpiA(cls, "ComboLBox");
    if (!lb && lstrcmpiA(cls, "ComboBox")) return FALSE;
    if ((m == LB_ADDSTRING || m == LB_INSERTSTRING) != lb) return FALSE;
    st = gwl(ctl, GWL_STYLE);
    return lb ? (st & (LBS_OWNERDRAWFIXED | LBS_OWNERDRAWVARIABLE)) && (st & LBS_HASSTRINGS)
              : (st & (CBS_OWNERDRAWFIXED | CBS_OWNERDRAWVARIABLE)) && (st & CBS_HASSTRINGS);
}
static void meas_begin(MEASFIX *f, MEASFIX **prev, LPARAM lp)
{
    typedef HHOOK (WINAPI *T_SWH)(int, HOOKPROC, HINSTANCE, DWORD);
    static T_SWH swh;
    if (g_meas_tls == TLS_OUT_OF_INDEXES) { DWORD t = TlsAlloc(); if (InterlockedCompareExchange((LONG *)&g_meas_tls, (LONG)t, (LONG)TLS_OUT_OF_INDEXES) != (LONG)TLS_OUT_OF_INDEXES && t != TLS_OUT_OF_INDEXES) TlsFree(t); }
    *prev = NULL; f->want = lp; f->hk = NULL;
    if (g_meas_tls == TLS_OUT_OF_INDEXES) return;
    if (!swh) swh = (T_SWH)(void *)kex_sysproc("USER32.DLL", "SetWindowsHookExA");
    *prev = (MEASFIX *)TlsGetValue(g_meas_tls);
    f->hk = swh ? swh(WH_CALLWNDPROC, meas_hook, NULL, GetCurrentThreadId()) : NULL;
    TlsSetValue(g_meas_tls, f);
}
static void meas_end(MEASFIX *f, MEASFIX *prev)
{
    typedef BOOL (WINAPI *T_UWH)(HHOOK); static T_UWH uwh; DWORD le = GetLastError();
    if (g_meas_tls == TLS_OUT_OF_INDEXES) return;
    if (!uwh) uwh = (T_UWH)(void *)kex_sysproc("USER32.DLL", "UnhookWindowsHookEx");
    if (f->hk && uwh) uwh(f->hk);
    TlsSetValue(g_meas_tls, prev);
    SetLastError(le);
}
static FARPROC c_SendMessageW, c_GetWindowTextW;
/* build 219: Windows answered FALSE to a new text: does the window hold it all the same? TRUE = NT's answer. A text Windows 98's code page
 * cannot show comes back with '?' for each such character, so the length counts, not the characters. */
static BOOL text_held(HWND w, LPCWSTR s)
{
    typedef int (WINAPI *T_LEN)(HWND); static T_LEN len; WCHAR buf[256]; DWORD g[4] = { D(w), D(buf), 256 }, le = GetLastError(); int n; BOOL ok;
    if (!w || !s) return FALSE;
    n = lstrlenW(s);
    if (n < 255) ok = (int)guarded_in("USER32.DLL", "GetWindowTextW", &c_GetWindowTextW, 3, g) == n;
    else { if (!len) len = (T_LEN)(void *)kex_sysproc("USER32.DLL", "GetWindowTextLengthA"); ok = len && len(w) >= n; }
    if (ok && !n) { typedef BOOL (WINAPI *T_IW)(HWND); static T_IW iw; if (!iw) iw = (T_IW)(void *)kex_sysproc("USER32.DLL", "IsWindow"); ok = iw && iw(w); }
    SetLastError(le);
    return ok;
}
int kex_rich_text(HWND w, UINT m, WPARAM wp, LPARAM lp, BOOL wide, void *caller, DWORD *out);     /* richtext_ext.c */
LRESULT KEXAPI kex_SendMessageW(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    DWORD a[5] = { D(w), m, wp, lp }; MEASFIX f, *prev; LRESULT r;
    if (kex_job_ui() && !kex_ui_hwnd_ok(w)) return 0;                  /* M5 S5b */
    {   DWORD out; if (kex_rich_text(w, m, wp, lp, TRUE, __builtin_return_address(0), &out)) return (LRESULT)out; }
    if (!meas_needed(w, m, lp)) {
        r = (LRESULT)guarded_in("USER32.DLL", "SendMessageW", &c_SendMessageW, 4, a);
        return !r && m == WM_SETTEXT && text_held(w, (LPCWSTR)lp) ? TRUE : r;
    }
    meas_begin(&f, &prev, lp);
    r = (LRESULT)guarded_in("USER32.DLL", "SendMessageW", &c_SendMessageW, 4, a);
    meas_end(&f, prev);
    return r;
}
/* build 185: WM_SETTEXT answered as NT does. Windows 98's DefWindowProc returns 0 for it (the 16-bit USER behaviour), and
 * KernelEx's Unicode layer passes that on, so SetWindowTextW returned FALSE although the title was set (probe swtext.c:
 * every window class). Office 2007's setup checks it - "Error: Failed to set window title to: 2007 Microsoft Office
 * system. ErrorCode: 0", return code 30015. NT's DefWindowProc returns TRUE once the text is stored. Modern programs
 * only (kexnt); Windows 9x programs keep Windows 98's answer. */
/* M5 S5b: a window of a process outside the caller's job (JOB_OBJECT_UILIMIT_HANDLES) is not usable, as on NT */
#define UI_HWND_OR(w, fail) do { if (kex_job_ui() && !kex_ui_hwnd_ok(w)) { SetLastError(ERROR_INVALID_WINDOW_HANDLE); return fail; } } while (0)
static FARPROC c_DefWindowProcW, c_DefWindowProcA, c_SetWindowTextW;
/* build 215: WM_NCACTIVATE with lParam -1 = "take over the new state, do not repaint" (documented; NT's DefWindowProc). Windows 98
 * does not look at lParam and paints its caption. Office 2010 draws its own title bar in a child window over that place and
 * answers WM_NCACTIVATE with DefWindowProc(..., -1): the Windows 98 caption stayed over it whenever the state had not really
 * changed (OneNote after opening the ribbon, Outlook after its first start). While the window counts as hidden, Windows 98
 * records the state and does not paint; the visible bit goes right back. Only a program that passes -1 comes here. */
static DWORD quiet_call(HWND w, const char *name, FARPROC *cache, int n, const DWORD *a)   /* the call, while w counts as hidden */
{
    typedef LONG (WINAPI *T_G)(HWND, int); typedef LONG (WINAPI *T_S)(HWND, int, LONG); static T_G g; static T_S s; DWORD r, le; LONG st;
    if (!g) g = (T_G)(void *)kex_sysproc("USER32.DLL", "GetWindowLongA");
    if (!s) s = (T_S)(void *)kex_sysproc("USER32.DLL", "SetWindowLongA");
    if (!g || !s || !((st = g(w, GWL_STYLE)) & WS_VISIBLE)) return guarded_in("USER32.DLL", name, cache, n, a);
    s(w, GWL_STYLE, st & ~WS_VISIBLE);
    r = guarded_in("USER32.DLL", name, cache, n, a);
    le = GetLastError();
    st = g(w, GWL_STYLE); if (st) s(w, GWL_STYLE, st | WS_VISIBLE);
    SetLastError(le);
    return r;
}
static LRESULT nc_quiet(const char *name, FARPROC *cache, DWORD *a) { return (LRESULT)quiet_call((HWND)(ULONG_PTR)a[0], name, cache, 4, a); }
/* a top-level window with a caption style whose client area reaches up into the caption row: the program draws the bar */
static int owns_caption(HWND w)
{
    typedef LONG (WINAPI *T_G)(HWND, int); typedef BOOL (WINAPI *T_WR)(HWND, RECT *); typedef BOOL (WINAPI *T_CS)(HWND, POINT *); typedef int (WINAPI *T_M)(int);
    static T_G g; static T_WR wr; static T_CS cs; static T_M sm; LONG st; RECT r; POINT p = { 0, 0 };
    if (!g) g = (T_G)(void *)kex_sysproc("USER32.DLL", "GetWindowLongA");
    if (!wr) wr = (T_WR)(void *)kex_sysproc("USER32.DLL", "GetWindowRect");
    if (!cs) cs = (T_CS)(void *)kex_sysproc("USER32.DLL", "ClientToScreen");
    if (!sm) sm = (T_M)(void *)kex_sysproc("USER32.DLL", "GetSystemMetrics");
    if (!g || !wr || !cs || !sm) return 0;
    st = g(w, GWL_STYLE);
    if ((st & WS_CAPTION) != WS_CAPTION || !(st & WS_VISIBLE) || (st & (WS_CHILD | WS_MINIMIZE)) || !wr(w, &r) || !cs(w, &p)) return 0;
    return p.y - r.top < sm(g(w, GWL_EXSTYLE) & WS_EX_TOOLWINDOW ? SM_CYSMCAPTION : SM_CYCAPTION);
}
/* build 215: the system menu of such a window. On Windows 98 GetSystemMenu brings the menu up to date and EnableMenuItem repaints the
 * minimize / maximize / close buttons after every change; NT paints nothing. The menus handed out are remembered with their window. */
static volatile DWORD g_sysmenu[16][2]; static volatile LONG g_sysmenu_n;
static DWORD sysmenu_call(const char *name, FARPROC *cache, int n, const DWORD *a)
{
    DWORD r; int i; HWND w = NULL;
    if (name[0] == 'G') {                                    /* GetSystemMenu(window, revert) */
        w = (HWND)(ULONG_PTR)a[0];
        if (!owns_caption(w)) return guarded_in("USER32.DLL", name, cache, n, a);
        r = quiet_call(w, name, cache, n, a);
        for (i = 0; i < 16; i++) if (g_sysmenu[i][0] == a[0]) break;
        if (i == 16) i = InterlockedIncrement(&g_sysmenu_n) & 15;
        if (r && !a[1]) { g_sysmenu[i][1] = r; g_sysmenu[i][0] = a[0]; }
        return r;
    }
    for (i = 0; i < 16; i++) if (a[0] && g_sysmenu[i][1] == a[0]) { w = (HWND)(ULONG_PTR)g_sysmenu[i][0]; break; }
    return w && owns_caption(w) ? quiet_call(w, name, cache, n, a) : guarded_in("USER32.DLL", name, cache, n, a);
}
/* build 215: WM_SETCURSOR over the sizing border of such a window. Windows 98's DefWindowProc brings the system menu up to date first
 * (16-bit USER 3:3da2 -> 7:af18: EnableMenuItem for five commands) and each call repaints the minimize / maximize / close
 * buttons: they appeared in Office's own title bar whenever the mouse crossed the border (measured in OneNote 2010). NT does not
 * paint there. The cursor is chosen here instead. 0 = not such a case */
static int size_cursor(HWND w, WPARAM wp, LPARAM lp)
{
    typedef HCURSOR (WINAPI *T_LC)(HINSTANCE, LPCSTR); typedef HCURSOR (WINAPI *T_SC)(HCURSOR); typedef LONG (WINAPI *T_G)(HWND, int);
    static const WORD id[8] = { 32644, 32644, 32645, 32642, 32643, 32645, 32643, 32642 };   /* HTLEFT .. HTBOTTOMRIGHT */
    static T_LC lc; static T_SC sc; static T_G g; int ht = (short)LOWORD(lp); LONG st; HCURSOR c;
    if (ht < HTLEFT || ht > HTBOTTOMRIGHT || !owns_caption(w)) return 0;   /* wParam may be a child over the border (PowerPoint) */
    if (!lc) lc = (T_LC)(void *)kex_sysproc("USER32.DLL", "LoadCursorA");
    if (!sc) sc = (T_SC)(void *)kex_sysproc("USER32.DLL", "SetCursor");
    if (!g) g = (T_G)(void *)kex_sysproc("USER32.DLL", "GetWindowLongA");
    if (!lc || !sc || !g) return 0;
    st = g(w, GWL_STYLE);
    c = lc(NULL, (LPCSTR)(ULONG_PTR)((st & WS_THICKFRAME) && !(st & WS_MAXIMIZE) ? id[ht - HTLEFT] : 32512 /* IDC_ARROW */));
    if (!c) return 0;
    sc(c);
    return 1;
}
/* the same update runs when the button goes down on the border (16-bit USER 3:3f7c). The command it ends in is sent directly */
static int size_start(HWND w, WPARAM ht, LPARAM lp)
{
    typedef LONG (WINAPI *T_G)(HWND, int); typedef LRESULT (WINAPI *T_SM)(HWND, UINT, WPARAM, LPARAM); static T_G g; static T_SM sm; LONG st;
    if (ht < HTLEFT || ht > HTBOTTOMRIGHT || !owns_caption(w)) return 0;
    if (!g) g = (T_G)(void *)kex_sysproc("USER32.DLL", "GetWindowLongA");
    if (!sm) sm = (T_SM)(void *)kex_sysproc("USER32.DLL", "SendMessageA");
    if (!g || !sm) return 0;
    st = g(w, GWL_STYLE);
    if ((st & WS_THICKFRAME) && !(st & WS_MAXIMIZE)) sm(w, WM_SYSCOMMAND, SC_SIZE + (ht - HTLEFT + 1), lp);
    return 1;
}
/* build 217: a window's region (SetWindowRgn) stays where it is relative to the window on NT, whatever WM_NCCALCSIZE does.
 * Windows 98 moves it with the client origin (probes/rgnshift.c: client area without its caption, region 4,4-200,150 ->
 * 4,-19-200,127). Office 2010 draws its own caption: a mail window of Outlook that opens maximized lost its lowest 23 lines,
 * the desktop showed there and took the clicks. The box of each region a program sets is kept, and after the calls that
 * change a frame the region is put back if it moved. */
#define RGNW 32
static struct { HWND h; RECT b; } g_rgw[RGNW]; static volatile LONG g_rgw_n; static LONG g_rgw_lk;
static void rgn_note(HWND w, const RECT *b)
{
    int i, f = -1; if (!b && !g_rgw_n) return;
    kex_spin_acquire(&g_rgw_lk);
    for (i = 0; i < RGNW && g_rgw[i].h != w; i++) if (f < 0 && !g_rgw[i].h) f = i;
    if (i < RGNW) { if (b) g_rgw[i].b = *b; else { g_rgw[i].h = NULL; g_rgw_n--; } }
    else if (b && f >= 0) { g_rgw[f].h = w; g_rgw[f].b = *b; g_rgw_n++; }
    InterlockedExchange(&g_rgw_lk, 0);
}
typedef HRGN (WINAPI *T_RCRR)(int, int, int, int); typedef int (WINAPI *T_RBOX)(HRGN, LPRECT); typedef int (WINAPI *T_ROFF)(HRGN, int, int);
typedef BOOL (WINAPI *T_RDEL)(HGDIOBJ);
static void rgn_keep(void)
{
    typedef int (WINAPI *T_GWR)(HWND, HRGN); typedef int (WINAPI *T_SWR)(HWND, HRGN, BOOL); typedef DWORD (WINAPI *T_GWT)(HWND, LPDWORD); typedef BOOL (WINAPI *T_IWV)(HWND);
    static T_GWR gwr; static T_SWR swr; static T_GWT gwt; static T_IWV iwv; static T_RCRR crr; static T_RBOX box; static T_ROFF off; static T_RDEL del;
    int i; DWORD le;
    if (!g_rgw_n) return;
    le = GetLastError();
    if (!del) {
        gwr = (T_GWR)(void *)kex_sysproc("USER32.DLL", "GetWindowRgn"); swr = (T_SWR)(void *)kex_sysproc("USER32.DLL", "SetWindowRgn");
        gwt = (T_GWT)(void *)kex_sysproc("USER32.DLL", "GetWindowThreadProcessId"); iwv = (T_IWV)(void *)kex_sysproc("USER32.DLL", "IsWindowVisible");
        crr = (T_RCRR)(void *)kex_sysproc("GDI32.DLL", "CreateRectRgn"); box = (T_RBOX)(void *)kex_sysproc("GDI32.DLL", "GetRgnBox");
        off = (T_ROFF)(void *)kex_sysproc("GDI32.DLL", "OffsetRgn"); del = (T_RDEL)(void *)kex_sysproc("GDI32.DLL", "DeleteObject");
    }
    if (gwr && swr && gwt && iwv && crr && box && off && del)
        for (i = 0; i < RGNW; i++) {
            HWND h = g_rgw[i].h; RECT want = g_rgw[i].b, b; HRGN r; DWORD t; int dx, dy;
            if (!h) continue;
            if (!(t = gwt(h, NULL))) { rgn_note(h, NULL); continue; }          /* the window is gone */
            if (t != GetCurrentThreadId() || !(r = crr(0, 0, 0, 0))) continue;
            if (gwr(h, r) > NULLREGION && box(r, &b) > NULLREGION) {
                dx = want.left - b.left; dy = want.top - b.top;
                if ((dx || dy) && b.right + dx == want.right && b.bottom + dy == want.bottom && off(r, dx, dy) != ERROR && swr(h, r, iwv(h))) r = NULL;
            }
            if (r) del(r);
        }
    SetLastError(le);
}
int kex_xwnd_defproc(HWND w, UINT m, WPARAM wp, LPARAM lp); void kex_xwnd_serve(void);   /* build 217: a window style set by another process (xwnd_ext.c) */
/* build 216: a new title and a change of activation also paint Windows 98's caption (probes/ownbar.c: 666 and 881 of its pixels) - over
 * the tabs of Microsoft Edge after a page changed the title. NT with desktop composition paints neither on such a window. */
LRESULT KEXAPI kex_DefWindowProcW(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    DWORD a[5] = { D(w), m, wp, lp };
    kex_xwnd_serve();
    if (m >= 0xC000 && kex_xwnd_defproc(w, m, wp, lp)) return 0;
    UI_HWND_OR(w, 0);
    if (m == WM_NCACTIVATE && lp == -1) return nc_quiet("DefWindowProcW", &c_DefWindowProcW, a);
    if ((m == WM_SETTEXT || m == WM_NCACTIVATE) && owns_caption(w)) { LRESULT q = nc_quiet("DefWindowProcW", &c_DefWindowProcW, a); return m == WM_SETTEXT ? TRUE : q; }   /* build 216 */
    if (m == WM_SETCURSOR && size_cursor(w, wp, lp)) return TRUE;
    if (m == WM_NCLBUTTONDOWN && size_start(w, wp, lp)) return 0;
    LRESULT r = (LRESULT)guarded_in("USER32.DLL", "DefWindowProcW", &c_DefWindowProcW, 4, a);
    if (m == WM_SYSCOMMAND) rgn_keep();
    return m == WM_SETTEXT ? TRUE : r;
}
LRESULT KEXAPI kex_DefWindowProcA(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    DWORD a[5] = { D(w), m, wp, lp };
    kex_xwnd_serve();
    if (m >= 0xC000 && kex_xwnd_defproc(w, m, wp, lp)) return 0;
    UI_HWND_OR(w, 0);
    if (m == WM_NCACTIVATE && lp == -1) return nc_quiet("DefWindowProcA", &c_DefWindowProcA, a);
    if ((m == WM_SETTEXT || m == WM_NCACTIVATE) && owns_caption(w)) { LRESULT q = nc_quiet("DefWindowProcA", &c_DefWindowProcA, a); return m == WM_SETTEXT ? TRUE : q; }   /* build 216 */
    if (m == WM_SETCURSOR && size_cursor(w, wp, lp)) return TRUE;
    if (m == WM_NCLBUTTONDOWN && size_start(w, wp, lp)) return 0;
    LRESULT r = (LRESULT)guarded_in("USER32.DLL", "DefWindowProcA", &c_DefWindowProcA, 4, a);
    if (m == WM_SYSCOMMAND) rgn_keep();
    return m == WM_SETTEXT ? TRUE : r;
}
/* Build 220: Windows 98 answers IsWindow with the address of its window record, Windows NT with 1 (probes/iswin.c). ANGLE, the
 * OpenGL ES layer of Chromium programs, takes a window only when IsWindow(w) == TRUE: no Chromium program could create its graphics
 * surface ("eglCreateWindowSurface failed with error EGL_BAD_NATIVE_WINDOW"), all went back to drawing by the processor. That change
 * while a window appears could end in a wait without end in Steam (browser thread in Compositor::DisableSwapUntilResize). */
static FARPROC c_IsWindow;
BOOL KEXAPI kex_IsWindow(HWND w)
{
    DWORD a[2] = { D(w) };
    return guarded_in("USER32.DLL", "IsWindow", &c_IsWindow, 1, a) != 0;
}
/* the system's own window classes (buttons, statics, ...) answer WM_SETTEXT through Windows 98's DefWindowProc too:
 * FALSE from Windows while the window now holds the new text counts as success */
BOOL KEXAPI kex_SetWindowTextW(HWND w, LPCWSTR s)
{
    DWORD a[3] = { D(w), D(s) }; BOOL r; DWORD le;
    UI_HWND_OR(w, FALSE);
    if (kex_rich_text(w, WM_SETTEXT, 0, (LPARAM)s, TRUE, __builtin_return_address(0), &le)) return TRUE;
    r = (BOOL)guarded_in("USER32.DLL", "SetWindowTextW", &c_SetWindowTextW, 2, a);
    return r || text_held(w, s);
}
static FARPROC c_CallWindowProcW;
int kex_rich_text_next(const DWORD *a, BOOL wide, void *caller, DWORD *out);     /* richtext_ext.c */
LRESULT KEXAPI kex_CallWindowProcW(WNDPROC f, HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    DWORD a[5] = { D(f), D(w), m, wp, lp }, out;
    if ((m >= WM_SETTEXT && m <= WM_GETTEXTLENGTH) || m == 0xC2 /* EM_REPLACESEL */) if (kex_rich_text_next(a, TRUE, __builtin_return_address(0), &out)) return (LRESULT)out;
    return (LRESULT)guarded_in("USER32.DLL", "CallWindowProcW", &c_CallWindowProcW, 5, a);
}
static FARPROC c_PostMessageW;
BOOL KEXAPI kex_PostMessageW(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    DWORD a[4] = { D(w), m, wp, lp };
    if (kex_job_ui() && !kex_ui_hwnd_ok(w)) return FALSE;
    return (BOOL)guarded_in("USER32.DLL", "PostMessageW", &c_PostMessageW, 4, a);
}

/* ---- every other GDI32 export of Windows 98 (guard_gen.c, generated by gen_guard.py), 2026-11-02.
 * Extended the same day to every USER32 and WINMM export: Mypal's main thread came back from UpdateWindow
 * with ESI holding a value from the painting code it had run (kex_GetDeviceCaps) and a return address one
 * byte short; a WINMM thread jumped into a WAVEHDR. All three DLLs reach 16-bit code through thunks, the
 * place the CreateCompatibleDC misbehaviour also comes from.
 * CreateCompatibleDC came back twice without removing its argument (caught by the guard), and the latest
 * crashes show GDI handle values (0x1DB6, 0x1DCA, 0x1DD2) where a pointer belonged - what a caller with a
 * shifted stack would write. The same misbehaviour in any other GDI call would go unseen, so all of them now
 * go through the guard. Each generated stub pushes its index and jumps here. */
extern const char *const kexg_names[];
extern const char *const kexg_dlls[];
extern const unsigned char kexg_dll[];
extern const unsigned short kexg_nargs[];
extern FARPROC kexg_cache[];
/* HWND_MESSAGE (Windows 2000+ message-only windows) does not exist on Windows 98: CreateWindowEx with that
 * parent fails, which stopped Chrome at window_impl.cc:250 (gfx::SingletonHwnd, 2026-11-02). kexnt turns
 * such a window into a hidden top-level tool window (no WS_VISIBLE/WS_CHILD, WS_POPUP, WS_EX_TOOLWINDOW);
 * SetParent(h, HWND_MESSAGE) hides the window instead, FindWindowEx(HWND_MESSAGE, ...) searches top level. */
#define K_HWND_MESSAGE 0xFFFFFFFDUL
extern const int kexg_count;
static int g_ix_setcap = -1, g_ix_relcap = -1, g_ix_gmei = -1;
static int g_ix_sdib = -1;                                    /* StretchDIBits (big_print) */
static int g_ix_bblt = -1, g_ix_sblt = -1, g_ix_delo = -1, g_ix_gdib = -1, g_ix_gcmt = -1, g_ix_setdib = -1, g_ix_demf = -1;
static int g_ix_enw = -1, g_ix_gqs = -1, g_ix_gsm = -1, g_ix_sb[6] = { -1, -1, -1, -1, -1, -1 }, g_ix_bo[6] = { -1, -1, -1, -1, -1, -1 }, g_ix_otm[2] = { -1, -1 }, g_ix_eem = -1, g_ix_l2d = -1, g_ix_em[6] = { -1, -1, -1, -1, -1, -1 }, g_ix_emi = -1, g_ix_dfa = -1, g_ix_dfw = -1, g_ix_liw = -1, g_ix_lia = -1, g_ix_lbw = -1, g_ix_lba = -1, g_ix_wpos[5], g_ix_gwdc = -1, g_ix_gdc = -1, g_ix_gdcx = -1;
static int g_ix_anim = -1, g_ix_cwa = -2, g_ix_cww, g_ix_setp, g_ix_fwa, g_ix_fww, g_ix_rcw, g_ix_rcxw, g_ix_rca, g_ix_rcxa, g_ix_eds[4];
static int g_ix_ef[6] = { -1, -1, -1, -1, -1, -1 };   /* build 162: EnumFontFamiliesA/W, ExA/ExW, EnumFontsA/W */
static int g_ix_swha = -1, g_ix_swhw = -1, g_ix_uwh = -1;   /* build 191: low-level hooks (below) */
#define RICH_MAX 1200
static BYTE g_rich[RICH_MAX];        /* build 217: 1 + kind of kex_rich_text_call, 16: the Unicode function */
int kex_rich_text_call(int kind, const DWORD *a, BOOL wide, void *caller, DWORD *out);     /* richtext_ext.c */
static int g_ix_sma = -1, g_ix_sdma = -1, g_ix_sdmw = -1;    /* build 195: WM_MEASUREITEM item data (above) */
static volatile LONG g_ll_used[16];
static int g_ix_cii = -1, g_ix_ccb = -1;                       /* build 214: CreateIconIndirect, CreateCompatibleBitmap (below) */
/* build 214: Windows NT hands out a new CreateCompatibleBitmap black; Windows 98 leaves what the memory held. OneNote 2010 draws
 * the dot of its pen cursor into one and takes every other pixel that is not black as part of the cursor (coloured noise around
 * the dot). Bitmaps up to 256 x 256 are cleared: the size of cursors, icons and buttons, where a program does not paint all of it. */
static void ccb_clear(HBITMAP b, int w, int h)
{
    static HDC (WINAPI *ccdc)(HDC); static BOOL (WINAPI *ddc)(HDC); static HGDIOBJ (WINAPI *so)(HDC, HGDIOBJ); static BOOL (WINAPI *pb)(HDC, int, int, int, int, DWORD);
    HDC d; HGDIOBJ o; DWORD e = GetLastError();
    if (!pb) {
        ccdc = (void *)kex_sysproc("GDI32.DLL", "CreateCompatibleDC"); ddc = (void *)kex_sysproc("GDI32.DLL", "DeleteDC"); so = (void *)kex_sysproc("GDI32.DLL", "SelectObject");
        if (ccdc && ddc && so) pb = (void *)kex_sysproc("GDI32.DLL", "PatBlt");
        if (!pb) return;
    }
    if ((d = ccdc(NULL)) != NULL) { if ((o = so(d, b)) != NULL) { pb(d, 0, 0, w, h, BLACKNESS); so(d, o); } ddc(d); }
    SetLastError(e);
}
/* build 214: cursors with an alpha channel. Windows XP draws a 32-bit cursor by its alpha values and does not look at the mask, so
 * OneNote 2010 leaves the mask of its pen cursors unfilled; Windows 98 knows only the mask and showed 32 x 32 pixels of whatever
 * the memory held (measured: mask 32x32x1, colour 32x32x32; a red dot and coloured noise around it). For a cursor whose
 * colour bitmap has alpha values the mask is made from them: below one half = transparent (mask 1, colour 0). */
typedef struct { BOOL icon; DWORD x, y; HBITMAP mask, color; } KII;
/* fills n with new bitmaps for Windows 98; 0 = no such cursor, nothing changed */
static int cur_alpha(const KII *o, KII *n)
{
    static int (WINAPI *go)(HGDIOBJ, int, void *); static int (WINAPI *gdb)(HDC, HBITMAP, UINT, UINT, void *, BITMAPINFO *, UINT); static HDC (WINAPI *gdc)(HWND);
    static int (WINAPI *rdc)(HWND, HDC); static HBITMAP (WINAPI *cb)(int, int, UINT, UINT, const void *); static HBITMAP (WINAPI *cdib)(HDC, const BITMAPINFOHEADER *, DWORD, const void *, const BITMAPINFO *, UINT);
    BITMAP m; DIBSECTION ds; BITMAPINFO bi; HDC dc; DWORD *px; BYTE *mk; int x, y, w, h, ws, any = 0, ok = 0, have = 0;
    if (!o || IsBadReadPtr(o, sizeof(*o)) || o->icon || !o->color) return 0;
    if (!cdib) {
        go = (void *)kex_sysproc("GDI32.DLL", "GetObjectA"); gdb = (void *)kex_sysproc("GDI32.DLL", "GetDIBits"); cb = (void *)kex_sysproc("GDI32.DLL", "CreateBitmap");
        gdc = (void *)kex_sysproc("USER32.DLL", "GetDC"); rdc = (void *)kex_sysproc("USER32.DLL", "ReleaseDC");
        if (go && gdb && cb && gdc && rdc) cdib = (void *)kex_sysproc("GDI32.DLL", "CreateDIBitmap");
        if (!cdib) return 0;
    }
    if (go(o->color, sizeof(m), &m) != sizeof(m) || m.bmBitsPixel != 32 || m.bmWidth < 1 || m.bmHeight < 1 || m.bmWidth > 256 || m.bmHeight > 256) return 0;
    w = m.bmWidth; h = m.bmHeight; ws = ((w + 15) >> 4) * 2;
    if (!(px = (DWORD *)HeapAlloc(GetProcessHeap(), 0, w * h * 4 + ws * h))) return 0;
    mk = (BYTE *)(px + w * h); memset(mk, 0, ws * h); memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER); bi.bmiHeader.biWidth = w; bi.bmiHeader.biHeight = -h; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    if ((dc = gdc(NULL)) != NULL) {
        /* the alpha byte: Windows 98's GetDIBits does not hand it out, a DIB section's own memory has it */
        if (go(o->color, sizeof(ds), &ds) == sizeof(ds) && ds.dsBm.bmBits && !IsBadReadPtr(ds.dsBm.bmBits, w * h * 4)) {
            for (y = 0; y < h; y++) memcpy(px + y * w, (BYTE *)ds.dsBm.bmBits + (ds.dsBmih.biHeight > 0 ? h - 1 - y : y) * w * 4, w * 4);
            have = 1;
        }
        {   static LONG nl; if (InterlockedIncrement(&nl) <= 6) kex_crashnote("CreateIconIndirect: 32-bit cursor (WxH, DIB section, first pixel, -)", (w << 16) | h, have, have ? px[0] : 0, 0); }
        if (have || gdb(dc, o->color, 0, h, px, &bi, DIB_RGB_COLORS) == h) {
            for (x = 0; x < w * h; x++) any |= px[x] >> 24;
            if (any) {
                for (y = 0; y < h; y++) for (x = 0; x < w; x++) {
                    DWORD *p = &px[y * w + x];
                    if ((*p >> 24) < 0x80) { *p = 0; mk[y * ws + (x >> 3)] |= (BYTE)(0x80 >> (x & 7)); }
                }
                *n = *o; n->mask = cb(w, h, 1, 1, mk); n->color = cdib(dc, &bi.bmiHeader, CBM_INIT, px, &bi, DIB_RGB_COLORS);
                ok = n->mask && n->color;
                if (!ok) { BOOL (WINAPI *del)(HGDIOBJ) = (void *)kex_sysproc("GDI32.DLL", "DeleteObject"); if (del && n->mask) del(n->mask); if (del && n->color) del(n->color); }
            }
        }
        rdc(NULL, dc);
    }
    HeapFree(GetProcessHeap(), 0, px);
    return ok;
}
static int g_ix_play = -1, g_ix_prec = -1;      /* build 219: PlayEnhMetaFile, PlayEnhMetaFileRecord */
static int g_ix_dlg[8] = { -1, -1, -1, -1, -1, -1, -1, -1 }, g_ix_sdtw = -1;       /* build 219: dialogs of data-file modules; SetDlgItemTextW */
static int g_ix_swl[2] = { -1, -1 };       /* build 217: SetWindowLongA/W (xwnd_ext.c) */
static void ix_init(void)
{
    int i;
    g_ix_cww = g_ix_setp = g_ix_fwa = g_ix_fww = g_ix_rcw = g_ix_rcxw = g_ix_rca = g_ix_rcxa = -1;
    g_ix_eds[0] = g_ix_eds[1] = g_ix_eds[2] = g_ix_eds[3] = -1;
    for (i = 0; i < kexg_count; i++) {
        const char *n = kexg_names[i];
        if (i < RICH_MAX && !lstrcmpA(n, "CallWindowProcA")) g_rich[i] = 8;
        if (i < RICH_MAX && (n[0] == 'S' || n[0] == 'G')) {
            static const char *const rt[7] = { "SendMessage", "SendDlgItemMessage", "SetWindowText", "GetWindowText", "GetWindowTextLength", "SetDlgItemText", "GetDlgItemText" }; int k, l = lstrlenA(n) - 1;
            for (k = 0; k < 7; k++) if (l == lstrlenA(rt[k]) && !memcmp(n, rt[k], l) && (n[l] == 'A' || n[l] == 'W')) g_rich[i] = (BYTE)(k + 1 + (n[l] == 'W' ? 16 : 0));
        }
        if (!lstrcmpA(n, "CreateWindowExA")) g_ix_cwa = i;
        else if (!lstrcmpA(n, "AnimateWindow")) g_ix_anim = i;
        else if (!lstrcmpA(n, "SetWindowsHookExA")) g_ix_swha = i;
        else if (!lstrcmpA(n, "SetWindowsHookExW")) g_ix_swhw = i;
        else if (!lstrcmpA(n, "UnhookWindowsHookEx")) g_ix_uwh = i;
        else if (!lstrcmpA(n, "CreateIconIndirect")) g_ix_cii = i;
        else if (!lstrcmpA(n, "CreateCompatibleBitmap")) g_ix_ccb = i;
        else if (!lstrcmpA(n, "SendMessageA")) g_ix_sma = i;
        else if (!lstrcmpA(n, "SendDlgItemMessageA")) g_ix_sdma = i;
        else if (!lstrcmpA(n, "SendDlgItemMessageW")) g_ix_sdmw = i;
        else if (!lstrcmpA(n, "EnableWindow")) g_ix_enw = i;
        else if (!lstrcmpA(n, "GetQueueStatus")) g_ix_gqs = i;
        else if (!lstrcmpA(n, "GetSystemMenu")) g_ix_gsm = i;
        else if (!lstrcmpA(n, "CreateEnhMetaFileA")) g_ix_em[0] = i;
        else if (!lstrcmpA(n, "CreateEnhMetaFileW")) g_ix_em[1] = i;
        else if (!lstrcmpA(n, "GetOutlineTextMetricsA")) g_ix_otm[0] = i;
        else if (!lstrcmpA(n, "GetOutlineTextMetricsW")) g_ix_otm[1] = i;
        else if (!lstrcmpA(n, "EnumEnhMetaFile")) g_ix_eem = i;
        else if (!lstrcmpA(n, "LPtoDP")) g_ix_l2d = i;
        else if (!lstrcmpA(n, "CloseEnhMetaFile")) g_ix_em[2] = i;
        else if (!lstrcmpA(n, "ExtTextOutW")) g_ix_em[3] = i;
        else if (!lstrcmpA(n, "TextOutW")) g_ix_em[4] = i;
        else if (!lstrcmpA(n, "PolyTextOutW")) g_ix_em[5] = i;
        else if (!lstrcmpA(n, "SetWindowOrgEx")) g_ix_bo[0] = i;
        else if (!lstrcmpA(n, "OffsetWindowOrgEx")) g_ix_bo[1] = i;
        else if (!lstrcmpA(n, "GetWindowOrgEx")) g_ix_bo[2] = i;
        else if (!lstrcmpA(n, "GetClipBox")) g_ix_bo[3] = i;
        else if (!lstrcmpA(n, "DPtoLP")) g_ix_bo[4] = i;
        else if (!lstrcmpA(n, "DeleteDC")) g_ix_bo[5] = i;
        else if (!lstrcmpA(n, "SetScrollInfo")) g_ix_sb[0] = i;
        else if (!lstrcmpA(n, "GetScrollInfo")) g_ix_sb[1] = i;
        else if (!lstrcmpA(n, "SetScrollPos")) g_ix_sb[2] = i;
        else if (!lstrcmpA(n, "GetScrollPos")) g_ix_sb[3] = i;
        else if (!lstrcmpA(n, "SetScrollRange")) g_ix_sb[4] = i;
        else if (!lstrcmpA(n, "GetScrollRange")) g_ix_sb[5] = i;
        else if (!lstrcmpA(n, "EnableMenuItem")) g_ix_emi = i;
        else if (!lstrcmpA(n, "DefFrameProcA")) g_ix_dfa = i;
        else if (!lstrcmpA(n, "DefFrameProcW")) g_ix_dfw = i;
        else if (!lstrcmpA(n, "BitBlt")) g_ix_bblt = i;
        else if (!lstrcmpA(n, "StretchBlt")) g_ix_sblt = i;
        else if (!lstrcmpA(n, "DeleteObject")) g_ix_delo = i;
        else if (!lstrcmpA(n, "GetDIBits")) g_ix_gdib = i;
        else if (!lstrcmpA(n, "SetDIBits")) g_ix_setdib = i;
        else if (!lstrcmpA(n, "GdiComment")) g_ix_gcmt = i;
        else if (!lstrcmpA(n, "DeleteEnhMetaFile")) g_ix_demf = i;
        else if (!lstrcmpA(n, "StretchDIBits")) g_ix_sdib = i;
        else if (!lstrcmpA(n, "GetWindowDC")) g_ix_gwdc = i;
        else if (!lstrcmpA(n, "GetDC")) g_ix_gdc = i;
        else if (!lstrcmpA(n, "GetDCEx")) g_ix_gdcx = i;
        else if (!lstrcmpA(n, "LoadImageW")) g_ix_liw = i;
        else if (!lstrcmpA(n, "LoadImageA")) g_ix_lia = i;
        else if (!lstrcmpA(n, "LoadBitmapW")) g_ix_lbw = i;
        else if (!lstrcmpA(n, "LoadBitmapA")) g_ix_lba = i;
        else if (!lstrcmpA(n, "CreateWindowExW")) g_ix_cww = i;
        else if (!lstrcmpA(n, "SetParent")) g_ix_setp = i;
        else if (!lstrcmpA(n, "FindWindowExA")) g_ix_fwa = i;
        else if (!lstrcmpA(n, "FindWindowExW")) g_ix_fww = i;
        else if (!lstrcmpA(n, "RegisterClassW")) g_ix_rcw = i;
        else if (!lstrcmpA(n, "RegisterClassExW")) g_ix_rcxw = i;
        else if (!lstrcmpA(n, "RegisterClassA")) g_ix_rca = i;
        else if (!lstrcmpA(n, "RegisterClassExA")) g_ix_rcxa = i;
        else if (!lstrcmpA(n, "EnumFontFamiliesA")) g_ix_ef[0] = i;
        else if (!lstrcmpA(n, "EnumFontFamiliesW")) g_ix_ef[1] = i;
        else if (!lstrcmpA(n, "EnumFontFamiliesExA")) g_ix_ef[2] = i;
        else if (!lstrcmpA(n, "EnumFontFamiliesExW")) g_ix_ef[3] = i;
        else if (!lstrcmpA(n, "EnumFontsA")) g_ix_ef[4] = i;
        else if (!lstrcmpA(n, "EnumFontsW")) g_ix_ef[5] = i;
        else if (!lstrcmpA(n, "EnumDisplaySettingsA")) g_ix_eds[0] = i;
        else if (!lstrcmpA(n, "EnumDisplaySettingsW")) g_ix_eds[1] = i;
        else if (!lstrcmpA(n, "EnumDisplaySettingsExA")) g_ix_eds[2] = i;
        else if (!lstrcmpA(n, "EnumDisplaySettingsExW")) g_ix_eds[3] = i;
        else if (!lstrcmpA(n, "SetCapture")) g_ix_setcap = i;
        else if (!lstrcmpA(n, "ReleaseCapture")) g_ix_relcap = i;
        else if (!lstrcmpA(n, "GetMessageExtraInfo")) g_ix_gmei = i;
        else if (!lstrcmpA(n, "SetDlgItemTextW")) g_ix_sdtw = i;
        else if (!lstrcmpA(n, "PlayEnhMetaFile")) g_ix_play = i;
        else if (!lstrcmpA(n, "PlayEnhMetaFileRecord")) g_ix_prec = i;
        else if (!lstrcmpA(n, "CreateDialogParamA")) g_ix_dlg[0] = i;
        else if (!lstrcmpA(n, "CreateDialogParamW")) g_ix_dlg[1] = i;
        else if (!lstrcmpA(n, "DialogBoxParamA")) g_ix_dlg[2] = i;
        else if (!lstrcmpA(n, "DialogBoxParamW")) g_ix_dlg[3] = i;
        else if (!lstrcmpA(n, "CreateDialogIndirectParamA")) g_ix_dlg[4] = i;
        else if (!lstrcmpA(n, "CreateDialogIndirectParamW")) g_ix_dlg[5] = i;
        else if (!lstrcmpA(n, "DialogBoxIndirectParamA")) g_ix_dlg[6] = i;
        else if (!lstrcmpA(n, "DialogBoxIndirectParamW")) g_ix_dlg[7] = i;
        else if (!lstrcmpA(n, "SetWindowLongA")) g_ix_swl[0] = i;
        else if (!lstrcmpA(n, "SetWindowLongW")) g_ix_swl[1] = i;
        else if (!lstrcmpA(n, "SetWindowPos")) g_ix_wpos[0] = i;
        else if (!lstrcmpA(n, "ShowWindow")) g_ix_wpos[1] = i;
        else if (!lstrcmpA(n, "MoveWindow")) g_ix_wpos[2] = i;
        else if (!lstrcmpA(n, "SetWindowPlacement")) g_ix_wpos[3] = i;
        else if (!lstrcmpA(n, "EndDeferWindowPos")) g_ix_wpos[4] = i;
    }
    if (g_ix_cwa == -2) g_ix_cwa = -1;
}
static LONG g_create_logs;
/* Window classes and the module that registered them (2026-11-02). Chrome registers its window classes with
 * the instance of chrome.dll and then calls CreateWindowEx with hInstance NULL. Windows NT finds a local class
 * whatever instance is passed when the caller gives none; Windows 98 looks the class up under the program's
 * own instance, finds nothing and fails before the window procedure sees a single message (Chrome's first
 * browser window: class c2a0, error 0, no messages). kexnt remembers each registration and fills in the
 * registering module when CreateWindowEx gets no instance for a class registered by a DLL of the process. */
typedef struct { DWORD atom, hinst; WCHAR name[64]; } KCLS;
static KCLS g_cls[160]; static LONG g_cls_n; static CRITICAL_SECTION g_cls_cs; static volatile LONG g_cls_init;
static void cls_lock(void)
{
    if (InterlockedCompareExchange(&g_cls_init, 1, 0) == 0) { InitializeCriticalSection(&g_cls_cs); g_cls_init = 2; }
    while (g_cls_init != 2) Sleep(1);
    EnterCriticalSection(&g_cls_cs);
}
static void cls_name(WCHAR *d, const void *src, int wide)
{
    int i;
    if (wide) { const WCHAR *w = (const WCHAR *)src; for (i = 0; i < 63 && w[i]; i++) d[i] = w[i]; }
    else { const unsigned char *a = (const unsigned char *)src; for (i = 0; i < 63 && a[i]; i++) d[i] = a[i]; }
    d[i] = 0;
    for (i = 0; d[i]; i++) if (d[i] >= 'A' && d[i] <= 'Z') d[i] += 32;
}
static int cls_eq(const WCHAR *a, const WCHAR *b) { while (*a && *a == *b) a++, b++; return *a == *b; }
static void cls_record(DWORD atom, DWORD hinst, const void *name, int wide)
{
    WCHAR nm[64]; LONG i;
    atom &= 0xFFFF;
    if (!atom) return;
    nm[0] = 0;
    if ((DWORD)(ULONG_PTR)name > 0xFFFF) cls_name(nm, name, wide);
    cls_lock();
    for (i = 0; i < g_cls_n; i++) if (g_cls[i].atom == atom || (nm[0] && cls_eq(g_cls[i].name, nm))) break;
    if (i == g_cls_n && g_cls_n < 160) g_cls_n++;
    if (i < 160) { g_cls[i].atom = atom; g_cls[i].hinst = hinst; memcpy(g_cls[i].name, nm, sizeof(nm)); }
    LeaveCriticalSection(&g_cls_cs);
}
static DWORD cls_find(const void *cls, int wide)
{
    WCHAR nm[64]; LONG i; DWORD a = (DWORD)(ULONG_PTR)cls, h = 0;
    if (!g_cls_n) return 0;
    if (a > 0xFFFF) { cls_name(nm, cls, wide); a = 0; } else nm[0] = 0;
    cls_lock();
    for (i = 0; i < g_cls_n; i++)
        if ((a && g_cls[i].atom == a) || (!a && nm[0] && cls_eq(g_cls[i].name, nm))) { h = g_cls[i].hinst; break; }
    LeaveCriticalSection(&g_cls_cs);
    return h;
}
/* What the window procedure answered while a CreateWindowEx ran (WH_CALLWNDPROCRET hook on this thread):
 * a window procedure that returns FALSE for WM_NCCREATE or -1 for WM_CREATE makes CreateWindowEx fail with
 * no error code - Chrome's first browser window, 2026-11-02. Written to KEXTRACE only when the call failed. */
typedef struct { DWORD msg, res, hwnd; } KWREC;
static KWREC g_wrec[48]; static volatile LONG g_wrec_n, g_wrec_owner;
static HHOOK g_wret_hk;
static LRESULT CALLBACK wret_hook(int code, WPARAM wp, LPARAM lp)
{
    typedef LRESULT (WINAPI *T_CNH)(HHOOK, int, WPARAM, LPARAM);
    static T_CNH cnh;
    if (code >= 0 && lp && (DWORD)g_wrec_owner == GetCurrentThreadId() && g_wrec_n < 48) {
        const DWORD *c = (const DWORD *)lp;                   /* CWPRETSTRUCT: lResult, lParam, wParam, message, hwnd */
        g_wrec[g_wrec_n].res = c[0]; g_wrec[g_wrec_n].msg = c[3]; g_wrec[g_wrec_n].hwnd = c[4]; g_wrec_n++;
    }
    if (!cnh) cnh = (T_CNH)(void *)kex_sysproc("USER32.DLL", "CallNextHookEx");
    return cnh ? cnh(g_wret_hk, code, wp, lp) : 0;
}
/* EnumDisplaySettings on Windows 98 leaves the display part of DEVMODE's union (dmPosition, dmDisplayOrientation,
 * dmDisplayFixedOutput - Windows 2000+ fields) as the driver or the caller left it. Chrome maps
 * dmDisplayOrientation to a rotation and stops on any value other than 0-3 (ui/display/win/screen_win.cc:176,
 * 2026-11-02). Fields the call did not report (dmFields bits DM_POSITION 0x20, DM_DISPLAYORIENTATION 0x80,
 * DM_DISPLAYFIXEDOUTPUT 0x20000000) are set to the Windows 2000 defaults: position 0,0, DMDO_DEFAULT, DMDFO_DEFAULT. */
/* Build 197: Windows 98 reports dmDisplayFrequency 0 ("adapter default") for every mode, and for ENUM_CURRENT_SETTINGS
 * (and ENUM_REGISTRY_SETTINGS) it returns TRUE with width, height, depth and frequency all 0 (probe dfreq.c, std VGA
 * and SoftGPU's VMware SVGA driver). Windows 2000+ reports the mode in use and its real rate. GLFW takes the refresh
 * rate from here, and Geometry Dash 2.1 (cocos2d-x) with vsync on times each frame as 1/refreshRate: 1/0 = infinity, so
 * the game's clock never advanced - no menu background or animations, music silent (its fade-in never ran), levels
 * never opened (user report, 2026-12-14; proved in the debugger: frame time field = inf). Now: for the current/registry
 * mode, missing width/height/depth come from the screen (GetDeviceCaps); a frequency of 0 or 1 becomes the screen's
 * VREFRESH if it reports one above 1, otherwise 60 Hz (what Windows 2000+ reports for adapters that give no rate). */
static void devmode_freq(BYTE *dm, int wide, LONG mode)
{
    DWORD *f = (DWORD *)(dm + (wide ? 72 : 40)), *bpp = (DWORD *)(dm + (wide ? 168 : 104));   /* dmBitsPerPel, dmPelsWidth,
                                                                   dmPelsHeight, dmDisplayFlags, dmDisplayFrequency follow */
    WORD size = *(WORD *)(dm + (wide ? 68 : 36));
    typedef HDC (WINAPI *T_GDC)(HWND); typedef int (WINAPI *T_RDC)(HWND, HDC); typedef int (WINAPI *T_GDCAPS)(HDC, int);
    static int s_rate; static T_GDC GetDC; static T_RDC ReleaseDC; static T_GDCAPS GetDeviceCaps; HDC dc;
    if (size < (wide ? 188 : 124) || IsBadWritePtr(dm, wide ? 188 : 124)) return;   /* caller's DEVMODE has no frequency */
    if (!GetDC) {
        ReleaseDC = (T_RDC)(void *)kex_sysproc("USER32.DLL", "ReleaseDC");
        GetDeviceCaps = (T_GDCAPS)(void *)kex_sysproc("GDI32.DLL", "GetDeviceCaps");
        GetDC = (T_GDC)(void *)kex_sysproc("USER32.DLL", "GetDC");
    }
    if (!GetDC || !ReleaseDC || !GetDeviceCaps) return;
    if (!s_rate) {
        int v = 0;
        if ((dc = GetDC(NULL)) != NULL) { v = GetDeviceCaps(dc, VREFRESH); ReleaseDC(NULL, dc); }
        s_rate = v > 1 ? v : 60;
    }
    if ((mode == -1 || mode == -2) && (!bpp[1] || !bpp[2] || !bpp[0]) && (dc = GetDC(NULL)) != NULL) {
        if (!bpp[0]) bpp[0] = (DWORD)GetDeviceCaps(dc, BITSPIXEL) * (DWORD)GetDeviceCaps(dc, PLANES);
        if (!bpp[1]) bpp[1] = (DWORD)GetDeviceCaps(dc, HORZRES);
        if (!bpp[2]) bpp[2] = (DWORD)GetDeviceCaps(dc, VERTRES);
        ReleaseDC(NULL, dc);
        *f |= 0x40000 | 0x80000 | 0x100000;                      /* DM_BITSPERPEL | DM_PELSWIDTH | DM_PELSHEIGHT */
    }
    if (bpp[4] <= 1) { bpp[4] = (mode == -1 || mode == -2) ? (DWORD)s_rate : 60; *f |= 0x400000; }   /* DM_DISPLAYFREQUENCY */
}
static void devmode_fix(BYTE *dm, int wide, LONG mode)
{
    DWORD *f = (DWORD *)(dm + (wide ? 72 : 40));                 /* dmFields; the union follows it */
    LONG *u = (LONG *)(f + 1);                                   /* dmPosition.x, .y, dmDisplayOrientation, dmDisplayFixedOutput */
    if (IsBadWritePtr(dm, wide ? 92 : 60)) return;
    if (!(*f & 0x20)) { u[0] = 0; u[1] = 0; }
    if (!(*f & 0x80) || (DWORD)u[2] > 3) u[2] = 0;
    if (!(*f & 0x20000000) || (DWORD)u[3] > 2) u[3] = 0;
    devmode_freq(dm, wide, mode);
}
/* ---- build 56: what Chromium calls per second (flashing hunt). For the first 16 x 5 s after the first
 * DispatchMessage, KEXCRASH gets "--- calls in 5 s:" with the 24 most-called guarded USER/GDI functions, the
 * WM_PAINT / WM_ERASEBKGND-relevant counters, SwapBuffers per DC (with its window) and SetWindowRgn by the
 * program vs by kexnt. Cheap: one increment per call. */
extern const int kexg_count;
static volatile LONG g_st_cnt[1200];
volatile LONG kex_st_swr_prog, kex_st_swr_kex, kex_st_paint, kex_st_swap, kex_st_glass_read;
static struct { HDC dc; HWND w; volatile LONG n; } g_st_dc[8];
static DWORD g_st_t0; static volatile LONG g_st_dumps, g_st_lock;
void kex_stat_swap(HDC dc)
{
    int i;
    InterlockedIncrement(&kex_st_swap);
    for (i = 0; i < 8; i++) {
        if (g_st_dc[i].dc == dc) { InterlockedIncrement(&g_st_dc[i].n); return; }
        if (!g_st_dc[i].dc && InterlockedCompareExchange((LONG *)&g_st_dc[i].dc, (LONG)(ULONG_PTR)dc, 0) == 0) {
            typedef HWND (WINAPI *T_WFDC)(HDC); T_WFDC f = (T_WFDC)(void *)kex_sysproc("USER32.DLL", "WindowFromDC");
            g_st_dc[i].w = f ? f(dc) : NULL; InterlockedIncrement(&g_st_dc[i].n); return;
        }
    }
}
static void stat_tick(void)
{
    DWORD now = GetTickCount(); int i, k, top[24], nt = 0;
    if (!g_st_t0) { g_st_t0 = now ? now : 1; return; }
    if (now - g_st_t0 < 5000 || g_st_dumps >= 16 || InterlockedExchange(&g_st_lock, 1)) return;
    if (now - g_st_t0 >= 5000 && g_st_dumps < 16) {
        DWORD le = GetLastError();
        g_st_t0 = now; InterlockedIncrement(&g_st_dumps);
        for (i = 0; i < kexg_count && i < 1200; i++) {
            LONG c = g_st_cnt[i]; if (!c) continue;
            if (nt < 24) top[nt++] = i;
            else { int m = 0; for (k = 1; k < 24; k++) if (g_st_cnt[top[k]] < g_st_cnt[top[m]]) m = k; if (c > g_st_cnt[top[m]]) top[m] = i; }
        }
        for (i = 0; i < nt; i++) for (k = i + 1; k < nt; k++) if (g_st_cnt[top[k]] > g_st_cnt[top[i]]) { int t = top[i]; top[i] = top[k]; top[k] = t; }
        kex_crashnote("calls in 5 s: SwapBuffers, WM_PAINT dispatched, SetWindowRgn by program / by kexnt", (DWORD)InterlockedExchange(&kex_st_swap, 0),
                      (DWORD)InterlockedExchange(&kex_st_paint, 0), (DWORD)InterlockedExchange(&kex_st_swr_prog, 0), (DWORD)InterlockedExchange(&kex_st_swr_kex, 0));
        for (i = 0; i < 8; i++) if (g_st_dc[i].dc) kex_crashnote("  SwapBuffers on DC, window, count", (DWORD)(ULONG_PTR)g_st_dc[i].dc, (DWORD)(ULONG_PTR)g_st_dc[i].w, (DWORD)InterlockedExchange(&g_st_dc[i].n, 0), 0);
        for (i = 0; i < nt; i++) kex_crashnote(kexg_names[top[i]], (DWORD)g_st_cnt[top[i]], 0, 0, 0);
        for (i = 0; i < kexg_count && i < 1200; i++) g_st_cnt[i] = 0;
        SetLastError(le);
    }
    InterlockedExchange(&g_st_lock, 0);
}

/* build 162: font enumeration without the web fonts kexnt registered (font_ext.c). Windows 98 has no private fonts, so
 * another browser session's (or a crashed one's) web fonts looked like system fonts to Gecko and ended up in its font
 * fallback (Mypal drew "5" in its tab titles with html5test's logo font). The program's callback sees every other face. */
int kex_webfont_hidden(const char *face); void kex_webfont_cleanup(void);
typedef int (CALLBACK *T_EFP)(const void *, const void *, DWORD, LPARAM);
typedef struct { T_EFP real; LPARAM lp; int wide, ex; } EFCTX;
static int CALLBACK ef_filter(const void *lf, const void *tm, DWORD type, LPARAM lp)
{
    EFCTX *c = (EFCTX *)lp; char face[64];
    if (g_gct_armed > 0) { DWORD le = GetLastError(); gct_font("  found", lf, c->wide, type); SetLastError(le); }                           /* GdiCallTrace */
    if (lf) {
        if (c->wide) { const WCHAR *w = (const WCHAR *)((const BYTE *)lf + 28); int i; for (i = 0; i < 31 && w[i]; i++) face[i] = w[i] < 0x80 ? (char)w[i] : '?'; face[i] = 0; }
        else lstrcpynA(face, (const char *)lf + 28, 32);
        if (face[0] == 'u' && face[1] == 'f' && kex_webfont_hidden(face)) return 1;   /* skip, keep enumerating */
    }
    /* build 217: for a raster font or a printer's own font Windows 98 hands over the LOGFONT and nothing behind it (probes/enumraster.c), and KernelEx copied whatever
     * followed as the full name and the style. Mypal takes a font's name from there and asked for "\x0Cj": its menus came up in Tahoma or Times New
     * Roman, whatever that name happened to be. On NT the full name of a raster font is its face name. */
    if (lf && !(type & TRUETYPE_FONTTYPE)) {
        if (c->wide) {
            ENUMLOGFONTEXW e; memset(&e, 0, sizeof e); memcpy(&e.elfLogFont, lf, sizeof(LOGFONTW)); memcpy(e.elfFullName, e.elfLogFont.lfFaceName, sizeof(e.elfLogFont.lfFaceName) - sizeof(WCHAR));
            if (c->ex) memcpy(e.elfScript, ((const ENUMLOGFONTEXW *)lf)->elfScript, sizeof(e.elfScript) - sizeof(WCHAR));
            return c->real(&e, tm, type, c->lp);
        } else {
            ENUMLOGFONTEXA e; memset(&e, 0, sizeof e); memcpy(&e.elfLogFont, lf, sizeof(LOGFONTA)); memcpy(e.elfFullName, e.elfLogFont.lfFaceName, sizeof(e.elfLogFont.lfFaceName) - 1);
            if (c->ex && !IsBadReadPtr(lf, sizeof e)) memcpy(e.elfScript, ((const ENUMLOGFONTEXA *)lf)->elfScript, sizeof(e.elfScript) - 1);
            return c->real(&e, tm, type, c->lp);
        }
    }
    return c->real(lf, tm, type, c->lp);
}

static DWORD ui_call(int idx, const DWORD *args) { return guarded_in(kexg_dlls[kexg_dll[idx]], kexg_names[idx], &kexg_cache[idx], kexg_nargs[idx], args); }
/* build 206: a missing face with DEFAULT_CHARSET. Windows 98's font mapper may then pick a symbol font - measured
 * (probes/fontmap.c, Windows 10 profile): "Segoe UI" 18 pt FW_MEDIUM -> Marlett (charset 2), 18 pt FW_NORMAL -> MS Serif,
 * 16 pt -> Tahoma. Google's updater drew its "Downloading..." header in Marlett glyphs. NT never maps DEFAULT_CHARSET to a
 * symbol font; for a face that is not installed kexnt asks for Tahoma (NT's "MS Shell Dlg 2") instead. Installed faces
 * and explicit charsets are unchanged. KexNG\NoFontFallback=1: Windows 98's choice (A/B). */
static int CALLBACK ef_found(const LOGFONTA *lf, const TEXTMETRICA *tm, DWORD t, LPARAM p) { *(int *)p = 1; return 0; }
static int g_ix_cfw = -2, g_ix_cfiw;
static int face_missing(const WCHAR *face)
{
    static struct { WCHAR f[32]; int missing; } cache[16]; static LONG n;
    char a[64]; int i, len; HDC dc; LOGFONTA lf; typedef int (WINAPI *T_EFF)(HDC, LPLOGFONTA, FONTENUMPROCA, LPARAM, DWORD);
    typedef HDC (WINAPI *T_GDC)(HWND); typedef int (WINAPI *T_RDC)(HWND, HDC); static T_EFF eff; static T_GDC gdc; static T_RDC rdc;
    if (!face || IsBadStringPtrW(face, 32) || !face[0] || face[0] == '@') return 0;
    for (len = 0; face[len] && len < 31; len++) ;
    for (i = 0; i < n && i < 16; i++) if (!memcmp(cache[i].f, face, (len + 1) * sizeof(WCHAR))) return cache[i].missing;
    if (!WideCharToMultiByte(CP_ACP, 0, face, -1, a, sizeof a, NULL, NULL)) return 0;
    if (!eff) { eff = (T_EFF)(void *)kex_sysproc("GDI32.DLL", "EnumFontFamiliesExA"); gdc = (T_GDC)(void *)kex_sysproc("USER32.DLL", "GetDC"); rdc = (T_RDC)(void *)kex_sysproc("USER32.DLL", "ReleaseDC"); }
    if (!eff || !gdc || !rdc || !(dc = gdc(NULL))) return 0;
    memset(&lf, 0, sizeof lf); lf.lfCharSet = DEFAULT_CHARSET; lstrcpynA(lf.lfFaceName, a, LF_FACESIZE);
    {   int found = 0; i = eff(dc, &lf, (FONTENUMPROCA)ef_found, (LPARAM)&found, 0); (void)i; rdc(NULL, dc);
        if (n < 16) { LONG k = InterlockedIncrement(&n) - 1; if (k < 16) { memcpy(cache[k].f, face, (len + 1) * sizeof(WCHAR)); cache[k].f[len] = 0; cache[k].missing = !found; } }
        return !found;
    }
}
static int font_fallback_off(void)
{
    static LONG off = -1;
    if (off < 0) {
        HKEY hk; DWORD v = 0, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "NoFontFallback", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 0;
            RegCloseKey(hk);
        }
        off = v != 0;
    }
    return (int)off;
}
/* build 217: a scroll bar control of a program's own window class. For SB_CTL Windows NT sends the control the SBM_ messages, whoever
 * wrote it (documented under SBM_SETSCROLLINFO); Windows 98 does that for its own SCROLLBAR class only and answers for every other window
 * itself: range 0..0, position 0 (probes/sbctl.c). Publisher 2010 draws its scroll bars with such a class (NUIScrollbar): the page lay
 * out of sight, a hundred inches away, and nothing could scroll to it. Windows of other processes are left to Windows 98. */
static BOOL own_scrollbar(HWND h)
{
    typedef int (WINAPI *T_GCN)(HWND, LPSTR, int); typedef DWORD (WINAPI *T_PID)(HWND, LPDWORD); static T_GCN gcn; static T_PID pidf; char c[16]; DWORD pid = 0;
    if (!gcn) { pidf = (T_PID)(void *)kex_sysproc("USER32.DLL", "GetWindowThreadProcessId"); gcn = (T_GCN)(void *)kex_sysproc("USER32.DLL", "GetClassNameA"); }
    return h && gcn && pidf && pidf(h, &pid) && pid == GetCurrentProcessId() && gcn(h, c, sizeof c) && lstrcmpiA(c, "ScrollBar");
}
/* build 217: wide text recorded into an enhanced metafile. Windows 98's GDI.EXE dies (a fault in 16-bit code, which takes the program
 * and often the session along) when ExtTextOutW or TextOutW is recorded into a metafile whose reference is a printer or a memory DC;
 * with the screen as reference, with ExtTextOutA and with glyph indices all is well, and the record is EMR_EXTTEXTOUTW every time
 * (probes/emftext.c). Publisher 2010 writes its PDF pages that way. Such metafiles are remembered, and their wide text is handed on as
 * characters of the font's code page where nothing is lost by that, else as glyph indices. */
DWORD KEXAPI kex_GetGlyphIndicesW(HDC, LPCWSTR, int, LPWORD, DWORD);
BOOL KEXAPI kex_GetCharWidthI(HDC, UINT, UINT, LPWORD, LPINT);
static DWORD g_em_dc[16]; static char g_em_prn[16]; static volatile LONG g_em_any, g_em_next;
                                                                 /* g_ix_em: CreateEnhMetaFileA, W, CloseEnhMetaFile, ExtTextOutW, TextOutW, PolyTextOutW */
static int em_find(DWORD dc) { int i; for (i = 0; i < 16; i++) if (dc && g_em_dc[i] == dc) return i; return -1; }
int kex_any_emf(HDC dc) { return g_em_any && em_find((DWORD)(ULONG_PTR)dc) >= 0; }         /* a metafile this program is making */
int kex_own_emf(HDC dc) { int i = g_em_any ? em_find((DWORD)(ULONG_PTR)dc) : -1; return i >= 0 && g_em_prn[i]; }   /* ... for a printer (GdiIsMetaPrintDC) */
static DWORD em_a(const DWORD *a, DWORD opt, const void *str)
{
    static FARPROC ca, cw; DWORD b[8]; int g = (opt & ETO_GLYPH_INDEX) != 0; memcpy(b, a, sizeof b); b[3] = opt; b[5] = (DWORD)(ULONG_PTR)str;
    if (!g) return guarded_in("GDI32.DLL", "ExtTextOutA", &ca, 8, b);
    if ((int)b[6] <= 0 || IsBadReadPtr(str, b[6] * sizeof(WORD))) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    guarded_at("GDI32.DLL", "ExtTextOutW", &cw, 8, b, EM_RAW);   /* ExtTextOutA leaves glyph indices out of the metafile */
    return TRUE;                                                 /* the record is written, yet Windows 98 answers FALSE: Word took that for a failed PDF export */
}
/* the string in the code page of the DC's font, one byte for each character; FALSE when a character is not in it */
static BOOL em_bytes(HDC dc, const WCHAR *w, int n, char *o)
{
    typedef int (WINAPI *T_CS)(HDC); typedef BOOL (WINAPI *T_TI)(DWORD *, CHARSETINFO *, DWORD); static T_CS cs; static T_TI ti; CHARSETINFO ci; int i, c; UINT cp = CP_ACP; WCHAR back[256];
    if (!cs) { ti = (T_TI)(void *)kex_sysproc("GDI32.DLL", "TranslateCharsetInfo"); cs = (T_CS)(void *)kex_sysproc("GDI32.DLL", "GetTextCharset"); }
    c = cs ? cs(dc) : DEFAULT_CHARSET;
    if (c == SYMBOL_CHARSET) { for (i = 0; i < n; i++) { if (w[i] > 0xFF && (w[i] & 0xFF00) != 0xF000) return FALSE; o[i] = (char)w[i]; } return TRUE; }
    if (ti && c != DEFAULT_CHARSET && ti((DWORD *)(ULONG_PTR)c, &ci, 1 /* TCI_SRCCHARSET */)) cp = ci.ciACP;
    for (i = 0; i < n; i += c) {
        c = n - i > 256 ? 256 : n - i;
        if (WideCharToMultiByte(cp, 0, w + i, c, o + i, c, NULL, NULL) != c || MultiByteToWideChar(cp, 0, o + i, c, back, 256) != c || memcmp(back, w + i, c * sizeof(WCHAR))) return FALSE;
    }
    return TRUE;
}
static BOOL em_glyphs(HDC dc, const WCHAR *w, int n, WORD *g, INT *dx)   /* w NULL: the glyphs are there, only the widths are asked for */
{
    typedef HDC (WINAPI *T_CD)(HDC); typedef BOOL (WINAPI *T_DD)(HDC); typedef HGDIOBJ (WINAPI *T_CO)(HDC, UINT); typedef HGDIOBJ (WINAPI *T_SO)(HDC, HGDIOBJ); static T_CD cd; static T_DD dd; static T_CO co; static T_SO so;
    HDC m; HGDIOBJ f, old; BOOL ok = FALSE;
    if (!cd) { dd = (T_DD)(void *)kex_sysproc("GDI32.DLL", "DeleteDC"); co = (T_CO)(void *)kex_sysproc("GDI32.DLL", "GetCurrentObject"); so = (T_SO)(void *)kex_sysproc("GDI32.DLL", "SelectObject"); cd = (T_CD)(void *)kex_sysproc("GDI32.DLL", "CreateCompatibleDC"); }
    if (!cd || !dd || !co || !so || !(f = co(dc, OBJ_FONT)) || !(m = cd(NULL))) return FALSE;     /* in a memory DC: the metafile DC cannot be asked */
    old = so(m, f); if (old) { ok = (!w || kex_GetGlyphIndicesW(m, w, n, g, 0) != GDI_ERROR) && (!dx || kex_GetCharWidthI(m, 0, n, g, dx)); so(m, old); }
    dd(m);
    return ok;
}
static DWORD em_text(const DWORD *a)                                /* a: ExtTextOutW's arguments */
{
    const WCHAR *w = (const WCHAR *)(ULONG_PTR)a[5]; int n = (int)a[6]; HDC dc = (HDC)(ULONG_PTR)a[0]; WORD sb[256], *b = sb; DWORD r, le, a2[8]; INT *dx = NULL;
    if (!kex_own_emf(dc) && !((a[3] & ETO_GLYPH_INDEX) && !a[7] && n > 0 && n <= 8192)) { static FARPROC cw; return guarded_at("GDI32.DLL", "ExtTextOutW", &cw, 8, a, EM_RAW); }   /* the screen's: Windows 98 stores Unicode, and glyph numbers with the widths below */
    if (n <= 0 || ((a[3] & ETO_GLYPH_INDEX) && (a[7] || n > 8192))) return em_a(a, a[3], w);
    if (n > 8192 || IsBadReadPtr(w, n * sizeof(WCHAR))) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    if (n > 256 && !(b = (WORD *)HeapAlloc(GetProcessHeap(), 0, n * sizeof(WORD)))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    if (a[3] & ETO_GLYPH_INDEX) {                               /* without lpDx: at a font's first use Windows 98 records widths of 0 */
        memcpy(a2, a, sizeof a2); if ((dx = (INT *)HeapAlloc(GetProcessHeap(), 0, n * sizeof(INT))) && em_glyphs(dc, NULL, n, (WORD *)w, dx)) a2[7] = (DWORD)(ULONG_PTR)dx;
        r = em_a(a2, a[3], w);
    }
    else if (em_bytes(dc, w, n, (char *)b)) r = em_a(a, a[3], b);
    else if ((a[7] || (dx = (INT *)HeapAlloc(GetProcessHeap(), 0, n * sizeof(INT)))) && em_glyphs(dc, w, n, b, dx)) {
        memcpy(a2, a, sizeof a2); if (dx) a2[7] = (DWORD)(ULONG_PTR)dx;                        /* Windows 98 records widths of 0 for glyph indices */
        r = em_a(a2, a[3] | ETO_GLYPH_INDEX, b);
    }
    else { WideCharToMultiByte(CP_ACP, 0, w, n, (char *)b, n * sizeof(WORD), NULL, NULL); r = em_a(a, a[3], b); }   /* a bitmap font without the characters */
    le = GetLastError(); if (b != sb) HeapFree(GetProcessHeap(), 0, b); if (dx) HeapFree(GetProcessHeap(), 0, dx); SetLastError(le);
    return r;
}
/* the box of ETO_OPAQUE / ETO_CLIPPED under a transform: Windows 98 has upright boxes only */
static void em_box(HDC dc, const WXREC *w, const RECT *rc, DWORD opt)
{
    typedef HRGN (WINAPI *T_PR)(const POINT *, int, int); typedef int (WINAPI *T_EX)(HDC, HRGN, int); typedef COLORREF (WINAPI *T_BC)(HDC); typedef HBRUSH (WINAPI *T_SB)(COLORREF); typedef HGDIOBJ (WINAPI *T_ST)(int);
    typedef HGDIOBJ (WINAPI *T_SO)(HDC, HGDIOBJ); typedef BOOL (WINAPI *T_DO)(HGDIOBJ); typedef BOOL (WINAPI *T_PO)(HDC, const POINT *, int); typedef int (WINAPI *T_SM)(HDC, int); typedef BOOL (WINAPI *T_RD)(HDC, int); typedef BOOL (WINAPI *T_OR)(HDC, int, int, LPPOINT);
#define F(t, n) ((t)(void *)kex_sysproc("GDI32.DLL", n))
    T_SO so = F(T_SO, "SelectObject"); T_DO dl = F(T_DO, "DeleteObject"); T_SM sm = F(T_SM, "SetMapMode"), sv = F(T_SM, "SaveDC"); POINT p[4]; HRGN g; HBRUSH b; HGDIOBJ ob, op; int i, vx, vy, wx, wy, ox, oy;
    wx_origins((DWORD)(ULONG_PTR)dc, &vx, &vy, &wx, &wy); ox = (vx - w->vx) - (wx - w->wx); oy = (vy - w->vy) - (wy - w->wy);
    for (i = 0; i < 4; i++) { double x = i == 1 || i == 2 ? rc->right : rc->left, y = i >= 2 ? rc->bottom : rc->top; p[i].x = wx_round(x * w->m[0] + y * w->m[2] + w->m[4]) + ox; p[i].y = wx_round(x * w->m[1] + y * w->m[3] + w->m[5]) + oy; }
    if (opt & ETO_OPAQUE) {
        ((int (WINAPI *)(HDC))sv)(dc); sm(dc, MM_TEXT); F(T_OR, "SetViewportOrgEx")(dc, 0, 0, NULL); F(T_OR, "SetWindowOrgEx")(dc, 0, 0, NULL);
        b = F(T_SB, "CreateSolidBrush")(F(T_BC, "GetBkColor")(dc)); ob = so(dc, b); op = so(dc, F(T_ST, "GetStockObject")(NULL_PEN));
        F(T_PO, "Polygon")(dc, p, 4); so(dc, op); so(dc, ob); dl(b); F(T_RD, "RestoreDC")(dc, -1);
    }
    if ((opt & ETO_CLIPPED) && (g = F(T_PR, "CreatePolygonRgn")(p, 4, ALTERNATE)) != NULL) { F(T_EX, "ExtSelectClipRgn")(dc, g, RGN_AND); dl(g); }
#undef F
}
/* the metafile has a world transform (Excel 2010 draws a chart's labels so): it reaches the text through wx_text, which comes back to em_text.
 * What wx_text leaves to Windows - a turned box, text at the current position without widths, a box without text - would lose the
 * transform in a metafile, so it is made into something wx_text can draw. */
static DWORD em_out(const DWORD *a)
{
    typedef UINT (WINAPI *T_TA)(HDC); typedef int (WINAPI *T_SD)(HDC); typedef BOOL (WINAPI *T_RD)(HDC, int); typedef BOOL (WINAPI *T_CP)(HDC, POINT *); typedef BOOL (WINAPI *T_MV)(HDC, int, int, POINT *); static T_TA ta; static T_SD sd; static T_RD rd; static T_CP cp; static T_MV mv;
    WXREC *w = wx_find(a[0]), rec; DWORD r = 0, b[8], le; int n = (int)a[6], saved = 0, done; HDC dc = (HDC)(ULONG_PTR)a[0]; INT *dx = NULL; WORD *g = NULL; const RECT *rc = (const RECT *)(ULONG_PTR)a[4]; POINT p;
    if (!w) return em_text(a);
    rec = *w; memcpy(b, a, sizeof b);
    if (!mv) { ta = (T_TA)(void *)kex_sysproc("GDI32.DLL", "GetTextAlign"); sd = (T_SD)(void *)kex_sysproc("GDI32.DLL", "SaveDC"); rd = (T_RD)(void *)kex_sysproc("GDI32.DLL", "RestoreDC"); cp = (T_CP)(void *)kex_sysproc("GDI32.DLL", "GetCurrentPositionEx"); mv = (T_MV)(void *)kex_sysproc("GDI32.DLL", "MoveToEx"); }
    if ((a[3] & (ETO_OPAQUE | ETO_CLIPPED)) && rc && !IsBadReadPtr(rc, sizeof *rc) && (n <= 0 || rec.m[1] > 1e-4f || rec.m[1] < -1e-4f || rec.m[2] > 1e-4f || rec.m[2] < -1e-4f)) {
        if (n > 0 && (a[3] & ETO_CLIPPED)) saved = sd(dc);
        em_box(dc, &rec, rc, n > 0 ? a[3] : a[3] & ~ETO_CLIPPED);
        if (n <= 0) return TRUE;
        b[3] &= ~(DWORD)(ETO_OPAQUE | ETO_CLIPPED); b[4] = 0;
    }
    if (n > 0 && n <= 4096 && !a[7] && (ta(dc) & TA_UPDATECP) && !IsBadReadPtr((const void *)(ULONG_PTR)a[5], n * sizeof(WCHAR)) &&
        (dx = (INT *)HeapAlloc(GetProcessHeap(), 0, n * (sizeof(INT) + sizeof(WORD)))) != NULL) {
        g = (WORD *)(dx + n); done = a[3] & ETO_GLYPH_INDEX;
        if (em_glyphs(dc, done ? NULL : (const WCHAR *)(ULONG_PTR)a[5], n, done ? (WORD *)(ULONG_PTR)a[5] : g, dx)) { b[7] = (DWORD)(ULONG_PTR)dx; b[3] &= ~0x2000UL; }
    }
    if (!wx_text(&rec, b, &r)) r = em_text(b);
    le = GetLastError(); if (dx) HeapFree(GetProcessHeap(), 0, dx);
    if (saved) { done = cp(dc, &p); rd(dc, saved); if (done) mv(dc, p.x, p.y, NULL); }
    SetLastError(le);
    return r;
}
static int is_printer(DWORD dc) { typedef int (WINAPI *T)(HDC, int); static T f; if (!f) f = (T)(void *)kex_sysproc("GDI32.DLL", "GetDeviceCaps"); return f && f((HDC)(ULONG_PTR)dc, TECHNOLOGY) != DT_RASDISPLAY; }
/* memory DCs made for a printer, with that printer's DC (it may be gone or another one by now) */
static struct { DWORD mem, prn; } g_md[8]; static volatile LONG g_md_next;
static DWORD md_printer(DWORD mem)
{
    typedef DWORD (WINAPI *T_OT)(HGDIOBJ); typedef int (WINAPI *T_GC)(HDC, int); static T_OT ot; static T_GC gc; int i; static const int caps[] = { LOGPIXELSX, LOGPIXELSY, HORZRES, VERTRES }; HDC p;
    if (!gc) { ot = (T_OT)(void *)kex_sysproc("GDI32.DLL", "GetObjectType"); gc = (T_GC)(void *)kex_sysproc("GDI32.DLL", "GetDeviceCaps"); }
    for (i = 0; i < 8; i++) if (g_md[i].mem == mem) break;
    if (i == 8 || !is_printer(mem)) return 0;
    p = (HDC)(ULONG_PTR)g_md[i].prn; if (ot(p) != OBJ_DC || !is_printer(g_md[i].prn)) return 0;
    for (i = 0; i < 4; i++) if (gc(p, caps[i]) != gc((HDC)(ULONG_PTR)mem, caps[i])) return 0;
    return (DWORD)(ULONG_PTR)p;
}
static void md_note(DWORD mem, DWORD prn)
{
    int i; for (i = 0; i < 8; i++) if (g_md[i].mem == mem) { g_md[i].mem = 0; break; }
    if (!is_printer(prn)) return;
    if (i == 8) i = (int)(InterlockedIncrement(&g_md_next) & 7);
    g_md[i].mem = 0; g_md[i].prn = prn; g_md[i].mem = mem;
}
/* build 217: comments of more than 64 KB in an enhanced metafile. Windows 98 keeps only the size modulo 65536 of them and answers TRUE
 * (probes/gdicmt.c). Office 2010 hands every picture of a page to its PDF writer as one such comment: photographs were missing in the PDF, without
 * a message, while small ones were there. The formats of the metafile have no such limit, and Windows 98 reads and plays large records
 * well. So a mark is written in the comment's place, and CloseEnhMetaFile puts the data there. */
#define CM_MAX 65000
typedef struct CMT { struct CMT *next; DWORD dc, n, id; char *file; BYTE data[4]; } CMT;       /* file: not a comment, the full name of the metafile */
static CMT *g_cm; static volatile LONG g_cm_lock, g_cm_id, g_cm_tmp;
static const DWORD g_cm_mark[4] = { 0x474E584B, 0x9C5A31E7, 0x40D2B86F, 0x7E15A3C4 };   /* "KXNG" ... */
static void cm_lock(void) { kex_spin_acquire(&g_cm_lock); }
static CMT *cm_take(DWORD dc)                                       /* everything of a DC, the last one first */
{
    CMT **p, *c, *l = NULL, **e = &l; cm_lock();
    for (p = &g_cm; (c = *p) != NULL; ) if (c->dc == dc) { *p = c->next; c->next = NULL; *e = c; e = &c->next; } else p = &c->next;
    InterlockedExchange(&g_cm_lock, 0); return l;
}
static void cm_drop(CMT *c) { while (c) { CMT *n = c->next; HeapFree(GetProcessHeap(), 0, c); c = n; } }
static CMT *cm_add(DWORD dc, DWORD n, const void *data)
{
    CMT *c = (CMT *)HeapAlloc(GetProcessHeap(), 0, sizeof(CMT) + n + 4); if (!c) return NULL;
    c->dc = dc; c->n = n; c->id = (DWORD)InterlockedIncrement(&g_cm_id); c->file = NULL; *(DWORD *)(c->data + (n & ~3u)) = 0; memcpy(c->data, data, n);
    cm_lock(); c->next = g_cm; g_cm = c; InterlockedExchange(&g_cm_lock, 0); return c;
}
static int cm_comment(const DWORD *args, DWORD *ret)               /* GdiComment(dc, n, data) */
{
    typedef BOOL (WINAPI *T_GC)(HDC, UINT, const BYTE *); static T_GC gc; DWORD m[5]; CMT *c;
    if (args[1] <= CM_MAX || args[1] > 0x40000000 || !kex_any_emf((HDC)(ULONG_PTR)args[0]) || IsBadReadPtr((const void *)(ULONG_PTR)args[2], args[1])) return 0;
    if (!gc) gc = (T_GC)(void *)kex_sysproc("GDI32.DLL", "GdiComment");
    if (!gc || !(c = cm_add(args[0], args[1], (const void *)(ULONG_PTR)args[2]))) { kex_crashnote("metafile: no memory for a large comment, it is lost (bytes)", args[1], 0, 0, 0); return 0; }
    memcpy(m, g_cm_mark, 16); m[4] = c->id;
    *ret = gc((HDC)(ULONG_PTR)args[0], sizeof m, (const BYTE *)m); return 1;
}
static void cm_file(DWORD dc, const void *name, int wide)          /* the metafile goes into a file: its full name for later */
{
    char a[MAX_PATH], f[MAX_PATH], *x; CMT *c; DWORD n;
    if (wide) { if (!WideCharToMultiByte(CP_ACP, 0, (const WCHAR *)name, -1, a, sizeof a, NULL, NULL)) return; } else lstrcpynA(a, (const char *)name, sizeof a);
    n = GetFullPathNameA(a, sizeof f, f, &x); if (!n || n >= sizeof f || !(c = cm_add(dc, n + 1, f))) return;
    c->file = (char *)c->data;
}
/* A metafile of 16 MB and more cannot be made in memory (SetEnhMetaFileBits: ERROR_INVALID_PARAMETER), but opened from a file: a temporary
 * one, deleted with the metafile. Those of a program that ended without that are deleted when the next one is made. */
static HENHMETAFILE cm_open(const char *file, const BYTE *q, DWORD n)
{
    typedef HENHMETAFILE (WINAPI *T_GE)(LPCSTR); T_GE ge = (T_GE)(void *)kex_sysproc("GDI32.DLL", "GetEnhMetaFileA"); char dir[MAX_PATH], t[MAX_PATH + 16]; HANDLE h; DWORD w = 0; HENHMETAFILE e = NULL; CMT *c; BOOL ok;
    if (!ge) return NULL;
    if (!file) {
        WIN32_FIND_DATAA fd; w = GetTempPathA(sizeof dir - 16, dir); if (!w || w >= sizeof dir - 16) return NULL;
        lstrcpyA(t, dir); lstrcatA(t, "KXE*.TMP"); h = FindFirstFileA(t, &fd);
        if (h != INVALID_HANDLE_VALUE) { do { lstrcpyA(t, dir); lstrcatA(t, fd.cFileName); DeleteFileA(t); } while (FindNextFileA(h, &fd)); FindClose(h); }   /* one in use stays: it is open */
        if (!GetTempFileNameA(dir, "KXE", 0, t)) return NULL;
    }
    h = CreateFileA(file ? file : t, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL); if (h == INVALID_HANDLE_VALUE) return NULL;
    ok = WriteFile(h, q, n, &w, NULL) && w == n; CloseHandle(h);
    if (ok) e = ge(file ? file : t);
    if (!file) { if (e && (c = cm_add((DWORD)(ULONG_PTR)e, lstrlenA(t) + 1, t)) != NULL) { c->file = (char *)c->data; g_cm_tmp = 1; } else if (!e) DeleteFileA(t); }
    return e;
}
static DWORD cm_delete(int idx, const DWORD *args)                 /* DeleteEnhMetaFile */
{
    DWORD r = guarded_in(kexg_dlls[kexg_dll[idx]], kexg_names[idx], &kexg_cache[idx], kexg_nargs[idx], args), le; CMT *l;
    if (r && (l = cm_take(args[0])) != NULL) { le = GetLastError(); if (l->file) DeleteFileA(l->file); cm_drop(l); SetLastError(le); }
    return r;
}
static DWORD cm_close(DWORD emf, CMT *l)                            /* the finished metafile: marks -> comments */
{
    typedef UINT (WINAPI *T_GB)(HENHMETAFILE, UINT, BYTE *); typedef HENHMETAFILE (WINAPI *T_SB)(UINT, const BYTE *); typedef BOOL (WINAPI *T_DE)(HENHMETAFILE);
    T_GB gb = (T_GB)(void *)kex_sysproc("GDI32.DLL", "GetEnhMetaFileBits"); T_SB sb = (T_SB)(void *)kex_sysproc("GDI32.DLL", "SetEnhMetaFileBits"); T_DE de = (T_DE)(void *)kex_sysproc("GDI32.DLL", "DeleteEnhMetaFile");
    HANDLE hp = GetProcessHeap(); ULONGLONG total; DWORD n, k, sz, o = 0, le = GetLastError(); BYTE *b = NULL, *q = NULL; CMT *c, *file = NULL; HENHMETAFILE r = NULL; int any = 0; n = 0; total = 0;
    for (c = l; c; c = c->next) if (c->file) file = c; else any = 1;
    if (!any || !gb || !sb || !de || !(n = gb((HENHMETAFILE)(ULONG_PTR)emf, 0, NULL))) goto out;
    for (total = n, c = l; c; c = c->next) total += (ULONGLONG)c->n + 16;
    if (total > 0x7FFFFFFF || !(b = (BYTE *)HeapAlloc(hp, 0, n)) || gb((HENHMETAFILE)(ULONG_PTR)emf, n, b) != n || !(q = (BYTE *)HeapAlloc(hp, 0, (SIZE_T)total))) goto out;
    for (k = 0; k + 8 <= n; k += sz) {
        const DWORD *e = (const DWORD *)(b + k); sz = e[1]; if (sz < 8 || (sz & 3) || sz > n - k) goto out;
        c = NULL; if (e[0] == EMR_GDICOMMENT && sz >= 32 && e[2] == 20 && !memcmp(e + 3, g_cm_mark, 16)) for (c = l; c && (c->file || c->id != e[7]); c = c->next) ;
        if (c) { DWORD *d = (DWORD *)(q + o), pad = (c->n + 3) & ~3u; d[0] = EMR_GDICOMMENT; d[1] = 12 + pad; d[2] = c->n; memcpy(d + 3, c->data, pad); o += 12 + pad; }
        else { memcpy(q + o, b + k, sz); o += sz; }
    }
    if (k != n || o < sizeof(ENHMETAHEADER) - 24) goto out;
    ((ENHMETAHEADER *)q)->nBytes = o;                              /* as many records as before */
    if (file) { de((HENHMETAFILE)(ULONG_PTR)emf); emf = 0; r = cm_open(file->file, q, o); }     /* it has the file open */
    else if (!(r = sb(o, q))) r = cm_open(NULL, q, o);
    if (!r) goto out;
    if (emf) de((HENHMETAFILE)(ULONG_PTR)emf);
    emf = (DWORD)(ULONG_PTR)r; any = 0;
out:
    if (any) kex_crashnote("metafile: large comments could not be put back, they are lost (bytes of the metafile, of the whole, error)", n, (DWORD)total, GetLastError(), 0);
    if (b) HeapFree(hp, 0, b);
    if (q) HeapFree(hp, 0, q);
    SetLastError(le); return emf;
}
static DWORD em_call(int idx, const char *n, const DWORD *args)
{
    DWORD r, le, b[8]; int i, prn;
    if (idx == g_ix_em[3]) return em_out(args);
    memset(b, 0, sizeof b); b[0] = args[0];
    if (idx == g_ix_em[4]) { b[1] = args[1]; b[2] = args[2]; b[5] = args[3]; b[6] = args[4]; return em_out(b); }
    if (idx == g_ix_em[5]) {
        const POLYTEXTW *p = (const POLYTEXTW *)(ULONG_PTR)args[1];
        for (i = 0, r = 1; r && i < (int)args[2]; i++, p++) { b[1] = (DWORD)p->x; b[2] = (DWORD)p->y; b[3] = p->uiFlags; b[4] = (DWORD)(ULONG_PTR)&p->rcl; b[5] = (DWORD)(ULONG_PTR)p->lpstr; b[6] = p->n; b[7] = (DWORD)(ULONG_PTR)p->pdx; r = em_out(b); }
        return r;
    }
    if (idx == g_ix_em[2]) { i = em_find(args[0]); if (i >= 0) g_em_dc[i] = 0; }
    memcpy(b, args, kexg_nargs[idx] * sizeof(DWORD));
    prn = 0;
    if (idx != g_ix_em[2] && args[0]) {                            /* a memory DC as reference: there every text call faults. The printer it was made for, else the screen */
        typedef DWORD (WINAPI *T_OT)(HGDIOBJ); static T_OT ot; if (!ot) ot = (T_OT)(void *)kex_sysproc("GDI32.DLL", "GetObjectType");
        if (ot && ot((HGDIOBJ)(ULONG_PTR)args[0]) == OBJ_MEMDC) b[0] = md_printer(args[0]);
        prn = b[0] && is_printer(b[0]);
    }
    r = guarded_in(kexg_dlls[kexg_dll[idx]], n, &kexg_cache[idx], kexg_nargs[idx], b);
    if (idx == g_ix_em[2] && g_cm) { CMT *l = cm_take(args[0]); if (l && r) r = cm_close(r, l); cm_drop(l); }
    if (r && idx != g_ix_em[2]) {
        le = GetLastError(); if (g_cm) cm_drop(cm_take(r));          /* one of that number never closed */
        if (args[1]) cm_file(r, (const void *)(ULONG_PTR)args[1], idx == g_ix_em[1]);
        for (i = 0; i < 16; i++) if (!InterlockedCompareExchange((LONG *)&g_em_dc[i], (LONG)r, 0)) break;
        if (i == 16) g_em_dc[i = InterlockedIncrement(&g_em_next) & 15] = r;
        g_em_prn[i] = (char)prn; g_em_any = 1; SetLastError(le);
    }
    return r;
}
/* build 217: EnumEnhMetaFile. Two things a callback sees on Windows NT and not on Windows 98 (probes/emfenum.c, emfmap.c):
 * - from the first record on LPtoDP answers with the scale from the metafile's frame to the rectangle; Windows 98 puts it into the DC only
 *   when a DRAWING record is played. Office 2010's PDF writer plays the mapping records, writes the text itself and asks LPtoDP: Word's
 *   text came out at a fifth of its size. The pen position, played as a record before the program's callback after each change of the
 *   mapping, makes Windows 98 apply it and changes nothing else.
 * - a rectangle beyond 16 bits: Windows 98 answers ERROR_INVALID_DATA without one callback (a Letter page of that writer is
 *   25495 x 32995). It gets the rectangle divided by k, and the DC's viewport k times as large while the call runs: that gives the same
 *   picture (probes/emfwide.c). LPtoDP stops at 32767 there, so it is computed (map_call). PlayEnhMetaFile keeps its error. */
static volatile DWORD g_en[8]; static volatile LONG g_en_any;
typedef struct { int (CALLBACK *cb)(HDC, HANDLETABLE *, const ENHMETARECORD *, int, LPARAM); LPARAM lp; int dirty; } ENCTX;
static int en_wide(DWORD dc) { int i; if (g_en_any) for (i = 0; i < 8; i++) if (g_en[i] == dc) return 1; return 0; }
static int CALLBACK en_cb(HDC dc, HANDLETABLE *t, const ENHMETARECORD *r, int n, LPARAM l)
{
    typedef BOOL (WINAPI *T_PR)(HDC, HANDLETABLE *, const ENHMETARECORD *, UINT); typedef BOOL (WINAPI *T_GP)(HDC, POINT *); static T_PR pr; static T_GP gp; ENCTX *c = (ENCTX *)l; EMRMOVETOEX m; POINT p; DWORD ty = r->iType;
    if (c->dirty) {
        if (!pr) { gp = (T_GP)(void *)kex_sysproc("GDI32.DLL", "GetCurrentPositionEx"); pr = (T_PR)(void *)kex_sysproc("GDI32.DLL", "PlayEnhMetaFileRecord"); }
        if (pr && gp && gp(dc, &p)) { m.emr.iType = EMR_MOVETOEX; m.emr.nSize = sizeof m; m.ptl.x = p.x; m.ptl.y = p.y; pr(dc, t, (const ENHMETARECORD *)&m, (UINT)n); }
    }
    c->dirty = (ty >= EMR_SETWINDOWEXTEX && ty <= EMR_SETVIEWPORTORGEX) || ty == EMR_SETMAPMODE || ty == EMR_SCALEVIEWPORTEXTEX || ty == EMR_SCALEWINDOWEXTEX || ty == EMR_RESTOREDC;
    return c->cb(dc, t, r, n, c->lp);
}
static DWORD emenum_call(int idx, const char *n, const DWORD *args)
{
    typedef BOOL (WINAPI *T_GX)(HDC, LPSIZE); typedef BOOL (WINAPI *T_SX)(HDC, int, int, LPSIZE); typedef int (WINAPI *T_GM)(HDC); typedef int (WINAPI *T_SM)(HDC, int); T_GX gx, gv; T_SX sx = NULL, sv = NULL; T_GM gm; T_SM sm = NULL; SIZE we, ve, w2, v2; int mode = 0; typedef BOOL (WINAPI *T_GO)(HDC, POINT *); typedef BOOL (WINAPI *T_SO)(HDC, int, int, POINT *); typedef BOOL (WINAPI *T_LP)(HDC, POINT *, int); T_SO swo = NULL, svo = NULL; T_GO gwo; T_LP lp; POINT wo = { 0, 0 }, vo = { 0, 0 }, z = { 0, 0 }; BOOL org = FALSE; HDC dc = (HDC)(ULONG_PTR)args[0];
    RECT q = *(const RECT *)(ULONG_PTR)args[4]; DWORD b[5], r, le; ENCTX c; int k = 1, i = 8;
    while (r16_out(q.left / k) || r16_out(q.top / k) || r16_out(q.right / k) || r16_out(q.bottom / k)) k *= 2;
    q.left /= k; q.top /= k; q.right /= k; q.bottom /= k;
    c.cb = (int (CALLBACK *)(HDC, HANDLETABLE *, const ENHMETARECORD *, int, LPARAM))(ULONG_PTR)args[2]; c.lp = (LPARAM)args[3]; c.dirty = 1;
    if (k > 1) {
        gx = (T_GX)(void *)kex_sysproc("GDI32.DLL", "GetWindowExtEx"); gv = (T_GX)(void *)kex_sysproc("GDI32.DLL", "GetViewportExtEx"); sx = (T_SX)(void *)kex_sysproc("GDI32.DLL", "SetWindowExtEx");
        sv = (T_SX)(void *)kex_sysproc("GDI32.DLL", "SetViewportExtEx"); gm = (T_GM)(void *)kex_sysproc("GDI32.DLL", "GetMapMode"); sm = (T_SM)(void *)kex_sysproc("GDI32.DLL", "SetMapMode");
        if (!gx || !gv || !sx || !sv || !gm || !sm || !(mode = gm(dc)) || !gx(dc, &we) || !gv(dc, &ve)) { SetLastError(ERROR_INVALID_DATA); return 0; }
        w2 = we; v2.cx = ve.cx * k; v2.cy = ve.cy * k;
        while (r16_out(v2.cx) && w2.cx / 2) { v2.cx /= 2; w2.cx /= 2; }
        while (r16_out(v2.cy) && w2.cy / 2) { v2.cy /= 2; w2.cy /= 2; }
        gwo = (T_GO)(void *)kex_sysproc("GDI32.DLL", "GetWindowOrgEx"); lp = (T_LP)(void *)kex_sysproc("GDI32.DLL", "LPtoDP"); swo = (T_SO)(void *)kex_sysproc("GDI32.DLL", "SetWindowOrgEx"); svo = (T_SO)(void *)kex_sysproc("GDI32.DLL", "SetViewportOrgEx");
        if (gwo && lp && swo && svo && gwo(dc, &wo) && (wo.x || wo.y) && lp(dc, &z, 1)) { org = TRUE; swo(dc, 0, 0, NULL); svo(dc, z.x, z.y, &vo); }   /* a window origin is in units k times as large: as a viewport origin instead */
        sm(dc, MM_ANISOTROPIC); sx(dc, w2.cx, w2.cy, NULL); sv(dc, v2.cx, v2.cy, NULL);
        for (i = 0; i < 8; i++) if (!InterlockedCompareExchange((LONG *)&g_en[i], (LONG)args[0], 0)) { InterlockedIncrement(&g_en_any); break; }
    }
    memcpy(b, args, sizeof b); b[2] = (DWORD)(ULONG_PTR)en_cb; b[3] = (DWORD)(ULONG_PTR)&c; b[4] = (DWORD)(ULONG_PTR)&q;
    r = guarded_in(kexg_dlls[kexg_dll[idx]], n, &kexg_cache[idx], kexg_nargs[idx], b);
    if (k > 1) {
        le = GetLastError(); if (i < 8) { g_en[i] = 0; InterlockedDecrement(&g_en_any); }
        sm(dc, mode); if (mode == MM_ANISOTROPIC || mode == MM_ISOTROPIC) { sx(dc, we.cx, we.cy, NULL); sv(dc, ve.cx, ve.cy, NULL); }
        if (org) { swo(dc, wo.x, wo.y, NULL); svo(dc, vo.x, vo.y, NULL); }
        SetLastError(le);
    }
    return r;
}
/* build 219: metafile records of shapes with 32-bit points. Windows 98 refuses them (EMR_POLYGON: PlayEnhMetaFileRecord and PlayEnhMetaFile
 * answer 0, error 87, the shape is missing), but draws the same points with the same DC when asked directly (probes/emfpic.c: dot for dot
 * the same count as Wine). Edge Update's window is such a picture. A refused record is drawn directly; a whole metafile that failed this
 * way is played again record by record, in its order. */
static BOOL shape_direct(HDC dc, const ENHMETARECORD *r)
{
    typedef BOOL (WINAPI *T_PL)(HDC, const POINT *, int); static T_PL f[7]; static const char *const nm[7] = { NULL, NULL, "PolyBezier", "Polygon", "Polyline", "PolyBezierTo", "PolylineTo" };
    const EMRPOLYGON *q = (const EMRPOLYGON *)r; DWORD t = r->iType;
    if (t < EMR_POLYBEZIER || t > EMR_POLYLINETO || r->nSize < 28 || q->cptl > (r->nSize - 28) / sizeof(POINTL) || !q->cptl) return FALSE;
    if (!f[t]) f[t] = (T_PL)(void *)kex_sysproc("GDI32.DLL", nm[t]);
    return f[t] && f[t](dc, (const POINT *)q->aptl, (int)q->cptl);
}
static int CALLBACK play_cb(HDC dc, HANDLETABLE *t, const ENHMETARECORD *r, int n, LPARAM l)
{
    typedef BOOL (WINAPI *T_PR)(HDC, HANDLETABLE *, const ENHMETARECORD *, UINT); static T_PR pr;
    if (!pr) pr = (T_PR)(void *)kex_sysproc("GDI32.DLL", "PlayEnhMetaFileRecord");
    if (!pr || (!pr(dc, t, r, (UINT)n) && !shape_direct(dc, r))) *(BOOL *)l = FALSE;
    return 1;
}
static DWORD emplay_again(const DWORD *args)
{
    typedef BOOL (WINAPI *T_EN)(HDC, HENHMETAFILE, ENHMFENUMPROC, LPVOID, const RECT *); static T_EN en; BOOL all = TRUE;
    if (!en) en = (T_EN)(void *)kex_sysproc("GDI32.DLL", "EnumEnhMetaFile");
    if (!en || !en((HDC)(ULONG_PTR)args[0], (HENHMETAFILE)(ULONG_PTR)args[1], (ENHMFENUMPROC)play_cb, &all, (const RECT *)(ULONG_PTR)args[2])) return FALSE;
    return all;
}
/* build 217: LPtoDP and DPtoLP beyond 16 bits. Windows 98 uses the low 16 bits of each coordinate; Word 2010 opens the clip region of a
 * PDF page with LPtoDP(+-4194304), got 0, 0, 0, 0 and the page showed nothing. Computed here from the DC's extents. */
static int map1(int v, int from, int num, int den, int to) { __int64 x; if (!den) return v; x = ((__int64)v - from) * num; x = x < 0 ? (x * 2 - (den < 0 ? -den : den)) / (2 * (__int64)den) : (x * 2 + (den < 0 ? -den : den)) / (2 * (__int64)den); x += to; return x > 0x7FFFFFFF ? 0x7FFFFFFF : x < -0x7FFFFFFF ? -0x7FFFFFFF : (int)x; }
static int map_wide(const DWORD *a)
{
    const POINT *p = (const POINT *)(ULONG_PTR)a[1]; int i, n = (int)a[2];
    if (!a[0] || !p || n <= 0 || n > 0x100000 || IsBadWritePtr((void *)p, (UINT)n * sizeof(POINT))) return 0;
    if (en_wide(a[0])) return 1;
    for (i = 0; i < n; i++) if (p[i].x != (short)p[i].x || p[i].y != (short)p[i].y) return 1;
    return 0;
}
static DWORD map_call(int idx, const char *n, const DWORD *args)
{
    typedef BOOL (WINAPI *T_G)(HDC, void *); static T_G wo, we, vo, ve; HDC dc = (HDC)(ULONG_PTR)args[0]; POINT *p = (POINT *)(ULONG_PTR)args[1], w, v, o, hi = { 0, 0 }; SIZE x, y; int i;
    if (!wo) { ve = (T_G)(void *)kex_sysproc("GDI32.DLL", "GetViewportExtEx"); vo = (T_G)(void *)kex_sysproc("GDI32.DLL", "GetViewportOrgEx"); we = (T_G)(void *)kex_sysproc("GDI32.DLL", "GetWindowExtEx"); wo = (T_G)(void *)kex_sysproc("GDI32.DLL", "GetWindowOrgEx"); }
    if (!wo || !we || !vo || !ve || !we(dc, &x) || !ve(dc, &y) || !vo(dc, &v) || !wo(dc, &w)) return guarded_in(kexg_dlls[kexg_dll[idx]], n, &kexg_cache[idx], kexg_nargs[idx], args);
    if (g_bo_any && bo_high(args[0], &o, &hi)) { w.x += hi.x; w.y += hi.y; }
    for (i = 0; i < (int)args[2]; i++) {
        if (idx == g_ix_l2d) { p[i].x = map1(p[i].x, w.x, y.cx, x.cx, v.x); p[i].y = map1(p[i].y, w.y, y.cy, x.cy, v.y); }
        else { p[i].x = map1(p[i].x, v.x, x.cx, y.cx, w.x); p[i].y = map1(p[i].y, v.y, x.cy, y.cy, w.y); }
    }
    return TRUE;
}
/* build 217: GetOutlineTextMetrics into a buffer without room for the four names: Windows NT answers NULL for a name that does not
 * fit, Windows 98 the offset past the buffer's end where it would stand. Office 2010's PDF writer (EXP_PDF.DLL) passes the bare
 * structure and uses every name that is not NULL: each PDF export with a TrueType font crashed or failed. */
static DWORD otm_call(int idx, const char *n, const DWORD *args)
{
    DWORD r = guarded_in(kexg_dlls[kexg_dll[idx]], n, &kexg_cache[idx], kexg_nargs[idx], args), at = idx == g_ix_otm[1] ? sizeof(OUTLINETEXTMETRICW) - 16 : sizeof(OUTLINETEXTMETRICA) - 16, i;
    if (r && args[1] >= at + 16) for (i = 0; i < 4; i++) { DWORD *q = (DWORD *)(ULONG_PTR)(args[2] + at + 4 * i); if (*q >= args[1]) *q = 0; }
    return r;
}
/* the calls that set or answer logical coordinates, for a DC with a big window origin (see bo_high) */
static DWORD bigorg_call(int idx, const char *n, const DWORD *args)
{
    POINT o = { 0, 0 }, hi = { 0, 0 }, set; DWORD a2[4], r, le; int i, have = g_bo_any && bo_high(args[0], &o, &hi);
    memcpy(a2, args, (kexg_nargs[idx] > 4 ? 4 : kexg_nargs[idx]) * sizeof(DWORD));
    if (idx == g_ix_bo[5]) { bo_gone(args[0]); have = 0; }
    if (idx == g_ix_bo[1] && have) {                                                                  /* OffsetWindowOrgEx */
        set.x = o.x + hi.x + (int)args[1]; set.y = o.y + hi.y + (int)args[2]; a2[1] = (DWORD)(int)(short)set.x - (DWORD)o.x; a2[2] = (DWORD)(int)(short)set.y - (DWORD)o.y;
    } else { set.x = (int)args[1]; set.y = (int)args[2]; }
    r = guarded_in(kexg_dlls[kexg_dll[idx]], n, &kexg_cache[idx], kexg_nargs[idx], a2);
    if (!r) return r;
    le = GetLastError();
    if (idx == g_ix_bo[0] || (idx == g_ix_bo[1] && have)) bo_set(args[0], set.x, set.y);
    if (have && (idx == g_ix_bo[0] || idx == g_ix_bo[1]) && args[3]) { POINT *p = (POINT *)(ULONG_PTR)args[3]; p->x = bo_near(p->x, o.x, hi.x); p->y = bo_near(p->y, o.y, hi.y); }
    if (have && idx == g_ix_bo[2]) { POINT *p = (POINT *)(ULONG_PTR)args[1]; p->x = bo_near(p->x, o.x, hi.x); p->y = bo_near(p->y, o.y, hi.y); }
    if (have && idx == g_ix_bo[3]) { RECT *c = (RECT *)(ULONG_PTR)args[1]; if (r != NULLREGION) {
        c->left = bo_near(c->left, o.x, hi.x); c->right = bo_near(c->right, o.x, hi.x); c->top = bo_near(c->top, o.y, hi.y); c->bottom = bo_near(c->bottom, o.y, hi.y); } }
    if (have && idx == g_ix_bo[4]) { POINT *p = (POINT *)(ULONG_PTR)args[1]; for (i = 0; i < (int)args[2]; i++) { p[i].x = bo_near(p[i].x, o.x, hi.x); p[i].y = bo_near(p[i].y, o.y, hi.y); } }
    SetLastError(le);
    return r;
}
static DWORD scroll_ctl(int idx, const DWORD *a)
{
    typedef LRESULT (WINAPI *T_SM)(HWND, UINT, WPARAM, LPARAM); static T_SM sm; HWND h = (HWND)(ULONG_PTR)a[0]; SCROLLINFO s;
    if (!sm && !(sm = (T_SM)(void *)kex_sysproc("USER32.DLL", "SendMessageA"))) return 0;
    if (idx == g_ix_sb[0]) return (DWORD)sm(h, SBM_SETSCROLLINFO, a[3], (LPARAM)a[2]);
    if (idx == g_ix_sb[1]) return (DWORD)sm(h, SBM_GETSCROLLINFO, 0, (LPARAM)a[2]);
    if (idx == g_ix_sb[3]) return (DWORD)sm(h, SBM_GETPOS, 0, 0);
    if (idx == g_ix_sb[5]) { sm(h, SBM_GETRANGE, (WPARAM)a[2], (LPARAM)a[3]); return TRUE; }
    ZeroMemory(&s, sizeof s); s.cbSize = sizeof s;
    if (idx == g_ix_sb[2]) { s.fMask = SIF_POS | 0x1000; s.nPos = (int)a[2]; return (DWORD)sm(h, SBM_SETSCROLLINFO, a[3], (LPARAM)&s); }   /* 0x1000: answer the old position */
    s.fMask = SIF_RANGE; s.nMin = (int)a[2]; s.nMax = (int)a[3];
    sm(h, SBM_SETSCROLLINFO, a[4], (LPARAM)&s);
    return TRUE;
}
DWORD kexg_dispatch(int idx, const DWORD *args);
/* build 217: a large picture for a printer. Above about 15 MB in one StretchBlt or StretchDIBits (probes/prnblt.c) Windows 98's LaserJet
 * driver gives the page up (EndPage -1), and its PostScript driver answers success and writes the picture's frame without data - the printer
 * then takes the rest of the job for it. PowerPoint 2010 prints a notes page's slide so (3006 x 2256, 24 bits). NT has no such limit: given
 * in strips of about 2 MB, every second one first: the PostScript driver joins strips that touch and loses the earlier ones, and answers 0
 * for one strip although it prints it (probes/prnband.c), so only a picture of which nothing arrived is an error. The strips are placed in
 * device pixels: in coarse logical units their borders fell together. A bitmap keeps its depth (up to 8 bits), and a monochrome one takes
 * the printer DC's text and background colour, as StretchBlt does it. */
static int big_print(int idx, const DWORD *args, DWORD *ret)
{
    typedef int (WINAPI *T_GDC)(HDC, int); typedef HDC (WINAPI *T_CDC)(HDC); typedef HBITMAP (WINAPI *T_CDS)(HDC, const BITMAPINFO *, UINT, void **, HANDLE, DWORD);
    typedef HGDIOBJ (WINAPI *T_SO)(HDC, HGDIOBJ); typedef BOOL (WINAPI *T_DEL)(HANDLE); typedef DWORD (WINAPI *T_OT)(HGDIOBJ); typedef int (WINAPI *T_GO)(HGDIOBJ, int, LPVOID); typedef HGDIOBJ (WINAPI *T_CO)(HDC, UINT);
    typedef BOOL (WINAPI *T_BB)(HDC, int, int, int, int, HDC, int, int, DWORD); typedef BOOL (WINAPI *T_GF)(void); typedef BOOL (WINAPI *T_LP)(HDC, POINT *, int); typedef BOOL (WINAPI *T_RD)(HDC, int); typedef BOOL (WINAPI *T_OR)(HDC, int, int, POINT *);
    typedef UINT (WINAPI *T_CT)(HDC, UINT, UINT, RGBQUAD *); typedef COLORREF (WINAPI *T_CR)(HDC);
    static T_GDC gdc, sm; static T_CDC cdc; static T_CDS cds; static T_SO so; static T_DEL ddc, dob; static T_BB bb; static T_GF gf; static T_OT ot, sv; static T_GO go; static T_CO co; static T_LP lp; static T_RD rd; static T_OR vo, wo; static T_CT ct; static T_CR tc, bc;
    BOOL blt = idx == g_ix_sblt; int sw = (int)args[blt ? 8 : 7], sh = (int)args[blt ? 9 : 8], row, n, ok = 0, i, nb, bpp = 24, d0, s0 = 0, H, mono = 0; DWORD st, b[14]; HDC dc = (HDC)(ULONG_PTR)args[0], src = NULL;
    struct { BITMAPINFOHEADER h; RGBQUAD c[256]; } bi; HDC m = NULL; HBITMAP bm = NULL; HGDIOBJ old = NULL; BYTE *bits = NULL; const BITMAPINFOHEADER *ih = NULL; POINT q[2], z[2] = { { 0, 0 }, { 0, 0 } }; BITMAP bmp;
    if (sw <= 0 || sh <= 0 || sw > 32767 || sh > 32767 || (blt && args[10] != SRCCOPY)) return 0;
    if ((DWORD)sw * 4 * (DWORD)sh < 0x800000) return 0;             /* cheap: nearly every call ends here */
#define F(v, t, n) v = (t)(void *)kex_sysproc("GDI32.DLL", n)
    if (!bc) { F(gdc, T_GDC, "GetDeviceCaps"); F(sm, T_GDC, "SetMapMode"); F(cdc, T_CDC, "CreateCompatibleDC"); F(cds, T_CDS, "CreateDIBSection"); F(so, T_SO, "SelectObject"); F(ddc, T_DEL, "DeleteDC"); F(dob, T_DEL, "DeleteObject");
        F(bb, T_BB, "BitBlt"); F(gf, T_GF, "GdiFlush"); F(ot, T_OT, "GetObjectType"); F(sv, T_OT, "SaveDC"); F(go, T_GO, "GetObjectA"); F(co, T_CO, "GetCurrentObject"); F(lp, T_LP, "LPtoDP"); F(rd, T_RD, "RestoreDC");
        F(vo, T_OR, "SetViewportOrgEx"); F(wo, T_OR, "SetWindowOrgEx"); F(ct, T_CT, "GetDIBColorTable"); F(tc, T_CR, "GetTextColor"); F(bc, T_CR, "GetBkColor"); }
#undef F
    if (!bc || ((st = ot(dc)) != OBJ_DC && st != OBJ_ENHMETADC /* a page Windows 98 spools as EMF */) || gdc(dc, TECHNOLOGY) != DT_RASPRINTER) return 0;
    ZeroMemory(&bi, sizeof bi);
    if (blt) {                                                      /* any kind of bitmap: copied strip by strip */
        src = (HDC)(ULONG_PTR)args[5];
        if (!go(co(src, OBJ_BITMAP), sizeof bmp, &bmp)) return 0;
        i = bmp.bmPlanes * bmp.bmBitsPixel;
        if ((((DWORD)sw * i + 31) >> 5) * 4 * (DWORD)sh < 0x800000) return 0;
        if (i == 1 && !bmp.bmBits) { mono = 1; bpp = 1; bi.c[1].rgbRed = bi.c[1].rgbGreen = bi.c[1].rgbBlue = 255; }
        else if (i <= 8 && bmp.bmBits && ct(src, 0, 1U << i, bi.c)) bpp = i;
        z[0].x = (int)args[6]; z[0].y = (int)args[7]; z[1].x = z[0].x + sw; z[1].y = z[0].y + sh;
        if (!lp(src, z, 2) || z[1].x <= z[0].x || z[1].y <= z[0].y) return 0;
        sw = z[1].x - z[0].x; sh = z[1].y - z[0].y;                 /* the source in pixels, whatever its mapping */
        bi.h.biSize = sizeof bi.h; bi.h.biWidth = sw; bi.h.biPlanes = 1; bi.h.biBitCount = (WORD)bpp;
        st = (((DWORD)sw * bpp + 31) >> 5) * 4;
    } else {
        ih = (const BITMAPINFOHEADER *)(ULONG_PTR)args[10];
        if (IsBadReadPtr(ih, sizeof(*ih)) || ih->biSize < sizeof(*ih) || (ih->biBitCount != 24 && ih->biBitCount != 32) || ih->biCompression != BI_RGB || args[6] || !args[9]
            || (ih->biHeight != sh && ih->biHeight != -sh) || ih->biWidth <= 0 || ih->biWidth > 32767) return 0;
        st = (((DWORD)ih->biWidth * ih->biBitCount + 31) >> 5) * 4;
        if (st * (DWORD)sh < 0x800000) return 0;
        bi.h = *ih; bi.h.biSize = sizeof(*ih); bi.h.biSizeImage = 0;
    }
    q[0].x = (int)args[1]; q[0].y = (int)args[2]; q[1].x = q[0].x + (int)args[3]; q[1].y = q[0].y + (int)args[4];
    if (!lp(dc, q, 2) || !(H = q[1].y - q[0].y) || q[1].x == q[0].x) return 0;
    n = (int)(0x200000 / st); if (n < 1) n = 1;
    i = H < 0 ? -H : H; if ((sh + n - 1) / n > i) n = (sh + i - 1) / i;     /* a strip is at least a pixel high */
    if (blt) {
        bi.h.biHeight = n;
        if (!(m = cdc(NULL))) return 0;
        if (!(bm = cds(m, (BITMAPINFO *)&bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0)) || !(old = so(m, bm))) { if (bm) dob(bm); ddc(m); return 0; }
        if (mono) { COLORREF c = tc(dc); bi.c[0].rgbRed = GetRValue(c); bi.c[0].rgbGreen = GetGValue(c); bi.c[0].rgbBlue = GetBValue(c); c = bc(dc); bi.c[1].rgbRed = GetRValue(c); bi.c[1].rgbGreen = GetGValue(c); bi.c[1].rgbBlue = GetBValue(c); }
        s0 = (int)sv(src); sm(src, MM_TEXT); vo(src, 0, 0, NULL); wo(src, 0, 0, NULL);
    }
    d0 = (int)sv(dc); sm(dc, MM_TEXT); vo(dc, 0, 0, NULL); wo(dc, 0, 0, NULL);
    nb = (sh + n - 1) / n;
    for (i = 0; i < nb; i++) {
        int k, y0, y1; row = (i * 2 < nb ? i * 2 : (i - (nb + 1) / 2) * 2 + 1) * n; k = sh - row < n ? sh - row : n; y0 = q[0].y + MulDiv(H, row, sh); y1 = q[0].y + MulDiv(H, row + k, sh);
        if (y1 == y0) continue;
        b[0] = args[-1]; b[1] = args[0]; b[2] = (DWORD)q[0].x; b[3] = (DWORD)y0; b[4] = (DWORD)(q[1].x - q[0].x); b[5] = (DWORD)(y1 - y0); b[6] = blt ? 0 : args[5]; b[7] = 0; b[8] = (DWORD)sw; b[9] = (DWORD)k;
        if (blt) { if (!bb(m, 0, n - k, sw, k, src, z[0].x, z[0].y + row, SRCCOPY)) continue; gf(); b[10] = (DWORD)(ULONG_PTR)bits; bi.h.biHeight = k; }
        else { b[10] = args[9] + st * (DWORD)(ih->biHeight > 0 ? sh - row - k : row); bi.h.biHeight = ih->biHeight > 0 ? k : -k; }
        b[11] = (DWORD)(ULONG_PTR)&bi; b[12] = DIB_RGB_COLORS; b[13] = blt ? SRCCOPY : args[12];      /* also the second half of a masked picture: the strips do not overlap */
        if ((int)guarded_in("GDI32.DLL", "StretchDIBits", &kexg_cache[g_ix_sdib], 13, b + 1) > 0) ok++;
    }
    rd(dc, d0);
    if (m) { rd(src, s0); so(m, old); dob(bm); ddc(m); }
    *ret = ok ? (blt ? 1 : (DWORD)sh) : 0;
    return 1;
}
/* build 217: GetDIBits of a large DIB section (see BD_MIN). Windows 98 maps the whole bitmap once more for it, with a second row of
 * selectors, however few lines are wanted, and answers 0 where none is long enough any more: PowerPoint 2010 fetches every slide
 * so, and the pictures were missing on the page. In the format it is stored in the pixels are copied, without GDI. Of any other
 * bitmap 4 MB and more are fetched in strips of 1 MB, for the caller's buffer is mapped, too. Lines count from the bottom; into
 * a top-down buffer the strips go from its end (probes/gdib.c). */
static void bd_norm(DWORD m[3], DWORD bpp) { if (!m[0]) { m[0] = bpp == 16 ? 0x7C00 : 0xFF0000; m[1] = bpp == 16 ? 0x3E0 : 0xFF00; m[2] = bpp == 16 ? 0x1F : 0xFF; } }
static int bd_copy(HBITMAP b, DWORD start, DWORD n, BYTE *out, BITMAPINFOHEADER *h, DWORD st, int put)
{
    int i; DWORD m[3], q[3], k, H, src, bpp, bst, x; LONG sh; BYTE *bits;
    for (i = 0; i < 32 && g_bdl[i].b != b; i++) ;
    if (i == 32) return 0;
    { BDENT e = g_bdl[i]; if (e.b != b) return 0; if (!bd_same(&e)) { g_bdl[i].b = NULL; return 0; } }
    if (g_bdl[i].w != h->biWidth) return 0;
    if ((bpp = g_bdl[i].fmt) != h->biBitCount) {                   /* 24 and 32 bits: Office takes a photograph's 24-bit section as 32 */
        if (bpp + h->biBitCount != 56 || h->biCompression != BI_RGB || g_bdl[i].mask[0]) return 0;
        bst = (((DWORD)h->biWidth * bpp + 31) >> 5) * 4;
    } else bst = st;
    m[0] = 0; bd_norm(m, h->biBitCount); memcpy(q, g_bdl[i].mask, sizeof q); bd_norm(q, h->biBitCount);
    sh = g_bdl[i].h; bits = (BYTE *)g_bdl[i].bits; H = sh < 0 ? -sh : sh;
    if ((h->biCompression == BI_RGB && memcmp(m, q, sizeof m)) || g_bdl[i].b != b || start >= H || (h->biHeight != (LONG)H && h->biHeight != -(LONG)H)) return 0;
    if (n > H - start) n = H - start;
    if (put ? IsBadReadPtr(out, n * st) : IsBadWritePtr(out, n * st)) return 0;
    kex_GdiFlush();
    for (k = 0; k < n; k++) {
        src = sh < 0 ? H - 1 - (start + k) : start + k;
        {
            BYTE *a = bits + src * bst, *b2 = out + (h->biHeight < 0 ? n - 1 - k : k) * st, *to = put ? a : b2; const BYTE *fr = put ? b2 : a;
            if (bst == st && bpp == h->biBitCount) memcpy(to, fr, st);
            else if ((put ? bpp : h->biBitCount) == 32) for (x = h->biWidth; x; x--, to += 4, fr += 3) { to[0] = fr[0]; to[1] = fr[1]; to[2] = fr[2]; to[3] = 0; }
            else for (x = h->biWidth; x; x--, to += 3, fr += 4) { to[0] = fr[0]; to[1] = fr[1]; to[2] = fr[2]; }
        }
    }
    if (!put && h->biCompression == BI_BITFIELDS) memcpy(h + 1, q, sizeof q);   /* the bitmap's masks are an answer, not a wish */
    return (int)n;
}
static int big_getdib(int idx, const DWORD *args, DWORD *ret)
{
    BITMAPINFOHEADER *h = (BITMAPINFOHEADER *)(ULONG_PTR)args[5]; DWORD st, start = args[2], n = args[3], i, m, step, b[8]; ULONGLONG z;
    if (!args[4] || !n || n > 0x100000 || !h || IsBadReadPtr(h, sizeof *h) || h->biSize < sizeof *h || h->biWidth <= 0 || (h->biCompression != BI_RGB && h->biCompression != BI_BITFIELDS)) return 0;
    z = (((ULONGLONG)h->biWidth * h->biBitCount + 31) >> 5) * 4;
    if (g_bd_live && args[6] == DIB_RGB_COLORS && h->biBitCount >= 16 && (h->biCompression == BI_RGB || !IsBadWritePtr(h + 1, 12)) &&
        (i = bd_copy((HBITMAP)(ULONG_PTR)args[1], start, n, (BYTE *)(ULONG_PTR)args[4], h, (DWORD)z, 0)) != 0) { *ret = i; return 1; }
    if (z * n < 0x400000 || z * n > 0x7FFFFFFF) return 0;
    st = (DWORD)z; step = 0x100000 / st; if (!step) step = 1;
    b[0] = args[-1]; memcpy(b + 1, args, 7 * sizeof(DWORD)); *ret = 0;
    for (i = 0; i < n; i += m) {
        DWORD k; m = n - i < step ? n - i : step;
        b[3] = start + i; b[4] = m; b[5] = args[4] + (h->biHeight < 0 ? n - i - m : i) * st;
        k = guarded_in(kexg_dlls[kexg_dll[idx]], kexg_names[idx], &kexg_cache[idx], kexg_nargs[idx], b + 1);
        *ret += k; if (k != m) break;
    }
    return 1;
}
/* SetDIBits into a large DIB section, the same way: OLEAUT32's JPEG decoder writes a photograph row by row, and Windows 98 maps the whole bitmap for
 * each. The rows count as for GetDIBits, as long as the header has the height of the whole bitmap (probes/setdib.c). */
static int big_setdib(const DWORD *args, DWORD *ret)
{
    BITMAPINFOHEADER *h = (BITMAPINFOHEADER *)(ULONG_PTR)args[5]; ULONGLONG z; int i;
    if (!args[4] || !args[3] || args[6] != DIB_RGB_COLORS || !h || IsBadReadPtr(h, sizeof *h) || h->biSize < sizeof *h || h->biCompression != BI_RGB || h->biBitCount < 16 || h->biWidth <= 0) return 0;
    z = (((ULONGLONG)h->biWidth * h->biBitCount + 31) >> 5) * 4; if (z * args[3] > 0x7FFFFFFF) return 0;
    if (!(i = bd_copy((HBITMAP)(ULONG_PTR)args[1], args[2], args[3], (BYTE *)(ULONG_PTR)args[4], h, (DWORD)z, 1))) return 0;
    *ret = i; return 1;
}
/* GetDIBits asked for the colour masks only (no bits, no lines, header already filled with BI_BITFIELDS): the usual way to learn the screen's
 * format. NT gives the masks; Windows 98 fails (87) and leaves garbage in their place, and CreateDIBSection then refuses the header. SDL 3 makes
 * every window surface so (Steam's sign-in window could not be made again after its first time; probes/sdlfb.c). */
static int mask_getdib(const DWORD *args, DWORD *ret)
{
    BITMAPINFOHEADER *h = (BITMAPINFOHEADER *)(ULONG_PTR)args[5]; DWORD *m = (DWORD *)((BYTE *)h + 40);
    if (args[4] || args[3] || args[6] != DIB_RGB_COLORS || !h || IsBadWritePtr(h, 40 + 12) || h->biSize < 40 || h->biCompression != BI_BITFIELDS) return 0;
    if (h->biBitCount == 32) { m[0] = 0xFF0000; m[1] = 0xFF00; m[2] = 0xFF; }
    else if (h->biBitCount == 16) {                      /* 5-6-5 or 5-5-5: what white is on this device */
        typedef HDC (WINAPI *T_C)(HDC); typedef HBITMAP (WINAPI *T_B)(HDC, int, int); typedef HGDIOBJ (WINAPI *T_S)(HDC, HGDIOBJ); typedef COLORREF (WINAPI *T_P)(HDC, int, int, COLORREF);
        typedef LONG (WINAPI *T_G)(HBITMAP, LONG, LPVOID); typedef BOOL (WINAPI *T_D)(HGDIOBJ); typedef BOOL (WINAPI *T_X)(HDC);
        T_C cc = (T_C)(void *)kex_sysproc("GDI32.DLL", "CreateCompatibleDC"); T_B cb = (T_B)(void *)kex_sysproc("GDI32.DLL", "CreateCompatibleBitmap");
        T_S so = (T_S)(void *)kex_sysproc("GDI32.DLL", "SelectObject"); T_P sp = (T_P)(void *)kex_sysproc("GDI32.DLL", "SetPixel");
        T_G gb = (T_G)(void *)kex_sysproc("GDI32.DLL", "GetBitmapBits"); T_D del = (T_D)(void *)kex_sysproc("GDI32.DLL", "DeleteObject"); T_X dd = (T_X)(void *)kex_sysproc("GDI32.DLL", "DeleteDC");
        HDC mem; HBITMAP b; HGDIOBJ o; WORD px[2] = { 0, 0 };
        if (!cc || !cb || !so || !sp || !gb || !del || !dd || !(mem = cc((HDC)(ULONG_PTR)args[0]))) return 0;
        if ((b = cb((HDC)(ULONG_PTR)args[0], 1, 1)) != NULL) { o = so(mem, b); sp(mem, 0, 0, 0xFFFFFF); so(mem, o); gb(b, sizeof px, px); del(b); }
        dd(mem);
        if (px[0] == 0xFFFF) { m[0] = 0xF800; m[1] = 0x07E0; m[2] = 0x001F; } else if (px[0] == 0x7FFF) { m[0] = 0x7C00; m[1] = 0x03E0; m[2] = 0x001F; } else return 0;
    } else return 0;
    *ret = 1; return 1;
}
DWORD kexg_dispatch(int idx, const DWORD *args)
{
    const char *n = kexg_names[idx];
    DWORD fixed[12], r, caller = args ? args[-1] : 0;   /* kexg_common: the return address lies just below the arguments */
    DWORD wcfix[12];                                      /* build 158: a WNDCLASS(EX) copy (RegisterClass*, below) */
    EFCTX efc;                                            /* build 162: font enumeration filter (below) */
    if (idx < 1200) InterlockedIncrement(&g_st_cnt[idx]);
    {   /* M5 S5b: the job's UI restrictions (uilimit_ext.c) */
        int kex_ui_dispatch(int idx, DWORD *args, DWORD *ret, DWORD (*call)(int, const DWORD *)); DWORD ur;
        if (kex_job_ui() && kex_ui_dispatch(idx, (DWORD *)args, &ur, ui_call)) return ur;
    }
    if (g_ix_cwa == -2) ix_init();
    if (idx == g_ix_demf && args && g_cm_tmp) return cm_delete(idx, args);
    if (idx == g_ix_gcmt && args && g_em_any) { DWORD br; if (cm_comment(args, &br)) return br; }   /* build 217 */
    if (idx == g_ix_setdib && args && g_bd_live) { DWORD br; if (big_setdib(args, &br)) return br; }
    if (idx == g_ix_gdib && args) { DWORD br; if (mask_getdib(args, &br)) return br; }
    if (idx == g_ix_gdib && args) { DWORD br; if (big_getdib(idx, args, &br)) return br; }   /* build 217 */
    if (g_bd_live && args && idx == g_ix_delo && args[0]) {                                /* build 217: see bd_delete */
        int i; for (i = 0; i < 32; i++) if ((DWORD)(ULONG_PTR)g_bdl[i].b == args[0]) {
            BDENT e = g_bdl[i]; g_bdl[i].b = NULL; if (bd_same(&e)) { if (bd_delete(e.b)) return TRUE; g_bdl[i] = e; return FALSE; }
        }
    }
    if (idx == g_ix_swl[0] || idx == g_ix_swl[1]) {      /* build 217: a window of another process */
        int kex_xwnd_setlong(const DWORD *args, DWORD *ret);
        if (kex_xwnd_setlong(args, &r)) return r;
    }
    if (g_ix_cfw == -2) { int i; g_ix_cfw = g_ix_cfiw = -1;
        for (i = 0; i < kexg_count; i++) { if (!strcmp(kexg_names[i], "CreateFontW")) g_ix_cfw = i; else if (!strcmp(kexg_names[i], "CreateFontIndirectW")) g_ix_cfiw = i; } }
    if (args && (idx == g_ix_cfw || idx == g_ix_cfiw) && !font_fallback_off()) {   /* build 206: see face_missing */
        static const WCHAR tahoma[] = L"Tahoma";
        if (idx == g_ix_cfw && args[8] == DEFAULT_CHARSET && face_missing((const WCHAR *)args[13])) {
            DWORD a2[14]; memcpy(a2, args, sizeof a2); a2[13] = (DWORD)(ULONG_PTR)tahoma;
            return guarded_in(kexg_dlls[kexg_dll[idx]], n, &kexg_cache[idx], kexg_nargs[idx], a2);
        }
        if (idx == g_ix_cfiw && args[0] && !IsBadReadPtr((void *)args[0], sizeof(LOGFONTW))) {
            const LOGFONTW *lf = (const LOGFONTW *)args[0];
            if (lf->lfCharSet == DEFAULT_CHARSET && face_missing(lf->lfFaceName)) {
                LOGFONTW c = *lf; DWORD a2[1]; memcpy(c.lfFaceName, tahoma, sizeof tahoma); a2[0] = (DWORD)(ULONG_PTR)&c;
                return guarded_in(kexg_dlls[kexg_dll[idx]], n, &kexg_cache[idx], kexg_nargs[idx], a2);
            }
        }
    }
    if ((idx == g_ix_liw || idx == g_ix_lia) && (args[0] & 3)) {   /* build 85: icons of data-file modules (res_ext.c) */
        int kex_res_load_image(const DWORD *args, BOOL wide, DWORD *out);
        DWORD out;
        if (kex_res_load_image(args, idx == g_ix_liw, &out)) return out;
    }
    if ((idx == g_ix_lbw || idx == g_ix_lba) && (args[0] & 3)) {   /* build 217: pictures of data-file modules (res_ext.c) */
        int kex_res_load_image(const DWORD *args, BOOL wide, DWORD *out);
        DWORD a[6], out;
        a[0] = args[0]; a[1] = args[1]; a[2] = IMAGE_BITMAP; a[3] = a[4] = a[5] = 0;
        if (kex_res_load_image(a, idx == g_ix_lbw, &out)) return out;
    }
    /* build 219: windows and dialogs with the handle of a data-file module (base + 1) as their instance. NT does not look at it;
     * Windows 98 makes no window at all (error 6). Measured: Edge Update keeps its texts and dialogs in msedgeupdateres_en.dll, loaded as a
     * data file, and CreateDialogIndirectParamW with that handle gave no window: "CreateClientUI failed", error 0x80040e80
     * (probes/dlgtext.c). The program's own handle is used; a dialog named in the data file is read from it (res_ext.c). */
    if (args && ((idx == g_ix_cwa || idx == g_ix_cww) ? (args[10] & 3) && args[10] > 0x10000 : (args[0] & 3) && args[0] > 0x10000)) {
        int k;
        if (idx == g_ix_cwa || idx == g_ix_cww) {
            memcpy(fixed, args, sizeof(fixed)); fixed[10] = (DWORD)(ULONG_PTR)GetModuleHandleA(NULL); args = fixed;
        } else for (k = 0; k < 8; k++) if (idx == g_ix_dlg[k]) {
            HRSRC KEXAPI kex_FindResourceA(HMODULE h, LPCSTR name, LPCSTR type); HRSRC KEXAPI kex_FindResourceW(HMODULE h, LPCWSTR name, LPCWSTR type);
            HGLOBAL KEXAPI kex_LoadResource(HMODULE h, HRSRC x); LPVOID KEXAPI kex_LockResource(HGLOBAL g);
            DWORD a2[6]; HMODULE m = (HMODULE)(ULONG_PTR)args[0];
            memcpy(a2 + 1, args, 5 * 4); a2[0] = caller; a2[1] = (DWORD)(ULONG_PTR)GetModuleHandleA(NULL);
            if (k < 4) {
                HRSRC x = (k & 1) ? kex_FindResourceW(m, (LPCWSTR)(ULONG_PTR)args[1], (LPCWSTR)RT_DIALOG) : kex_FindResourceA(m, (LPCSTR)(ULONG_PTR)args[1], (LPCSTR)RT_DIALOG);
                HGLOBAL g = x ? kex_LoadResource(m, x) : NULL; void *t = g ? kex_LockResource(g) : NULL;
                if (!t) return (k & 2) ? (DWORD)-1 : 0;
                a2[2] = (DWORD)(ULONG_PTR)t;
                if (g_ix_dlg[k + 4] < 0) break;
                return kexg_dispatch(g_ix_dlg[k + 4], a2 + 1);
            }
            return kexg_dispatch(idx, a2 + 1);
        }
    }
    /* build 108: a DC for a window that no longer exists (Chromium's HWNDMessageHandler paints the frame while the
     * window is being destroyed): NT returns NULL; Windows 98's 16-bit USER came back WITHOUT popping its argument
     * (build 91, three times, then the GDI crash). Answer like NT and do not enter the thunk. */
    if ((idx == g_ix_gwdc || idx == g_ix_gdc || idx == g_ix_gdcx) && args[0]) {
        typedef BOOL (WINAPI *T_IW)(HWND); static T_IW iw;
        if (!iw) iw = (T_IW)(void *)kex_sysproc("USER32.DLL", "IsWindow");
        if (iw && !iw((HWND)(ULONG_PTR)args[0])) {
            static LONG n4; if (InterlockedIncrement(&n4) <= 20) kex_crashnote("DC for a window that no longer exists: NULL as on NT (window, caller)", args[0], caller, 0, 0);
            SetLastError(ERROR_INVALID_WINDOW_HANDLE);
            return 0;
        }
    }
    if (idx < RICH_MAX && g_rich[idx] && args) {   /* build 217: text of a Unicode rich edit control (richtext_ext.c) */
        DWORD out;
        if (g_rich[idx] == 8) { if (kex_rich_text_next(args, FALSE, (void *)(ULONG_PTR)caller, &out)) return out; }
        else if (kex_rich_text_call((g_rich[idx] & 15) - 1, args, g_rich[idx] >> 4, (void *)(ULONG_PTR)caller, &out)) return out;
    }
    if ((idx == g_ix_sma || idx == g_ix_sdma || idx == g_ix_sdmw) && args) {   /* build 195: WM_MEASUREITEM item data */
        typedef HWND (WINAPI *T_GDI)(HWND, int); static T_GDI gdi;
        HWND ctl; UINT m; LPARAM lp;
        if (idx == g_ix_sma) { ctl = (HWND)(ULONG_PTR)args[0]; m = args[1]; lp = (LPARAM)args[3]; }
        else { if (!gdi) gdi = (T_GDI)(void *)kex_sysproc("USER32.DLL", "GetDlgItem");
               m = args[2]; lp = (LPARAM)args[4]; ctl = (gdi && (m == LB_ADDSTRING || m == LB_INSERTSTRING || m == CB_ADDSTRING || m == CB_INSERTSTRING)) ? gdi((HWND)(ULONG_PTR)args[0], (int)args[1]) : NULL; }
        if (meas_needed(ctl, m, lp)) {
            MEASFIX f, *prev;
            meas_begin(&f, &prev, lp);
            r = guarded_in(kexg_dlls[kexg_dll[idx]], n, &kexg_cache[idx], kexg_nargs[idx], args);
            meas_end(&f, prev);
            return r;
        }
    }
    /* build 191: WH_KEYBOARD_LL (13) and WH_MOUSE_LL (14), NT 4 SP3+. Windows 98 refuses them (NULL), and Office 2007's
     * GrooveTransceiver treats that as fatal (SetWindowsHookExW(13) at GROOVETRANSCEIVER+ecb8 -> E_FAIL -> GCError ->
     * TerminateProcess); its hook only records the time of the last keystroke for its idle detection. Windows 98 has no
     * system-wide input hook that runs in the installing thread, and a global WH_KEYBOARD hook would load the program's
     * code into every other process. So the hook is accepted with a handle of kexnt's own that Windows never calls:
     * the program runs, without keystroke-based idle detection. UnhookWindowsHookEx of such a handle succeeds. */
    if ((idx == g_ix_swha || idx == g_ix_swhw) && (args[0] == 13 || args[0] == 14)) {
        int k; DWORD kex_ll_mouse(DWORD proc), lh;                  /* build 214, ink_ext.c: WISPTIS.EXE gets a working one */
        if (args[0] == 14 && (lh = kex_ll_mouse(args[1])) != 0) return lh;
        for (k = 0; k < 16; k++)
            if (InterlockedCompareExchange(&g_ll_used[k], 1, 0) == 0) {
                static LONG nl; if (InterlockedIncrement(&nl) <= 10)
                    kex_crashnote("SetWindowsHookEx: low-level hook (Windows NT) accepted but never called - Windows 98 has none (type, proc, caller)", args[0], args[1], caller, 0);
                return (DWORD)(ULONG_PTR)&g_ll_used[k];
            }
        SetLastError(ERROR_NOT_ENOUGH_MEMORY); return 0;
    }
    {   int kex_ll_unhook(DWORD h); if (idx == g_ix_uwh && kex_ll_unhook(args[0])) return TRUE; }
    if (idx == g_ix_uwh && args[0] >= (DWORD)(ULONG_PTR)&g_ll_used[0] && args[0] < (DWORD)(ULONG_PTR)&g_ll_used[16]) {
        InterlockedExchange((LONG *)(ULONG_PTR)args[0], 0);
        return TRUE;
    }
    /* build 219: every size, as on NT (was: up to 256 x 256). Edge Update's window draws from a new bitmap of 1964 x 700 and showed coloured noise */
    if (idx == g_ix_ccb && args && (int)args[1] > 0 && (int)args[2] > 0 && (int)args[1] <= 32767 && (int)args[2] <= 32767) {
        r = guarded_in(kexg_dlls[kexg_dll[idx]], n, &kexg_cache[idx], kexg_nargs[idx], args);
        if (r) ccb_clear((HBITMAP)(ULONG_PTR)r, (int)args[1], (int)args[2]);
        return r;
    }
    if (idx == g_ix_cii && args) {                                /* build 214: cursors with alpha (cur_alpha above) */
        KII ni; DWORD na[1];
        if (cur_alpha((const KII *)(ULONG_PTR)args[0], &ni)) {
            typedef BOOL (WINAPI *T)(HGDIOBJ); static T del;
            na[0] = (DWORD)(ULONG_PTR)&ni;
            r = guarded_in(kexg_dlls[kexg_dll[idx]], n, &kexg_cache[idx], kexg_nargs[idx], na);
            if (!del) del = (T)(void *)kex_sysproc("GDI32.DLL", "DeleteObject");
            if (del) { DWORD le = GetLastError(); del(ni.mask); del(ni.color); SetLastError(le); }   /* the cursor has copies */
            return r;
        }
    }
    if ((idx == g_ix_dfa || idx == g_ix_dfw) && args) {   /* build 215: DefFrameProc(frame, client, message, wParam, lParam) of an MDI program (PowerPoint) */
        if (args[2] == WM_NCACTIVATE && args[4] == 0xFFFFFFFFu) return quiet_call((HWND)(ULONG_PTR)args[0], n, &kexg_cache[idx], kexg_nargs[idx], args);
        if (args[2] == WM_SETCURSOR && size_cursor((HWND)(ULONG_PTR)args[0], args[3], (LPARAM)args[4])) return TRUE;
        if (args[2] == WM_NCLBUTTONDOWN && size_start((HWND)(ULONG_PTR)args[0], args[3], (LPARAM)args[4])) return 0;
    }
    if (args && (idx == g_ix_otm[0] || idx == g_ix_otm[1]) && args[2]) return otm_call(idx, n, args);     /* build 217 */
    if (args && idx == g_ix_eem && args[0] && args[1] && args[2] && args[4] && !IsBadReadPtr((const void *)(ULONG_PTR)args[4], sizeof(RECT))) return emenum_call(idx, n, args);   /* build 217 */
    if (args && idx >= 0 && (idx == g_ix_sblt || idx == g_ix_sdib)) { DWORD br; if (big_print(idx, args, &br)) return br; }   /* build 217 */
    if (args && (idx == g_ix_l2d || idx == g_ix_bo[4]) && map_wide(args)) return map_call(idx, n, args);  /* build 217 */
    if (args && (idx == g_ix_em[0] || idx == g_ix_em[1] ||
        (g_em_any && (idx == g_ix_em[2] || idx == g_ix_em[3] || idx == g_ix_em[4] || idx == g_ix_em[5]) && em_find(args[0]) >= 0))) return em_call(idx, n, args);   /* build 217 */
    if (args && ((idx == g_ix_bo[0] && (g_bo_any || (int)args[1] != (short)args[1] || (int)args[2] != (short)args[2])) ||
        (g_bo_any && (idx == g_ix_bo[1] || idx == g_ix_bo[2] || idx == g_ix_bo[3] || idx == g_ix_bo[4] || idx == g_ix_bo[5])))) return bigorg_call(idx, n, args);   /* build 217 */
    if (args && args[1] == SB_CTL && (idx == g_ix_sb[0] || idx == g_ix_sb[1] || idx == g_ix_sb[2] || idx == g_ix_sb[3] || idx == g_ix_sb[4] || idx == g_ix_sb[5])
        && own_scrollbar((HWND)(ULONG_PTR)args[0])) return scroll_ctl(idx, args);                /* build 217 */
    if ((idx == g_ix_gsm || idx == g_ix_emi) && args) return sysmenu_call(n, &kexg_cache[idx], kexg_nargs[idx], args);   /* build 215 */
    if (idx == g_ix_gqs && args) {                               /* build 63: 98 wake bits only; build 214: qs_stale */
        fixed[0] = args[0] & 0xFFu;
        return qs_stale(guarded_in(kexg_dlls[kexg_dll[idx]], n, &kexg_cache[idx], kexg_nargs[idx], fixed));
    }
    if (args && (idx == g_ix_ef[0] || idx == g_ix_ef[1] || idx == g_ix_ef[2] || idx == g_ix_ef[3] || idx == g_ix_ef[4] || idx == g_ix_ef[5]) && args[2]) {
        kex_webfont_cleanup();                            /* build 162: first enumeration - remove fonts of ended processes */
        efc.real = (T_EFP)(ULONG_PTR)args[2]; efc.lp = (LPARAM)args[3];
        efc.wide = idx == g_ix_ef[1] || idx == g_ix_ef[3] || idx == g_ix_ef[5]; efc.ex = idx == g_ix_ef[2] || idx == g_ix_ef[3];
        if (args != fixed) { memcpy(fixed, args, (size_t)kexg_nargs[idx] * 4); args = fixed; }
        fixed[2] = (DWORD)(ULONG_PTR)ef_filter; fixed[3] = (DWORD)(ULONG_PTR)&efc;
    }
    /* build 158: CS_DROPSHADOW (0x00020000, Windows XP) in a window class's style. Windows 98 refuses the whole
     * registration. Measured (VLC 3.0.24 under KEXDBG): "QApplication::regClass: Registering window class
     * 'Qt5QWindowPopupDropShadowSaveBits' failed", "Failed to create platform window for QWidgetWindow(...
     * "QMenuClassWindow") with flags Popup|..." and then the access violation at LIBQT_PLUGIN.DLL+1fca5a - every Qt 5
     * menu crashed VLC. The bit only adds a shadow on XP; the class is registered without it (the menu shows, unshaded). */
    if ((idx == g_ix_rcw || idx == g_ix_rca || idx == g_ix_rcxw || idx == g_ix_rcxa) && args && args[0]) {
        BOOL ex = idx == g_ix_rcxw || idx == g_ix_rcxa;
        const DWORD *wc = (const DWORD *)(ULONG_PTR)args[0];
        if (wc[ex ? 1 : 0] & 0x00020000UL) {
            memcpy(wcfix, wc, ex ? 48 : 40);
            wcfix[ex ? 1 : 0] &= ~0x00020000UL;
            if (args != fixed) { memcpy(fixed, args, (size_t)kexg_nargs[idx] * 4); args = fixed; }
            fixed[0] = (DWORD)(ULONG_PTR)wcfix;
            {   static LONG nd; if (InterlockedIncrement(&nd) <= 10) kex_crashnote("RegisterClass: CS_DROPSHADOW (Windows XP) removed from the class style - Windows 98 refuses it (style, caller)", wc[ex ? 1 : 0], caller, 0, 0); }
        }
    }
    /* build 128: CAPTUREBLT (0x40000000, "include layered windows") and NOMIRRORBITMAP (0x80000000) are 2000+ flags in
     * the raster operation. Windows 98's BitBlt returns TRUE for such a rop but copies NOTHING (measured: 0 of 307200
     * pixels from the screen DC with SRCCOPY|CAPTUREBLT, 175197 with plain SRCCOPY) - Chrome's/WebRTC's GDI screen
     * capturer uses SRCCOPY|CAPTUREBLT, so shared screens were black. 98 has no layered windows to include anyway. */
    if ((idx == g_ix_bblt && (args[8] & 0xC0000000UL)) || (idx == g_ix_sblt && (args[10] & 0xC0000000UL))) {
        int k, na = idx == g_ix_bblt ? 9 : 11;
        for (k = 0; k < na; k++) fixed[k] = args[k];
        fixed[na - 1] &= 0x3FFFFFFFUL; args = fixed;
    }
    if (idx == g_ix_anim && (args[2] & 0x00080000UL)) { void kex_fade_ready(void); kex_fade_ready(); }   /* build 215: fade_ext.c */
    if (idx == g_ix_enw) { void kex_hang_note_enable(HWND w, BOOL on); kex_hang_note_enable((HWND)(ULONG_PTR)args[0], (BOOL)args[1]); }
    if ((idx == g_ix_cwa || idx == g_ix_cww) && args[8] == K_HWND_MESSAGE) {
        memcpy(fixed, args, sizeof(fixed));
        fixed[8] = 0;                                         /* no parent */
        fixed[3] = (fixed[3] & ~(WS_VISIBLE | WS_CHILD)) | WS_POPUP;
        fixed[0] |= WS_EX_TOOLWINDOW;
        args = fixed;
    }
    if ((idx == g_ix_cwa || idx == g_ix_cww) && args[10] == 0) {
        DWORD h = cls_find((const void *)(ULONG_PTR)args[1], idx == g_ix_cww);
        if (h && h != (DWORD)(ULONG_PTR)GetModuleHandleA(NULL)) {
            static LONG logged;
            if (args != fixed) { memcpy(fixed, args, sizeof(fixed)); args = fixed; }
            fixed[10] = h;
            if (InterlockedIncrement(&logged) <= 8) kex_trace("CreateWindowEx: no instance given, using the class's module", args[1], h, 0, 0);
        }
    }
    if (idx == g_ix_setp && args[1] == K_HWND_MESSAGE) {
        fixed[0] = args[0]; fixed[1] = 0; args = fixed;
        { typedef BOOL (WINAPI *T_SW)(HWND, int); T_SW sw = (T_SW)(void *)kex_sysproc("USER32.DLL", "ShowWindow");
          if (sw) sw((HWND)(ULONG_PTR)fixed[0], SW_HIDE); }
        /* build 217: a window that is top level already stays as it is. Windows 98's SetParent(w, NULL) ACTIVATES such a window
         * although it is hidden (probes/setparent.c); a message-only window never is active on NT. Excel 2010 opening a file in
         * Protected View does this with its preview window: the unexpected WM_ACTIVATE(WA_INACTIVE) hit Excel's half-made Protected
         * View window (EXCEL.EXE+12392a reading 0). */
        { typedef HWND (WINAPI *T_GA)(HWND, UINT); typedef HWND (WINAPI *T_GD)(void); static T_GA ga; static T_GD gd; HWND desk;
          if (!ga) ga = (T_GA)(void *)kex_sysproc("USER32.DLL", "GetAncestor");
          if (!gd) gd = (T_GD)(void *)kex_sysproc("USER32.DLL", "GetDesktopWindow");
          if (ga && gd && (desk = gd()) != NULL && ga((HWND)(ULONG_PTR)fixed[0], 1 /* GA_PARENT */) == desk) return (DWORD)(ULONG_PTR)desk; }
    } else if ((idx == g_ix_fwa || idx == g_ix_fww) && args[0] == K_HWND_MESSAGE) {
        memcpy(fixed, args, 4 * 4); fixed[0] = 0; args = fixed;
    }
    if ((idx == g_ix_cww || idx == g_ix_cwa) && g_create_logs < 40
            && InterlockedCompareExchange(&g_wrec_owner, (LONG)GetCurrentThreadId(), 0) == 0) {
        typedef HHOOK (WINAPI *T_SWH)(int, HOOKPROC, HINSTANCE, DWORD);
        typedef BOOL (WINAPI *T_UWH)(HHOOK);
        T_SWH swh = (T_SWH)(void *)kex_sysproc("USER32.DLL", "SetWindowsHookExA");
        T_UWH uwh = (T_UWH)(void *)kex_sysproc("USER32.DLL", "UnhookWindowsHookEx");
        HHOOK hk = swh ? swh(12 /* WH_CALLWNDPROCRET */, wret_hook, NULL, GetCurrentThreadId()) : NULL;
        g_wret_hk = hk;
        DWORD le, i;
        g_wrec_n = 0;
        r = guarded_in(kexg_dlls[kexg_dll[idx]], n, &kexg_cache[idx], kexg_nargs[idx], args);
        le = GetLastError();
        if (hk && uwh) uwh(hk);
        InterlockedIncrement(&g_create_logs);
        noact_record(r, args[0], caller);
        if (r) kex_trace("CreateWindowEx ok: hwnd exstyle class style", r, args[0], args[1], args[3]);
        else {
            kex_trace("CreateWindowEx FAILED exstyle class style err", args[0], args[1], args[3], le);
            kex_trace("CreateWindowEx FAILED x y w|h<<16 parent", args[4], args[5], (args[6] & 0xFFFF) | (args[7] << 16), args[8]);
            kex_trace("CreateWindowEx FAILED hInstance lpParam hook messages", args[10], args[11], hk ? 1 : 0, (DWORD)g_wrec_n);
            for (i = 0; i < (DWORD)g_wrec_n; i++) kex_trace("  window proc: msg result hwnd", g_wrec[i].msg, g_wrec[i].res, g_wrec[i].hwnd, 0);
        }
        g_wrec_owner = 0;
        SetLastError(le);
        return r;
    }
    r = guarded_at(kexg_dlls[kexg_dll[idx]], n, &kexg_cache[idx], kexg_nargs[idx], args, caller);
    if (!r && args && args[0] && (idx == g_ix_play ? args[1] && args[2] : idx == g_ix_prec && args[2]) && GetLastError() == ERROR_INVALID_PARAMETER) {
        if (idx == g_ix_play) r = emplay_again(args);
        else r = shape_direct((HDC)(ULONG_PTR)args[0], (const ENHMETARECORD *)(ULONG_PTR)args[2]);
        SetLastError(r ? 0 : ERROR_INVALID_PARAMETER);
    }
    if (!r && idx == g_ix_sdtw && args && args[2]) {               /* build 219: see text_held; Edge Update ends its installation on FALSE */
        typedef HWND (WINAPI *T_GDI2)(HWND, int); static T_GDI2 gdi2;
        if (!gdi2) gdi2 = (T_GDI2)(void *)kex_sysproc("USER32.DLL", "GetDlgItem");
        if (gdi2 && text_held(gdi2((HWND)(ULONG_PTR)args[0], (int)args[1]), (LPCWSTR)(ULONG_PTR)args[2])) r = TRUE;
    }
    /* build 217: AnimateWindow that cannot fade. Measured: Groove 2010's notification (X pressed) AnimateWindow(w, 400,
     * AW_BLEND|AW_HIDE) = 0 on Windows 98, the window stayed on top of everything and could not be closed. The program wants the
     * window gone (or shown); that is done without the animation. */
    if (idx == g_ix_anim && !r && args) {
        typedef BOOL (WINAPI *T_IW1)(HWND); typedef BOOL (WINAPI *T_SW1)(HWND, int); HWND w = (HWND)(ULONG_PTR)args[0]; DWORD le = GetLastError();
        T_IW1 isw = (T_IW1)(void *)kex_sysproc("USER32.DLL", "IsWindow"), vis = (T_IW1)(void *)kex_sysproc("USER32.DLL", "IsWindowVisible");
        T_SW1 sw = (T_SW1)(void *)kex_sysproc("USER32.DLL", "ShowWindow"); BOOL hide = (args[2] & AW_HIDE) != 0;
        if (isw && vis && sw && isw(w) && (vis(w) != 0) == hide) {
            sw(w, hide ? SW_HIDE : (args[2] & AW_ACTIVATE) ? SW_SHOW : SW_SHOWNA);
            r = TRUE;
        } else SetLastError(le);
    }
    if (g_rgw_n && (idx == g_ix_wpos[0] || idx == g_ix_wpos[1] || idx == g_ix_wpos[2] || idx == g_ix_wpos[3] || idx == g_ix_wpos[4] ||
                    ((idx == g_ix_dfa || idx == g_ix_dfw) && args[2] == WM_SYSCOMMAND))) rgn_keep();   /* build 217 */
    /* build 115: what Chrome's window code does with a click (Discord: the button press reaches Chrome's frame but
     * never the page). Mouse capture taken / given up, and what GetMessageExtraInfo answered: Chromium drops a
     * mouse message whose extra info carries the touch/pen signature (0xFF515700 in the top 24 bits). */
    if (idx == g_ix_setcap || idx == g_ix_relcap) {
        static LONG nc; DWORD le = GetLastError();
        if (InterlockedIncrement(&nc) <= 300)
            kex_crashnote(idx == g_ix_setcap ? "click: SetCapture (window, previous capture, tick, caller)" : "click: ReleaseCapture (result, -, tick, caller)",
                          idx == g_ix_setcap ? args[0] : r, idx == g_ix_setcap ? r : 0, GetTickCount(), caller);
        SetLastError(le);
    } else if (idx == g_ix_gmei && r) {
        static DWORD seen[16]; static LONG ns, ntouch; LONG i2, k2 = ns;
        DWORD le = GetLastError();
        if ((r & 0xFFFFFF00UL) == 0xFF515700UL && InterlockedIncrement(&ntouch) <= 60)
            kex_crashnote("click: GetMessageExtraInfo has the touch/pen signature - Chromium ignores this mouse message (value, tick, caller)", r, GetTickCount(), caller, 0);
        for (i2 = 0; i2 < k2 && i2 < 16; i2++) if (seen[i2] == r) break;
        if (i2 == k2 && k2 < 16) { seen[k2] = r; ns = k2 + 1; kex_crashnote("click: GetMessageExtraInfo new non-zero value (value, tick, caller)", r, GetTickCount(), caller, 0); }
        SetLastError(le);
    }
    if (r && (idx == g_ix_cww || idx == g_ix_cwa)) noact_record(r, args[0], caller);
    if (r && args) {
        const DWORD *wc = (const DWORD *)(ULONG_PTR)args[0];
        if (idx == g_ix_rcw || idx == g_ix_rca) { if (wc) cls_record(r, wc[4], (const void *)(ULONG_PTR)wc[9], idx == g_ix_rcw); }
        else if (idx == g_ix_rcxw || idx == g_ix_rcxa) { if (wc) cls_record(r, wc[5], (const void *)(ULONG_PTR)wc[10], idx == g_ix_rcxw); }
    }
    if (r && (idx == g_ix_eds[0] || idx == g_ix_eds[1] || idx == g_ix_eds[2] || idx == g_ix_eds[3]) && args[2])
        { DWORD le = GetLastError(); devmode_fix((BYTE *)(ULONG_PTR)args[2], idx == g_ix_eds[1] || idx == g_ix_eds[3], (LONG)args[1]); SetLastError(le); }
    if (!r && (idx == g_ix_rcw || idx == g_ix_rcxw) && InterlockedIncrement(&g_create_logs) <= 40) {
        DWORD le = GetLastError();
        kex_trace(n, args[0], le, 0, 0);
        SetLastError(le);
    }
    return r;
}
/* ---- build 55: GLDirect A/B test. Both GPU-mode crashes (CHRVAR 1 and 2, build 54) happened in Windows 98's
 * OPENGL32.DLL right after it called USER32 (GetDC/ReleaseDC/GetDeviceCaps in its window hook, WindowFromDC in
 * wglSwapBuffers) - and those calls went through this guard, because KernelEx gives OPENGL32 (a private DLL)
 * kexnt's imports too. With HKLM\Software\KernelEx\KexNG "GLDirect" = 1 (CHRVAR 6 sets it) calls made from
 * OPENGL32.DLL or the OpenGL driver jump straight to the same implementation, with no guard frame, no TIB+0x14
 * chain and nothing of kexnt on the stack. Crash with 0 but not with 1 -> the guard is at fault; crash with
 * both -> Windows 98 / the driver. Read once per process. */
volatile LONG kexg_gl_direct = -1;
static void *g_glmod[8], *g_notgl[64]; static volatile LONG g_nglmod, g_nnotgl;
static int is_gl_name(const char *nm)
{
    char t[16]; int k;
    for (k = 0; k < 15 && nm[k]; k++) t[k] = (char)((nm[k] >= 'a' && nm[k] <= 'z') ? nm[k] - 32 : nm[k]);
    t[k] = 0;
    return !lstrcmpA(t, "OPENGL32.DLL") || !lstrcmpA(t, "VMWSGL32.DLL") || !lstrcmpA(t, "MESA3D.DLL") ||
           (t[0] == 'M' && t[1] == 'E' && t[2] == 'S' && t[3] == 'A');
}
FARPROC kexg_direct_target(int idx, DWORD ret)
{
    MEMORY_BASIC_INFORMATION m; BYTE *b; int i, n;
    if (kexg_gl_direct < 0) {
        HKEY k; DWORD v = 0, t, sz = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_READ, &k) == ERROR_SUCCESS) {
            if (RegQueryValueExA(k, "GLDirect", NULL, &t, (BYTE *)&v, &sz) != ERROR_SUCCESS || t != REG_DWORD) v = 0;
            RegCloseKey(k);
        }
        InterlockedExchange(&kexg_gl_direct, v ? 1 : 0);
        if (v) kex_crashnote("GLDirect on: USER32/GDI32 calls from OPENGL32 and the GL driver bypass the guard", v, 0, 0, 0);
    }
    if (kexg_gl_direct != 1 || !kexg_cache[idx]) return NULL;
    if (ret < 0x10000 || !VirtualQuery((LPCVOID)(ULONG_PTR)ret, &m, sizeof(m)) || m.State != MEM_COMMIT) return NULL;
    b = (BYTE *)m.AllocationBase;
    n = g_nglmod; for (i = 0; i < n && i < 8; i++) if (g_glmod[i] == b) return kexg_cache[idx];
    n = g_nnotgl; for (i = 0; i < n && i < 64; i++) if (g_notgl[i] == b) return NULL;
    if (b && !IsBadReadPtr(b, 0x40) && b[0] == 'M' && b[1] == 'Z') {
        IMAGE_NT_HEADERS32 *nt = (IMAGE_NT_HEADERS32 *)(b + *(LONG *)(b + 0x3C));
        const char *nm = NULL;
        if (!IsBadReadPtr(nt, sizeof(*nt)) && nt->Signature == IMAGE_NT_SIGNATURE &&
            nt->OptionalHeader.NumberOfRvaAndSizes > 0 && nt->OptionalHeader.DataDirectory[0].VirtualAddress) {
            IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(b + nt->OptionalHeader.DataDirectory[0].VirtualAddress);
            if (!IsBadReadPtr(ed, sizeof(*ed)) && ed->Name && !IsBadStringPtrA((const char *)b + ed->Name, 64)) nm = (const char *)b + ed->Name;
        }
        if (nm && is_gl_name(nm)) {
            i = InterlockedIncrement(&g_nglmod) - 1;
            if (i < 8) { g_glmod[i] = b; kex_crashnote("GLDirect: module whose calls go straight through (base, first call)", (DWORD)(ULONG_PTR)b, ret, (DWORD)idx, 0); }
            return kexg_cache[idx];
        }
    }
    i = InterlockedIncrement(&g_nnotgl) - 1;
    if (i < 64) g_notgl[i] = b;
    return NULL;
}

/* [esp] = index, [esp+4] = return address, arguments above. Calls kexg_dispatch, then returns past the
 * arguments (stdcall). ECX/EDX are free (caller-saved); EBX/ESI/EDI/EBP are kept by kexg_dispatch.
 * Build 55: with GLDirect, a call from OPENGL32 / the GL driver drops the index and jumps to the real function
 * with the stack exactly as its caller built it. */
__asm__(
    ".text\n.globl _kexg_common\n_kexg_common:\n"
    "  cmpl $0, _kexg_gl_direct\n  je 9f\n"
    "  pushl 4(%esp)\n  pushl 4(%esp)\n  call _kexg_direct_target\n  addl $8, %esp\n"
    "  testl %eax, %eax\n  jz 9f\n  addl $4, %esp\n  jmp *%eax\n"
    "9:\n"
    "  pushl %ebp\n  movl %esp, %ebp\n"
    "  pushl 4(%ebp)\n  pushl 8(%ebp)\n"               /* own copies of index and return address */
    "  leal 12(%ebp), %eax\n  pushl %eax\n  pushl 4(%ebp)\n"
    "  call _kexg_dispatch\n"
    "  movl -4(%ebp), %ecx\n  movzwl _kexg_nargs(,%ecx,2), %ecx\n"
    "  movl -8(%ebp), %edx\n"
    "  movl %ebp, %esp\n  popl %ebp\n"
    "  leal 8(%esp,%ecx,4), %esp\n"
    "  jmp *%edx\n");

/* ---- build 42: the desktop window's process. Chromium initialises ANGLE with GetDC(NULL). ANGLE's OpenGL backend
 * (DisplayWGL) needs WindowFromDC(that DC) != NULL (Display::isValidNativeDisplay), then compares the window's process
 * (GetWindowThreadProcessId) with its own: another process -> render through DXGI swap chains, which needs
 * WGL_NV_DX_interop2 + Direct3D 11 - neither exists on Windows 98, eglInitialize failed and Chromium died in
 * gl_factory_win.cc. On 9x the desktop window is reported as belonging to the asking process (its thread id stays
 * real): ANGLE then draws straight into the program's own window with WGL. Helps every ANGLE program (Electron, Qt,
 * CEF). (build 41's "screen DC has no window" failed ANGLE's display validation instead.) */
static FARPROC c_gwtp, c_gdw;
DWORD KEXAPI kex_GetWindowThreadProcessId(HWND w, LPDWORD pid)
{
    DWORD a[2], r;
    UI_HWND_OR(w, 0);
    a[0] = (DWORD)(ULONG_PTR)w; a[1] = (DWORD)(ULONG_PTR)pid;
    r = guarded_in("USER32.DLL", "GetWindowThreadProcessId", &c_gwtp, 2, a);
    if (pid && w && w == (HWND)(ULONG_PTR)guarded_in("USER32.DLL", "GetDesktopWindow", &c_gdw, 0, NULL))
        *pid = GetCurrentProcessId();
    { DWORD kex_pid_nt(DWORD real); if (pid) *pid = kex_pid_nt(*pid); }   /* build 131: NT-style id (pid_ext.c) */
    return r;
}

/* ---- build 45: SwapBuffers - shape "glass" windows (DwmExtendFrameIntoClientArea) from their alpha first */
static FARPROC c_swap;
BOOL KEXAPI kex_SwapBuffers(HDC dc)
{
    DWORD a[1]; void kex_glass_before_swap(HDC dc);   /* layered_ext.c */
    { void kex_gl_showing(HDC); kex_gl_showing(dc); }          /* loader_ext.c */
    kex_glass_before_swap(dc);
    { void kex_stat_swap(HDC); kex_stat_swap(dc); }
    { BOOL kex_gl_show(HDC); if (kex_gl_show(dc)) return TRUE; }          /* loader_ext.c */
    { BOOL kex_gl_present_gdi(HDC); if (kex_gl_present_gdi(dc)) return TRUE; }   /* build 57: GLPresent */
    a[0] = (DWORD)(ULONG_PTR)dc;
    {   BOOL r = (BOOL)guarded("SwapBuffers", &c_swap, 1, a);
        void kex_gl_keep_back(HDC dc);                                 /* layered_ext.c (build 53) */
        if (r) { DWORD le = GetLastError(); kex_gl_keep_back(dc); SetLastError(le); }
        return r; }
}

/* ---- build 48: Unicode text on the Windows 98 clipboard.
 * NT converts between CF_UNICODETEXT and CF_TEXT by itself; Windows 98 stores CF_UNICODETEXT like any private
 * format and never converts. Chromium puts only CF_UNICODETEXT on the clipboard ("copy" then pasted nowhere:
 * Notepad and every 9x program ask for CF_TEXT), and reads only CF_UNICODETEXT (text copied in 9x programs could
 * not be pasted into it). kexnt does the conversion NT does, in both directions, with the system code page. */
static FARPROC c_setcd, c_getcd, c_isfa;
static HGLOBAL g_clip_made;                      /* last CF_UNICODETEXT made from CF_TEXT (freed on the next one) */
static HGLOBAL text_convert(HGLOBAL src, BOOL to_unicode)
{
    SIZE_T n = GlobalSize(src); const void *p = GlobalLock(src); HGLOBAL d = NULL; int need;
    if (!p) return NULL;
    if (to_unicode) {
        int len = 0; while ((SIZE_T)len < n && ((const char *)p)[len]) len++;
        need = MultiByteToWideChar(CP_ACP, 0, (const char *)p, len, NULL, 0);
        if ((d = GlobalAlloc(GMEM_MOVEABLE | GMEM_DDESHARE, (need + 1) * sizeof(WCHAR))) != NULL) {
            WCHAR *w = (WCHAR *)GlobalLock(d);
            if (w) { MultiByteToWideChar(CP_ACP, 0, (const char *)p, len, w, need); w[need] = 0; GlobalUnlock(d); }
        }
    } else {
        int len = 0; while ((SIZE_T)(len + 1) * 2 <= n && ((const WCHAR *)p)[len]) len++;
        need = WideCharToMultiByte(CP_ACP, 0, (const WCHAR *)p, len, NULL, 0, NULL, NULL);
        if ((d = GlobalAlloc(GMEM_MOVEABLE | GMEM_DDESHARE, need + 1)) != NULL) {
            char *a = (char *)GlobalLock(d);
            if (a) { WideCharToMultiByte(CP_ACP, 0, (const WCHAR *)p, len, a, need, NULL, NULL); a[need] = 0; GlobalUnlock(d); }
        }
    }
    GlobalUnlock(src);
    return d;
}
HANDLE KEXAPI kex_SetClipboardData(UINT fmt, HANDLE h)
{
    DWORD a[2]; HANDLE r;
    if (kex_job_ui() && kex_ui_limit(0x04, "--- job UI limit: SetClipboardData refused (limit, -)")) return NULL;   /* M5 S5b */
    a[0] = fmt; a[1] = (DWORD)(ULONG_PTR)h;
    r = (HANDLE)(ULONG_PTR)guarded_in("USER32.DLL", "SetClipboardData", &c_setcd, 2, a);
    if (r && h && fmt == CF_UNICODETEXT) {
        DWORD b[1]; b[0] = CF_TEXT;
        if (!guarded_in("USER32.DLL", "IsClipboardFormatAvailable", &c_isfa, 1, b)) {
            HGLOBAL t = text_convert((HGLOBAL)h, FALSE);
            if (t) { a[0] = CF_TEXT; a[1] = (DWORD)(ULONG_PTR)t; if (!guarded_in("USER32.DLL", "SetClipboardData", &c_setcd, 2, a)) GlobalFree(t); }
        }
    }
    return r;
}
HANDLE KEXAPI kex_GetClipboardData(UINT fmt)
{
    DWORD a[1]; HANDLE r;
    if (kex_job_ui() && kex_ui_limit(0x02, "--- job UI limit: GetClipboardData refused (limit, -)")) return NULL;   /* M5 S5b */
    a[0] = fmt;
    r = (HANDLE)(ULONG_PTR)guarded_in("USER32.DLL", "GetClipboardData", &c_getcd, 1, a);
    if (!r && fmt == CF_UNICODETEXT) {
        HANDLE t; a[0] = CF_TEXT;
        if ((t = (HANDLE)(ULONG_PTR)guarded_in("USER32.DLL", "GetClipboardData", &c_getcd, 1, a)) != NULL) {
            HGLOBAL u = text_convert((HGLOBAL)t, TRUE), old;
            if (u) { old = (HGLOBAL)InterlockedExchange((LONG *)&g_clip_made, (LONG)(ULONG_PTR)u); if (old) GlobalFree(old); r = u; }
        }
    }
    return r;
}
BOOL KEXAPI kex_IsClipboardFormatAvailable(UINT fmt)
{
    DWORD a[1]; BOOL r;
    a[0] = fmt;
    r = (BOOL)guarded_in("USER32.DLL", "IsClipboardFormatAvailable", &c_isfa, 1, a);
    if (!r && fmt == CF_UNICODETEXT) { a[0] = CF_TEXT; r = (BOOL)guarded_in("USER32.DLL", "IsClipboardFormatAvailable", &c_isfa, 1, a); }
    return r;
}

/* ---- build 50: a NULL region on a glass window keeps the shape kexnt gave it (layered_ext.c kex_glass_region) */
static FARPROC c_swrgn;
int KEXAPI kex_SetWindowRgn(HWND w, HRGN r, BOOL redraw)
{
    DWORD a[3];
    UI_HWND_OR(w, 0);
    InterlockedIncrement(&kex_st_swr_prog);
    if (!r) { HRGN kex_glass_region(HWND h); HRGN g = kex_glass_region(w); if (g) r = g; }
    a[0] = (DWORD)(ULONG_PTR)w; a[1] = (DWORD)(ULONG_PTR)r; a[2] = (DWORD)redraw;
    {   T_RBOX box = r ? (T_RBOX)(void *)kex_sysproc("GDI32.DLL", "GetRgnBox") : NULL; RECT b; int ok;   /* build 217: rgn_keep */
        if (r && (!box || box(r, &b) <= NULLREGION)) r = NULL;
        ok = (int)guarded_in("USER32.DLL", "SetWindowRgn", &c_swrgn, 3, a);
        if (ok) rgn_note(w, r ? &b : NULL);
        return ok;
    }
}

/* ---- build 55: guard OPENGL32.DLL's own USER32/GDI32 calls.
 * CHRVAR 6 (GLDirect) proved OPENGL32's calls never came through kexnt at all (only the driver, VMWSGL32 at
 * 69500000, did), yet it crashed exactly as before: OPENGL32+bb91, WM_MOVE in its window hook, after a helper doing
 * GetDC(0)/GetDeviceCaps/ReleaseDC came back with ESP 4 bytes low (EBX held the ESI value, ESI/EDI the next slots).
 * The same run caught Windows 98's MonitorFromWindow (8 bytes of arguments) returning with ESP not moved at all, in
 * Chrome's own code - there the guard put it right. So Windows 98's USER32/GDI32 sometimes return without removing
 * their arguments (seen before in Mypal: CreateCompatibleDC), and OPENGL32 (a Windows DLL loaded privately, which
 * KernelEx leaves bound to the real USER32/GDI32) had no guard. kex_guard_imports() points such a module's
 * USER32/GDI32/WINMM import slots at kexnt's guarded stubs (same implementation behind them, ESP and EBX/ESI/EDI/EBP
 * restored after the call). Called before the module's DllMain (DLL entry hook) and after kexnt's LoadLibrary. */
extern const void *const kexg_stubs[];
extern const int kexg_count;
static int dll_index(const char *n)
{
    int i;
    for (i = 0; i < 3; i++) {                                    /* "USER32.dll" vs "USER32.DLL" */
        const char *a = n, *b = kexg_dlls[i];
        while (*a && *b && ((*a | 32) == (*b | 32))) a++, b++;
        if (!*a && !*b) return i;
    }
    return -1;
}
int kex_guard_imports(HMODULE mod)
{
    BYTE *b = (BYTE *)mod; IMAGE_NT_HEADERS32 *nt; IMAGE_IMPORT_DESCRIPTOR *d; DWORD rva; int n = 0, seen = 0;
    if (!b || IsBadReadPtr(b, 0x40) || b[0] != 'M' || b[1] != 'Z') return -1;
    nt = (IMAGE_NT_HEADERS32 *)(b + *(LONG *)(b + 0x3C));
    if (IsBadReadPtr(nt, sizeof(*nt)) || nt->Signature != IMAGE_NT_SIGNATURE) return -1;
    rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (!rva) return 0;
    for (d = (IMAGE_IMPORT_DESCRIPTOR *)(b + rva); !IsBadReadPtr(d, sizeof(*d)) && d->Name; d++) {
        int di = dll_index((const char *)b + d->Name);
        DWORD *iat = (DWORD *)(b + d->FirstThunk), *ilt;
        if (di < 0 || !d->OriginalFirstThunk) continue;          /* no name table: cannot tell the slots apart */
        for (ilt = (DWORD *)(b + d->OriginalFirstThunk); !IsBadReadPtr(ilt, 4) && *ilt; ilt++, iat++) {
            const char *fn; int k;
            if (*ilt & 0x80000000) continue;                      /* by ordinal */
            fn = (const char *)b + *ilt + 2;
            seen++;
            {   /* guarded calls kexnt writes by hand (not in the generated lists) */
                static const struct { int dll; const char *n; const void *f; } hand[] = {
                    { 0, "SelectObject", (const void *)kex_SelectObject }, { 0, "CreateDIBSection", (const void *)kex_CreateDIBSection },
                    { 0, "GdiFlush", (const void *)kex_GdiFlush }, { 0, "CreateCompatibleDC", (const void *)kex_CreateCompatibleDC },
                    { 1, "GetMessageA", (const void *)kex_GetMessageA }, { 1, "DispatchMessageA", (const void *)kex_DispatchMessageA },
                    { 1, "TranslateMessage", (const void *)kex_TranslateMessage } };
                int h, done = 0;
                for (h = 0; h < (int)(sizeof(hand) / sizeof(hand[0])); h++) {
                    if (hand[h].dll != di || lstrcmpA(hand[h].n, fn)) continue;
                    if (*iat != (DWORD)(ULONG_PTR)hand[h].f) {
                        DWORD old;
                        if (VirtualProtect(iat, 4, PAGE_READWRITE, &old)) { *iat = (DWORD)(ULONG_PTR)hand[h].f; n++; VirtualProtect(iat, 4, old, &old); }
                    }
                    done = 1; break;
                }
                if (done) continue;
            }
            for (k = 0; k < kexg_count; k++) {
                if (kexg_dll[k] != di || lstrcmpA(kexg_names[k], fn)) continue;
                if (*iat != (DWORD)(ULONG_PTR)kexg_stubs[k]) {
                    DWORD old;
                    if (VirtualProtect(iat, 4, PAGE_READWRITE, &old)) {
                        *iat = (DWORD)(ULONG_PTR)kexg_stubs[k]; n++;
                        VirtualProtect(iat, 4, old, &old);
                    }
                }
                break;
            }
        }
    }
    if (n) kex_crashnote("guarded imports of a Windows DLL (base, slots now guarded, named imports looked at)", (DWORD)(ULONG_PTR)b, (DWORD)n, (DWORD)seen, 0);
    return n;
}
/* which modules: Windows 98's OPENGL32.DLL (and GLU32.DLL, same kind) */
void kex_guard_imports_if_gl(HMODULE mod, const char *path)
{
    const char *s, *base = path; char t[16]; int k;
    if (!mod || !path || IsBadStringPtrA(path, MAX_PATH)) return;
    for (s = path; *s; s++) if (*s == '\\' || *s == '/' || *s == ':') base = s + 1;
    for (k = 0; k < 15 && base[k]; k++) t[k] = (char)((base[k] >= 'a' && base[k] <= 'z') ? base[k] - 32 : base[k]);
    t[k] = 0;
    if (!lstrcmpA(t, "OPENGL32.DLL") || !lstrcmpA(t, "OPENGL32") || !lstrcmpA(t, "GLU32.DLL"))
        kex_guard_imports(mod);
}

/* build 132 (TextTrace investigation): glyph functions Gecko's GDI font backend measures with. Plain pass-through to
 * the previous implementation (KernelEx kexbasen UberGDI.c); with KexNG\TextTrace=1 arguments and results are noted. */
typedef DWORD (WINAPI *T_GGIW)(HDC, LPCWSTR, int, LPWORD, DWORD);
typedef BOOL (WINAPI *T_GCWI)(HDC, UINT, UINT, LPWORD, LPINT);
typedef BOOL (WINAPI *T_GCABCI)(HDC, UINT, UINT, LPWORD, LPABC);
int kex_raster_missing(HDC dc, const WCHAR *s, int n, WORD *g, int mark);
DWORD KEXAPI kex_GetGlyphIndicesW(HDC dc, LPCWSTR s, int n, LPWORD gi, DWORD fl)
{
    static T_GGIW prev; DWORD r;
    if (!prev) prev = (T_GGIW)(void *)kex_prev_impl("GDI32.DLL", "GetGlyphIndicesW");
    if (!prev || (void *)prev == (void *)kex_GetGlyphIndicesW) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return GDI_ERROR; }
    r = prev(dc, s, n, gi, fl);
    if (r != GDI_ERROR && (fl & 1) && s && gi && n > 0) kex_raster_missing(dc, s, n, gi, 1);      /* build 217, fontinfo_ext.c */
    if (g_txt_on < 0) txt_init();
    if (g_txt_on == 1 && s && n > 0) { DWORD le = GetLastError(); txt_note("text: GetGlyphIndicesW (count, result, flags, first index)", s, n, FALSE, r, fl, gi ? gi[0] : 0); SetLastError(le); }
    return r;
}
/* build 217: GetCharABCWidthsI asked by a USP10.DLL that KernelEx is switched on for (Office 2007's and 2010's own): KernelEx's version asks
 * USP10 in turn, without end. Such a caller gets the widths from the font's outlines, which is what Uniscribe does by itself on a
 * Windows without the function. */
BOOL KEXAPI kex_GetCharABCWidthsI(HDC dc, UINT first, UINT cnt, LPWORD gi, LPABC w)
{
    static T_GCABCI prev; typedef DWORD (WINAPI *T_GO)(HDC, UINT, UINT, LPGLYPHMETRICS, DWORD, LPVOID, const MAT2 *); static T_GO go; MEMORY_BASIC_INFORMATION mi; HMODULE u = GetModuleHandleA("USP10.DLL"); UINT i;
    MAT2 one = { { 0, 1 }, { 0, 0 }, { 0, 0 }, { 0, 1 } }; GLYPHMETRICS m;                          /* Windows 98 refuses a matrix in read-only memory */
    if (u && VirtualQuery(__builtin_return_address(0), &mi, sizeof mi) && mi.AllocationBase == (void *)u) {
        if (!go) go = (T_GO)(void *)kex_sysproc("GDI32.DLL", "GetGlyphOutlineA");
        if (!go || !dc || !w || !cnt) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
        if (go(dc, 0, GGO_METRICS | GGO_GLYPH_INDEX, &m, 0, NULL, &one) == GDI_ERROR) return FALSE;                 /* no outlines: a bitmap font */
        for (i = 0; i < cnt; i++) {
            if (go(dc, gi ? gi[i] : first + i, GGO_METRICS | GGO_GLYPH_INDEX, &m, 0, NULL, &one) == GDI_ERROR) { w[i].abcA = w[i].abcC = 0; w[i].abcB = 0; continue; }   /* past the font's end: it asks for blocks of 64 */
            w[i].abcA = m.gmptGlyphOrigin.x; w[i].abcB = m.gmBlackBoxX; w[i].abcC = m.gmCellIncX - m.gmptGlyphOrigin.x - (int)m.gmBlackBoxX;
        }
        return TRUE;
    }
    if (!prev) prev = (T_GCABCI)(void *)kex_prev_impl("GDI32.DLL", "GetCharABCWidthsI");
    if (!prev || (void *)prev == (void *)kex_GetCharABCWidthsI) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    return prev(dc, first, cnt, gi, w);
}
BOOL KEXAPI kex_GetCharWidthI(HDC dc, UINT first, UINT cnt, LPWORD gi, LPINT w)
{
    static T_GCWI prev; BOOL r;
    if (!prev) prev = (T_GCWI)(void *)kex_prev_impl("GDI32.DLL", "GetCharWidthI");
    if (!prev || (void *)prev == (void *)kex_GetCharWidthI) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    r = prev(dc, first, cnt, gi, w);
    if (g_txt_on < 0) txt_init();
    if (g_txt_on == 1 && r && w && cnt > 0 && InterlockedIncrement(&g_txt_n) <= g_txt_max) {
        DWORD le = GetLastError(); typedef int (WINAPI *T_GTF)(HDC, int, LPSTR); T_GTF gtf = (T_GTF)(void *)kex_sysproc("GDI32.DLL", "GetTextFaceA");
        char t[120] = "text: GetCharWidthI (glyph, width, count, first) "; char face[48] = "";
        if (gtf) gtf(dc, sizeof(face), face);
        lstrcatA(t, face);
        kex_crashnote(t, gi ? gi[0] : first, (DWORD)w[0], cnt, first);
        SetLastError(le);
    }
    return r;
}

/* build 132 (DrawTrace investigation, Basilisk title bar): AlphaBlend pass-through to the previous implementation
 * (KernelEx's msimg32); with KexNG\DrawTrace=1 the call, the blend function and the destination's top-left pixel
 * before/after (plus the source's) are noted. No behaviour change. */
typedef BOOL (WINAPI *T_ALB)(HDC, int, int, int, int, HDC, int, int, int, int, BLENDFUNCTION);
BOOL KEXAPI kex_AlphaBlend(HDC d, int dx, int dy, int dw, int dh, HDC s, int sx, int sy, int sw, int sh, BLENDFUNCTION bf)
{
    static T_ALB prev; typedef COLORREF (WINAPI *T_GPX)(HDC, int, int); static T_GPX gpx; BOOL r; COLORREF before = 0, src = 0;
    if (!prev) prev = (T_ALB)(void *)kex_prev_impl("MSIMG32.DLL", "AlphaBlend");
    if (!prev || (void *)prev == (void *)kex_AlphaBlend) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (g_drw_on == 1) { if (!gpx) gpx = (T_GPX)(void *)kex_sysproc("GDI32.DLL", "GetPixel"); if (gpx) { before = gpx(d, dx, dy); src = gpx(s, sx, sy); } }
    r = prev(d, dx, dy, dw, dh, s, sx, sy, sw, sh, bf);
    if (g_drw_on == 1 && gpx && dy < 40 && InterlockedIncrement(&g_drw_n) <= 500) {
        DWORD le = GetLastError(); COLORREF after = gpx(d, dx, dy);
        kex_crashnote("draw: AlphaBlend (dx|dy<<16, dw|dh<<16, op|flags<<8|const<<16|format<<24, result)", (DWORD)(dx & 0xFFFF) | ((DWORD)dy << 16),
                      (DWORD)(dw & 0xFFFF) | ((DWORD)dh << 16), (DWORD)bf.BlendOp | ((DWORD)bf.BlendFlags << 8) | ((DWORD)bf.SourceConstantAlpha << 16) | ((DWORD)bf.AlphaFormat << 24), (DWORD)r);
        kex_crashnote("draw:   pixels at dest top-left (before, after, source, -)", before, after, src, 0);
        SetLastError(le);
    }
    return r;
}
