/*
 * uilimit_ext.c - M5 / S5b: a job's UI restrictions (JobObjectBasicUIRestrictions), enforced for the job's members in
 * kexnt's USER32 entry points (the guard, gdiguard_ext.c) with KexNG\SandboxEnforce=1. Chromium 159 sets all eight
 * (0xFF) for every sandboxed process. As on NT:
 *   HANDLES (1)          a window of a process outside the job is an invalid handle (ERROR_INVALID_WINDOW_HANDLE) for
 *                        every USER32 function that takes a window first; FindWindow(Ex) and EnumWindows /
 *                        EnumChildWindows / EnumDesktopWindows / EnumThreadWindows skip such windows. The desktop window
 *                        stays usable. Messages to HWND_BROADCAST and BroadcastSystemMessage are refused.
 *   READCLIPBOARD (2)    GetClipboardData fails; WRITECLIPBOARD (4): SetClipboardData / EmptyClipboard fail.
 *   SYSTEMPARAMETERS (8) SystemParametersInfo with an SPI_SET* action fails.
 *   DISPLAYSETTINGS (10h) ChangeDisplaySettings(Ex) returns DISP_CHANGE_FAILED.
 *   GLOBALATOMS (20h)    GlobalAddAtom & co. use the process's own atom table (NT gives the job its own table).
 *   DESKTOP (40h)        CreateDesktop / SwitchDesktop fail (token_ext.c / here).
 *   EXITWINDOWS (80h)    ExitWindowsEx fails.
 * Refusals set ERROR_ACCESS_DENIED unless stated. Routes below kexnt (16-bit USER, VxD calls) are S3's (KXSBX.VXD).
 * The HWND list and the SPI_SET* values come from the MinGW-w64 headers (public declarations).
 */
#include "kexnt_common.h"

DWORD kex_job_ui(void); int kex_job_member_pid(DWORD pid); int kex_job_handle_granted(HANDLE h);   /* job_ext.c */
FARPROC kex_sysproc(const char *dll, const char *name);
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
extern const char *const kexg_names[]; extern const int kexg_count;

#define UI_HANDLES 0x01
#define UI_READCLIP 0x02
#define UI_WRITECLIP 0x04
#define UI_SYSPARAM 0x08
#define UI_DISPLAY 0x10
#define UI_ATOMS 0x20
#define UI_DESKTOP 0x40
#define UI_EXITWIN 0x80

static const char *const hwnd_first[] = {
    "AnimateWindow",
    "ArrangeIconicWindows",
    "BeginPaint",
    "BringWindowToTop",
    "CascadeWindows",
    "ChangeClipboardChain",
    "CheckDlgButton",
    "CheckRadioButton",
    "ChildWindowFromPoint",
    "ChildWindowFromPointEx",
    "ClientToScreen",
    "CloseWindow",
    "CreateCaret",
    "DefDlgProcA",
    "DefDlgProcW",
    "DefFrameProcA",
    "DefFrameProcW",
    "DefMDIChildProcA",
    "DefMDIChildProcW",
    "DefWindowProcA",
    "DestroyWindow",
    "DlgDirListA",
    "DlgDirListComboBoxA",
    "DlgDirListComboBoxW",
    "DlgDirListW",
    "DlgDirSelectComboBoxExA",
    "DlgDirSelectComboBoxExW",
    "DlgDirSelectExA",
    "DlgDirSelectExW",
    "DragDetect",
    "DragObject",
    "DrawAnimatedRects",
    "DrawCaption",
    "DrawMenuBar",
    "EnableScrollBar",
    "EnableWindow",
    "EndDialog",
    "EndPaint",
    "EndTask",
    "EnumPropsA",
    "EnumPropsExA",
    "EnumPropsExW",
    "EnumPropsW",
    "FlashWindow",
    "GetAncestor",
    "GetClassLongA",
    "GetClassLongW",
    "GetClassNameA",
    "GetClassNameW",
    "GetClassWord",
    "GetClientRect",
    "GetComboBoxInfo",
    "GetDC",
    "GetDCEx",
    "GetDlgCtrlID",
    "GetDlgItem",
    "GetDlgItemInt",
    "GetDlgItemTextA",
    "GetDlgItemTextW",
    "GetLastActivePopup",
    "GetListBoxInfo",
    "GetMenu",
    "GetMenuBarInfo",
    "GetMenuItemRect",
    "GetNextDlgGroupItem",
    "GetNextDlgTabItem",
    "GetParent",
    "GetPropA",
    "GetPropW",
    "GetScrollBarInfo",
    "GetScrollInfo",
    "GetScrollPos",
    "GetScrollRange",
    "GetSystemMenu",
    "GetTitleBarInfo",
    "GetTopWindow",
    "GetUpdateRect",
    "GetUpdateRgn",
    "GetWindow",
    "GetWindowContextHelpId",
    "GetWindowDC",
    "GetWindowInfo",
    "GetWindowLongA",
    "GetWindowLongW",
    "GetWindowModuleFileNameA",
    "GetWindowModuleFileNameW",
    "GetWindowPlacement",
    "GetWindowRect",
    "GetWindowRgn",
    "GetWindowTextA",
    "GetWindowTextLengthA",
    "GetWindowTextLengthW",
    "GetWindowTextW",
    "GetWindowWord",
    "HideCaret",
    "HiliteMenuItem",
    "InternalGetWindowText",
    "InvalidateRect",
    "InvalidateRgn",
    "IsChild",
    "IsDialogMessageA",
    "IsDialogMessageW",
    "IsDlgButtonChecked",
    "IsIconic",
    "IsWindow",
    "IsWindowEnabled",
    "IsWindowUnicode",
    "IsWindowVisible",
    "IsZoomed",
    "KillTimer",
    "LockWindowUpdate",
    "MapDialogRect",
    "MapWindowPoints",
    "MenuItemFromPoint",
    "MessageBoxA",
    "MessageBoxExA",
    "MessageBoxExW",
    "MessageBoxW",
    "MonitorFromWindow",
    "MoveWindow",
    "OpenClipboard",
    "OpenIcon",
    "PostMessageA",
    "RealChildWindowFromPoint",
    "RedrawWindow",
    "RegisterHotKey",
    "ReleaseDC",
    "RemovePropA",
    "RemovePropW",
    "ScreenToClient",
    "ScrollWindow",
    "ScrollWindowEx",
    "SendDlgItemMessageA",
    "SendDlgItemMessageW",
    "SendMessageA",
    "SendMessageCallbackA",
    "SendMessageCallbackW",
    "SendMessageTimeoutA",
    "SendMessageTimeoutW",
    "SendNotifyMessageA",
    "SendNotifyMessageW",
    "SetActiveWindow",
    "SetCapture",
    "SetClassLongA",
    "SetClassLongW",
    "SetClassWord",
    "SetClipboardViewer",
    "SetDlgItemInt",
    "SetDlgItemTextA",
    "SetDlgItemTextW",
    "SetFocus",
    "SetForegroundWindow",
    "SetMenu",
    "SetParent",
    "SetPropA",
    "SetPropW",
    "SetScrollInfo",
    "SetScrollPos",
    "SetScrollRange",
    "SetTimer",
    "SetWindowContextHelpId",
    "SetWindowLongA",
    "SetWindowLongW",
    "SetWindowPlacement",
    "SetWindowPos",
    "SetWindowTextA",
    "SetWindowTextW",
    "SetWindowWord",
    "ShowCaret",
    "ShowOwnedPopups",
    "ShowScrollBar",
    "ShowWindow",
    "ShowWindowAsync",
    "SwitchToThisWindow",
    "TileWindows",
    "TranslateAcceleratorA",
    "TranslateAcceleratorW",
    "TranslateMDISysAccel",
    "UnregisterHotKey",
    "UpdateWindow",
    "ValidateRect",
    "ValidateRgn",
    "WinHelpA",
    "WinHelpW",
    NULL };
static const WORD spi_set[] = { 0x0002, 0x0004, 0x0006, 0x000B, 0x000F, 0x0011, 0x0013, 0x0014, 0x0015, 0x0017, 0x001A, 0x001C, 0x001D, 0x001E, 0x0020, 0x0021, 0x0022, 0x0024, 0x0025, 0x002A, 0x002C, 0x002E, 0x002F, 0x0031, 0x0033, 0x0035, 0x0037, 0x0039, 0x003B, 0x003D, 0x003F, 0x0041, 0x0043, 0x0045, 0x0047, 0x0049, 0x004B, 0x004C, 0x004D, 0x004E, 0x0051, 0x0052, 0x0055, 0x0056, 0x0057, 0x0058, 0x005A, 0x005B, 0x005D, 0x0060, 0x0061, 0x0063, 0x0065, 0x0067, 0x0069, 0x006B, 0x006D, 0x006F, 0x0071, 0x0075, 0x0077, 0x0079, 0x007B, 0x007D, 0x007F, 0x0081, 0x0083, 0x0085, 0x0087, 0x0089, 0x008B, 0x008D, 0x008F, 0x0091, 0x009D, 0x009F, 0x00A1, 0x00A3, 0x1001, 0x1003, 0x1005, 0x1007, 0x1009, 0x100B, 0x100D, 0x100F, 0x1013, 0x1015, 0x1017, 0x1019, 0x101B, 0x101D, 0x101F, 0x1021, 0x1023, 0x1025, 0x1027, 0x103F, 0x1041, 0x1043, 0x1049, 0x104B, 0x104D, 0x104F, 0x1051, 0x2001, 0x2003, 0x2005, 0x2007, 0x2009, 0x200B, 0x200D, 0x200F, 0x2011, 0x2013, 0x2015, 0x2017, 0x2019, 0x201B, 0x201D, 0x201F, 0x2021, 0x2023, 0x2025 };

static void note(const char *what, DWORD a, DWORD b)
{
    static LONG n;
    if (InterlockedIncrement(&n) <= 40) kex_crashnote(what, a, b, (DWORD)(ULONG_PTR)__builtin_return_address(0), 0);
}
/* 1 = restricted (error set) */
int kex_ui_limit(DWORD bit, const char *what)
{
    if (!(kex_job_ui() & bit)) return 0;
    note(what, bit, 0);
    SetLastError(ERROR_ACCESS_DENIED);
    return 1;
}
/* HANDLES: may this process use window w? */
int kex_ui_hwnd_ok(HWND w)
{
    typedef DWORD (WINAPI *T_GWTP)(HWND, LPDWORD); typedef HWND (WINAPI *T_GDW)(void);
    static T_GWTP gwtp; static T_GDW gdw; DWORD pid = 0;
    if (!(kex_job_ui() & UI_HANDLES) || !w || w == (HWND)(LONG_PTR)-3) return 1;     /* NULL, HWND_MESSAGE */
    if (w == (HWND)0xFFFF) { note("--- job UI limit: broadcast refused (window, -)", 0xFFFF, 0); SetLastError(ERROR_ACCESS_DENIED); return 0; }
    if (!gwtp) { gwtp = (T_GWTP)(void *)kex_sysproc("USER32.DLL", "GetWindowThreadProcessId"); gdw = (T_GDW)(void *)kex_sysproc("USER32.DLL", "GetDesktopWindow"); }
    if (gdw && w == gdw()) return 1;
    if (gwtp && gwtp(w, &pid) && kex_job_member_pid(pid)) return 1;
    if (kex_job_handle_granted((HANDLE)w)) return 1;                                   /* UserHandleGrantAccess */
    note("--- job UI limit: window of a process outside the job (window, its process)", (DWORD)(ULONG_PTR)w, pid);
    SetLastError(ERROR_INVALID_WINDOW_HANDLE);
    return 0;
}

static int strncmp_(const char *a, const char *pre) { while (*pre) if (*a++ != *pre++) return 1; return 0; }

/* SystemParametersInfoW (spi_ext.c): 1 = a set action the job forbids (error set) */
int kex_ui_spi_set(UINT act)
{
    int i;
    if (!(kex_job_ui() & UI_SYSPARAM)) return 0;
    for (i = 0; i < (int)(sizeof(spi_set) / sizeof(spi_set[0])); i++) if (spi_set[i] == act) break;
    if (i == (int)(sizeof(spi_set) / sizeof(spi_set[0]))) return 0;
    return kex_ui_limit(UI_SYSPARAM, "--- job UI limit: SystemParametersInfo set action refused (limit, action)");
}

/* kinds per guard index */
enum { K_NONE, K_HWND, K_EMPTYCLIP, K_SPI, K_DISP, K_EXITWIN, K_FINDW, K_FINDWEX, K_ENUM, K_ENUMCHILD, K_BCAST, K_SWITCHDESK, K_ATOM };
static BYTE *g_kind; static volatile LONG g_kinit;
static void kinds(void)
{
    BYTE *k; int i, j;
    if (g_kinit == 2) return;
    if (InterlockedCompareExchange(&g_kinit, 1, 0) != 0) { while (g_kinit != 2) Sleep(0); return; }
    k = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (SIZE_T)kexg_count + 1);
    if (k) for (i = 0; i < kexg_count; i++) {
        const char *n = kexg_names[i];
        for (j = 0; hwnd_first[j]; j++) if (!lstrcmpA(n, hwnd_first[j])) { k[i] = K_HWND; break; }
        if (!lstrcmpA(n, "EmptyClipboard")) k[i] = K_EMPTYCLIP;
        else if (!lstrcmpA(n, "SystemParametersInfoA")) k[i] = K_SPI;
        else if (!strncmp_(n, "ChangeDisplaySettings")) k[i] = K_DISP;
        else if (!lstrcmpA(n, "ExitWindowsEx")) k[i] = K_EXITWIN;
        else if (!lstrcmpA(n, "FindWindowA") || !lstrcmpA(n, "FindWindowW")) k[i] = K_FINDW;
        else if (!lstrcmpA(n, "FindWindowExA") || !lstrcmpA(n, "FindWindowExW")) k[i] = K_FINDWEX;
        else if (!lstrcmpA(n, "EnumWindows") || !lstrcmpA(n, "EnumDesktopWindows") || !lstrcmpA(n, "EnumThreadWindows")) k[i] = K_ENUM;
        else if (!lstrcmpA(n, "EnumChildWindows")) k[i] = K_ENUMCHILD;
        else if (!strncmp_(n, "BroadcastSystemMessage")) k[i] = K_BCAST;
        else if (!lstrcmpA(n, "SwitchDesktop")) k[i] = K_SWITCHDESK;
    }
    g_kind = k;
    InterlockedExchange(&g_kinit, 2);
}

/* window enumeration: the program's callback sees only windows it may use */
typedef BOOL (CALLBACK *T_WEP)(HWND, LPARAM);
typedef struct { T_WEP real; LPARAM lp; } WECTX;
static BOOL CALLBACK we_filter(HWND w, LPARAM lp)
{
    WECTX *c = (WECTX *)lp; DWORD e = GetLastError();
    if (!kex_ui_hwnd_ok(w)) { SetLastError(e); return TRUE; }
    return c->real(w, c->lp);
}

/* gdiguard_ext.c kexg_dispatch: 1 = handled here (*ret = result; error set). call(args) = the real function. */
int kex_ui_dispatch(int idx, DWORD *args, DWORD *ret, DWORD (*call)(int idx, const DWORD *args))
{
    DWORD ui; int kd;
    if (!kex_job_ui()) return 0;
    kinds();
    if (!g_kind || idx < 0 || idx >= kexg_count || !(kd = g_kind[idx])) return 0;
    ui = kex_job_ui();
    switch (kd) {
    case K_HWND:
        if ((ui & UI_HANDLES) && !kex_ui_hwnd_ok((HWND)(ULONG_PTR)args[0])) { *ret = 0; return 1; }
        return 0;
    case K_EMPTYCLIP:
        if (kex_ui_limit(UI_WRITECLIP, "--- job UI limit: EmptyClipboard refused (limit, -)")) { *ret = 0; return 1; }
        return 0;
    case K_SPI: {
        int i;
        (void)i;
        if (kex_ui_spi_set((UINT)args[0])) { *ret = 0; return 1; }
        return 0;
    }
    case K_DISP:
        if (kex_ui_limit(UI_DISPLAY, "--- job UI limit: ChangeDisplaySettings refused (limit, -)")) { *ret = (DWORD)DISP_CHANGE_FAILED; return 1; }
        return 0;
    case K_EXITWIN:
        if (kex_ui_limit(UI_EXITWIN, "--- job UI limit: ExitWindowsEx refused (limit, -)")) { *ret = 0; return 1; }
        return 0;
    case K_SWITCHDESK:
        if (kex_ui_limit(UI_DESKTOP, "--- job UI limit: SwitchDesktop refused (limit, -)")) { *ret = 0; return 1; }
        return 0;
    case K_BCAST:
        if (ui & UI_HANDLES) { note("--- job UI limit: BroadcastSystemMessage refused (-, -)", 0, 0); SetLastError(ERROR_ACCESS_DENIED); *ret = (DWORD)-1; return 1; }
        return 0;
    case K_FINDW: case K_FINDWEX: {   /* (FindWindow: class, title) (FindWindowEx: parent, after, class, title) */
        typedef HWND (WINAPI *T_FWX)(HWND, HWND, LPCVOID, LPCVOID); static T_FWX fa, fw; T_FWX f; HWND parent = NULL, after = NULL, w; int n;
        const char *nm = kexg_names[idx]; BOOL wide = nm[lstrlenA(nm) - 1] == 'W';
        if (!(ui & UI_HANDLES)) return 0;
        char ca[256], ta[256]; LPCVOID cls, ttl;
        if (!fa) fa = (T_FWX)(void *)kex_sysproc("USER32.DLL", "FindWindowExA");   /* Windows 98's FindWindowExW is a stub */
        f = fa; (void)fw;
        if (!f) return 0;
        cls = (LPCVOID)(ULONG_PTR)args[kd == K_FINDWEX ? 2 : 0]; ttl = (LPCVOID)(ULONG_PTR)args[kd == K_FINDWEX ? 3 : 1];
        if (wide) {   /* class (string or atom) and title to ANSI */
            if (cls && (ULONG_PTR)cls >= 0x10000) { if (!WideCharToMultiByte(CP_ACP, 0, (LPCWSTR)cls, -1, ca, sizeof(ca), NULL, NULL)) return 0; cls = ca; }
            if (ttl) { if (!WideCharToMultiByte(CP_ACP, 0, (LPCWSTR)ttl, -1, ta, sizeof(ta), NULL, NULL)) return 0; ttl = ta; }
        }
        if (kd == K_FINDWEX) {
            parent = (HWND)(ULONG_PTR)args[0]; after = (HWND)(ULONG_PTR)args[1];
            if (parent && parent != (HWND)(LONG_PTR)-3 && !kex_ui_hwnd_ok(parent)) { *ret = 0; return 1; }
        }
        for (n = 0; n < 4096; n++) {
            w = f(parent, after, cls, ttl);
            if (!w) break;
            if (kex_ui_hwnd_ok(w)) { *ret = (DWORD)(ULONG_PTR)w; SetLastError(0); return 1; }
            after = w;
        }
        SetLastError(ERROR_FILE_NOT_FOUND);   /* FindWindow's "not found" */
        *ret = 0; return 1;
    }
    case K_ENUM: case K_ENUMCHILD: {   /* EnumWindows(cb, lp), EnumDesktopWindows(desk, cb, lp), EnumThreadWindows(tid, cb, lp), EnumChildWindows(parent, cb, lp) */
        WECTX c; DWORD a[3]; int cb = !lstrcmpA(kexg_names[idx], "EnumWindows") ? 0 : 1;
        if (!(ui & UI_HANDLES)) return 0;
        if (kd == K_ENUMCHILD && args[0] && !kex_ui_hwnd_ok((HWND)(ULONG_PTR)args[0])) { *ret = 0; return 1; }
        if (!args[cb]) return 0;
        c.real = (T_WEP)(ULONG_PTR)args[cb]; c.lp = (LPARAM)args[cb + 1];
        a[0] = args[0]; a[1] = args[1]; a[2] = cb ? args[2] : 0;
        a[cb] = (DWORD)(ULONG_PTR)we_filter; a[cb + 1] = (DWORD)(ULONG_PTR)&c;
        *ret = call(idx, a);
        return 1;
    }
    }
    return 0;
}

/* ---- GLOBALATOMS: KERNEL32's global atom functions. Restricted: the process's own (local) atom table; otherwise the
 * implementation that was there before (KernelEx's, else Windows 98's). */
FARPROC kex_prev_impl(const char *dll, const char *name);
static FARPROC prev(const char *name, FARPROC *c)
{
    if (!*c) { *c = kex_prev_impl("KERNEL32.DLL", name); if (!*c) *c = kex_sysproc("KERNEL32.DLL", name); }
    return *c;
}
#define ATOMS_ON() (kex_job_ui() & UI_ATOMS)
static int to_a(LPCWSTR s, char *a, LPCSTR *out)
{
    if ((ULONG_PTR)s < 0x10000) { *out = (LPCSTR)s; return 1; }   /* integer atom */
    if (!WideCharToMultiByte(CP_ACP, 0, s, -1, a, 256, NULL, NULL)) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    *out = a; return 1;
}
/* build NEXT: an integer atom (MAKEINTATOM) is a number, not a string. KernelEx's W functions converted "the text at address 0x422": Access 2010 opens a
 * database with AddAtomW(MAKEINTATOM(0x422)) and crashed in KEXBASES.DLL. */
ATOM KEXAPI kex_AddAtomW(LPCWSTR s)
{
    typedef ATOM (WINAPI *T)(LPCWSTR); static FARPROC c;
    if (!HIWORD((ULONG_PTR)s)) return AddAtomA((LPCSTR)s);
    return prev("AddAtomW", &c) ? ((T)(void *)c)(s) : 0;
}
ATOM KEXAPI kex_FindAtomW(LPCWSTR s)
{
    typedef ATOM (WINAPI *T)(LPCWSTR); static FARPROC c;
    if (!HIWORD((ULONG_PTR)s)) return FindAtomA((LPCSTR)s);
    return prev("FindAtomW", &c) ? ((T)(void *)c)(s) : 0;
}
ATOM KEXAPI kex_GlobalAddAtomA(LPCSTR s)
{
    static FARPROC c; typedef ATOM (WINAPI *T)(LPCSTR);
    if (ATOMS_ON()) return AddAtomA(s);
    return prev("GlobalAddAtomA", &c) ? ((T)(void *)c)(s) : 0;
}
ATOM KEXAPI kex_GlobalAddAtomW(LPCWSTR s)
{
    static FARPROC c; typedef ATOM (WINAPI *T)(LPCWSTR); char a[256]; LPCSTR x;
    if (!HIWORD((ULONG_PTR)s)) return kex_GlobalAddAtomA((LPCSTR)s);          /* MAKEINTATOM, see kex_AddAtomW */
    if (ATOMS_ON()) return to_a(s, a, &x) ? AddAtomA(x) : 0;
    return prev("GlobalAddAtomW", &c) ? ((T)(void *)c)(s) : 0;
}
ATOM KEXAPI kex_GlobalFindAtomA(LPCSTR s)
{
    static FARPROC c; typedef ATOM (WINAPI *T)(LPCSTR);
    if (ATOMS_ON()) return FindAtomA(s);
    return prev("GlobalFindAtomA", &c) ? ((T)(void *)c)(s) : 0;
}
ATOM KEXAPI kex_GlobalFindAtomW(LPCWSTR s)
{
    static FARPROC c; typedef ATOM (WINAPI *T)(LPCWSTR); char a[256]; LPCSTR x;
    if (!HIWORD((ULONG_PTR)s)) return kex_GlobalFindAtomA((LPCSTR)s);
    if (ATOMS_ON()) return to_a(s, a, &x) ? FindAtomA(x) : 0;
    return prev("GlobalFindAtomW", &c) ? ((T)(void *)c)(s) : 0;
}
UINT KEXAPI kex_GlobalGetAtomNameA(ATOM at, LPSTR buf, int n)
{
    static FARPROC c; typedef UINT (WINAPI *T)(ATOM, LPSTR, int);
    if (ATOMS_ON()) return GetAtomNameA(at, buf, n);
    return prev("GlobalGetAtomNameA", &c) ? ((T)(void *)c)(at, buf, n) : 0;
}
UINT KEXAPI kex_GlobalGetAtomNameW(ATOM at, LPWSTR buf, int n)
{
    static FARPROC c; typedef UINT (WINAPI *T)(ATOM, LPWSTR, int); char a[256]; UINT r; int w;
    if (!ATOMS_ON()) return prev("GlobalGetAtomNameW", &c) ? ((T)(void *)c)(at, buf, n) : 0;
    if (!buf || n <= 0) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    if (!(r = GetAtomNameA(at, a, sizeof(a)))) return 0;
    if (!(w = MultiByteToWideChar(CP_ACP, 0, a, -1, buf, n))) { buf[n - 1] = 0; SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
    return (UINT)(w - 1);
}
ATOM KEXAPI kex_GlobalDeleteAtom(ATOM at)
{
    static FARPROC c; typedef ATOM (WINAPI *T)(ATOM);
    if (ATOMS_ON()) return DeleteAtom(at);
    return prev("GlobalDeleteAtom", &c) ? ((T)(void *)c)(at) : at;
}
