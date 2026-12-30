/* ink_ext.c - what Windows XP's ink component (INKOBJ.DLL, TPCPS.DLL, WISPTIS.EXE from Office 2010's disc) needs beside what
 * Windows 98 and KernelEx have. OneNote 2010 does not start without it: it looks for CLSID InkDisp {937C1A34-151D-4610-9CA6-
 * A8CC9BDB5D83} and otherwise says "the Desktop Experience feature is not installed"; with the key alone it starts, a pen says
 * "Tablet drivers are not installed" and drawing a shape ends in a page fault (ONMAIN.DLL uses the RealTimeStylus object of
 * RTSCOM.DLL it did not get). See msicompat_ext.c for how Office's setup is made to install the component. */
#include "kexnt_common.h"

/* ---- call cancellation (OLE32, Windows 2000) ----
 * INKOBJ delivers an ink event only between a successful CoEnableCallCancellation and CoDisableCallCancellation; a failure
 * drops the event silently. Windows 98's DCOM cannot cancel a call: enabling and disabling succeed and there is never a cancel
 * object (INKOBJ then signals its thread and waits for it). */
HRESULT KEXAPI kex_CoEnableCallCancellation(LPVOID reserved) { return reserved ? E_INVALIDARG : S_OK; }
HRESULT KEXAPI kex_CoDisableCallCancellation(LPVOID reserved) { return reserved ? E_INVALIDARG : S_OK; }
HRESULT KEXAPI kex_CoGetCancelObject(DWORD thread, const IID *iid, void **obj)
{
    (void)thread; (void)iid;
    if (!obj) return E_INVALIDARG;
    *obj = NULL;
    return E_NOINTERFACE;
}

/* ---- HDC user marshalers (OLE32, Windows 2000), as the HICON ones in sysdll_ext.c ----
 * TPCPS.DLL (proxies of the tablet interfaces) imports them. In-process wire form: context tag and handle; a Windows 98 GDI
 * handle is the same number in every process. */
#define K_WDT_INPROC 0x48746457UL
ULONG KEXAPI kex_HDC_UserSize(ULONG *flags, ULONG start, HDC *h) { (void)flags; (void)h; return ((start + 3) & ~3UL) + 8; }
UCHAR *KEXAPI kex_HDC_UserMarshal(ULONG *flags, UCHAR *buf, HDC *h)
{
    (void)flags; buf = (UCHAR *)(((ULONG_PTR)buf + 3) & ~(ULONG_PTR)3);
    ((ULONG *)buf)[0] = K_WDT_INPROC; ((ULONG *)buf)[1] = (ULONG)(ULONG_PTR)(h ? *h : NULL);
    return buf + 8;
}
UCHAR *KEXAPI kex_HDC_UserUnmarshal(ULONG *flags, UCHAR *buf, HDC *h)
{
    (void)flags; buf = (UCHAR *)(((ULONG_PTR)buf + 3) & ~(ULONG_PTR)3);
    if (h) *h = (HDC)(ULONG_PTR)((ULONG *)buf)[1];
    return buf + 8;
}
VOID KEXAPI kex_HDC_UserFree(ULONG *flags, HDC *h) { (void)flags; (void)h; }

/* ---- SetupDiGetDeviceInterfaceDetailW ----
 * Windows 98 SE's SETUPAPI exports it as a stub (error 120), the A function works. The structure is a DWORD cbSize (6 in the W
 * form, 5 in the A form: packed, one character) followed by the path. */
typedef BOOL (WINAPI *T_GDIDA)(HANDLE, PVOID, PVOID, DWORD, PDWORD, PVOID);
BOOL KEXAPI kex_SetupDiGetDeviceInterfaceDetailW(HANDLE set, PVOID idata, PVOID detail, DWORD size, PDWORD req, PVOID dd)
{
    static T_GDIDA f; struct { DWORD cb; char path[1024]; } a; DWORD n = 0, need, e; int w;
    if (!f) f = (T_GDIDA)(void *)kex_sysproc("SETUPAPI.DLL", "SetupDiGetDeviceInterfaceDetailA");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if ((detail && (size < 6 || *(DWORD *)detail != 6)) || (!detail && size)) { SetLastError(detail && size >= 4 ? ERROR_INVALID_USER_BUFFER : ERROR_INVALID_PARAMETER); return FALSE; }
    a.cb = 5; a.path[0] = 0;
    if (!f(set, idata, &a, sizeof(a), &n, dd)) { e = GetLastError(); if (req) *req = 0; SetLastError(e); return FALSE; }
    a.path[sizeof(a.path) - 1] = 0;
    w = MultiByteToWideChar(CP_ACP, 0, a.path, -1, NULL, 0); need = 4 + (DWORD)w * 2;
    if (req) *req = need;
    if (!detail || size < need) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    MultiByteToWideChar(CP_ACP, 0, a.path, -1, (WCHAR *)((BYTE *)detail + 4), w);
    return TRUE;
}

/* ---- the event WinSta0_DesktopSwitch ----
 * It exists on every Windows NT. WISPTIS.EXE opens it without a check and waits for it in a loop, in a HIGH priority process on
 * a HIGHEST priority thread: without the event Windows 98 stood still until COM gave up (measured in the test VM: KERNEL32's
 * wait failing with error 6, WISPTIS+c14f / +c12a). KernelEx creates it only when a program creates a window station. An
 * attempt to open it therefore makes it (auto-reset, never signalled here: Windows 98 has one desktop). */
static const char DSW[] = "WinSta0_DesktopSwitch";
static HANDLE dsw(HANDLE h, BOOL inherit)
{
    SECURITY_ATTRIBUTES sa;
    if (h) return h;
    sa.nLength = sizeof(sa); sa.lpSecurityDescriptor = NULL; sa.bInheritHandle = inherit;
    return CreateEventA(&sa, FALSE, FALSE, DSW);
}
HANDLE kex_desk_event_a(HANDLE h, BOOL inherit, LPCSTR name)
{
    if (h || !name || IsBadStringPtrA(name, sizeof(DSW)) || lstrcmpiA(name, DSW)) return h;
    return dsw(h, inherit);
}
HANDLE kex_desk_event_w(HANDLE h, BOOL inherit, LPCWSTR name)
{
    int i;
    if (h || !name || IsBadStringPtrW(name, sizeof(DSW))) return h;
    for (i = 0; DSW[i]; i++) if ((name[i] | 32) != (DSW[i] | 32)) return h;
    return name[i] ? h : dsw(h, inherit);
}

/* ---- WH_MOUSE_LL for WISPTIS.EXE ----
 * The mouse reaches the ink engine only through this hook of its server process (its tablet "SCREEN" is the mouse). Windows 98 has
 * no input hook that runs in the installing thread. Here a thread looks at the cursor and the buttons every 10 ms and hands
 * each change to the hook procedure in the thread that installed it, while that thread waits for messages, as Windows NT
 * does (a message to a hidden window of that thread). Two differences: the hook cannot swallow an event, and there is no wheel.
 * Only for WISPTIS.EXE: for other programs such a hook is still accepted and not called (gdiguard_ext.c, build 191). */
typedef struct { POINT pt; DWORD data, flags, time; ULONG_PTR extra; } MSLL;
#define WM_KLL (WM_USER + 0x4C4C)
static struct { volatile LONG on; HOOKPROC proc; HWND w; HANDLE th; } g_ll;
typedef struct {
    HWND (WINAPI *create)(DWORD, LPCSTR, LPCSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
    BOOL (WINAPI *destroy)(HWND); LONG (WINAPI *swl)(HWND, int, LONG); LRESULT (WINAPI *def)(HWND, UINT, WPARAM, LPARAM);
    LRESULT (WINAPI *smt)(HWND, UINT, WPARAM, LPARAM, UINT, UINT, PDWORD_PTR); BOOL (WINAPI *pos)(LPPOINT); SHORT (WINAPI *key)(int);
    int (WINAPI *metric)(int);
} U32;
static U32 U;
static BOOL u32(void)
{
#define G(f, n) (U.f || (U.f = (void *)kex_sysproc("USER32.DLL", n)) != NULL)
    return G(create, "CreateWindowExA") && G(destroy, "DestroyWindow") && G(swl, "SetWindowLongA") && G(def, "DefWindowProcA") &&
           G(smt, "SendMessageTimeoutA") && G(pos, "GetCursorPos") && G(key, "GetAsyncKeyState") && G(metric, "GetSystemMetrics");
#undef G
}
static LRESULT CALLBACK ll_wnd(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_KLL) { HOOKPROC p = g_ll.proc; return g_ll.on && p ? p(HC_ACTION, wp, lp) : 0; }
    return U.def(w, m, wp, lp);
}
static void ll_send(UINT msg, POINT p)
{
    MSLL e; DWORD_PTR r;
    e.pt = p; e.data = 0; e.flags = 0; e.time = GetTickCount(); e.extra = 0;
    U.smt(g_ll.w, WM_KLL, msg, (LPARAM)&e, SMTO_ABORTIFHUNG, 1000, &r);
}
static DWORD WINAPI ll_poll(LPVOID a)
{
    static const struct { int vk; UINT dn, up; } B[3] = { { VK_LBUTTON, 0x201, 0x202 }, { VK_RBUTTON, 0x204, 0x205 }, { VK_MBUTTON, 0x207, 0x208 } };
    POINT p, o = { -1, -1 }; int st[3], i, n; (void)a;
    for (i = 0; i < 3; i++) st[i] = U.key(B[i].vk) < 0;
    U.pos(&o);
    for (i = 0; i < 3; i++) U.key(B[i].vk);                /* forget earlier clicks */
    while (g_ll.on) {
        int swap = U.metric(SM_SWAPBUTTON) != 0;           /* the hook gets the logical buttons, GetAsyncKeyState the physical */
        Sleep(10);
        if (!U.pos(&p)) continue;
        if (p.x != o.x || p.y != o.y) { o = p; ll_send(0x200, p); }
        for (i = 0; i < 3; i++) {
            int k = U.key(B[i].vk), l = swap && i < 2 ? 1 - i : i;
            if ((n = k < 0) != st[i]) { st[i] = n; ll_send(n ? B[l].dn : B[l].up, p); }
            else if (!n && (k & 1)) { ll_send(B[l].dn, p); ll_send(B[l].up, p); }   /* pressed and released between two looks */
        }
    }
    return 0;
}
/* a handle for SetWindowsHookEx(WH_MOUSE_LL), 0 = not this program */
DWORD kex_ll_mouse(DWORD proc)
{
    char f[MAX_PATH], *b; DWORD tid;
    if (!GetModuleFileNameA(NULL, f, MAX_PATH)) return 0;
    for (b = f + lstrlenA(f); b > f && b[-1] != '\\'; b--) ;
    if (lstrcmpiA(b, "WISPTIS.EXE") || !proc || !u32() || InterlockedExchange((LONG *)&g_ll.on, 1)) return 0;
    g_ll.proc = (HOOKPROC)(ULONG_PTR)proc;
    g_ll.w = U.create(WS_EX_TOOLWINDOW, "STATIC", "", WS_POPUP, 0, 0, 0, 0, NULL, NULL, GetModuleHandleA(NULL), NULL);
    if (g_ll.w) { U.swl(g_ll.w, GWL_WNDPROC, (LONG)(ULONG_PTR)ll_wnd); g_ll.th = CreateThread(NULL, 0x10000, ll_poll, NULL, 0, &tid); }
    if (!g_ll.w || !g_ll.th) { if (g_ll.w) U.destroy(g_ll.w); g_ll.on = 0; return 0; }
    SetThreadPriority(g_ll.th, THREAD_PRIORITY_NORMAL);
    return (DWORD)(ULONG_PTR)&g_ll;
}
/* UnhookWindowsHookEx: 1 = ours. Called in any thread; the poll thread ends by itself */
int kex_ll_unhook(DWORD h)
{
    if (h != (DWORD)(ULONG_PTR)&g_ll) return 0;
    InterlockedExchange((LONG *)&g_ll.on, 0);
    if (g_ll.th) { CloseHandle(g_ll.th); g_ll.th = NULL; }
    if (g_ll.w) { U.destroy(g_ll.w); g_ll.w = NULL; }
    return 1;
}
