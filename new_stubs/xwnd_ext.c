/*
 * xwnd_ext.c - SetWindowLong on another process' window (build NEXT).
 *
 * On NT any process of the same desktop may change another process' window style, extended style, user data or extra
 * bytes (only the window procedure belongs to the owner). Windows 98's SetWindowLong does nothing for a window of another
 * process and returns 0 without an error (probe probes/xwnd.c: GWL_STYLE, GWL_EXSTYLE, GWL_USERDATA and offset 0;
 * SetParent, SetWindowPos, ShowWindow and UpdateWindow do work across processes). Office 2010's Protected View needs it: the
 * main process makes the window of its sandboxed process a child (GWL_STYLE with WS_CHILD, then SetParent) and takes the 0 as a
 * failure - "There is not enough memory or disk space to complete the operation".
 *
 * Neither AttachThreadInput nor 16-bit USER's own SetWindowLong gets around it, and a WH_CALLWNDPROC hook on the owner's thread is not
 * called for a message from another process (all measured). So the owner makes the change itself: it is sent one registered
 * message, its window procedure passes that on to DefWindowProc as every unknown message, and DefWindowProc is kexnt's in a program
 * kexnt serves. The owner gets its WM_STYLECHANGING / WM_STYLECHANGED as on NT. Only between two programs kexnt serves: a Windows 98
 * program's DefWindowProc is Windows 98's (gate_ext.c), so its window keeps Windows 98's answer (0, nothing changed), as does a
 * window whose procedure drops unknown messages; a process without kexnt.dll is not sent the message at all. A job's window restriction (uilimit_ext.c) is checked before.
 */
#include "kexnt_common.h"
#include <tlhelp32.h>
FARPROC kex_sysproc(const char *dll, const char *name); FARPROC kex_prev_impl(const char *dll, const char *name);
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);

typedef struct { volatile LONG seq, done; DWORD hwnd; LONG index, value, old; DWORD err; } XREQ;   /* shared by all processes */
static XREQ *g_x; static HANDLE g_xm; static UINT g_xmsg;

static UINT x_msg(void)
{
    typedef UINT (WINAPI *T_R)(LPCSTR); T_R rwm;
    if (!g_xmsg && (rwm = (T_R)(void *)kex_sysproc("USER32.DLL", "RegisterWindowMessageA")) != NULL) g_xmsg = rwm("KXXWND_SETLONG");
    return g_xmsg;
}
static BOOL x_open(void)
{
    HANDLE m;
    if (g_x && g_xm && g_xmsg) return TRUE;
    if (!g_xm) g_xm = CreateMutexA(NULL, FALSE, "KXXWND_LOCK");
    if (!g_x && (m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(XREQ), "KXXWND_REQ")) != NULL)
        g_x = (XREQ *)MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0);      /* the handle is kept for the process' life */
    return g_x && g_xm && x_msg();
}

/* kexnt's DefWindowProcA/W (gdiguard_ext.c), registered messages only: in the owner's thread. TRUE = it was our message. */
int kex_xwnd_defproc(HWND w, UINT m, WPARAM wp)
{
    typedef LONG (WINAPI *T_S)(HWND, int, LONG); T_S swl;
    if (m != x_msg() || !x_open()) return 0;
    if ((LONG)wp == g_x->seq && g_x->hwnd == (DWORD)(ULONG_PTR)w && !g_x->done &&
        ((swl = (T_S)(void *)kex_prev_impl("USER32.DLL", "SetWindowLongA")) != NULL ||           /* KernelEx's: it keeps a window's Unicode mark */
         (swl = (T_S)(void *)kex_sysproc("USER32.DLL", "SetWindowLongA")) != NULL)) {
        SetLastError(0);
        g_x->old = swl(w, g_x->index, g_x->value); g_x->err = GetLastError();
        g_x->done = 1;
    }
    return 1;
}

static BOOL has_kexnt(DWORD pid)
{
    MODULEENTRY32 e; BOOL ok, r = FALSE; HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid);
    if (s == INVALID_HANDLE_VALUE) return FALSE;
    e.dwSize = sizeof(e);
    for (ok = Module32First(s, &e); ok && !r; ok = Module32Next(s, &e)) r = !lstrcmpiA(e.szModule, "KEXNT.DLL");
    CloseHandle(s);
    return r;
}

/* SetWindowLongA/W (gdiguard_ext.c kexg_dispatch): args = window, index, value. TRUE = answered here. */
int kex_xwnd_setlong(const DWORD *args, DWORD *ret)
{
    typedef DWORD (WINAPI *T_G)(HWND, DWORD *);
    typedef LRESULT (WINAPI *T_M)(HWND, UINT, WPARAM, LPARAM, UINT, UINT, DWORD_PTR *);
    static T_G gwt; static T_M smt;
    DWORD pid = 0, le = GetLastError(), w; DWORD_PTR res; HWND hw; int done = 0; LONG old = 0; DWORD err = 0;
    if (!args || (LONG)args[1] == GWL_WNDPROC || !args[0]) return 0;
    hw = (HWND)(ULONG_PTR)args[0];
    if (!gwt) gwt = (T_G)(void *)kex_sysproc("USER32.DLL", "GetWindowThreadProcessId");
    if (!gwt || !gwt(hw, &pid) || pid == GetCurrentProcessId()) { SetLastError(le); return 0; }
    if (!smt) smt = (T_M)(void *)kex_sysproc("USER32.DLL", "SendMessageTimeoutA");
    if (!smt || !has_kexnt(pid) || !x_open()) { SetLastError(le); return 0; }
    w = WaitForSingleObject(g_xm, 10000);
    if (w != WAIT_OBJECT_0 && w != WAIT_ABANDONED) { SetLastError(le); return 0; }
    g_x->hwnd = args[0]; g_x->index = (LONG)args[1]; g_x->value = (LONG)args[2]; g_x->done = 0;
    InterlockedIncrement((LONG *)&g_x->seq);
    smt(hw, g_xmsg, (WPARAM)g_x->seq, 0, SMTO_NORMAL, 10000, &res);
    done = g_x->done; old = g_x->old; err = g_x->err;
    InterlockedIncrement((LONG *)&g_x->seq);              /* a message still under way after the time limit does nothing */
    ReleaseMutex(g_xm);
    { static LONG n; if (InterlockedIncrement(&n) <= 20) kex_crashnote(done ? "SetWindowLong on another process' window: done by its owner, as on NT (window, index, value, old)"
                                                                            : "SetWindowLong on another process' window: its owner did not take it, Windows 98's answer (window, index, value, -)", args[0], args[1], args[2], (DWORD)old); }
    if (!done) { SetLastError(le); return 0; }
    SetLastError(err ? err : le);
    *ret = (DWORD)old;
    return 1;
}
