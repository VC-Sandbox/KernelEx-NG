/*
 * xwnd_ext.c - SetWindowLong(GWL_STYLE / GWL_EXSTYLE) on another process' window (build NEXT).
 *
 * Windows 98's SetWindowLong does nothing for a window of another process and returns 0 without an error, for every index
 * (probe probes/xwnd.c; SetParent, SetWindowPos, ShowWindow and UpdateWindow do work across processes). NT changes it.
 * Office 2010's Protected View needs the style: the main process makes the window of its sandboxed process a child (GWL_STYLE
 * with WS_CHILD, then SetParent) and takes the 0 as a failure - "There is not enough memory or disk space to complete
 * the operation". No program was seen that needs another index, so only the two styles are answered; user data, extra
 * bytes, the window procedure and the rest keep Windows 98's answer.
 *
 * Neither AttachThreadInput nor 16-bit USER's own SetWindowLong gets around it, and a WH_CALLWNDPROC hook on the owner's thread is not
 * called for a message from another process (all measured). So the owner makes the change itself: it is sent one registered
 * message, its window procedure passes that on to DefWindowProc as every unknown message, and DefWindowProc is kexnt's in a program
 * kexnt serves. The owner gets its WM_STYLECHANGING / WM_STYLECHANGED as on NT.
 *
 * Who is asked: kexnt.dll is loaded in Windows 98's own programs too, so its presence says nothing. A process that the gate
 * counts as modern (gate_ext.c) and in which kexnt's DefWindowProc has run makes a named event with its process id; Windows removes it
 * with the process, however that ends. Without it no message is sent. A window whose procedure drops unknown messages keeps
 * Windows 98's answer.
 *
 * Requests: a table of slots in a shared section, no lock. A slot belongs to the process whose id is in it (claimed and given back by
 * compare-and-exchange). One 32-bit word per slot holds the phase and a generation number and changes the same way; the message
 * carries slot and generation.
 *     IDLE -> POSTED -> TAKEN (the owner is at it) -> DONE -> IDLE
 * The owner takes a request only out of POSTED of the message's generation, and answers it only out of TAKEN of the same one. A
 * caller whose time is up withdraws a POSTED request (a late owner then finds nothing to do: nothing is changed); a TAKEN one
 * becomes LEFT and is given back by the owner when it is through, so a late owner never writes into somebody else's request.
 * Parallel, mutual and nested calls each have a slot of their own. When no slot is free, those of processes that ended are taken
 * back (one of a thread that was killed only when its process ends); a table that stays full means Windows 98's answer.
 *
 * Integrity (KexNG\SandboxEnforce=1): as NT's UIPI, a caller of lower integrity than the owner is refused (0, ERROR_ACCESS_DENIED),
 * compared by the processes' tokens in token_ext.c. It is checked in the caller and again in the owner before the change. NOT
 * covered: the owner knows the caller only from the slot, and shared sections have no protection against code that writes to them
 * directly on Windows 98 - code that forges a slot, instead of calling SetWindowLong, gets past it. Such code can as well send
 * the window any other message, which kexnt does not filter by integrity. A job's window restriction (uilimit_ext.c) comes first.
 */
#include "kexnt_common.h"
FARPROC kex_sysproc(const char *dll, const char *name); FARPROC kex_prev_impl(const char *dll, const char *name);
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
BOOL kex_gate_modern(void);                              /* gate_ext.c */
BOOL kex_tok_window_ok(DWORD caller, DWORD owner);       /* token_ext.c: integrity of two processes (real ids) */

#define NREQ     64
#define XLIMIT   3000                                    /* ms a caller waits for the owner: twice what PowerPoint 2010 needed on a very slow PC (ARCHITECTURE.md) */
enum { P_IDLE, P_POSTED, P_TAKEN, P_DONE, P_LEFT };
#define PHASE(s) ((s) & 7)
#define WITH(s, p) (((s) & ~7L) | (p))
typedef struct { volatile LONG st, caller; DWORD owner, hwnd; LONG index, value, old; DWORD err; } XREQ;   /* shared by all processes */
static XREQ *volatile g_x; static UINT g_xmsg; static volatile LONG g_served;

/* c = whose slot it was, known before the phase went back to IDLE: read afterwards it could already be the next claimer's */
static void give_back(XREQ *q, LONG c) { InterlockedCompareExchange((LONG *)&q->caller, 0, c); }
static BOOL swap(XREQ *q, LONG from, LONG to) { return InterlockedCompareExchange((LONG *)&q->st, to, from) == from; }
static UINT x_msg(void)
{
    typedef UINT (WINAPI *T_R)(LPCSTR); T_R rwm;
    if (!g_xmsg && (rwm = (T_R)(void *)kex_sysproc("USER32.DLL", "RegisterWindowMessageA")) != NULL) g_xmsg = rwm("KXXWND_SETSTYLE");
    return g_xmsg;
}
static XREQ *x_open(void)
{
    HANDLE m; XREQ *v;
    if (g_x) return g_x;
    if ((m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, NREQ * sizeof(XREQ), "KXXWND_SLOTS")) == NULL) return NULL;
    v = (XREQ *)MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    if (!v || InterlockedCompareExchange((LONG *)&g_x, (LONG)(ULONG_PTR)v, 0) != 0) { if (v) UnmapViewOfFile(v); CloseHandle(m); }   /* else kept for the process' life */
    return g_x;
}
static void x_name(char *b, DWORD pid) { static const char h[] = "0123456789ABCDEF"; int i; lstrcpyA(b, "KXXWND_SERVED_"); for (i = 0; i < 8; i++) b[14 + i] = h[(pid >> (28 - 4 * i)) & 15]; b[22] = 0; }

/* kexnt's DefWindowProcA/W (gdiguard_ext.c), first call in this process: from now on its windows can be asked */
void kex_xwnd_serve(void)
{
    char n[24]; DWORD le;
    if (g_served || InterlockedExchange((LONG *)&g_served, 1)) return;
    le = GetLastError();
    if (kex_gate_modern()) { x_name(n, GetCurrentProcessId()); CreateEventA(NULL, TRUE, FALSE, n); }     /* the handle is kept for the process' life */
    SetLastError(le);
}
static BOOL is_served(DWORD pid)
{
    char n[24]; HANDLE h;
    x_name(n, pid);
    if (!(h = OpenEventA(SYNCHRONIZE, FALSE, n))) return FALSE;
    CloseHandle(h);
    return TRUE;
}

/* kexnt's DefWindowProcA/W, registered messages only: in the owner's thread. TRUE = it was our message. */
int kex_xwnd_defproc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    typedef LONG (WINAPI *T_S)(HWND, int, LONG); T_S swl; XREQ *t, *q; LONG s = (LONG)lp, index, value, old = 0; DWORD caller, err = 0;
    if (m != x_msg()) return 0;
    if (wp >= NREQ || PHASE(s) != P_POSTED || !(t = x_open())) return 1;
    q = &t[wp];
    if (q->st != s || q->hwnd != (DWORD)(ULONG_PTR)w) return 1;
    caller = (DWORD)q->caller; index = q->index; value = q->value;
    if (index != GWL_STYLE && index != GWL_EXSTYLE) return 1;
    if ((swl = (T_S)(void *)kex_prev_impl("USER32.DLL", "SetWindowLongA")) == NULL &&           /* KernelEx's: it keeps a window's Unicode mark */
        (swl = (T_S)(void *)kex_sysproc("USER32.DLL", "SetWindowLongA")) == NULL) return 1;
    if (!swap(q, s, WITH(s, P_TAKEN))) return 1;         /* withdrawn meanwhile; if not, the values read above are this request's */
    if (!kex_tok_window_ok(caller, GetCurrentProcessId())) err = ERROR_ACCESS_DENIED;
    else old = swl(w, index, value);                     /* its own window: this does not fail (an old value of 0 is no error, whatever GetLastError says) */
    q->old = old; q->err = err;                          /* TAKEN or LEFT: the slot is still this request's */
    if (!swap(q, WITH(s, P_TAKEN), WITH(s, P_DONE))) { if (swap(q, WITH(s, P_LEFT), WITH(s, P_IDLE))) give_back(q, (LONG)caller); }
    return 1;
}

static BOOL ended(DWORD pid)
{
    HANDLE h; DWORD w;
    if (pid == GetCurrentProcessId()) return FALSE;
    if (!(h = OpenProcess(SYNCHRONIZE, FALSE, pid))) return TRUE;
    w = WaitForSingleObject(h, 0); CloseHandle(h);
    return w == WAIT_OBJECT_0;
}
/* a slot of our own in phase IDLE of a new generation (*st), or NULL. A process id used again only delays taking a slot back. */
static XREQ *claim(XREQ *t, LONG *st)
{
    int pass, i; LONG s, n, c, me = (LONG)GetCurrentProcessId(); XREQ *q;
    for (pass = 0; pass < 2; pass++)
        for (i = 0; i < NREQ; i++) {
            q = &t[i]; c = q->caller;
            if (c) {
                if (!pass) continue;
                s = q->st;
                if (PHASE(s) == P_LEFT && ended(q->owner)) { if (swap(q, s, WITH(s, P_IDLE))) give_back(q, c); if ((c = q->caller) != 0) continue; }   /* what the owner would have done */
                else if (!ended((DWORD)c) || (PHASE(s) == P_TAKEN && !ended(q->owner)) || PHASE(s) == P_LEFT) continue;
            }
            if (InterlockedCompareExchange((LONG *)&q->caller, me, c) != c || c == me) continue;
            for (;;) {                                   /* ours; a dead caller's message may still reach its owner */
                s = q->st; n = WITH((s ? s : (LONG)(GetTickCount() << 3)) + 8, P_IDLE);
                if (PHASE(s) == P_TAKEN && !ended(q->owner)) { if (swap(q, s, WITH(s, P_LEFT))) break; continue; }
                if (swap(q, s, n)) { *st = n; return q; }
            }
        }
    return NULL;
}

/* SetWindowLongA/W (gdiguard_ext.c kexg_dispatch): args = window, index, value. TRUE = answered here. */
int kex_xwnd_setlong(const DWORD *args, DWORD *ret)
{
    typedef DWORD (WINAPI *T_G)(HWND, DWORD *);
    typedef LRESULT (WINAPI *T_M)(HWND, UINT, WPARAM, LPARAM, UINT, UINT, DWORD_PTR *);
    static T_G gwt; static T_M smt;
    DWORD pid = 0, le = GetLastError(), me = GetCurrentProcessId(), t0; DWORD_PTR res; HWND hw; XREQ *t, *q; LONG s, old = 0; DWORD err = 0; int done = 0;
    if (!args || !args[0] || ((LONG)args[1] != GWL_STYLE && (LONG)args[1] != GWL_EXSTYLE)) return 0;
    hw = (HWND)(ULONG_PTR)args[0];
    if (!gwt) gwt = (T_G)(void *)kex_sysproc("USER32.DLL", "GetWindowThreadProcessId");
    if (!gwt || !gwt(hw, &pid) || !pid || pid == me) { SetLastError(le); return 0; }
    if (!kex_tok_window_ok(me, pid)) {
        static LONG n; if (InterlockedIncrement(&n) <= 20) kex_crashnote("--- sandbox: SetWindowLong on a window of higher integrity denied (window, index, value, owner)", args[0], args[1], args[2], pid);
        SetLastError(ERROR_ACCESS_DENIED); *ret = 0; return 1;
    }
    if (!smt) smt = (T_M)(void *)kex_sysproc("USER32.DLL", "SendMessageTimeoutA");
    if (!smt || !x_msg() || !is_served(pid) || !(t = x_open()) || !(q = claim(t, &s))) { SetLastError(le); return 0; }
    q->owner = pid; q->hwnd = args[0]; q->index = (LONG)args[1]; q->value = (LONG)args[2];
    s = WITH(s, P_POSTED); InterlockedExchange((LONG *)&q->st, s);
    t0 = GetTickCount();
    smt(hw, g_xmsg, (WPARAM)(q - t), (LPARAM)s, SMTO_NORMAL | SMTO_ABORTIFHUNG, XLIMIT, &res);     /* NORMAL: messages sent to this thread are served meanwhile */
    t0 = GetTickCount() - t0;
    if (swap(q, s, WITH(s, P_IDLE))) give_back(q, (LONG)me);       /* withdrawn */
    else if (!swap(q, WITH(s, P_TAKEN), WITH(s, P_LEFT))) {                                        /* not left to the owner either: answered */
        old = q->old; err = q->err; done = 1;
        swap(q, WITH(s, P_DONE), WITH(s, P_IDLE)); give_back(q, (LONG)me);
    }
    { static LONG n; if (InterlockedIncrement(&n) <= 20) kex_crashnote(done ? "SetWindowLong on another process' window: done by its owner, as on NT (window, index, value, ms)"
                                                                            : "SetWindowLong on another process' window: its owner did not take it, Windows 98's answer (window, index, value, ms)", args[0], args[1], args[2], t0); }
    if (!done) { SetLastError(le); return 0; }
    SetLastError(err ? err : le);
    *ret = (DWORD)old;
    return 1;
}
