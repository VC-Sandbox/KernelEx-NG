/* rawinput_ext.c - raw mouse input (USER32, Windows XP) for modern programs, made from the Windows 98 cursor.
 *
 * GLFW 3.3 (LWJGL 3: Minecraft 1.13 and later) turns raw motion on while the cursor is captured and from then on ignores
 * WM_MOUSEMOVE; KernelEx had only failing stand-ins for these functions, so the view never turned.
 *
 * Windows 98 has no raw input. What it has is the cursor position, which the mouse interrupt updates at once. So relative motion =
 * how far the cursor moved since the last look, minus what the program itself moved it:
 *   - raw_sample() compares GetCursorPos with the last known position and sends the difference as WM_INPUT. It runs when a hooked
 *     thread takes a mouse message (so motion stands before the click that follows it) and every 10 ms in a small thread (the
 *     cursor is over another window, or RIDEV_INPUTSINK in the background).
 *   - SetCursorPos and ClipCursor of the program (gdiguard_ext.c calls kex_raw_move_begin / _end around them) first collect
 *     the motion made so far and then set the last known position to where the call put the cursor: a jump is never motion,
 *     and recentring loses nothing. The position in a mouse message is not used: it can be older than the jump.
 *   - buttons and the wheel come from a WH_GETMESSAGE hook on the threads concerned (in-process, those threads only). It is also
 *     what takes the legacy messages away for RIDEV_NOLEGACY (they become WM_NULL).
 *   - motion the program has not fetched yet is added up in one WM_INPUT, so a slow program gets a few big steps instead of a
 *     queue that never empties.
 * Limits: the motion is in pixels, after Windows' pointer acceleration, and ends where the cursor stops (screen or clip edge)
 * unless the program recentres it; a cursor moved by another program counts as motion; in the background (sink) there is
 * no wheel; a thread that only ever takes WM_INPUT out of its queue gets motion but no buttons.
 * Keyboard and other HID registrations fail with ERROR_CALL_NOT_IMPLEMENTED, as before: nothing would ever be delivered.
 * Only programs built for newer Windows reach this file (gate_ext.c), and nothing runs before a successful registration. */
#include "kexnt_common.h"

void kex_trace(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
FARPROC kex_prev_impl(const char *dll, const char *name);                       /* gdiguard_ext.c */
BOOL KEXAPI kex_PeekMessageA(LPMSG m, HWND w, UINT a1, UINT a2, UINT r);

#define FAILED_UINT ((UINT)-1)
#define MOUSE_DEV   ((HANDLE)(ULONG_PTR)0x00010001UL)    /* the one device: "the system mouse" */
#define NRING       512
#define STALE_MS    100                                  /* unread motion is added to for this long, then a new WM_INPUT is sent */
#define NHOOK       16
#define F_MODE      0x00F0u                              /* RIDEV_EXCLUDE / PAGEONLY / NOLEGACY are values, not bits */
#define F_SINK      (RIDEV_INPUTSINK | 0x1000u /* RIDEV_EXINPUTSINK */)
#define F_DEVNOTIFY 0x2000u

typedef struct { DWORD h; HWND to; DWORD born; BYTE code, taken, posted, pad; RAWINPUT ri; } RSLOT;

volatile LONG kex_raw_on;                                /* the mouse is registered (read by gdiguard_ext.c) */
static volatile LONG g_lk;                               /* never held across a USER32 call */
static HWND g_to; static DWORD g_fl;                     /* the registration */
static POINT g_last; static LONG g_cx, g_cy;             /* known position; motion collected but not sent yet */
static LONG g_epoch, g_busy;                             /* g_last changed; a SetCursorPos / ClipCursor is running */
static LONG g_sw, g_sh;                                  /* screen size: a mode change moves the cursor */
static volatile LONG g_gen;                              /* poll thread generation */
static int g_down, g_bypoll, g_back;                     /* physical buttons: 1 left, 2 right, 4 middle; state set by the poll thread; it is looking */
static RSLOT *g_ring; static DWORD g_seq; static int g_open = -1;
static struct { volatile LONG tid; HHOOK hk; } g_hk[NHOOK];

static struct {
    BOOL (WINAPI *pos)(LPPOINT); SHORT (WINAPI *key)(int); HWND (WINAPI *fg)(void); DWORD (WINAPI *tid)(HWND, LPDWORD);
    BOOL (WINAPI *post)(HWND, UINT, WPARAM, LPARAM); BOOL (WINAPI *isw)(HWND); BOOL (WINAPI *clip)(LPRECT); int (WINAPI *metric)(int);
    HHOOK (WINAPI *hook)(int, HOOKPROC, HINSTANCE, DWORD); BOOL (WINAPI *unhook)(HHOOK); LRESULT (WINAPI *next)(HHOOK, int, WPARAM, LPARAM);
    HWND (WINAPI *focus)(void); void (WINAPI *quit)(int);
    BOOL (WINAPI *gui)(DWORD, PGUITHREADINFO);           /* Windows 98 / NT 4 SP3; may be missing */
} U;
static BOOL u32(void)
{
#define S(f, n) (U.f || (U.f = (void *)kex_sysproc("USER32.DLL", n)) != NULL)
#define P(f, n) (U.f || (U.f = (void *)kex_prev_impl("USER32.DLL", n)) != NULL)   /* KernelEx's own: no 16-bit thunk */
    if (!U.gui) U.gui = (void *)kex_sysproc("USER32.DLL", "GetGUIThreadInfo");
    return P(pos, "GetCursorPos") && P(key, "GetAsyncKeyState") && S(fg, "GetForegroundWindow") && S(tid, "GetWindowThreadProcessId") &&
           S(post, "PostMessageA") && S(isw, "IsWindow") && S(clip, "GetClipCursor") && S(metric, "GetSystemMetrics") &&
           S(hook, "SetWindowsHookExA") && S(unhook, "UnhookWindowsHookEx") && S(next, "CallNextHookEx") && S(focus, "GetFocus") &&
           S(quit, "PostQuitMessage");
#undef S
#undef P
}
static void lock(void) { kex_spin_acquire(&g_lk); }
static void unlock(void) { InterlockedExchange((LONG *)&g_lk, 0); }

/* ---- where input goes ---- */
static BOOL ours(HWND fg) { DWORD pid = 0; return fg && U.tid(fg, &pid) && pid == GetCurrentProcessId(); }
static HWND route(BYTE *code)
{
    HWND fg = U.fg(), to = g_to; DWORD t;
    if (!ours(fg)) { *code = RIM_INPUTSINK; return (g_fl & F_SINK) ? to : NULL; }
    *code = RIM_INPUT;
    if (to) return to;
    t = U.tid(fg, NULL);                                 /* no target: the window with the keyboard focus */
    if (t == GetCurrentThreadId()) to = U.focus();
    else if (U.gui) { GUITHREADINFO gi; memset(&gi, 0, sizeof gi); gi.cbSize = sizeof gi; if (U.gui(t, &gi)) to = gi.hwndFocus; }
    return to ? to : fg;
}

/* ---- the events ---- (lock held) returns the new handle to post, 0 = added to one that is still unread */
static DWORD put(HWND to, BYTE code, LONG dx, LONG dy, USHORT btn, USHORT data)
{
    RSLOT *s; DWORD now = GetTickCount();
    if (!btn && g_open >= 0) {
        s = &g_ring[g_open];
        if (s->h && !s->taken && s->to == to && s->code == code && (!s->posted || now - s->born < STALE_MS)) {
            s->ri.data.mouse.lLastX += dx; s->ri.data.mouse.lLastY += dy;
            return 0;
        }
    }
    g_seq = (g_seq + 1) & 0x00FFFFFFUL;
    s = &g_ring[g_seq % NRING];
    memset(s, 0, sizeof *s);
    s->h = 0x01000000UL | g_seq; s->to = to; s->born = now; s->code = code;
    s->ri.header.dwType = RIM_TYPEMOUSE; s->ri.header.dwSize = sizeof(RAWINPUT);
    s->ri.header.hDevice = MOUSE_DEV; s->ri.header.wParam = code;
    s->ri.data.mouse.usFlags = MOUSE_MOVE_RELATIVE;
    s->ri.data.mouse.usButtonFlags = btn; s->ri.data.mouse.usButtonData = data;
    s->ri.data.mouse.lLastX = dx; s->ri.data.mouse.lLastY = dy;
    g_open = btn ? -1 : (int)(g_seq % NRING);            /* later motion must not go before a click */
    return s->h;
}
static void hook_thread(DWORD tid);
static void post(DWORD h, HWND to, BYTE code)
{
    RSLOT *s = &g_ring[(h & 0x00FFFFFFUL) % NRING]; BOOL ok;
    hook_thread(U.tid(to, NULL));
    ok = U.post(to, WM_INPUT, code, (LPARAM)h);
    if (!ok) ok = U.isw(to) ? FALSE : 2;
    lock();
    if (s->h == h) {
        s->posted = 1;
        if (ok != TRUE) {                                /* queue full: the motion goes with the next one; window gone: nowhere */
            if (!ok && !s->ri.data.mouse.usButtonFlags) { g_cx += s->ri.data.mouse.lLastX; g_cy += s->ri.data.mouse.lLastY; }
            s->h = 0;
        }
    }
    unlock();
}

/* where a cursor at *p would stand inside the clip rectangle (the whole screen when there is none) */
static void clamp(POINT *p, const RECT *r)
{
    if (r->right <= r->left || r->bottom <= r->top) return;
    if (p->x >= r->right) p->x = r->right - 1;
    if (p->x < r->left) p->x = r->left;
    if (p->y >= r->bottom) p->y = r->bottom - 1;
    if (p->y < r->top) p->y = r->top;
}
/* mine: called inside this thread's own SetCursorPos / ClipCursor */
static void raw_sample(int mine)
{
    int n;
    for (n = 0; n < 50; n++) {
        POINT p, q, base; LONG e, sw, sh, dx, dy; RECT rc; HWND to; BYTE code; DWORD h = 0; BOOL idle;
        lock();
        if (!kex_raw_on || (g_busy && !mine)) { unlock(); return; }
        e = g_epoch; base = g_last; idle = !g_cx && !g_cy;
        unlock();
        if (!U.pos(&p)) return;
        if (p.x == base.x && p.y == base.y && idle) return;
        q = p; sw = U.metric(SM_CXSCREEN); sh = U.metric(SM_CYSCREEN);
        if (sw != g_sw || sh != g_sh) base = p;          /* the display mode changed and with it the cursor's place */
        else if (U.clip(&rc)) { clamp(&base, &rc); clamp(&q, &rc); }   /* pulled into a new clip rectangle, now or later: no motion either */
        to = route(&code);
        lock();
        if (!kex_raw_on || g_epoch != e) { unlock(); continue; }   /* another thread looked, or moved it, meanwhile */
        g_epoch++; g_last = p; g_sw = sw; g_sh = sh;
        dx = q.x - base.x + g_cx; dy = q.y - base.y + g_cy; g_cx = g_cy = 0;
        if (to && (dx || dy)) h = put(to, code, dx, dy, 0, 0);
        unlock();
        if (h) post(h, to, code);
        return;
    }
}
static void button(USHORT btn, USHORT data)
{
    BYTE code; HWND to = route(&code); DWORD h;
    if (!to) return;
    lock(); h = kex_raw_on ? put(to, code, 0, 0, btn, data) : 0; unlock();
    if (h) post(h, to, code);
}

/* around the program's own SetCursorPos / ClipCursor (gdiguard_ext.c) */
int kex_raw_move_begin(void)
{
    POINT p; DWORD le = GetLastError();
    lock();
    if (!kex_raw_on) { unlock(); return 0; }
    g_busy++; unlock();
    raw_sample(1);
    if (U.pos(&p)) {                                     /* what came while that was being sent; next, at once, the call itself */
        lock(); g_cx += p.x - g_last.x; g_cy += p.y - g_last.y; g_last = p; g_epoch++; unlock();
    }
    SetLastError(le);
    return 1;
}
static LONG dist(const POINT *a, const POINT *b) { LONG x = a->x - b->x, y = a->y - b->y; return (x < 0 ? -x : x) + (y < 0 ? -y : y); }
void kex_raw_move_end(BOOL ok, const POINT *want /* NULL: ClipCursor */)
{
    POINT p, c[3]; RECT rc; int i, b = 0; DWORD le = GetLastError();
    if (ok && U.pos(&p)) {
        /* the place asked for, held inside the screen or inside the clip rectangle - whichever this implementation of
         * SetCursorPos did is the one nearest to the cursor; what is left over is motion of the last microseconds */
        c[0] = c[1] = c[2] = want ? *want : g_last;
        rc.left = rc.top = 0; rc.right = U.metric(SM_CXSCREEN); rc.bottom = U.metric(SM_CYSCREEN);
        clamp(&c[1], &rc);
        if (U.clip(&rc)) clamp(&c[2], &rc);
        for (i = 1; i < 3; i++) if (dist(&c[i], &p) < dist(&c[b], &p)) b = i;
        lock(); g_last = c[b]; g_epoch++; unlock();
    }
    lock(); if (g_busy > 0) g_busy--; unlock();
    SetLastError(le);
}

/* ---- buttons, wheel, RIDEV_NOLEGACY ---- */
static HHOOK my_hook(void)
{
    LONG t = (LONG)GetCurrentThreadId(); int i;
    for (i = 0; i < NHOOK; i++) if (g_hk[i].tid == t) return g_hk[i].hk;
    return NULL;
}
static void legacy_message(MSG *m, BOOL removed)
{
    static const USHORT ev[3][2] = { { RI_MOUSE_LEFT_BUTTON_DOWN, RI_MOUSE_LEFT_BUTTON_UP }, { RI_MOUSE_RIGHT_BUTTON_DOWN, RI_MOUSE_RIGHT_BUTTON_UP },
                                     { RI_MOUSE_MIDDLE_BUTTON_DOWN, RI_MOUSE_MIDDLE_BUTTON_UP } };
    UINT k = m->message;
    if (k >= WM_NCMOUSEMOVE && k <= 0x00A9 /* WM_NCMBUTTONDBLCLK */) k += WM_MOUSEMOVE - WM_NCMOUSEMOVE;
    if (k < WM_MOUSEMOVE || k > WM_MOUSEWHEEL) return;
    raw_sample(0);
    if (removed && k == WM_MOUSEWHEEL) button(RI_MOUSE_WHEEL, HIWORD(m->wParam));
    else if (removed && k != WM_MOUSEMOVE) {
        int b = (int)(k - WM_LBUTTONDOWN) / 3, up = (k - WM_LBUTTONDOWN) % 3 == 1, bit;   /* down, up, double click = down */
        if (b < 2 && U.metric(SM_SWAPBUTTON)) b = 1 - b;  /* raw input names the physical button */
        bit = 1 << b;
        /* not again what the poll thread has reported (the click that brought our window to the front) */
        if (!(g_bypoll & bit) || up != !(g_down & bit)) button(ev[b][up], 0);
        lock(); if (up) g_down &= ~bit; else g_down |= bit; g_bypoll &= ~bit; unlock();
    }
    if ((g_fl & F_MODE) == RIDEV_NOLEGACY) { m->message = WM_NULL; m->wParam = 0; m->lParam = 0; }
}
static LRESULT CALLBACK msg_hook(int code, WPARAM wp, LPARAM lp)
{
    if (code == HC_ACTION && lp && kex_raw_on) {
        DWORD le = GetLastError();
        legacy_message((MSG *)lp, (wp & PM_REMOVE) != 0);
        SetLastError(le);
    }
    return U.next(my_hook(), code, wp, lp);
}
static void hook_thread(DWORD tid)
{
    int i;
    if (!tid) return;
    for (i = 0; i < NHOOK; i++) if (g_hk[i].tid == (LONG)tid) return;
    lock();
    for (i = 0; i < NHOOK; i++) if (g_hk[i].tid == (LONG)tid) { unlock(); return; }
    for (i = 0; i < NHOOK; i++) if (!g_hk[i].tid) { g_hk[i].hk = NULL; g_hk[i].tid = (LONG)tid; break; }
    unlock();
    if (i == NHOOK) return;
    g_hk[i].hk = U.hook(WH_GETMESSAGE, msg_hook, NULL, tid);
    if (!g_hk[i].hk) { kex_trace("raw input: no message hook on thread (id, error)", tid, GetLastError(), 0, 0); g_hk[i].tid = 0; }
}
static void unhook_all(void)
{
    int i;
    for (i = 0; i < NHOOK; i++) if (g_hk[i].tid) { HHOOK h = g_hk[i].hk; g_hk[i].hk = NULL; g_hk[i].tid = 0; if (h) U.unhook(h); }
}
void kex_raw_thread_detach(void)                          /* kexnt.c: Windows removes the hook, the thread id may come back */
{
    LONG t = (LONG)GetCurrentThreadId(); int i;
    if (g_ring) for (i = 0; i < NHOOK; i++) if (g_hk[i].tid == t) { g_hk[i].hk = NULL; g_hk[i].tid = 0; }
}

/* RIDEV_INPUTSINK while another program is in front: its messages are not ours to see, the button state is */
static void background_buttons(void)
{
    static const struct { int vk; USHORT dn, up; } B[3] = { { VK_LBUTTON, RI_MOUSE_LEFT_BUTTON_DOWN, RI_MOUSE_LEFT_BUTTON_UP },
        { VK_RBUTTON, RI_MOUSE_RIGHT_BUTTON_DOWN, RI_MOUSE_RIGHT_BUTTON_UP }, { VK_MBUTTON, RI_MOUSE_MIDDLE_BUTTON_DOWN, RI_MOUSE_MIDDLE_BUTTON_UP } };
    int i, first = !g_back;                                /* "pressed since the last look" counts from the second look on */
    if (ours(U.fg())) { g_back = 0; return; }
    g_back = 1;
    for (i = 0; i < 3; i++) {
        int k = U.key(B[i].vk), dn = k < 0, was = (g_down >> i) & 1;
        if (dn != was) { lock(); g_down ^= 1 << i; g_bypoll |= 1 << i; unlock(); button(dn ? B[i].dn : B[i].up, 0); }
        else if (!dn && (k & 1) && !first) { button(B[i].dn, 0); button(B[i].up, 0); }     /* down and up between two looks */
    }
}
static DWORD WINAPI poll(LPVOID gen)
{
    while (kex_raw_on && g_gen == (LONG)(LONG_PTR)gen) {
        raw_sample(0);
        if (g_fl & F_SINK) background_buttons();
        Sleep(10);
    }
    return 0;
}

/* ---- registration ---- */
static BOOL mouse_on(const RAWINPUTDEVICE *d)
{
    HANDLE th; DWORD id; int i, dn = 0; LONG gen, sw, sh; POINT p;
    if (!g_ring) {
        RSLOT *r = (RSLOT *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, NRING * sizeof(RSLOT));
        if (!r) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        lock(); if (!g_ring) { g_ring = r; r = NULL; } unlock();
        if (r) HeapFree(GetProcessHeap(), 0, r);
    }
    if (kex_raw_on) { raw_sample(0); lock(); g_to = d->hwndTarget; g_fl = d->dwFlags; unlock(); }   /* registered again: replaced */
    else {
        if (!U.pos(&p)) return FALSE;
        sw = U.metric(SM_CXSCREEN); sh = U.metric(SM_CYSCREEN);
        for (i = 0; i < 3; i++) if (U.key(i == 0 ? VK_LBUTTON : i == 1 ? VK_RBUTTON : VK_MBUTTON) < 0) dn |= 1 << i;
        lock();
        g_to = d->hwndTarget; g_fl = d->dwFlags; g_last = p; g_cx = g_cy = 0; g_busy = 0; g_epoch++; g_down = dn; g_bypoll = g_back = 0;
        g_open = -1; g_sw = sw; g_sh = sh;
        gen = ++g_gen; kex_raw_on = 1;
        unlock();
        th = CreateThread(NULL, 0x10000, poll, (LPVOID)(LONG_PTR)gen, 0, &id);
        if (!th) { id = GetLastError(); kex_raw_on = 0; SetLastError(id); return FALSE; }
        CloseHandle(th);
    }
    hook_thread(d->hwndTarget ? U.tid(d->hwndTarget, NULL) : GetCurrentThreadId());
    if (d->dwFlags & F_DEVNOTIFY) {                       /* NT announces the devices that are there already */
        BYTE code; HWND to = d->hwndTarget ? d->hwndTarget : route(&code);
        if (to) U.post(to, 0x00FE /* WM_INPUT_DEVICE_CHANGE */, 1 /* GIDC_ARRIVAL */, (LPARAM)MOUSE_DEV);
    }
    return TRUE;
}
static void mouse_off(void)
{
    if (!kex_raw_on) return;
    raw_sample(0);
    lock(); kex_raw_on = 0; g_gen++; g_to = NULL; g_fl = 0; unlock();
    unhook_all();
}
BOOL KEXAPI kex_RegisterRawInputDevices(const RAWINPUTDEVICE *d, UINT n, UINT cb)
{
    UINT i; DWORD pid;
    if (!d || !n || cb != sizeof(RAWINPUTDEVICE) || n > 0x1000 || IsBadReadPtr(d, n * cb)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!u32()) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    for (i = 0; i < n; i++) {                             /* all or nothing */
        BOOL mouse = d[i].usUsagePage == 1 && d[i].usUsage == 2; DWORD f = d[i].dwFlags, m = f & F_MODE;
        if (f & RIDEV_REMOVE) {
            if (d[i].hwndTarget) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
            continue;
        }
        if (((f & F_SINK) && !d[i].hwndTarget) || (m && m != RIDEV_NOLEGACY && m != RIDEV_EXCLUDE && m != RIDEV_PAGEONLY)) {
            SetLastError(ERROR_INVALID_PARAMETER); return FALSE;
        }
        if (d[i].hwndTarget && (!U.isw(d[i].hwndTarget) || !U.tid(d[i].hwndTarget, &pid) || pid != GetCurrentProcessId())) {
            SetLastError(ERROR_INVALID_WINDOW_HANDLE); return FALSE;
        }
        if (!mouse || m == RIDEV_EXCLUDE || m == RIDEV_PAGEONLY) {
            kex_trace("RegisterRawInputDevices: only the mouse can be served on Windows 98 - refused (page, usage, flags)", d[i].usUsagePage, d[i].usUsage, f, 0);
            SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE;
        }
        if ((f & ~(DWORD)(F_MODE | F_SINK | RIDEV_CAPTUREMOUSE | F_DEVNOTIFY)) || ((f & RIDEV_CAPTUREMOUSE) && m != RIDEV_NOLEGACY)) {
            SetLastError(ERROR_INVALID_FLAGS); return FALSE;
        }
    }
    for (i = 0; i < n; i++) {
        if (d[i].usUsagePage != 1 || d[i].usUsage != 2) continue;           /* removing what was never registered */
        if (d[i].dwFlags & RIDEV_REMOVE) mouse_off();
        else if (!mouse_on(&d[i])) return FALSE;
        kex_trace("RegisterRawInputDevices: mouse (flags, target)", d[i].dwFlags, (DWORD)(ULONG_PTR)d[i].hwndTarget, 0, 0);
    }
    return TRUE;
}
UINT KEXAPI kex_GetRegisteredRawInputDevices(PRAWINPUTDEVICE d, PUINT n, UINT cb)
{
    RAWINPUTDEVICE r; UINT have, room;
    if (cb != sizeof(RAWINPUTDEVICE) || !n) { SetLastError(ERROR_INVALID_PARAMETER); return FAILED_UINT; }
    lock(); have = kex_raw_on ? 1 : 0; r.usUsagePage = 1; r.usUsage = 2; r.dwFlags = g_fl; r.hwndTarget = g_to; unlock();
    room = *n;
    if (!d) { *n = have; return 0; }
    if (room < have) { *n = have; SetLastError(ERROR_INSUFFICIENT_BUFFER); return FAILED_UINT; }
    if (have) *d = r;
    return have;
}

/* ---- reading ---- */
static BOOL take(DWORD h, RAWINPUT *ri)
{
    BOOL ok = FALSE; RSLOT *s;
    if (!g_ring || (h & 0xFF000000UL) != 0x01000000UL) return FALSE;
    s = &g_ring[(h & 0x00FFFFFFUL) % NRING];
    lock(); if (s->h == h) { s->taken = 1; *ri = s->ri; ok = TRUE; } unlock();   /* from now on it stays as it is */
    return ok;
}
UINT KEXAPI kex_GetRawInputData(HRAWINPUT h, UINT cmd, LPVOID data, PUINT size, UINT cbh)
{
    RAWINPUT ri; UINT need;
    if (cbh != sizeof(RAWINPUTHEADER) || !size || (cmd != RID_INPUT && cmd != RID_HEADER)) { SetLastError(ERROR_INVALID_PARAMETER); return FAILED_UINT; }
    if (!take((DWORD)(ULONG_PTR)h, &ri)) { SetLastError(ERROR_INVALID_HANDLE); return FAILED_UINT; }
    need = cmd == RID_INPUT ? sizeof(RAWINPUT) : sizeof(RAWINPUTHEADER);
    if (!data) { *size = need; return 0; }
    if (*size < need) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FAILED_UINT; }
    memcpy(data, &ri, need);
    return need;
}
/* every WM_INPUT in the calling thread's queue, without its message */
UINT KEXAPI kex_GetRawInputBuffer(PRAWINPUT out, PUINT size, UINT cbh)
{
    MSG m; UINT n = 0, left; RAWINPUT ri;
    if (cbh != sizeof(RAWINPUTHEADER) || !size) { SetLastError(ERROR_INVALID_PARAMETER); return FAILED_UINT; }
    if (!out) { *size = g_ring && kex_PeekMessageA(&m, NULL, WM_INPUT, WM_INPUT, PM_NOREMOVE) && m.message == WM_INPUT ? sizeof(RAWINPUT) : 0; return 0; }
    if (!g_ring) return 0;
    for (left = *size; kex_PeekMessageA(&m, NULL, WM_INPUT, WM_INPUT, PM_NOREMOVE) && m.message == WM_INPUT; ) {
        if (left < sizeof(RAWINPUT)) {
            if (!n) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FAILED_UINT; }
            break;
        }
        if (!kex_PeekMessageA(&m, NULL, WM_INPUT, WM_INPUT, PM_REMOVE)) break;
        if (m.message == WM_QUIT) { U.quit((int)m.wParam); break; }          /* a filter does not hold WM_QUIT back */
        if (!take((DWORD)m.lParam, &ri)) continue;
        memcpy((BYTE *)out + n * sizeof(RAWINPUT), &ri, sizeof ri);
        n++; left -= sizeof(RAWINPUT);
    }
    return n;
}
LRESULT KEXAPI kex_DefRawInputProc(PRAWINPUT *ri, INT n, UINT cbh)
{
    (void)ri; (void)n;
    return cbh == sizeof(RAWINPUTHEADER) ? 0 : -1;
}

/* ---- the device ---- (the one that can be served; the keyboard is not listed) */
static BOOL have_mouse(void) { return u32() && U.metric(SM_MOUSEPRESENT); }
UINT KEXAPI kex_GetRawInputDeviceList(PRAWINPUTDEVICELIST l, PUINT n, UINT cb)
{
    UINT have, room;
    if (cb != sizeof(RAWINPUTDEVICELIST) || !n) { SetLastError(ERROR_INVALID_PARAMETER); return FAILED_UINT; }
    have = have_mouse() ? 1 : 0; room = *n;
    if (!l) { *n = have; return 0; }
    if (room < have) { *n = have; SetLastError(ERROR_INSUFFICIENT_BUFFER); return FAILED_UINT; }
    if (have) { l->hDevice = MOUSE_DEV; l->dwType = RIM_TYPEMOUSE; }
    return have;
}
static const char DEVNAME[] = "\\\\?\\ROOT#SYSTEM_MOUSE#0000#{378de44c-56ef-11d1-bc8c-00a0c91405dd}";   /* GUID_DEVINTERFACE_MOUSE */
static UINT dev_info(HANDLE dev, UINT cmd, LPVOID data, PUINT size, int wide)
{
    UINT need, i;
    if (!size) { SetLastError(ERROR_INVALID_PARAMETER); return FAILED_UINT; }
    if (dev != MOUSE_DEV || !have_mouse()) { SetLastError(ERROR_INVALID_HANDLE); return FAILED_UINT; }
    if (cmd == RIDI_DEVICENAME) need = sizeof(DEVNAME);                      /* characters, with the 0 */
    else if (cmd == RIDI_DEVICEINFO) need = sizeof(RID_DEVICE_INFO);
    else if (cmd == RIDI_PREPARSEDDATA) { *size = 0; return 0; }              /* HID devices only */
    else { SetLastError(ERROR_INVALID_PARAMETER); return FAILED_UINT; }
    if (!data) { *size = need; return 0; }
    if (*size < need) { *size = need; SetLastError(ERROR_INSUFFICIENT_BUFFER); return FAILED_UINT; }
    if (cmd == RIDI_DEVICENAME) {
        for (i = 0; i < need; i++) if (wide) ((WCHAR *)data)[i] = (WCHAR)DEVNAME[i]; else ((char *)data)[i] = DEVNAME[i];
    } else {
        RID_DEVICE_INFO *r = (RID_DEVICE_INFO *)data;
        if (r->cbSize != sizeof *r) { SetLastError(ERROR_INVALID_PARAMETER); return FAILED_UINT; }
        memset(r, 0, sizeof *r); r->cbSize = sizeof *r; r->dwType = RIM_TYPEMOUSE;
        r->mouse.dwId = 2; r->mouse.dwNumberOfButtons = (DWORD)U.metric(SM_CMOUSEBUTTONS);   /* sample rate: not known = 0 */
    }
    return need;
}
UINT KEXAPI kex_GetRawInputDeviceInfoA(HANDLE dev, UINT cmd, LPVOID data, PUINT size) { return dev_info(dev, cmd, data, size, 0); }
UINT KEXAPI kex_GetRawInputDeviceInfoW(HANDLE dev, UINT cmd, LPVOID data, PUINT size) { return dev_info(dev, cmd, data, size, 1); }
