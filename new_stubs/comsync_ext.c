/*
 * comsync_ext.c - COM's event objects CLSID_StdEvent / CLSID_ManualResetEvent (Windows 2000+; Windows 98's OLE32
 * has neither).
 *
 * Outlook 2010 asks CoCreateInstance for CLSID_ManualResetEvent {0000032C-0000-0000-C000-000000000046}, in-process,
 * right after it loads its type libraries. Windows 98 answers REGDB_E_CLASSNOTREG; Outlook then throws and shows
 * "Cannot start Microsoft Outlook. An OLE registration error occurred." (KEXCRASH_outlook.LOG, 2026-12-20).
 *
 * The object, as documented for these classes: ISynchronize (Wait / Signal / Reset), ISynchronizeHandle (GetHandle),
 * ISynchronizeEvent (SetEventHandle) on one Win32 event - manual-reset for ManualResetEvent, auto-reset for StdEvent.
 * Wait works like CoWaitForMultipleHandles: S_OK when signalled, RPC_S_CALLPENDING after the timeout; in a
 * single-threaded apartment it keeps dispatching the thread's non-input messages while it waits (COM's modal loop), in
 * the multithreaded apartment it only waits. IMarshal comes from the free-threaded marshaler, as on Windows, so the
 * object can be handed to other apartments directly. KexNG\NoComEvent=1: class not registered (A/B).
 */
#include "kexnt_common.h"

void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
HRESULT KEXAPI kex_CoGetApartmentType(int *type, int *qual);   /* sysdll_ext.c */

#define CS_E_NOINTERFACE ((HRESULT)0x80004002L)
#define CS_E_POINTER     ((HRESULT)0x80004003L)
#define CS_E_OUTOFMEMORY ((HRESULT)0x8007000EL)
#define CS_E_FAIL        ((HRESULT)0x80004005L)
#define CS_NOAGG         ((HRESULT)0x80040110L)       /* CLASS_E_NOAGGREGATION */
#define CS_CALLPENDING   ((HRESULT)0x80010115L)       /* RPC_S_CALLPENDING */
#define CS_COWAIT_ALERTABLE 2

static const GUID CLSID_StdEvent_         = { 0x0000032B, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID CLSID_ManualResetEvent_ = { 0x0000032C, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID IID_IUnknown__          = { 0x00000000, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID IID_IMarshal_           = { 0x00000003, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID IID_ISynchronize_       = { 0x00000030, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID IID_ISynchronizeHandle_ = { 0x00000031, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID IID_ISynchronizeEvent_  = { 0x00000032, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

static int eq(const GUID *a, const GUID *b) { return a && b && !memcmp(a, b, sizeof(GUID)); }

typedef struct {
    void **vt_sync;          /* ISynchronize (also the IUnknown) */
    void **vt_handle;        /* ISynchronizeHandle */
    void **vt_event;         /* ISynchronizeEvent (derives from ISynchronizeHandle) */
    volatile LONG ref;
    HANDLE ev;
    void *ftm;               /* inner IUnknown of the free-threaded marshaler, made on the first IMarshal request */
    volatile LONG ftm_lock;
} CSEV;

#define FROM_SYNC(p)   ((CSEV *)(p))
#define FROM_HANDLE(p) ((CSEV *)((BYTE *)(p) - FIELD_OFFSET(CSEV, vt_handle)))
#define FROM_EVENT(p)  ((CSEV *)((BYTE *)(p) - FIELD_OFFSET(CSEV, vt_event)))

typedef HRESULT (WINAPI *T_QI)(void *, const GUID *, void **);
typedef ULONG (WINAPI *T_REL)(void *);

static HRESULT ev_qi(CSEV *o, const GUID *riid, void **out)
{
    if (!out) return CS_E_POINTER;
    *out = NULL;
    if (!riid) return CS_E_NOINTERFACE;
    if (eq(riid, &IID_IUnknown__) || eq(riid, &IID_ISynchronize_)) *out = &o->vt_sync;
    else if (eq(riid, &IID_ISynchronizeHandle_)) *out = &o->vt_handle;
    else if (eq(riid, &IID_ISynchronizeEvent_)) *out = &o->vt_event;
    else if (eq(riid, &IID_IMarshal_)) {
        if (!o->ftm) {
            typedef HRESULT (WINAPI *T_FTM)(void *, void **);
            T_FTM mk = (T_FTM)(void *)kex_sysproc("OLE32.DLL", "CoCreateFreeThreadedMarshaler");
            void *f = NULL;
            kex_spin_acquire(&o->ftm_lock);
            if (!o->ftm && mk && SUCCEEDED(mk(&o->vt_sync, &f))) o->ftm = f;
            InterlockedExchange(&o->ftm_lock, 0);
            if (!o->ftm) return CS_E_NOINTERFACE;
        }
        return ((T_QI)(*(void ***)o->ftm)[0])(o->ftm, riid, out);    /* the marshaler's inner QI adds our reference */
    }
    else return CS_E_NOINTERFACE;
    InterlockedIncrement(&o->ref);
    return S_OK;
}
static ULONG ev_addref(CSEV *o) { return (ULONG)InterlockedIncrement(&o->ref); }
static ULONG ev_release(CSEV *o)
{
    LONG r = InterlockedDecrement(&o->ref);
    if (r == 0) {
        o->ref = 1;                                       /* the marshaler may call back into us while it goes */
        if (o->ftm) ((T_REL)(*(void ***)o->ftm)[2])(o->ftm);
        if (o->ev) CloseHandle(o->ev);
        HeapFree(GetProcessHeap(), 0, o);
    }
    return (ULONG)(r < 0 ? 0 : r);
}

static HRESULT plain_wait(HANDLE h, DWORD flags, DWORD ms)
{
    DWORD r = WaitForSingleObjectEx(h, ms, (flags & CS_COWAIT_ALERTABLE) != 0);
    if (r == WAIT_OBJECT_0 || r == WAIT_ABANDONED_0) return S_OK;
    if (r == WAIT_TIMEOUT) return CS_CALLPENDING;
    if (r == WAIT_IO_COMPLETION) return (HRESULT)0x800700C0L;   /* HRESULT_FROM_WIN32(WAIT_IO_COMPLETION) */
    return CS_E_FAIL;
}
/* CoWaitForMultipleHandles for one handle (Windows 98's OLE32 has no such function) */
static HRESULT ev_wait(HANDLE h, DWORD flags, DWORD ms)
{
    typedef DWORD (WINAPI *T_MWX)(DWORD, const HANDLE *, DWORD, DWORD, DWORD);
    typedef BOOL (WINAPI *T_PM)(MSG *, HWND, UINT, UINT, UINT); typedef LRESULT (WINAPI *T_DM)(const MSG *);
    static T_MWX mwx; static T_PM pm; static T_DM dm;
    typedef void (WINAPI *T_PQM)(int); static T_PQM pqm;
    int apt = -1, q = 0; DWORD start = GetTickCount(), r;
    if (!h) return CS_E_FAIL;
    if (FAILED(kex_CoGetApartmentType(&apt, &q))) apt = -1;
    if (!mwx) {
        pm = (T_PM)(void *)kex_sysproc("USER32.DLL", "PeekMessageA");
        dm = (T_DM)(void *)kex_sysproc("USER32.DLL", "DispatchMessageA");
        pqm = (T_PQM)(void *)kex_sysproc("USER32.DLL", "PostQuitMessage");
        mwx = (T_MWX)(void *)kex_sysproc("USER32.DLL", "MsgWaitForMultipleObjectsEx");
    }
    if ((apt != 0 && apt != 3) || !mwx || !pm || !dm || !pqm) return plain_wait(h, flags, ms);   /* not an STA: just wait */
    /* COM's modal loop: window messages that are not keyboard or mouse input (COM's own calls arrive as posted or sent
     * messages to OLE's hidden windows; paint and timers keep the program's windows alive) are dispatched; input stays
     * queued for the program. After WM_QUIT (posted again for the program's own loop) the rest is a plain wait. */
    for (;;) {
        DWORD left = INFINITE;
        MSG m; int quit = 0;
        if (ms != INFINITE) { DWORD gone = GetTickCount() - start; left = gone >= ms ? 0 : ms - gone; }
        r = mwx(1, &h, left, 0x0078 /* QS_TIMER|QS_PAINT|QS_POSTMESSAGE|QS_SENDMESSAGE */, (flags & CS_COWAIT_ALERTABLE) ? 0x0002 : 0);
        if (r == WAIT_OBJECT_0 || r == WAIT_ABANDONED_0) return S_OK;
        if (r == WAIT_TIMEOUT) return CS_CALLPENDING;
        if (r == WAIT_IO_COMPLETION) return (HRESULT)0x800700C0L;
        if (r != WAIT_OBJECT_0 + 1) return CS_E_FAIL;
        while (!quit && (pm(&m, NULL, 0, 0x009F, 1 /* PM_REMOVE */) || pm(&m, NULL, 0x00AE, 0x00FF, 1) ||
                         pm(&m, NULL, 0x010A, 0x01FF, 1) || pm(&m, NULL, 0x020F, 0xFFFF, 1))) {
            /* all but the non-client mouse (0xA0-0xAD), keyboard (0x100-0x109) and mouse (0x200-0x20E) messages */
            if (m.message == 0x0012 /* WM_QUIT */) { pqm((int)m.wParam); quit = 1; break; }
            dm(&m);
        }
        if (WaitForSingleObject(h, 0) == WAIT_OBJECT_0) return S_OK;
        if (quit) {
            DWORD rest = INFINITE;
            if (ms != INFINITE) { DWORD gone = GetTickCount() - start; rest = gone >= ms ? 0 : ms - gone; }
            return plain_wait(h, flags, rest);
        }
        if (ms != INFINITE && GetTickCount() - start >= ms) return CS_CALLPENDING;   /* messages kept coming */
    }
}

/* ISynchronize */
static HRESULT WINAPI s_qi(void *t, const GUID *riid, void **out) { return ev_qi(FROM_SYNC(t), riid, out); }
static ULONG WINAPI s_addref(void *t) { return ev_addref(FROM_SYNC(t)); }
static ULONG WINAPI s_release(void *t) { return ev_release(FROM_SYNC(t)); }
static HRESULT WINAPI s_wait(void *t, DWORD flags, DWORD ms) { return ev_wait(FROM_SYNC(t)->ev, flags, ms); }
static HRESULT WINAPI s_signal(void *t) { return SetEvent(FROM_SYNC(t)->ev) ? S_OK : CS_E_FAIL; }
static HRESULT WINAPI s_reset(void *t) { return ResetEvent(FROM_SYNC(t)->ev) ? S_OK : CS_E_FAIL; }
/* ISynchronizeHandle / ISynchronizeEvent */
static HRESULT WINAPI h_qi(void *t, const GUID *riid, void **out) { return ev_qi(FROM_HANDLE(t), riid, out); }
static ULONG WINAPI h_addref(void *t) { return ev_addref(FROM_HANDLE(t)); }
static ULONG WINAPI h_release(void *t) { return ev_release(FROM_HANDLE(t)); }
static HRESULT WINAPI h_gethandle(void *t, HANDLE *ph) { if (!ph) return CS_E_POINTER; *ph = FROM_HANDLE(t)->ev; return S_OK; }
static HRESULT WINAPI e_qi(void *t, const GUID *riid, void **out) { return ev_qi(FROM_EVENT(t), riid, out); }
static ULONG WINAPI e_addref(void *t) { return ev_addref(FROM_EVENT(t)); }
static ULONG WINAPI e_release(void *t) { return ev_release(FROM_EVENT(t)); }
static HRESULT WINAPI e_gethandle(void *t, HANDLE *ph) { if (!ph) return CS_E_POINTER; *ph = FROM_EVENT(t)->ev; return S_OK; }
static HRESULT WINAPI e_seteventhandle(void *t, HANDLE *ph)
{
    CSEV *o = FROM_EVENT(t); HANDLE old;
    if (!ph) return CS_E_POINTER;
    old = (HANDLE)InterlockedExchange((LONG *)&o->ev, (LONG)(ULONG_PTR)*ph);   /* the object owns the handle now */
    if (old && old != *ph) CloseHandle(old);
    return S_OK;
}

static void *g_vt_sync[6] = { (void *)s_qi, (void *)s_addref, (void *)s_release, (void *)s_wait, (void *)s_signal, (void *)s_reset };
static void *g_vt_handle[4] = { (void *)h_qi, (void *)h_addref, (void *)h_release, (void *)h_gethandle };
static void *g_vt_event[5] = { (void *)e_qi, (void *)e_addref, (void *)e_release, (void *)e_gethandle, (void *)e_seteventhandle };

static int comev_off(void)
{
    static LONG off = -1;
    if (off < 0) {
        HKEY hk; DWORD v = 0, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "NoComEvent", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 0;
            RegCloseKey(hk);
        }
        off = v != 0;
    }
    return (int)off;
}

/* filedlg_ext.c kex_CoCreateInstance (and kex_comsync_classobj for CoGetClassObject): TRUE when `clsid` is one of
 * these classes; *hr is then the answer. */
BOOL kex_comsync_create(const GUID *clsid, void *outer, const GUID *riid, void **out, HRESULT *hr)
{
    CSEV *o; BOOL manual;
    if (!eq(clsid, &CLSID_ManualResetEvent_) && !eq(clsid, &CLSID_StdEvent_)) return FALSE;
    if (comev_off()) return FALSE;
    manual = eq(clsid, &CLSID_ManualResetEvent_);
    if (!out) { *hr = CS_E_POINTER; return TRUE; }
    *out = NULL;
    if (outer) { *hr = CS_NOAGG; return TRUE; }
    o = (CSEV *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*o));
    if (!o) { *hr = CS_E_OUTOFMEMORY; return TRUE; }
    o->vt_sync = g_vt_sync; o->vt_handle = g_vt_handle; o->vt_event = g_vt_event; o->ref = 1;
    o->ev = CreateEventA(NULL, manual, FALSE, NULL);
    if (!o->ev) { HeapFree(GetProcessHeap(), 0, o); *hr = CS_E_OUTOFMEMORY; return TRUE; }
    *hr = ev_qi(o, riid, out);
    ev_release(o);
    { static LONG n; if (InterlockedIncrement(&n) <= 10)
        kex_crashnote("COM event object made by kexnt (1 = ManualResetEvent / 0 = StdEvent, interface first part, result)",
                      (DWORD)manual, riid ? riid->Data1 : 0, (DWORD)*hr, 0); }
    return TRUE;
}

/* ---- CoWaitForMultipleHandles (build NEXT) ----
 * KernelEx 4.5.2's ends an alertable wait (COWAIT_ALERTABLE) that a queued APC interrupted with E_UNEXPECTED and leaves the index
 * alone; Windows NT returns S_OK with the index WAIT_IO_COMPLETION, and an error of the wait itself as HRESULT_FROM_WIN32. The ink
 * engine (INKOBJ.DLL's thread that reads the pen data) gets every new context by QueueUserAPC, found "index 0" - its own stop event -
 * and ended: OneNote 2010 was in pen mode and no stroke appeared. */
FARPROC kex_prev_impl(const char *dll, const char *name);   /* gdiguard_ext.c */
HRESULT KEXAPI kex_CoWaitForMultipleHandles(DWORD flags, DWORD ms, ULONG n, HANDLE *h, DWORD *idx)
{
    typedef HRESULT (WINAPI *T)(DWORD, DWORD, ULONG, HANDLE *, DWORD *); static T prev; HRESULT hr; DWORD r;
    if (!prev && !(prev = (T)(void *)kex_prev_impl("OLE32.DLL", "CoWaitForMultipleHandles"))) return E_NOTIMPL;
    hr = prev(flags, ms, n, h, idx);
    if (hr != E_UNEXPECTED || !(flags & 2 /* COWAIT_ALERTABLE */) || !h || !idx || !n || n > MAXIMUM_WAIT_OBJECTS) return hr;
    r = WaitForMultipleObjects(n, h, flags & 1 /* COWAIT_WAITALL */, 0);   /* the wait is over: a bad handle, one signalled since, or the APC */
    if (r == WAIT_FAILED) return HRESULT_FROM_WIN32(GetLastError());
    *idx = r < WAIT_OBJECT_0 + n ? r - WAIT_OBJECT_0 : r >= WAIT_ABANDONED_0 && r < WAIT_ABANDONED_0 + n ? r : WAIT_IO_COMPLETION;
    return S_OK;
}
