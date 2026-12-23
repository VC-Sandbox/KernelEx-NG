/*
 * kexoledb.c - KEXOLEDB.DLL: remoting (proxy/stub) for the OLE DB 2.5 interfaces Windows 98 has none for. KernelEx-NG, build NEXT.
 *
 * OLE DB providers may live in a server program of their own. COM then needs a proxy/stub per interface; for OLE DB that is
 * MSDAPS.DLL. Windows 98 SE carries MDAC 2.1, whose MSDAPS stops at OLE DB 2.0: QueryInterface of a session in another
 * process for IBindResource answers E_NOINTERFACE, and HKCR\Interface has no entry. Windows 2000 / XP have the interfaces of
 * OLE DB 2.5 (rows and URL binding). Office 2010's Clip Organizer (MSTORE.EXE) and the Clip Art panes keep their database in
 * MSTORDB.EXE and use exactly those: "cannot complete the operation, No such interface supported, 0x80004002".
 *
 * This DLL is one IPSFactoryBuffer for IBindResource, IScopedOperations, ICreateRow, IRow, IRowChange, IRowSchemaChange
 * and IGetSession. Written from the public SDK declarations (oledb.h, objidl.h) and the OLE DB / COM documentation. The wire
 * format is its own: both ends are always this DLL. KEXSETUP registers it only for interfaces nobody else handles, so a
 * newer MDAC installed before or after keeps its own proxies.
 *
 * Rowsets: IRowset has no plain proxy; MSDAPS moves a rowset only as the result of IOpenRowset / ICommand. A rowset that one
 * of our methods returns is therefore handed over through a small IOpenRowset object (SHIM) that lives in the server and
 * whose OpenRowset gives out that rowset: MSDAPS does the rest. It aggregates the rowset; see AGG.
 *
 * Not carried (the column gets DBSTATUS_E_CANTCONVERTVALUE, or the call fails): SAFEARRAYs, VARIANTs with arrays or
 * references, vectors of anything but fixed-size types, aggregation over the process border, and a rowset that exists already
 * (IRow::GetSourceRowset, a rowset in a column): MSDAPS wants it as an aggregate, which only a new one can become.
 * Imports KERNEL32, OLE32, OLEAUT32 only. No SSE.
 */
#define COBJMACROS
#define CINTERFACE
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <oledb.h>
#include <oledberr.h>

#define G(n, a, b, c, ...) static const GUID n = { a, b, c, { __VA_ARGS__ } }
#define ODB(n, a) G(n, a, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D)
#define OLE(n, a) G(n, a, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46)
OLE(kUnknown, 0); OLE(kDispatch, 0x00020400);
G(kPSFactory,   0xD5F569D0, 0x593B, 0x101A, 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A);
G(kProxyBuffer, 0xD5F56A34, 0x593B, 0x101A, 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A);
G(kStubBuffer,  0xD5F56AFC, 0x593B, 0x101A, 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A);
G(kAuthenticate,0x79EAC9D0, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
ODB(kOpenRowset, 0x0C733A69); ODB(kRowset, 0x0C733A7C); ODB(kSeqStream, 0x0C733A30); OLE(kStream, 0x0000000C);
G(kCLSID, 0x933F0829, 0xCD6F, 0x41E9, 0x96, 0x90, 0x4B, 0x37, 0xBE, 0x66, 0x27, 0xFF);   /* KEXSETUP: OLEDBPS_CLSID */

enum { K_BIND, K_SCOPED, K_CREATE, K_ROW, K_CHANGE, K_SCHEMA, K_GETSESSION, K_COUNT };
static const GUID kIID[K_COUNT] = {
#define E(a) { a, 0x2A1C, 0x11CE, { 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D } }
    E(0x0C733AB1), E(0x0C733AB0), E(0x0C733AB2), E(0x0C733AB4), E(0x0C733AB5), E(0x0C733AAE), E(0x0C733ABA)
#undef E
};
static LONG g_objs;
#ifdef KEXOLEDB_TRACE                                   /* test builds: one line per call in C:\\KEXOLEDB.LOG */
static void tr(const char *f, ...)
{
    char l[1100]; DWORD n; va_list a; HANDLE h = CreateFileA("C:\\KEXOLEDB.LOG", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, 0, NULL);
    n = wsprintfA(l, "%08lx %6lu ", GetCurrentProcessId(), GetTickCount() % 1000000);
    va_start(a, f); n += wvsprintfA(l + n, f, a); va_end(a); lstrcatA(l, "\r\n");
    SetFilePointer(h, 0, NULL, FILE_END); WriteFile(h, l, n + 2, &n, NULL); CloseHandle(h);
}
#define TR(...) tr(__VA_ARGS__)
#else
#define TR(...) ((void)0)
#endif
#define BADDATA ((HRESULT)0x8001000F)                   /* RPC_E_INVALID_DATA */
#define MAXBLOB 0x4000000u                              /* 64 MB: no sane column or list is larger */

static BOOL same(REFIID a, const GUID *b) { const DWORD *x = (const DWORD *)a, *y = (const DWORD *)b; return x[0] == y[0] && x[1] == y[1] && x[2] == y[2] && x[3] == y[3]; }
static int kind_of(REFIID r) { int i; for (i = 0; i < K_COUNT; i++) if (same(r, &kIID[i])) return i; return -1; }
static ULONG wlen(LPCWSTR s) { ULONG n = 0; while (s[n]) n++; return n; }

/* ------------------------------------------------------------------ one message: written, sent, read */
typedef struct TMP { struct TMP *next; DWORD pad; } TMP;
typedef struct MRK { struct MRK *next; ULONG at, len; } MRK;   /* a marshalled reference in the message */
typedef struct { BYTE *p; ULONG n, cap, r; HRESULT err; DWORD ctx; void *cv; TMP *tmp; MRK *mk; } BUF;

static void *t_alloc(BUF *b, ULONG n)                   /* zeroed, freed with the message */
{
    TMP *t = n > MAXBLOB ? NULL : HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(TMP) + n);
    if (!t) { b->err = E_OUTOFMEMORY; return NULL; }
    t->next = b->tmp; b->tmp = t; return t + 1;
}
static void b_free(BUF *b)
{
    while (b->tmp) { TMP *t = b->tmp; b->tmp = t->next; HeapFree(GetProcessHeap(), 0, t); }
    if (b->p) HeapFree(GetProcessHeap(), 0, b->p);
    b->p = NULL; b->n = b->cap = b->r = 0; b->mk = NULL;
}
static BYTE *w_room(BUF *b, ULONG n)
{
    ULONG a = (n + 3) & ~3u; BYTE *q;
    if (FAILED(b->err)) return NULL;
    if (n > MAXBLOB || b->n + a > MAXBLOB) { b->err = E_OUTOFMEMORY; return NULL; }
    if (b->n + a > b->cap) {
        ULONG c = (b->n + a) * 2 + 256;
        q = b->p ? HeapReAlloc(GetProcessHeap(), 0, b->p, c) : HeapAlloc(GetProcessHeap(), 0, c);
        if (!q) { b->err = E_OUTOFMEMORY; return NULL; }
        b->p = q; b->cap = c;
    }
    q = b->p + b->n; b->n += a;
    if (a) ZeroMemory(q + a - 4, 4);
    return q;
}
/* takes back what was written after position n; references in it are released, or the object would never be free again */
static void w_undo(BUF *b, ULONG n)
{
    MRK *k;
    while ((k = b->mk) && k->at >= n) {
        HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, k->len); IStream *st; LARGE_INTEGER z; void *m = h ? GlobalLock(h) : NULL;
        if (m) {
            CopyMemory(m, b->p + k->at, k->len); GlobalUnlock(h);
            if (SUCCEEDED(CreateStreamOnHGlobal(h, TRUE, &st))) { z.QuadPart = 0; IStream_Seek(st, z, STREAM_SEEK_SET, NULL); CoReleaseMarshalData(st); IStream_Release(st); } else GlobalFree(h);
        }
        b->mk = k->next;                                /* k itself goes with the message's memory */
    }
    b->n = n;
}
static void w_raw(BUF *b, const void *s, ULONG n) { BYTE *q = w_room(b, n); if (q) CopyMemory(q, s, n); }
static void w_u(BUF *b, DWORD v) { w_raw(b, &v, 4); }
static void w_guid(BUF *b, const GUID *g) { static const GUID z; w_raw(b, g ? g : &z, 16); }
static void w_blob(BUF *b, const void *s, ULONG n) { w_u(b, n); w_raw(b, s, n); }
static void w_str(BUF *b, LPCWSTR s) { if (!s) w_u(b, ~0u); else w_blob(b, s, wlen(s) * 2); }

static const BYTE *r_raw(BUF *b, ULONG n)
{
    ULONG a = (n + 3) & ~3u; const BYTE *q;
    if (SUCCEEDED(b->err) && (n > MAXBLOB || a > b->n - b->r)) b->err = BADDATA;
    if (FAILED(b->err)) return NULL;
    q = b->p + b->r; b->r += a; return q;
}
static DWORD r_u(BUF *b) { const BYTE *q = r_raw(b, 4); return q ? *(const DWORD *)q : 0; }
static void r_guid(BUF *b, GUID *g) { const BYTE *q = r_raw(b, 16); if (q) CopyMemory(g, q, 16); else ZeroMemory(g, 16); }
static const BYTE *r_blob(BUF *b, ULONG *n) { *n = r_u(b); return r_raw(b, *n); }
static ULONG r_count(BUF *b, ULONG each) { ULONG c = r_u(b); if (SUCCEEDED(b->err) && c > (b->n - b->r) / each) b->err = BADDATA; return FAILED(b->err) ? 0 : c; }
/* task = 1: CoTaskMemAlloc (goes to the caller), 0: lives as long as the message */
static LPWSTR r_str(BUF *b, int task)
{
    ULONG n = r_u(b); const BYTE *q; LPWSTR s;
    if (n == ~0u || FAILED(b->err)) return NULL;
    if (!(q = r_raw(b, n))) return NULL;
    s = task ? CoTaskMemAlloc(n + 2) : t_alloc(b, n + 2);
    if (!s) { b->err = E_OUTOFMEMORY; return NULL; }
    CopyMemory(s, q, n); s[n / 2] = 0; return s;
}

/* ------------------------------------------------------------------ rowsets */
/* MSDAPS asks for the rowset as an aggregate: OpenRowset(its own object as pUnkOuter, IID_IUnknown). Our method has already
 * made the rowset then. So the rowset is made as an aggregate of AGG (rowset_outer), whose IUnknown forwards to the real
 * outer object once MSDAPS gives it. AGG has two faces: v = the outer IUnknown for the rowset, iv = the inner one for MSDAPS. */
typedef struct { const IUnknownVtbl *v, *iv; LONG ref, iref; IUnknown *inner, *outer; } AGG;
#define AGI(t) ((AGG *)((BYTE *)(t) - FIELD_OFFSET(AGG, iv)))
static HRESULT WINAPI ag_qi(IUnknown *t, REFIID iid, void **pv)
{
    AGG *a = (AGG *)t;
    if (a->outer) return IUnknown_QueryInterface(a->outer, iid, pv);
    if (!pv) return E_POINTER;
    *pv = NULL;
    if (same(iid, &kUnknown)) { *pv = t; InterlockedIncrement(&a->ref); return S_OK; }
    return a->inner ? IUnknown_QueryInterface(a->inner, iid, pv) : E_NOINTERFACE;
}
static ULONG WINAPI ag_addref(IUnknown *t) { AGG *a = (AGG *)t; return a->outer ? IUnknown_AddRef(a->outer) : (ULONG)InterlockedIncrement(&a->ref); }
static ULONG WINAPI ag_release(IUnknown *t) { AGG *a = (AGG *)t; return a->outer ? IUnknown_Release(a->outer) : (ULONG)InterlockedDecrement(&a->ref); }
static const IUnknownVtbl g_agvt = { ag_qi, ag_addref, ag_release };
static HRESULT WINAPI ai_qi(IUnknown *t, REFIID iid, void **pv)
{
    AGG *a = AGI(t);
    if (!pv) return E_POINTER;
    *pv = NULL;
    if (same(iid, &kUnknown)) { *pv = t; InterlockedIncrement(&a->iref); return S_OK; }
    return a->inner ? IUnknown_QueryInterface(a->inner, iid, pv) : E_NOINTERFACE;
}
static ULONG WINAPI ai_addref(IUnknown *t) { return InterlockedIncrement(&AGI(t)->iref); }
static ULONG WINAPI ai_release(IUnknown *t)
{
    AGG *a = AGI(t); LONG n = InterlockedDecrement(&a->iref);
    if (!n) { a->iref = 0x40000000;if (a->inner) IUnknown_Release(a->inner); HeapFree(GetProcessHeap(), 0, a); InterlockedDecrement(&g_objs); }
    return n;
}
static const IUnknownVtbl g_aivt = { ai_qi, ai_addref, ai_release };

typedef struct { const IOpenRowsetVtbl *v; LONG ref; IUnknown *rowset; AGG *agg; } SHIM;     /* agg: rowset is &agg->iv, still without its outer object */
static HRESULT WINAPI sh_qi(IOpenRowset *t, REFIID iid, void **pv)
{
    if (!pv) return E_POINTER;
    *pv = NULL;
    if (!same(iid, &kUnknown) && !same(iid, &kOpenRowset)) return E_NOINTERFACE;
    *pv = t; InterlockedIncrement(&((SHIM *)t)->ref); return S_OK;
}
static ULONG WINAPI sh_addref(IOpenRowset *t) { return InterlockedIncrement(&((SHIM *)t)->ref); }
static ULONG WINAPI sh_release(IOpenRowset *t)
{
    SHIM *s = (SHIM *)t; LONG n = InterlockedDecrement(&s->ref);
    if (!n) { IUnknown_Release(s->rowset); HeapFree(GetProcessHeap(), 0, s); InterlockedDecrement(&g_objs); }
    return n;
}
static HRESULT WINAPI sh_open(IOpenRowset *t, IUnknown *outer, DBID *table, DBID *index, REFIID iid, ULONG n, DBPROPSET *ps, IUnknown **out)
{
    SHIM *s = (SHIM *)t; ULONG i, j;
    TR("shim open outer=%lx iid=%08lx agg=%lx", outer, iid->Data1, s->agg);
    for (i = 0; i < n; i++) for (j = 0; j < ps[i].cProperties; j++) {
        TR("   prop set %08lx id %lx opt %lx vt %u %lx", ps[i].guidPropertySet.Data1, ps[i].rgProperties[j].dwPropertyID, ps[i].rgProperties[j].dwOptions, V_VT(&ps[i].rgProperties[j].vValue), V_I4(&ps[i].rgProperties[j].vValue));
        ps[i].rgProperties[j].dwStatus = DBPROPSTATUS_OK;
    }
    if (!out) return E_INVALIDARG;
    *out = NULL;
    if (outer) {
        AGG *a = InterlockedExchangePointer((void **)&s->agg, NULL); LONG k;
        if (!a || !same(iid, &kUnknown)) return DB_E_NOAGGREGATION;
        for (k = a->ref; k > 0; k--) IUnknown_AddRef(outer);    /* references the rowset already holds on its outer object */
        a->outer = outer;
    } else {                                            /* no outer object: the interfaces handed out keep the rowset alive themselves */
        AGG *a = InterlockedExchangePointer((void **)&s->agg, NULL);
        if (a) { InterlockedExchangeAdd(&a->iref, a->ref); a->outer = (IUnknown *)&a->iv; }
    }
    return IUnknown_QueryInterface(s->rowset, iid, (void **)out);
}
static const IOpenRowsetVtbl g_shvt = { sh_qi, sh_addref, sh_release, sh_open };

/* is the object asked for a rowset? */
static BOOL wants_rowset(REFGUID rg, REFIID iid)
{
    static const BYTE id[] = { 0x7C, 0x55, 0x7D, 0x7E, 0x05, 0x6D, 0x84, 0x9D, 0x8C, 0x93, 0x9A, 0x9B, 0x99, 0x09, 0xF5 };   /* IRowset, Info, Locate, Scroll, Change, Update, Index, Find, IAccessor, Chaptered, View.. */
    ULONG i;
    if (rg && rg->Data1 == 0xC8B522F6) return TRUE;     /* DBGUID_ROWSET; the other DBGUIDs of an object type are F4, F5, F7 - F9 */
    if (rg && (rg->Data1 & ~0xF) == 0xC8B522F0) return FALSE;
    if ((iid->Data1 & ~0xFFu) == 0x0C733A00) for (i = 0; i < sizeof(id); i++) if ((iid->Data1 & 0xFF) == id[i]) return TRUE;
    return FALSE;
}
/* the outer object for a rowset about to be made; then the call with IID_IUnknown; then rowset_done, which gives the IUnknown to return */
static AGG *rowset_outer(void)
{
    AGG *a = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*a));
    if (a) { a->v = &g_agvt; a->iv = &g_aivt; a->iref = 1; InterlockedIncrement(&g_objs); }
    return a;
}
static IUnknown *rowset_done(AGG *a, HRESULT hr, IUnknown *u)
{
    if (SUCCEEDED(hr) && u) { a->inner = u; return (IUnknown *)&a->iv; }
    ai_release((IUnknown *)&a->iv); return NULL;
}

/* ------------------------------------------------------------------ interface pointers */
static void w_marshal(BUF *b, REFIID iid, IUnknown *u, DWORD kind)
{
    IStream *st = NULL; HGLOBAL h; LARGE_INTEGER z; ULARGE_INTEGER pos; HRESULT hr;
    if (FAILED(b->err)) return;
    hr = CreateStreamOnHGlobal(NULL, TRUE, &st);
    if (SUCCEEDED(hr)) hr = CoMarshalInterface(st, iid, u, b->ctx, b->cv, MSHLFLAGS_NORMAL);
    if (SUCCEEDED(hr)) { z.QuadPart = 0; hr = IStream_Seek(st, z, STREAM_SEEK_CUR, &pos); }
    if (SUCCEEDED(hr)) hr = GetHGlobalFromStream(st, &h);
    if (SUCCEEDED(hr)) {
        void *q = GlobalLock(h); MRK *k = t_alloc(b, sizeof(*k)); ULONG n0 = b->n;
        w_u(b, kind); if (kind == 3) w_guid(b, iid); w_blob(b, q, pos.LowPart); GlobalUnlock(h);
        if (k && SUCCEEDED(b->err)) { k->at = b->n - ((pos.LowPart + 3) & ~3u); k->len = pos.LowPart; k->next = b->mk; b->mk = k; }
        else { b->n = n0; z.QuadPart = 0; IStream_Seek(st, z, STREAM_SEEK_SET, NULL); CoReleaseMarshalData(st); }
    }
    if (FAILED(hr)) b->err = hr;
    if (st) IStream_Release(st);
}
static void w_itf(BUF *b, REFIID iid, IUnknown *u)
{
    IUnknown *rs = NULL; ULONG n0 = b->n;
    if (!u) { w_u(b, 0); return; }
    if (SUCCEEDED(IUnknown_QueryInterface(u, &kRowset, (void **)&rs)) && rs) {
        SHIM *s = HeapAlloc(GetProcessHeap(), 0, sizeof(*s));
        if (!s) { b->err = E_OUTOFMEMORY; IUnknown_Release(rs); return; }
        s->v = &g_shvt; s->ref = 1; s->rowset = rs; s->agg = NULL; InterlockedIncrement(&g_objs);
        if (u->lpVtbl == &g_aivt) { s->agg = AGI(u); s->rowset = u; IUnknown_AddRef(u); IUnknown_Release(rs); }
        w_marshal(b, &kOpenRowset, (IUnknown *)s, 2);
        sh_release((IOpenRowset *)s);
        return;
    }
    if (same(iid, &kUnknown) && SUCCEEDED(b->err)) {
        /* A long column asked for as DBTYPE_IUNKNOWN is a stream, and callers use the pointer as ISequentialStream* without
         * asking for it (DBCOLUMNACCESS has no field to name the interface). So the stream interface travels, not IUnknown.
         * IStream begins with ISequentialStream; Windows 98's own streams only know the longer one. */
        static const GUID *const want[2] = { &kSeqStream, &kStream }; IUnknown *s; int i;
        for (i = 0; i < 2; i++) {
            if (FAILED(IUnknown_QueryInterface(u, want[i], (void **)&s)) || !s) continue;
            w_marshal(b, want[i], s, 3); IUnknown_Release(s);
            if (SUCCEEDED(b->err)) return;
            b->err = S_OK; b->n = n0;                   /* no proxy for that one: try the next */
        }
    }
    w_marshal(b, iid, u, 1);
}
/* out = NULL: unmarshal and let go (the sender's reference must not stay behind) */
static void r_itf(BUF *b, const GUID *iid, IUnknown **out)
{
    DWORD kind = r_u(b); ULONG n; const BYTE *q; IStream *st = NULL; HGLOBAL h; HRESULT hr; IUnknown *u = NULL; LARGE_INTEGER z; GUID real;
    if (out) *out = NULL;
    if (kind == 3) { r_guid(b, &real); iid = &real; }
    if (!kind || !(q = r_blob(b, &n))) return;
    if (!(h = GlobalAlloc(GMEM_MOVEABLE, n ? n : 1))) { b->err = E_OUTOFMEMORY; return; }
    { void *m = GlobalLock(h); CopyMemory(m, q, n); GlobalUnlock(h); }
    hr = CreateStreamOnHGlobal(h, TRUE, &st);
    if (FAILED(hr)) { GlobalFree(h); b->err = hr; return; }
    z.QuadPart = 0; IStream_Seek(st, z, STREAM_SEEK_SET, NULL);
    hr = CoUnmarshalInterface(st, kind == 2 ? &kOpenRowset : iid, (void **)&u);
    IStream_Release(st);
    if (SUCCEEDED(hr) && kind == 2) {
        IOpenRowset *o = (IOpenRowset *)u; DBID id; static WCHAR nm[] = L"rowset";
        ZeroMemory(&id, sizeof(id)); id.eKind = DBKIND_NAME; id.uName.pwszName = nm; u = NULL;
        hr = out ? IOpenRowset_OpenRowset(o, NULL, &id, NULL, iid, 0, NULL, &u) : S_OK;
        IOpenRowset_Release(o);
    }
    if (FAILED(hr)) { TR("  r_itf kind %lu iid=%08lx: %08lx", kind, iid->Data1, hr); b->err = hr; return; }
    if (out) *out = u; else if (u) IUnknown_Release(u);
}

/* ------------------------------------------------------------------ DBID, VARIANT, columns, properties */
static void w_dbid(BUF *b, const DBID *d)
{
    DWORD k; const GUID *g = NULL; LPCWSTR name = NULL; ULONG prop = 0;
    if (!d) { w_u(b, ~0u); return; }
    k = d->eKind;
    if (k == DBKIND_GUID_NAME || k == DBKIND_GUID_PROPID || k == DBKIND_GUID) g = &d->uGuid.guid;
    if (k == DBKIND_PGUID_NAME || k == DBKIND_PGUID_PROPID) g = d->uGuid.pguid;
    if (k == DBKIND_GUID_NAME || k == DBKIND_PGUID_NAME || k == DBKIND_NAME) name = d->uName.pwszName;
    if (k == DBKIND_GUID_PROPID || k == DBKIND_PGUID_PROPID || k == DBKIND_PROPID) prop = d->uName.ulPropid;
    w_u(b, k); w_guid(b, g); w_u(b, prop); w_str(b, name);
}
static DBID *r_dbid(BUF *b, DBID *d)                    /* NULL when the sender had NULL */
{
    DWORD k = r_u(b); GUID g; ULONG prop; LPWSTR name;
    ZeroMemory(d, sizeof(*d));
    if (k == ~0u || FAILED(b->err)) return NULL;
    r_guid(b, &g); prop = r_u(b); name = r_str(b, 0);
    d->eKind = k;
    if (k == DBKIND_PGUID_NAME || k == DBKIND_PGUID_PROPID) { if ((d->uGuid.pguid = t_alloc(b, 16))) *d->uGuid.pguid = g; }
    else d->uGuid.guid = g;
    if (k == DBKIND_GUID_NAME || k == DBKIND_PGUID_NAME || k == DBKIND_NAME) d->uName.pwszName = name; else d->uName.ulPropid = prop;
    return d;
}

static BOOL var_ok(const VARIANT *v)
{
    VARTYPE t = V_VT(v);
    return t <= VT_UNKNOWN ? t != VT_VARIANT : t == VT_DECIMAL || (t >= VT_I1 && t <= VT_UINT);
}
static void w_var(BUF *b, const VARIANT *v)
{
    VARTYPE t = V_VT(v);
    if (!var_ok(v)) { b->err = DB_E_UNSUPPORTEDCONVERSION; return; }
    w_raw(b, v, sizeof(*v));
    if (t == VT_BSTR) { if (V_BSTR(v)) w_blob(b, V_BSTR(v), SysStringByteLen(V_BSTR(v))); else w_u(b, ~0u); }
    else if (t == VT_UNKNOWN || t == VT_DISPATCH) w_itf(b, t == VT_UNKNOWN ? &kUnknown : &kDispatch, V_UNKNOWN(v));
}
static BSTR r_bstr(BUF *b)
{
    ULONG n = r_u(b); const BYTE *q; BSTR s;
    if (n == ~0u || !(q = r_raw(b, n))) return NULL;
    if (!(s = SysAllocStringByteLen((LPCSTR)q, n))) b->err = E_OUTOFMEMORY;
    return s;
}
static void r_var(BUF *b, VARIANT *v)
{
    const BYTE *q = r_raw(b, sizeof(*v)); VARTYPE t;
    ZeroMemory(v, sizeof(*v));
    if (!q) return;
    CopyMemory(v, q, sizeof(*v)); t = V_VT(v);
    if (!var_ok(v)) { ZeroMemory(v, sizeof(*v)); b->err = BADDATA; return; }
    if (t == VT_BSTR) V_BSTR(v) = r_bstr(b);
    else if (t == VT_UNKNOWN || t == VT_DISPATCH) r_itf(b, t == VT_UNKNOWN ? &kUnknown : &kDispatch, &V_UNKNOWN(v));
}

enum { S_FIX, S_VAR, S_BSTR, S_ITF, S_VARIANT, S_VEC, S_BAD };
static int shape(DBTYPE t, ULONG *size)                 /* t without BYREF; *size = bytes at the consumer's address */
{
    static const BYTE lo[22] = { 0, 0, 2, 4, 4, 8, 8, 8, 4, 4, 4, 2, 16, 4, 16, 0, 1, 1, 2, 4, 8, 8 };   /* DBTYPE_EMPTY .. DBTYPE_UI8 */
    *size = 0;
    if (t & DBTYPE_VECTOR) { ULONG e; *size = sizeof(DBVECTOR); return shape(t & ~DBTYPE_VECTOR, &e) == S_FIX && e ? S_VEC : S_BAD; }
    if (t & (DBTYPE_ARRAY | DBTYPE_RESERVED)) return S_BAD;
    switch (t) {
    case DBTYPE_BSTR: *size = 4; return S_BSTR;
    case DBTYPE_IUNKNOWN: case DBTYPE_IDISPATCH: *size = 4; return S_ITF;
    case DBTYPE_VARIANT: *size = 16; return S_VARIANT;
    case DBTYPE_BYTES: case DBTYPE_STR: case DBTYPE_WSTR: case DBTYPE_VARNUMERIC: return S_VAR;
    case DBTYPE_FILETIME: *size = 8; return S_FIX;
    case DBTYPE_GUID: *size = 16; return S_FIX;
    case DBTYPE_NUMERIC: *size = sizeof(DB_NUMERIC); return S_FIX;
    case DBTYPE_DBDATE: case DBTYPE_DBTIME: *size = 6; return S_FIX;
    case DBTYPE_DBTIMESTAMP: *size = 16; return S_FIX;
    case DBTYPE_HCHAPTER: *size = 4; return S_FIX;
    }
    if (t < 22 && t != 15) { *size = lo[t]; return S_FIX; }
    return S_BAD;
}
static BOOL has_value(DBSTATUS s) { return s == DBSTATUS_S_OK || s == DBSTATUS_S_TRUNCATED; }

/* bytes of an input value of variable length: cbDataLen says it. cbMaxLen is the size of the caller's buffer and may be anything */
static ULONG in_len(const DBCOLUMNACCESS *c, const void *p)
{
    DBTYPE t = c->wType & ~DBTYPE_BYREF;
    if (c->cbDataLen > 0x7FFFFFFF && (t == DBTYPE_WSTR || t == DBTYPE_STR)) return t == DBTYPE_WSTR ? wlen(p) * 2 : (ULONG)lstrlenA(p);   /* "zero-terminated" */
    return c->cbDataLen;
}
/* the value a column points at; writes 0 when there is none. in: it is on its way to the provider */
static void w_value(BUF *b, const DBCOLUMNACCESS *c, int in)
{
    DBTYPE t = c->wType & ~DBTYPE_BYREF; const void *p = c->pData; ULONG z; int k = shape(t, &z);
    if (p && (c->wType & DBTYPE_BYREF)) p = *(void *const *)p;
    if (!p || !has_value(c->dwStatus)) { w_u(b, 0); return; }
    if (k == S_BAD) { b->err = DB_E_UNSUPPORTEDCONVERSION; return; }
    w_u(b, 1);
    switch (k) {
    case S_FIX: w_raw(b, p, z); break;
    case S_BSTR: { BSTR s = *(const BSTR *)p; if (s) w_blob(b, s, SysStringByteLen(s)); else w_u(b, ~0u); break; }
    case S_ITF: w_itf(b, t == DBTYPE_IUNKNOWN ? &kUnknown : &kDispatch, *(IUnknown *const *)p); break;
    case S_VARIANT: w_var(b, p); break;
    case S_VEC: { const DBVECTOR *v = p; ULONG e; shape(t & ~DBTYPE_VECTOR, &e); if (v->size > MAXBLOB / e) b->err = E_OUTOFMEMORY; else w_blob(b, v->ptr, v->ptr ? v->size * e : 0); break; }
    case S_VAR: {
        ULONG n = in_len(c, p), term = t == DBTYPE_WSTR ? 2 : t == DBTYPE_STR ? 1 : 0;
        if (!in && !(c->wType & DBTYPE_BYREF) && n + term > c->cbMaxLen) n = c->cbMaxLen > term ? c->cbMaxLen - term : 0;
        w_blob(b, p, n); break; }
    }
}
/* dst = where the column's value goes (cbMax bytes for the variable types); BYREF values are CoTaskMemAlloc'ed */
static void r_value(BUF *b, DBTYPE type, BYTE *dst, ULONG cbMax)
{
    DBTYPE t = type & ~DBTYPE_BYREF; ULONG z, n; const BYTE *q; int k = shape(t, &z); BOOL ref = (type & DBTYPE_BYREF) != 0;
    ULONG term = t == DBTYPE_WSTR ? 2 : t == DBTYPE_STR ? 1 : 0;
    if (!r_u(b)) return;
    if (k == S_BAD) { b->err = BADDATA; return; }
    if (k == S_VAR) {
        if (!(q = r_blob(b, &n))) return;
        if (ref) { BYTE *m = CoTaskMemAlloc(n + 2); if (!m) { b->err = E_OUTOFMEMORY; return; } if (dst) *(BYTE **)dst = m; cbMax = n + term; if (!dst) { CoTaskMemFree(m); return; } dst = m; }
        if (!dst) return;
        if (n > cbMax) n = cbMax;
        CopyMemory(dst, q, n);
        if (term && n + term <= cbMax) ZeroMemory(dst + n, term);
        return;
    }
    if (ref) { BYTE *m = CoTaskMemAlloc(z ? z : 1); if (!m) { b->err = E_OUTOFMEMORY; return; } ZeroMemory(m, z); if (dst) *(BYTE **)dst = m; dst = m; }
    switch (k) {
    case S_FIX: if ((q = r_raw(b, z)) && dst) CopyMemory(dst, q, z); break;
    case S_BSTR: { BSTR s = r_bstr(b); if (dst) *(BSTR *)dst = s; else SysFreeString(s); break; }
    case S_ITF: r_itf(b, t == DBTYPE_IUNKNOWN ? &kUnknown : &kDispatch, (IUnknown **)dst); break;
    case S_VARIANT: { VARIANT v; r_var(b, &v); if (dst) CopyMemory(dst, &v, sizeof(v)); else VariantClear(&v); break; }
    case S_VEC: {
        ULONG e; DBVECTOR v = { 0, NULL }; shape(t & ~DBTYPE_VECTOR, &e);
        if ((q = r_blob(b, &n)) && dst) { v.size = n / e; if (n && (v.ptr = CoTaskMemAlloc(n))) CopyMemory(v.ptr, q, n); else if (n) b->err = E_OUTOFMEMORY; CopyMemory(dst, &v, sizeof(v)); }
        break; }
    }
}
/* frees what a value owns (server side, after the call) */
static void free_value(const DBCOLUMNACCESS *c)
{
    DBTYPE t = c->wType & ~DBTYPE_BYREF; void *p = c->pData; ULONG z; int k = shape(t, &z);
    if (p && (c->wType & DBTYPE_BYREF)) p = *(void **)p;
    if (!p) return;
    if (k == S_BSTR) SysFreeString(*(BSTR *)p);
    else if (k == S_ITF) { if (*(IUnknown **)p) IUnknown_Release(*(IUnknown **)p); }
    else if (k == S_VARIANT) VariantClear(p);
    else if (k == S_VEC) CoTaskMemFree(((DBVECTOR *)p)->ptr);
    if (c->wType & DBTYPE_BYREF) CoTaskMemFree(p);
}

/* column list. how: 0 = GetColumns (the consumer's buffers get filled), 1 = SetColumns / AddColumns (values go along) */
static void w_cols(BUF *b, DBORDINAL n, const DBCOLUMNACCESS *c, int how)
{
    ULONG i;
    w_u(b, n);
    for (i = 0; i < n && SUCCEEDED(b->err); i++, c++) {
        const void *p = c->pData; ULONG z;
        if (p && (c->wType & DBTYPE_BYREF)) p = *(void *const *)p;
        w_dbid(b, &c->columnid); w_u(b, how && p && has_value(c->dwStatus) && shape(c->wType & ~DBTYPE_BYREF, &z) == S_VAR ? in_len(c, p) : c->cbDataLen); w_u(b, c->dwStatus); w_u(b, c->cbMaxLen); w_u(b, c->dwReserved);
        w_u(b, c->wType | (DWORD)c->bPrecision << 16 | (DWORD)c->bScale << 24); w_u(b, c->pData != NULL);
        if (how) w_value(b, c, 1);
    }
}
static DBCOLUMNACCESS *r_cols(BUF *b, ULONG *pn, int how)
{
    ULONG i, n = r_count(b, 40), z, x; DBCOLUMNACCESS *a = t_alloc(b, (n + 1) * sizeof(*a)), *c = a; DWORD v; BOOL data;
    *pn = 0;
    if (!a) return NULL;
    for (i = 0; i < n && SUCCEEDED(b->err); i++, c++) {
        r_dbid(b, &c->columnid); c->cbDataLen = r_u(b); c->dwStatus = r_u(b); c->cbMaxLen = r_u(b); c->dwReserved = r_u(b);
        v = r_u(b); c->wType = (DBTYPE)v; c->bPrecision = (BYTE)(v >> 16); c->bScale = (BYTE)(v >> 24); data = r_u(b);
        if (FAILED(b->err)) break;
        *pn = i + 1;
        if (!data) { if (how) r_u(b); continue; }
        if (c->wType & DBTYPE_BYREF) z = 4;
        else if (shape(c->wType, &x) == S_VAR) {
            z = c->cbMaxLen;
            if (how) z = b->n - b->r >= 8 && *(DWORD *)(b->p + b->r) ? *(DWORD *)(b->p + b->r + 4) + 2 : 2;     /* the value's own length */
        } else z = x ? x : 4;
        if (z > MAXBLOB) z = MAXBLOB / 4;
        if (!(c->pData = t_alloc(b, z))) break;
        if (shape(c->wType, &x) == S_VAR) c->cbMaxLen = z;                /* what is really there: the provider must not write or read more */
        if (how) r_value(b, c->wType, c->pData, z);
    }
    return a;
}

static void w_props(BUF *b, ULONG n, const DBPROPSET *s)
{
    ULONG i, j;
    w_u(b, n);
    for (i = 0; i < n; i++) {
        w_guid(b, &s[i].guidPropertySet); w_u(b, s[i].cProperties);
        for (j = 0; j < s[i].cProperties && SUCCEEDED(b->err); j++) {
            const DBPROP *p = &s[i].rgProperties[j];
            w_u(b, p->dwPropertyID); w_u(b, p->dwOptions); w_dbid(b, &p->colid); w_var(b, &p->vValue);
        }
    }
}
static DBPROPSET *r_props(BUF *b, ULONG *pn)
{
    ULONG i, j, c, n = r_count(b, 20); DBPROPSET *s = t_alloc(b, (n + 1) * sizeof(*s));
    *pn = s ? n : 0;
    for (i = 0; i < *pn; i++) {
        r_guid(b, &s[i].guidPropertySet); c = r_count(b, 28);
        if (!(s[i].rgProperties = t_alloc(b, (c + 1) * sizeof(DBPROP)))) { *pn = 0; break; }
        s[i].cProperties = c;
        for (j = 0; j < c; j++) {
            DBPROP *p = &s[i].rgProperties[j];
            p->dwPropertyID = r_u(b); p->dwOptions = r_u(b); r_dbid(b, &p->colid); r_var(b, &p->vValue);
        }
    }
    return s;
}

/* ------------------------------------------------------------------ proxy */
typedef struct { const void *v; const IRpcProxyBufferVtbl *bv; LONG ref; IUnknown *outer; IRpcChannelBuffer *ch; int kind; } PX;
#define PXB(t) ((PX *)((BYTE *)(t) - FIELD_OFFSET(PX, bv)))
static CRITICAL_SECTION g_cs;

static IRpcChannelBuffer *px_channel(PX *p)
{
    IRpcChannelBuffer *c;
    EnterCriticalSection(&g_cs); if ((c = p->ch)) IRpcChannelBuffer_AddRef(c); LeaveCriticalSection(&g_cs);
    return c;
}
static HRESULT px_begin(PX *p, BUF *in, BUF *out, IRpcChannelBuffer **pc)
{
    ZeroMemory(in, sizeof(*in)); ZeroMemory(out, sizeof(*out)); in->ctx = MSHCTX_LOCAL;
    if (!(*pc = px_channel(p))) return CO_E_OBJNOTCONNECTED;
    IRpcChannelBuffer_GetDestCtx(*pc, &in->ctx, &in->cv);
    return S_OK;
}
/* sends in, copies the answer to out; the result of the method (its first dword), or why there is none */
static HRESULT px_call(PX *p, IRpcChannelBuffer *ch, ULONG method, BUF *in, BUF *out)
{
    RPCOLEMESSAGE m; ULONG st = 0; HRESULT hr = in->err;
    if (SUCCEEDED(hr)) {
        ZeroMemory(&m, sizeof(m)); m.dataRepresentation = 0x10; m.cbBuffer = in->n; m.iMethod = method;   /* NDR_LOCAL_DATA_REPRESENTATION */
        hr = IRpcChannelBuffer_GetBuffer(ch, &m, &kIID[p->kind]);
    }
    if (SUCCEEDED(hr)) {
        CopyMemory(m.Buffer, in->p, in->n); in->mk = NULL;          /* the references are the receiver's now */
        hr = IRpcChannelBuffer_SendReceive(ch, &m, &st);
        if (hr == S_OK) {
            if (m.cbBuffer < 4) hr = BADDATA;
            else if ((out->p = HeapAlloc(GetProcessHeap(), 0, m.cbBuffer))) { CopyMemory(out->p, m.Buffer, m.cbBuffer); out->n = m.cbBuffer; hr = S_OK; }
            else hr = E_OUTOFMEMORY;
            IRpcChannelBuffer_FreeBuffer(ch, &m);
        } else if (SUCCEEDED(hr)) hr = HRESULT_FROM_WIN32(hr);      /* an RPC_S_ code */
    }
    w_undo(in, 0); b_free(in); IRpcChannelBuffer_Release(ch);
    if (FAILED(hr)) { TR("  kind %d method %lu failed %08lx", p->kind, method, hr); out->err = hr; return hr; }
    hr = (HRESULT)r_u(out);
    TR("  kind %d method %lu -> %08lx, %lu bytes", p->kind, method, hr, out->n);
    if (FAILED(hr) && out->n == 4) out->err = hr;       /* a result that comes alone: nothing else to read */
    return hr;
}

static HRESULT WINAPI px_qi(void *t, REFIID iid, void **pv) { return IUnknown_QueryInterface(((PX *)t)->outer, iid, pv); }
static ULONG WINAPI px_addref(void *t) { return IUnknown_AddRef(((PX *)t)->outer); }
static ULONG WINAPI px_release(void *t) { return IUnknown_Release(((PX *)t)->outer); }

/* IBindResource::Bind and ICreateRow::CreateRow (newurl) */
static HRESULT bind_common(PX *p, IUnknown *outer, LPCOLESTR url, DBBINDURLFLAG fl, REFGUID rg, REFIID iid, IAuthenticate *au,
                           DBIMPLICITSESSION *ss, DBBINDURLSTATUS *ps, LPOLESTR *newurl, IUnknown **out)
{
    BUF in, r; IRpcChannelBuffer *ch; HRESULT hr, hs; IUnknown *sess = NULL, *u = NULL; DWORD st; LPWSTR nu;
    if (out) *out = NULL;
    if (newurl) *newurl = NULL;
    TR("bind url=%ls fl=%lx rg=%08lx iid=%08lx outer=%lx ss=%lx outer=%lx siid=%08lx", url ? url : L"-", fl, rg->Data1, iid->Data1, outer, ss, ss ? ss->pUnkOuter : NULL, ss && ss->piid ? ss->piid->Data1 : 0);
    if (!out || !rg || !iid) return E_INVALIDARG;
    if (outer || (ss && ss->pUnkOuter)) return DB_E_NOAGGREGATION;
    if (ss && !ss->piid) return E_INVALIDARG;
    if (FAILED(hr = px_begin(p, &in, &r, &ch))) return hr;
    w_str(&in, url); w_u(&in, fl); w_guid(&in, rg); w_guid(&in, iid); w_itf(&in, &kAuthenticate, (IUnknown *)au);
    w_u(&in, ss != NULL); w_guid(&in, ss ? ss->piid : NULL); w_u(&in, ps != NULL); w_u(&in, newurl != NULL);
    hr = px_call(p, ch, 3, &in, &r);
    if (SUCCEEDED(r.err)) {
        st = r_u(&r); nu = r_str(&r, 1); r_itf(&r, ss ? ss->piid : &kUnknown, &sess);
        hs = r.err;
        if (FAILED(hs) && hs != BADDATA) { r.err = S_OK; r_itf(&r, iid, NULL); r.err = hs; }      /* let go of the second one */
        r_itf(&r, iid, &u);
        if (FAILED(r.err)) { hr = r.err; if (sess) IUnknown_Release(sess); if (u) IUnknown_Release(u); CoTaskMemFree(nu); }
        else {
            if (ps) *ps = st;
            if (newurl) *newurl = nu; else CoTaskMemFree(nu);
            if (ss) ss->pSession = sess; else if (sess) IUnknown_Release(sess);
            *out = u;
        }
    }
    b_free(&r); return hr;
}
static HRESULT WINAPI px_bind(void *t, IUnknown *o, LPCOLESTR url, DBBINDURLFLAG fl, REFGUID rg, REFIID iid, IAuthenticate *au, DBIMPLICITSESSION *ss, DBBINDURLSTATUS *ps, IUnknown **out)
{ return bind_common(t, o, url, fl, rg, iid, au, ss, ps, NULL, out); }
static HRESULT WINAPI px_createrow(void *t, IUnknown *o, LPCOLESTR url, DBBINDURLFLAG fl, REFGUID rg, REFIID iid, IAuthenticate *au, DBIMPLICITSESSION *ss, DBBINDURLSTATUS *ps, LPOLESTR *nu, IUnknown **out)
{ return bind_common(t, o, url, fl, rg, iid, au, ss, ps, nu, out); }

/* IScopedOperations Copy (4), Move (5), Delete (6) */
static HRESULT scoped(PX *p, ULONG method, DBCOUNTITEM n, LPCOLESTR *src, LPCOLESTR *dst, DWORD fl, IAuthenticate *au, DBSTATUS *st, LPOLESTR *nu, OLECHAR **sb)
{
    BUF in, r; IRpcChannelBuffer *ch; HRESULT hr; ULONG i, tot = 0; LPWSTR *s, w;
    if (sb) *sb = NULL;
    if (n && (!src || !st)) return E_INVALIDARG;
    if ((nu != NULL) != (sb != NULL)) return E_INVALIDARG;
    if (FAILED(hr = px_begin(p, &in, &r, &ch))) return hr;
    w_u(&in, n); w_u(&in, dst != NULL); w_u(&in, nu != NULL); w_u(&in, fl);
    for (i = 0; i < n; i++) { w_str(&in, src[i]); if (dst) w_str(&in, dst[i]); }
    w_itf(&in, &kAuthenticate, (IUnknown *)au);
    hr = px_call(p, ch, method, &in, &r);
    if (SUCCEEDED(r.err)) {
        for (i = 0; i < n; i++) st[i] = r_u(&r);
        if (nu && (s = t_alloc(&r, (n + 1) * sizeof(*s)))) {
            for (i = 0; i < n; i++) { nu[i] = NULL; s[i] = r_str(&r, 0); if (s[i]) tot += wlen(s[i]) + 1; }
            if (SUCCEEDED(r.err) && tot) {
                if (!(w = *sb = CoTaskMemAlloc(tot * 2))) r.err = E_OUTOFMEMORY;
                else for (i = 0; i < n; i++) if (s[i]) { ULONG l = wlen(s[i]) + 1; CopyMemory(w, s[i], l * 2); nu[i] = w; w += l; }
            }
        }
        if (FAILED(r.err)) hr = r.err;
    }
    b_free(&r); return hr;
}
static HRESULT WINAPI px_copy(void *t, DBCOUNTITEM n, LPCOLESTR *s, LPCOLESTR *d, DWORD fl, IAuthenticate *au, DBSTATUS *st, LPOLESTR *nu, OLECHAR **sb) { return scoped(t, 4, n, s, d, fl, au, st, nu, sb); }
static HRESULT WINAPI px_move(void *t, DBCOUNTITEM n, LPCOLESTR *s, LPCOLESTR *d, DWORD fl, IAuthenticate *au, DBSTATUS *st, LPOLESTR *nu, OLECHAR **sb) { return scoped(t, 5, n, s, d, fl, au, st, nu, sb); }
static HRESULT WINAPI px_delete(void *t, DBCOUNTITEM n, LPCOLESTR *s, DWORD fl, DBSTATUS *st) { return scoped(t, 6, n, s, NULL, fl, NULL, st, NULL, NULL); }

static HRESULT WINAPI px_openrowset(void *t, IUnknown *o, DBID *table, DBID *index, REFIID iid, ULONG n, DBPROPSET *ps, IUnknown **out)
{
    PX *p = t; BUF in, r; IRpcChannelBuffer *ch; HRESULT hr; ULONG i, j; IUnknown *u = NULL;
    if (out) *out = NULL;
    TR("openrowset outer=%lx iid=%08lx", o, iid ? iid->Data1 : 0);
    if (o) return DB_E_NOAGGREGATION;
    if (!iid || (n && !ps)) return E_INVALIDARG;
    if (FAILED(hr = px_begin(p, &in, &r, &ch))) return hr;
    w_dbid(&in, table); w_dbid(&in, index); w_guid(&in, iid); w_u(&in, out != NULL); w_props(&in, n, ps);
    hr = px_call(p, ch, 7, &in, &r);
    if (SUCCEEDED(r.err)) {
        for (i = 0; i < n; i++) for (j = 0; j < ps[i].cProperties; j++) ps[i].rgProperties[j].dwStatus = r_u(&r);
        r_itf(&r, iid, &u);
        if (FAILED(r.err)) hr = r.err; else if (out) *out = u; else if (u) IUnknown_Release(u);
    }
    b_free(&r); return hr;
}

static HRESULT WINAPI px_getcols(void *t, DBORDINAL n, DBCOLUMNACCESS *c)
{
    PX *p = t; BUF in, r; IRpcChannelBuffer *ch; HRESULT hr; ULONG i, lost = 0, good = 0;
    if (n && !c) return E_INVALIDARG;
    if (FAILED(hr = px_begin(p, &in, &r, &ch))) return hr;
    w_cols(&in, n, c, 0);
    hr = px_call(p, ch, 3, &in, &r);
    for (i = 0; i < n && SUCCEEDED(r.err); i++) {
        DBSTATUS s = r_u(&r); ULONG l = r_u(&r);
        if (FAILED(r.err)) break;
        c[i].dwStatus = s; c[i].cbDataLen = l;
        r_value(&r, c[i].wType, c[i].pData, c[i].cbMaxLen);
        if (FAILED(r.err) && r.err != BADDATA && r.err != E_OUTOFMEMORY) {      /* an object that did not arrive: this column only */
            ULONG z; void *d = c[i].pData;
            if (d && (c[i].wType & DBTYPE_BYREF)) { CoTaskMemFree(*(void **)d); *(void **)d = NULL; }
            else if (d && shape(c[i].wType, &z) == S_VARIANT) V_VT((VARIANT *)d) = VT_EMPTY;
            r.err = S_OK; c[i].dwStatus = DBSTATUS_E_CANTCONVERTVALUE; lost++;
        } else if (SUCCEEDED(r.err) && (has_value(s) || s == DBSTATUS_S_ISNULL)) good++;
    }
    if (FAILED(r.err)) {                                /* the caller frees nothing after an error: what arrived goes again */
        ULONG k;
        hr = r.err;
        for (k = 0; k < n; k++) { if (k < i && c[k].pData && has_value(c[k].dwStatus)) free_value(&c[k]); c[k].dwStatus = DBSTATUS_E_UNAVAILABLE; }
    } else if (lost && SUCCEEDED(hr)) hr = good ? DB_S_ERRORSOCCURRED : DB_E_ERRORSOCCURRED;
    b_free(&r); return hr;
}
static HRESULT WINAPI px_getsource(void *t, REFIID iid, IUnknown **out, HROW *ph)
{
    PX *p = t; BUF in, r; IRpcChannelBuffer *ch; HRESULT hr; IUnknown *u = NULL; HROW h;
    if (out) *out = NULL;
    if (ph) *ph = DB_NULL_HROW;
    if (!iid && out) return E_INVALIDARG;
    if (FAILED(hr = px_begin(p, &in, &r, &ch))) return hr;
    w_guid(&in, iid); w_u(&in, out != NULL); w_u(&in, ph != NULL);
    hr = px_call(p, ch, 4, &in, &r);
    if (SUCCEEDED(r.err)) {
        h = r_u(&r); r_itf(&r, iid ? iid : &kUnknown, &u);
        if (FAILED(r.err)) hr = r.err; else { if (ph) *ph = h; if (out) *out = u; else if (u) IUnknown_Release(u); }
    }
    b_free(&r); return hr;
}
static HRESULT WINAPI px_rowopen(void *t, IUnknown *o, DBID *id, REFGUID rg, DWORD fl, REFIID iid, IUnknown **out)
{
    PX *p = t; BUF in, r; IRpcChannelBuffer *ch; HRESULT hr;
    if (out) *out = NULL;
    TR("row open outer=%lx rg=%08lx fl=%lx iid=%08lx", o, rg ? rg->Data1 : 0, fl, iid ? iid->Data1 : 0);
    if (!id || !rg || !iid || !out) return E_INVALIDARG;
    if (o) return DB_E_NOAGGREGATION;
    if (FAILED(hr = px_begin(p, &in, &r, &ch))) return hr;
    w_dbid(&in, id); w_guid(&in, rg); w_u(&in, fl); w_guid(&in, iid);
    hr = px_call(p, ch, 5, &in, &r);
    if (SUCCEEDED(r.err)) { r_itf(&r, iid, out); if (FAILED(r.err)) hr = r.err; }
    b_free(&r); return hr;
}
static HRESULT WINAPI px_setcols(void *t, DBORDINAL n, DBCOLUMNACCESS *c)
{
    PX *p = t; BUF in, r; IRpcChannelBuffer *ch; HRESULT hr; ULONG i;
    if (n && !c) return E_INVALIDARG;
    if (FAILED(hr = px_begin(p, &in, &r, &ch))) return hr;
    w_cols(&in, n, c, 1);
    hr = px_call(p, ch, 3, &in, &r);
    for (i = 0; i < n && SUCCEEDED(r.err); i++) { DBSTATUS s = r_u(&r); if (SUCCEEDED(r.err)) c[i].dwStatus = s; }
    if (FAILED(r.err)) hr = r.err;
    b_free(&r); return hr;
}
static HRESULT WINAPI px_delcols(void *t, DBORDINAL n, const DBID *id, DBSTATUS *st)
{
    PX *p = t; BUF in, r; IRpcChannelBuffer *ch; HRESULT hr; ULONG i;
    if (n && !id) return E_INVALIDARG;
    if (FAILED(hr = px_begin(p, &in, &r, &ch))) return hr;
    w_u(&in, n); w_u(&in, st != NULL); for (i = 0; i < n; i++) w_dbid(&in, &id[i]);
    hr = px_call(p, ch, 4, &in, &r);
    for (i = 0; st && i < n && SUCCEEDED(r.err); i++) st[i] = r_u(&r);
    if (FAILED(r.err)) hr = r.err;
    b_free(&r); return hr;
}
static HRESULT WINAPI px_addcols(void *t, DBORDINAL n, const DBCOLUMNINFO *ci, DBCOLUMNACCESS *c)
{
    PX *p = t; BUF in, r; IRpcChannelBuffer *ch; HRESULT hr; ULONG i;
    if (n && !ci) return E_INVALIDARG;
    if (FAILED(hr = px_begin(p, &in, &r, &ch))) return hr;
    w_u(&in, n); w_u(&in, c != NULL);
    for (i = 0; i < n; i++) {
        w_str(&in, ci[i].pwszName); w_u(&in, ci[i].iOrdinal); w_u(&in, ci[i].dwFlags); w_u(&in, ci[i].ulColumnSize);
        w_u(&in, ci[i].wType | (DWORD)ci[i].bPrecision << 16 | (DWORD)ci[i].bScale << 24); w_dbid(&in, &ci[i].columnid);
    }
    if (c) w_cols(&in, n, c, 1);
    hr = px_call(p, ch, 5, &in, &r);
    for (i = 0; c && i < n && SUCCEEDED(r.err); i++) { DBSTATUS s = r_u(&r); if (SUCCEEDED(r.err)) c[i].dwStatus = s; }
    if (FAILED(r.err)) hr = r.err;
    b_free(&r); return hr;
}
static HRESULT WINAPI px_getsession(void *t, REFIID iid, IUnknown **out)
{
    PX *p = t; BUF in, r; IRpcChannelBuffer *ch; HRESULT hr;
    if (!out || !iid) return E_INVALIDARG;
    *out = NULL;
    if (FAILED(hr = px_begin(p, &in, &r, &ch))) return hr;
    w_guid(&in, iid);
    hr = px_call(p, ch, 3, &in, &r);
    if (SUCCEEDED(r.err)) { r_itf(&r, iid, out); if (FAILED(r.err)) hr = r.err; }
    b_free(&r); return hr;
}
static const void *const g_pxvt[K_COUNT][9] = {
    { px_qi, px_addref, px_release, px_bind },
    { px_qi, px_addref, px_release, px_bind, px_copy, px_move, px_delete, px_openrowset },
    { px_qi, px_addref, px_release, px_createrow },
    { px_qi, px_addref, px_release, px_getcols, px_getsource, px_rowopen },
    { px_qi, px_addref, px_release, px_setcols },
    { px_qi, px_addref, px_release, px_setcols, px_delcols, px_addcols },
    { px_qi, px_addref, px_release, px_getsession },
};

static HRESULT WINAPI pb_qi(IRpcProxyBuffer *t, REFIID iid, void **pv)
{
    PX *p = PXB(t);
    if (!pv) return E_POINTER;
    if (same(iid, &kUnknown) || same(iid, &kProxyBuffer)) { *pv = t; InterlockedIncrement(&p->ref); return S_OK; }
    if (same(iid, &kIID[p->kind])) { *pv = p; IUnknown_AddRef(p->outer); return S_OK; }
    *pv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI pb_addref(IRpcProxyBuffer *t) { return InterlockedIncrement(&PXB(t)->ref); }
static void WINAPI pb_disconnect(IRpcProxyBuffer *t)
{
    PX *p = PXB(t); IRpcChannelBuffer *c;
    EnterCriticalSection(&g_cs); c = p->ch; p->ch = NULL; LeaveCriticalSection(&g_cs);
    if (c) IRpcChannelBuffer_Release(c);
}
static ULONG WINAPI pb_release(IRpcProxyBuffer *t)
{
    PX *p = PXB(t); LONG n = InterlockedDecrement(&p->ref);
    if (!n) { pb_disconnect(t); HeapFree(GetProcessHeap(), 0, p); InterlockedDecrement(&g_objs); }
    return n;
}
static HRESULT WINAPI pb_connect(IRpcProxyBuffer *t, IRpcChannelBuffer *c)
{
    PX *p = PXB(t); IRpcChannelBuffer *old;
    if (c) IRpcChannelBuffer_AddRef(c);
    EnterCriticalSection(&g_cs); old = p->ch; p->ch = c; LeaveCriticalSection(&g_cs);
    if (old) IRpcChannelBuffer_Release(old);
    return S_OK;
}
static const IRpcProxyBufferVtbl g_pbvt = { pb_qi, pb_addref, pb_release, pb_connect, pb_disconnect };

/* ------------------------------------------------------------------ stub */
typedef struct { const IRpcStubBufferVtbl *v; LONG ref; IUnknown *srv; int kind; } ST;

static void st_bind(ST *s, BUF *in, BUF *out)
{
    LPWSTR url = r_str(in, 0), nu = NULL; DWORD fl = r_u(in), st = 0, hass, wantst, wantnu; GUID rg, iid, siid; IUnknown *au = NULL, *u = NULL;
    DBIMPLICITSESSION ss; HRESULT hr;
    r_guid(in, &rg); r_guid(in, &iid); r_itf(in, &kAuthenticate, &au); hass = r_u(in); r_guid(in, &siid); wantst = r_u(in); wantnu = r_u(in);
    ss.pUnkOuter = NULL; ss.piid = &siid; ss.pSession = NULL;
    if (SUCCEEDED(in->err)) {
        AGG *a = wants_rowset(&rg, &iid) ? rowset_outer() : NULL; REFIID ask = a ? &kUnknown : &iid;
        if (s->kind == K_CREATE) hr = ICreateRow_CreateRow((ICreateRow *)s->srv, (IUnknown *)a, url, fl, &rg, ask, (IAuthenticate *)au, hass ? &ss : NULL, wantst ? &st : NULL, wantnu ? &nu : NULL, &u);
        else hr = IBindResource_Bind((IBindResource *)s->srv, (IUnknown *)a, url, fl, &rg, ask, (IAuthenticate *)au, hass ? &ss : NULL, wantst ? &st : NULL, &u);
        if (FAILED(hr)) u = ss.pSession = NULL;
        if (a) u = rowset_done(a, hr, u);
        w_u(out, hr); w_u(out, st); w_str(out, nu); w_itf(out, &siid, ss.pSession); w_itf(out, &iid, u);
        if (ss.pSession) IUnknown_Release(ss.pSession);
        if (u) IUnknown_Release(u);
        if (nu) CoTaskMemFree(nu);
    }
    if (au) IUnknown_Release(au);
}
static void st_scoped(ST *s, ULONG method, BUF *in, BUF *out)
{
    ULONG i, n = r_u(in); DWORD hasd = r_u(in), hasn = r_u(in), fl = r_u(in); LPCOLESTR *src, *dst; LPOLESTR *nu; DBSTATUS *st; OLECHAR *sb = NULL; IUnknown *au = NULL; HRESULT hr;
    if (n > (in->n - in->r) / 4) in->err = BADDATA;
    if (FAILED(in->err)) return;
    src = t_alloc(in, (n + 1) * 4); dst = t_alloc(in, (n + 1) * 4); nu = t_alloc(in, (n + 1) * 4); st = t_alloc(in, (n + 1) * 4);
    if (!src || !dst || !nu || !st) return;
    for (i = 0; i < n; i++) { src[i] = r_str(in, 0); if (hasd) dst[i] = r_str(in, 0); }
    r_itf(in, &kAuthenticate, &au);
    if (SUCCEEDED(in->err)) {
        IScopedOperations *o = (IScopedOperations *)s->srv;
        if (method == 4) hr = IScopedOperations_Copy(o, n, src, hasd ? dst : NULL, fl, (IAuthenticate *)au, st, hasn ? nu : NULL, hasn ? &sb : NULL);
        else if (method == 5) hr = IScopedOperations_Move(o, n, src, hasd ? dst : NULL, fl, (IAuthenticate *)au, st, hasn ? nu : NULL, hasn ? &sb : NULL);
        else hr = IScopedOperations_Delete(o, n, src, fl, st);
        w_u(out, hr); for (i = 0; i < n; i++) w_u(out, st[i]);
        if (hasn) for (i = 0; i < n; i++) w_str(out, sb ? nu[i] : NULL);
        if (sb) CoTaskMemFree(sb);
    }
    if (au) IUnknown_Release(au);
}
static void st_openrowset(ST *s, BUF *in, BUF *out)
{
    DBID a, c, *table = r_dbid(in, &a), *index = r_dbid(in, &c); GUID iid; DWORD want; ULONG n, i, j; DBPROPSET *ps; IUnknown *u = NULL; HRESULT hr;
    r_guid(in, &iid); want = r_u(in); ps = r_props(in, &n);
    if (SUCCEEDED(in->err)) {
        AGG *a = want ? rowset_outer() : NULL;
        hr = IScopedOperations_OpenRowset((IScopedOperations *)s->srv, (IUnknown *)a, table, index, a ? &kUnknown : &iid, n, n ? ps : NULL, want ? &u : NULL);
        w_u(out, hr); for (i = 0; i < n; i++) for (j = 0; j < ps[i].cProperties; j++) w_u(out, ps[i].rgProperties[j].dwStatus);
        if (FAILED(hr)) u = NULL;
        if (a) u = rowset_done(a, hr, u);
        w_itf(out, &iid, u);
        if (u) IUnknown_Release(u);
    }
    for (i = 0; ps && i < n; i++) for (j = 0; j < ps[i].cProperties; j++) VariantClear(&ps[i].rgProperties[j].vValue);
}
static void st_cols(ST *s, ULONG method, BUF *in, BUF *out)
{
    ULONG n = 0, i, nc, n0, lost = 0, good = 0; HRESULT hr; DBCOLUMNACCESS *c; DBCOLUMNINFO *ci = NULL; DWORD v, hasc = 1; int set = s->kind != K_ROW;
    if (s->kind == K_SCHEMA && method == 5) {           /* AddColumns: the definitions first */
        nc = r_count(in, 40); hasc = r_u(in);
        if (!(ci = t_alloc(in, (nc + 1) * sizeof(*ci)))) return;
        for (i = 0; i < nc; i++) {
            ci[i].pwszName = r_str(in, 0); ci[i].iOrdinal = r_u(in); ci[i].dwFlags = r_u(in); ci[i].ulColumnSize = r_u(in);
            v = r_u(in); ci[i].wType = (DBTYPE)v; ci[i].bPrecision = (BYTE)(v >> 16); ci[i].bScale = (BYTE)(v >> 24); r_dbid(in, &ci[i].columnid);
        }
        c = hasc ? r_cols(in, &n, 1) : NULL;
        if (hasc && n != nc) in->err = FAILED(in->err) ? in->err : BADDATA;
        if (SUCCEEDED(in->err)) hr = IRowSchemaChange_AddColumns((IRowSchemaChange *)s->srv, nc, ci, c);
    } else {
        c = r_cols(in, &n, set);
        if (SUCCEEDED(in->err)) hr = set ? IRowChange_SetColumns((IRowChange *)s->srv, n, c) : IRow_GetColumns((IRow *)s->srv, n, c);
    }
    if (SUCCEEDED(in->err)) {
        w_u(out, hr);
        for (i = 0; c && i < n; i++) {
            if (!set) {                                 /* a type we cannot carry: say so for this column only */
                ULONG z; DBCOLUMNACCESS x = c[i]; const VARIANT *var = x.pData;
                if (var && (x.wType & DBTYPE_BYREF)) var = *(const VARIANT *const *)var;
                if (var && has_value(x.dwStatus) && (shape(x.wType & ~DBTYPE_BYREF, &z) == S_BAD || ((x.wType & ~DBTYPE_BYREF) == DBTYPE_VARIANT && !var_ok(var)))) x.dwStatus = DBSTATUS_E_CANTCONVERTVALUE;
                n0 = out->n; w_u(out, x.dwStatus); w_u(out, x.cbDataLen); w_value(out, &x, 0);
                if (FAILED(out->err) && out->err != E_OUTOFMEMORY) {        /* an object that cannot travel */
                    w_undo(out, n0); out->err = S_OK; x.dwStatus = DBSTATUS_E_CANTCONVERTVALUE; w_u(out, x.dwStatus); w_u(out, x.cbDataLen); w_u(out, 0);
                }
                if (x.dwStatus != c[i].dwStatus) lost++; else if (has_value(x.dwStatus) || x.dwStatus == DBSTATUS_S_ISNULL) good++;
            } else w_u(out, c[i].dwStatus);
        }
        if (lost && SUCCEEDED(hr) && SUCCEEDED(out->err) && out->n >= 4) *(HRESULT *)out->p = good ? DB_S_ERRORSOCCURRED : DB_E_ERRORSOCCURRED;
    }
    for (i = 0; c && i < n; i++) if (set ? c[i].pData != NULL : c[i].pData && has_value(c[i].dwStatus) && SUCCEEDED(in->err)) free_value(&c[i]);
}
static void st_delcols(ST *s, BUF *in, BUF *out)
{
    ULONG n = r_count(in, 28), i; DWORD want = r_u(in); DBID *id = t_alloc(in, (n + 1) * sizeof(*id)); DBSTATUS *st = t_alloc(in, (n + 1) * 4); HRESULT hr;
    if (!id || !st) return;
    for (i = 0; i < n; i++) r_dbid(in, &id[i]);
    if (FAILED(in->err)) return;
    hr = IRowSchemaChange_DeleteColumns((IRowSchemaChange *)s->srv, n, id, want ? st : NULL);
    w_u(out, hr); if (want) for (i = 0; i < n; i++) w_u(out, st[i]);
}
static void st_row(ST *s, ULONG method, BUF *in, BUF *out)
{
    IUnknown *u = NULL; HRESULT hr; GUID iid, rg; HROW h = DB_NULL_HROW; DBID d, *id; DWORD a, c; AGG *ag;
    if (method == 4) {
        r_guid(in, &iid); a = r_u(in); c = r_u(in);
        if (FAILED(in->err)) return;
        hr = IRow_GetSourceRowset((IRow *)s->srv, &iid, a ? &u : NULL, c ? &h : NULL);
        w_u(out, hr); w_u(out, h);
    } else {
        id = r_dbid(in, &d); r_guid(in, &rg); a = r_u(in); r_guid(in, &iid);
        if (FAILED(in->err)) return;
        ag = wants_rowset(&rg, &iid) ? rowset_outer() : NULL;
        hr = IRow_Open((IRow *)s->srv, (IUnknown *)ag, id, &rg, a, ag ? &kUnknown : &iid, &u);
        if (ag) u = rowset_done(ag, hr, FAILED(hr) ? NULL : u);
        w_u(out, hr);
    }
    if (FAILED(hr)) u = NULL;
    w_itf(out, &iid, u);
    if (u) IUnknown_Release(u);
}

static HRESULT WINAPI st_qi(IRpcStubBuffer *t, REFIID iid, void **pv)
{
    if (!pv) return E_POINTER;
    *pv = NULL;
    if (!same(iid, &kUnknown) && !same(iid, &kStubBuffer)) return E_NOINTERFACE;
    *pv = t; InterlockedIncrement(&((ST *)t)->ref); return S_OK;
}
static ULONG WINAPI st_addref(IRpcStubBuffer *t) { return InterlockedIncrement(&((ST *)t)->ref); }
static void WINAPI st_disconnect(IRpcStubBuffer *t) { IUnknown *u = InterlockedExchangePointer((void **)&((ST *)t)->srv, NULL); if (u) IUnknown_Release(u); }
static ULONG WINAPI st_release(IRpcStubBuffer *t)
{
    LONG n = InterlockedDecrement(&((ST *)t)->ref);
    if (!n) { st_disconnect(t); HeapFree(GetProcessHeap(), 0, t); InterlockedDecrement(&g_objs); }
    return n;
}
static HRESULT WINAPI st_connect(IRpcStubBuffer *t, IUnknown *srv)
{
    IUnknown *u = NULL; HRESULT hr;
    if (!srv) return E_POINTER;
    if (FAILED(hr = IUnknown_QueryInterface(srv, &kIID[((ST *)t)->kind], (void **)&u))) return hr;
    if ((u = InterlockedExchangePointer((void **)&((ST *)t)->srv, u))) IUnknown_Release(u);
    return S_OK;
}
static HRESULT WINAPI st_invoke(IRpcStubBuffer *t, RPCOLEMESSAGE *m, IRpcChannelBuffer *ch)
{
    ST *s = (ST *)t, me = *s; BUF in, out; HRESULT hr; ULONG k = m->iMethod;
    TR("stub kind %d method %lu srv=%lx, %lu bytes", me.kind, k, me.srv, m->cbBuffer);
    if (!me.srv) return CO_E_OBJNOTCONNECTED;
    ZeroMemory(&in, sizeof(in)); ZeroMemory(&out, sizeof(out)); out.ctx = MSHCTX_LOCAL;
    if (m->cbBuffer) {
        if (!(in.p = HeapAlloc(GetProcessHeap(), 0, m->cbBuffer))) return E_OUTOFMEMORY;
        CopyMemory(in.p, m->Buffer, m->cbBuffer); in.n = m->cbBuffer;
    }
    IRpcChannelBuffer_GetDestCtx(ch, &out.ctx, &out.cv);
    IUnknown_AddRef(me.srv);
    switch (me.kind) {
    case K_BIND: case K_CREATE: if (k == 3) st_bind(&me, &in, &out); else in.err = RPC_E_INVALIDMETHOD; break;
    case K_SCOPED: if (k == 3) st_bind(&me, &in, &out); else if (k >= 4 && k <= 6) st_scoped(&me, k, &in, &out); else if (k == 7) st_openrowset(&me, &in, &out); else in.err = RPC_E_INVALIDMETHOD; break;
    case K_ROW: if (k == 3) st_cols(&me, k, &in, &out); else if (k == 4 || k == 5) st_row(&me, k, &in, &out); else in.err = RPC_E_INVALIDMETHOD; break;
    case K_CHANGE: if (k == 3) st_cols(&me, k, &in, &out); else in.err = RPC_E_INVALIDMETHOD; break;
    case K_SCHEMA: if (k == 3 || k == 5) st_cols(&me, k, &in, &out); else if (k == 4) st_delcols(&me, &in, &out); else in.err = RPC_E_INVALIDMETHOD; break;
    case K_GETSESSION:
        if (k == 3) {
            GUID iid; IUnknown *u = NULL;
            r_guid(&in, &iid);
            if (SUCCEEDED(in.err)) { hr = IGetSession_GetSession((IGetSession *)me.srv, &iid, &u); if (FAILED(hr)) u = NULL; w_u(&out, hr); w_itf(&out, &iid, u); if (u) IUnknown_Release(u); }
        } else in.err = RPC_E_INVALIDMETHOD;
        break;
    }
    IUnknown_Release(me.srv);
    hr = FAILED(in.err) ? in.err : out.err;
    if (FAILED(hr) && hr != RPC_E_INVALIDMETHOD && hr != BADDATA) {     /* the call ran, its result cannot travel: an error result, not a fault */
        w_undo(&out, 0); out.err = S_OK; w_u(&out, hr);
        hr = out.err;
    }
    if (SUCCEEDED(hr)) {
        m->cbBuffer = out.n;
        hr = IRpcChannelBuffer_GetBuffer(ch, m, &kIID[me.kind]);
        if (SUCCEEDED(hr)) { CopyMemory(m->Buffer, out.p, out.n); m->cbBuffer = out.n; }
        else w_undo(&out, 0);
    }
    b_free(&in); b_free(&out);
    return hr;
}
static IRpcStubBuffer *WINAPI st_supported(IRpcStubBuffer *t, REFIID iid) { if (!same(iid, &kIID[((ST *)t)->kind])) return NULL; st_addref(t); return t; }
static ULONG WINAPI st_countrefs(IRpcStubBuffer *t) { return ((ST *)t)->srv != NULL; }
static HRESULT WINAPI st_dbgqi(IRpcStubBuffer *t, void **pv) { *pv = ((ST *)t)->srv; return *pv ? S_OK : CO_E_OBJNOTCONNECTED; }
static void WINAPI st_dbgrel(IRpcStubBuffer *t, void *pv) { }
static const IRpcStubBufferVtbl g_stvt = { st_qi, st_addref, st_release, st_connect, st_disconnect, st_invoke, st_supported, st_countrefs, st_dbgqi, st_dbgrel };

/* ------------------------------------------------------------------ class object */
static HRESULT WINAPI ps_qi(IPSFactoryBuffer *t, REFIID iid, void **pv)
{
    if (!pv) return E_POINTER;
    *pv = NULL;
    if (!same(iid, &kUnknown) && !same(iid, &kPSFactory)) return E_NOINTERFACE;
    *pv = t; return S_OK;
}
static ULONG WINAPI ps_ref(IPSFactoryBuffer *t) { return 2; }
static HRESULT WINAPI ps_proxy(IPSFactoryBuffer *t, IUnknown *outer, REFIID iid, IRpcProxyBuffer **pp, void **pv)
{
    int k = kind_of(iid); PX *p;
    if (!pp || !pv) return E_POINTER;
    *pp = NULL; *pv = NULL;
    if (k < 0) return E_NOINTERFACE;
    if (!outer) return E_INVALIDARG;
    if (!(p = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*p)))) return E_OUTOFMEMORY;
    p->v = g_pxvt[k]; p->bv = &g_pbvt; p->ref = 1; p->outer = outer; p->kind = k; InterlockedIncrement(&g_objs);
    *pp = (IRpcProxyBuffer *)&p->bv; *pv = p; IUnknown_AddRef(outer);
    return S_OK;
}
static HRESULT WINAPI ps_stub(IPSFactoryBuffer *t, REFIID iid, IUnknown *srv, IRpcStubBuffer **ps)
{
    int k = kind_of(iid); ST *s; HRESULT hr;
    if (!ps) return E_POINTER;
    *ps = NULL;
    if (k < 0) return E_NOINTERFACE;
    if (!(s = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*s)))) return E_OUTOFMEMORY;
    s->v = &g_stvt; s->ref = 1; s->kind = k; InterlockedIncrement(&g_objs);
    if (srv && FAILED(hr = st_connect((IRpcStubBuffer *)s, srv))) { st_release((IRpcStubBuffer *)s); return hr; }
    *ps = (IRpcStubBuffer *)s; return S_OK;
}
static const IPSFactoryBufferVtbl g_psvt = { ps_qi, ps_ref, ps_ref, ps_proxy, ps_stub };
static const IPSFactoryBufferVtbl *const g_ps = &g_psvt;

HRESULT WINAPI DllGetClassObject(REFCLSID c, REFIID iid, void **pv)
{
    if (!pv) return E_POINTER;
    *pv = NULL;
    if (!same(c, &kCLSID)) return CLASS_E_CLASSNOTAVAILABLE;
    return ps_qi((IPSFactoryBuffer *)&g_ps, iid, pv);
}
HRESULT WINAPI DllCanUnloadNow(void) { return g_objs ? S_FALSE : S_OK; }
BOOL WINAPI DllMain(HINSTANCE h, DWORD why, LPVOID r)
{
    if (why == DLL_PROCESS_ATTACH) { InitializeCriticalSection(&g_cs); DisableThreadLibraryCalls(h); }
    else if (why == DLL_PROCESS_DETACH && !r) DeleteCriticalSection(&g_cs);
    return TRUE;
}
