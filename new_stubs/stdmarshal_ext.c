/*
 * stdmarshal_ext.c - KernelEx-NG build 216: OLE32 CoGetStdMarshalEx (Windows 2000 and later).
 *
 * Microsoft Edge Update's proxy DLL (psmachine.dll) creates ATL objects whose construction calls
 * CoGetStdMarshalEx(GetControllingUnknown(), SMEXF_HANDLER, &inner), asks the inner object for IMarshal and forwards
 * its own IMarshal to it. Windows 98's OLE32 has no such function: the delay-load failed (exception C06D007F in
 * PSMACHINE.DLL) and Edge Update died during the hand-off.
 *
 * Written from the documented interfaces (objbase.h CoGetStdMarshalEx, objidl.h IMarshal): the inner object is a
 * non-delegating IUnknown that hands out an IMarshal whose IUnknown delegates to the controlling object (COM's rules
 * for aggregation). Each IMarshal method is answered by Windows 98's own standard marshaler (CoGetStandardMarshal) for
 * the interface in question; DisconnectObject goes to CoDisconnectObject of the controlling object.
 */
#include "kexnt_common.h"
#include <objidl.h>
#include <stddef.h>

typedef HRESULT (WINAPI *T_CGSM)(REFIID, IUnknown *, DWORD, LPVOID, DWORD, IMarshal **);
typedef HRESULT (WINAPI *T_CDO)(IUnknown *, DWORD);

typedef struct SMX {
    IUnknownVtbl *inner_vt;          /* non-delegating IUnknown (what CoGetStdMarshalEx returns) */
    IMarshalVtbl *marshal_vt;        /* IMarshal, IUnknown delegating to the controlling object */
    LONG ref;
    IUnknown *outer;                 /* not counted (aggregation rule) */
} SMX;
#define FROM_INNER(p)   ((SMX *)(p))
#define FROM_MARSHAL(p) ((SMX *)((BYTE *)(p) - offsetof(SMX, marshal_vt)))

static const IID k_unk = {0x00000000,0,0,{0xC0,0,0,0,0,0,0,0x46}};
static const IID k_marshal = {0x00000003,0,0,{0xC0,0,0,0,0,0,0,0x46}};

static T_CGSM cgsm(void) { static T_CGSM f; if (!f) f = (T_CGSM)(void *)kex_sysproc("OLE32.DLL", "CoGetStandardMarshal"); return f; }

void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);   /* crashlog_ext.c */

/* ---- inner (non-delegating) IUnknown ---- */
static HRESULT STDMETHODCALLTYPE in_qi(IUnknown *u, REFIID iid, void **out)
{
    SMX *t = FROM_INNER(u);
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &k_unk)) { *out = u; InterlockedIncrement(&t->ref); return S_OK; }
    if (IsEqualIID(iid, &k_marshal)) { *out = &t->marshal_vt; t->outer->lpVtbl->AddRef(t->outer); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE in_addref(IUnknown *u) { return (ULONG)InterlockedIncrement(&FROM_INNER(u)->ref); }
static ULONG STDMETHODCALLTYPE in_release(IUnknown *u)
{
    SMX *t = FROM_INNER(u); LONG r = InterlockedDecrement(&t->ref);
    if (!r) HeapFree(GetProcessHeap(), 0, t);
    return (ULONG)r;
}
static IUnknownVtbl g_inner = { in_qi, in_addref, in_release };

/* ---- IMarshal, delegating IUnknown ---- */
static HRESULT STDMETHODCALLTYPE m_qi(IMarshal *m, REFIID iid, void **out) { IUnknown *o = FROM_MARSHAL(m)->outer; return o->lpVtbl->QueryInterface(o, iid, out); }
static ULONG STDMETHODCALLTYPE m_addref(IMarshal *m) { IUnknown *o = FROM_MARSHAL(m)->outer; return o->lpVtbl->AddRef(o); }
static ULONG STDMETHODCALLTYPE m_release(IMarshal *m) { IUnknown *o = FROM_MARSHAL(m)->outer; return o->lpVtbl->Release(o); }
static HRESULT std_for(IMarshal *m, REFIID riid, void *pv, DWORD ctx, void *pvctx, DWORD fl, IMarshal **out)
{
    T_CGSM f = cgsm();
    if (!f) return E_NOTIMPL;
    return f(riid, pv ? (IUnknown *)pv : FROM_MARSHAL(m)->outer, ctx, pvctx, fl, out);
}
static HRESULT STDMETHODCALLTYPE m_getclass(IMarshal *m, REFIID riid, void *pv, DWORD ctx, void *pvctx, DWORD fl, CLSID *clsid)
{
    IMarshal *s; HRESULT h = std_for(m, riid, pv, ctx, pvctx, fl, &s);
    if (FAILED(h)) return h;
    h = s->lpVtbl->GetUnmarshalClass(s, riid, pv, ctx, pvctx, fl, clsid); s->lpVtbl->Release(s); return h;
}
static HRESULT STDMETHODCALLTYPE m_getsize(IMarshal *m, REFIID riid, void *pv, DWORD ctx, void *pvctx, DWORD fl, DWORD *size)
{
    IMarshal *s; HRESULT h = std_for(m, riid, pv, ctx, pvctx, fl, &s);
    if (FAILED(h)) return h;
    h = s->lpVtbl->GetMarshalSizeMax(s, riid, pv, ctx, pvctx, fl, size); s->lpVtbl->Release(s); return h;
}
static HRESULT STDMETHODCALLTYPE m_marshal(IMarshal *m, IStream *stm, REFIID riid, void *pv, DWORD ctx, void *pvctx, DWORD fl)
{
    IMarshal *s; HRESULT h = std_for(m, riid, pv, ctx, pvctx, fl, &s);
    if (FAILED(h)) return h;
    h = s->lpVtbl->MarshalInterface(s, stm, riid, pv, ctx, pvctx, fl); s->lpVtbl->Release(s); return h;
}
static HRESULT STDMETHODCALLTYPE m_unmarshal(IMarshal *m, IStream *stm, REFIID riid, void **out)
{
    IMarshal *s; HRESULT h = std_for(m, riid, NULL, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL, &s);
    if (FAILED(h)) return h;
    h = s->lpVtbl->UnmarshalInterface(s, stm, riid, out); s->lpVtbl->Release(s); return h;
}
static HRESULT STDMETHODCALLTYPE m_releasedata(IMarshal *m, IStream *stm)
{
    static const IID unk = {0x00000000,0,0,{0xC0,0,0,0,0,0,0,0x46}};
    IMarshal *s; HRESULT h = std_for(m, &unk, NULL, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL, &s);
    if (FAILED(h)) return h;
    h = s->lpVtbl->ReleaseMarshalData(s, stm); s->lpVtbl->Release(s); return h;
}
static HRESULT STDMETHODCALLTYPE m_disconnect(IMarshal *m, DWORD res)
{
    static T_CDO f; if (!f) f = (T_CDO)(void *)kex_sysproc("OLE32.DLL", "CoDisconnectObject");
    return f ? f(FROM_MARSHAL(m)->outer, res) : S_OK;
}
static IMarshalVtbl g_marshal = { m_qi, m_addref, m_release, m_getclass, m_getsize, m_marshal, m_unmarshal, m_releasedata, m_disconnect };

/* build NEXT: SMEXF_HANDLER, the client side. The inner object has to BE the proxy side of the remote object: OLE32 asks the
 * wrapper for its identity (interface 0000001b), unmarshals into it, and the wrapper hands every later QueryInterface to
 * it. The IMarshal above only forwards single calls, so CoCreateInstance of Edge Update's service class ended with E_NOINTERFACE
 * even for IUnknown, and Microsoft's small Edge installer gave up. Windows 98's OLE32 makes such an object itself, for
 * aggregation, through the class factory it exports (probes/aggstd.c: IMarshal and 0000001b both answered). */
/* OLE32's object counts its owner up and down inside CreateInstance and QueryInterface. An ATL wrapper calls us, and is asked for
 * its identity, with its own count still 0: that count going 1 -> 0 deleted the wrapper in the middle of the call. So OLE32's
 * object gets `co` as its owner: it counts for itself while we set up and passes everything on to the wrapper afterwards.
 * Identity and IMarshal are fetched once, during that time, and handed out without asking OLE32 again.
 * Interface 00000021 (one method after IUnknown: the inner object's own interface for an IID): psmachine.dll requires it at
 * construction and answers 00000020 (IMultiQI) and 0000013d through it. */
typedef struct HND {
    IUnknownVtbl *vt; IUnknownVtbl *co_vt; struct IUVtbl *iu_vt;
    LONG ref, setup, count; IUnknown *outer, *def, *id, *mar;
} HND;
typedef struct IUVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **); ULONG (STDMETHODCALLTYPE *AddRef)(void *); ULONG (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *QueryInternalInterface)(void *, REFIID, void **);
} IUVtbl;
#define FROM_CO(p) ((HND *)((BYTE *)(p) - offsetof(HND, co_vt)))
#define FROM_IU(p) ((HND *)((BYTE *)(p) - offsetof(HND, iu_vt)))
static const IID k_identity = {0x0000001b,0,0,{0xC0,0,0,0,0,0,0,0x46}}, k_internal = {0x00000021,0,0,{0xC0,0,0,0,0,0,0,0x46}};

static HRESULT STDMETHODCALLTYPE co_qi(IUnknown *u, REFIID iid, void **out) { IUnknown *o = FROM_CO(u)->outer; return o->lpVtbl->QueryInterface(o, iid, out); }
static ULONG STDMETHODCALLTYPE co_addref(IUnknown *u) { HND *t = FROM_CO(u); return t->setup ? (ULONG)InterlockedIncrement(&t->count) : t->outer->lpVtbl->AddRef(t->outer); }
static ULONG STDMETHODCALLTYPE co_release(IUnknown *u) { HND *t = FROM_CO(u); return t->setup ? (ULONG)InterlockedDecrement(&t->count) : t->outer->lpVtbl->Release(t->outer); }
static IUnknownVtbl g_co = { co_qi, co_addref, co_release };

static HRESULT STDMETHODCALLTYPE h_qi(IUnknown *u, REFIID iid, void **out)
{
    HND *t = (HND *)u; IUnknown *r;
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &k_unk)) { InterlockedIncrement(&t->ref); *out = u; return S_OK; }
    r = IsEqualIID(iid, &k_identity) ? t->id : IsEqualIID(iid, &k_marshal) ? t->mar : IsEqualIID(iid, &k_internal) ? (IUnknown *)&t->iu_vt : NULL;
    if (r) { t->outer->lpVtbl->AddRef(t->outer); *out = r; return S_OK; }
    return t->def->lpVtbl->QueryInterface(t->def, iid, out);     /* the remote object's interfaces */
}
static ULONG STDMETHODCALLTYPE h_addref(IUnknown *u) { return (ULONG)InterlockedIncrement(&((HND *)u)->ref); }
static ULONG STDMETHODCALLTYPE h_release(IUnknown *u)
{
    HND *t = (HND *)u; LONG r = InterlockedDecrement(&t->ref);
    if (!r) { t->setup = 1; t->count = 1; t->def->lpVtbl->Release(t->def); HeapFree(GetProcessHeap(), 0, t); }   /* the wrapper is going: count for ourselves */
    return (ULONG)r;
}
static IUnknownVtbl g_hnd = { h_qi, h_addref, h_release };

static HRESULT STDMETHODCALLTYPE iu_qi(void *p, REFIID iid, void **out) { IUnknown *o = FROM_IU(p)->outer; return o->lpVtbl->QueryInterface(o, iid, out); }
static ULONG STDMETHODCALLTYPE iu_addref(void *p) { IUnknown *o = FROM_IU(p)->outer; return o->lpVtbl->AddRef(o); }
static ULONG STDMETHODCALLTYPE iu_release(void *p) { IUnknown *o = FROM_IU(p)->outer; return o->lpVtbl->Release(o); }
static HRESULT STDMETHODCALLTYPE iu_internal(void *p, REFIID iid, void **out) { return h_qi((IUnknown *)FROM_IU(p), iid, out); }
static IUVtbl g_iu = { iu_qi, iu_addref, iu_release, iu_internal };

static HRESULT handler_inner(IUnknown *outer, IUnknown **inner)
{
    typedef HRESULT (WINAPI *T_GCO)(REFCLSID, REFIID, void **);
    static const GUID std_marshal = {0x00000017,0,0,{0xC0,0,0,0,0,0,0,0x46}}, cf_iid = {0x00000001,0,0,{0xC0,0,0,0,0,0,0,0x46}};
    T_GCO f = (T_GCO)(void *)kex_sysproc("OLE32.DLL", "DllGetClassObject"); IClassFactory *cf = NULL; HRESULT h; HND *t;
    if (!f) return E_NOTIMPL;
    h = f(&std_marshal, &cf_iid, (void **)&cf);
    if (FAILED(h)) return h;
    if (!(t = (HND *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*t)))) { cf->lpVtbl->Release(cf); return E_OUTOFMEMORY; }
    t->vt = &g_hnd; t->co_vt = &g_co; t->iu_vt = &g_iu; t->ref = 1; t->outer = outer; t->setup = 1; t->count = 1;
    h = cf->lpVtbl->CreateInstance(cf, (IUnknown *)&t->co_vt, &k_unk, (void **)&t->def);
    cf->lpVtbl->Release(cf);
    if (SUCCEEDED(h)) {
        h = t->def->lpVtbl->QueryInterface(t->def, &k_identity, (void **)&t->id);    /* counted on `co` only: dropped with the set-up */
        if (SUCCEEDED(h)) h = t->def->lpVtbl->QueryInterface(t->def, &k_marshal, (void **)&t->mar);
        if (FAILED(h)) t->def->lpVtbl->Release(t->def);
    }
    if (FAILED(h)) { HeapFree(GetProcessHeap(), 0, t); return h; }
    t->setup = 0;
    *inner = (IUnknown *)t;
    return S_OK;
}

HRESULT KEXAPI kex_CoGetStdMarshalEx(IUnknown *outer, DWORD flags, IUnknown **inner)
{
    SMX *t;
    if (!inner) return E_INVALIDARG;
    *inner = NULL;
    if (!outer || (flags != 1 /* SMEXF_SERVER */ && flags != 2 /* SMEXF_HANDLER */)) return E_INVALIDARG;
    if (flags == 2) {
        HRESULT h = handler_inner(outer, inner);
        static LONG k2; if (InterlockedIncrement(&k2) <= 5) kex_crashnote("CoGetStdMarshalEx: client handler over OLE32's own object (result)", (DWORD)h, 0, 0, 0);
        if (SUCCEEDED(h)) return h;
    }
    if (!(t = (SMX *)HeapAlloc(GetProcessHeap(), 0, sizeof(*t)))) return E_OUTOFMEMORY;
    t->inner_vt = &g_inner; t->marshal_vt = &g_marshal; t->ref = 1; t->outer = outer;
    *inner = (IUnknown *)t;
    {   static LONG k; if (InterlockedIncrement(&k) <= 5) { void kex_crashnote(const char *, DWORD, DWORD, DWORD, DWORD); kex_crashnote("CoGetStdMarshalEx: inner standard marshaler (flags, -, -, -)", flags, 0, 0, 0); } }
    return S_OK;
}
