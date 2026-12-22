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

HRESULT KEXAPI kex_CoGetStdMarshalEx(IUnknown *outer, DWORD flags, IUnknown **inner)
{
    SMX *t;
    if (!inner) return E_INVALIDARG;
    *inner = NULL;
    if (!outer || (flags != 1 /* SMEXF_SERVER */ && flags != 2 /* SMEXF_HANDLER */)) return E_INVALIDARG;
    if (!(t = (SMX *)HeapAlloc(GetProcessHeap(), 0, sizeof(*t)))) return E_OUTOFMEMORY;
    t->inner_vt = &g_inner; t->marshal_vt = &g_marshal; t->ref = 1; t->outer = outer;
    *inner = (IUnknown *)t;
    {   static LONG k; if (InterlockedIncrement(&k) <= 5) { void kex_crashnote(const char *, DWORD, DWORD, DWORD, DWORD); kex_crashnote("CoGetStdMarshalEx: inner standard marshaler (flags, -, -, -)", flags, 0, 0, 0); } }
    return S_OK;
}
