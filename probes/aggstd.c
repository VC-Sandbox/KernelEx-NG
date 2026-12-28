/* aggstd.c - AGGSTD.EXE out: does this Windows' OLE32 hand out an aggregatable standard marshaler (what CoGetStdMarshalEx's
 * SMEXF_HANDLER gives on Windows 2000)? Native test, subsystem 4.0.
 * i686-w64-mingw32-gcc -O2 -o AGGSTD.EXE aggstd.c -lole32 -luuid -Wl,--major-subsystem-version,4 -Wl,--minor-subsystem-version,0 */
#define COBJMACROS
#include <windows.h>
#include <stdio.h>
static LONG refs = 1; static IUnknown *inner; static FILE *f;
static HRESULT STDMETHODCALLTYPE qi(IUnknown *t, REFIID i, void **o)
{
    if (IsEqualIID(i, &IID_IUnknown)) { *o = t; refs++; return S_OK; }
    if (inner) { HRESULT h = IUnknown_QueryInterface(inner, i, o); fprintf(f, "    outer asked for {%08lx} -> inner %08lx\n", i->Data1, h); return h; }
    fprintf(f, "    outer asked for {%08lx} (no inner yet)\n", i->Data1);
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ar(IUnknown *t) { return ++refs; }
static ULONG STDMETHODCALLTYPE rl(IUnknown *t) { return --refs; }
static IUnknownVtbl vt = { qi, ar, rl }; static IUnknown outer = { &vt };
int main(int c, char **v)
{
    static const GUID cls[2] = { { 0x27, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } }, { 0x17, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } } };
    static const DWORD ids[] = { 3, 0x1b, 0x18, 0x20, 0x22, 0x1c733a30 }; int k, j; HRESULT h;
    f = fopen(v[1], "w"); setvbuf(f, NULL, _IONBF, 0); CoInitialize(NULL);
    for (k = 0; k < 2; k++) for (j = 0; j < 2; j++) {
        IUnknown *u = NULL; DWORD n; inner = NULL; refs = 1;
        h = CoCreateInstance(&cls[k], j ? &outer : NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u);
        fprintf(f, "class {%08lx} outer %d: %08lx %p\n", cls[k].Data1, j, h, u);
        if (FAILED(h) || !u) continue;
        if (j) inner = u;
        for (n = 0; n < 5; n++) { IID i = cls[0]; IUnknown *q = NULL; i.Data1 = ids[n]; h = IUnknown_QueryInterface(u, &i, (void **)&q); fprintf(f, "  inner qi {%08lx} %08lx (outer refs %ld)\n", ids[n], h, refs); if (q) IUnknown_Release(q); }
        fprintf(f, "  release %lu\n", IUnknown_Release(u)); inner = NULL;
    }
    {   /* OLE32's own class factories, and the default handler */
        HRESULT (WINAPI *g)(REFCLSID, REFIID, void **) = (void *)GetProcAddress(GetModuleHandleA("OLE32.DLL"), "DllGetClassObject"); DWORD n; GUID ci = cls[0];
        for (n = 0; n < 0x400; n++) {
            IClassFactory *cf = NULL; IUnknown *u = NULL; ci.Data1 = n;
            if (!g || FAILED(g(&ci, &IID_IClassFactory, (void **)&cf)) || !cf) continue;
            refs = 1; inner = NULL; h = IClassFactory_CreateInstance(cf, &outer, &IID_IUnknown, (void **)&u);
            fprintf(f, "ole32 class {%08lx}: aggregated create %08lx %p\n", n, h, u);
            if (SUCCEEDED(h) && u) { DWORD m; inner = u; for (m = 0; m < 5; m++) { IID i = cls[0]; IUnknown *q = NULL; i.Data1 = ids[m]; h = IUnknown_QueryInterface(u, &i, (void **)&q); fprintf(f, "  inner qi {%08lx} %08lx\n", ids[m], h); if (q) IUnknown_Release(q); } }
        }
        {   IUnknown *u = NULL; DWORD m; ci.Data1 = 0x12345678; refs = 1; inner = NULL; h = OleCreateDefaultHandler(&ci, &outer, &IID_IUnknown, (void **)&u);
            fprintf(f, "default handler: %08lx\n", h);
            if (u) { inner = u; for (m = 0; m < 5; m++) { IID i = cls[0]; IUnknown *q = NULL; i.Data1 = ids[m]; h = IUnknown_QueryInterface(u, &i, (void **)&q); fprintf(f, "  inner qi {%08lx} %08lx\n", ids[m], h); if (q) IUnknown_Release(q); } } }
    }
    CoUninitialize(); fprintf(f, "end\n"); return 0;
}
