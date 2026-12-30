/* comsvcq.c - COMSVCQ.EXE out {class} {iid} ...: local-server class of an NT service: which interface does COM hand out?
 * CoCreateInstance(class, LOCAL_SERVER, IUnknown), then QueryInterface for each iid; then CoCreateInstance for each iid directly.
 * i686-w64-mingw32-gcc -O2 -o COMSVCQ.EXE comsvcq.c -lole32 -loleaut32 -luuid -Wl,--major-subsystem-version,6 -Wl,--minor-subsystem-version,0 */
#define COBJMACROS
#include <windows.h>
#include <stdio.h>
int main(int c, char **v)
{
    FILE *f = fopen(v[1], "w"); CLSID cl; IID ii; WCHAR w[80]; IUnknown *u = NULL, *q; HRESULT h; int i;
    setvbuf(f, NULL, _IONBF, 0);
    CoInitializeEx(NULL, getenv("MTA") ? COINIT_MULTITHREADED : COINIT_APARTMENTTHREADED);
    MultiByteToWideChar(0, 0, v[2], -1, w, 80); fprintf(f, "class %s %08lx\n", v[2], CLSIDFromString(w, &cl));
    h = CoCreateInstance(&cl, NULL, CLSCTX_LOCAL_SERVER, &IID_IUnknown, (void **)&u);
    fprintf(f, "create IUnknown %08lx %p\n", h, u);
    for (i = 3; i < c; i++) {
        MultiByteToWideChar(0, 0, v[i], -1, w, 80); IIDFromString(w, &ii); q = NULL;
        if (u) { h = IUnknown_QueryInterface(u, &ii, (void **)&q); fprintf(f, "qi %s %08lx %p\n", v[i], h, q); if (q) IUnknown_Release(q); q = NULL; }
        { IPSFactoryBuffer *pf = NULL; CLSID ps; h = CoGetPSClsid(&ii, &ps); fprintf(f, "  psclsid %08lx {%08lx}", h, ps.Data1);
          if (!h) { h = CoGetClassObject(&ps, CLSCTX_INPROC_SERVER, NULL, &IID_IPSFactoryBuffer, (void **)&pf); fprintf(f, "  factory %08lx", h);
            if (pf) { IRpcProxyBuffer *pb = NULL; void *pv = NULL; IUnknown *o = (IUnknown *)pf;
                h = pf->lpVtbl->CreateProxy(pf, o, &ii, &pb, &pv); fprintf(f, "  proxy %08lx", h); } }
          fprintf(f, "\n"); }
        h = CoCreateInstance(&cl, NULL, CLSCTX_LOCAL_SERVER, &ii, (void **)&q); fprintf(f, "create %s %08lx %p\n", v[i], h, q);
        if (q) IUnknown_Release(q);
    }
    if (u) IUnknown_Release(u);
    CoUninitialize(); fprintf(f, "end\n"); return 0;
}
