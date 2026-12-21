/* wisp.c - probe: the ink engine's server process (WISPTIS.EXE, CLSID A5B020FD): is its object created, and which interface can be
 * had across the process boundary? Needs the program rule Windows XP SP3 (KernelEx). WISP.EXE {IID} > out.txt */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
static void go(const CLSID *c, DWORD ctx, const IID *i, const char *n)
{
    IUnknown *u = NULL; DWORD t = GetTickCount(); HRESULT h = CoCreateInstance(c, NULL, ctx, i, (void **)&u);
    printf("%-34s ctx %02lx: %08lx after %lu ms\n", n, ctx, h, GetTickCount() - t); fflush(stdout);
    if (u) IUnknown_Release(u);
}
int main(int c, char **v)
{
    CLSID cl; IID p; WCHAR w[64]; IUnknown *u = NULL, *q = NULL; IClassFactory *f = NULL; HRESULT h; HMODULE m;
    CLSIDFromString(L"{A5B020FD-E04B-4e67-B65A-E7DEED25B2CF}", &cl);
    MultiByteToWideChar(0, 0, c > 1 ? v[1] : "{00000000-0000-0000-C000-000000000046}", -1, w, 64); CLSIDFromString(w, &p);
    printf("CoInitializeEx MTA %08lx\n", CoInitializeEx(NULL, 0));
    m = LoadLibraryA("C:\\PROGRA~1\\COMMON~1\\MICROS~1\\INK\\TPCPS.DLL"); printf("TPCPS loads: %p (%lu)\n", m, m ? 0 : GetLastError());
    h = CoGetClassObject(&cl, CLSCTX_LOCAL_SERVER, NULL, &IID_IClassFactory, (void **)&f); printf("class object %08lx\n", h);
    if (f) { h = IClassFactory_CreateInstance(f, NULL, &IID_IUnknown, (void **)&u); printf("CreateInstance(IUnknown) %08lx\n", h);
             if (u) { h = IUnknown_QueryInterface(u, &p, (void **)&q); printf("QueryInterface(asked) %08lx\n", h); } }
    go(&cl, CLSCTX_LOCAL_SERVER, &IID_IUnknown, "IUnknown"); go(&cl, CLSCTX_LOCAL_SERVER, &p, "asked interface"); go(&cl, 0x17, &p, "asked interface");
    printf("done\n"); fflush(stdout); return 0;
}
