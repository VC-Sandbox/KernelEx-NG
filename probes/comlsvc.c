/* comlsvc.c: can Windows 98's COM hand a client a class object that another process registered with
 * CoRegisterClassObject(CLSCTX_LOCAL_SERVER), when the registry has no LocalServer32 for the class
 * (Chromium's updater registers its system classes as AppID LocalService = <service>, an NT-only form)?
 *   COMLSVC server [secs]   register CLSID_T (IClassFactory -> a plain IUnknown object), stay for secs (default 60)
 *   COMLSVC server2 [secs]  the same with REGCLS_SUSPENDED + CoResumeClassObjects (what WRL's RegisterObjects does)
 *   COMLSVC client          CoCreateInstance(CLSID_T, CLSCTX_LOCAL_SERVER, IID_IUnknown); prints the HRESULT
 *   COMLSVC regapp / unreg  write / delete HKCR\CLSID\{T}\AppID + HKCR\AppID\{T}\LocalService=KexProbeSvc
 * Output to C:\COMLSVC.TXT (appended). */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
static const GUID CLSID_T = { 0x6b9c2a10, 0x1c3e, 0x4c55, { 0x9a, 0x11, 0x5e, 0x77, 0x31, 0x02, 0x98, 0xaa } };
static FILE *g_f;
static void out(const char *fmt, ...) { va_list a; va_start(a, fmt); vfprintf(g_f, fmt, a); va_end(a); fflush(g_f); }
static LONG g_objs;
static HRESULT STDMETHODCALLTYPE o_qi(IUnknown *t, REFIID r, void **p) { if (IsEqualIID(r, &IID_IUnknown)) { *p = t; IUnknown_AddRef(t); return S_OK; } *p = 0; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE o_ar(IUnknown *t) { return 2; }
static ULONG STDMETHODCALLTYPE o_rel(IUnknown *t) { return 1; }
static IUnknownVtbl o_vt = { o_qi, o_ar, o_rel };
static IUnknown g_obj = { &o_vt };
static HRESULT STDMETHODCALLTYPE f_qi(IClassFactory *t, REFIID r, void **p) { if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) { *p = t; return S_OK; } *p = 0; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE f_ar(IClassFactory *t) { return 2; }
static ULONG STDMETHODCALLTYPE f_rel(IClassFactory *t) { return 1; }
static HRESULT STDMETHODCALLTYPE f_ci(IClassFactory *t, IUnknown *o, REFIID r, void **p) { InterlockedIncrement(&g_objs); out("server: CreateInstance called\n"); return o_qi(&g_obj, r, p); }
static HRESULT STDMETHODCALLTYPE f_lock(IClassFactory *t, BOOL l) { return S_OK; }
static IClassFactoryVtbl f_vt = { f_qi, f_ar, f_rel, f_ci, f_lock };
static IClassFactory g_cf = { &f_vt };
#define GUIDS "{6B9C2A10-1C3E-4C55-9A11-5E77310298AA}"
int main(int argc, char **argv)
{
    const char *m = argc > 1 ? argv[1] : "client"; HRESULT hr;
    g_f = fopen("C:\\COMLSVC.TXT", "a"); if (!g_f) return 1;
    if (!strcmp(m, "regapp")) {
        HKEY k; LONG e = RegSetValueA(HKEY_CLASSES_ROOT, "CLSID\\" GUIDS, REG_SZ, "KexNG probe class", 17);
        if (!e && !RegOpenKeyA(HKEY_CLASSES_ROOT, "CLSID\\" GUIDS, &k)) { e = RegSetValueExA(k, "AppID", 0, REG_SZ, (BYTE *)GUIDS, sizeof GUIDS); RegCloseKey(k); }
        if (!e && !RegCreateKeyA(HKEY_CLASSES_ROOT, "AppID\\" GUIDS, &k)) { e = RegSetValueExA(k, "LocalService", 0, REG_SZ, (BYTE *)"KexProbeSvc", 12); RegCloseKey(k); }
        out("regapp %ld\n", e); return 0;
    }
    if (!strcmp(m, "unreg")) { out("unreg %ld %ld\n", RegDeleteKeyA(HKEY_CLASSES_ROOT, "CLSID\\" GUIDS), RegDeleteKeyA(HKEY_CLASSES_ROOT, "AppID\\" GUIDS)); return 0; }
    hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    out("%s: CoInitializeEx(MTA) %08lx\n", m, hr);
    if (FAILED(hr)) { hr = CoInitialize(NULL); out("%s: CoInitialize %08lx\n", m, hr); }
    if (!strcmp(m, "server") || !strcmp(m, "server2")) {
        DWORD cookie = 0; int secs = argc > 2 ? atoi(argv[2]) : 60, i, susp = !strcmp(m, "server2");
        hr = CoRegisterClassObject(&CLSID_T, (IUnknown *)&g_cf, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE | (susp ? REGCLS_SUSPENDED : 0), &cookie);
        out("%s: CoRegisterClassObject %08lx cookie %lu\n", m, hr, cookie);
        if (susp) {
            HRESULT (WINAPI *res)(void) = (HRESULT (WINAPI *)(void))GetProcAddress(GetModuleHandleA("OLE32.DLL"), "CoResumeClassObjects");
            out("server2: CoResumeClassObjects %s -> %08lx\n", res ? "exported" : "MISSING", res ? res() : 0);
        }
        for (i = 0; i < secs * 10; i++) { MSG msg; while (PeekMessageA(&msg, 0, 0, 0, PM_REMOVE)) DispatchMessageA(&msg); Sleep(100); }
        CoRevokeClassObject(cookie); out("server: done, %ld objects\n", g_objs);
    } else {
        IUnknown *u = NULL; IClassFactory *cf = NULL;
        hr = CoCreateInstance(&CLSID_T, NULL, CLSCTX_LOCAL_SERVER, &IID_IUnknown, (void **)&u);
        out("client: CoCreateInstance(LOCAL_SERVER) %08lx %p\n", hr, u);
        if (u) IUnknown_Release(u);
        hr = CoGetClassObject(&CLSID_T, CLSCTX_LOCAL_SERVER, NULL, &IID_IClassFactory, (void **)&cf);
        out("client: CoGetClassObject(LOCAL_SERVER) %08lx %p\n", hr, cf);
        if (cf) IClassFactory_Release(cf);
    }
    CoUninitialize(); return 0;
}
