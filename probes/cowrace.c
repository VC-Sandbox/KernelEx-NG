/* cowrace.c [log [calls]] - calls from the MTA, one after another, into an STA thread that waits in CoWaitForMultipleHandles(0): how many are not
 * served within a second (a call that arrives while the wait looks at the queue must not be overlooked). Exit code: number of late calls.
 * i686-w64-mingw32-gcc -O1 -o cowrace.exe cowrace.c -lole32 -luuid -Wl,--major-subsystem-version,5 */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <stdio.h>
#include <stdlib.h>
static IStream *stm; static HANDLE done; static volatile LONG late, calls, longest; static int n = 3000;
static HRESULT WINAPI qi(IClassFactory *t, REFIID r, void **o) { if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) { *o = t; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ar(IClassFactory *t) { return 2; }
static ULONG WINAPI re(IClassFactory *t) { return 1; }
static HRESULT WINAPI ci(IClassFactory *t, IUnknown *u, REFIID r, void **o) { *o = NULL; return CLASS_E_CLASSNOTAVAILABLE; }
static HRESULT WINAPI ls(IClassFactory *t, BOOL b) { return S_OK; }
static IClassFactoryVtbl vt = { qi, ar, re, ci, ls }; static IClassFactory obj = { &vt };
static DWORD WINAPI worker(void *p)
{
    IClassFactory *c = NULL; IUnknown *u; int i; DWORD t;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (FAILED(CoGetInterfaceAndReleaseStream(stm, &IID_IClassFactory, (void **)&c))) { late = 9999; SetEvent(done); return 0; }
    for (i = 0; i < n && late < 5; i++) {
        t = GetTickCount(); IClassFactory_CreateInstance(c, NULL, &IID_IUnknown, (void **)&u); t = GetTickCount() - t; calls++;
        if ((LONG)t > longest) longest = t;
        if (t > 1000) late++;
        if (i % 7 == 0) Sleep(i % 3);
    }
    IClassFactory_Release(c); SetEvent(done); CoUninitialize(); return 0;
}
int main(int argc, char **argv)
{
    HRESULT (WINAPI *cw)(DWORD, DWORD, ULONG, HANDLE *, DWORD *) = (void *)GetProcAddress(GetModuleHandleA("OLE32.DLL"), "CoWaitForMultipleHandles"); DWORD id, ix, t = GetTickCount(); HANDLE h; int k; FILE *f = fopen(argc > 1 ? argv[1] : "C:\\COWRACE.LOG", "w");
    if (argc > 2) n = atoi(argv[2]);
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED); done = CreateEventA(NULL, TRUE, FALSE, NULL); CoMarshalInterThreadInterfaceInStream(&IID_IClassFactory, (IUnknown *)&obj, &stm);
    h = CreateThread(NULL, 0, worker, NULL, 0, &id);
    for (k = 0; k < 20 && cw(0, 5000, 1, &done, &ix) != S_OK; k++) { MSG m; while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m); }
    fprintf(f, "%ld calls in %lu ms, longest %ld ms, late %ld\n", calls, GetTickCount() - t, longest, late); fclose(f);
    WaitForSingleObject(h, 5000); return (int)late;
}
