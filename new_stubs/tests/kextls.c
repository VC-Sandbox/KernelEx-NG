/* kextls.dll - test DLL with a static TLS directory and a TLS callback, loaded by kextest with
 * LoadLibrary (chrome.dll has static TLS and 6 callbacks). Windows 98 does not set up TLS for DLLs
 * loaded later; kexnt's LoadLibrary does (tls_ext.c). */
#include <windows.h>
#include <string.h>

__thread int tls_value = 42;
static volatile LONG cb_attach, cb_thread_attach, cb_thread_detach;

static void NTAPI tls_cb(PVOID h, DWORD reason, PVOID r)
{
    (void)h; (void)r;
    if (reason == DLL_PROCESS_ATTACH) InterlockedIncrement(&cb_attach);
    else if (reason == DLL_THREAD_ATTACH) InterlockedIncrement(&cb_thread_attach);
    else if (reason == DLL_THREAD_DETACH) InterlockedIncrement(&cb_thread_detach);
}
/* .CRT$XL? entries are collected between __xl_a and __xl_z by the mingw CRT into the TLS directory */
__attribute__((section(".CRT$XLB"), used)) PIMAGE_TLS_CALLBACK kextls_cb = tls_cb;

static int attach_tls = -1, attach_cb = -1;   /* seen inside DllMain(DLL_PROCESS_ATTACH) */

/* Build 197: GCC for mingw compiles __thread as EMULATED TLS (__emutls_get_address), so tls_value above never touches
 * the TLS slot. native_value lives in the image's .tls section (the TLS template) and is read the way MSVC and clang
 * code read static TLS (VSFilter's thread-safe statics): fs:[2Ch] -> slot array, [_tls_index] -> this thread's
 * block, + the variable's offset in the template. */
extern char _tls_start;                       /* mingw tlssup.c: first byte of the TLS template */
extern DWORD _tls_index;
__attribute__((section(".tls$KXT"))) int native_value = 42;
static int *native_ptr(void)
{
    DWORD *slots; BYTE *blk;
    __asm__ volatile("movl %%fs:0x2c, %0" : "=r"(slots));
    blk = (BYTE *)(ULONG_PTR)slots[_tls_index];
    if (!blk || IsBadReadPtr(blk + ((char *)&native_value - &_tls_start), 4)) return NULL;
    return (int *)(blk + ((char *)&native_value - &_tls_start));
}
static int attach_native = -1;
__declspec(dllexport) int get_native(void) { int *p = native_ptr(); return p ? *p : -2; }
__declspec(dllexport) void set_native(int v) { int *p = native_ptr(); if (p) *p = v; }
__declspec(dllexport) int get_attach_native(void) { return attach_native; }
__declspec(dllexport) int get_attach(int which) { return which ? attach_cb : attach_tls; }
__declspec(dllexport) int get_tls(void) { return tls_value; }
__declspec(dllexport) void set_tls(int v) { tls_value = v; }
__declspec(dllexport) LONG get_cb(int which)
{ return which == 0 ? cb_attach : which == 1 ? cb_thread_attach : cb_thread_detach; }
/* NT: TLS is set up and the TLS callbacks have run before the entry point. Reading tls_value here would
 * fault or read another module's slot if not - so only read it when the index slot holds something. */
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p)
{
    extern DWORD _tls_index;
    (void)h; (void)p;
    if (r == DLL_PROCESS_ATTACH) {
        attach_cb = (int)cb_attach;
        attach_tls = TlsGetValue(_tls_index) && !IsBadReadPtr(TlsGetValue(_tls_index), 4) ? tls_value : -2;
        attach_native = get_native();
    }
    return TRUE;
}

/* Build 197: a minimal in-process COM server, so kextest can have Windows 98's OLE32 load a copy of this DLL with
 * Windows' own LoadLibrary (CoGetClassObject) - the way DirectShow loads K-Lite's filters in Windows Media Player.
 * kexnt's DLL-entry hook must set up the TLS of such a DLL too (tls_ext.c kex_tls_foreign). */
static HRESULT WINAPI cf_qi(void *self, REFIID iid, void **out)
{
    static const GUID unk = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    static const GUID icf = { 1, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    if (!memcmp(iid, &unk, sizeof(GUID)) || !memcmp(iid, &icf, sizeof(GUID))) { *out = self; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cf_addref(void *self) { (void)self; return 2; }
static ULONG WINAPI cf_release(void *self) { (void)self; return 1; }
static HRESULT WINAPI cf_create(void *self, void *outer, REFIID iid, void **out) { (void)self; (void)outer; (void)iid; *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI cf_lock(void *self, BOOL l) { (void)self; (void)l; return S_OK; }
static void *cf_vtbl[5] = { (void *)cf_qi, (void *)cf_addref, (void *)cf_release, (void *)cf_create, (void *)cf_lock };
static void *cf_obj = cf_vtbl;
__declspec(dllexport) HRESULT WINAPI DllGetClassObject(REFCLSID c, REFIID iid, void **out) { (void)c; return cf_qi(&cf_obj, iid, out); }
__declspec(dllexport) HRESULT WINAPI DllCanUnloadNow(void) { return S_FALSE; }
