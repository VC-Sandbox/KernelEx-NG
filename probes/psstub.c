/* psstub.c - probe: what COM does to marshal an interface, in one process: the proxy/stub DLL's IPSFactoryBuffer, CreateStub for an
 * interface on a dummy object, CreateProxy. Faults are printed with module and offset. PSSTUB.EXE dll {PSCLSID} {IID}... > out.txt */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdio.h>
static jmp_buf jb; static EXCEPTION_RECORD er; static DWORD st[48];
static EXCEPTION_DISPOSITION __cdecl hnd(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d)
{ (void)f; (void)d; if (r->ExceptionFlags & 6) return ExceptionContinueSearch; er = *r; er.ExceptionAddress = (void *)c->Eip; memcpy(st, (void *)c->Esp, sizeof st); longjmp(jb, 1); }
static HRESULT WINAPI qi(IUnknown *t, REFIID i, void **p) { (void)i; *p = t; return S_OK; }
static ULONG WINAPI ar(IUnknown *t) { (void)t; return 2; }
static HRESULT WINAPI dead(void) { return E_NOTIMPL; }
static void *vt[64]; static struct { void **v; } dum = { vt };
static void where(const char *w, DWORD a) { MEMORY_BASIC_INFORMATION m; char n[MAX_PATH] = "?"; if (VirtualQuery((void *)a, &m, sizeof m) && m.AllocationBase && GetModuleFileNameA(m.AllocationBase, n, MAX_PATH)) printf("%s%08lx %s+%lx\n", w, a, n, a - (DWORD)m.AllocationBase); else printf("%s%08lx\n", w, a); }
#define TRY(what, expr) do { DWORD reg[2]; reg[0] = __readfsdword(0); reg[1] = (DWORD)hnd; __writefsdword(0, (DWORD)reg); \
  if (!setjmp(jb)) { HRESULT h_ = (expr); __writefsdword(0, reg[0]); printf("%s: %08lx\n", what, h_); } \
  else { int i_; __writefsdword(0, reg[0]); printf("%s: EXCEPTION %08lx info %lx %lx\n", what, er.ExceptionCode, er.ExceptionInformation[0], er.ExceptionInformation[1]); where("   at ", (DWORD)er.ExceptionAddress); \
         for (i_ = 0; i_ < 48; i_++) { MEMORY_BASIC_INFORMATION m; if (VirtualQuery((void *)st[i_], &m, sizeof m) && m.State == MEM_COMMIT && m.AllocationBase && GetModuleHandleA(NULL) != m.AllocationBase && !IsBadCodePtr((FARPROC)st[i_]) && *(WORD *)m.AllocationBase == 0x5A4D) where("   stack ", st[i_]); } } fflush(stdout); } while (0)
int main(int c, char **v)
{
    typedef HRESULT (WINAPI *T_GCO)(REFCLSID, REFIID, void **); HMODULE m; T_GCO g; CLSID cl; IID iid; WCHAR w[64]; static IPSFactoryBuffer *f; int i;
    for (i = 0; i < 64; i++) vt[i] = (void *)dead; vt[0] = (void *)qi; vt[1] = (void *)ar; vt[2] = (void *)ar;
    setvbuf(stdout, NULL, _IONBF, 0); printf("args %d\n", c); if (c < 4) return 1; CoInitialize(NULL); m = LoadLibraryA(v[1]); g = (T_GCO)GetProcAddress(m, "DllGetClassObject"); printf("dll %p entry %p\n", m, g); if (!g) return 1;
    MultiByteToWideChar(0, 0, v[2], -1, w, 64); CLSIDFromString(w, &cl);
    TRY("DllGetClassObject(IPSFactoryBuffer)", g(&cl, &IID_IPSFactoryBuffer, (void **)&f));
    for (i = 3; f && i < c; i++) {
        static IRpcStubBuffer *s; static IRpcProxyBuffer *p; static void *o;
        s = NULL; p = NULL; o = NULL; MultiByteToWideChar(0, 0, v[i], -1, w, 64); CLSIDFromString(w, &iid); printf("%s\n", v[i]);
        TRY("  CreateStub", IPSFactoryBuffer_CreateStub(f, &iid, (IUnknown *)&dum, &s));
        TRY("  CreateProxy", IPSFactoryBuffer_CreateProxy(f, (IUnknown *)&dum, &iid, &p, &o));
        if (s) TRY("  stub release", (IRpcStubBuffer_Disconnect(s), (HRESULT)IRpcStubBuffer_Release(s)));
    }
    printf("done\n"); return 0;
}
