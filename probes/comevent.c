/* comevent.c - COMEVENT.EXE > out: COM's event objects CLSID_ManualResetEvent / CLSID_StdEvent (Outlook 2010 creates
 * the first; Windows 98's OLE32 has neither - kexnt comsync_ext.c). Checks ISynchronize Wait/Signal/Reset, the
 * RPC_S_CALLPENDING timeout, auto-reset for StdEvent, ISynchronizeHandle, IMarshal, in an STA and in the MTA.
 * Built for NT 6.0 (runs with kexnt). */
#define COBJMACROS
#include <windows.h>
#include <objidl.h>
#include <stdio.h>
static const GUID C_STD = { 0x0000032B, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID C_MRE = { 0x0000032C, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID I_SYNC = { 0x00000030, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID I_SH = { 0x00000031, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static int fails;
static void ck(const char *w, HRESULT got, HRESULT want) { printf("%-44s %08lx %s\n", w, (unsigned long)got, got == want ? "ok" : "FAIL"); if (got != want) fails++; }
static void run(const char *apt)
{
    ISynchronize *s = NULL; ISynchronizeHandle *h = NULL; IUnknown *m = NULL; HANDLE ev = NULL; HRESULT hr; DWORD t;
    printf("--- %s\n", apt);
    hr = CoCreateInstance(&C_MRE, NULL, CLSCTX_INPROC_SERVER, &I_SYNC, (void **)&s); ck("create ManualResetEvent", hr, S_OK);
    if (!s) return;
    t = GetTickCount(); ck("Wait 200 ms, not signalled", ISynchronize_Wait(s, 0, 200), (HRESULT)0x80010115L);
    printf("   waited %lu ms\n", GetTickCount() - t);
    ck("Signal", ISynchronize_Signal(s), S_OK);
    ck("Wait after Signal", ISynchronize_Wait(s, 0, 0), S_OK);
    ck("Wait again (manual reset stays set)", ISynchronize_Wait(s, 0, 0), S_OK);
    ck("Reset", ISynchronize_Reset(s), S_OK);
    ck("Wait after Reset", ISynchronize_Wait(s, 0, 0), (HRESULT)0x80010115L);
    ck("QI ISynchronizeHandle", ISynchronize_QueryInterface(s, &I_SH, (void **)&h), S_OK);
    if (h) { ck("GetHandle", ISynchronizeHandle_GetHandle(h, &ev), S_OK); printf("   handle %p state %lu\n", ev, WaitForSingleObject(ev, 0)); ISynchronizeHandle_Release(h); }
    ck("QI IMarshal", ISynchronize_QueryInterface(s, &IID_IMarshal, (void **)&m), S_OK);
    if (m) IUnknown_Release(m);
    printf("   final Release -> %lu\n", ISynchronize_Release(s));
    s = NULL;
    hr = CoCreateInstance(&C_STD, NULL, CLSCTX_INPROC_SERVER, &I_SYNC, (void **)&s); ck("create StdEvent", hr, S_OK);
    if (!s) return;
    ck("Signal", ISynchronize_Signal(s), S_OK);
    ck("Wait (takes the signal)", ISynchronize_Wait(s, 0, 0), S_OK);
    ck("Wait again (auto reset)", ISynchronize_Wait(s, 0, 0), (HRESULT)0x80010115L);
    ISynchronize_Release(s);
    ck("aggregation refused", CoCreateInstance(&C_MRE, (IUnknown *)1, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&m), (HRESULT)0x80040110L);
}
int main(void)
{
    CoInitialize(NULL); run("STA"); CoUninitialize();
    CoInitializeEx(NULL, COINIT_MULTITHREADED); run("MTA"); CoUninitialize();
    printf("fails %d\n", fails);
    return fails;
}
