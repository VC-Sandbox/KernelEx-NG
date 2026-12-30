/* teb0f80.c: what does a program find at its thread block + 0F80h (NT: TEB->ReservedForOle, COM's per-thread data)
 * when it reads it the way Chromium's base::win::GetComApartmentTypeForThread does: mov eax,fs:[18h]; mov eax,[eax+0F80h];
 * then [eax+0Ch] = apartment flags (STA 80h, MTA 140h). Prints, for the main thread and 6 new threads, before COM,
 * after CoInitializeEx(MTA) and after CoInitializeEx(STA): the TIB address, the dword at +0F80h, VirtualQuery of it,
 * and the flags if the value points to readable memory. Log: the path given on the command line (default C:\TEB0F80.TXT) (GUI program). */
#include <windows.h>
#include <stdio.h>
static FILE *lg; static CRITICAL_SECTION cs;
static void show(const char *who, const char *when)
{
    BYTE *tib; DWORD v = 0, fl = 0xFFFFFFFF; MEMORY_BASIC_INFORMATION mb;
    __asm__ volatile("movl %%fs:0x18, %0" : "=r"(tib));
    if (!IsBadReadPtr(tib + 0xF80, 4)) v = *(DWORD *)(tib + 0xF80); else v = 0xBADBAD;
    if (v && v != 0xBADBAD && !IsBadReadPtr((void *)(v + 0xC), 4)) fl = *(DWORD *)(v + 0xC);
    VirtualQuery(tib + 0xF80, &mb, sizeof(mb));
    EnterCriticalSection(&cs);
    fprintf(lg, "%-6s %-10s tid %08lx tib %p [tib+F80] %08lx flags %08lx | region base %p size %lx state %lx type %lx prot %lx\n",
            who, when, GetCurrentThreadId(), tib, v, fl, mb.BaseAddress, (DWORD)mb.RegionSize, mb.State, mb.Type, mb.Protect);
    fflush(lg); LeaveCriticalSection(&cs);
}
typedef HRESULT (WINAPI *CIE)(LPVOID, DWORD);
static CIE cie;
static DWORD WINAPI th(LPVOID p)
{
    char n[8]; int i = (int)(INT_PTR)p; sprintf(n, "thr%d", i);
    show(n, "start");
    if (cie) { cie(NULL, i & 1 ? 2 : 0); show(n, i & 1 ? "after STA" : "after MTA"); CoUninitialize(); show(n, "after uninit"); }
    return 0;
}
int WINAPI WinMain(HINSTANCE a, HINSTANCE b, LPSTR c, int d)
{
    HANDLE h[6]; int i;
    InitializeCriticalSection(&cs); lg = fopen(*c ? c : "C:\\TEB0F80.TXT", "w"); if (!lg) return 1;
    cie = (CIE)(void *)GetProcAddress(LoadLibraryA("OLE32.DLL"), "CoInitializeEx");
    fprintf(lg, "teb0f80 probe, CoInitializeEx %p, version %08lx\n", (void *)cie, GetVersion());
    show("main", "start");
    if (cie) { cie(NULL, 0); show("main", "after MTA"); }
    for (i = 0; i < 6; i++) h[i] = CreateThread(NULL, 0, th, (LPVOID)(INT_PTR)i, 0, NULL);
    WaitForMultipleObjects(6, h, TRUE, 10000);
    fprintf(lg, "done\n"); fclose(lg); return 0;
}
