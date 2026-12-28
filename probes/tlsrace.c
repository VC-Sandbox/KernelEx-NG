/* tlsrace.c - probe: a DLL with static TLS is loaded and freed all the time while threads start and end. Prints the TLS slot the DLL gets (Windows 98
 * has 80; compiled code reads fs:[2Ch][slot]), whether each load's data arrives in a thread that lives on, and whether anything was written behind the
 * 80 slots of a thread's record (a list of VWIN32's is there: blue screen 0E at VWIN32(05)+2363 when the thread ends).
 * needs LATETLS.DLL (latetls.c) next to it. program: i686-w64-mingw32-gcc -O2 -s -Wl,--major-subsystem-version,6,--major-os-version,6 -o tlsrace.exe tlsrace.c
 * tlsrace [seconds] [threads] [slots the program takes first] */
#include <windows.h>
#include <stdio.h>
static volatile LONG stop, started, stray, noval, loads; static DWORD where[8], what[8]; static DWORD (*volatile val)(void);
static HANDLE ev[4];
static DWORD WINAPI shortlife(LPVOID p)
{
    DWORD *tdb = (DWORD *)((BYTE *)(ULONG_PTR)__readfsdword(0x18) - 8); int i;
    if ((ULONG_PTR)p & 1) Sleep(0); else { HANDLE e = CreateEventA(NULL, FALSE, FALSE, NULL); if (e) CloseHandle(e); }
    for (i = 0x1D0 / 4; i < 0x228 / 4; i++) {
        if (i >= 0x1F4 / 4 && i < 0x200 / 4) continue;                      /* Windows' own: thread, parameter, start address */
        if (i >= 0x210 / 4) break;
        if (tdb[i]) { LONG n = InterlockedIncrement(&stray); if (n <= 8) { where[n - 1] = i * 4; what[n - 1] = tdb[i]; } tdb[i] = 0; }
    }
    return 0;
}
static DWORD WINAPI churn(LPVOID p)
{
    DWORD id; (void)p;
    while (!stop) {
        HANDLE h[4]; int i, n = 0;
        for (i = 0; i < 4; i++) if ((h[n] = CreateThread(NULL, 0, shortlife, (LPVOID)(ULONG_PTR)i, 0, &id))) n++;
        InterlockedExchangeAdd(&started, n);
        for (i = 0; i < n; i++) { if (i & 1) WaitForSingleObject(h[i], 10000); CloseHandle(h[i]); }
        Sleep(0);
    }
    return 0;
}
static DWORD WINAPI resident(LPVOID p)        /* a thread that lives on: must see each load's data */
{
    HANDLE *e = (HANDLE *)p;
    for (;;) { WaitForSingleObject(e[0], INFINITE); if (stop) return 0; if (val() != 0x1234ABCD) InterlockedIncrement(&noval); SetEvent(e[1]); }
}
static DWORD index_of(HMODULE h)
{
    BYTE *b = (BYTE *)h; IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    return *(DWORD *)(ULONG_PTR)((IMAGE_TLS_DIRECTORY *)(b + nt->OptionalHeader.DataDirectory[9].VirtualAddress))->AddressOfIndex;
}
int main(int c, char **v)
{
    DWORD secs = c > 1 ? atoi(v[1]) : 30, n = c > 2 ? atoi(v[2]) : 3, id, t0, i; HANDLE t[16], r; FILE *f; DWORD take = c > 3 ? atoi(v[3]) : 0, first = 0, last = 0, lo = ~0u, hi = 0;
    for (i = 0; i < take; i++) { last = TlsAlloc(); if (!i) first = last; }
    if (n > 16) n = 16;
    ev[0] = CreateEventA(NULL, FALSE, FALSE, NULL); ev[1] = CreateEventA(NULL, FALSE, FALSE, NULL);
    r = CreateThread(NULL, 0, resident, ev, 0, &id);
    for (i = 0; i < n; i++) t[i] = CreateThread(NULL, 0, churn, NULL, 0, &id);
    for (t0 = GetTickCount(); GetTickCount() - t0 < secs * 1000; ) {
        HMODULE h = LoadLibraryA("LATETLS.DLL");
        if (!h) { printf("LATETLS.DLL not loaded: %lu\n", GetLastError()); return 1; }
        val = (DWORD (*)(void))GetProcAddress(h, "Val"); loads++; { DWORD x = index_of(h); if (x < lo) lo = x; if (x > hi) hi = x; }
        if (val() != 0x1234ABCD) noval++;
        SetEvent(ev[0]); WaitForSingleObject(ev[1], 10000);
        FreeLibrary(h);
    }
    stop = 1; SetEvent(ev[0]); WaitForMultipleObjects(n, t, TRUE, 20000); WaitForSingleObject(r, 5000); Sleep(300);
    f = fopen("C:\\tlsrace.txt", "w");
    for (i = 0; i < 2; i++) { FILE *o = i ? f : stdout; DWORD k; if (!o) continue;
        for (k = 0; k < 8 && k < (DWORD)stray; k++) fprintf(o, "stray value %08lx at record offset %03lx\n", what[k], where[k]);
        fprintf(o, "the program took %lu slots (%lu to %lu); the DLL got slot %lu to %lu%s\n", take, first, last, lo, hi, hi >= 80 ? " - Windows 98 has only 80" : "");
        fprintf(o, "%ld loads, %ld threads, %ld stray values, %ld times the data was missing\ntlsrace: %ld failures\n", loads, started, stray, noval, stray + noval + (hi >= 80)); }
    if (f) fclose(f);
    return stray + noval + (hi >= 80) != 0;
}
