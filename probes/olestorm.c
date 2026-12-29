/* olestorm.c - OLESTORM.EXE out seconds [flags]: Chromium's COM apartment check (OLECHKD.DLL, see olechk.c) asked over and over by several threads at once: is one answer in many wrong?
 * (Chrome 159, 2026-12-29: right many times on a thread, then once 0.) Threads: 4 in the MTA, 2 STA, 2 without COM; flags: 1 threads that only switch and use the processor, 2 threads are
 * made and ended all the time, 4 KERNEL32 calls between the checks, 8 COM is started and stopped on another thread, 16 a thread suspends the others and reads
 * their registers all the time (as profilers do), 32 the MTA threads also call CoCreateInstance for a class that is not there, 64 they start and stop COM once more around it,
 * 128 registry calls instead of COM, 256 only the start and stop of COM, 512 the same load without any check and without
 * OLECHKD.DLL, so without breakpoints (does it end?). 1024 with 512: COM started and stopped once per round,
 * as kexnt does for each answer. 2048 breakpoints set but no check made, so only
 * Windows' own use of the watched memory.,
 * 4096 the MTA and STA threads ask in the forms that end the program (insist_mta, insist_sta). The last lines say which threads did not end and where they are. For a wrong answer: the value that lay there, the thread's debug registers. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <objbase.h>
typedef DWORD (*F)(void); static F f1, f2, f3, f4; static volatile LONG stop; static HRESULT (WINAPI *ci)(LPVOID, DWORD); static void (WINAPI *cu)(void);
static int fl; static volatile LONG asked[3], wrong[3]; static struct { DWORD k, r, raw, dr3, dr6, dr7, want3, again, nth; } b[40]; static volatile LONG nb;
static DWORD WINAPI th(LPVOID p)
{
    int k = (int)(INT_PTR)p; DWORD tib, r, i = 0, e; char s[64]; __asm__ volatile("movl %%fs:0x18, %0" : "=r"(tib)); if (k) ci(0, k == 1 ? 2 : 0);
    while (!stop) {
        if (fl & (512 | 2048)) { i++; InterlockedIncrement(&asked[k]); if (fl & 1024) { HRESULT q = ci(0, 0); if (SUCCEEDED(q)) cu(); } goto load; }
        if ((fl & 4096) && k) { r = k == 2 ? f3() : f4(); i++; r = r == 1 ? (k == 2 ? 0x140 : 0x80) : 0xBAD; } else { r = (i & 1) ? f1() : f2(); i++; } e = k == 0 ? r == 0 : k == 1 ? (r & 0x1C0) == 0x80 : (r & 0x1C0) == 0x140; InterlockedIncrement(&asked[k]);
        if (!e) { LONG n = InterlockedIncrement(&nb) - 1; CONTEXT c; InterlockedIncrement(&wrong[k]);
            if (n < 40) { c.ContextFlags = CONTEXT_DEBUG_REGISTERS; GetThreadContext(GetCurrentThread(), &c); b[n].k = k; b[n].r = r; b[n].dr3 = c.Dr3; b[n].dr6 = c.Dr6; b[n].dr7 = c.Dr7; b[n].want3 = tib + 0xF80; b[n].nth = i; b[n].again = f1(); } }
load:   if (fl & 4) { HANDLE m = CreateMutexA(0, 0, 0); lstrcpyA(s, "x"); GetModuleHandleA("KERNEL32.DLL"); CloseHandle(m); }
        if ((fl & 32) && k == 2 && !(i & 3)) { static const GUID g = { 0x4991d34b, 0x80a1, 0x4291, { 0x83, 0xb6, 0x33, 0x28, 0x36, 0x6b, 0x90, 0x97 } }, u = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } }; void *x = 0;
            if (fl & 64) ci(0, 0); CoCreateInstance(&g, 0, 0x17, &u, &x); if (fl & 64) cu(); }
        if ((fl & 128) && k == 2 && !(i & 3)) { HKEY q; if (!RegOpenKeyExA(HKEY_CLASSES_ROOT, "CLSID\\{4991d34b-80a1-4291-83b6-3328366b9097}", 0, KEY_READ, &q)) RegCloseKey(q); }
        if ((fl & 256) && k == 2 && !(i & 3)) { ci(0, 0); cu(); }
        if (!(i & 63)) Sleep(i & 64 ? 0 : 1);
    }
    if (k) cu(); return 0;
}
static DWORD WINAPI busy(LPVOID p) { volatile DWORD x = 0; while (!stop) { int i; for (i = 0; i < 20000; i++) x += i; Sleep(0); } return x; }
static DWORD WINAPI nothing(LPVOID p) { return f1(); }
static DWORD WINAPI maker(LPVOID p) { while (!stop) { DWORD id; HANDLE h = CreateThread(0, 0, nothing, 0, 0, &id); if (h) { WaitForSingleObject(h, 5000); CloseHandle(h); } else Sleep(5); } return 0; }
static DWORD WINAPI comer(LPVOID p) { while (!stop) { ci(0, 0); Sleep(0); cu(); Sleep(1); } return 0; }
static HANDLE g_h[8];
static DWORD WINAPI sampler(LPVOID p) { int i = 0; while (!stop) { CONTEXT x; HANDLE t = g_h[i++ & 7]; if (!t) continue; if (SuspendThread(t) != (DWORD)-1) { x.ContextFlags = CONTEXT_FULL; GetThreadContext(t, &x); ResumeThread(t); } if (!(i & 31)) Sleep(1); } return 0; }
int main(int c, char **v)
{
    static const int kinds[8] = { 2, 2, 2, 2, 1, 1, 0, 0 }; HMODULE d, ol = LoadLibraryA("ole32.dll"); HANDLE h[16]; DWORD id; int i, n = 0; FILE *o = fopen(c > 1 ? v[1] : "C:\\OS.TXT", "w"); fl = c > 3 ? atoi(v[3]) : 0;
    ci = (void *)GetProcAddress(ol, "CoInitializeEx"); cu = (void *)GetProcAddress(ol, "CoUninitialize"); if (fl & 512) fl &= ~2; else { d = LoadLibraryA("OLECHKD.DLL"); if (!d) return 9; f1 = (F)GetProcAddress(d, "check"); f2 = (F)GetProcAddress(d, "check2"); f3 = (F)GetProcAddress(d, "insist_mta"); f4 = (F)GetProcAddress(d, "insist_sta"); }
    for (i = 0; i < 8; i++) g_h[i] = h[n++] = CreateThread(0, 0, th, (LPVOID)(INT_PTR)kinds[i], 0, &id);
    if (fl & 1) { h[n++] = CreateThread(0, 0, busy, 0, 0, &id); h[n++] = CreateThread(0, 0, busy, 0, 0, &id); } if (fl & 2) h[n++] = CreateThread(0, 0, maker, 0, 0, &id); if (fl & 8) h[n++] = CreateThread(0, 0, comer, 0, 0, &id);
    if (fl & 16) h[n++] = CreateThread(0, 0, sampler, 0, 0, &id);
    Sleep(1000 * (c > 2 ? atoi(v[2]) : 10)); stop = 1; WaitForMultipleObjects(n, h, TRUE, 10000);
    fprintf(o, "flags %d: asked/wrong: no COM %ld/%ld, STA %ld/%ld, MTA %ld/%ld\n", fl, asked[0], wrong[0], asked[1], wrong[1], asked[2], wrong[2]);
    for (i = 0; i < nb && i < 12; i++) fprintf(o, "  kind %lu check nr %lu: got %lx, asked again %lx; dr3 %lx (thread block + F80 %lx) dr6 %lx dr7 %lx\n", b[i].k, b[i].nth, b[i].r, b[i].again, b[i].dr3, b[i].want3, b[i].dr6, b[i].dr7);
    fprintf(o, "  threads not ended:"); for (i = 0; i < n; i++) if (WaitForSingleObject(h[i], 0)) fprintf(o, " %d", i); fprintf(o, " (0-3 MTA, 4-5 STA, 6-7 no COM)\n");
    for (i = 0; i < n; i++) if (WaitForSingleObject(h[i], 0)) { CONTEXT x; DWORD a, k; int m = 0; x.ContextFlags = CONTEXT_FULL; SuspendThread(h[i]); if (!GetThreadContext(h[i], &x)) x.Esp = x.Eip = 0;
        fprintf(o, "  thread %d eip %lx eax %lx stack:", i, x.Eip, x.Eax); for (a = x.Esp & ~3; m < 14 && a && a < x.Esp + 0x800 && !IsBadReadPtr((void *)a, 4); a += 4) { char nm[MAX_PATH], *q; MEMORY_BASIC_INFORMATION mi; k = *(DWORD *)a;
            if (k < 0x10000 || !VirtualQuery((void *)k, &mi, sizeof mi) || !mi.AllocationBase || !GetModuleFileNameA((HMODULE)mi.AllocationBase, nm, MAX_PATH) || k == (DWORD)mi.AllocationBase) continue;
            q = strrchr(nm, '\\'); fprintf(o, " %s+%lx", q ? q + 1 : nm, k - (DWORD)mi.AllocationBase); m++; } fprintf(o, "\n"); fflush(o); }
    fclose(o); TerminateProcess(GetCurrentProcess(), nb != 0); return 0;      /* a thread may still be inside COM */
}
