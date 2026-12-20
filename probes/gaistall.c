/* gaistall: do processes that call Windows 98's IPHLPAPI GetAdaptersInfo for the first time AT THE SAME MOMENT stall?
   The first call loads IPCFGDLL.DLL, whose DllMain asks the network VxDs (VDHCP/VNBT) with DeviceIoControl. On the
   ThinkPad T41, two Mypal 78 content processes that started 2 s apart both hung there (KEXHANG: main thread in
   IPCFGDLL DllMain -> DeviceIoControl, 3 threads, page never loaded) once in 10 starts.
   gaistall [n] [rounds]: per round, n child processes wait on one named event, then each loads IPHLPAPI and calls
   GetAdaptersInfo; each child writes how long LoadLibrary and the call took. Built as a Windows 98 program (subsystem
   4.0) on purpose: plain Windows 98 code, no KexNG. Output: gaistall.txt */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
typedef DWORD (WINAPI *T_GAI)(void *, PULONG);

static int child(const char *ev, const char *out)
{
    HANDLE e = OpenEventA(SYNCHRONIZE, FALSE, ev); DWORD t0, t1, t2, r = 0xFFFFFFFF; ULONG sz = 0; HMODULE m; T_GAI g; FILE *f;
    if (e) WaitForSingleObject(e, 30000);
    t0 = GetTickCount();
    m = LoadLibraryA("IPHLPAPI.DLL");
    t1 = GetTickCount();
    g = m ? (T_GAI)(void *)GetProcAddress(m, "GetAdaptersInfo") : NULL;
    if (g) r = g(NULL, &sz);
    t2 = GetTickCount();
    if ((f = fopen(out, "w")) != NULL) { fprintf(f, "%lu %lu %lu %lu\n", t1 - t0, t2 - t1, r, sz); fclose(f); }
    return 0;
}

int main(int argc, char **argv)
{
    char self[MAX_PATH], cmd[MAX_PATH * 2], ev[64], out[MAX_PATH]; int n, rounds, rd, i, slow = 0, hung = 0; FILE *o;
    if (argc >= 4 && !strcmp(argv[1], "child")) return child(argv[2], argv[3]);
    n = argc > 1 ? atoi(argv[1]) : 2; rounds = argc > 2 ? atoi(argv[2]) : 5;
    if (n < 1 || n > 16) n = 2;
    GetModuleFileNameA(NULL, self, sizeof self);
    o = fopen("gaistall.txt", "w"); if (!o) return 1;
    fprintf(o, "%d processes at once, %d rounds\n", n, rounds); fflush(o);
    for (rd = 0; rd < rounds; rd++) {
        HANDLE go, ph[16]; DWORD t0, w;
        sprintf(ev, "kexprobe.gaistall.%lu.%d", GetCurrentProcessId(), rd);
        go = CreateEventA(NULL, TRUE, FALSE, ev);
        for (i = 0; i < n; i++) {
            STARTUPINFOA si; PROCESS_INFORMATION pi; memset(&si, 0, sizeof si); si.cb = sizeof si;
            sprintf(out, "gai_%d_%d.txt", rd, i); DeleteFileA(out);
            sprintf(cmd, "\"%s\" child %s %s", self, ev, out);
            ph[i] = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) ? pi.hProcess : NULL;
            if (pi.hThread && ph[i]) CloseHandle(pi.hThread);
        }
        Sleep(1500);                                  /* all children up and waiting */
        t0 = GetTickCount(); SetEvent(go);
        for (i = 0; i < n; i++) {
            DWORD left = 60000 - (GetTickCount() - t0);
            w = ph[i] ? WaitForSingleObject(ph[i], (long)left > 0 ? left : 0) : WAIT_FAILED;
            if (w == WAIT_TIMEOUT) hung++;
        }
        fprintf(o, "round %d (%lu ms for all):", rd, GetTickCount() - t0);
        for (i = 0; i < n; i++) {
            FILE *f; DWORD a = 0, b = 0, r = 0, sz = 0; sprintf(out, "gai_%d_%d.txt", rd, i);
            if ((f = fopen(out, "r")) != NULL && fscanf(f, "%lu %lu %lu %lu", &a, &b, &r, &sz) == 4) {
                fprintf(o, "  [load %lu ms, call %lu ms, r %lu]", a, b, r); if (a + b > 5000) slow++; fclose(f);
            } else { fprintf(o, "  [no result: still running?]"); if (f) fclose(f); }
            if (ph[i]) { if (WaitForSingleObject(ph[i], 0) == WAIT_TIMEOUT) TerminateProcess(ph[i], 9); CloseHandle(ph[i]); }
        }
        fprintf(o, "\n"); fflush(o); CloseHandle(go);
    }
    fprintf(o, "%s: %d slow (> 5 s), %d not finished in 60 s\n", slow || hung ? "STALL SEEN" : "NO STALL", slow, hung);
    fclose(o); return slow || hung;
}
