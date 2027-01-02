/* exitsusp.c - EXITSUSP.EXE out [rounds]: programs that end while kexnt's sampler looks at their threads. The sampler stops each thread for a moment; if the
 * program's exit ended it just then, the thread that ends the program stayed stopped for ever (Firefox's setup.exe). Each child has a few threads
 * and ends by itself after the sampler is at work; still there 9 s later = stuck. Needs KexNG\\Profile = 1 (PROFON.REG), off by default. Child modes: 0 ExitProcess, 1 TerminateProcess(self). */
#define _WIN32_WINNT 0x0600
#include <windows.h>
#include <stdio.h>
__declspec(dllexport) int KexNG_ModernProcess = 1;
static DWORD WINAPI idle(LPVOID p) { for (;;) Sleep(7); return 0; }
#define PAR 8
int main(int c, char **v)
{
    FILE *o; int i, k, n, stuck[2] = {0}, done = 0; DWORD t0;
    if (c > 3 && v[1][0] == '-') {
        DWORD x; LoadLibraryA("USER32.DLL"); LoadLibraryA("WININET.DLL"); LoadLibraryA("OLE32.DLL");   /* as a setup program */ LARGE_INTEGER f, t, u; for (i = 0; i < 6; i++) CloseHandle(CreateThread(NULL, 0, idle, NULL, 0, &x));
        Sleep(150); QueryPerformanceFrequency(&f); QueryPerformanceCounter(&t);          /* then busy for 0 to 50 ms: the exit begins anywhere between two looks */
        x = (DWORD)(t.LowPart * 2654435761UL >> 8) % 50000; do QueryPerformanceCounter(&u); while ((double)(u.QuadPart - t.QuadPart) * 1e6 / f.QuadPart < x);
        if (atoi(v[2])) TerminateProcess(GetCurrentProcess(), 7);
        ExitProcess(7);
    }
    n = c > 2 ? atoi(v[2]) : 20; o = fopen(v[1], "w"); t0 = GetTickCount();
    for (i = 0; i < n; i++) {
        PROCESS_INFORMATION pi[PAR];
        for (k = 0; k < PAR; k++) { char cmd[400]; STARTUPINFOA si = { sizeof(si) }; sprintf(cmd, "\"%s\" -c %d %d", v[0], k & 1, (i * PAR + k) % 11); memset(&pi[k], 0, sizeof(pi[k])); if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi[k])) fprintf(o, "no child %lu\n", GetLastError()); }
        for (k = 0; k < PAR; k++) if (pi[k].hProcess) {
            if (WaitForSingleObject(pi[k].hProcess, 9000) != WAIT_OBJECT_0) { if (++stuck[k & 1] <= 5) fprintf(o, "round %d child %d (%s) stuck, suspend count of its first thread %ld\n", i, k, k & 1 ? "TerminateProcess" : "ExitProcess", (long)SuspendThread(pi[k].hThread)); ResumeThread(pi[k].hThread); ResumeThread(pi[k].hThread); WaitForSingleObject(pi[k].hProcess, 3000); TerminateProcess(pi[k].hProcess, 0); }
            CloseHandle(pi[k].hThread); CloseHandle(pi[k].hProcess); done++;
        }
        if (GetTickCount() - t0 > 80000) break;
    }
    fprintf(o, "%d programs, stuck: ExitProcess %d, TerminateProcess(self) %d\n%d failed\nend\n", done, stuck[0], stuck[1], (stuck[0] != 0) + (stuck[1] != 0)); fclose(o); return 0;
}
