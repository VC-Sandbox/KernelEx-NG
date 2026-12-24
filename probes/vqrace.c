/* vqrace.c - VQRACE.EXE out [ms]: VirtualQueryEx on processes while they end, in a loop with Sleep(ms) or none; each child would
 * end after 150 ms; the loop gives up after 5 s. Built as a Windows 6.0 (through kexnt) and a 4.0 program (VQRACE4.EXE, Windows
 * 98's own function; there a query after the end would crash, so it is only asked while the process still runs). */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv)
{
    STARTUPINFOA si = { sizeof(si) }; PROCESS_INFORMATION pi; char me[MAX_PATH], c[MAX_PATH + 20]; FILE *o; int i, ms; MEMORY_BASIC_INFORMATION m;
    if (argc == 2 && !strcmp(argv[1], "s")) { Sleep(150); return 0; }
    if (argc < 2 || !(o = fopen(argv[1], "w"))) return 1;
    ms = argc > 2 ? atoi(argv[2]) : -1; GetModuleFileNameA(NULL, me, MAX_PATH); wsprintfA(c, "\"%s\" s", me);
    for (i = 0; i < 12; i++) {
        DWORD t = GetTickCount(), n = 0, ok = 0, w;
        if (!CreateProcessA(NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 3;
        while ((w = WaitForSingleObject(pi.hProcess, 0)) == WAIT_TIMEOUT && GetTickCount() - t < 5000) { n++; if (VirtualQueryEx(pi.hProcess, (void *)0x401000, &m, sizeof(m))) ok++; if (ms >= 0) Sleep(ms); }
        fprintf(o, "%d: %lu calls, %lu answered, %s after %lu ms\n", i, n, ok, w ? "GAVE UP" : "ended", GetTickCount() - t); fflush(o);
        WaitForSingleObject(pi.hProcess, 5000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
    fprintf(o, "done\n"); fclose(o); return 0;
}
