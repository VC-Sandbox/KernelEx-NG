/* vqfair.c - VQFAIR.EXE out: does a tight loop of VirtualQueryEx / VirtualProtectEx on another process keep that process from
 * getting KERNEL32's global lock? The child counts its own OpenEvent calls for the 5 seconds of each loop. Built twice: Windows
 * 6.0 (through kexnt) and 4.0 (VQFAIR4.EXE, Windows 98's own functions). */
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    HANDLE map = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, "vqfair_map"); volatile LONG *v = (volatile LONG *)MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    STARTUPINFOA si = { sizeof(si) }; PROCESS_INFORMATION pi; char me[MAX_PATH], c[MAX_PATH + 20]; FILE *o; int k; MEMORY_BASIC_INFORMATION m; DWORD old;
    if (!v) return 2;
    if (argc == 2 && !strcmp(argv[1], "child")) { while (!v[1]) { HANDLE e = OpenEventA(EVENT_ALL_ACCESS, FALSE, "vqfair_none"); if (e) CloseHandle(e); v[0]++; } return 0; }
    if (argc < 2 || !(o = fopen(argv[1], "w"))) return 1;
    GetModuleFileNameA(NULL, me, MAX_PATH); wsprintfA(c, "\"%s\" child", me); v[0] = v[1] = 0;
    if (!CreateProcessA(NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 3;
    Sleep(1000);
    for (k = 0; k < 3; k++) {
        DWORD t = GetTickCount(), n = 0; LONG a = v[0];
        while (GetTickCount() - t < 5000) { n++; if (k == 1) VirtualQueryEx(pi.hProcess, (void *)0x401000, &m, sizeof(m)); if (k == 2) VirtualProtectEx(pi.hProcess, (void *)0x401000, 1, PAGE_EXECUTE_READ, &old); }
        fprintf(o, "%s: %lu calls, the child got the lock %ld times\n", k == 0 ? "no calls" : k == 1 ? "query" : "protect", n, v[0] - a); fflush(o);
    }
    v[1] = 1; WaitForSingleObject(pi.hProcess, 3000); fclose(o); return 0;
}
