/* mapkill.c: does what a program wrote into a mapped file (and with WriteFile) reach the file when the program is ended by force? As on NT it must.
 * mapkill: starts itself with each mode, ends the copy, reads the file back. i686-w64-mingw32-gcc -O1 -Wl,--subsystem,console:5.01 -o mapkill.exe mapkill.c */
#include <windows.h>
#include <stdio.h>
#define F "C:\\MAPKILL.DAT"
#define N 0x200000
static const char *nm[] = { "map, write", "map, write, FlushViewOfFile", "map, write, unmap", "new file, map, write", "map, write, wait 5 s", "two views", "WriteFile only", "named mapping", "map, write one page" };
static void child(int m)
{
    HANDLE f = CreateFileA(F, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, 0, m == 3 ? CREATE_ALWAYS : OPEN_ALWAYS, 0x80, 0), h; DWORD *p, *q, i, n; char b[4096];
    if (m == 6) { memset(b, 0x5A, sizeof b); for (i = 0; i < N / 4096; i++) WriteFile(f, b, 4096, &n, 0); }
    else {
        h = CreateFileMappingA(f, 0, PAGE_READWRITE, 0, N, m == 7 ? "mapkill-name" : 0); p = MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, N);
        if (!p) { printf("no view %lu\n", GetLastError()); return; }
        if (m == 5) { q = MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 0x180); q[0] = 0x5A5A5A5A; }
        for (i = 0; i < (m == 8 ? 1024 : N / 4); i++) p[i] = 0x5A5A5A5A;
        if (m == 1) FlushViewOfFile(p, 0); if (m == 2) UnmapViewOfFile(p); if (m == 4) Sleep(5000);
    }
    CreateFileA("C:\\MAPKILL.OK", GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0x80, 0); Sleep(60000);
}
int main(int c, char **v)
{
    int m; if (c > 1) { child(atoi(v[1])); return 0; }
    printf("version %08lx\n", GetVersion());
    for (m = 0; m < 9; m++) {
        char cmd[MAX_PATH + 9]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; HANDLE f; DWORD n, i, bad = 0, first = 0, t; static DWORD b[N / 4]; void *z = calloc(1, N);
        DeleteFileA("C:\\MAPKILL.OK"); f = CreateFileA(F, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0x80, 0); if (m != 6) WriteFile(f, z, N, &n, 0); CloseHandle(f); free(z);
        GetModuleFileNameA(0, cmd, MAX_PATH); sprintf(cmd + strlen(cmd), " %d", m); if (!CreateProcessA(0, cmd, 0, 0, 0, 0, 0, 0, &si, &pi)) { printf("start failed %lu\n", GetLastError()); continue; }
        for (t = 0; t < 300 && GetFileAttributesA("C:\\MAPKILL.OK") == ~0u; t++) Sleep(50); Sleep(100);
        TerminateProcess(pi.hProcess, 9); WaitForSingleObject(pi.hProcess, 9000); Sleep(300);
        memset(b, 0, sizeof b); f = CreateFileA(F, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING, 0x80, 0); n = 0; ReadFile(f, b, N, &n, 0); t = GetFileSize(f, 0); CloseHandle(f);
        for (i = 0; i < (m == 8 ? 1024u : N / 4); i++) if (b[i] != 0x5A5A5A5A) { if (!bad++) first = i * 4; }
        printf("%-30s size %lx read %lx: %lu wrong values, first at %lx\n", nm[m], t, n, bad, first);
    }
    return 0;
}
