/* noresolve.c - probe: LoadLibraryEx(DONT_RESOLVE_DLL_REFERENCES) maps a DLL without running it; GetProcAddress works on it.
 * NORESOLVE.EXE C:\NORESDLL.DLL > out.txt; i686-w64-mingw32-gcc -O2 -s -o noresolve.exe noresolve.c */
#include <windows.h>
#include <stdio.h>
int main(int c, char **v)
{
    static const DWORD f[] = { 1, 1, 0 }; int i, bad = 0;
    for (i = 0; i < 3 && c > 1; i++) {
        HANDLE e; HMODULE h = LoadLibraryExA(v[1], NULL, f[i]); DWORD le = GetLastError(); int ran; FARPROC p = h && !((ULONG_PTR)h & 3) ? GetProcAddress(h, "Answer") : NULL;
        e = OpenEventA(EVENT_MODIFY_STATE, FALSE, "NoResRan"); ran = e != NULL; if (e) CloseHandle(e);
        printf("flags %lx: %p error %lu, Answer %p, DllMain ran %d\n", f[i], (void *)h, h ? 0 : le, (void *)p, ran); if (ran != (f[i] == 0) || !h) bad++; if (f[i] == 1 && !p) bad++;
        if (h) FreeLibrary(h);
    }
    printf("noresolve: %d failures\n", bad); return bad;
}
