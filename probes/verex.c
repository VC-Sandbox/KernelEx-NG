/* verex.c - VEREX.EXE out: what a program sees: GetVersion, GetVersionExA/W with every structure size, before and after LoadLibrary. */
#include <windows.h>
#include <stdio.h>
int main(int c, char **v)
{
    FILE *o = fopen(c > 1 ? v[1] : "C:\\VE.TXT", "w"); OSVERSIONINFOEXW w; OSVERSIONINFOEXA a; BOOL r; int i;
    fprintf(o, "GetVersion %08lx\n", GetVersion());
    for (i = 0; i < 2; i++) {
        memset(&w, 0, sizeof w); w.dwOSVersionInfoSize = i ? sizeof w : sizeof(OSVERSIONINFOW); SetLastError(0); r = GetVersionExW((OSVERSIONINFOW *)&w); fprintf(o, "W size %lu: %d error %lu platform %lu %lu.%lu.%lu\n", w.dwOSVersionInfoSize, r, GetLastError(), w.dwPlatformId, w.dwMajorVersion, w.dwMinorVersion, w.dwBuildNumber);
        memset(&a, 0, sizeof a); a.dwOSVersionInfoSize = i ? sizeof a : sizeof(OSVERSIONINFOA); SetLastError(0); r = GetVersionExA((OSVERSIONINFOA *)&a); fprintf(o, "A size %lu: %d error %lu platform %lu %lu.%lu.%lu\n", a.dwOSVersionInfoSize, r, GetLastError(), a.dwPlatformId, a.dwMajorVersion, a.dwMinorVersion, a.dwBuildNumber);
    }
    fclose(o); return 0;
}
