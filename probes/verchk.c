/* verchk.c - VERCHK.EXE out: what this process is told about Windows: GetVersionExW and VerifyVersionInfoW(>= 5.0 SP4)
 * (the check Microsoft Edge's setup makes). Subsystem 5.1, like that setup. */
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    OSVERSIONINFOEXW v, q; ULONGLONG m = 0; BOOL r; FILE *o;
    if (argc < 2 || !(o = fopen(argv[1], "a"))) return 1;
    memset(&v, 0, sizeof(v)); v.dwOSVersionInfoSize = sizeof(v); GetVersionExW((OSVERSIONINFOW *)&v);
    memset(&q, 0, sizeof(q)); q.dwOSVersionInfoSize = sizeof(q); q.dwMajorVersion = 5; q.dwMinorVersion = 0; q.wServicePackMajor = 4;
    m = VerSetConditionMask(m, VER_MAJORVERSION, VER_GREATER_EQUAL); m = VerSetConditionMask(m, VER_MINORVERSION, VER_GREATER_EQUAL);
    m = VerSetConditionMask(m, VER_SERVICEPACKMAJOR, VER_GREATER_EQUAL);
    r = VerifyVersionInfoW(&q, VER_MAJORVERSION | VER_MINORVERSION | VER_SERVICEPACKMAJOR, m);
    fprintf(o, "version %lu.%lu.%lu platform %lu sp %u.%u; VerifyVersionInfoW(>=5.0 SP4) = %d error %lu\n", v.dwMajorVersion, v.dwMinorVersion,
            v.dwBuildNumber, v.dwPlatformId, v.wServicePackMajor, v.wServicePackMinor, r, r ? 0 : GetLastError());
    fclose(o); return 0;
}
