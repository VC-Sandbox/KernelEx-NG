/* vqsize.c - VirtualQuery and VirtualQueryEx with a buffer that is not exactly 28 bytes: NT answers 28 for every larger one, 0 and error 24 for a
 * smaller one. Windows 98: 0 without an error for all but 28.   usage: VQSIZE <log>      exit code = failed checks
 * i686-w64-mingw32-gcc -O1 -o VQSIZE.EXE vqsize.c -Wl,--major-subsystem-version,6 -Wl,--minor-subsystem-version,0 */
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    MEMORY_BASIC_INFORMATION m[2]; int n, k, bad = 0; FILE *o; DWORD r, e;
    if (argc < 2 || !(o = fopen(argv[1], "w"))) return 99;
    for (k = 0; k < 2; k++) for (n = 24; n <= 48; n += 4) {
        int ok; m[0].State = 0; SetLastError(0);
        r = k ? VirtualQueryEx(GetCurrentProcess(), &n, m, n) : VirtualQuery(&n, m, n); e = GetLastError();
        ok = n < 28 ? !r && e == ERROR_BAD_LENGTH : r == 28 && m[0].State == MEM_COMMIT; bad += !ok;
        fprintf(o, "%s  VirtualQuery%s, %d bytes: %lu (error %lu)\n", ok ? "ok  " : "FAIL", k ? "Ex" : "", n, r, e);
    }
    fprintf(o, "%d failed\n", bad); fclose(o); return bad;
}
