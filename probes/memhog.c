/* memhog.c - MEMHOG.EXE mb: touches that much memory twice and ends, so that Windows 98 throws code pages of idle DLLs out.
 * i686-w64-mingw32-gcc -O1 memhog.c -o MEMHOG.EXE -Wl,--major-subsystem-version,4 -Wl,--minor-subsystem-version,0 */
#include <windows.h>
#include <stdlib.h>
int main(int c, char **v) { int mb = c > 1 ? atoi(v[1]) : 900, i, k, n = 0; char *p[2048]; for (i = 0; i < mb && i < 2048; i++) { if (!(p[i] = VirtualAlloc(NULL, 1 << 20, MEM_COMMIT, PAGE_READWRITE))) break; n++; for (k = 0; k < 1 << 20; k += 4096) p[i][k] = 1; } for (i = 0; i < n; i++) for (k = 0; k < 1 << 20; k += 4096) p[i][k]++; return n; }
