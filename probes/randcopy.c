/* randcopy.c - probe: copy a large file while a second handle has it open with FILE_FLAG_RANDOM_ACCESS (Windows Installer 2.0 does
 * that with a patch file: OLE32's storage code opens it with 10000080h, then msi.dll copies it with 64 KB reads and writes).
 * RANDCOPY.EXE source target MB hold(0|1) [first] [align] > out.txt; prints the speed of every 16 MB. first = length of the
 * first block (an odd one puts every later block at an odd file position); align = 1: the buffer starts at the same offset
 * within a page as the file position */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static BYTE raw[0x12000];
int main(int c, char **v)
{
    BYTE *b = (BYTE *)(((DWORD)raw + 0xFFF) & ~0xFFFU) + 12; HANDLE r = NULL, f, g; DWORD n, w, t, k, m; if (c < 5) return 1;
    m = atoi(v[3]) * 16;
    if (atoi(v[4])) { r = CreateFileA(v[1], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0x10000080, NULL); ReadFile(r, b, 512, &n, NULL); }
    f = CreateFileA(v[1], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL); g = CreateFileA(v[2], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (c > 5 && atoi(v[5])) { ReadFile(f, b, atoi(v[5]), &n, NULL); WriteFile(g, b, n, &w, NULL); if (c > 6 && atoi(v[6])) b += (atoi(v[5]) & 0xFFF) - 12; printf("first block %lu, buffer %p\n", n, b); }
    printf("random-access handle held: %s\n", r ? "yes" : "no"); t = GetTickCount();
    for (k = 1; k <= m && ReadFile(f, b, 0x10000, &n, NULL) && n; k++) {
        if (!WriteFile(g, b, n, &w, NULL)) break;
        if (!(k % 256)) { DWORD x = GetTickCount(); printf("%4lu MB: %lu KB/s\n", k / 16, 16384000 / (x - t + 1)); fflush(stdout); t = x; }
    }
    CloseHandle(g); DeleteFileA(v[2]); printf("done\n"); return 0;
}
