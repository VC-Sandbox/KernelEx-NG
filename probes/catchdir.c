/* catchdir.c - CATCHDIR.EXE parent pattern marker dest [secs]: polls for a folder matching parent\pattern that holds
 * the file `marker`, then copies every file in it to dest (setups delete their temporary folders at once). */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv)
{
    char q[MAX_PATH], d[MAX_PATH], f[MAX_PATH], t[MAX_PATH]; WIN32_FIND_DATAA a, b; HANDLE h, g; DWORD end; int n = 0;
    if (argc < 5) return 1;
    end = GetTickCount() + (argc > 5 ? atoi(argv[5]) : 300) * 1000;
    CreateDirectoryA(argv[4], NULL);
    while (GetTickCount() < end) {
        sprintf(q, "%s\\%s", argv[1], argv[2]);
        if ((h = FindFirstFileA(q, &a)) != INVALID_HANDLE_VALUE) {
            do {
                sprintf(d, "%s\\%s", argv[1], a.cFileName); sprintf(f, "%s\\%s", d, argv[3]);
                if (GetFileAttributesA(f) == INVALID_FILE_ATTRIBUTES) continue;
                Sleep(500);
                sprintf(q, "%s\\*", d);
                if ((g = FindFirstFileA(q, &b)) != INVALID_HANDLE_VALUE) {
                    do { if (!(b.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) { sprintf(f, "%s\\%s", d, b.cFileName); sprintf(t, "%s\\%s", argv[4], b.cFileName); if (CopyFileA(f, t, FALSE)) n++; } } while (FindNextFileA(g, &b));
                    FindClose(g);
                }
                FindClose(h); return n ? 0 : 2;
            } while (FindNextFileA(h, &a));
            FindClose(h);
        }
        Sleep(50);
    }
    return 3;
}
