/* negseek.c - probe: seeking before the start of an empty file. NT: FALSE, error 131 (ERROR_NEGATIVE_SEEK); Microsoft's C runtime
 * relies on it when it opens a text file with "w+", "r+" or "a+". NEGSEEK.EXE > out.txt
 * i686-w64-mingw32-gcc -O2 -s -o negseek.exe negseek.c */
#include <windows.h>
#include <stdio.h>
int main(void)
{
    HANDLE h = CreateFileA("C:\\NEGSEEK.TMP", GENERIC_READ | GENERIC_WRITE, 3, NULL, CREATE_ALWAYS, 0, NULL); LARGE_INTEGER d, p; BOOL r; LONG hi; DWORD l, n; int bad = 0, i;
    for (i = 0; i < 2; i++) {
        d.QuadPart = i ? -9 : -1; p.QuadPart = 77; SetLastError(0); r = SetFilePointerEx(h, d, &p, FILE_END); l = GetLastError();
        printf("SetFilePointerEx(%ld, end) %d error %lu\n", d.LowPart, r, l); bad += r || l != 131;
        hi = -1; SetLastError(0); l = SetFilePointer(h, i ? -9 : -1, &hi, FILE_END); n = GetLastError();
        printf("SetFilePointer(%d, &-1, end) %lx error %lu\n", i ? -9 : -1, l, n); bad += l != 0xFFFFFFFF || n != 131;
        SetLastError(0); l = SetFilePointer(h, i ? -9 : -1, NULL, FILE_END); n = GetLastError();
        printf("SetFilePointer(%d, NULL, end) %lx error %lu\n", i ? -9 : -1, l, n); bad += l != 0xFFFFFFFF || n != 131;
        WriteFile(h, "12345", 5, &n, NULL);
    }
    d.QuadPart = -10; r = SetFilePointerEx(h, d, &p, FILE_END); printf("to 0: %d %ld\n", r, p.LowPart); bad += !r || p.QuadPart;
    CloseHandle(h); DeleteFileA("C:\\NEGSEEK.TMP"); printf("negseek: %d failures\n", bad); return bad;
}
