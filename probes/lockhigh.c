/* lockhigh.c - LockFile / LockFileEx at offsets near and above 4 GB: what Windows 98 takes and what KernelEx-NG makes of it.
 * i686-w64-mingw32-gcc -O1 -s -o LOCKHIGH.EXE lockhigh.c */
#include <windows.h>
#include <stdio.h>
int main(void)
{
    static const DWORD o[][2] = { {0,0xFFFFFFFE}, {0,0xFFFFFFFC}, {0,0xF0000000}, {0,0x80000000}, {1,0}, {0x7FFFFFFF,0xFFFFFFFC}, {0xFFFFFFFF,0xFFFFFFFC}, {0xFFFFFFFF,0xFFFFFFFF} };
    HANDLE a = CreateFileA("C:\\LOCKH.TMP", 0xC0000000, 3, NULL, CREATE_ALWAYS, 0, NULL), b = CreateFileA("C:\\LOCKH.TMP", 0xC0000000, 3, NULL, OPEN_EXISTING, 0, NULL);
    int i;
    for (i = 0; i < 8; i++) {
        OVERLAPPED v; BOOL r, r2, u; DWORD e, e2, eu;
        SetLastError(0); r = LockFile(a, o[i][1], o[i][0], 1, 0); e = GetLastError();
        SetLastError(0); r2 = LockFile(b, o[i][1], o[i][0], 1, 0); e2 = GetLastError();
        SetLastError(0); u = UnlockFile(a, o[i][1], o[i][0], 1, 0); eu = GetLastError(); if (r2) UnlockFile(b, o[i][1], o[i][0], 1, 0);
        printf("%08lx:%08lx LockFile %d (%lu) other handle %d (%lu) unlock %d (%lu)", o[i][0], o[i][1], r, e, r2, e2, u, eu);
        ZeroMemory(&v, sizeof v); v.Offset = o[i][1]; v.OffsetHigh = o[i][0];
        SetLastError(0); r = LockFileEx(a, 3, 0, 1, 0, &v); e = GetLastError();
        SetLastError(0); r2 = LockFileEx(b, 3, 0, 1, 0, &v); e2 = GetLastError();
        SetLastError(0); u = UnlockFileEx(a, 0, 1, 0, &v); eu = GetLastError(); if (r2) UnlockFileEx(b, 0, 1, 0, &v);
        printf(" | Ex excl %d (%lu) other %d (%lu) unlock %d (%lu)", r, e, r2, e2, u, eu);
        r = LockFileEx(a, 1, 0, 1, 0, &v); r2 = LockFileEx(b, 1, 0, 1, 0, &v);
        printf(" | shared %d %d", r, r2); if (r) UnlockFileEx(a, 0, 1, 0, &v); if (r2) UnlockFileEx(b, 0, 1, 0, &v);
        printf("\n");
    }
    CloseHandle(a); CloseHandle(b); DeleteFileA("C:\\LOCKH.TMP");
    return 0;
}
