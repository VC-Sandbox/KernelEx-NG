/* uncpath.c - UNCPATH [file]: the calls HotSpot 17's os::stat makes (os_windows.cpp wide_abs_unc_path): MultiByteToWideChar
 * with MB_ERR_INVALID_CHARS, GetFullPathNameW with a 0 buffer, then GetFileAttributesExW / CreateFileW on "\\?\" + path. */
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    const char *f = argc > 1 ? argv[1] : "C:\\WINDOWS\\WIN.INI";
    WCHAR u[600], full[600], pre[700]; WIN32_FILE_ATTRIBUTE_DATA d; int n; DWORD k; BOOL r; HANDLE h;
    SetLastError(0); n = MultiByteToWideChar(CP_ACP, MB_ERR_INVALID_CHARS, f, -1, NULL, 0);
    printf("MBtoWC(MB_ERR_INVALID_CHARS, size) = %d err %lu\n", n, GetLastError());
    SetLastError(0); n = MultiByteToWideChar(CP_ACP, MB_ERR_INVALID_CHARS, f, -1, u, 600);
    printf("MBtoWC(MB_ERR_INVALID_CHARS) = %d err %lu\n", n, GetLastError());
    if (!n) MultiByteToWideChar(CP_ACP, 0, f, -1, u, 600);
    SetLastError(0); k = GetFullPathNameW(u, 0, NULL, NULL); printf("GetFullPathNameW(0) = %lu err %lu\n", k, GetLastError());
    SetLastError(0); k = GetFullPathNameW(u, 600, full, NULL); printf("GetFullPathNameW = %lu err %lu\n", k, GetLastError());
    if (!k) lstrcpyW(full, u);
    lstrcpyW(pre, L"\\\\?\\"); lstrcatW(pre, full);
    SetLastError(0); r = GetFileAttributesExW(full, GetFileExInfoStandard, &d); printf("GetFileAttributesExW(plain) = %d attr %lx err %lu\n", r, r ? d.dwFileAttributes : 0, GetLastError());
    SetLastError(0); r = GetFileAttributesExW(pre, GetFileExInfoStandard, &d); printf("GetFileAttributesExW(\\\\?\\) = %d attr %lx err %lu\n", r, r ? d.dwFileAttributes : 0, GetLastError());
    SetLastError(0); h = CreateFileW(pre, 0, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL); printf("CreateFileW(\\\\?\\, 0) = %p err %lu\n", h, GetLastError()); if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    SetLastError(0); h = CreateFileW(pre, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL); printf("CreateFileW(\\\\?\\, READ) = %p err %lu\n", h, GetLastError()); if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    return 0;
}
