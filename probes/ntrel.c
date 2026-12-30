/* ntrel.c - NTREL.EXE out: NtOpenFile relative to a directory handle, the way Microsoft Edge Update's staged package
 * guard walks a path (CreateFileW on the root folder, then every component through NtOpenFile with RootDirectory,
 * OBJ_DONT_REPARSE|OBJ_CASE_INSENSITIVE, FILE_OPEN_REPARSE_POINT and no FILE_DIRECTORY_FILE). Prints status, DOS error
 * and attributes for: folder, sub folder, file, missing file, file as directory, folder as non-directory. */
#include <windows.h>
#include <stdio.h>
typedef struct { USHORT l, m; PWSTR b; } US;
typedef struct { ULONG len; HANDLE root; US *name; ULONG attr; PVOID sd, qos; } OA;
typedef struct { LONG st; ULONG_PTR info; } IO;
typedef LONG (WINAPI *NOF)(PHANDLE, ACCESS_MASK, OA *, IO *, ULONG, ULONG);
typedef ULONG (WINAPI *R2D)(LONG);
static FILE *f; static NOF nof; static R2D r2d;
static HANDLE rel(const char *what, HANDLE root, PWSTR n, ULONG attr, ULONG share, ULONG opts)
{
    US u; OA oa; IO io = {0}; HANDLE h = NULL; LONG s; BY_HANDLE_FILE_INFORMATION bi;
    u.b = n; u.l = (USHORT)(lstrlenW(n) * 2); u.m = u.l;
    oa.len = sizeof oa; oa.root = root; oa.name = &u; oa.attr = attr; oa.sd = oa.qos = NULL;
    s = nof(&h, 0x81, &oa, &io, share, opts);
    fprintf(f, "%-22s status %08lx dos %lu", what, s, r2d(s));
    if (s >= 0) { ZeroMemory(&bi, sizeof bi); SetLastError(0);
        if (GetFileInformationByHandle(h, &bi)) fprintf(f, " attr %lx size %lu idx %lx%08lx", bi.dwFileAttributes, bi.nFileSizeLow, bi.nFileIndexHigh, bi.nFileIndexLow);
        else fprintf(f, " info error %lu", GetLastError()); }
    fprintf(f, "\n"); fflush(f);
    return s >= 0 ? h : NULL;
}
int main(int c, char **v)
{
    HANDLE r, a, b, d; DWORD n; char buf[8] = {0}; HMODULE nt = GetModuleHandleA("ntdll.dll");
    f = fopen(c > 1 ? v[1] : "NTREL.TXT", "w"); if (!f) return 1;
    nof = (NOF)GetProcAddress(nt, "NtOpenFile"); r2d = (R2D)GetProcAddress(nt, "RtlNtStatusToDosError");
    fprintf(f, "NtOpenFile %p RtlNtStatusToDosError %p\n", (void *)nof, (void *)r2d); if (!nof || !r2d) return 2;
    CreateDirectoryA("C:\\NTREL Folder One", NULL); CreateDirectoryA("C:\\NTREL Folder One\\{sub}", NULL);
    d = CreateFileA("C:\\NTREL Folder One\\{sub}\\file.bin", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(d, "hello", 5, &n, NULL); CloseHandle(d);
    r = CreateFileW(L"C:\\", 1, 3, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    fprintf(f, "root handle %p err %lu\n", r, r == INVALID_HANDLE_VALUE ? GetLastError() : 0);
    a = rel("folder", r, L"NTREL Folder One", 0x1040, 3, 0x200000);
    b = rel("sub folder", a, L"{sub}", 0x1040, 3, 0x200000);
    d = rel("file", b, L"file.bin", 0x1040, 1, 0x200000);
    if (d) { SetFilePointer(d, 0, NULL, FILE_BEGIN); SetLastError(0); n = 0; ReadFile(d, buf, 5, &n, NULL); fprintf(f, "  read %lu \"%s\" err %lu\n", n, buf, GetLastError()); CloseHandle(d); }
    rel("missing file", b, L"nofile.bin", 0x1040, 1, 0x200000);
    rel("missing folder", b, L"nodir\\x.bin", 0x1040, 1, 0x200000);
    rel("file as directory", b, L"file.bin", 0x40, 3, 0x21);
    rel("folder as file", a, L"{sub}", 0x40, 3, 0x60);
    rel("folder, dir flag", a, L"{sub}", 0x40, 3, 0x21);
    fprintf(f, "bad name dos %lu, unsuccessful dos %lu\n", r2d(0xC0000033), r2d(0xC0000001));
    fclose(f); return 0;
}
