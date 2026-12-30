/* fileid.c - FILEID.EXE out dir file: what a "staged package guard" (Microsoft Edge Update) sees: CreateFileW of a
 * folder (FILE_FLAG_BACKUP_SEMANTICS) and of a file inside, twice each, GetFileInformationByHandle on every handle
 * (volume serial, file index, attributes, link count) and GetLastError after each call. */
#include <windows.h>
#include <stdio.h>
static FILE *o;
static void one(const WCHAR *p, DWORD flags, DWORD share)
{
    HANDLE h; BY_HANDLE_FILE_INFORMATION fi; BOOL r; DWORD e;
    SetLastError(0x13d);
    h = CreateFileW(p, GENERIC_READ, share, NULL, OPEN_EXISTING, flags, NULL); e = GetLastError();
    fprintf(o, "  CreateFileW(%ls, flags %lx, share %lx) = %p error %lu\n", p, flags, share, h, e);
    if (h == INVALID_HANDLE_VALUE) return;
    memset(&fi, 0xEE, sizeof(fi)); SetLastError(0x13d);
    r = GetFileInformationByHandle(h, &fi); e = GetLastError();
    fprintf(o, "    GetFileInformationByHandle = %d error %lu: attr %lx serial %08lx index %08lx:%08lx links %lu size %lu\n", r, e,
            fi.dwFileAttributes, fi.dwVolumeSerialNumber, fi.nFileIndexHigh, fi.nFileIndexLow, fi.nNumberOfLinks, fi.nFileSizeLow);
    CloseHandle(h);
}
int main(int argc, char **argv)
{
    WCHAR d[MAX_PATH], f[MAX_PATH];
    if (argc < 4 || !(o = fopen(argv[1], "w"))) return 1;
    MultiByteToWideChar(CP_ACP, 0, argv[2], -1, d, MAX_PATH); MultiByteToWideChar(CP_ACP, 0, argv[3], -1, f, MAX_PATH);
    fprintf(o, "folder:\n"); one(d, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE); one(d, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ);
    fprintf(o, "file:\n"); one(f, 0, FILE_SHARE_READ); one(f, 0, FILE_SHARE_READ | FILE_SHARE_DELETE); one(f, FILE_FLAG_SEQUENTIAL_SCAN, FILE_SHARE_READ);
    fclose(o); return 0;
}
