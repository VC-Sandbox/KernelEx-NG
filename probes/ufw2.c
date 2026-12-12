/* ufw2.c: SetEndOfFile to an unaligned size on files opened with / without FILE_FLAG_NO_BUFFERING and WRITE_THROUGH
 * (kexnt's SetFileInformationByHandle(FileEndOfFileInfo) = SetFilePointer + SetEndOfFile). usage: UFW2 <log> */
#include <windows.h>
#include <stdio.h>
static FILE *lg;
static void one(const char *name, DWORD flags, DWORD access)
{
    HANDLE h; DWORD w = 0, p, e1, e2; BOOL ok; BYTE *buf = VirtualAlloc(NULL, 16384, MEM_COMMIT, PAGE_READWRITE);
    DeleteFileA(name);
    h = CreateFileA(name, access, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL | flags, NULL);
    if (h == INVALID_HANDLE_VALUE) { fprintf(lg, "%-10s flags %08lx open failed %lu\n", name, flags, GetLastError()); return; }
    ok = WriteFile(h, buf, 16384, &w, NULL);
    SetLastError(0); p = SetFilePointer(h, 12388, NULL, FILE_BEGIN); e1 = GetLastError();
    SetLastError(0); ok = SetEndOfFile(h); e2 = GetLastError();
    CloseHandle(h);
    {   HANDLE r = CreateFileA(name, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        fprintf(lg, "%-10s flags %08lx access %08lx: wrote %lu, SetFilePointer %lu err %lu, SetEndOfFile %d err %lu, size now %lu\n",
                name, flags, access, w, p, e1, ok, e2, GetFileSize(r, NULL)); CloseHandle(r); }
    fflush(lg); DeleteFileA(name); VirtualFree(buf, 0, MEM_RELEASE);
}
int main(int argc, char **argv)
{
    if (argc < 2 || !(lg = fopen(argv[1], "w"))) return 1;
    one("C:\\UFW2A.TMP", 0, GENERIC_WRITE);
    one("C:\\UFW2B.TMP", FILE_FLAG_NO_BUFFERING, GENERIC_WRITE);
    one("C:\\UFW2C.TMP", FILE_FLAG_WRITE_THROUGH, GENERIC_WRITE);
    one("C:\\UFW2D.TMP", FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH, GENERIC_WRITE);
    one("C:\\UFW2E.TMP", FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH, GENERIC_WRITE | DELETE);
    one("C:\\UFW2F.TMP", FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH, GENERIC_READ | GENERIC_WRITE);
    fprintf(lg, "done\n"); return 0;
}
