/* shfileop.c - SHFILEOP.EXE out: SHFileOperationW/A copy of "folder\*" into a folder that does not exist yet, of a folder, rename, move, delete
 * (Supermium's setup copies itself that way: FOF_SILENT | NOCONFIRMATION | NOCONFIRMMKDIR | NOERRORUI). */
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>
static FILE *o; static int bad;
static void mk(const char *p) { FILE *f = fopen(p, "wb"); if (f) { fwrite("hello", 1, 5, f); fclose(f); } }
static int ex(const char *p) { return GetFileAttributesA(p) != 0xFFFFFFFF; }
static void opw(const char *n, UINT fn, const WCHAR *from, const WCHAR *to, const char *want, const char *gone)
{
    WCHAR f[600] = {0}, t[600] = {0}; SHFILEOPSTRUCTW s; int r; DWORD e; memset(&s, 0, sizeof s); lstrcpyW(f, from); if (to) lstrcpyW(t, to);
    s.wFunc = fn; s.pFrom = f; s.pTo = to ? t : 0; s.fFlags = 0x614; SetLastError(0); r = SHFileOperationW(&s); e = GetLastError();
    { int ok = !r && !s.fAnyOperationsAborted && (!want || ex(want)) && (!gone || !ex(gone)); fprintf(o, "%s W %s: %d (0x%x) aborted %d last error %lu\n", ok ? "ok  " : "FAIL", n, r, r, s.fAnyOperationsAborted, e); bad += !ok; } fflush(o);
}
int main(int c, char **v)
{
    char f[300] = {0}, t[300] = {0}; SHFILEOPSTRUCTA a; int r;
    o = fopen(c > 1 ? v[1] : "C:\\SO.TXT", "w"); if (!o) return 1;
    CreateDirectoryA("C:\\KXSO", 0); CreateDirectoryA("C:\\KXSO\\src", 0); CreateDirectoryA("C:\\KXSO\\src\\sub dir", 0); mk("C:\\KXSO\\src\\a long name.txt"); mk("C:\\KXSO\\src\\sub dir\\b.txt");
    memset(&a, 0, sizeof a); strcpy(f, "C:\\KXSO\\src\\*"); strcpy(t, "C:\\KXSO\\dstA"); a.wFunc = FO_COPY; a.pFrom = f; a.pTo = t; a.fFlags = 0x614; r = SHFileOperationA(&a);
    fprintf(o, "%s A copy folder\\* to a new folder: %d aborted %d, folder %d, file %d, sub %d\n", !r && ex("C:\\KXSO\\dstA\\sub dir\\b.txt") ? "ok  " : "FAIL", r, a.fAnyOperationsAborted, ex("C:\\KXSO\\dstA"), ex("C:\\KXSO\\dstA\\a long name.txt"), ex("C:\\KXSO\\dstA\\sub dir\\b.txt")); fflush(o);
    opw("copy folder\\* to a new folder", FO_COPY, L"C:\\KXSO\\src\\*", L"C:\\KXSO\\dstW", "C:\\KXSO\\dstW\\sub dir\\b.txt", 0);
    opw("copy a folder", FO_COPY, L"C:\\KXSO\\src", L"C:\\KXSO\\dstW2", "C:\\KXSO\\dstW2\\sub dir\\b.txt", 0);
    opw("copy a file", FO_COPY, L"C:\\KXSO\\src\\a long name.txt", L"C:\\KXSO\\c.txt", "C:\\KXSO\\c.txt", 0);
    opw("rename a file", FO_RENAME, L"C:\\KXSO\\c.txt", L"C:\\KXSO\\d.txt", "C:\\KXSO\\d.txt", "C:\\KXSO\\c.txt");
    opw("move a file", FO_MOVE, L"C:\\KXSO\\d.txt", L"C:\\KXSO\\src\\e.txt", "C:\\KXSO\\src\\e.txt", "C:\\KXSO\\d.txt");
    opw("delete the folder", FO_DELETE, L"C:\\KXSO", 0, 0, "C:\\KXSO");
    fprintf(o, "%d failed\n", bad); fclose(o); return bad;
}
