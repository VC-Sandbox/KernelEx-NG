/* linktest.c - LINKTEST.EXE <make|check|nine|clean>: junctions and symbolic links through kexnt (link_ext.c).
 * Build twice: subsystem 6.0 (NT program: kexnt translates) and 4.0 (Windows 9x program: must see plain folders).
 *   make  - NT build: creates C:\LT\T (target), junction C:\LT\J, file symlink C:\LT\FL.TXT, dir symlink C:\LT\DL and
 *           checks every NT behaviour; leaves J, FL.TXT and DL in place for the next steps
 *   check - NT build, a new process (or after a restart): the links are still there and work
 *   nine  - 9x build: J / DL are ordinary empty folders, FL.TXT an empty file, nothing translated
 *   clean - NT build: move, delete and remove the links; the targets' contents stay
 * Prints PASS/FAIL lines and "result: N failed". */
#include <windows.h>
#include <stdio.h>
#include <string.h>

#define TAG_MOUNT 0xA0000003UL
#define TAG_SYMLINK 0xA000000CUL
#define FSCTL_SET_REPARSE 0x000900A4UL
#define FSCTL_GET_REPARSE 0x000900A8UL
#define FSCTL_DEL_REPARSE 0x000900ACUL
#define REPARSE 0x400

typedef BOOLEAN (WINAPI *T_CSLA)(LPCSTR, LPCSTR, DWORD);
typedef BOOLEAN (WINAPI *T_CSLW)(LPCWSTR, LPCWSTR, DWORD);
static BOOLEAN CSLA(LPCSTR l, LPCSTR t, DWORD f) { T_CSLA p = (T_CSLA)(void *)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), "CreateSymbolicLinkA"); if (!p) { SetLastError(ERROR_PROC_NOT_FOUND); return FALSE; } return p(l, t, f); }
static BOOLEAN CSLW(LPCWSTR l, LPCWSTR t, DWORD f) { T_CSLW p = (T_CSLW)(void *)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), "CreateSymbolicLinkW"); if (!p) { SetLastError(ERROR_PROC_NOT_FOUND); return FALSE; } return p(l, t, f); }
static int fails;
static void ok(int c, const char *what) { printf("%s %s\n", c ? "PASS" : "FAIL", what); if (!c) fails++; fflush(stdout); }
static void put(const char *p, const char *text) { HANDLE h = CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DWORD w; if (h != INVALID_HANDLE_VALUE) { WriteFile(h, text, (DWORD)strlen(text), &w, NULL); CloseHandle(h); } }
static int has(const char *p, const char *text)
{
    char b[64]; DWORD r = 0; HANDLE h = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    ReadFile(h, b, sizeof(b) - 1, &r, NULL); CloseHandle(h); b[r] = 0;
    return !strcmp(b, text);
}
static DWORD attr(const char *p) { return GetFileAttributesA(p); }
static int exists(const char *p) { return attr(p) != 0xFFFFFFFF; }

static BOOL junction(const WCHAR *link, const WCHAR *target, DWORD *err)
{
    BYTE buf[1024]; WCHAR sub[300]; DWORD sl, pl, ret; HANDLE h; BOOL r;
    CreateDirectoryW(link, NULL);
    h = CreateFileW(link, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | 0x00200000, NULL);
    if (h == INVALID_HANDLE_VALUE) { *err = GetLastError(); return FALSE; }
    wcscpy(sub, L"\\??\\"); wcscat(sub, target);
    sl = (DWORD)wcslen(sub) * 2; pl = (DWORD)wcslen(target) * 2;
    memset(buf, 0, sizeof(buf));
    *(DWORD *)buf = TAG_MOUNT; *(WORD *)(buf + 4) = (WORD)(8 + sl + 2 + pl + 2);
    *(WORD *)(buf + 8) = 0; *(WORD *)(buf + 10) = (WORD)sl; *(WORD *)(buf + 12) = (WORD)(sl + 2); *(WORD *)(buf + 14) = (WORD)pl;
    memcpy(buf + 16, sub, sl); memcpy(buf + 16 + sl + 2, target, pl);
    r = DeviceIoControl(h, FSCTL_SET_REPARSE, buf, 16 + sl + 2 + pl + 2, NULL, 0, &ret, NULL);
    *err = r ? 0 : GetLastError();
    CloseHandle(h);
    return r;
}
static DWORD get_tag(const char *p, char *subst)
{
    BYTE buf[1024]; DWORD ret = 0, tag = 0; HANDLE h = CreateFileA(p, 0, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | 0x00200000, NULL);
    if (subst) subst[0] = 0;
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (DeviceIoControl(h, FSCTL_GET_REPARSE, NULL, 0, buf, sizeof(buf), &ret, NULL)) {
        WORD so = *(WORD *)(buf + 8), sl = *(WORD *)(buf + 10); DWORD hdr;
        tag = *(DWORD *)buf; hdr = tag == TAG_MOUNT ? 16 : 20;
        if (subst) { WideCharToMultiByte(CP_ACP, 0, (WCHAR *)(buf + hdr + so), sl / 2, subst, 300, NULL, NULL); subst[sl / 2] = 0; }
    } else tag = GetLastError();
    CloseHandle(h);
    return tag;
}
static int listed(const char *pat, const char *name, DWORD *a, DWORD *r0)
{
    WIN32_FIND_DATAA f; HANDLE h = FindFirstFileA(pat, &f); int found = 0;
    if (h == INVALID_HANDLE_VALUE) return 0;
    do if (!lstrcmpiA(f.cFileName, name)) { found = 1; if (a) *a = f.dwFileAttributes; if (r0) *r0 = f.dwReserved0; } while (FindNextFileA(h, &f));
    FindClose(h);
    return found;
}
static DWORD run(const char *cmd, const char *dir)
{
    STARTUPINFOA si; PROCESS_INFORMATION pi; DWORD ec = 12345; char c[MAX_PATH]; strcpy(c, cmd);
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    if (!CreateProcessA(NULL, c, NULL, NULL, FALSE, 0, NULL, dir, &si, &pi)) return 0xFFFFFFFF;
    WaitForSingleObject(pi.hProcess, 60000); GetExitCodeProcess(pi.hProcess, &ec); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return ec;
}

int main(int argc, char **argv)
{
    const char *m = argc > 1 ? argv[1] : "make"; char s[300], cur[MAX_PATH]; DWORD a = 0, r0 = 0, e;
    if (!strcmp(m, "make")) {
        CreateDirectoryA("C:\\LT", NULL); CreateDirectoryA("C:\\LT\\T", NULL); CreateDirectoryA("C:\\LT\\T\\SUB", NULL);
        put("C:\\LT\\T\\A.TXT", "hello"); CreateDirectoryA("C:\\LT\\FULL", NULL); put("C:\\LT\\FULL\\X.TXT", "x");
        ok(junction(L"C:\\LT\\J", L"C:\\LT\\T", &e), "junction C:\\LT\\J -> C:\\LT\\T created");
        a = attr("C:\\LT\\J"); ok(a != 0xFFFFFFFF && (a & FILE_ATTRIBUTE_DIRECTORY) && (a & REPARSE), "junction: GetFileAttributes = folder + reparse point");
        ok(get_tag("C:\\LT\\J", s) == TAG_MOUNT && !lstrcmpiA(s, "\\??\\C:\\LT\\T"), "junction: FSCTL_GET_REPARSE_POINT mount point \\??\\C:\\LT\\T");
        ok(has("C:\\LT\\J\\A.TXT", "hello"), "read a file through the junction");
        put("C:\\LT\\J\\B.TXT", "world");
        ok(has("C:\\LT\\T\\B.TXT", "world"), "a file written through the junction lands in the target");
        ok(listed("C:\\LT\\J\\*", "A.TXT", NULL, NULL) && listed("C:\\LT\\J\\*", "SUB", NULL, NULL), "FindFirstFile lists the target's contents");
        ok(listed("C:\\LT\\*", "J", &a, &r0) && (a & REPARSE) && r0 == TAG_MOUNT, "FindFirstFile marks the junction (attribute + reparse tag)");
        ok(SetCurrentDirectoryA("C:\\LT\\J\\SUB") && has("..\\A.TXT", "hello"), "SetCurrentDirectory through the junction, relative path");
        GetCurrentDirectoryA(MAX_PATH, cur); SetCurrentDirectoryA("C:\\");
        ok(CreateDirectoryA("C:\\LT\\J\\NEW", NULL) && exists("C:\\LT\\T\\NEW"), "CreateDirectory through the junction");
        ok(RemoveDirectoryA("C:\\LT\\J\\NEW") && !exists("C:\\LT\\T\\NEW"), "RemoveDirectory through the junction (not the junction)");
        ok(CopyFileA("C:\\LT\\J\\A.TXT", "C:\\LT\\C.TXT", FALSE) && has("C:\\LT\\C.TXT", "hello"), "CopyFile from the junction");
        ok(MoveFileA("C:\\LT\\C.TXT", "C:\\LT\\J\\C.TXT") && has("C:\\LT\\T\\C.TXT", "hello"), "MoveFile into the junction");
        ok(DeleteFileA("C:\\LT\\J\\C.TXT") && !exists("C:\\LT\\T\\C.TXT"), "DeleteFile through the junction");
        ok(!junction(L"C:\\LT\\FULL", L"C:\\LT\\T", &e) && e == ERROR_DIR_NOT_EMPTY, "junction on a non-empty folder: ERROR_DIR_NOT_EMPTY");
        ok(get_tag("C:\\LT\\T", NULL) == 4390, "FSCTL_GET_REPARSE_POINT on a plain folder: ERROR_NOT_A_REPARSE_POINT");
        ok(CSLA("C:\\LT\\FL.TXT", "T\\A.TXT", 0), "file symlink C:\\LT\\FL.TXT -> T\\A.TXT (relative)");
        ok(has("C:\\LT\\FL.TXT", "hello"), "read through the file symlink");
        a = attr("C:\\LT\\FL.TXT"); ok(a != 0xFFFFFFFF && (a & REPARSE) && !(a & FILE_ATTRIBUTE_DIRECTORY), "file symlink: attributes file + reparse point");
        ok(get_tag("C:\\LT\\FL.TXT", s) == TAG_SYMLINK && !lstrcmpiA(s, "T\\A.TXT"), "file symlink: FSCTL_GET_REPARSE_POINT symlink, relative T\\A.TXT");
        ok(!CSLA("C:\\LT\\FL.TXT", "T\\B.TXT", 0) && GetLastError() == ERROR_ALREADY_EXISTS, "CreateSymbolicLink over an existing name: ERROR_ALREADY_EXISTS");
        ok(CSLW(L"C:\\LT\\DL", L"C:\\JAVA", 1), "directory symlink C:\\LT\\DL -> C:\\JAVA");
        ok(exists("C:\\LT\\DL\\LOADDLL6.EXE"), "file attributes through the directory symlink");
        { HMODULE c = LoadLibraryExA("C:\\JAVA\\LOADDLL6.EXE", NULL, LOAD_LIBRARY_AS_DATAFILE); DWORD ce = GetLastError(); HMODULE l;
          if (c) FreeLibrary(c);
          l = LoadLibraryExA("C:\\LT\\DL\\LOADDLL6.EXE", NULL, LOAD_LIBRARY_AS_DATAFILE);
          printf("     (control: LoadLibraryEx C:\\JAVA\\LOADDLL6.EXE %p error %lu; through the link %p error %lu)\n", (void *)c, ce, (void *)l, GetLastError());
          ok(l != NULL || !c, "LoadLibraryEx through the directory symlink (same as the direct path)"); }
        ok(run("C:\\LT\\DL\\LOADDLL6.EXE", NULL) == 0, "CreateProcess of a program through the directory symlink");
        ok(run("C:\\JAVA\\LOADDLL6.EXE", "C:\\LT\\J") == 0, "CreateProcess with a working folder through the junction");
        { HANDLE h = CreateFileA("C:\\LT\\J", 0, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
          char fp[MAX_PATH] = ""; typedef DWORD (WINAPI *T)(HANDLE, LPSTR, DWORD, DWORD); T g = (T)(void *)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), "GetFinalPathNameByHandleA");
          if (h != INVALID_HANDLE_VALUE && g) g(h, fp, MAX_PATH, 0);
          printf("     (final path: %s)\n", fp);
          ok(h != INVALID_HANDLE_VALUE && strstr(fp, "LT\\T") != NULL, "CreateFile(junction) without OPEN_REPARSE_POINT opens the target");
          if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    } else if (!strcmp(m, "check")) {
        a = attr("C:\\LT\\J"); ok(a != 0xFFFFFFFF && (a & REPARSE), "junction still a reparse point (new process)");
        ok(has("C:\\LT\\J\\A.TXT", "hello") && has("C:\\LT\\J\\B.TXT", "world"), "junction still translates (new process)");
        ok(has("C:\\LT\\FL.TXT", "hello"), "file symlink still translates (new process)");
        ok(exists("C:\\LT\\DL\\LOADDLL6.EXE"), "directory symlink still translates (new process)");
    } else if (!strcmp(m, "nine")) {
        a = attr("C:\\LT\\J"); ok(a != 0xFFFFFFFF && (a & FILE_ATTRIBUTE_DIRECTORY) && !(a & REPARSE), "9x program: the junction is a plain folder");
        ok(!exists("C:\\LT\\J\\A.TXT"), "9x program: nothing translated through the junction");
        ok(!listed("C:\\LT\\J\\*", "A.TXT", NULL, NULL), "9x program: the junction folder is empty");
        ok(listed("C:\\LT\\*", "J", &a, &r0) && !(a & REPARSE), "9x program: listing shows a plain folder");
        a = attr("C:\\LT\\FL.TXT"); ok(a != 0xFFFFFFFF && !(a & REPARSE), "9x program: the file symlink is a plain (empty) file");
        ok(!has("C:\\LT\\FL.TXT", "hello"), "9x program: reading the file symlink gives its empty file");
        ok(has("C:\\LT\\T\\A.TXT", "hello"), "9x program: the target is untouched");
    } else if (!strcmp(m, "clean")) {
        ok(MoveFileA("C:\\LT\\J", "C:\\LT\\J2") && !exists("C:\\LT\\J") && has("C:\\LT\\J2\\A.TXT", "hello"), "MoveFile moves the junction");
        ok(DeleteFileA("C:\\LT\\FL.TXT") && !exists("C:\\LT\\FL.TXT") && has("C:\\LT\\T\\A.TXT", "hello"), "DeleteFile removes the file symlink, not its target");
        ok(RemoveDirectoryA("C:\\LT\\J2") && !exists("C:\\LT\\J2") && has("C:\\LT\\T\\A.TXT", "hello") && has("C:\\LT\\T\\B.TXT", "world"), "RemoveDirectory removes the junction, not the target's contents");
        {   HANDLE h = CreateFileA("C:\\LT\\DL", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | 0x00200000, NULL);
            BYTE b[8] = { 0x0C, 0, 0, 0xA0, 0, 0, 0, 0 }; DWORD ret; BOOL r = h != INVALID_HANDLE_VALUE && DeviceIoControl(h, FSCTL_DEL_REPARSE, b, 8, NULL, 0, &ret, NULL);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            a = attr("C:\\LT\\DL");
            ok(r && a != 0xFFFFFFFF && !(a & REPARSE) && !exists("C:\\LT\\DL\\LOADDLL6.EXE") && exists("C:\\JAVA\\LOADDLL6.EXE"), "FSCTL_DELETE_REPARSE_POINT leaves a plain folder"); }
        ok(RemoveDirectoryA("C:\\LT\\DL"), "the former directory symlink is an ordinary folder");
    }
    printf("result: %d failed\n", fails);
    return fails;
}
