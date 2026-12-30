/* mvswap.c - MVSWAP.EXE out mode: the swap of a running program, as Google Chrome's update does it (setup.exe
 * --rename-chrome-exe), on files of its own. The running program is a second copy of this one, C:\MVS\P.EXE.
 *   swap:  P -> OLD, NEW -> P (OLD, NEW made here), what each name answers afterwards, and a second try by another process
 *   back:  the same, then rolled back: P -> NEW, OLD -> P
 *   reuse: P -> OLD, then (P no longer running) a new file copied to P
 *   look:  which file is P / OLD / NEW now (run after the restart). Windows 6.0 program, so kexnt handles it. */
#include <windows.h>
#include <stdio.h>
#define P L"C:\\MVS\\P.EXE"
#define O L"C:\\MVS\\OLD.EXE"
#define N L"C:\\MVS\\NEW.EXE"
static FILE *o;
static void mv(const WCHAR *a, const WCHAR *b) { BOOL r = MoveFileExW(a, b, MOVEFILE_COPY_ALLOWED); DWORD e = GetLastError(); fprintf(o, "  move %ls -> %ls: %d error %lu\n", a, b, r, r ? 0 : e); }
static void look(const char *w)
{
    const WCHAR *f[3] = { P, O, N }; int i; fprintf(o, "%s:", w);
    for (i = 0; i < 3; i++) {
        DWORD a = GetFileAttributesW(f[i]), n = 0; HANDLE h = CreateFileW(f[i], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) { n = GetFileSize(h, NULL); CloseHandle(h); }
        fprintf(o, "  %ls attr %s size on disk %lu;", f[i] + 7, a == INVALID_FILE_ATTRIBUTES ? "not found" : "found", n);
    }
    { char b[4096]; DWORD n = GetPrivateProfileSectionA("rename", b, sizeof(b), "WININIT.INI"), i; for (i = 0; i + 1 < n; i++) if (!b[i]) b[i] = ';'; fprintf(o, "\n  [rename] %s\n", n ? b : "(none)"); }
}
int main(int argc, char **argv)
{
    WCHAR me[MAX_PATH]; STARTUPINFOW si = { sizeof(si) }; PROCESS_INFORMATION pi; HANDLE h; DWORD g; WCHAR c1[] = L"C:\\MVS\\P.EXE sleep", c2[MAX_PATH + 40];
    if (argc == 2 && !strcmp(argv[1], "sleep")) { Sleep(6000); return 0; }
    if (argc < 3 || !(o = fopen(argv[1], !strcmp(argv[2], "again") ? "a" : "w"))) return 1;
    if (!strcmp(argv[2], "look")) { look("now"); fclose(o); return 0; }
    if (!strcmp(argv[2], "again")) { fprintf(o, "another process:\n"); mv(P, L"C:\\MVS\\OLD2.EXE"); look("  then"); fclose(o); return 0; }
    GetModuleFileNameW(NULL, me, MAX_PATH); CreateDirectoryW(L"C:\\MVS", NULL);
    DeleteFileW(P); DeleteFileW(O); DeleteFileW(N); DeleteFileW(L"C:\\MVS\\OLD2.EXE");
    fprintf(o, "copy to P: %d\n", CopyFileW(me, P, FALSE)); CopyFileW(me, N, FALSE);
    h = CreateFileW(N, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); SetFilePointer(h, 0, NULL, FILE_END); WriteFile(h, "NEWNEW", 6, &g, NULL); CloseHandle(h);
    if (!CreateProcessW(P, c1, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { fprintf(o, "start failed %lu\n", GetLastError()); return 2; }
    Sleep(1000); look("before"); mv(P, O); look("after P -> OLD"); fprintf(o, "  delete P: %d\n", DeleteFileW(P));
    if (!strcmp(argv[2], "reuse")) {
        WaitForSingleObject(pi.hProcess, 20000); Sleep(500);
        fprintf(o, "  P ended; copy NEW to P: %d\n", CopyFileW(N, P, FALSE)); look("after the copy");
    } else {
        mv(N, P); look("after NEW -> P");
        if (!strcmp(argv[2], "back")) { mv(P, N); look("after P -> NEW"); mv(O, P); look("after OLD -> P"); }
        else { PROCESS_INFORMATION p2; fclose(o); wsprintfW(c2, L"\"%s\" %S again", me, argv[1]);
               if (CreateProcessW(me, c2, NULL, NULL, FALSE, 0, NULL, NULL, &si, &p2)) WaitForSingleObject(p2.hProcess, 20000); return 0; }
    }
    fclose(o); return 0;
}
