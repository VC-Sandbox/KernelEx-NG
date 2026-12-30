/* cpopen.c: does Windows 98's CreateProcess start an EXE that the caller still holds open (for writing, sharing
 * read/write/delete)? Chromium's mini_installer (online install, "uncompressed" package) writes setup.exe and runs it:
 * CreateProcess failed with 193 (ERROR_BAD_EXE_FORMAT). Copies C:\REGDEL.EXE to C:\CPOPEN\T.EXE with variants:
 *  0 written + closed, 1 still open (write, share r/w/d), 2 written with WriteFile then FlushFileBuffers, still open,
 *  3 still open, share read only. Prints the CreateProcess result per variant to C:\CPOPEN.TXT. */
#include <windows.h>
#include <stdio.h>
int main(void)
{
    static BYTE buf[200000]; DWORD n = 0, w; HANDLE f; int v; FILE *o = fopen("C:\\CPOPEN.TXT", "a");
    f = CreateFileA("C:\\REGDEL.EXE", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    ReadFile(f, buf, sizeof buf, &n, NULL); CloseHandle(f);
    CreateDirectoryA("C:\\CPOPEN", NULL);
    for (v = 0; v < 4; v++) {
        char p[64]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; BOOL ok; DWORD e;
        sprintf(p, "C:\\CPOPEN\\T%d.EXE", v);
        f = CreateFileA(p, GENERIC_READ | GENERIC_WRITE, v == 3 ? FILE_SHARE_READ : FILE_SHARE_READ | FILE_SHARE_WRITE | 4, NULL, CREATE_ALWAYS, 0, NULL);
        WriteFile(f, buf, n, &w, NULL);
        if (v == 2) FlushFileBuffers(f);
        if (v == 0) { CloseHandle(f); f = NULL; }
        ok = CreateProcessA(p, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi); e = GetLastError();
        fprintf(o, "variant %d: CreateProcess %d error %lu\n", v, ok, ok ? 0 : e);
        if (ok) { WaitForSingleObject(pi.hProcess, 5000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
        if (f) CloseHandle(f);
    }
    {   /* variant 4: the online installer's folder shape (long name under Program Files, then CR_xxxx.tmp) */
        static const char *dirs[] = { "C:\\Program Files\\GoogleUpdater_chrome_Unpacker_BeginUnzipping2145842137_1765455992",
            "C:\\Program Files\\GoogleUpdater_chrome_Unpacker_BeginUnzipping2145842137_1765455992\\CR_1BAD0.tmp",
            "C:\\Program Files\\GoogleUpdater_chrome_Unpacker_BeginUnzipping2145842137_1765455992\\CR_1BAD0.tmp\\setup.exe" };
        STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; BOOL ok; DWORD e; char cmd[400];
        CreateDirectoryA(dirs[0], NULL); CreateDirectoryA(dirs[1], NULL);
        f = CreateFileA(dirs[2], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(f, buf, n, &w, NULL); CloseHandle(f);
        ok = CreateProcessA(dirs[2], NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi); e = GetLastError();
        fprintf(o, "variant 4 (app name, long folder): CreateProcess %d error %lu\n", ok, ok ? 0 : e);
        if (ok) { WaitForSingleObject(pi.hProcess, 5000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
        sprintf(cmd, "\"%s\" --x", dirs[2]);
        ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi); e = GetLastError();
        fprintf(o, "variant 5 (command line only): CreateProcess %d error %lu\n", ok, ok ? 0 : e);
        if (ok) { WaitForSingleObject(pi.hProcess, 5000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
    }
    fclose(o); return 0;
}
