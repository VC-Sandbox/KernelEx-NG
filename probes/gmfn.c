/* gmfn.c: the case of GetModuleFileName on Windows 98 (and through kexnt with a Windows 10 profile). NT returns the
 * path with the file system's own case; Chromium's FilePath::IsParent compares components case-sensitively, and
 * Google Chrome's uninstaller then took its own folder for a foreign one (it deleted the wrong things and stopped).
 * Copies itself to C:\Gmfn Test\Mixed Case.exe, runs that copy, which writes GetModuleFileNameA/W(NULL) and
 * GetModuleFileNameA(KERNEL32) to C:\GMFN.TXT. */
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    if (argc > 1) {
        char a[MAX_PATH], k[MAX_PATH]; WCHAR w[MAX_PATH]; FILE *f = fopen("C:\\GMFN.TXT", "a");
        GetModuleFileNameA(NULL, a, MAX_PATH); GetModuleFileNameW(NULL, w, MAX_PATH); GetModuleFileNameA(GetModuleHandleA("KERNEL32.DLL"), k, MAX_PATH);
        fprintf(f, "[%s] A: %s\n     W: %ls\n     kernel32: %s\n", argv[1], a, w, k); fclose(f); return 0;
    }
    {   char me[MAX_PATH]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
        GetModuleFileNameA(NULL, me, MAX_PATH); CreateDirectoryA("C:\\Gmfn Test", NULL);
        CopyFileA(me, "C:\\Gmfn Test\\Mixed Case.exe", FALSE);
        if (CreateProcessA("C:\\Gmfn Test\\Mixed Case.exe", "\"C:\\Gmfn Test\\Mixed Case.exe\" child", NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) WaitForSingleObject(pi.hProcess, 10000);
    }
    return 0;
}
