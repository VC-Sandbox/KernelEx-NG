#define _WIN32_WINNT 0x0601
/* verchk.c - probe: which Windows version a child process sees under KernelEx when its parent has an app rule
 * (KernelEx core/resolver.cpp: a process without a rule takes its parent's settings). Copied as NDP48SPAWN.EXE (rule
 * *\NDP48*.EXE = WIN7) it starts <folder>\VERCHK.EXE, which reports GetVersionEx and VerifyVersionInfoW.
 * VERCHK.EXE [child-exe out.txt] */
#include <windows.h>
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "x")) {
        STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; char cmd[600];
        sprintf(cmd, "\"%s\" x %s", argv[1], argv[2]);
        if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 2;
        WaitForSingleObject(pi.hProcess, 30000); return 0;
    }
    {   OSVERSIONINFOEXA v = { sizeof v }; FILE *f = fopen(argc >= 3 ? argv[2] : (argc == 2 ? "C:\\VERCHK.TXT" : "C:\\VERCHK.TXT"), "a");
        GetVersionExA((OSVERSIONINFOA *)&v);
        if (f) { fprintf(f, "%s: %lu.%lu.%lu sp %u.%u '%s' VerifyVersionInfoW %p\n", argv[0], v.dwMajorVersion, v.dwMinorVersion,
                 v.dwBuildNumber, v.wServicePackMajor, v.wServicePackMinor, v.szCSDVersion,
                 (void *)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), "VerifyVersionInfoW"));
          {   /* the checks a Windows 7 SP1+ setup makes: version >= 6.1 SP1, and the same with the product type */
              OSVERSIONINFOEXW w; DWORDLONG m = 0; BOOL r;
              memset(&w, 0, sizeof w); w.dwOSVersionInfoSize = sizeof w; w.dwMajorVersion = 6; w.dwMinorVersion = 1; w.wServicePackMajor = 1;
              m = VerSetConditionMask(m, VER_MAJORVERSION, VER_GREATER_EQUAL);
              m = VerSetConditionMask(m, VER_MINORVERSION, VER_GREATER_EQUAL);
              m = VerSetConditionMask(m, VER_SERVICEPACKMAJOR, VER_GREATER_EQUAL);
              SetLastError(0); r = VerifyVersionInfoW(&w, VER_MAJORVERSION | VER_MINORVERSION | VER_SERVICEPACKMAJOR, m);
              fprintf(f, "  VerifyVersionInfoW(>= 6.1 SP1): %d err %lu\n", r, r ? 0 : GetLastError());
              w.wProductType = VER_NT_WORKSTATION; m = VerSetConditionMask(m, VER_PRODUCT_TYPE, VER_EQUAL);
              SetLastError(0); r = VerifyVersionInfoW(&w, VER_MAJORVERSION | VER_MINORVERSION | VER_SERVICEPACKMAJOR | VER_PRODUCT_TYPE, m);
              fprintf(f, "  ... and product type workstation: %d err %lu\n", r, r ? 0 : GetLastError());
              w.wProductType = 0; w.dwMajorVersion = 6; w.dwMinorVersion = 2; w.wServicePackMajor = 0; m = 0;
              m = VerSetConditionMask(m, VER_MAJORVERSION, VER_EQUAL); m = VerSetConditionMask(m, VER_MINORVERSION, VER_EQUAL);
              SetLastError(0); r = VerifyVersionInfoW(&w, VER_MAJORVERSION | VER_MINORVERSION, m);
              fprintf(f, "  VerifyVersionInfoW(== 6.2): %d err %lu (expect 0, 1150)\n", r, r ? 0 : GetLastError());
          }
          fclose(f); }
    }
    return 0;
}
