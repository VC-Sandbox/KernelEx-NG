/* secexec.c - SECEXEC.EXE dll [n] [keep]: the pattern Google Chrome's sandbox uses for code-integrity renderers
 * (sandbox/win/src/signed_policy.cc): the DLL is loaded in this process, then opened with FILE_EXECUTE and n
 * unnamed SEC_IMAGE sections with PAGE_EXECUTE are created from it (n at once, then closed). With the harness'
 * VMM memory-object check (vmmslots.py) this shows whether Windows 98 frees a memory-object slot twice
 * (build 148: two unnamed mappings of one file in one process did). keep=1: exit without closing. Results to
 * C:\SECEXEC.TXT. Built as a Windows 6.0 program, so KernelEx-NG's kexnt handles its calls. */
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    const char *dll = argc > 1 ? argv[1] : "C:\\SECTINY.DLL"; int n = argc > 2 ? atoi(argv[2]) : 2, keep = argc > 3 ? atoi(argv[3]) : 0, i;
    HANDLE f, s[16]; HMODULE m; FILE *o = fopen("C:\\SECEXEC.TXT", "a"); WCHAR w[MAX_PATH];
    if (n > 16) n = 16;
    m = LoadLibraryA(dll);
    MultiByteToWideChar(CP_ACP, 0, dll, -1, w, MAX_PATH);
    f = CreateFileW(w, FILE_EXECUTE, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    fprintf(o, "%s n %d keep %d: module %p file %p err %lu\n", dll, n, keep, (void *)m, f, GetLastError());
    for (i = 0; i < n; i++) {
        s[i] = CreateFileMappingW(f, NULL, PAGE_EXECUTE | SEC_IMAGE, 0, 0, NULL);
        fprintf(o, "  section %d: %p err %lu\n", i, s[i], GetLastError());
    }
    fclose(o);
    if (keep) return 0;
    for (i = 0; i < n; i++) if (s[i]) CloseHandle(s[i]);
    CloseHandle(f);
    if (m) FreeLibrary(m);
    return 0;
}
