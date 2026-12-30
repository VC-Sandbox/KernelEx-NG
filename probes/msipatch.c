/* msipatch.c - probe: apply a Windows Installer patch from a program with a KernelEx rule, the way Office's setup does
 * (MsiSetInternalUI none, MsiEnableLog verbose, MsiApplyPatch). MSIPATCH.EXE patch log [command line] > out.txt;
 * MSIPATCH.EXE {product code} log command line: MsiConfigureProductEx instead */
#include <windows.h>
#include <stdio.h>
int main(int c, char **v)
{
    HMODULE m = LoadLibraryA("MSI.DLL"); DWORD t; UINT r;
    int (WINAPI *ui)(int, HWND *) = (void *)GetProcAddress(m, "MsiSetInternalUI"); UINT (WINAPI *lg)(DWORD, LPCSTR, DWORD) = (void *)GetProcAddress(m, "MsiEnableLogA");
    UINT (WINAPI *ap)(LPCSTR, LPCSTR, int, LPCSTR) = (void *)GetProcAddress(m, "MsiApplyPatchA");
    UINT (WINAPI *cf)(LPCSTR, int, int, LPCSTR) = (void *)GetProcAddress(m, "MsiConfigureProductExA"); char cmd[600] = "REBOOT=ReallySuppress"; int i;
    for (i = 3; i < c; i++) { lstrcatA(cmd, " "); lstrcatA(cmd, v[i]); }
    if (c < 3 || !ap) return 1;
    ui(2, NULL); lg(0x1FFF, v[2], 0); t = GetTickCount(); printf("start %s\n", v[1]); fflush(stdout);
    r = v[1][0] == '{' ? cf(v[1], 0, 5, cmd) : ap(v[1], NULL, 0, cmd); printf("result -> %u after %lu s\n", r, (GetTickCount() - t) / 1000); return 0;
}
