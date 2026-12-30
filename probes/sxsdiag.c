/* sxsdiag.c: KexSxsDiag counters of the private side-by-side assembly loader hook (sxs_pic.c, build 206):
 * IsKnownDLL calls, processes examined, DLL names redirected, assembly manifests read - all processes since boot.
 * Prints to C:\SXSDIAG.TXT. */
#include <windows.h>
#include <stdio.h>
int main(void)
{
    char dir[MAX_PATH]; HMODULE h; LONG (WINAPI *diag)(DWORD *); DWORD v[12] = { 0 }; LONG r = -99;
    FILE *f = fopen("C:\\SXSDIAG.TXT", "a");
    GetWindowsDirectoryA(dir, sizeof dir); lstrcatA(dir, "\\KERNELEX\\KEXNT.DLL");
    h = LoadLibraryA(dir);
    diag = h ? (LONG (WINAPI *)(DWORD *))GetProcAddress(h, "KexSxsDiag") : NULL;
    if (diag) r = diag(v);
    {   LONG (WINAPI *steps)(DWORD *) = h ? (LONG (WINAPI *)(DWORD *))GetProcAddress(h, "KexSxsSteps") : NULL; DWORD s8[8] = { 0 }; LONG q = steps ? steps(s8) : -99;
        if (f) fprintf(f, "KexSxsSteps %ld: ppdbcur %08lx pdb %08lx exeMR %08lx modtab %08lx mte %lu imte %08lx nt %08lx name %08lx %s\n", q, s8[0], s8[1], s8[2], s8[3], s8[4], s8[5], s8[6], s8[7],
                        (q == 1 && s8[7] && !IsBadStringPtrA((char *)s8[7], 260)) ? (char *)s8[7] : "-"); }
    if (f) { fprintf(f, "KexSxsDiag %ld: calls %lu processes %lu redirects %lu manifests %lu  exits %lu %lu %lu %lu %lu %lu %lu %lu\n", r, v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8], v[9], v[10], v[11]); fclose(f); }
    return 0;
}
