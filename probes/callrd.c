/* callrd.c - CALLRD.EXE: calls Java 7's deploy.dll RegisterGivenDeployBin(javaHome, javaHome\\bin) the way the JRE setup's
 * RegisterDeploy reaches it, with JAVA_REGDEPLOY_DEBUG=1 (-> %TEMP%\JavaDeployReg.log). Build as a 4.0 program (like
 * msiexec) and a 6.0 program (kexnt, traced) to compare which calls fail. */
#include <windows.h>
#include <stdio.h>
typedef int (__cdecl *T_RGDB)(const WCHAR *, const WCHAR *);
int main(int argc, char **argv)
{
    HMODULE d; T_RGDB f; int r;
    SetEnvironmentVariableA("JAVA_REGDEPLOY_DEBUG", "1");
    {   HMODULE k = GetModuleHandleA("KERNEL32.DLL"); static const char *n[] = { "CreateActCtxW", "ActivateActCtx", "DeactivateActCtx", "ReleaseActCtx", NULL }; int i;
        for (i = 0; n[i]; i++) printf("GetProcAddress(KERNEL32, %s) = %p\n", n[i], (void *)GetProcAddress(k, n[i])); }
    LoadLibraryA("C:\\PROGRA~1\\Java\\jre7\\bin\\msvcr100.dll");
    d = LoadLibraryA("C:\\PROGRA~1\\Java\\jre7\\bin\\deploy.dll");
    printf("deploy.dll %p error %lu\n", (void *)d, d ? 0 : GetLastError());
    if (!d) return 1;
    f = (T_RGDB)GetProcAddress(d, "RegisterGivenDeployBin");
    printf("RegisterGivenDeployBin %p\n", (void *)f);
    if (!f) return 1;
    r = f(L"C:\\Program Files\\Java\\jre7", L"C:\\Program Files\\Java\\jre7\\bin");
    printf("RegisterGivenDeployBin -> %d, last error %lu\n", r, GetLastError());
    return 0;
}
