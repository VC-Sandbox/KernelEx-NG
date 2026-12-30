/* vvi.c - VVI <out>: GetProcAddress(KERNEL32, "VerifyVersionInfoA/W") and, when found, VerifyVersionInfoA(>= 4.10) and
 * (>= 5.0) and (platform == NT). Built twice: VVI9X.EXE (subsystem 4.0, a Windows 9x program) and VVINT.EXE (NT 6.0).
 * Build 182: Default mode gives NT-built modules the real Windows 98; 9x-built ones do not see the function. */
#include <windows.h>
#include <stdio.h>
typedef BOOL (WINAPI *T_VVA)(LPOSVERSIONINFOEXA, DWORD, DWORDLONG);
typedef ULONGLONG (WINAPI *T_VSCM)(ULONGLONG, DWORD, BYTE);
int main(int argc, char **argv)
{
    FILE *o = fopen(argc > 1 ? argv[1] : "VVI.TXT", "w"); HMODULE k = GetModuleHandleA("KERNEL32.DLL");
    T_VVA vva = (T_VVA)GetProcAddress(k, "VerifyVersionInfoA"); FARPROC vvw = GetProcAddress(k, "VerifyVersionInfoW");
    T_VSCM vscm = (T_VSCM)GetProcAddress(k, "VerSetConditionMask");
    fprintf(o, "VerifyVersionInfoA %p W %p VerSetConditionMask %p\n", (void *)vva, (void *)vvw, (void *)vscm);
    if (vva && vscm) {
        OSVERSIONINFOEXA v; ULONGLONG m; int i;
        static const DWORD maj[3] = { 4, 5, 0 }, min[3] = { 10, 0, 0 };
        for (i = 0; i < 2; i++) {
            ZeroMemory(&v, sizeof(v)); v.dwOSVersionInfoSize = sizeof(v); v.dwMajorVersion = maj[i]; v.dwMinorVersion = min[i];
            m = vscm(vscm(0, VER_MAJORVERSION, VER_GREATER_EQUAL), VER_MINORVERSION, VER_GREATER_EQUAL);
            SetLastError(0); fprintf(o, ">= %lu.%lu: %d (error %lu)\n", maj[i], min[i], vva(&v, VER_MAJORVERSION | VER_MINORVERSION, m), GetLastError());
        }
        ZeroMemory(&v, sizeof(v)); v.dwOSVersionInfoSize = sizeof(v); v.dwPlatformId = VER_PLATFORM_WIN32_NT;
        fprintf(o, "platform NT: %d\n", vva(&v, VER_PLATFORMID, vscm(0, VER_PLATFORMID, VER_EQUAL)));
    }
    fclose(o); return 0;
}
