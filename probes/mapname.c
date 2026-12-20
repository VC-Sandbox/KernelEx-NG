/* mapname: do two named pagefile mappings whose names differ only after character N stay two objects?
   Gecko 78 names its freezeable shared memory "MozSharedMem_" + 64 hex digits (77 characters), CreateFileMappingW.
   Output: mapname.txt next to the exe. */
#include <windows.h>
#include <stdio.h>
static FILE *o; static int fails;
static int g_sd;
static void one(int wide, int len)
{
    SECURITY_ATTRIBUTES sa; SECURITY_DESCRIPTOR sd; ACL dacl; SECURITY_ATTRIBUTES *psa = NULL;
    if (g_sd) { sa.nLength = sizeof(sa); sa.lpSecurityDescriptor = &sd; sa.bInheritHandle = FALSE; InitializeAcl(&dacl, sizeof(dacl), ACL_REVISION);
        InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION); SetSecurityDescriptorDacl(&sd, TRUE, &dacl, FALSE); psa = &sa; }
    char a1[300], a2[300]; WCHAR w1[300], w2[300]; HANDLE h1, h2; DWORD e; int i;
    lstrcpyA(a1, "MozSharedMem_"); for (i = 13; i < len; i++) a1[i] = "0123456789abcdef"[(i * 7 + GetTickCount()) & 15]; a1[len] = 0;
    lstrcpyA(a2, a1); a2[len - 1] = a1[len - 1] == 'x' ? 'y' : 'x';          /* differs only in the last character */
    MultiByteToWideChar(CP_ACP, 0, a1, -1, w1, 300); MultiByteToWideChar(CP_ACP, 0, a2, -1, w2, 300);
    h1 = wide ? CreateFileMappingW(INVALID_HANDLE_VALUE, psa, PAGE_READWRITE, 0, 4096, w1) : CreateFileMappingA(INVALID_HANDLE_VALUE, psa, PAGE_READWRITE, 0, 4096, a1);
    h2 = wide ? CreateFileMappingW(INVALID_HANDLE_VALUE, psa, PAGE_READWRITE, 0, 65536, w2) : CreateFileMappingA(INVALID_HANDLE_VALUE, psa, PAGE_READWRITE, 0, 65536, a2);
    e = GetLastError();
    fprintf(o, "%s %s%s len %3d: second %s (err %lu)\n", h1 && h2 && e != ERROR_ALREADY_EXISTS ? "PASS" : "FAIL", wide ? "W" : "A", g_sd ? "+SD" : "", len,
            e == ERROR_ALREADY_EXISTS ? "OPENED THE FIRST ONE" : h2 ? "is a new object" : "failed", e);
    if (!(h1 && h2 && e != ERROR_ALREADY_EXISTS)) fails++;
    if (h1) CloseHandle(h1); if (h2) CloseHandle(h2);
}
int main(void)
{
    char p[MAX_PATH], *s; static const int lens[] = {20, 32, 48, 63, 64, 65, 77, 100, 128, 200, 259}; int i;
    GetModuleFileNameA(NULL, p, MAX_PATH); s = strrchr(p, '\\'); lstrcpyA(s ? s + 1 : p, "mapname.txt");
    if (!(o = fopen(p, "w"))) return 1;
    for (g_sd = 0; g_sd < 2; g_sd++) { for (i = 0; i < 11; i++) one(1, lens[i]); for (i = 0; i < 11; i++) one(0, lens[i]); }
    fprintf(o, "%d failed\n", fails); fclose(o); return fails;
}
