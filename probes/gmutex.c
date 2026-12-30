/* gmutex.c: CreateMutexW the way Chromium's updater takes its setup lock (components/named_system_lock/lock_win.cc:
 * "Global\" + name, SECURITY_ATTRIBUTES from an SDDL string, then WaitForSingleObject). Logs each variant.
 * Subsystem 6.0 (kexnt). usage: GMUTEX <log> */
#include <windows.h>
#include <stdio.h>
typedef BOOL (WINAPI *T_CSSD)(LPCWSTR, DWORD, PSECURITY_DESCRIPTOR *, PULONG);
static FILE *lg;
static void one(const char *what, SECURITY_ATTRIBUTES *sa, const WCHAR *name)
{
    HANDLE m; DWORD w = 0xFFFF, e;
    SetLastError(0); m = CreateMutexW(sa, FALSE, name); e = GetLastError();
    if (m) { w = WaitForSingleObject(m, 1000); ReleaseMutex(m); CloseHandle(m); }
    fprintf(lg, "%-34s CreateMutexW -> %p err %lu, wait %lu\n", what, m, e, w); fflush(lg);
}
int main(int argc, char **argv)
{
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, FALSE }; PSECURITY_DESCRIPTOR sd = NULL; ULONG n = 0; BOOL ok;
    T_CSSD cssd = (T_CSSD)GetProcAddress(LoadLibraryA("advapi32.dll"), "ConvertStringSecurityDescriptorToSecurityDescriptorW");
    if (argc < 2 || !(lg = fopen(argv[1], "w"))) return 1;
    one("plain name, no sa", NULL, L"KexGm{11111111}");
    one("Global\\ name, no sa", NULL, L"Global\\KexGm{22222222}");
    one("Local\\ name, no sa", NULL, L"Local\\KexGm{33333333}");
    one("Global\\ name, sa without sd", &sa, L"Global\\KexGm{44444444}");
    ok = cssd ? cssd(L"O:BAD:(A;;GA;;;BA)(A;;GA;;;SY)", 1, &sd, &n) : FALSE;
    fprintf(lg, "ConvertStringSecurityDescriptorToSecurityDescriptorW %p -> %d err %lu sd %p len %lu\n", cssd, ok, GetLastError(), sd, n);
    sa.lpSecurityDescriptor = sd;
    one("plain name, sa with sd", &sa, L"KexGm{55555555}");
    one("Global\\ name, sa with sd", &sa, L"Global\\KexGm{66666666}");
    {   SECURITY_ATTRIBUTES z; memset(&z, 0, sizeof(z));
        one("Global\\ name, all-zero sa", &z, L"Global\\KexGm{77777777}");
        one("plain name, all-zero sa", &z, L"KexGm{88888888}"); }
    {   typedef BOOL (WINAPI *T_C2S)(PSECURITY_DESCRIPTOR, DWORD, DWORD, LPWSTR *, PULONG);
        T_C2S c2s = (T_C2S)GetProcAddress(LoadLibraryA("advapi32.dll"), "ConvertSecurityDescriptorToStringSecurityDescriptorW");
        LPWSTR str = NULL; BOOL r = (c2s && sd) ? c2s(sd, 1, 7, &str, NULL) : FALSE;
        fprintf(lg, "ConvertSecurityDescriptorToStringSecurityDescriptorW %p -> %d err %lu: %ls\n", c2s, r, GetLastError(), str ? str : L"(none)"); }
    {   /* base::win::SecurityDescriptor as Chromium's updater uses it: GetAdminDaclSecurityDescriptor -> ToSddl ->
         * FromSddl (FromPointer: IsValid, GetControl, GetOwner/Group/Dacl) -> ToAbsolute -> CreateMutexW */
        typedef BOOL (WINAPI *T_C2S)(PSECURITY_DESCRIPTOR, DWORD, DWORD, LPWSTR *, PULONG);
        HMODULE adv = LoadLibraryA("advapi32.dll");
        T_C2S c2s = (T_C2S)GetProcAddress(adv, "ConvertSecurityDescriptorToStringSecurityDescriptorW");
        static BYTE ba[16] = { 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0 };      /* S-1-5-32-544 */
        static BYTE sy[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };                     /* S-1-5-18 */
        BYTE acl[8 + 2 * (8 + 16)]; BYTE *a = acl + 8; SECURITY_DESCRIPTOR abs; LPWSTR str = NULL; BOOL r;
        PSECURITY_DESCRIPTOR rel = NULL; ULONG rl = 0; SECURITY_DESCRIPTOR_CONTROL ctl = 0; DWORD rv = 0;
        PSID own = NULL, grp = NULL; PACL dacl = NULL; BOOL pres = FALSE, def = FALSE;
        memset(acl, 0, sizeof(acl)); acl[0] = 2; *(WORD *)(acl + 2) = (WORD)(8 + 8 + 12 + 8 + 16); *(WORD *)(acl + 4) = 2;
        a[0] = 0; a[1] = 0; *(WORD *)(a + 2) = 8 + 12; *(DWORD *)(a + 4) = GENERIC_ALL; memcpy(a + 8, sy, 12); a += 20;
        a[0] = 0; a[1] = 0; *(WORD *)(a + 2) = 8 + 16; *(DWORD *)(a + 4) = GENERIC_ALL; memcpy(a + 8, ba, 16);
        memset(&abs, 0, sizeof(abs)); abs.Revision = 1; abs.Owner = ba; abs.Group = ba; abs.Dacl = (PACL)acl; abs.Control = SE_DACL_PRESENT;
        r = c2s ? c2s(&abs, 1, 7, &str, NULL) : FALSE;
        fprintf(lg, "chain: ToSddl %p -> %d err %lu: %ls\n", c2s, r, GetLastError(), str ? str : L"(none)");
        r = str && cssd ? cssd(str, 1, &rel, &rl) : FALSE;
        fprintf(lg, "chain: FromSddl -> %d err %lu len %lu\n", r, GetLastError(), rl);
        if (rel) {
            fprintf(lg, "chain: IsValidSecurityDescriptor %d err %lu\n", IsValidSecurityDescriptor(rel), GetLastError());
            fprintf(lg, "chain: GetSecurityDescriptorControl %d ctl %04x rev %lu err %lu\n", GetSecurityDescriptorControl(rel, &ctl, &rv), ctl, rv, GetLastError());
            fprintf(lg, "chain: GetSecurityDescriptorOwner %d %p err %lu\n", GetSecurityDescriptorOwner(rel, &own, &def), own, GetLastError());
            fprintf(lg, "chain: GetSecurityDescriptorGroup %d %p err %lu\n", GetSecurityDescriptorGroup(rel, &grp, &def), grp, GetLastError());
            fprintf(lg, "chain: GetSecurityDescriptorDacl %d present %d %p err %lu\n", GetSecurityDescriptorDacl(rel, &pres, &dacl, &def), pres, dacl, GetLastError());
            {   SECURITY_DESCRIPTOR abs2; SECURITY_ATTRIBUTES sa2 = { sizeof(sa2), &abs2, FALSE };
                memset(&abs2, 0, sizeof(abs2)); abs2.Revision = 1; abs2.Owner = own; abs2.Group = grp; abs2.Dacl = dacl;
                if (pres) abs2.Control |= SE_DACL_PRESENT;
                one("chain: Global\\ name, rebuilt sa", &sa2, L"Global\\KexGm{99999999}"); }
        }
    }
    fprintf(lg, "done\n"); return 0;
}
