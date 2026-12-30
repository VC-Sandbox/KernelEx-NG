/* comsec.c: Windows 98's CoInitializeSecurity with the arguments Chromium's service host (updater, elevation service)
 * passes - chrome/windows_services/service_program/service.cc InitializeComSecurity: an absolute security descriptor
 * (DACL System/Admins/Interactive, owner+group Admins), authn PKT_PRIVACY, imp IDENTIFY, capabilities
 * EOAC_DYNAMIC_CLOAKING|EOAC_DISABLE_AAA|EOAC_SECURE_REFS|EOAC_NO_CUSTOM_MARSHAL - and each part on its own.
 * COMSEC            runs every variant in its own process (CoInitializeSecurity works once per process)
 * COMSEC <n>        variant n; appends "variant n: hr" to C:\COMSEC.TXT
 * Run it with a Windows 10 KernelEx profile so the security-descriptor calls are kexnt's (as in the updater). */
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
static FILE *g_f;
static PSECURITY_DESCRIPTOR make_sd(void)
{
    static SID_IDENTIFIER_AUTHORITY nt = { SECURITY_NT_AUTHORITY };
    static SECURITY_DESCRIPTOR sd; static BYTE acl[512]; PSID sys = 0, adm = 0, inter = 0; BOOL ok = TRUE;
    ok &= AllocateAndInitializeSid(&nt, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0, &sys);
    ok &= AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adm);
    ok &= AllocateAndInitializeSid(&nt, 1, SECURITY_INTERACTIVE_RID, 0, 0, 0, 0, 0, 0, 0, &inter);
    ok &= InitializeAcl((PACL)acl, sizeof acl, ACL_REVISION);
    ok &= AddAccessAllowedAce((PACL)acl, ACL_REVISION, 3 /* COM_RIGHTS_EXECUTE|EXECUTE_LOCAL */, sys);
    ok &= AddAccessAllowedAce((PACL)acl, ACL_REVISION, 3, adm);
    ok &= AddAccessAllowedAce((PACL)acl, ACL_REVISION, 3, inter);
    ok &= InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    ok &= SetSecurityDescriptorDacl(&sd, TRUE, (PACL)acl, FALSE);
    ok &= SetSecurityDescriptorOwner(&sd, adm, FALSE);
    ok &= SetSecurityDescriptorGroup(&sd, adm, FALSE);
    fprintf(g_f, "  sd build ok=%d err=%lu valid=%d\n", ok, GetLastError(), IsValidSecurityDescriptor(&sd));
    return &sd;
}
int main(int argc, char **argv)
{
    static const struct { int sd; DWORD authn, imp, caps; const char *what; } v[] = {
        { 1, 6, 2, 0x3042, "updater's call: SD, PKT_PRIVACY, IDENTIFY, all four capabilities" },
        { 0, 6, 2, 0x3042, "NULL SD, PKT_PRIVACY, IDENTIFY, all four" },
        { 1, 6, 2, 0, "SD, PKT_PRIVACY, IDENTIFY, no capabilities" },
        { 0, 6, 2, 0, "NULL SD, PKT_PRIVACY, IDENTIFY, none" },
        { 0, 1, 2, 0, "NULL SD, NONE, IDENTIFY, none" },
        { 0, 6, 2, 0x40, "NULL SD, caps DYNAMIC_CLOAKING" },
        { 0, 6, 2, 0x2, "NULL SD, caps SECURE_REFS" },
        { 0, 6, 2, 0x1000, "NULL SD, caps DISABLE_AAA" },
        { 0, 6, 2, 0x2000, "NULL SD, caps NO_CUSTOM_MARSHAL" },
        { 1, 1, 2, 0, "SD, NONE, IDENTIFY, none" },
    };
    int n = sizeof v / sizeof v[0], i;
    if (argc < 2) {
        char me[MAX_PATH], cmd[MAX_PATH + 16]; GetModuleFileNameA(NULL, me, sizeof me);
        for (i = 0; i < n; i++) {
            STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
            sprintf(cmd, "\"%s\" %d", me, i);
            if (CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
                WaitForSingleObject(pi.hProcess, 30000); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
            }
        }
        return 0;
    }
    i = atoi(argv[1]); if (i < 0 || i >= n) return 2;
    g_f = fopen("C:\\COMSEC.TXT", "a"); if (!g_f) return 1;
    {   HRESULT hc = CoInitializeEx(NULL, COINIT_MULTITHREADED), hr;
        PSECURITY_DESCRIPTOR sd = v[i].sd ? make_sd() : NULL;
        hr = CoInitializeSecurity(sd, -1, NULL, NULL, v[i].authn, v[i].imp, NULL, v[i].caps, NULL);
        fprintf(g_f, "variant %d (%s): CoInitializeEx %08lx CoInitializeSecurity %08lx\n", i, v[i].what, hc, hr);
    }
    fclose(g_f); CoUninitialize(); return 0;
}
