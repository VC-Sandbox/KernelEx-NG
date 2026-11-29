/* secapi.c - probe: which ADVAPI32 security functions work for a modern program on Windows 98 SE + KernelEx (the .NET 4.8
 * setup engine builds a security descriptor with these; one stub answer, ERROR_CALL_NOT_IMPLEMENTED, stopped it with
 * exit code 5100). SECAPI.EXE [out.txt] */
#include <windows.h>
#include <stdio.h>
static FILE *o;
#define R(name, expr) do { BOOL r_; SetLastError(0); r_ = (BOOL)(expr); fprintf(o, "%-30s %d err %lu\n", name, (int)r_, r_ ? 0 : GetLastError()); } while (0)
int main(int argc, char **argv) {
    SID_IDENTIFIER_AUTHORITY nt = { SECURITY_NT_AUTHORITY }, world = { SECURITY_WORLD_SID_AUTHORITY };
    PSID admins = NULL, ev = NULL; BYTE sidbuf[64], acl[512], sd[64], rel[1024], ace[64], absd[64], adacl[512], asacl[64], aown[64], agrp[64];
    DWORD n, relsz = sizeof rel, abssz = sizeof absd, ds = sizeof adacl, ss = sizeof asacl, os = sizeof aown, gs = sizeof agrp;
    BOOL member = FALSE, present, def; PACL pd; PSID ps; HANDLE tok = NULL; ACL_SIZE_INFORMATION asi; SECURITY_DESCRIPTOR_CONTROL ctl; DWORD rev;
    o = fopen(argc > 1 ? argv[1] : "C:\\SECAPI.TXT", "w"); if (!o) return 1;
    R("AllocateAndInitializeSid admins", AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0,0,0,0,0,0, &admins));
    R("AllocateAndInitializeSid world", AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0,0,0,0,0,0,0, &ev));
    R("CheckTokenMembership", CheckTokenMembership(NULL, admins, &member)); fprintf(o, "   member %d\n", member);
    n = GetSidLengthRequired(1); fprintf(o, "GetSidLengthRequired(1)        %lu\n", n);
    R("InitializeSid", InitializeSid((PSID)sidbuf, &world, 1));
    R("GetSidSubAuthority", GetSidSubAuthority((PSID)sidbuf, 0) != NULL);
    R("IsValidSid", IsValidSid(ev));
    n = GetLengthSid(ev); fprintf(o, "GetLengthSid                   %lu err %lu\n", n, GetLastError());
    R("CopySid", CopySid(sizeof sidbuf, (PSID)sidbuf, ev));
    R("InitializeAcl", InitializeAcl((PACL)acl, sizeof acl, ACL_REVISION));
    {   ACCESS_ALLOWED_ACE *a = (ACCESS_ALLOWED_ACE *)ace; DWORD l = sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + 12;
        a->Header.AceType = ACCESS_ALLOWED_ACE_TYPE; a->Header.AceFlags = 0; a->Header.AceSize = (WORD)l; a->Mask = GENERIC_ALL;
        CopySid(12, (PSID)&a->SidStart, ev);
        R("AddAce", AddAce((PACL)acl, ACL_REVISION, MAXDWORD, ace, l)); }
    R("AddAccessAllowedAce", AddAccessAllowedAce((PACL)acl, ACL_REVISION, GENERIC_READ, admins));
    R("GetAclInformation", GetAclInformation((PACL)acl, &asi, sizeof asi, AclSizeInformation)); fprintf(o, "   aces %lu used %lu\n", asi.AceCount, asi.AclBytesInUse);
    R("InitializeSecurityDescriptor", InitializeSecurityDescriptor((PSECURITY_DESCRIPTOR)sd, SECURITY_DESCRIPTOR_REVISION));
    R("SetSecurityDescriptorOwner", SetSecurityDescriptorOwner((PSECURITY_DESCRIPTOR)sd, admins, FALSE));
    R("SetSecurityDescriptorDacl", SetSecurityDescriptorDacl((PSECURITY_DESCRIPTOR)sd, TRUE, (PACL)acl, FALSE));
    R("GetSecurityDescriptorOwner", GetSecurityDescriptorOwner((PSECURITY_DESCRIPTOR)sd, &ps, &def));
    R("GetSecurityDescriptorGroup", GetSecurityDescriptorGroup((PSECURITY_DESCRIPTOR)sd, &ps, &def));
    R("GetSecurityDescriptorDacl", GetSecurityDescriptorDacl((PSECURITY_DESCRIPTOR)sd, &present, &pd, &def));
    R("GetSecurityDescriptorSacl", GetSecurityDescriptorSacl((PSECURITY_DESCRIPTOR)sd, &present, &pd, &def));
    R("GetSecurityDescriptorControl", GetSecurityDescriptorControl((PSECURITY_DESCRIPTOR)sd, &ctl, &rev));
    R("MakeSelfRelativeSD", MakeSelfRelativeSD((PSECURITY_DESCRIPTOR)sd, (PSECURITY_DESCRIPTOR)rel, &relsz));
    n = GetSecurityDescriptorLength((PSECURITY_DESCRIPTOR)rel); fprintf(o, "GetSecurityDescriptorLength    %lu\n", n);
    R("MakeAbsoluteSD", MakeAbsoluteSD((PSECURITY_DESCRIPTOR)rel, (PSECURITY_DESCRIPTOR)absd, &abssz, (PACL)adacl, &ds, (PACL)asacl, &ss, aown, &os, agrp, &gs));
    R("OpenProcessToken", OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok));
    { BYTE b[256]; DWORD l = 0; R("GetTokenInformation TokenUser", GetTokenInformation(tok, TokenUser, b, sizeof b, &l)); }
    { HANDLE t2 = NULL; R("OpenThreadToken", OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t2)); }
    fclose(o); return 0;
}
