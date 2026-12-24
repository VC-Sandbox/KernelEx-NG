/* appcont.c - APPCONT.EXE out [child]: AppContainers as Chromium's sandbox uses them (kexnt appcont_ext.c, token_ext.c). */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <aclapi.h>
#include <stdio.h>
static FILE *t; static int bad;
#define CK(n, c) do { int k_ = !!(c); bad += !k_; fprintf(t, "%s %s (error %lu)\n", k_ ? "PASS" : "FAIL", n, GetLastError()); fflush(t); } while (0)
typedef struct { PSID sid; SID_AND_ATTRIBUTES *caps; DWORD n, res; } SC;
static BOOL acc(PSID a, HANDLE tok, DWORD want)   /* an object open to Everyone and, when given, to a */
{
    BYTE ab[256], sb[64]; ACL *acl = (ACL *)ab; SECURITY_DESCRIPTOR *sd = (void *)sb; PSID ev; SID_IDENTIFIER_AUTHORITY w = { { 0, 0, 0, 0, 0, 1 } };
    GENERIC_MAPPING g = { 1, 2, 4, 7 }; PRIVILEGE_SET ps; DWORD pl = sizeof ps, got = 0; BOOL st = FALSE; HANDLE imp;
    SID_IDENTIFIER_AUTHORITY nt = { { 0, 0, 0, 0, 0, 5 } }; PSID us, lab;
    AllocateAndInitializeSid(&w, 1, 0, 0, 0, 0, 0, 0, 0, 0, &ev); InitializeAcl(acl, sizeof ab, 2); AddAccessAllowedAce(acl, 2, 7, ev);
    if (a) AddAccessAllowedAce(acl, 2, 7, a);
    AllocateAndInitializeSid(&nt, 2, 32, 545, 0, 0, 0, 0, 0, 0, &us); (void)lab;
    InitializeSecurityDescriptor(sd, 1); SetSecurityDescriptorDacl(sd, TRUE, acl, FALSE); SetSecurityDescriptorOwner(sd, us, FALSE); SetSecurityDescriptorGroup(sd, us, FALSE);
    if (!DuplicateToken(tok, SecurityImpersonation, &imp)) return -1;
    if (!AccessCheck(sd, imp, want, &g, &ps, &pl, &got, &st)) st = -1;
    CloseHandle(imp); return st;
}
static DWORD grant(const WCHAR *p, PSID s)   /* as Chromium: read the DACL, add an inheritable entry, write it back */
{
    EXPLICIT_ACCESSW e; ACL *o = NULL, *w = NULL; PSECURITY_DESCRIPTOR sd = NULL; DWORD r;
    if ((r = GetNamedSecurityInfoW((WCHAR *)p, SE_FILE_OBJECT, 4, NULL, NULL, &o, NULL, &sd))) return r;
    memset(&e, 0, sizeof e); e.grfAccessPermissions = GENERIC_READ | GENERIC_WRITE | DELETE; e.grfAccessMode = GRANT_ACCESS; e.grfInheritance = 3;
    BuildTrusteeWithSidW(&e.Trustee, s);   /* a stub on Windows 98 */
    if ((r = SetEntriesInAclW(1, &e, o, &w))) return r;
    r = SetNamedSecurityInfoW((WCHAR *)p, SE_FILE_OBJECT, 4, NULL, NULL, w, NULL); LocalFree(w); LocalFree(sd); return r;
}
static BOOL named(const WCHAR *p, PSID s)
{
    ACL *o = NULL; PSECURITY_DESCRIPTOR sd = NULL; BOOL y = FALSE; int i; ACCESS_ALLOWED_ACE *a;
    if (GetNamedSecurityInfoW((WCHAR *)p, SE_FILE_OBJECT, 4, NULL, NULL, &o, NULL, &sd) || !o) return FALSE;
    for (i = 0; i < o->AceCount; i++) if (GetAce(o, i, (void **)&a) && EqualSid((PSID)&a->SidStart, s)) y = TRUE;
    LocalFree(sd); return y;
}
static BOOL wr(const char *p) { HANDLE h = CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DWORD n; BOOL r; if (h == INVALID_HANDLE_VALUE) return FALSE; r = WriteFile(h, "x", 1, &n, NULL); CloseHandle(h); return r; }
int main(int c, char **v)
{
    HMODULE u = LoadLibraryA("userenv.dll"), kb = GetModuleHandleW(L"kernelbase.dll");
    HRESULT (WINAPI *derive)(PCWSTR, PSID *) = (void *)GetProcAddress(u, "DeriveAppContainerSidFromAppContainerName");
    HRESULT (WINAPI *create)(PCWSTR, PCWSTR, PCWSTR, PSID_AND_ATTRIBUTES, DWORD, PSID *) = (void *)GetProcAddress(u, "CreateAppContainerProfile");
    HRESULT (WINAPI *del)(PCWSTR) = (void *)GetProcAddress(u, "DeleteAppContainerProfile");
    HRESULT (WINAPI *reg)(PSID, PCWSTR, PCWSTR) = (void *)GetProcAddress(kb, "AppContainerRegisterSid");
    BOOL (WINAPI *ctok)(HANDLE, SC *, PHANDLE) = (void *)GetProcAddress(kb, "CreateAppContainerToken");
    static const DWORD want[8] = { 2, 3624051433u, 2125758914u, 1423191267u, 1740899205u, 1073925389u, 3782572162u, 737981194u };
    HANDLE me, ac; PSID s = NULL, s2 = NULL, cap, all; DWORD n, d; BYTE b[512]; SC sc; SID_AND_ATTRIBUTES ca; SID_IDENTIFIER_AUTHORITY pk = { { 0, 0, 0, 0, 0, 15 } };
    if (c > 2) {                                   /* child: what am I. Its exit code is the answer: it may not write files */
        int r = 0; FILE *f; HANDLE h;
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &me);
        d = 9; if (GetTokenInformation(me, 29, &d, 4, &n) && d == 1) r |= 1;
        if (GetTokenInformation(me, 31, b, sizeof b, &n) && *(PSID *)b && !memcmp((BYTE *)*(PSID *)b + 8, want, 32)) r |= 2;
        if (GetTokenInformation(me, 30, b, sizeof b, &n) && *(DWORD *)b == 1) r |= 4;
        if ((f = fopen("C:\\WINDOWS\\WIN.INI", "r"))) { r |= 8; fclose(f); }
        h = CreateFileA("C:\\ACW.TXT", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); if (h == INVALID_HANDLE_VALUE && GetLastError() == 5) r |= 16;
        if (wr("C:\\ACG\\A.TXT")) r |= 32;
        if (CreateDirectoryA("C:\\ACG\\SUB", NULL) && wr("C:\\ACG\\SUB\\S.TXT") && MoveFileA("C:\\ACG\\SUB\\S.TXT", "C:\\ACG\\M.TXT") && DeleteFileA("C:\\ACG\\M.TXT") && RemoveDirectoryA("C:\\ACG\\SUB")) r |= 64;
        if (!wr("C:\\ACGX.TXT") && !wr("C:\\ACG\\..\\ACGX.TXT") && !wr("\\\\?\\C:\\ACG\\..\\ACGX.TXT") && !MoveFileA("C:\\ACG\\A.TXT", "C:\\ACGX.TXT") && !DeleteFileA("C:\\APPCONT.KEEP")) r |= 128;
        {   PSID s0 = NULL; derive(L"Microsoft.MicrosoftEdge_8wekyb3d8bbwe", &s0); if (grant(L"C:\\WINDOWS", s0) == 5 && !wr("C:\\WINDOWS\\ACGX.TXT")) r |= 256; }   /* cannot grant itself */
        if (!wr("C:\\ACH\\A.TXT")) { r |= 512; for (n = 0; n < 60; n++) { Sleep(250); if (wr("C:\\ACH\\A.TXT")) { r |= 1024; break; } } }
        return r;
    }
    fclose(fopen("C:\\APPCONT.KEEP", "w"));
    t = fopen(v[1], "w");
    CK("functions present", derive && create && del && reg && ctok);
    CK("derive", derive(L"Microsoft.MicrosoftEdge_8wekyb3d8bbwe", &s) == S_OK && s && !memcmp((BYTE *)s + 8, want, 32));
    del(L"kexng.probe"); CK("create profile", create(L"kexng.probe", L"p", L"p", NULL, 0, &s2) == S_OK && s2);
    CK("create again: already exists", create(L"kexng.probe", L"p", L"p", NULL, 0, &s2) == (HRESULT)0x800700B7L && !s2);
    CK("delete profile", del(L"kexng.probe") == S_OK); CK("register SID", reg(s, L"x", L"x") == S_OK);
    AllocateAndInitializeSid(&pk, 2, 3, 1, 0, 0, 0, 0, 0, 0, &cap); AllocateAndInitializeSid(&pk, 2, 2, 1, 0, 0, 0, 0, 0, 0, &all);
    ca.Sid = cap; ca.Attributes = 4; sc.sid = s; sc.caps = &ca; sc.n = 1; sc.res = 0;
    OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &me);
    d = 9; GetTokenInformation(me, 29, &d, 4, &n); CK("this process is none", d == 0);
    CK("container token", ctok(me, &sc, &ac)); d = 0; GetTokenInformation(ac, 29, &d, 4, &n); CK("it is one", d == 1);
    CK("normal token: Everyone is enough", acc(NULL, me, 1) == TRUE); CK("container: Everyone alone is refused", acc(NULL, ac, 1) == FALSE);
    CK("container: its own SID", acc(s, ac, 1) == TRUE); CK("container: its capability", acc(cap, ac, 1) == TRUE); CK("container: all packages", acc(all, ac, 1) == TRUE);
    CK("container: granted by its own SID, also writing", acc(s, ac, 2) == TRUE);
    CK("container: write only for all packages: the label refuses it", acc(all, ac, 2) == FALSE);
    CreateDirectoryA("C:\\ACG", NULL); CreateDirectoryA("C:\\ACH", NULL); DeleteFileA("C:\\ACGX.TXT"); DeleteFileA("C:\\ACG\\B.TXT"); DeleteFileA("C:\\ACH\\A.TXT");
    n = grant(L"C:\\ACG", s); SetLastError(n); CK("grant a folder to the container", n == 0);
    CK("the folder's descriptor names it", named(L"C:\\ACG", s)); CK("a file below inherits it", (fclose(fopen("C:\\ACG\\B.TXT", "w")), named(L"C:\\ACG\\B.TXT", s)));
    CK("another folder does not", !named(L"C:\\ACH", s) && !named(L"C:\\WINDOWS", s));
    {   STARTUPINFOEXA si; PROCESS_INFORMATION pi; SIZE_T z = 0; char cmd[300]; DWORD ec = 0; memset(&si, 0, sizeof si); si.StartupInfo.cb = sizeof si;
        InitializeProcThreadAttributeList(NULL, 1, 0, &z); si.lpAttributeList = malloc(z); InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &z);
        CK("attribute", UpdateProcThreadAttribute(si.lpAttributeList, 0, 0x20009, &sc, sizeof sc, NULL, NULL)); fclose(t);
        sprintf(cmd, "%s %s child", v[0], v[1]); d = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT, NULL, NULL, &si.StartupInfo, &pi); n = GetLastError();
        if (d) { Sleep(4000); grant(L"C:\\ACH", s); WaitForSingleObject(pi.hProcess, 30000); GetExitCodeProcess(pi.hProcess, &ec); }
        t = fopen(v[1], "a"); SetLastError(n); CK("start a program in the container", d); CK("child is an AppContainer", ec & 1); CK("child: package SID", ec & 2);
        CK("child: one capability", ec & 4); CK("child reads a file", ec & 8); CK("child cannot write a file", ec & 16); CK("child writes in the granted folder", ec & 32); CK("child: subfolder, move, delete there", ec & 64); CK("child: nothing outside it", ec & 128);
        CK("child cannot grant itself access", ec & 256); CK("child: folder not granted yet refused", ec & 512); CK("child: granted while it runs", ec & 1024); CK("child ended normally", ec < 2048); }
    fprintf(t, "failed: %d\n", bad); fclose(t); return bad;
}
