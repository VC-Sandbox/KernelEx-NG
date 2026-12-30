/* deskcheck.c: M5 / S5a - window stations and desktops the way Chromium's broker uses them
 * (sandbox/win/src/window.cc CreateAltWindowStation / CreateAltDesktop, GetFullDesktopName): current window station
 * and desktop, their DACLs (GetSecurityInfo SE_WINDOW_OBJECT), a new unnamed window station, a desktop in it, a low
 * integrity label and a restricted-SID deny ACE on it, the names for STARTUPINFO.lpDesktop, and a child started there
 * that reads back its desktop name. Subsystem 6.0. usage: DESKCHECK <log>   (child: DESKCHECK @child <log>) */
#include <windows.h>
#include <aclapi.h>
#include <stdio.h>
static FILE *lg; static int pass, failn;
static void check_(const char *w, int ok, DWORD a, DWORD b) { fprintf(lg, "%s %-66s (%08lx %08lx)\n", ok ? "PASS" : "FAIL", w, a, b); if (ok) pass++; else failn++; fflush(lg); }
#define check(w, e, a, b) do { int ok_ = (e); check_(w, ok_, (DWORD)(a), (DWORD)(b)); } while (0)
static void name_of(HANDLE h, WCHAR *out, int n) { DWORD need = 0; out[0] = 0; GetUserObjectInformationW(h, UOI_NAME, out, n * sizeof(WCHAR), &need); }
int main(int argc, char **argv)
{
    HWINSTA cur_ws, ws; HDESK cur_d, d; PACL dacl = NULL; PSECURITY_DESCRIPTOR sd = NULL; DWORD e; WCHAR n1[80], n2[80], full[200], dn[80];
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, FALSE };
    if (argc >= 3 && !strcmp(argv[1], "@child")) {
        HDESK me = GetThreadDesktop(GetCurrentThreadId()); FILE *f = fopen(argv[2], "a");
        name_of(me, dn, 80);
        if (f) { fprintf(f, "child: GetThreadDesktop %p name %ls\n", me, dn); fclose(f); }
        return 0;
    }
    if (argc < 2 || !(lg = fopen(argv[1], "w"))) return 1;
    cur_ws = GetProcessWindowStation();
    check("GetProcessWindowStation", cur_ws != NULL, cur_ws, GetLastError());
    check("GetProcessWindowStation twice gives the same handle", GetProcessWindowStation() == cur_ws, 0, 0);
    name_of(cur_ws, n1, 80);
    check("window station name is WinSta0", !lstrcmpiW(n1, L"WinSta0"), 0, 0);
    e = GetSecurityInfo(cur_ws, SE_WINDOW_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &dacl, NULL, &sd);
    check("GetSecurityInfo(WinSta0, DACL)", e == 0 && sd, e, dacl);
    sa.lpSecurityDescriptor = sd;
    ws = CreateWindowStationW(NULL, 0, GENERIC_READ | WINSTA_CREATEDESKTOP, &sa);
    check("CreateWindowStationW(NULL name)", ws != NULL, ws, GetLastError());
    name_of(ws, n1, 80);
    fprintf(lg, "  new window station: %ls\n", n1);
    check("it has a generated Service-0x0-...$ name", !wcsncmp(n1, L"Service-0x0-", 12) && n1[lstrlenW(n1) - 1] == '$', 0, 0);
    if (sd) LocalFree(sd); sd = NULL;
    check("SetProcessWindowStation(new)", SetProcessWindowStation(ws), 0, GetLastError());
    cur_d = GetThreadDesktop(GetCurrentThreadId());
    check("GetThreadDesktop", cur_d != NULL, cur_d, GetLastError());
    name_of(cur_d, n2, 80);
    check("current desktop is Default", !lstrcmpiW(n2, L"Default"), 0, 0);
    e = GetSecurityInfo(cur_d, SE_WINDOW_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &dacl, NULL, &sd);
    check("GetSecurityInfo(Default desktop, DACL)", e == 0, e, 0);
    sa.lpSecurityDescriptor = sd;
    d = CreateDesktopW(L"sbox_alternate_desktop_0xTEST", NULL, NULL, 0, DESKTOP_CREATEWINDOW | DESKTOP_READOBJECTS | READ_CONTROL | WRITE_DAC | WRITE_OWNER, &sa);
    check("CreateDesktopW in the new window station", d != NULL, d, GetLastError());
    if (sd) LocalFree(sd); sd = NULL;
    check("SetProcessWindowStation(back to WinSta0)", SetProcessWindowStation(cur_ws), 0, GetLastError());
    name_of(d, n2, 80);
    check("desktop name reads back", !lstrcmpiW(n2, L"sbox_alternate_desktop_0xTEST"), 0, 0);
    {   /* Chromium: deny the RESTRICTED SID on the desktop (AddKnownSidToObject), low integrity label */
        PACL old = NULL, nw = NULL; EXPLICIT_ACCESSW ea; PSID restr = NULL; SID_IDENTIFIER_AUTHORITY nt = { SECURITY_NT_AUTHORITY };
        AllocateAndInitializeSid(&nt, 1, SECURITY_RESTRICTED_CODE_RID, 0, 0, 0, 0, 0, 0, 0, &restr);
        e = GetSecurityInfo(d, SE_WINDOW_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &old, NULL, &sd);
        memset(&ea, 0, sizeof(ea)); ea.grfAccessPermissions = WRITE_DAC | WRITE_OWNER | DELETE | DESKTOP_CREATEWINDOW | DESKTOP_HOOKCONTROL;
        ea.grfAccessMode = DENY_ACCESS; ea.Trustee.TrusteeForm = TRUSTEE_IS_SID; ea.Trustee.ptstrName = (LPWSTR)restr;
        e = e ? e : SetEntriesInAclW(1, &ea, old, &nw);
        check("SetEntriesInAcl(deny RESTRICTED)", e == 0 && nw, e, 0);
        e = SetSecurityInfo(d, SE_WINDOW_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, nw, NULL);
        check("SetSecurityInfo(desktop, new DACL)", e == 0, e, 0);
        {   BYTE lab[8 + 8 + 12] = { 2, 0, sizeof(lab), 0, 1, 0, 0, 0, 0x11, 0, 20, 0, 1, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 16, 0, 0x10, 0, 0 };
            e = SetSecurityInfo(d, SE_WINDOW_OBJECT, LABEL_SECURITY_INFORMATION, NULL, NULL, NULL, (PACL)lab);
            check("SetSecurityInfo(desktop, low label)", e == 0, e, 0); }
        if (sd) LocalFree(sd); sd = NULL;
        e = GetSecurityInfo(d, SE_WINDOW_OBJECT, DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION, NULL, NULL, &dacl, NULL, &sd);
        check("the desktop's DACL now has the deny ACE first", e == 0 && dacl && dacl->AceCount >= 1 && ((BYTE *)dacl)[8] == ACCESS_DENIED_ACE_TYPE, e, dacl ? dacl->AceCount : 0);
        if (sd) LocalFree(sd);
    }
    {   /* the target's STARTUPINFO.lpDesktop = "<winsta>\<desktop>" (GetFullDesktopName) */
        STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR cmd[MAX_PATH + 64], self[MAX_PATH];
        name_of(ws, n1, 80); name_of(d, n2, 80);
        wsprintfW(full, L"%s\\%s", n1, n2);
        memset(&si, 0, sizeof(si)); si.cb = sizeof(si); si.lpDesktop = full;
        GetModuleFileNameW(NULL, self, MAX_PATH);
        { WCHAR lw[MAX_PATH]; MultiByteToWideChar(CP_ACP, 0, argv[1], -1, lw, MAX_PATH); wsprintfW(cmd, L"\"%s\" @child %s", self, lw); }
        fclose(lg);
        if (CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { WaitForSingleObject(pi.hProcess, 15000); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
        lg = fopen(argv[1], "a");
        fprintf(lg, "  started a child on %ls (its line is above)\n", full);
    }
    check("CloseDesktop(alternate)", CloseDesktop(d), 0, GetLastError());
    check("CloseWindowStation(alternate)", CloseWindowStation(ws), 0, GetLastError());
    fprintf(lg, "== %d passed, %d failed\n", pass, failn);
    fclose(lg);
    return failn;
}
