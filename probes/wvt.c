/* wvt.c - probe: WinVerifyTrust(WINTRUST_ACTION_GENERIC_VERIFY_V2) on files, as a program for NT 5.1 (so kexnt's
 * SHA-256 Authenticode check applies when Windows 98's own fails). WVT.EXE out.txt file... */
#include <windows.h>
#include <wintrust.h>
#include <softpub.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    FILE *o = fopen(argv[1], "w"); int i;
    for (i = 2; i < argc; i++) {
        WCHAR w[MAX_PATH]; WINTRUST_FILE_INFO fi; WINTRUST_DATA wd; GUID v2 = WINTRUST_ACTION_GENERIC_VERIFY_V2; LONG r; DWORD t0 = GetTickCount();
        MultiByteToWideChar(CP_ACP, 0, argv[i], -1, w, MAX_PATH);
        memset(&fi, 0, sizeof fi); fi.cbStruct = sizeof fi; fi.pcwszFilePath = w;
        memset(&wd, 0, sizeof wd); wd.cbStruct = sizeof wd; wd.dwUIChoice = WTD_UI_NONE; wd.fdwRevocationChecks = WTD_REVOKE_NONE;
        wd.dwUnionChoice = WTD_CHOICE_FILE; wd.pFile = &fi; wd.dwStateAction = WTD_STATEACTION_VERIFY;
        r = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &v2, &wd);
        fprintf(o, "%-45s %08lx  %lu ms\n", argv[i], (unsigned long)r, GetTickCount() - t0);
        wd.dwStateAction = WTD_STATEACTION_CLOSE; WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &v2, &wd);
    }
    fclose(o); return 0;
}
