/* mvself.c - MVSELF.EXE out: a running program moves its own .exe away (MoveFileExW with MOVEFILE_COPY_ALLOWED |
 * MOVEFILE_REPLACE_EXISTING), as Google Chrome's uninstaller does with setup.exe; then reports whether the original
 * name still exists and what WININIT.INI holds. Windows 6.0 program, so kexnt handles it. Run it from a copy. */
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    WCHAR me[MAX_PATH], to[MAX_PATH]; char ini[4096]; FILE *o; BOOL r; DWORD e, a;
    if (argc < 2 || !(o = fopen(argv[1], "w"))) return 1;
    GetModuleFileNameW(NULL, me, MAX_PATH);
    lstrcpyW(to, me); lstrcatW(to, L".moved");
    r = MoveFileExW(me, to, MOVEFILE_COPY_ALLOWED | MOVEFILE_REPLACE_EXISTING); e = GetLastError();
    a = GetFileAttributesW(me);
    { DWORD n = GetPrivateProfileSectionA("rename", ini, sizeof(ini), "WININIT.INI"), i; for (i = 0; i + 1 < n; i++) if (!ini[i]) ini[i] = ';'; }
    fprintf(o, "MoveFileExW %d error %lu; original %s; target %s; WININIT [rename]: %s\n", r, e,
            a == INVALID_FILE_ATTRIBUTES ? "gone" : "still there", GetFileAttributesW(to) == INVALID_FILE_ATTRIBUTES ? "missing" : "present", ini);
    fclose(o); return 0;
}
