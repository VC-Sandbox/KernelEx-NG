/* knownf.c - KNOWNF.EXE out: SHGetKnownFolderPath for the folders installers compare paths with, and the matching
 * environment variables (GetEnvironmentVariableW). */
#include <windows.h>
#include <stdio.h>
typedef HRESULT (WINAPI *T)(const GUID *, DWORD, HANDLE, PWSTR *);
int main(int argc, char **argv)
{
    static const struct { const char *n; GUID g; } f[] = {
        {"ProgramFiles",    {0x905e63b6,0xc1bf,0x494e,{0xb2,0x9c,0x65,0xb7,0x32,0xd3,0xd2,0x1a}}},
        {"ProgramFilesX86", {0x7c5a40ef,0xa0fb,0x4bfc,{0x87,0x4a,0xc0,0xf2,0xe0,0xb9,0xfa,0x8e}}},
        {"ProgramData",     {0x62ab5d82,0xfdc1,0x4dc3,{0xa9,0xdd,0x07,0x0d,0x1d,0x49,0x5d,0x97}}},
        {"LocalAppData",    {0xf1b32785,0x6fba,0x4fcf,{0x9d,0x55,0x7b,0x8e,0x7f,0x15,0x70,0x91}}},
        {"System",          {0x1ac14e77,0x02e7,0x4e5d,{0xb7,0x44,0x2e,0xb1,0xae,0x51,0x98,0xb7}}},
        {"Windows",         {0xf38bf404,0x1d43,0x42f2,{0x93,0x05,0x67,0xde,0x0b,0x28,0xfc,0x23}}} };
    static const char *env[] = { "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData", "SystemRoot", "windir", "LOCALAPPDATA", "ALLUSERSPROFILE" };
    FILE *o; T p; int i; PWSTR s; WCHAR w[MAX_PATH], v[MAX_PATH]; HMODULE m = LoadLibraryA("SHELL32.DLL");
    if (argc < 2 || !(o = fopen(argv[1], "w"))) return 1;
    p = m ? (T)(void *)GetProcAddress(m, "SHGetKnownFolderPath") : NULL;
    for (i = 0; p && i < 6; i++) { HRESULT h = p(&f[i].g, 0, NULL, &s); fprintf(o, "%-16s %08lx %ls\n", f[i].n, h, SUCCEEDED(h) ? s : L"-"); }
    for (i = 0; i < 8; i++) { DWORD n; MultiByteToWideChar(CP_ACP, 0, env[i], -1, w, MAX_PATH); SetLastError(0); n = GetEnvironmentVariableW(w, v, MAX_PATH); fprintf(o, "env %-18s %lu err %lu %ls\n", env[i], n, GetLastError(), n ? v : L"-"); }
    fclose(o); return 0;
}
