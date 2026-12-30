/* edgeapi.c - EDGEAPI.EXE out: the Windows 7/8 functions Microsoft Edge's updater imports, called through
 * GetProcAddress (KERNEL32, VERSION): K32EnumProcesses, PackageFamilyNameFromFullName, PackageIdFromFullName,
 * GetFileVersionInfoSizeExW. */
#include <windows.h>
#include <stdio.h>
typedef BOOL (WINAPI *T_EP)(DWORD *, DWORD, DWORD *);
typedef LONG (WINAPI *T_FAM)(PCWSTR, UINT32 *, PWSTR);
typedef LONG (WINAPI *T_ID)(PCWSTR, UINT32, UINT32 *, BYTE *);
typedef DWORD (WINAPI *T_SZ)(DWORD, LPCWSTR, LPDWORD);
int main(int argc, char **argv)
{
    FILE *o; HMODULE k = GetModuleHandleA("KERNEL32.DLL"), v = LoadLibraryA("VERSION.DLL");
    T_EP ep = (T_EP)(void *)GetProcAddress(k, "K32EnumProcesses"); T_FAM fam = (T_FAM)(void *)GetProcAddress(k, "PackageFamilyNameFromFullName");
    T_ID id = (T_ID)(void *)GetProcAddress(k, "PackageIdFromFullName"); T_SZ sz = (T_SZ)(void *)GetProcAddress(v, "GetFileVersionInfoSizeExW");
    static const WCHAR full[] = L"Microsoft.MicrosoftEdge.Stable_119.0.2151.72_neutral__8wekyb3d8bbwe";
    DWORD ids[256], need = 0, h = 0; WCHAR f[128]; UINT32 n; BYTE b[512]; LONG r;
    if (argc < 2 || !(o = fopen(argv[1], "w"))) return 1;
    fprintf(o, "found: %p %p %p %p\n", (void *)ep, (void *)fam, (void *)id, (void *)sz);
    if (ep) { BOOL ok = ep(ids, sizeof(ids), &need); fprintf(o, "K32EnumProcesses %d: %lu processes, first %lu, me %lu\n", ok, need / 4, ids[0], GetCurrentProcessId()); }
    if (fam) { n = 2; r = fam(full, &n, f); fprintf(o, "family small: %ld need %u\n", r, n); n = 128; r = fam(full, &n, f); fprintf(o, "family: %ld %ls (%u)\n", r, f, n);
               n = 128; r = fam(L"bad_name", &n, f); fprintf(o, "family bad: %ld\n", r); }
    if (id) { n = 0; r = id(full, 0, &n, NULL); fprintf(o, "id size: %ld need %u\n", r, n); n = sizeof(b); r = id(full, 0, &n, b);
              if (!r) { DWORD *d = (DWORD *)b; USHORT *ver = (USHORT *)(b + 8); fprintf(o, "id: arch %lu version %u.%u.%u.%u name %ls resource [%ls] publisherId %ls publisher %p\n",
                  d[1], ver[3], ver[2], ver[1], ver[0], *(WCHAR **)(b + 16), *(WCHAR **)(b + 24), *(WCHAR **)(b + 28), *(void **)(b + 20)); }
              n = sizeof(b); r = id(full, 0x100, &n, b); fprintf(o, "id full info: %ld\n", r); }
    if (sz) fprintf(o, "GetFileVersionInfoSizeExW(kernel32): %lu\n", sz(0, L"C:\\WINDOWS\\SYSTEM\\KERNEL32.DLL", &h));
    fclose(o); return 0;
}
