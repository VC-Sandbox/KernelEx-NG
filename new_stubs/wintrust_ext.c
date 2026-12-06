/*
 * wintrust_ext.c - the catalog functions of WINTRUST.DLL for modern programs on Windows 98 SE (build 152).
 *
 * Windows NT exports the CryptCAT* catalog API from WINTRUST.DLL. Windows 98 SE has the same API, but in MSCAT32.DLL;
 * its WINTRUST.DLL holds only WinVerifyTrust and the WTHelper* functions. Programs written for NT take the catalog
 * functions from wintrust: the Windows XP hotfix engine (update.exe 6.3, used by the WIC and XPS packages of the .NET
 * Framework 3.5 setup) loads wintrust.dll, resolves 17 functions by name and, with any of them missing, cannot verify
 * its update.inf against the package catalog ("IsInfFileTrusted: ValidateSingleFileSignature Failed", exit 1603;
 * measured 2026-12-06 on a clean 98 SE machine).
 *
 * Here the WINTRUST names call Windows 98's own MSCAT32 implementation (same functions, same stdcall sizes, same
 * catalog database: %windir%\SYSTEM\CatRoot\{F750E6C3-...}\CATMAST/HASHMAST). CryptCATAdminRemoveCatalog does not exist
 * on Windows 98; it deletes the named catalog file from the catalog folder of the admin context's subsystem (the
 * driver subsystem, as on NT, when none was given), which is what NT does with an installed catalog.
 */
#include "kexnt_common.h"

static FARPROC cat(const char *name) { return kex_sysproc("MSCAT32.DLL", name); }

#define CATFWD(ret, fail, name, params, args)                                  \
    typedef ret (WINAPI *T_##name) params;                                     \
    ret KEXAPI kex_##name params                                               \
    {                                                                          \
        static T_##name f;                                                     \
        if (!f) f = (T_##name)(void *)cat(#name);                              \
        if (!f) { SetLastError(ERROR_PROC_NOT_FOUND); return fail; }           \
        return f args;                                                         \
    }

CATFWD(HANDLE, INVALID_HANDLE_VALUE, CryptCATOpen, (LPWSTR file, DWORD flags, ULONG_PTR prov, DWORD ver, DWORD enc), (file, flags, prov, ver, enc))
CATFWD(BOOL, FALSE, CryptCATClose, (HANDLE h), (h))
CATFWD(PVOID, NULL, CryptCATGetCatAttrInfo, (HANDLE h, LPWSTR tag), (h, tag))
CATFWD(PVOID, NULL, CryptCATGetMemberInfo, (HANDLE h, LPWSTR tag), (h, tag))
CATFWD(PVOID, NULL, CryptCATEnumerateMember, (HANDLE h, PVOID prev), (h, prev))
CATFWD(PVOID, NULL, CryptCATEnumerateAttr, (HANDLE h, PVOID member, PVOID prev), (h, member, prev))
CATFWD(PVOID, NULL, CryptCATEnumerateCatAttr, (HANDLE h, PVOID prev), (h, prev))
CATFWD(PVOID, NULL, CryptCATGetAttrInfo, (HANDLE h, PVOID member, LPWSTR tag), (h, member, tag))
CATFWD(BOOL, FALSE, CryptCATAdminAcquireContext, (HANDLE *admin, const GUID *sub, DWORD flags), (admin, sub, flags))
CATFWD(BOOL, FALSE, CryptCATAdminReleaseContext, (HANDLE admin, DWORD flags), (admin, flags))
CATFWD(BOOL, FALSE, CryptCATAdminCalcHashFromFileHandle, (HANDLE file, DWORD *cb, BYTE *hash, DWORD flags), (file, cb, hash, flags))
CATFWD(HANDLE, NULL, CryptCATAdminEnumCatalogFromHash, (HANDLE admin, BYTE *hash, DWORD cb, DWORD flags, HANDLE *prev), (admin, hash, cb, flags, prev))
CATFWD(BOOL, FALSE, CryptCATCatalogInfoFromContext, (HANDLE info, PVOID ci, DWORD flags), (info, ci, flags))
CATFWD(BOOL, FALSE, CryptCATAdminReleaseCatalogContext, (HANDLE admin, HANDLE info, DWORD flags), (admin, info, flags))
CATFWD(HANDLE, NULL, CryptCATAdminAddCatalog, (HANDLE admin, LPWSTR file, LPWSTR base, DWORD flags), (admin, file, base, flags))

/* CryptCATAdminRemoveCatalog(admin, catalog base name, flags): NT removes an installed catalog by its name. */
BOOL KEXAPI kex_CryptCATAdminRemoveCatalog(HANDLE admin, LPCWSTR name, DWORD flags)
{
    char dir[MAX_PATH + 64], nm[MAX_PATH];
    LPCWSTR p, t;
    UINT n;
    (void)admin; (void)flags;
    if (!name || !*name) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    for (p = t = name; *p; p++) if (*p == '\\' || *p == '/' || *p == ':') t = p + 1;   /* a base name, as on NT */
    if (!WideCharToMultiByte(CP_ACP, 0, t, -1, nm, MAX_PATH, NULL, NULL)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    n = GetSystemDirectoryA(dir, MAX_PATH);
    if (!n || n >= MAX_PATH || lstrlenA(nm) + n + 60 >= sizeof(dir)) { SetLastError(ERROR_BUFFER_OVERFLOW); return FALSE; }
    lstrcatA(dir, "\\CatRoot\\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\\");
    lstrcatA(dir, nm);
    if (!DeleteFileA(dir)) return GetLastError() == ERROR_FILE_NOT_FOUND ? TRUE : FALSE;
    return TRUE;
}
