/*
 * ntupd_ext.c - KernelEx-NG build 152: what Windows XP's hotfix installer engine (update.exe / updspapi.dll) imports.
 *
 * update.exe is the engine of Microsoft's XP-era update packages: Windows Imaging Component (WIC_x86_enu.exe) and the
 * XPS Essentials Pack, both run by the .NET Framework 3.5 SP1 setup, and countless hotfixes. On Windows 98 it could not
 * even load (KEXIMP under the XP SP3 profile: 22 static imports missing): the .NET 3.5 setup logged "WIC Installer:
 * error code 31" / "XPSEPSC Installer: error code 31" and WPF had no image codecs (RenderTargetBitmap -> PNG failed).
 * The NTDLL functions below are the documented NT ones, built on what Windows 98 and kexnt already have.
 */
#include "kexnt_common.h"
#include <tlhelp32.h>

typedef struct { USHORT Length, MaximumLength; PCHAR Buffer; } N_ASTR;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } N_USTR;
typedef struct { ULONG Length; HANDLE RootDirectory; N_USTR *ObjectName; ULONG Attributes; PVOID Sd, Qos; } N_OA;
typedef struct { BYTE AclRevision, Sbz1; WORD AclSize, AceCount, Sbz2; } N_ACL;
typedef struct { BYTE Revision, Sbz1; WORD Control; PVOID Owner, Group; N_ACL *Sacl, *Dacl; } N_SD;
#define NS_OK               0L
#define NS_UNSUCCESSFUL     ((LONG)0xC0000001L)
#define NS_INVALID_PARAM    ((LONG)0xC000000DL)
#define NS_NO_MEMORY        ((LONG)0xC0000017L)
#define NS_NOT_FOUND        ((LONG)0xC0000034L)   /* OBJECT_NAME_NOT_FOUND */
#define NS_RES_TYPE_NF      ((LONG)0xC000008AL)
#define NS_RES_NAME_NF      ((LONG)0xC000008BL)
#define NS_RES_LANG_NF      ((LONG)0xC0000204L)
#define NS_RES_DATA_NF      ((LONG)0xC0000089L)
#define NS_INVALID_INFO     ((LONG)0xC0000003L)
#define NS_BUFFER_TOO_SMALL ((LONG)0xC0000023L)
#define NS_UNKNOWN_REV      ((LONG)0xC0000058L)
#define NS_ALLOTTED_EXCEEDED ((LONG)0xC0000099L)
#define NS_INVALID_ACL      ((LONG)0xC0000077L)
#define NS_INVALID_SID      ((LONG)0xC0000078L)

static LONG from_win32(BOOL ok) { DWORD e; if (ok) return NS_OK; e = GetLastError(); return e == ERROR_NOT_ENOUGH_MEMORY ? NS_NO_MEMORY : e == ERROR_INVALID_PARAMETER ? NS_INVALID_PARAM : NS_UNSUCCESSFUL; }

/* ---- strings, numbers, time ---- */
VOID KEXAPI kex_RtlFreeAnsiString(N_ASTR *a)
{   /* the buffer of RtlUnicodeStringToAnsiString(..., TRUE): process heap (as RtlFreeUnicodeString, chrome_ext.c) */
    if (a && a->Buffer) { HeapFree(GetProcessHeap(), 0, a->Buffer); a->Buffer = NULL; a->Length = a->MaximumLength = 0; }
}
LONG KEXAPI kex_RtlCharToInteger(PCSTR s, ULONG base, PULONG out)
{
    ULONG v = 0; int neg = 0;
    if (!s || !out) return NS_INVALID_PARAM;
    while (*s && (BYTE)*s <= ' ') s++;
    if (*s == '+') s++; else if (*s == '-') { neg = 1; s++; }
    if (!base) {
        base = 10;
        if (s[0] == '0') {
            if (s[1] == 'x' || s[1] == 'X') { base = 16; s += 2; }
            else if (s[1] == 'o' || s[1] == 'O') { base = 8; s += 2; }
            else if (s[1] == 'b' || s[1] == 'B') { base = 2; s += 2; }
        }
    } else if (base != 2 && base != 8 && base != 10 && base != 16) return NS_INVALID_PARAM;
    for (;; s++) {
        int d = (*s >= '0' && *s <= '9') ? *s - '0' : (*s >= 'a' && *s <= 'f') ? *s - 'a' + 10 : (*s >= 'A' && *s <= 'F') ? *s - 'A' + 10 : 99;
        if ((ULONG)d >= base) break;
        v = v * base + (ULONG)d;
    }
    *out = neg ? (ULONG)(-(LONG)v) : v;
    return NS_OK;
}
typedef struct { SHORT Year, Month, Day, Hour, Minute, Second, Milliseconds, Weekday; } N_TF;
VOID KEXAPI kex_RtlTimeToTimeFields(const LARGE_INTEGER *t, N_TF *tf)
{
    FILETIME ft; SYSTEMTIME st;
    if (!t || !tf) return;
    ft.dwLowDateTime = t->LowPart; ft.dwHighDateTime = (DWORD)t->HighPart;
    if (!FileTimeToSystemTime(&ft, &st)) { ZeroMemory(tf, sizeof(*tf)); return; }
    tf->Year = (SHORT)st.wYear; tf->Month = (SHORT)st.wMonth; tf->Day = (SHORT)st.wDay; tf->Hour = (SHORT)st.wHour;
    tf->Minute = (SHORT)st.wMinute; tf->Second = (SHORT)st.wSecond; tf->Milliseconds = (SHORT)st.wMilliseconds; tf->Weekday = (SHORT)st.wDayOfWeek;
}
/* "C:\dir\file" -> "\??\C:\dir\file" (NT object path), buffer on the process heap (RtlFreeUnicodeString frees it) */
BOOLEAN KEXAPI kex_RtlDosPathNameToNtPathName_U(PCWSTR dos, N_USTR *nt, PWSTR *filepart, PVOID reserved)
{
    WCHAR full[MAX_PATH * 2]; char a[MAX_PATH * 2], fa[MAX_PATH * 2], *fp; DWORD n; int w; PWSTR b; int pre;
    (void)reserved;
    if (!dos || !nt) return FALSE;
    if (!WideCharToMultiByte(CP_ACP, 0, dos, -1, a, sizeof(a), NULL, NULL)) return FALSE;
    n = GetFullPathNameA(a, sizeof(fa), fa, &fp);
    if (!n || n >= sizeof(fa)) return FALSE;
    w = MultiByteToWideChar(CP_ACP, 0, fa, -1, full, MAX_PATH * 2);
    if (w <= 0) return FALSE;
    pre = (fa[0] == '\\' && fa[1] == '\\') ? 8 : 4;                 /* \??\UNC\server\share or \??\C:\ */
    if (!(b = (PWSTR)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)(w + pre + 1) * sizeof(WCHAR)))) return FALSE;
    if (pre == 8) { lstrcpyW(b, L"\\??\\UNC\\"); lstrcatW(b, full + 2); }
    else { lstrcpyW(b, L"\\??\\"); lstrcatW(b, full); }
    nt->Buffer = b; nt->Length = (USHORT)(lstrlenW(b) * sizeof(WCHAR)); nt->MaximumLength = (USHORT)(nt->Length + sizeof(WCHAR));
    if (filepart) {
        PWSTR p = b + lstrlenW(b);
        while (p > b && p[-1] != L'\\') p--;
        *filepart = *p ? p : NULL;                                   /* NULL for a path ending in a folder */
    }
    return TRUE;
}
static FARPROC k32_raw(const char *name);
VOID KEXAPI kex_RtlRaiseStatus(LONG status)
{
    typedef VOID (WINAPI *T_RE)(DWORD, DWORD, DWORD, const ULONG_PTR *); static T_RE re;
    if (!re) re = (T_RE)(void *)k32_raw("RaiseException");
    if (re) re((DWORD)status, EXCEPTION_NONCONTINUABLE, 0, NULL);
}

/* ---- loader ---- */
/* Windows 98's own KERNEL32 export, read from its export table: GetProcAddress (and kex_sysproc) go through KernelEx,
 * and inside a modern process KernelEx's FreeLibrary path reaches ntdll!LdrUnloadDll again - routing LdrUnloadDll to
 * a version that called the routed FreeLibrary made every CreateProcess from an NT program end in a stack overflow
 * (bisected in the VM: the crash appeared with exactly that one name published). */
static FARPROC k32_raw(const char *name)
{
    BYTE *b = (BYTE *)GetModuleHandleA("KERNEL32.DLL"); IMAGE_NT_HEADERS *nt; IMAGE_EXPORT_DIRECTORY *e; DWORD i, *nm, *fn; WORD *ord;
    if (!b) return NULL;
    nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    e = (IMAGE_EXPORT_DIRECTORY *)(b + nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
    nm = (DWORD *)(b + e->AddressOfNames); fn = (DWORD *)(b + e->AddressOfFunctions); ord = (WORD *)(b + e->AddressOfNameOrdinals);
    for (i = 0; i < e->NumberOfNames; i++) if (!lstrcmpA((const char *)(b + nm[i]), name)) return (FARPROC)(b + fn[ord[i]]);
    return NULL;
}
LONG KEXAPI kex_LdrUnloadDll(HMODULE h)
{
    typedef BOOL (WINAPI *T_FL)(HMODULE); static T_FL fl;
    if (!fl) fl = (T_FL)(void *)k32_raw("FreeLibrary");
    if (!fl) return NS_UNSUCCESSFUL;
    return fl(h) ? NS_OK : NS_INVALID_PARAM;
}
typedef struct { ULONG_PTR Type, Name, Language; } N_LDR_RES;      /* LDR_RESOURCE_INFO */
static IMAGE_RESOURCE_DIRECTORY_ENTRY *res_find(BYTE *root, IMAGE_RESOURCE_DIRECTORY *dir, ULONG_PTR id, int any)
{
    IMAGE_RESOURCE_DIRECTORY_ENTRY *e = (IMAGE_RESOURCE_DIRECTORY_ENTRY *)(dir + 1);
    int i, n = dir->NumberOfNamedEntries + dir->NumberOfIdEntries;
    if (any && n) return e;                                          /* language: the first one */
    for (i = 0; i < n; i++, e++) {
        if (IS_INTRESOURCE(id)) { if (!e->NameIsString && e->Id == (WORD)id) return e; }
        else if (e->NameIsString) {
            IMAGE_RESOURCE_DIR_STRING_U *s = (IMAGE_RESOURCE_DIR_STRING_U *)(root + e->NameOffset);
            PCWSTR q = (PCWSTR)id; int k;
            for (k = 0; k < s->Length && q[k]; k++) { WCHAR x = s->NameString[k], y = q[k]; if (x >= 'a' && x <= 'z') x -= 32; if (y >= 'a' && y <= 'z') y -= 32; if (x != y) break; }
            if (k == s->Length && !q[k]) return e;
        }
    }
    return NULL;
}
/* level 1: the type's directory, 2: the name's directory, 3: the data entry (language Info->Language, else the first) */
LONG KEXAPI kex_LdrFindResource_U(HMODULE h, const N_LDR_RES *info, ULONG level, IMAGE_RESOURCE_DATA_ENTRY **out)
{
    BYTE *b = (BYTE *)(h ? h : GetModuleHandleA(NULL)), *root; IMAGE_NT_HEADERS *nt; DWORD rva;
    IMAGE_RESOURCE_DIRECTORY *d; IMAGE_RESOURCE_DIRECTORY_ENTRY *e;
    if (!info || !out || level < 1 || level > 3) return NS_INVALID_PARAM;
    if (IsBadReadPtr(b, 0x40) || ((IMAGE_DOS_HEADER *)b)->e_magic != IMAGE_DOS_SIGNATURE) return NS_INVALID_PARAM;
    nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    if (!(rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress)) return NS_RES_DATA_NF;
    root = b + rva; d = (IMAGE_RESOURCE_DIRECTORY *)root;
    if (!(e = res_find(root, d, info->Type, 0)) || !e->DataIsDirectory) return NS_RES_TYPE_NF;
    d = (IMAGE_RESOURCE_DIRECTORY *)(root + e->OffsetToDirectory);
    if (level == 1) { *out = (IMAGE_RESOURCE_DATA_ENTRY *)d; return NS_OK; }
    if (!(e = res_find(root, d, info->Name, 0)) || !e->DataIsDirectory) return NS_RES_NAME_NF;
    d = (IMAGE_RESOURCE_DIRECTORY *)(root + e->OffsetToDirectory);
    if (level == 2) { *out = (IMAGE_RESOURCE_DATA_ENTRY *)d; return NS_OK; }
    e = info->Language ? res_find(root, d, info->Language, 0) : NULL;
    if (!e) e = res_find(root, d, 0, 1);
    if (!e || e->DataIsDirectory) return NS_RES_LANG_NF;
    *out = (IMAGE_RESOURCE_DATA_ENTRY *)(root + e->OffsetToData);
    return NS_OK;
}
LONG KEXAPI kex_LdrAccessResource(HMODULE h, const IMAGE_RESOURCE_DATA_ENTRY *e, PVOID *addr, PULONG size)
{
    BYTE *b = (BYTE *)(h ? h : GetModuleHandleA(NULL));
    if (!e) return NS_INVALID_PARAM;
    if (addr) *addr = b + e->OffsetToData;
    if (size) *size = e->Size;
    return NS_OK;
}

/* ---- processes, sections, scheduling ---- */
LONG KEXAPI kex_NtWriteVirtualMemory(HANDLE p, PVOID addr, const void *buf, SIZE_T n, SIZE_T *done)
{
    SIZE_T w = 0; BOOL r = WriteProcessMemory(p, addr, (LPVOID)buf, n, &w);
    if (done) *done = w;
    return r ? NS_OK : (LONG)0xC0000005L;   /* ACCESS_VIOLATION, as NT for an unwritable range */
}
LONG KEXAPI kex_NtYieldExecution(void) { Sleep(0); return NS_OK; }
/* named section: \BaseNamedObjects\Name (or a bare name) -> OpenFileMapping */
LONG KEXAPI kex_NtOpenSection(PHANDLE h, DWORD access, const N_OA *oa)
{
    char a[MAX_PATH]; const WCHAR *n; int len; DWORD fm = 0;
    if (!h || !oa || !oa->ObjectName || !oa->ObjectName->Buffer) return NS_INVALID_PARAM;
    n = oa->ObjectName->Buffer; len = oa->ObjectName->Length / 2;
    { int i, last = 0; for (i = 0; i < len; i++) if (n[i] == L'\\') last = i + 1; n += last; len -= last; }
    if (len <= 0 || !WideCharToMultiByte(CP_ACP, 0, n, len, a, MAX_PATH - 1, NULL, NULL)) return NS_INVALID_PARAM;
    a[len < MAX_PATH ? len : MAX_PATH - 1] = 0;
    if (access & 0x0002) fm |= FILE_MAP_WRITE; if (access & 0x0004) fm |= FILE_MAP_READ; if (!fm) fm = FILE_MAP_READ;
    *h = OpenFileMappingA(fm, (oa->Attributes & 2 /* OBJ_INHERIT */) != 0, a);
    return *h ? NS_OK : NS_NOT_FOUND;
}
/* the information classes an installer sets (file cache size, SFC/session) are kernel tuning Windows 98 has no
 * equivalent for: accepted without effect for the known setters, "invalid class" for anything else, as NT for a class
 * it does not know */
LONG KEXAPI kex_NtSetSystemInformation(ULONG cls, PVOID buf, ULONG len)
{
    (void)buf; (void)len;
    switch (cls) {
    case 21:   /* SystemFileCacheInformation */
    case 38:   /* SystemLoadAndCallImage */
    case 39:   /* SystemTimeAdjustmentInformation */
        return NS_OK;
    }
    return NS_INVALID_INFO;
}

/* ---- security descriptors, ACLs, SIDs (the NT runtime forms of the ADVAPI32 calls kexnt implements) ---- */
BOOL KEXAPI kex_InitializeSecurityDescriptor(void *sd, DWORD rev);            /* sec_ext.c */
BOOL KEXAPI kex_SetSecurityDescriptorDacl(void *sd, BOOL present, void *dacl, BOOL defaulted);
BOOL KEXAPI kex_InitializeAcl(void *acl, DWORD size, DWORD rev);
BOOL KEXAPI kex_AddAccessAllowedAceEx(PACL acl, DWORD rev, DWORD aceflags, DWORD mask, PSID sid);   /* nt61_ext.c */
LONG KEXAPI kex_RtlCreateSecurityDescriptor(N_SD *sd, ULONG rev)
{
    if (rev != 1) return NS_UNKNOWN_REV;
    return from_win32(kex_InitializeSecurityDescriptor(sd, rev));
}
LONG KEXAPI kex_RtlSetDaclSecurityDescriptor(N_SD *sd, BOOLEAN present, N_ACL *dacl, BOOLEAN defaulted)
{
    if (!sd || sd->Revision != 1) return NS_UNKNOWN_REV;
    return from_win32(kex_SetSecurityDescriptorDacl(sd, present, dacl, defaulted));
}
LONG KEXAPI kex_RtlCreateAcl(N_ACL *acl, ULONG size, ULONG rev)
{
    if (size < sizeof(N_ACL)) return NS_BUFFER_TOO_SMALL;
    if (rev != 2 && rev != 4) return NS_INVALID_PARAM;
    return from_win32(kex_InitializeAcl(acl, size, rev));
}
ULONG KEXAPI kex_RtlLengthSid(const BYTE *sid) { return sid ? 8 + 4 * (ULONG)sid[1] : 0; }
LONG KEXAPI kex_RtlAddAccessAllowedAce(N_ACL *acl, ULONG rev, ULONG mask, PSID sid)
{
    if (!acl || !sid) return NS_INVALID_PARAM;
    if (kex_AddAccessAllowedAceEx((PACL)acl, rev, 0, mask, sid)) return NS_OK;
    return GetLastError() == ERROR_ALLOTTED_SPACE_EXCEEDED ? NS_ALLOTTED_EXCEEDED : NS_INVALID_ACL;
}
LONG KEXAPI kex_RtlGetAce(N_ACL *acl, ULONG index, PVOID *ace)
{
    BYTE *p; ULONG i;
    if (!acl || !ace || (acl->AclRevision != 2 && acl->AclRevision != 4) || index >= acl->AceCount) return NS_INVALID_PARAM;
    p = (BYTE *)(acl + 1);
    for (i = 0; i < index; i++) p += *(WORD *)(p + 2);              /* ACE_HEADER.AceSize */
    if (p + 4 > (BYTE *)acl + acl->AclSize) return NS_INVALID_PARAM;
    *ace = p;
    return NS_OK;
}

/* ---- IMAGEHLP ---- */
typedef BOOL (CALLBACK *T_ELM64)(PCSTR name, ULONGLONG base, ULONG size, PVOID ctx);
BOOL KEXAPI kex_EnumerateLoadedModules64(HANDLE proc, T_ELM64 cb, PVOID ctx)
{
    DWORD kex_process_id(HANDLE process);   /* chrome_ext.c */
    DWORD pid = (proc == GetCurrentProcess() || proc == (HANDLE)(LONG_PTR)-1) ? GetCurrentProcessId() : kex_process_id(proc);
    HANDLE s; MODULEENTRY32 me; BOOL ok;
    if (!cb || !pid) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    s = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid);
    if (s == INVALID_HANDLE_VALUE) return FALSE;
    me.dwSize = sizeof(me);
    for (ok = Module32First(s, &me); ok; ok = Module32Next(s, &me))
        if (!cb(me.szExePath, (ULONGLONG)(ULONG_PTR)me.modBaseAddr, me.modBaseSize, ctx)) break;
    CloseHandle(s);
    return TRUE;
}
