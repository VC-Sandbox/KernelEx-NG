/*
 * dataload_ext.c - LoadLibraryEx(LOAD_LIBRARY_AS_DATAFILE) of a program's own data container (build NEXT).
 *
 * NT gives each process a view of its own of a file loaded as data, so a program may make a part of it writable
 * (VirtualProtect, PAGE_WRITECOPY) and change its private copy. Windows 98 puts the view into the shared arena: its pages belong
 * to every process, kexnt refuses to unprotect them (mem_ext.c, ERROR_INVALID_ADDRESS), and there is no copy-on-write.
 * Measured: Outlook 2010's junk e-mail filter (OUTLFLTR.DLL) loads its word lists OUTLFLTR.DAT - a PE file with resources only -
 * this way and unprotects the 72 bytes of one resource before RPCRT4 unpacks them in place. The refusal made every start of the
 * filter fail with 0x800701E7 and all junk stayed in the Inbox, at every level, without a message.
 *
 * Here such a file is read into private memory: raw file layout, 64 KB aligned, read-only pages - what NT shows - and the handle
 * keeps the low bits of a data-file handle, so res_ext.c serves its resources. Only for files that are not named like a
 * program module: DLLs and EXEs are loaded as data for their icons, strings and version, often and large, and nobody writes there.
 */
#include "kexnt_common.h"

int kex_peb_active(void);
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);

typedef struct KDATA { struct KDATA *next; HMODULE h; } KDATA;
static KDATA *g_data;
static volatile LONG g_lock;
#define MAX_DATA (64UL * 1024 * 1024)

static BOOL module_name(const char *path)
{
    static const char ext[][5] = { ".dll", ".exe", ".mui", ".ocx", ".cpl", ".scr", ".sys", ".drv", ".vxd", ".tlb", ".olb", ".fon", ".rll", ".acm", ".ax" };
    const char *p, *e = NULL; int i;
    for (p = path; *p; p++) { if (*p == '.') e = p; else if (*p == '\\' || *p == '/') e = NULL; }
    if (!e || !e[1]) return TRUE;
    for (i = 0; i < (int)(sizeof(ext) / sizeof(ext[0])); i++) if (!lstrcmpiA(e, ext[i])) return TRUE;
    return FALSE;
}

/* NULL = not ours (the caller loads normally) */
HMODULE kex_dataload(const char *name, DWORD flags)
{
    char path[MAX_PATH], *fp; HANDLE f; DWORD size, hi = 0, got = 0, old, le = GetLastError(); BYTE *v; IMAGE_DOS_HEADER dos; DWORD sig; KDATA *d;
    if (!(flags & 0x42) || (flags & (0x20 | DONT_RESOLVE_DLL_REFERENCES)) || !name || module_name(name) || !kex_peb_active()) return NULL;
    if (!SearchPathA(NULL, name, NULL, MAX_PATH, path, &fp)) { SetLastError(le); return NULL; }
    f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) { SetLastError(le); return NULL; }
    size = GetFileSize(f, &hi); v = NULL; d = NULL;
    if (size != INVALID_FILE_SIZE && !hi && size > sizeof(dos) && size <= MAX_DATA && ReadFile(f, &dos, sizeof(dos), &got, NULL) && got == sizeof(dos) &&
        dos.e_magic == IMAGE_DOS_SIGNATURE && dos.e_lfanew > 0 && (DWORD)dos.e_lfanew < size - sizeof(IMAGE_NT_HEADERS32) &&
        SetFilePointer(f, dos.e_lfanew, NULL, FILE_BEGIN) != INVALID_SET_FILE_POINTER && ReadFile(f, &sig, 4, &got, NULL) && got == 4 && sig == IMAGE_NT_SIGNATURE &&
        (d = (KDATA *)HeapAlloc(GetProcessHeap(), 0, sizeof(*d))) != NULL &&
        (v = (BYTE *)VirtualAlloc(NULL, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)) != NULL &&
        !(SetFilePointer(f, 0, NULL, FILE_BEGIN) == 0 && ReadFile(f, v, size, &got, NULL) && got == size)) { VirtualFree(v, 0, MEM_RELEASE); v = NULL; }
    CloseHandle(f);
    if (!v) { if (d) HeapFree(GetProcessHeap(), 0, d); SetLastError(le); return NULL; }
    VirtualProtect(v, size, PAGE_READONLY, &old);
    d->h = (HMODULE)(v + 1);                                        /* as NT marks a data file */
    kex_spin_acquire(&g_lock); d->next = g_data; g_data = d; InterlockedExchange(&g_lock, 0);
    {   static LONG n; if (InterlockedIncrement(&n) <= 10) kex_crashnote("LoadLibraryEx: data container read into private memory, as NT's private view (handle, size, flags, -)", (DWORD)(ULONG_PTR)d->h, size, flags, 0); }
    SetLastError(0);
    return d->h;
}

/* FreeLibrary: TRUE when h was one of ours (it is gone now) */
BOOL kex_dataload_free(HMODULE h)
{
    KDATA **p, *d = NULL;
    if (!g_data || !((ULONG_PTR)h & 3)) return FALSE;
    kex_spin_acquire(&g_lock);
    for (p = &g_data; *p; p = &(*p)->next) if ((*p)->h == h) { d = *p; *p = d->next; break; }
    InterlockedExchange(&g_lock, 0);
    if (!d) return FALSE;
    {   void kex_res_forget(LPVOID base); kex_res_forget((LPVOID)((ULONG_PTR)d->h & ~(ULONG_PTR)3)); }   /* res_ext.c */
    VirtualFree((LPVOID)((ULONG_PTR)d->h & ~(ULONG_PTR)3), 0, MEM_RELEASE); HeapFree(GetProcessHeap(), 0, d);
    return TRUE;
}
