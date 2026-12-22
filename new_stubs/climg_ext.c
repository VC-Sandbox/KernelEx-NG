/*
 * climg_ext.c - LoadLibraryEx(DONT_RESOLVE_DLL_REFERENCES) of .NET assemblies, as on NT (build 132).
 *
 * NT maps a DLL loaded with DONT_RESOLVE_DLL_REFERENCES as an image and neither resolves its imports nor calls its entry
 * point. Windows 98 calls the entry point anyway. Measured (probes/llxdr.c, .NET 2.0's mscorlib.dll and System.dll):
 * flags 1, 9 and 0 all fail with 1114 ("a DllMain returned FALSE": an assembly's entry point is mscoree!_CorDllMain,
 * which refuses outside the runtime); only LOAD_LIBRARY_AS_DATAFILE loads. The .NET 2.0 runtime loads its assemblies
 * with flags 9 (KEXCRASH_min2.LOG: "LoadLibrary failed: ...\mscorlib.dll flags 00000009 error 1114") and stopped there.
 *
 * Here, in a .NET process (gate_ext.c), such a load of a file with a CLR header gets the image layout NT would give:
 * a private allocation of SizeOfImage, 64 KB aligned, the headers at 0 and every section at its RVA (raw data, the rest
 * zero), no relocations applied, no imports resolved, no entry point called. FreeLibrary counts it down and frees it;
 * GetModuleFileName returns its path. A file that is already loaded as a module is returned as that module.
 */
#include "kexnt_common.h"

int kex_gate_is_clr(void);                                    /* gate_ext.c */
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);

/* build NEXT: a list without a limit. The table held 64 images; the 65th assembly a .NET program loaded this way was treated as
 * "not ours" and went to Windows 98's loader, which calls the entry point and fails with 1114 - the fault this file exists
 * to avoid. Same fault as imgsec_ext.c's 64 mappings (Office 2010's setup). */
typedef struct CLIMG { struct CLIMG *next; BYTE *base; DWORD refs; char path[MAX_PATH]; } CLIMG;
static CLIMG *g_img;
static volatile LONG g_lock;

static BOOL rd(HANDLE f, DWORD off, void *b, DWORD n)
{
    DWORD got = 0;
    if (!n) return TRUE;
    return SetFilePointer(f, (LONG)off, NULL, FILE_BEGIN) != INVALID_SET_FILE_POINTER && ReadFile(f, b, n, &got, NULL) && got == n;
}

/* full path of name as LoadLibrary would find it (path given, or the search path) */
static BOOL find_path(const char *name, char *out)
{
    char *fp;
    if (SearchPathA(NULL, name, ".dll", MAX_PATH, out, &fp)) return TRUE;
    return GetFullPathNameA(name, MAX_PATH, out, &fp) && GetFileAttributesA(out) != INVALID_FILE_ATTRIBUTES;
}

/* NULL = not ours (caller loads normally); else the image (error set to 0).
 * build NEXT: NULL with ERROR_NOT_ENOUGH_MEMORY = ours, but there is no memory for it */
HMODULE kex_climg_load(const char *name, DWORD flags)
{
    char path[MAX_PATH]; HANDLE f; BYTE h[0x1000]; IMAGE_NT_HEADERS32 *nt; IMAGE_SECTION_HEADER *s;
    DWORD size, hs, i, fsz; BYTE *v; BOOL ok = TRUE; HMODULE m; CLIMG *c;
    if (!(flags & DONT_RESOLVE_DLL_REFERENCES) || (flags & (LOAD_LIBRARY_AS_DATAFILE | 0x40 | 0x20)) || !name || !kex_gate_is_clr()) return NULL;
    if (!find_path(name, path)) return NULL;
    if ((m = GetModuleHandleA(path))) return NULL;            /* loaded for real already: Windows 98's own answer */
    kex_spin_acquire(&g_lock);
    for (c = g_img; c; c = c->next) if (!lstrcmpiA(c->path, path)) { c->refs++; v = c->base; InterlockedExchange(&g_lock, 0); SetLastError(0); return (HMODULE)v; }
    InterlockedExchange(&g_lock, 0);
    f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return NULL;
    fsz = GetFileSize(f, NULL);
    if (!rd(f, 0, h, fsz < sizeof(h) ? fsz : sizeof(h)) || ((IMAGE_DOS_HEADER *)h)->e_magic != IMAGE_DOS_SIGNATURE ||
        (DWORD)((IMAGE_DOS_HEADER *)h)->e_lfanew > sizeof(h) - sizeof(IMAGE_NT_HEADERS32)) { CloseHandle(f); return NULL; }
    nt = (IMAGE_NT_HEADERS32 *)(h + ((IMAGE_DOS_HEADER *)h)->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC ||
        nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR ||
        !nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].VirtualAddress) { CloseHandle(f); return NULL; }   /* not an assembly */
    size = nt->OptionalHeader.SizeOfImage; hs = nt->OptionalHeader.SizeOfHeaders;
    if (!size || size > 0x10000000UL || hs > size || hs > fsz) { CloseHandle(f); return NULL; }
    c = (CLIMG *)HeapAlloc(GetProcessHeap(), 0, sizeof(*c));
    v = c ? (BYTE *)VirtualAlloc(NULL, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) : NULL;
    if (!v) { if (c) HeapFree(GetProcessHeap(), 0, c); CloseHandle(f); SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    ok = rd(f, 0, v, hs);
    nt = (IMAGE_NT_HEADERS32 *)(v + ((IMAGE_DOS_HEADER *)v)->e_lfanew);
    s = IMAGE_FIRST_SECTION(nt);
    for (i = 0; ok && i < nt->FileHeader.NumberOfSections; i++) {
        DWORD raw = s[i].SizeOfRawData, va = s[i].VirtualAddress, vs = s[i].Misc.VirtualSize;
        if (vs && raw > vs) raw = vs;
        if (va >= size) continue;
        if (raw > size - va) raw = size - va;
        if (raw && s[i].PointerToRawData) ok = rd(f, s[i].PointerToRawData, v + va, raw);
    }
    CloseHandle(f);
    if (!ok) { DWORD e = GetLastError(); VirtualFree(v, 0, MEM_RELEASE); HeapFree(GetProcessHeap(), 0, c); SetLastError(e); return NULL; }
    c->base = v; c->refs = 1; lstrcpynA(c->path, path, MAX_PATH);
    kex_spin_acquire(&g_lock); c->next = g_img; g_img = c; InterlockedExchange(&g_lock, 0);
    {   static LONG n; if (InterlockedIncrement(&n) <= 20) kex_crashnote("CLR: assembly mapped as an image without its entry point (DONT_RESOLVE_DLL_REFERENCES, as NT) (base, SizeOfImage, flags, -)", (DWORD)(ULONG_PTR)v, size, flags, 0); }
    SetLastError(0);
    return (HMODULE)v;
}

/* lock held: the link that points to h's entry (for unlinking), or NULL */
static CLIMG **find(HMODULE h)
{
    CLIMG **p;
    for (p = &g_img; *p; p = &(*p)->next) if ((HMODULE)(*p)->base == h) return p;
    return NULL;
}

/* FreeLibrary: TRUE and *done if h is one of ours */
BOOL kex_climg_free(HMODULE h)
{
    CLIMG **p, *c = NULL;
    if (!h || !g_img) return FALSE;                       /* the usual case: no such image in this process */
    kex_spin_acquire(&g_lock);
    if ((p = find(h)) != NULL && !--(*p)->refs) { c = *p; *p = c->next; }
    InterlockedExchange(&g_lock, 0);
    if (c) { VirtualFree(c->base, 0, MEM_RELEASE); HeapFree(GetProcessHeap(), 0, c); }
    return p != NULL;
}

/* GetModuleFileName: length copied (like Windows), or (DWORD)-1 if h is not ours */
DWORD kex_climg_name(HMODULE h, char *buf, DWORD len)
{
    CLIMG **c; char p[MAX_PATH]; DWORD n;
    if (!h || !g_img) return (DWORD)-1;
    kex_spin_acquire(&g_lock);
    if ((c = find(h)) != NULL) lstrcpyA(p, (*c)->path);
    InterlockedExchange(&g_lock, 0);
    if (!c) return (DWORD)-1;
    if (!buf || !len) return 0;
    n = (DWORD)lstrlenA(p);
    if (n >= len) { memcpy(buf, p, len - 1); buf[len - 1] = 0; SetLastError(ERROR_INSUFFICIENT_BUFFER); return len; }
    lstrcpyA(buf, p);
    return n;
}
