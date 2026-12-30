/* freezemap: Gecko 78's "freezeable" shared memory (ipc/chromium shared_memory_win.cc + AutoMemMap.cpp) step by step,
   as Mypal 78 builds its SharedStringMap (string bundles). Each step's data is checked. Output: freezemap.txt.
   1 CreateFileMapping(INVALID_HANDLE_VALUE, SA with empty DACL, PAGE_READWRITE, name "MozSharedMem_<hex>")
   2 MapViewOfFileEx(FILE_MAP_READ|FILE_MAP_WRITE), fill with a pattern
   3 UnmapViewOfFile; DuplicateHandle(self, GENERIC_READ|FILE_MAP_READ, DUPLICATE_CLOSE_SOURCE) -> ro
   4 DuplicateHandle(ro) again (FileDescriptor::ClonePlatformHandle), MapViewOfFile(FILE_MAP_READ), compare. */
#include <windows.h>
#include <stdio.h>
static FILE *o; static int fails;
static void check(const char *w, int ok) { fprintf(o, "%s %s\n", ok ? "PASS" : "FAIL", w); if (!ok) fails++; fflush(o); }
static int verify(const BYTE *p, DWORD n, DWORD *bad)
{ DWORD i; for (i = 0; i < n; i++) if (p[i] != (BYTE)(i * 7 + (i >> 12))) { *bad = i; return 0; } return 1; }
int run(DWORD size, int named, int with_sd, int unmap_first)
{
    SECURITY_ATTRIBUTES sa; SECURITY_DESCRIPTOR sd; ACL dacl; char name[64]; HANDLE h, ro, ro2; BYTE *v; DWORD i, bad = 0;
    char lab[160]; int ok = 1;
    sa.nLength = sizeof(sa); sa.lpSecurityDescriptor = &sd; sa.bInheritHandle = FALSE;
    if (with_sd) { InitializeAcl(&dacl, sizeof(dacl), ACL_REVISION); InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION); SetSecurityDescriptorDacl(&sd, TRUE, &dacl, FALSE); }
    sprintf(name, "MozSharedMem_%08lx%08lx", GetTickCount(), GetCurrentProcessId() ^ size);
    h = CreateFileMappingA(INVALID_HANDLE_VALUE, with_sd ? &sa : NULL, PAGE_READWRITE, 0, size, named ? name : NULL);
    sprintf(lab, "size %lu named %d sd %d unmap-before-dup %d", size, named, with_sd, unmap_first);
    if (!h) { fprintf(o, "FAIL %s: CreateFileMapping err %lu\n", lab, GetLastError()); fails++; return 0; }
    v = (BYTE *)MapViewOfFileEx(h, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, size, NULL);
    if (!v) { fprintf(o, "FAIL %s: RW map err %lu\n", lab, GetLastError()); fails++; CloseHandle(h); return 0; }
    for (i = 0; i < size; i++) v[i] = (BYTE)(i * 7 + (i >> 12));
    if (unmap_first) UnmapViewOfFile(v);
    if (!DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &ro, GENERIC_READ | FILE_MAP_READ, FALSE, DUPLICATE_CLOSE_SOURCE)) {
        fprintf(o, "FAIL %s: DuplicateHandle(close source) err %lu\n", lab, GetLastError()); fails++; return 0; }
    if (!unmap_first) UnmapViewOfFile(v);
    if (!DuplicateHandle(GetCurrentProcess(), ro, GetCurrentProcess(), &ro2, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
        fprintf(o, "FAIL %s: DuplicateHandle(clone) err %lu\n", lab, GetLastError()); fails++; return 0; }
    v = (BYTE *)MapViewOfFile(ro2, FILE_MAP_READ, 0, 0, size);
    if (!v) { fprintf(o, "FAIL %s: RO map err %lu\n", lab, GetLastError()); fails++; }
    else {
        ok = verify(v, size, &bad);
        if (ok) check(lab, 1);
        else { fprintf(o, "FAIL %s: data differs at %lu: %02x %02x %02x %02x (view %p)\n", lab, bad, v[bad], v[bad + 1], v[bad + 2], v[bad + 3], (void *)v); fails++; }
        UnmapViewOfFile(v);
    }
    CloseHandle(ro2); CloseHandle(ro);
    return ok;
}
int main(void)
{
    char p[MAX_PATH], *s; static const DWORD sizes[] = {4096, 20000, 300000, 460800, 1048576, 4194304};
    int i, n, sd, u;
    GetModuleFileNameA(NULL, p, MAX_PATH); s = strrchr(p, '\\'); lstrcpyA(s ? s + 1 : p, "freezemap.txt");
    if (!(o = fopen(p, "w"))) return 1;
    for (u = 1; u >= 0; u--) for (sd = 1; sd >= 0; sd--) for (n = 1; n >= 0; n--) for (i = 0; i < 6; i++) run(sizes[i], n, sd, u);
    /* GlobalStyleSheetCache::InitSharedSheetsInParent (Gecko 78): CreateFreezeable(450 KB), FindFreeAddressSpace(1 GB)
       = VirtualAlloc(NULL, 1 GB, MEM_RESERVE) + VirtualFree, then MapViewOfFileEx(RW) at that + 512 MB or at NULL */
    {   SECURITY_ATTRIBUTES sa; SECURITY_DESCRIPTOR sd; ACL dacl; HANDLE h; void *r, *v, *want = NULL; char name[64];
        sa.nLength = sizeof(sa); sa.lpSecurityDescriptor = &sd; sa.bInheritHandle = FALSE;
        InitializeAcl(&dacl, sizeof(dacl), ACL_REVISION); InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION); SetSecurityDescriptorDacl(&sd, TRUE, &dacl, FALSE);
        sprintf(name, "MozSharedMem_%08lxss", GetTickCount());
        h = CreateFileMappingA(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, 460800, name);
        fprintf(o, "sheets: CreateFileMapping %p err %lu\n", (void *)h, GetLastError());
        r = VirtualAlloc(NULL, 0x40000000, MEM_RESERVE, PAGE_NOACCESS);
        fprintf(o, "sheets: VirtualAlloc(1 GB reserve) %p err %lu\n", r, r ? 0 : GetLastError());
        if (r) { VirtualFree(r, 0, MEM_RELEASE); want = (BYTE *)r + 0x20000000; }
        v = MapViewOfFileEx(h, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 460800, want);
        fprintf(o, "sheets: MapViewOfFileEx(at %p) %p err %lu\n", want, v, v ? 0 : GetLastError());
        if (!v) { v = MapViewOfFileEx(h, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 460800, NULL);
                  fprintf(o, "sheets: MapViewOfFileEx(at NULL) %p err %lu\n", v, v ? 0 : GetLastError()); }
        check("sheets: 450 KB freezeable mapping maps somewhere", v != NULL);
        if (v) UnmapViewOfFile(v);
        CloseHandle(h);
    }
    fprintf(o, "%d failed\n", fails); fclose(o);
    return fails;
}
