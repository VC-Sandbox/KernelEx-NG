/* secprot.c - SECPROT.EXE dll out: loads dll without running its DllMain (DONT_RESOLVE_DLL_REFERENCES) and writes,
 * for every section, the protection VirtualQuery reports at its first page next to the section's characteristics.
 * Widevine's widevinecdm.dll faulted writing its own writable .fptable section during DllMain on Windows 98. */
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    HMODULE m; IMAGE_NT_HEADERS *nt; IMAGE_SECTION_HEADER *s; int i; FILE *o;
    if (argc < 3 || !(o = fopen(argv[2], "w"))) return 1;
    m = LoadLibraryExA(argv[1], NULL, DONT_RESOLVE_DLL_REFERENCES);
    fprintf(o, "%s loaded at %p error %lu\n", argv[1], (void *)m, GetLastError());
    if (!m) { fclose(o); return 2; }
    nt = (IMAGE_NT_HEADERS *)((BYTE *)m + ((IMAGE_DOS_HEADER *)m)->e_lfanew); s = IMAGE_FIRST_SECTION(nt);
    for (i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        MEMORY_BASIC_INFORMATION mb; BYTE *p = (BYTE *)m + s[i].VirtualAddress;
        VirtualQuery(p, &mb, sizeof(mb));
        fprintf(o, "%-8.8s rva %08lx vsize %08lx raw %08lx ch %08lx -> protect %lx region %p+%lx\n", s[i].Name, s[i].VirtualAddress,
                s[i].Misc.VirtualSize, s[i].SizeOfRawData, s[i].Characteristics, mb.Protect, mb.BaseAddress, (unsigned long)mb.RegionSize);
    }
    fclose(o); return 0;
}
