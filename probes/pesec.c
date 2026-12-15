/* pesec.c: PESEC <file> - the section table of a PE file (name, rva, vsize, raw offset, raw size, characteristics)
 * to C:\PESEC.TXT. A plain Windows 9x program (no kexnt needed). */
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    static BYTE b[8192]; DWORD n = 0; HANDLE f; FILE *o = fopen("C:\\PESEC.TXT", "w"); IMAGE_NT_HEADERS *nt; IMAGE_SECTION_HEADER *s; int i;
    if (argc < 2 || !o) return 1;
    f = CreateFileA(argv[1], GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) { fprintf(o, "open error %lu\n", GetLastError()); return 1; }
    ReadFile(f, b, sizeof b, &n, NULL); CloseHandle(f);
    nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew); s = IMAGE_FIRST_SECTION(nt);
    fprintf(o, "base %08lx size %08lx dllchar %04x\n", nt->OptionalHeader.ImageBase, nt->OptionalHeader.SizeOfImage, nt->OptionalHeader.DllCharacteristics);
    for (i = 0; i < nt->FileHeader.NumberOfSections; i++)
        fprintf(o, "%-8.8s rva %08lx vsize %08lx raw %08lx rawsize %08lx char %08lx\n", s[i].Name, s[i].VirtualAddress, s[i].Misc.VirtualSize, s[i].PointerToRawData, s[i].SizeOfRawData, s[i].Characteristics);
    fclose(o); return 0;
}
