/* dblsep.c - DBLSEP <out>: CreateFileW / CreateFileA with a doubled separator after the drive ("C:\\\\KXDBL.TXT"), as
 * HotSpot builds its crash report path in a root folder; NT collapses the separators. */
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    FILE *o = fopen(argc > 1 ? argv[1] : "DBLSEP.TXT", "w"); HANDLE h; DWORD w;
    SetLastError(0); h = CreateFileW(L"C:\\\\KXDBL.TXT", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    fprintf(o, "CreateFileW C:\\\\KXDBL.TXT = %p err %lu\n", h, GetLastError()); if (h != INVALID_HANDLE_VALUE) { WriteFile(h, "x", 1, &w, NULL); CloseHandle(h); }
    SetLastError(0); h = CreateFileA("C:\\KEXTEST\\\\..\\\\KXDBL2.TXT", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    fprintf(o, "CreateFileA C:\\KEXTEST\\\\..\\\\KXDBL2.TXT = %p err %lu\n", h, GetLastError()); if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    fprintf(o, "plain attributes: %lx %lx\n", GetFileAttributesA("C:\\KXDBL.TXT"), GetFileAttributesA("C:\\KXDBL2.TXT"));
    DeleteFileA("C:\\KXDBL.TXT"); DeleteFileA("C:\\KXDBL2.TXT"); fclose(o); return 0;
}
