/* setconf.c - SETCONF <file> <configuration> [flags]: give a program a KernelEx configuration, as the KernelEx tab of its
 * Properties does (KERNELEX.DLL kexSetModuleSettings), and read it back. "-" as configuration resets it. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
typedef void (__cdecl *GETMS)(const char *, char *, DWORD *);
typedef void (__cdecl *SETMS)(const char *, const char *, DWORD);
typedef void (__cdecl *RESETMS)(const char *);
int main(int argc, char **argv)
{
    HMODULE k = LoadLibraryA("KERNELEX.DLL"); GETMS g; SETMS s; RESETMS r; char conf[256] = ""; DWORD fl = 0;
    if (argc < 3 || !k) { printf("usage: SETCONF file conf [flags]; kernelex %p\n", (void *)k); return 2; }
    g = (GETMS)GetProcAddress(k, "kexGetModuleSettings"); s = (SETMS)GetProcAddress(k, "kexSetModuleSettings"); r = (RESETMS)GetProcAddress(k, "kexResetModuleSettings");
    if (!g || !s) { printf("no kexGet/SetModuleSettings\n"); return 1; }
    if (!strcmp(argv[2], "-")) { if (r) r(argv[1]); } else if (strcmp(argv[2], "?")) s(argv[1], argv[2], argc > 3 ? strtoul(argv[3], NULL, 0) : 0);
    g(argv[1], conf, &fl);
    printf("%s -> '%s' flags %lx\n", argv[1], conf, fl);
    return 0;
}
