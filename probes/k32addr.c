/* k32addr.c - K32ADDR.EXE out name...: addresses of KERNEL32 exports (for the harness' gdb breakpoints) */
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    FILE *o; int i; HMODULE k = GetModuleHandleA("KERNEL32.DLL");
    if (argc < 2 || !(o = fopen(argv[1], "w"))) return 1;
    for (i = 2; i < argc; i++) fprintf(o, "%s %p\n", argv[i], (void *)GetProcAddress(k, argv[i]));
    fclose(o); return 0;
}
