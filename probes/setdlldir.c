/* setdlldir.c - SETDLLD <out>: SetDllDirectoryA / SetEnvironmentVariableA("PATH") results in a modern program */
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    FILE *o = fopen(argc > 1 ? argv[1] : "SETDLLD.TXT", "w"); char b[4096]; DWORD n; BOOL r;
    n = GetEnvironmentVariableA("PATH", b, sizeof(b)); fprintf(o, "PATH before (%lu): %s\n", n, b);
    SetLastError(0); r = SetEnvironmentVariableA("KXTEST", "1"); fprintf(o, "SetEnvironmentVariable(KXTEST) %d err %lu\n", r, GetLastError());
    SetLastError(0); r = SetDllDirectoryA("C:\\KEXTEST\\JE\\runtime\\bin"); fprintf(o, "SetDllDirectoryA %d err %lu\n", r, GetLastError());
    n = GetEnvironmentVariableA("PATH", b, sizeof(b)); fprintf(o, "PATH after (%lu): %s\n", n, b);
    SetLastError(0); r = SetDllDirectoryA(NULL); fprintf(o, "SetDllDirectoryA(NULL) %d err %lu\n", r, GetLastError());
    fclose(o); return 0;
}
