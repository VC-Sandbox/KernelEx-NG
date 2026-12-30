/* mapgen.c - MAPGEN.EXE out: does MapGenericMask map (as NT does) or do nothing (Windows 98's ADVAPI32)? */
#include <windows.h>
#include <stdio.h>
int main(int c, char **v)
{
    GENERIC_MAPPING g = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS }; FILE *o = fopen(c > 1 ? v[1] : "mapgen.txt", "w");
    DWORD t[5] = { GENERIC_READ, GENERIC_WRITE, GENERIC_EXECUTE, GENERIC_ALL, GENERIC_READ | GENERIC_EXECUTE | DELETE }, w[5] = { 0x120089, 0x120116, 0x1200A0, 0x1F01FF, 0x1300A9 }; int i, bad = 0;
    for (i = 0; i < 5; i++) { DWORD m = t[i]; MapGenericMask(&m, &g); fprintf(o, "%08lx -> %08lx (NT %08lx) %s\n", t[i], m, w[i], m == w[i] ? "ok" : "WRONG"); bad += m != w[i]; }
    fprintf(o, "%d wrong\n", bad); fclose(o); return bad;
}
