/* qpchild.c - child for qpipe.c: reports its stdout handle and writes a line to it */
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    HANDLE inh = argc > 1 ? (HANDLE)(ULONG_PTR)strtoul(argv[1], NULL, 16) : NULL; DWORD wr = inh ? WaitForSingleObject(inh, 0) : 99;
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE); char t[128]; DWORD n = 0; BOOL r;
    sprintf(t, "child stdout %p type %lu\n", h, GetFileType(h));
    r = WriteFile(h, t, lstrlenA(t), &n, NULL);
    { FILE *f = fopen("C:\\MC\\QPC.TXT", "w"); if (f) { fprintf(f, "%sWriteFile %d n %lu err %lu; inherited %p wait %lu err %lu\n", t, r, n, GetLastError(), inh, wr, GetLastError()); fclose(f); } }
    return 0;
}
