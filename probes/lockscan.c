/* lockscan.c - LOCKSCAN.EXE dir out: walks dir recursively and tries to open every file for exclusive read/write;
 * writes each file that cannot be opened (with the error) to out. Used to find files a program leaves locked after
 * it ended (Google Chrome's profile). Windows 4.0 program: kexnt stays out. */
#include <windows.h>
#include <stdio.h>
static FILE *o; static int n, bad;
static void walk(const char *d)
{
    char p[MAX_PATH * 2]; WIN32_FIND_DATAA fd; HANDLE h;
    sprintf(p, "%s\\*", d);
    if ((h = FindFirstFileA(p, &fd)) == INVALID_HANDLE_VALUE) return;
    do {
        if (!strcmp(fd.cFileName, ".") || !strcmp(fd.cFileName, "..")) continue;
        sprintf(p, "%s\\%s", d, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) walk(p);
        else {
            HANDLE f = CreateFileA(p, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); n++;
            if (f == INVALID_HANDLE_VALUE) { bad++; fprintf(o, "LOCKED %lu %s\n", GetLastError(), p); }
            else CloseHandle(f);
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
}
int main(int argc, char **argv)
{
    if (argc < 3 || !(o = fopen(argv[2], "w"))) return 1;
    walk(argv[1]);
    fprintf(o, "%d files, %d locked\n", n, bad); fclose(o);
    return bad;
}
