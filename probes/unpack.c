/* unpack.c - test helper: unpacks a simple archive made on the build host (repeated: u32 name length, name with
 * backslashes, u32 size, data) into a folder, creating subfolders - one transfer into the VM instead of hundreds.
 * UNPACK.EXE archive destdir */
#include <windows.h>
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    FILE *f; unsigned long nl, sz; char name[512], path[1024]; int n = 0;
    if (argc < 3 || !(f = fopen(argv[1], "rb"))) return 1;
    while (fread(&nl, 4, 1, f) == 1 && nl < sizeof name) {
        char *p, *buf; FILE *o;
        if (fread(name, 1, nl, f) != nl || fread(&sz, 4, 1, f) != 1) break;
        name[nl] = 0; sprintf(path, "%s\\%s", argv[2], name);
        for (p = path + strlen(argv[2]) + 1; *p; p++) if (*p == '\\') { *p = 0; CreateDirectoryA(path, NULL); *p = '\\'; }
        buf = (char *)malloc(sz ? sz : 1);
        if (!buf || fread(buf, 1, sz, f) != sz) return 2;
        if (!(o = fopen(path, "wb"))) return 3;
        fwrite(buf, 1, sz, o); fclose(o); free(buf); n++;
    }
    fclose(f); printf("%d files\n", n);
    return 0;
}
