/* halver.c - probe: the steps of the Windows XP hotfix engine's GetInternalFilename (update.exe 6.3) on a file:
 * map it (CreateFileMapping + MapViewOfFileEx), FindResourceA(view | 1, 1, RT_VERSION), LoadResource, copy,
 * VerQueryValueA \VarFileInfo\Translation and \StringFileInfo\<lang>\InternalName; also the
 * GetFileVersionInfoSizeA / GetFileVersionInfoA route.   HALVER.EXE out.txt file */
#include <windows.h>
#include <stdio.h>
static void query(FILE *o, const char *how, void *blk)
{
    WORD *tr; UINT n = 0; char key[64]; char *v; UINT vn = 0;
    if (!VerQueryValueA(blk, "\\VarFileInfo\\Translation", (void **)&tr, &n) || n < 4) { fprintf(o, "%s: Translation failed n=%u err=%lu\n", how, n, GetLastError()); return; }
    sprintf(key, "\\StringFileInfo\\%04x%04x\\InternalName", tr[0], tr[1]);
    if (!VerQueryValueA(blk, key, (void **)&v, &vn)) { fprintf(o, "%s: %s failed err=%lu\n", how, key, GetLastError()); return; }
    fprintf(o, "%s: %s = '%s' (%u)\n", how, key, v, vn);
}
int main(int argc, char **argv)
{
    FILE *o; HANDLE f, m; BYTE *view; HRSRC r; HGLOBAL g; BYTE *p, *cp; DWORD h = 0, n;
    if (argc < 3 || !(o = fopen(argv[1], "w"))) return 1;
    f = CreateFileA(argv[2], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    fprintf(o, "CreateFile %p err=%lu\n", f, GetLastError());
    m = CreateFileMappingA(f, NULL, PAGE_READONLY, 0, 0, NULL);
    view = m ? (BYTE *)MapViewOfFileEx(m, FILE_MAP_READ, 0, 0, 0, NULL) : NULL;
    fprintf(o, "mapping %p view %p\n", m, view);
    if (view) {
        r = FindResourceA((HMODULE)(view + 1), MAKEINTRESOURCEA(1), MAKEINTRESOURCEA(16));
        fprintf(o, "FindResourceA(view|1) = %p err=%lu\n", (void *)r, GetLastError());
        if (r) {
            g = LoadResource((HMODULE)(view + 1), r); p = (BYTE *)LockResource(g);
            fprintf(o, "LoadResource %p Lock %p size %lu wLength %u\n", (void *)g, p, SizeofResource((HMODULE)(view + 1), r), p ? *(WORD *)p : 0);
            if (p) { n = *(WORD *)p; cp = (BYTE *)calloc(1, n + n / 2 + 16); memcpy(cp, p, n); query(o, "mapped", cp); }
        }
    }
    n = GetFileVersionInfoSizeA(argv[2], &h);
    fprintf(o, "GetFileVersionInfoSizeA = %lu err=%lu\n", n, GetLastError());
    if (n) { cp = (BYTE *)calloc(1, n); if (GetFileVersionInfoA(argv[2], 0, n, cp)) query(o, "gfvi", cp); else fprintf(o, "GetFileVersionInfoA failed %lu\n", GetLastError()); }
    fclose(o);
    return 0;
}
