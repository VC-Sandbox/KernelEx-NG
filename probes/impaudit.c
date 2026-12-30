/* impaudit.c - which imports of a program's files cannot be found, delay-loaded ones included (they fail only when used).
 * i686-w64-mingw32-gcc -O1 -s -o IMPAUDIT.EXE impaudit.c      IMPAUDIT out.txt dir [dir..]
 * Reads the import and delay-import tables of every .dll/.exe/.ocx below the directories, loads each imported DLL that is not one
 * of those files and asks GetProcAddress for each name, as the delay-load helper does. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
static char *own[6000]; static int nown; static char *seen[60000]; static int nseen; static FILE *out;
static struct { char n[64]; HMODULE h; } mods[400]; static int nmods;
static DWORD rva(BYTE *b, IMAGE_NT_HEADERS32 *nt, DWORD r)
{
    IMAGE_SECTION_HEADER *s = IMAGE_FIRST_SECTION(nt); int i; (void)b;
    for (i = 0; i < nt->FileHeader.NumberOfSections; i++) if (r >= s[i].VirtualAddress && r < s[i].VirtualAddress + s[i].SizeOfRawData) return r - s[i].VirtualAddress + s[i].PointerToRawData;
    return 0;
}
static int is_own(const char *n) { int i; for (i = 0; i < nown; i++) if (!lstrcmpiA(own[i], n)) return 1; return 0; }
static HMODULE get(const char *n)
{
    int i; for (i = 0; i < nmods; i++) if (!lstrcmpiA(mods[i].n, n)) return mods[i].h;
    if (nmods >= 400) return NULL;
    lstrcpynA(mods[nmods].n, n, 64); SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX); mods[nmods].h = LoadLibraryA(n);
    return mods[nmods++].h;
}
static void one(const char *file, const char *dll, const char *fn, WORD ord, int delay)
{
    char k[400]; int i; HMODULE h; if (is_own(dll)) return;
    if (fn) wsprintfA(k, "%s!%s", dll, fn); else wsprintfA(k, "%s!#%u", dll, ord);
    for (i = 0; i < nseen; i++) if (!lstrcmpiA(seen[i], k)) return;
    if (nseen < 60000) seen[nseen++] = _strdup(k);
    h = get(dll);
    if (!h) { fprintf(out, "NO DLL  %s %s (%s)\n", k, delay ? "delay" : "static", file); return; }
    if (!GetProcAddress(h, fn ? fn : (LPCSTR)(ULONG_PTR)ord)) fprintf(out, "NO FUNC %s %s (%s)\n", k, delay ? "delay" : "static", file);
}
static void pe(const char *path, const char *name)
{
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL), m; BYTE *b; DWORD sz; IMAGE_NT_HEADERS32 *nt; DWORD r, o;
    if (f == INVALID_HANDLE_VALUE) return;
    sz = GetFileSize(f, NULL); m = CreateFileMappingA(f, NULL, PAGE_READONLY, 0, 0, NULL); b = m ? MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0) : NULL;
    if (b && sz > 1024 && b[0] == 'M' && b[1] == 'Z' && *(DWORD *)(b + 60) < sz - 512 && *(DWORD *)(b + *(DWORD *)(b + 60)) == IMAGE_NT_SIGNATURE) {
        nt = (IMAGE_NT_HEADERS32 *)(b + *(DWORD *)(b + 60));
        if (nt->FileHeader.Machine == IMAGE_FILE_MACHINE_I386) {
            int k; for (k = 0; k < 2; k++) {
                r = nt->OptionalHeader.DataDirectory[k ? 13 : 1].VirtualAddress; if (!r || !(o = rva(b, nt, r))) continue;
                for (;;) {
                    DWORD *d = (DWORD *)(b + o), base = (k && !(d[0] & 1)) ? nt->OptionalHeader.ImageBase : 0, nm, t; const char *dll;
                    nm = k ? d[1] : d[3]; if (!nm) break;
                    dll = (char *)b + rva(b, nt, nm - base); t = k ? d[4] - base : (d[0] ? d[0] : d[4]);
                    if ((t = rva(b, nt, t))) { DWORD *p = (DWORD *)(b + t); for (; *p; p++)
                        if (*p & 0x80000000) one(name, dll, NULL, LOWORD(*p), k); else { DWORD q = rva(b, nt, *p - base); if (q) one(name, dll, (char *)b + q + 2, 0, k); } }
                    o += k ? 32 : 20;
                }
            }
        }
    }
    if (b) UnmapViewOfFile(b);
    if (m) CloseHandle(m);
    CloseHandle(f);
}
static void walk(const char *dir, int pass)
{
    char p[MAX_PATH]; WIN32_FIND_DATAA fd; HANDLE h; const char *e; wsprintfA(p, "%s\\*", dir);
    h = FindFirstFileA(p, &fd); if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.cFileName[0] == '.') continue;
        wsprintfA(p, "%s\\%s", dir, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { walk(p, pass); continue; }
        e = strrchr(fd.cFileName, '.'); if (!e || (lstrcmpiA(e, ".dll") && lstrcmpiA(e, ".exe") && lstrcmpiA(e, ".ocx"))) continue;
        if (!pass) { if (nown < 6000) own[nown++] = _strdup(fd.cFileName); } else pe(p, fd.cFileName);
    } while (FindNextFileA(h, &fd));
    FindClose(h);
}
int main(int c, char **v)
{
    int i, p; if (c < 3 || !(out = fopen(v[1], "w"))) return 1;
    setvbuf(out, NULL, _IONBF, 0);
    for (p = 0; p < 2; p++) for (i = 2; i < c; i++) walk(v[i], p);
    fprintf(out, "%d files, %d names\n", nown, nseen); fclose(out); ExitProcess(0);
}
