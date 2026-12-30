/* growmap.c LOG MODE : where does Windows 98 lose the file? two blocks (more: n). Letters: G no growth (file made full size first), K old mapping handles kept until the views are gone,
 * R unmap in reverse order, D each mapping of a duplicated file handle, V no view in the first mapping, C mapping handle closed before unmapping, 5 five blocks */
#include <windows.h>
#include <stdio.h>
#include <string.h>
static void *eat(const char *n) { BYTE *b = (BYTE *)GetModuleHandleA("KERNEL32.DLL"); IMAGE_NT_HEADERS *nt = (void *)(b + *(DWORD *)(b + 60)); IMAGE_EXPORT_DIRECTORY *x = (void *)(b + nt->OptionalHeader.DataDirectory[0].VirtualAddress); DWORD i, *nm = (void *)(b + x->AddressOfNames), *fn = (void *)(b + x->AddressOfFunctions); WORD *od = (void *)(b + x->AddressOfNameOrdinals); for (i = 0; i < x->NumberOfNames; i++) if (!strcmp((char *)b + nm[i], n)) return b + fn[od[i]]; return 0; }
static HANDLE (WINAPI *xCFM)(HANDLE, void *, DWORD, DWORD, DWORD, LPCSTR); static void *(WINAPI *xMAP)(HANDLE, DWORD, DWORD, DWORD, SIZE_T); static BOOL (WINAPI *xUN)(const void *); static BOOL (WINAPI *xCH)(HANDLE); static HANDLE (WINAPI *xCF)(LPCSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE); static BOOL (WINAPI *xSE)(HANDLE);
static FILE *o; static HANDLE h; static void st(const char *w) { DWORD t, e; SetLastError(0); t = GetFileType(h); e = GetLastError(); fprintf(o, " %s:%s", w, t == 1 ? "ok" : "LOST"); if (t != 1) fprintf(o, "(%lu)", e); }
int main(int c, char **v)
{
    char *md = v[2], nm[60]; int n = strchr(md, '5') ? 5 : 2, i, k; HANDLE m[8] = { 0 }, d[8] = { 0 }; BYTE *p[8] = { 0 }; BOOL r; DWORD e; o = fopen(v[1], "a"); { int nat = strchr(md, 'N') != 0; 
#define S(p, f) p = nat ? eat(#f) : (void *)f
    S(xCFM, CreateFileMappingA); S(xMAP, MapViewOfFile); S(xUN, UnmapViewOfFile); S(xCH, CloseHandle); S(xCF, CreateFileA); S(xSE, SetEndOfFile); fprintf(o, "[%p %p] ", xUN, eat("UnmapViewOfFile")); } sprintf(nm, "C:\\GRX%s.TMP", md); DeleteFileA(nm);
    h = xCF(nm, GENERIC_READ | GENERIC_WRITE, 3, 0, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, 0); fprintf(o, "%-5s kexnt %d |", md, GetModuleHandleA("KEXNT.DLL") != 0); if (strchr(md, 'G')) { SetFilePointer(h, n << 16, 0, 0); xSE(h); }
    for (i = 0; i < n; i++) { if (i && !strchr(md, 'K')) { xCH(m[i - 1]); m[i - 1] = 0; st("closemap"); } if (!strchr(md, 'G')) { SetFilePointer(h, (i + 1) << 16, 0, 0); if (!xSE(h)) fprintf(o, " grow failed %lu", GetLastError()); } if (strchr(md, 'O') && i || strchr(md, 'P')) d[i] = xCF(nm, GENERIC_READ | GENERIC_WRITE, 3, 0, OPEN_EXISTING, 0, 0); if (strchr(md, 'D')) DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &d[i], 0, 0, 2); m[i] = xCFM(d[i] ? d[i] : h, 0, PAGE_READWRITE, 0, 0, 0); if (d[i]) xCH(d[i]); if (!(i == 0 && strchr(md, 'V'))) p[i] = xMAP(m[i], FILE_MAP_WRITE, 0, strchr(md, 'Z') ? 0 : i << 16, 0x10000); if (p[i]) p[i][5] = 7; st("map"); }
    if (strchr(md, 'W')) { BYTE t[4]; DWORD g; int bad = 0; for (i = 0; i < n; i++) { p[i][9] = (BYTE)(60 + i); FlushViewOfFile(p[i], 0); } for (i = 0; i < n; i++) { SetFilePointer(h, (i << 16) + 9, 0, 0); ReadFile(h, t, 1, &g, 0); if (t[0] != 60 + i) bad++; } fprintf(o, " readback bad %d", bad); }
    if (strchr(md, 'X')) { fprintf(o, " | process ends with all open\n"); fclose(o); ExitProcess(0); }
    if (strchr(md, 'C')) { xCH(m[n - 1]); m[n - 1] = 0; st("closelast"); }
    for (k = 0; k < n; k++) { i = strchr(md, 'R') ? n - 1 - k : k; if (p[i]) { r = xUN(p[i]); st(r ? "unmap" : "unmap-failed"); } if (strchr(md, 'K') && m[i]) { xCH(m[i]); m[i] = 0; st("closemap"); } }
    if (m[n - 1]) { xCH(m[n - 1]); st("closelast"); }
    SetLastError(0); r = xCH(h); fprintf(o, " | close %d", r); SetLastError(0); r = DeleteFileA(nm); fprintf(o, " DELETE %s %lu\n", r ? "ok" : "FAILED", r ? 0 : GetLastError()); fclose(o); return 0;
}
