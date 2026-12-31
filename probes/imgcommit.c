/* imgcommit.c - what Windows 98 charges (VMM\cpgCommit) for a big DLL loaded in several processes.
 *   IMGCOMMIT out dll count [touch] [block]   touch: 1 = read every page, 2 = also write every page of the writable section
 *                                             block: 1 = the children reserve the DLL's preferred address first (DLL gets moved)
 * Build: gcc -O1 imgcommit.c -o IMGCOMMIT.EXE -ladvapi32; DLL: imgcommitd.S (48 MB code, 16 MB read-only, 8 MB data, 8 MB bss, relocations) */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static DWORD ctr(const char *n)
{   HKEY k; DWORD v = 0, t, c = 4; static int st;
    if (!st) { st = 1; }
    if (!RegOpenKeyExA(HKEY_DYN_DATA, "PerfStats\\StartStat", 0, KEY_READ, &k)) { RegQueryValueExA(k, n, 0, &t, (BYTE *)&v, &c); RegCloseKey(k); }
    c = 4; v = 0;
    if (!RegOpenKeyExA(HKEY_DYN_DATA, "PerfStats\\StatData", 0, KEY_READ, &k)) { RegQueryValueExA(k, n, 0, &t, (BYTE *)&v, &c); RegCloseKey(k); }
    return v; }
static void show(FILE *o, const char *w)
{   static DWORD l[4]; DWORD a[4]; int i; static const char *n[] = { "VMM\\cpgCommit", "VMM\\cpgSwapfile", "VMM\\cpgFree", "VMM\\cpgSwap" };
    Sleep(1500); for (i = 0; i < 4; i++) a[i] = ctr(n[i]) >> 10;
    fprintf(o, "%-26s commit %5lu KB (%+ld)  swapfile %lu  free %lu (%+ld)\n", w, a[0], (long)(a[0] - l[0]), a[1], a[2], (long)(a[2] - l[2])); fflush(o);
    memcpy(l, a, sizeof l); }
int main(int c, char **v)
{   if (c > 1 && !strcmp(v[1], "child"))
    {   int touch = atoi(v[3]), block = atoi(v[4]); HMODULE m; HANDLE r, q; volatile DWORD s = 0; char ev[40]; FILE *f;
        HANDLE fh; static BYTE hd[4096]; DWORD rd; IMAGE_NT_HEADERS *nt; DWORD base, i; IMAGE_SECTION_HEADER *sh;
        fh = CreateFileA(v[2], GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0); ReadFile(fh, hd, 4096, &rd, 0); CloseHandle(fh);
        nt = (IMAGE_NT_HEADERS *)(hd + ((IMAGE_DOS_HEADER *)hd)->e_lfanew); base = nt->OptionalHeader.ImageBase;
        if (block) VirtualAlloc((void *)base, 65536, MEM_RESERVE, PAGE_NOACCESS);
        r = OpenSemaphoreA(SEMAPHORE_ALL_ACCESS, 0, "imgcready"); q = OpenEventA(EVENT_ALL_ACCESS, 0, "imgcquit"); 
        m = LoadLibraryExA(v[2], 0, touch & 4 ? DONT_RESOLVE_DLL_REFERENCES : 0);
        if (m && (touch & 3)) { sh = IMAGE_FIRST_SECTION(nt); for (i = 0; i < nt->FileHeader.NumberOfSections; i++) { DWORD a, e = sh[i].Misc.VirtualSize;
            for (a = 0; a < e; a += 4096) { volatile DWORD *p = (DWORD *)((char *)m + sh[i].VirtualAddress + a); s += *p; if ((touch & 2) && (sh[i].Characteristics & IMAGE_SCN_MEM_WRITE)) *p = s; } } }
        f = fopen("C:\\IMGCH.TXT", "a"); fprintf(f, "child %08lx: module %08lx (wanted %08lx) error %lu\n", GetCurrentProcessId(), (DWORD)m, base, m ? 0 : GetLastError()); fclose(f);
        ReleaseSemaphore(r, 1, 0); WaitForSingleObject(q, 60000); return 0; }
    else {
    FILE *o = fopen(v[1], "w"); int n = atoi(v[3]), i; HANDLE r = CreateSemaphoreA(0, 0, 100, "imgcready"), q = CreateEventA(0, TRUE, FALSE, "imgcquit"), p[32]; char me[260], cl[600], w[40];
    DeleteFileA("C:\\IMGCH.TXT"); GetModuleFileNameA(0, me, 260); ctr("VMM\\cpgCommit"); show(o, "before"); show(o, "before (again)");
    for (i = 0; i < n; i++) { STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
        wsprintfA(cl, "\"%s\" child \"%s\" %s %s", me, v[2], c > 4 ? v[4] : "0", c > 5 ? v[5] : "0");
        if (!CreateProcessA(me, cl, 0, 0, 0, 0, 0, 0, &si, &pi)) { fprintf(o, "no process: %lu\n", GetLastError()); break; }
        CloseHandle(pi.hThread); p[i] = pi.hProcess; WaitForSingleObject(r, 40000); wsprintfA(w, "%d process(es)", i + 1); show(o, w); }
    SetEvent(q); for (n = i, i = 0; i < n; i++) WaitForSingleObject(p[i], 10000); show(o, "all ended");
    {   FILE *f = fopen("C:\\IMGCH.TXT", "r"); while (f && fgets(cl, 600, f)) fputs(cl, o); } fclose(o); return 0; } }
