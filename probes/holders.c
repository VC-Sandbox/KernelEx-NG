/* build as a plain Windows 98 program (subsystem 4.0) so kexnt does not take it: fs:[30h] must be the PDB */
/* HOLDERS <out>: for every listed process, which processes' handle tables (PDB+44h) name its process object (PDB) */
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
static DWORD obf(void) { DWORD pdb; __asm__ volatile("movl %%fs:0x30, %0" : "=r"(pdb)); return pdb ^ GetCurrentProcessId(); }
int main(int argc, char **argv)
{
    FILE *f = fopen(argv[1], "w"); HANDLE s; PROCESSENTRY32 pe; DWORD pid[256], pdb[256], o = obf(); char name[256][64]; int n = 0, i, j;
    s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); pe.dwSize = sizeof(pe);
    if (Process32First(s, &pe)) do { if (n < 256) { char *b = strrchr(pe.szExeFile, '\\'); pid[n] = pe.th32ProcessID; pdb[n] = pe.th32ProcessID ^ o; lstrcpynA(name[n], b ? b + 1 : pe.szExeFile, 64); fprintf(f, "%08lx pdb %08lx thr %lu %s\n", pid[n], pdb[n], pe.cntThreads, name[n]); n++; } } while (Process32Next(s, &pe));
    CloseHandle(s);
    for (i = 0; i < n; i++) {                       /* holder i */
        DWORD *t, cnt, k; BYTE *p = (BYTE *)(ULONG_PTR)pdb[i];
        if (IsBadReadPtr(p + 0x44, 4) || !(t = *(DWORD **)(p + 0x44)) || IsBadReadPtr(t, 4)) { fprintf(f, "  %s: handle table unreadable\n", name[i]); continue; }
        cnt = t[0]; if (cnt > 4096 || IsBadReadPtr(t, 4 + 8 * cnt)) { fprintf(f, "  %s: bad table %lu\n", name[i], cnt); continue; }
        for (k = 0; k < cnt; k++) { DWORD obj = t[2 + 2 * k]; if (!obj) continue;
            for (j = 0; j < n; j++) if (j != i && obj == pdb[j]) fprintf(f, "  %08lx %-14s holds handle %04lx (flags %08lx) -> %08lx %s\n", pid[i], name[i], (k + 1) * 4, t[1 + 2 * k], pid[j], name[j]); }
    }
    fclose(f); return 0;
}
