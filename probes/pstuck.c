/* pstuck.c: why does a process stay after TerminateProcess? `PSTUCK.EXE <pid hex> <log>` prints the Windows 98 process
 * database flags (PDB+20h: 10000000h = terminating), the thread count, and for each thread its TDB flags, suspend state,
 * EIP/ESP (GetThreadContext), the module holding EIP and 48 stack dwords with the modules they point into. GUI program. */
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
typedef HANDLE (WINAPI *OT)(DWORD, BOOL, DWORD);
static FILE *lg;
static void modname(DWORD pid, DWORD a, char *out)
{
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid); MODULEENTRY32 m; m.dwSize = sizeof(m);
    strcpy(out, "?");
    if (s == INVALID_HANDLE_VALUE) return;
    if (Module32First(s, &m)) do {
        if (a >= (DWORD)m.modBaseAddr && a < (DWORD)m.modBaseAddr + m.modBaseSize) { sprintf(out, "%s+%lx", m.szModule, a - (DWORD)m.modBaseAddr); break; }
    } while (Module32Next(s, &m));
    CloseHandle(s);
}
int WINAPI WinMain(HINSTANCE a, HINSTANCE b, LPSTR c, int d)
{
    DWORD pid = strtoul(c, &c, 16), obf, *pdb; BYTE *mypdb; HANDLE s; THREADENTRY32 t; char mn[200];
    OT ot = (OT)(void *)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), "OpenThread");
    while (*c == ' ') c++;
    lg = fopen(*c ? c : "C:\\PSTUCK.TXT", "w"); if (!lg) return 1;
    __asm__ volatile("movl %%fs:0x30, %0" : "=r"(mypdb));
    obf = (DWORD)mypdb ^ GetCurrentProcessId();
    pdb = (DWORD *)(pid ^ obf);
    fprintf(lg, "pid %08lx pdb %p OpenThread %p\n", pid, (void *)pdb, (void *)ot);
    if (!IsBadReadPtr(pdb, 0x60)) { int i; fprintf(lg, "PDB:"); for (i = 0; i < 0x18; i++) fprintf(lg, " %08lx", pdb[i]); fprintf(lg, "\nflags (PDB+20h) %08lx terminating %d\n", pdb[8], !!(pdb[8] & 0x10000000)); }
    s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0); t.dwSize = sizeof(t);
    if (Thread32First(s, &t)) do {
        HANDLE h; CONTEXT cx; DWORD sc, *tdb; int i;
        if (t.th32OwnerProcessID != pid) continue;
        tdb = (DWORD *)(t.th32ThreadID ^ obf);
        fprintf(lg, "thread %08lx tdb %p", t.th32ThreadID, (void *)tdb);
        if (!IsBadReadPtr(tdb, 0x80)) { fprintf(lg, "\n TDB:"); for (i = 0; i < 0x20; i++) fprintf(lg, " %08lx", tdb[i]); }
        h = ot ? ot(THREAD_ALL_ACCESS, FALSE, t.th32ThreadID) : NULL;
        fprintf(lg, "\n handle %p", h);
        if (!h) { fprintf(lg, " err %lu\n", GetLastError()); continue; }
        sc = SuspendThread(h); fprintf(lg, " suspend count before %ld", (long)sc);
        cx.ContextFlags = CONTEXT_FULL;
        if (GetThreadContext(h, &cx)) {
            DWORD st[48]; DWORD n = 0; HANDLE ph = OpenProcess(PROCESS_VM_READ, FALSE, pid);
            modname(pid, cx.Eip, mn);
            fprintf(lg, "\n EIP %08lx (%s) ESP %08lx EBP %08lx EAX %08lx ECX %08lx EDX %08lx CS %04lx\n", cx.Eip, mn, cx.Esp, cx.Ebp, cx.Eax, cx.Ecx, cx.Edx, cx.SegCs);
            if (ph && ReadProcessMemory(ph, (void *)cx.Esp, st, sizeof(st), &n))
                for (i = 0; i < (int)(n / 4); i++) { modname(pid, st[i], mn); if (strcmp(mn, "?")) fprintf(lg, "  [esp+%02x] %08lx %s\n", i * 4, st[i], mn); }
            else fprintf(lg, "  stack read failed %lu\n", GetLastError());
            if (ph) CloseHandle(ph);
        } else fprintf(lg, " GetThreadContext failed %lu\n", GetLastError());
        if (sc != (DWORD)-1) ResumeThread(h);
        CloseHandle(h);
    } while (Thread32Next(s, &t));
    fprintf(lg, "done\n"); fclose(lg); return 0;
}
