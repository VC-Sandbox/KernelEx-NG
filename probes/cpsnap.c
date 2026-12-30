/* cpsnap.c - walk the steps Crashpad's handler takes to snapshot another process (W1/W2 probe), through kexnt.dll's
 * exports, against a running NT program (e.g. Chrome's browser), and log each step's result.
 * usage: CPSNAP <pid as Toolhelp shows it, hex> <log>
 * Steps (crashpad util/win/process_info.cc, snapshot/win/process_reader_win.cc): NtQueryInformationProcess(
 * ProcessBasicInformation) -> PEB; ReadProcessMemory PEB, ProcessParameters, CommandLine, Ldr; walk the Ldr
 * InLoadOrder list; VirtualQueryEx from 0 to 4 GB (must end with ERROR_INVALID_PARAMETER); NtQuerySystemInformation(
 * SystemProcessInformation) -> the process and its threads; per thread NtOpenThread, SuspendThread,
 * GetThreadContext, NtQueryInformationThread(ThreadBasicInformation) -> TEB -> TIB stack range, ResumeThread.
 * Windows 95 program; KernelEx not needed for the probe itself. */
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *T_NQIP)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *T_NQSI)(ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *T_NOT)(PHANDLE, ACCESS_MASK, PVOID, PVOID);
typedef NTSTATUS (WINAPI *T_NQIT)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef SIZE_T (WINAPI *T_VQE)(HANDLE, LPCVOID, PMEMORY_BASIC_INFORMATION, SIZE_T);
typedef BOOL (WINAPI *T_RPM)(HANDLE, LPCVOID, LPVOID, SIZE_T, SIZE_T *);
typedef BOOL (WINAPI *T_GTC)(HANDLE, LPCONTEXT);
typedef DWORD (WINAPI *T_GPI)(HANDLE);
typedef NTSTATUS (WINAPI *T_NSP)(HANDLE);
static T_NQIP pNQIP; static T_NQSI pNQSI; static T_NOT pNOT; static T_NQIT pNQIT; static T_VQE pVQE; static T_RPM pRPM;
static T_GTC pGTC; static T_GPI pGPI; static T_NSP pNSP, pNRP;
static FILE *o;

static BOOL rd(HANDLE p, DWORD a, void *b, DWORD n) { SIZE_T g = 0; return pRPM(p, (LPCVOID)a, b, n, &g) && g == n; }

int main(int argc, char **argv)
{
    HMODULE k = LoadLibraryA("kexnt.dll"); HANDLE p; DWORD pid, peb[0x20], prm[0x20], ldr[0x0C], pbi[6], st, ret = 0;
    if (argc < 3 || !k || !(o = fopen(argv[2], "a"))) return 1;
#define R(v, n) (*(FARPROC *)&v = GetProcAddress(k, n))
    R(pNQIP, "NtQueryInformationProcess"); R(pNQSI, "NtQuerySystemInformation"); R(pNOT, "NtOpenThread");
    R(pNQIT, "NtQueryInformationThread"); R(pVQE, "VirtualQueryEx"); R(pRPM, "ReadProcessMemory"); R(pGTC, "GetThreadContext");
    R(pGPI, "GetProcessId"); R(pNSP, "NtSuspendProcess"); R(pNRP, "NtResumeProcess");
    if (!pRPM) pRPM = (T_RPM)GetProcAddress(GetModuleHandleA("kernel32.dll"), "ReadProcessMemory");
    if (!pVQE) pVQE = (T_VQE)GetProcAddress(GetModuleHandleA("kernel32.dll"), "VirtualQueryEx");
    if (!pGTC) pGTC = (T_GTC)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetThreadContext");
    fprintf(o, "cpsnap %s: exports NQIP %d NQSI %d NOT %d NQIT %d GPI %d NSP %d NRP %d\n", argv[1], !!pNQIP, !!pNQSI, !!pNOT,
            !!pNQIT, !!pGPI, !!pNSP, !!pNRP);
    pid = strtoul(argv[1], NULL, 16);
    if (!(p = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid))) { fprintf(o, "  OpenProcess error %lu\n", GetLastError()); return 2; }
    if (pNSP) fprintf(o, "  NtSuspendProcess %08lx\n", (DWORD)pNSP(p));
    st = pNQIP ? pNQIP(p, 0, pbi, sizeof(pbi), &ret) : 0xFFFFFFFF;
    fprintf(o, "  ProcessBasicInformation st %08lx len %lu peb %08lx pid %08lx ppid %08lx; GetProcessId %08lx\n", st, ret, pbi[1],
            pbi[4], pbi[5], pGPI ? pGPI(p) : 0);
    if (!rd(p, pbi[1], peb, sizeof(peb))) fprintf(o, "  read PEB FAILED (error %lu)\n", GetLastError());
    else {
        WCHAR cl[260]; WORD len; DWORD buf, head, cur, n = 0;
        fprintf(o, "  PEB: ImageBase %08lx Ldr %08lx ProcessParameters %08lx\n", peb[2], peb[3], peb[4]);
        if (!rd(p, peb[4], prm, sizeof(prm))) fprintf(o, "  read ProcessParameters FAILED\n");
        else {
            len = (WORD)prm[0x40 / 4]; buf = prm[0x44 / 4];
            memset(cl, 0, sizeof(cl));
            fprintf(o, "  CommandLine len %u buf %08lx read %d: %.60ls\n", len, buf,
                    rd(p, buf, cl, len < sizeof(cl) - 2 ? len : sizeof(cl) - 2), cl);
        }
        if (!rd(p, peb[3], ldr, sizeof(ldr))) fprintf(o, "  read Ldr FAILED\n");
        else {
            head = peb[3] + 0x0C; cur = ldr[3];
            while (cur && cur != head && n < 500) {
                DWORD e[0x12]; WCHAR nm[80];
                if (!rd(p, cur, e, sizeof(e))) { fprintf(o, "  Ldr entry %08lx unreadable\n", cur); break; }
                if (n < 3) { memset(nm, 0, sizeof(nm)); rd(p, e[0x28 / 4], nm, (e[0x24 / 4] & 0xFFFF) < 158 ? (e[0x24 / 4] & 0xFFFF) : 158);
                             fprintf(o, "  module %08lx size %08lx %.50ls\n", e[0x18 / 4], e[0x20 / 4], nm); }
                n++; cur = e[0];
            }
            fprintf(o, "  Ldr InLoadOrder modules: %lu\n", n);
        }
    }
    {   MEMORY_BASIC_INFORMATION m; DWORD a = 0, n = 0, err = 0; unsigned __int64 aa = 0;
        for (;;) {
            if (!pVQE(p, (LPCVOID)a, &m, sizeof(m))) { err = GetLastError(); break; }
            n++; if (!m.RegionSize) { err = 0xFFFF; break; }
            aa = (unsigned __int64)a + m.RegionSize; if (aa > 0xFFFFFFFFULL) break; a = (DWORD)aa;
        }
        fprintf(o, "  VirtualQueryEx walk: %lu regions, stopped at %08lx error %lu (crashpad needs 87)\n", n, a, err);
    }
    {   static BYTE b[1 << 18]; ULONG got = 0; DWORD off = 0, myid = pGPI ? pGPI(p) : pbi[4], th = 0, ok = 0;
        st = pNQSI ? pNQSI(5, b, sizeof(b), &got) : 0xFFFFFFFF;
        fprintf(o, "  SystemProcessInformation st %08lx size %lu\n", st, got);
        if (!st) for (;;) {
            DWORD *e = (DWORD *)(b + off), i;
            if (e[0x44 / 4] == myid) {
                DWORD nt = e[1];
                fprintf(o, "  process %08lx found: %lu threads\n", myid, nt);
                for (i = 0; i < nt; i++) {
                    DWORD *t = (DWORD *)(b + off + 0xB8 + i * 0x40); DWORD cid[2] = { t[0x20 / 4], t[0x24 / 4] }, oa[6] = { 24, 0, 0, 0, 0, 0 };
                    HANDLE h = NULL; NTSTATUS s2 = pNOT ? pNOT(&h, 0x1FFFFF, oa, cid) : -1; CONTEXT c; DWORD tbi[7], tib[3], sc;
                    th++;
                    if (s2) { if (i < 4) fprintf(o, "    thread %08lx NtOpenThread %08lx\n", cid[1], (DWORD)s2); continue; }
                    sc = SuspendThread(h); c.ContextFlags = CONTEXT_FULL;
                    {   BOOL gc = pGTC(h, &c); NTSTATUS s3 = pNQIT ? pNQIT(h, 0, tbi, sizeof(tbi), NULL) : -1; BOOL tr = !s3 && rd(p, tbi[1], tib, sizeof(tib));
                        if (gc && !s3 && tr) ok++;
                        if (i < 4 || !(gc && !s3 && tr))
                            fprintf(o, "    thread %08lx suspend %lu ctx %d eip %08lx | TBI st %08lx teb %08lx | TIB %d stack %08lx-%08lx\n", cid[1], sc, gc,
                                    gc ? c.Eip : 0, (DWORD)s3, tbi[1], tr, tr ? tib[2] : 0, tr ? tib[1] : 0);
                    }
                    ResumeThread(h); CloseHandle(h);
                }
                fprintf(o, "  threads fully read: %lu of %lu\n", ok, th);
                break;
            }
            if (!e[0]) { fprintf(o, "  process %08lx NOT in SystemProcessInformation\n", myid); break; }
            off += e[0];
        }
    }
    if (pNRP) fprintf(o, "  NtResumeProcess %08lx\n", (DWORD)pNRP(p));
    fclose(o); return 0;
}
