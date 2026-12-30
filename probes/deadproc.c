/* deadproc.c [kexnt.dll] - which functions fault in the caller when the process or thread they are given has ended.
 * Each call runs in a child of its own ("deadproc run N dll"). Log C:\DEADPROC.LOG: result, error, or FAULT with its address */
#include <windows.h>
#include <stdio.h>
#include <string.h>
static const char *const T[] = {"VirtualQueryEx", "VirtualProtectEx", "ReadProcessMemory", "WriteProcessMemory", "VirtualAllocEx", "VirtualFreeEx", "GetExitCodeProcess",
    "CreateRemoteThread", "GetPriorityClass", "FlushInstructionCache", "DuplicateHandle", "TerminateProcess", "GetThreadContext", "SetThreadContext", "SuspendThread",
    "ResumeThread", "GetExitCodeThread", "GetThreadPriority", "SetThreadPriority", "TerminateThread", "SetThreadAffinityMask", "GetProcessWorkingSetSize", "GetProcessTimes", "NtQueryVirtualMemory" };
#define NT_ (int)(sizeof(T) / sizeof(T[0]))
static char who[80]; static int part;
static void out(const char *s) { FILE *f = fopen("C:\\DEADPROC.LOG", "a"); if (f) { fputs(s, f); fclose(f); } }
static LONG WINAPI flt(EXCEPTION_POINTERS *e)
{
    char b[200]; sprintf(b, "%-26s FAULT %08lx at %08lx, address %08lx (part %d)\n", who, e->ExceptionRecord->ExceptionCode, (DWORD)e->ExceptionRecord->ExceptionAddress, (DWORD)e->ExceptionRecord->ExceptionInformation[1], part);
    out(b); return EXCEPTION_EXECUTE_HANDLER;
}
static DWORD WINAPI thr(LPVOID p) { return 5; }
static int run(int n, const char *dll)
{
    HMODULE k = LoadLibraryA(dll), t; FARPROC f; STARTUPINFOA si; PROCESS_INFORMATION pi; char c[] = "C:\\WINDOWS\\NOTEPAD.EXE", b[400]; DWORD r[3] = {0, 0, 0}, e[3] = {0, 0, 0}, id, x[80]; HANDLE own, h2;
    void (WINAPI *patch)(void); int i, native = !lstrcmpiA(dll, "KERNEL32.DLL");
    sprintf(who, "%s%s", native ? "" : "kexnt ", T[n]);
    if (!native && (*(FARPROC *)&patch = GetProcAddress(k, "KexPatchNtModules")) != NULL) patch();
    if (!(f = GetProcAddress(k, T[n]))) { sprintf(b, "%-26s not there\n", who); out(b); return 0; }
    (void)t; ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si); ZeroMemory(x, sizeof(x));
    if (!CreateProcessA(NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 2;
    WaitForInputIdle(pi.hProcess, 10000); TerminateProcess(pi.hProcess, 7); WaitForSingleObject(pi.hProcess, 10000); Sleep(300);
    own = CreateThread(NULL, 0, thr, NULL, 0, &id); WaitForSingleObject(own, 5000); Sleep(100);
    SetUnhandledExceptionFilter(flt);
#define F(ret, args) ((ret (WINAPI *) args)(void *)f)
    for (i = 0; i < 2; i++) {
        HANDLE p = pi.hProcess, h = i ? own : pi.hThread; part = i; SetLastError(0);
        switch (n) {
        case 0: r[i] = F(DWORD, (HANDLE, LPCVOID, void *, DWORD))(p, (LPCVOID)0x400000, x, 28); break;
        case 1: r[i] = F(DWORD, (HANDLE, LPVOID, DWORD, DWORD, DWORD *))(p, (LPVOID)0x400000, 0x1000, PAGE_READWRITE, x); break;
        case 2: r[i] = F(DWORD, (HANDLE, LPCVOID, void *, DWORD, DWORD *))(p, (LPCVOID)0x400000, x, 16, x + 20); break;
        case 3: r[i] = F(DWORD, (HANDLE, LPVOID, const void *, DWORD, DWORD *))(p, (LPVOID)0x400000, x, 16, x + 20); break;
        case 4: r[i] = F(DWORD, (HANDLE, LPVOID, DWORD, DWORD, DWORD))(p, NULL, 0x10000, MEM_COMMIT, PAGE_READWRITE); break;
        case 5: r[i] = F(DWORD, (HANDLE, LPVOID, DWORD, DWORD))(p, (LPVOID)0x10000000, 0, MEM_RELEASE); break;
        case 6: case 16: r[i] = F(DWORD, (HANDLE, DWORD *))(n == 6 ? p : h, x); break;
        case 7: r[i] = F(DWORD, (HANDLE, void *, DWORD, void *, void *, DWORD, DWORD *))(p, NULL, 0, thr, NULL, 0, &id); break;
        case 8: r[i] = F(DWORD, (HANDLE))(p); break;
        case 9: r[i] = F(DWORD, (HANDLE, LPCVOID, DWORD))(p, (LPCVOID)0x400000, 16); break;
        case 10: r[i] = F(DWORD, (HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, BOOL, DWORD))(i ? p : GetCurrentProcess(), (HANDLE)4, i ? GetCurrentProcess() : p, &h2, 0, FALSE, DUPLICATE_SAME_ACCESS); break;
        case 11: r[i] = F(DWORD, (HANDLE, DWORD))(p, 3); break;
        case 12: case 13: x[0] = CONTEXT_FULL; r[i] = F(DWORD, (HANDLE, void *))(h, HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 2048)); break;
        case 14: case 15: case 17: r[i] = F(DWORD, (HANDLE))(h); break;
        case 18: case 20: r[i] = F(DWORD, (HANDLE, DWORD))(h, n == 20 ? 1 : 0); break;
        case 19: r[i] = F(DWORD, (HANDLE, DWORD))(h, 3); break;
        case 21: r[i] = F(DWORD, (HANDLE, DWORD *, DWORD *))(p, x, x + 1); break;
        case 22: r[i] = F(DWORD, (HANDLE, DWORD *, DWORD *, DWORD *, DWORD *))(p, x, x + 2, x + 4, x + 6); break;
        case 23: r[i] = F(DWORD, (HANDLE, LPCVOID, DWORD, void *, DWORD, DWORD *))(p, (LPCVOID)0x400000, 0, x, 28, x + 20); break;
        }
        e[i] = GetLastError();
    }
    sprintf(b, "%-26s %08lx error %lu | %08lx error %lu\n", who, r[0], e[0], r[1], e[1]); out(b); return 0;
}
int main(int argc, char **argv)
{
    char s[MAX_PATH], c[600]; int i, d; const char *dll[2]; STARTUPINFOA si; PROCESS_INFORMATION pi;
    if (argc > 3 && !strcmp(argv[1], "run")) return run(atoi(argv[2]), argv[3]);
    dll[0] = "KERNEL32.DLL"; dll[1] = argc > 1 ? argv[1] : NULL; GetModuleFileNameA(NULL, s, MAX_PATH); DeleteFileA("C:\\DEADPROC.LOG");
    for (d = 0; d < 2; d++) for (i = 0; i < NT_ && dll[d]; i++) {
        if (!d && i == 10) { out("DuplicateHandle            left out: Windows' own hangs in a dead process, for good (kexnt's refuses)\n"); continue; }
        ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si); sprintf(c, "\"%s\" run %d %s", s, i, dll[d]);
        if (!CreateProcessA(NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) continue;
        if (WaitForSingleObject(pi.hProcess, 20000) != WAIT_OBJECT_0) { sprintf(c, "%s: DID NOT COME BACK\n", T[i]); out(c); TerminateProcess(pi.hProcess, 1); }
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
    out("done\n"); return 0;
}
