/* childpol.c: M5 - the creation attributes Chromium's broker passes, as kexnt honours them with
 * KexNG\SandboxEnforce=1: PROC_THREAD_ATTRIBUTE_JOB_LIST (the child is in the job before it runs) and
 * PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY (the child's CreateProcess fails with ERROR_CHILD_PROCESS_BLOCKED, 367).
 * Subsystem 6.0.   usage: CHILDPOL <log>   CHILDPOL <log> off   (SandboxEnforce=0: attributes ignored as before) */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <string.h>

static FILE *lg; static int pass, failn;
static void check_(const char *w, int ok, DWORD a, DWORD b) { fprintf(lg, "%s %-70s (%08lx %08lx)\n", ok ? "PASS" : "FAIL", w, a, b); if (ok) pass++; else failn++; fflush(lg); }
#define check(w, expr, a, b) do { int ok_ = (expr); check_(w, ok_, (DWORD)(a), (DWORD)(b)); } while (0)
static WCHAR me[MAX_PATH];

/* child: try to start "noop" children with W and A; exit code = first error (0 = both started) */
static int child_spawn(void)
{
    WCHAR cmd[MAX_PATH + 16]; char cmda[MAX_PATH + 16]; STARTUPINFOW s = { sizeof(s) }; STARTUPINFOA sa = { sizeof(sa) };
    PROCESS_INFORMATION pi; DWORD e1 = 0, e2 = 0;
    swprintf(cmd, MAX_PATH + 16, L"\"%ls\" noop", me);
    if (CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &s, &pi)) { WaitForSingleObject(pi.hProcess, 10000); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
    else e1 = GetLastError();
    WideCharToMultiByte(CP_ACP, 0, cmd, -1, cmda, sizeof(cmda), NULL, NULL);
    if (CreateProcessA(NULL, cmda, NULL, NULL, FALSE, 0, NULL, NULL, &sa, &pi)) { WaitForSingleObject(pi.hProcess, 10000); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
    else e2 = GetLastError();
    if (e1 != e2) return 0x7000 + (int)e1;    /* W and A disagree */
    return (int)e1;
}

/* start this program with arg and up to two attributes; returns TRUE and pi, or FALSE with the error set */
static BOOL start(const WCHAR *arg, HANDLE job, int use_cp, DWORD cpflags, PROCESS_INFORMATION *pi)
{
    WCHAR cmd[MAX_PATH + 32]; STARTUPINFOEXW sx; SIZE_T sz = 0; BOOL r; DWORD e; int n = (job ? 1 : 0) + (use_cp ? 1 : 0);
    static HANDLE jl[1]; static DWORD cpv;
    memset(&sx, 0, sizeof(sx)); sx.StartupInfo.cb = sizeof(sx);
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" %ls", me, arg);
    if (n) {
        InitializeProcThreadAttributeList(NULL, n, 0, &sz);
        sx.lpAttributeList = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, sz);
        if (!InitializeProcThreadAttributeList(sx.lpAttributeList, n, 0, &sz)) return FALSE;
        if (job) { jl[0] = job; UpdateProcThreadAttribute(sx.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST, jl, sizeof(jl), NULL, NULL); }
        if (use_cp) { cpv = cpflags; UpdateProcThreadAttribute(sx.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, &cpv, sizeof(cpv), NULL, NULL); }
    }
    r = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, n ? EXTENDED_STARTUPINFO_PRESENT : 0, NULL, NULL, &sx.StartupInfo, pi);
    e = GetLastError();
    if (n) { DeleteProcThreadAttributeList(sx.lpAttributeList); HeapFree(GetProcessHeap(), 0, sx.lpAttributeList); }
    SetLastError(e);
    return r;
}
static DWORD run_code(const WCHAR *arg, int use_cp, DWORD cpflags, BOOL *ok)
{
    PROCESS_INFORMATION pi; DWORD c = 0xFFFFFFFF;
    *ok = start(arg, NULL, use_cp, cpflags, &pi);
    if (!*ok) return GetLastError();
    WaitForSingleObject(pi.hProcess, 30000); GetExitCodeProcess(pi.hProcess, &c);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return c;
}

int wmain(int argc, WCHAR **argv)
{
    HANDLE job; JOBOBJECT_EXTENDED_LIMIT_INFORMATION li; PROCESS_INFORMATION pi; BOOL b, in; DWORD c, e; int off;
    GetModuleFileNameW(NULL, me, MAX_PATH);
    if (argc >= 2 && !wcscmp(argv[1], L"noop")) return 0;
    if (argc >= 2 && !wcscmp(argv[1], L"spawn")) return child_spawn();
    if (argc >= 2 && !wcscmp(argv[1], L"sleep")) { Sleep(60000); return 5; }
    if (argc < 2 || !(lg = _wfopen(argv[1], L"w"))) return 2;
    off = argc > 2 && !wcscmp(argv[2], L"off");

    job = CreateJobObjectW(NULL, NULL);
    memset(&li, 0, sizeof(li)); li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    b = SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof(li));
    check("job created, kill on close", job && b, (DWORD)(ULONG_PTR)job, b);
    b = start(L"sleep", job, 0, 0, &pi);
    check("CreateProcess with PROC_THREAD_ATTRIBUTE_JOB_LIST", b, b, GetLastError());
    if (b) {
        in = FALSE; IsProcessInJob(pi.hProcess, job, &in);
        if (off) check("SandboxEnforce=0: job list ignored as before (child not in job)", !in, in, 0);
        else check("child is in the job without AssignProcessToJobObject", in, in, 0);
        if (!off) {
            b = TerminateJobObject(job, 9);
            c = WaitForSingleObject(pi.hProcess, 10000);
            GetExitCodeProcess(pi.hProcess, &e);
            check("TerminateJobObject ends it (exit code 9)", b && c == WAIT_OBJECT_0 && e == 9, c, e);
        } else { TerminateProcess(pi.hProcess, 0); WaitForSingleObject(pi.hProcess, 10000); }
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
    b = start(L"sleep", (HANDLE)(ULONG_PTR)0x7FF0, 0, 0, &pi); e = GetLastError();
    if (off) { check("SandboxEnforce=0: invalid job handle ignored as before", b, b, e); if (b) { TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); } }
    else check("job list with an invalid handle: CreateProcess fails (ERROR_INVALID_HANDLE)", !b && e == ERROR_INVALID_HANDLE, b, e);
    CloseHandle(job);

    c = run_code(L"spawn", 0, 0, &b);
    check("child without the policy: may start processes", b && c == 0, b, c);
    c = run_code(L"spawn", 1, PROCESS_CREATION_CHILD_PROCESS_RESTRICTED, &b);
    if (off) check("SandboxEnforce=0: child process policy ignored as before", b && c == 0, b, c);
    else check("CHILD_PROCESS_RESTRICTED: child's CreateProcessW/A -> ERROR_CHILD_PROCESS_BLOCKED", b && c == ERROR_CHILD_PROCESS_BLOCKED, b, c);
    if (!off) {
        c = run_code(L"spawn", 1, PROCESS_CREATION_CHILD_PROCESS_RESTRICTED_UNLESS_SECURE, &b);
        check("RESTRICTED_UNLESS_SECURE (no secure processes here): blocked", b && c == ERROR_CHILD_PROCESS_BLOCKED, b, c);
        c = run_code(L"spawn", 1, PROCESS_CREATION_CHILD_PROCESS_OVERRIDE, &b);
        check("OVERRIDE: may start processes", b && c == 0, b, c);
        c = run_code(L"spawn", 0, 0, &b);
        check("next child without the policy (reused ids): may start processes", b && c == 0, b, c);
    }
    fprintf(lg, "%d passed, %d failed\n", pass, failn);
    fclose(lg);
    return failn ? 1 : 0;
}
