/* jobui.c: M5 / S5b - job limits and UI restrictions as kexnt enforces them with KexNG\SandboxEnforce=1, the way
 * Chromium 159 sets them for a sandboxed process: KILL_ON_JOB_CLOSE | ACTIVE_PROCESS (1), UI restrictions 0xFF, a
 * completion port for job messages, the child put into the job with PROC_THREAD_ATTRIBUTE_JOB_LIST.
 * The child checks each restriction against a window, clipboard text and a global atom of the parent (outside the
 * job). ExitWindowsEx is not called (if it were not refused, the machine would log off). Two children fault on purpose
 * in a job with DIE_ON_UNHANDLED_EXCEPTION: they must end without Windows 98's fault box. Subsystem 6.0.
 * usage: JOBUI <log>      JOBUI <log> off  (SandboxEnforce=0: nothing restricted, as before) */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <string.h>

static FILE *lg; static int pass, failn;
static void check_(const char *w, int ok, DWORD a, DWORD b) { fprintf(lg, "%s %-72s (%08lx %08lx)\n", ok ? "PASS" : "FAIL", w, a, b); if (ok) pass++; else failn++; fflush(lg); }
#define check(w, expr, a, b) do { int ok_ = (expr); check_(w, ok_, (DWORD)(a), (DWORD)(b)); } while (0)
static WCHAR me[MAX_PATH];
static HWND g_found; static int g_own_seen;
static HWND g_own;
static BOOL CALLBACK enum_cb(HWND w, LPARAM lp) { if (w == (HWND)lp) g_found = w; if (w == g_own) g_own_seen = 1; return TRUE; }
static LRESULT CALLBACK wp(HWND w, UINT m, WPARAM a, LPARAM b) { if (m == WM_USER + 7) return 0x1234; return DefWindowProcW(w, m, a, b); }
static HWND make_window(const WCHAR *cls, const WCHAR *title)
{
    WNDCLASSW wc; memset(&wc, 0, sizeof(wc)); wc.lpfnWndProc = wp; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = cls;
    RegisterClassW(&wc);
    return CreateWindowW(cls, title, WS_OVERLAPPED, 0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);
}

/* ---- child: inside the job */
static int child_ui(HWND pw, const WCHAR *log, int off)
{
    DWORD e, r; BOOL b; HANDLE h; ATOM at; WCHAR cmd[MAX_PATH + 16]; STARTUPINFOW si = { sizeof(si) }; PROCESS_INFORMATION pi;
    HANDLE done = OpenEventA(EVENT_MODIFY_STATE, FALSE, "KXJOBUI_DONE"), end = OpenEventA(SYNCHRONIZE, FALSE, "KXJOBUI_END");
    DWORD_PTR res;
    if (!(lg = _wfopen(log, L"w"))) return 99;
    g_own = make_window(L"KxJobUiChild", L"KxJobUiChild");
    check("child: own window created", g_own != NULL, (DWORD)(ULONG_PTR)g_own, GetLastError());
    check("child: SendMessageW to its own window works", SendMessageW(g_own, WM_USER + 7, 0, 0) == 0x1234, 0, 0);
    SetLastError(0); b = IsWindow(pw); e = GetLastError();
    if (off) { check("off: IsWindow(parent's window) TRUE", b, b, e); }
    else check("HANDLES: IsWindow(parent's window) FALSE", !b, b, e);
    SetLastError(0); r = (DWORD)SendMessageW(pw, WM_USER + 7, 0, 0); e = GetLastError();
    if (off) check("off: SendMessageW to the parent's window answered", r == 0x1234, r, e);
    else check("HANDLES: SendMessageW to the parent's window -> 0, ERROR_INVALID_WINDOW_HANDLE", r == 0 && e == ERROR_INVALID_WINDOW_HANDLE, r, e);
    if (!off) {
        SetLastError(0); b = PostMessageW(pw, WM_NULL, 0, 0); e = GetLastError();
        check("HANDLES: PostMessageW to it -> FALSE, ERROR_INVALID_WINDOW_HANDLE", !b && e == ERROR_INVALID_WINDOW_HANDLE, b, e);
        SetLastError(0); r = (DWORD)SendMessageTimeoutW(pw, WM_NULL, 0, 0, SMTO_ABORTIFHUNG, 1000, &res); e = GetLastError();
        check("HANDLES: SendMessageTimeoutW to it -> 0", r == 0 && e == ERROR_INVALID_WINDOW_HANDLE, r, e);
        SetLastError(0); b = SetWindowTextW(pw, L"changed"); e = GetLastError();
        check("HANDLES: SetWindowTextW on it -> FALSE", !b && e == ERROR_INVALID_WINDOW_HANDLE, b, e);
        SetLastError(0); b = PostMessageW(HWND_BROADCAST, WM_NULL, 0, 0); e = GetLastError();
        check("HANDLES: PostMessageW(HWND_BROADCAST) refused", !b, b, e);
    }
    h = (HANDLE)FindWindowW(L"KxJobUiParent", NULL);
    if (off) check("off: FindWindowW finds the parent's window", (HWND)h == pw, (DWORD)(ULONG_PTR)h, 0);
    else check("HANDLES: FindWindowW does not find the parent's window", h == NULL, (DWORD)(ULONG_PTR)h, GetLastError());
    h = (HANDLE)FindWindowW(L"KxJobUiChild", NULL);
    check("FindWindowW finds the child's own window", (HWND)h == g_own, (DWORD)(ULONG_PTR)h, 0);
    g_found = NULL; g_own_seen = 0; EnumWindows(enum_cb, (LPARAM)pw);
    if (off) check("off: EnumWindows lists the parent's window", g_found == pw, (DWORD)(ULONG_PTR)g_found, 0);
    else check("HANDLES: EnumWindows skips the parent's window, lists its own", g_found == NULL && g_own_seen, (DWORD)(ULONG_PTR)g_found, g_own_seen);

    b = OpenClipboard(g_own);
    SetLastError(0); h = GetClipboardData(CF_TEXT); e = GetLastError();
    if (off) check("off: GetClipboardData reads the parent's text", h != NULL, (DWORD)(ULONG_PTR)h, e);
    else check("READCLIPBOARD: GetClipboardData -> NULL, ERROR_ACCESS_DENIED", h == NULL && e == ERROR_ACCESS_DENIED, (DWORD)(ULONG_PTR)h, e);
    if (!off) {
        HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, 8); if (g) { char *p = GlobalLock(g); strcpy(p, "child"); GlobalUnlock(g); }
        SetLastError(0); b = EmptyClipboard(); e = GetLastError();
        check("WRITECLIPBOARD: EmptyClipboard -> FALSE, ERROR_ACCESS_DENIED", !b && e == ERROR_ACCESS_DENIED, b, e);
        SetLastError(0); h = SetClipboardData(CF_TEXT, g); e = GetLastError();
        check("WRITECLIPBOARD: SetClipboardData -> NULL, ERROR_ACCESS_DENIED", h == NULL && e == ERROR_ACCESS_DENIED, (DWORD)(ULONG_PTR)h, e);
    }
    CloseClipboard();

    if (!off) {
        BOOL beep = FALSE;
        SetLastError(0); b = SystemParametersInfoW(SPI_GETBEEP, 0, &beep, 0);
        check("SYSTEMPARAMETERS: SPI_GETBEEP still answered", b, b, GetLastError());
        SetLastError(0); b = SystemParametersInfoW(SPI_SETBEEP, beep, NULL, 0); e = GetLastError();
        check("SYSTEMPARAMETERS: SystemParametersInfoW(SPI_SETBEEP) -> FALSE, ACCESS_DENIED", !b && e == ERROR_ACCESS_DENIED, b, e);
        SetLastError(0); b = SystemParametersInfoA(SPI_SETBEEP, beep, NULL, 0); e = GetLastError();
        check("SYSTEMPARAMETERS: SystemParametersInfoA(SPI_SETBEEP) -> FALSE, ACCESS_DENIED", !b && e == ERROR_ACCESS_DENIED, b, e);
        SetLastError(0); r = (DWORD)ChangeDisplaySettingsW(NULL, 0); e = GetLastError();
        check("DISPLAYSETTINGS: ChangeDisplaySettingsW -> DISP_CHANGE_FAILED", (LONG)r == DISP_CHANGE_FAILED && e == ERROR_ACCESS_DENIED, r, e);
        SetLastError(0); h = CreateDesktopW(L"KxJobUiDesk", NULL, NULL, 0, GENERIC_ALL, NULL); e = GetLastError();
        check("DESKTOP: CreateDesktopW -> NULL, ERROR_ACCESS_DENIED", h == NULL && e == ERROR_ACCESS_DENIED, (DWORD)(ULONG_PTR)h, e);
        SetLastError(0); b = SwitchDesktop(GetThreadDesktop(GetCurrentThreadId())); e = GetLastError();
        check("DESKTOP: SwitchDesktop -> FALSE, ERROR_ACCESS_DENIED", !b && e == ERROR_ACCESS_DENIED, b, e);
    }
    at = GlobalFindAtomA("KxJobUiParentAtom");
    if (off) check("off: the parent's global atom is visible", at != 0, at, 0);
    else check("GLOBALATOMS: the parent's global atom is not visible", at == 0, at, 0);
    at = GlobalAddAtomA("KxJobUiChildAtom");
    check("GlobalAddAtomA in the child works", at != 0, at, GetLastError());
    check("  and the child finds it again", GlobalFindAtomA("KxJobUiChildAtom") == at, GlobalFindAtomA("KxJobUiChildAtom"), at);
    {   WCHAR nm[64]; UINT n = GlobalGetAtomNameW(at, nm, 64);
        check("  GlobalGetAtomNameW gives its name", n && !wcscmp(nm, L"KxJobUiChildAtom"), n, 0); }

    swprintf(cmd, MAX_PATH + 16, L"\"%ls\" noop", me);
    SetLastError(0); b = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi); e = GetLastError();
    if (b) { WaitForSingleObject(pi.hProcess, 10000); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
    if (off) check("off: the child may start a process", b, b, e);
    else check("ACTIVE_PROCESS 1: the child's CreateProcess -> ERROR_NOT_ENOUGH_QUOTA", !b && e == ERROR_NOT_ENOUGH_QUOTA, b, e);
    fprintf(lg, "child %d passed, %d failed\n", pass, failn);
    fclose(lg);
    if (done) SetEvent(done);
    if (end) WaitForSingleObject(end, 30000);
    return failn;
}

static LONG WINAPI no_filter(PEXCEPTION_POINTERS ep) { return EXCEPTION_CONTINUE_SEARCH; }
/* a child that faults in a job with DIE_ON_UNHANDLED_EXCEPTION: ends by itself (no fault box); exit code */
static int die_case(const WCHAR *mode, DWORD *code)
{
    HANDLE j = CreateJobObjectW(NULL, NULL); JOBOBJECT_EXTENDED_LIMIT_INFORMATION li; STARTUPINFOEXW sx; SIZE_T sz = 0;
    PROCESS_INFORMATION pi; WCHAR cmd[MAX_PATH + 16]; static HANDLE jl[1]; DWORD w;
    memset(&li, 0, sizeof(li)); li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    SetInformationJobObject(j, JobObjectExtendedLimitInformation, &li, sizeof(li));
    memset(&sx, 0, sizeof(sx)); sx.StartupInfo.cb = sizeof(sx);
    InitializeProcThreadAttributeList(NULL, 1, 0, &sz);
    sx.lpAttributeList = HeapAlloc(GetProcessHeap(), 0, sz); InitializeProcThreadAttributeList(sx.lpAttributeList, 1, 0, &sz);
    jl[0] = j; UpdateProcThreadAttribute(sx.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST, jl, sizeof(jl), NULL, NULL);
    swprintf(cmd, MAX_PATH + 16, L"\"%ls\" %ls", me, mode);
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT, NULL, NULL, &sx.StartupInfo, &pi)) return -1;
    w = WaitForSingleObject(pi.hProcess, 15000);
    *code = 0; GetExitCodeProcess(pi.hProcess, code);
    if (w != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(j);
    return w == WAIT_OBJECT_0;
}
static HANDLE (WINAPI *p_cicp)(HANDLE, HANDLE, ULONG_PTR, DWORD);
static BOOL (WINAPI *p_gqcs)(HANDLE, LPDWORD, PULONG_PTR, LPOVERLAPPED *, DWORD);
static void pump(HANDLE h, DWORD ms)   /* wait for h while answering the child's messages */
{
    DWORD t0 = GetTickCount(); MSG m;
    for (;;) {
        DWORD left = ms - (GetTickCount() - t0);
        if ((int)left <= 0) return;
        if (MsgWaitForMultipleObjects(1, &h, FALSE, left, QS_ALLINPUT) == WAIT_OBJECT_0) return;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    }
}

int wmain(int argc, WCHAR **argv)
{
    HANDLE job, port, done, end; JOBOBJECT_EXTENDED_LIMIT_INFORMATION li; JOBOBJECT_BASIC_UI_RESTRICTIONS ui;
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT acp; PROCESS_INFORMATION pi, p2; STARTUPINFOEXW sx; SIZE_T sz = 0; HWND w;
    WCHAR cmd[MAX_PATH + 128], clog[MAX_PATH]; BOOL b; DWORD e, c, bytes, pid; ULONG_PTR key; LPOVERLAPPED ov; int off, n6 = 0, n7 = 0, n4 = 0, n3 = 0;
    ATOM pat; char line[256]; FILE *cf; static HANDLE jl[1];
    GetModuleFileNameW(NULL, me, MAX_PATH);
    if (argc >= 2 && !wcscmp(argv[1], L"noop")) return 0;
    if (argc >= 2 && !wcscmp(argv[1], L"fault")) { *(volatile int *)0 = 1; return 7; }
    if (argc >= 2 && !wcscmp(argv[1], L"faultf")) { SetUnhandledExceptionFilter(no_filter); *(volatile int *)0 = 1; return 7; }
    if (argc >= 5 && !wcscmp(argv[1], L"ui")) return child_ui((HWND)(ULONG_PTR)wcstoul(argv[2], NULL, 16), argv[3], !wcscmp(argv[4], L"1"));
    if (argc < 2 || !(lg = _wfopen(argv[1], L"w"))) return 2;
    off = argc > 2 && !wcscmp(argv[2], L"off");

    w = make_window(L"KxJobUiParent", L"KxJobUiParent");
    check("parent: window created", w != NULL, (DWORD)(ULONG_PTR)w, GetLastError());
    if (OpenClipboard(w)) { HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, 16); char *p = GlobalLock(g); strcpy(p, "parent text"); GlobalUnlock(g); EmptyClipboard(); SetClipboardData(CF_TEXT, g); CloseClipboard(); }
    pat = GlobalAddAtomA("KxJobUiParentAtom");
    check("parent: global atom added", pat != 0, pat, 0);
    done = CreateEventA(NULL, TRUE, FALSE, "KXJOBUI_DONE"); end = CreateEventA(NULL, TRUE, FALSE, "KXJOBUI_END");

    job = CreateJobObjectW(NULL, NULL);
    memset(&li, 0, sizeof(li));
    li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    li.BasicLimitInformation.ActiveProcessLimit = 1;
    b = SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof(li));
    check("job: limits as Chromium sets them (2408h, active 1)", b, b, GetLastError());
    ui.UIRestrictionsClass = 0xFF;
    b = SetInformationJobObject(job, JobObjectBasicUIRestrictions, &ui, sizeof(ui));
    check("job: UI restrictions FFh", b, b, GetLastError());
    {   /* kexnt's port functions, as kextest takes them (the KernelEx resolver gives Windows 98's stub to a program in
         * Default mode; Chromium has an NT profile) */
        HMODULE kx = LoadLibraryA("kexnt.dll");
        *(FARPROC *)&p_cicp = GetProcAddress(kx, "CreateIoCompletionPort"); *(FARPROC *)&p_gqcs = GetProcAddress(kx, "GetQueuedCompletionStatus");
    }
    SetLastError(0); port = p_cicp ? p_cicp(INVALID_HANDLE_VALUE, NULL, 0, 1) : NULL;
    fprintf(lg, "INFO CreateIoCompletionPort -> %p error %lu\n", (void *)port, GetLastError());
    acp.CompletionKey = (PVOID)0x5150; acp.CompletionPort = port;
    b = SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, &acp, sizeof(acp));
    check("job: completion port associated", port && b, (DWORD)(ULONG_PTR)port, b);

    swprintf(clog, MAX_PATH, L"%ls.child", argv[1]);
    swprintf(cmd, MAX_PATH + 128, L"\"%ls\" ui %lx \"%ls\" %d", me, (DWORD)(ULONG_PTR)w, clog, off);
    memset(&sx, 0, sizeof(sx)); sx.StartupInfo.cb = sizeof(sx);
    InitializeProcThreadAttributeList(NULL, 1, 0, &sz);
    sx.lpAttributeList = HeapAlloc(GetProcessHeap(), 0, sz); InitializeProcThreadAttributeList(sx.lpAttributeList, 1, 0, &sz);
    jl[0] = job; UpdateProcThreadAttribute(sx.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST, jl, sizeof(jl), NULL, NULL);
    b = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT, NULL, NULL, &sx.StartupInfo, &pi);
    check("child started in the job", b, b, GetLastError());
    if (!b) goto out;
    pump(done, 60000);

    {   STARTUPINFOW s2 = { sizeof(s2) }; swprintf(cmd, MAX_PATH + 128, L"\"%ls\" noop", me);
        b = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &s2, &p2);
        SetLastError(0); c = AssignProcessToJobObject(job, p2.hProcess); e = GetLastError();
        if (off) check("off: second process assigned (no limit before)", c, c, e);
        else {
            check("ACTIVE_PROCESS 1: assigning a second process -> ERROR_NOT_ENOUGH_QUOTA", !c && e == ERROR_NOT_ENOUGH_QUOTA, c, e);
            check("  and that process was ended", WaitForSingleObject(p2.hProcess, 5000) == WAIT_OBJECT_0, 0, 0);
        }
        TerminateProcess(p2.hProcess, 0); CloseHandle(p2.hThread); CloseHandle(p2.hProcess); }

    SetEvent(end);
    pump(pi.hProcess, 30000);
    GetExitCodeProcess(pi.hProcess, &c);
    check("child: its own checks all passed (exit code = failures)", c == 0, c, 0);
    pid = pi.dwProcessId;
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    check("GLOBALATOMS: the child's atom is not in the parent's table", off || GlobalFindAtomA("KxJobUiChildAtom") == 0, GlobalFindAtomA("KxJobUiChildAtom"), 0);

    if (!off) {
        while (p_gqcs && p_gqcs(port, &bytes, &key, &ov, 3000)) {
            fprintf(lg, "INFO port message %lu key %lx value %lx\n", bytes, (DWORD)key, (DWORD)(ULONG_PTR)ov);
            if (key != 0x5150) continue;
            if (bytes == 6 && (DWORD)(ULONG_PTR)ov == pid) n6++;
            if (bytes == 7 && (DWORD)(ULONG_PTR)ov == pid) n7++;
            if (bytes == 4) n4++;
            if (bytes == 3) n3++;
        }
        check("port: JOB_OBJECT_MSG_NEW_PROCESS for the child", n6 == 1, n6, pid);
        check("port: JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT for the refused second process", n3 >= 1, n3, 0);
        check("port: JOB_OBJECT_MSG_EXIT_PROCESS for the child", n7 == 1, n7, 0);
        check("port: JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO once", n4 == 1, n4, 0);
    }
    if (!off) {   /* (off: the child would sit behind Windows 98's fault box) */
        int r = die_case(L"faultf", &c);
        check("DIE_ON_UNHANDLED: faulting child with its own filter ends, exit code C0000005", r == 1 && c == 0xC0000005, r, c);
        r = die_case(L"fault", &c);
        check("DIE_ON_UNHANDLED: faulting child without a filter ends by itself (no fault box)", r == 1, r, c);
        fprintf(lg, "INFO   its exit code %08lx (NT: the exception code)\n", c);
    }
out:
    CloseHandle(job);
    if (pat) GlobalDeleteAtom(pat);
    if ((cf = _wfopen(clog, L"r"))) { while (fgets(line, sizeof(line), cf)) fprintf(lg, "  %s", line); fclose(cf); }
    fprintf(lg, "%d passed, %d failed (parent)\n", pass, failn);
    fclose(lg);
    return failn ? 1 : 0;
}
