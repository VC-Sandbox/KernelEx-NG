/* exitdet.c - does a process end when it calls TerminateProcess(itself) while ExitProcess is running the DLL
 * process-detach notifications? Chromium does exactly that after an abort(): ExitProcess -> chrome.dll's DllMain
 * (DLL_PROCESS_DETACH) faults on purpose -> Chromium's unhandled-exception filter (crashpad) ends the process with
 * TerminateProcess(self, 0xFFFF7001). On Windows 98 that process stayed alive with one thread and blocked shutdown.
 * Build twice: as an NT 6.0 program (kexnt active) and as a 4.0 program (plain Windows 98) to compare.
 * The same file is the EXE and, built with -DDLL, the helper DLL EXITDETD.DLL.
 * usage: EXITDET <log> <mode>   mode 1: DllMain(PROCESS_DETACH) calls TerminateProcess(self, 0x77)
 *                                mode 2: DllMain(PROCESS_DETACH) faults; the EXE's unhandled-exception filter
 *                                        calls TerminateProcess(self, 0xFFFF7001) (Chromium's sequence)
 *                                mode 3: as 2, with a second thread alive (waiting) as Chromium has
 *                                mode 4: as 2, but the filter calls ExitThread(0xFFFF7001) instead
 *                                mode 5: DllMain(PROCESS_DETACH) calls ExitThread(0x77)
 *                                mode 6: as 2, the filter only returns EXCEPTION_CONTINUE_SEARCH (no TerminateProcess)
 *                                mode 7: as 6 after SetErrorMode(SEM_NOGPFAULTERRORBOX)
 *                                mode 8: as 2, the filter returns EXCEPTION_EXECUTE_HANDLER
 *                                mode 9: a second thread holds the DLL's SRW lock exclusively (never releases);
 *                                        DllMain(PROCESS_DETACH) acquires it exclusively (Chromium hang, 2026-12-12)
 *                                mode s: as 9, DllMain acquires it shared
 *                                        (modes 9/s need the SRW lock API: the subsystem 6.0 build under kexnt)
 *                                mode c: DllMain(PROCESS_DETACH) creates a thread that waits on an event no one sets,
 *                                        then waits for that thread (NT: CreateThread fails while exiting)
 *                                mode 0: plain ExitProcess, nothing in DllMain (control)
 * The helper DLL's name is DLLNAME (default EXITDETD.DLL; a running stuck probe keeps the old one locked).
 * The log shows how far it got; the harness checks afterwards whether the process is still listed. */
#include <windows.h>
#include <stdio.h>
#ifndef DLLNAME
#define DLLNAME "EXITDETD.DLL"
#endif

static void lg(const char *s)
{
    char p[MAX_PATH]; HANDLE h; DWORD n;
    if (!GetEnvironmentVariableA("EXITDET_LOG", p, sizeof p)) return;
    h = CreateFileA(p, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    SetFilePointer(h, 0, NULL, FILE_END); WriteFile(h, s, lstrlenA(s), &n, NULL); WriteFile(h, "\r\n", 2, &n, NULL);
    CloseHandle(h);
}

#ifdef DLL
__declspec(dllexport) SRWLOCK exitdet_srw = SRWLOCK_INIT;
static DWORD WINAPI late(LPVOID p) { lg("dll: late thread runs"); WaitForSingleObject((HANDLE)p, INFINITE); return 0; }
BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID rsv)
{
    char m[8] = "0";
    (void)inst;
    if (reason != DLL_PROCESS_DETACH) return TRUE;
    GetEnvironmentVariableA("EXITDET_MODE", m, sizeof m);
    { char b[96]; wsprintfA(b, "dll: process detach, mode %s, lpReserved %p", m, rsv); lg(b); }
    if (m[0] == '1') { lg("dll: TerminateProcess(self, 0x77)"); TerminateProcess(GetCurrentProcess(), 0x77); lg("dll: TerminateProcess returned"); }
    if (m[0] == '9') { lg("dll: AcquireSRWLockExclusive (held by the killed thread)"); AcquireSRWLockExclusive(&exitdet_srw); lg("dll: got the lock"); }
    if (m[0] == 's') { lg("dll: AcquireSRWLockShared (held by the killed thread)"); AcquireSRWLockShared(&exitdet_srw); lg("dll: got the lock shared"); }
    if (m[0] == 'c') {
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL), t; char b[96];
        t = CreateThread(NULL, 0, late, ev, 0, NULL);
        wsprintfA(b, "dll: CreateThread during exit -> %08lx, error %lu", (DWORD)(ULONG_PTR)t, t ? 0UL : GetLastError()); lg(b);
        if (t) { lg("dll: waiting for the late thread"); WaitForSingleObject(t, INFINITE); lg("dll: late thread ended"); }
    }
    if (m[0] == '5') { lg("dll: ExitThread(0x77)"); ExitThread(0x77); }
    if ((m[0] >= '2' && m[0] <= '4') || (m[0] >= '6' && m[0] <= '8')) { lg("dll: faulting"); *(volatile DWORD *)0 = 0x356; lg("dll: after fault"); }
    return TRUE;
}
#else
static LONG WINAPI filt(PEXCEPTION_POINTERS ep)
{
    char b[96]; wsprintfA(b, "exe: unhandled filter, code %08lx", ep->ExceptionRecord->ExceptionCode); lg(b);
    GetEnvironmentVariableA("EXITDET_MODE", b, sizeof b);
    if (b[0] == '6' || b[0] == '7') { lg("exe: filter returns CONTINUE_SEARCH"); return EXCEPTION_CONTINUE_SEARCH; }
    if (b[0] == '8') { lg("exe: filter returns EXECUTE_HANDLER"); return EXCEPTION_EXECUTE_HANDLER; }
    if (b[0] == '4') { lg("exe: ExitThread(0xFFFF7001)"); ExitThread(0xFFFF7001); }
    lg("exe: TerminateProcess(self, 0xFFFF7001)");
    TerminateProcess(GetCurrentProcess(), 0xFFFF7001);
    lg("exe: TerminateProcess returned");
    return EXCEPTION_CONTINUE_SEARCH;
}
static DWORD WINAPI waiter(LPVOID p) { (void)p; Sleep(INFINITE); return 0; }
static DWORD WINAPI holder(LPVOID p) { AcquireSRWLockExclusive((PSRWLOCK)p); lg("exe: holder thread owns the SRW lock"); Sleep(INFINITE); return 0; }
int main(int argc, char **argv)  /* built with -mwindows: no console (Winoldap) involved */
{
    if (argc < 3) return 1;
    SetEnvironmentVariableA("EXITDET_LOG", argv[1]); SetEnvironmentVariableA("EXITDET_MODE", argv[2]);
    DeleteFileA(argv[1]);
    HMODULE d = LoadLibraryA(DLLNAME);
    if (!d) { lg("exe: LoadLibrary failed"); return 2; }
    if (argv[2][0] == '9' || argv[2][0] == 's') {
        PSRWLOCK l = (PSRWLOCK)(void *)GetProcAddress(d, "exitdet_srw");
        if (!l) { lg("exe: no exitdet_srw export"); return 2; }
        CloseHandle(CreateThread(NULL, 0, holder, l, 0, NULL)); Sleep(500);
    }
    if (argv[2][0] == '7') SetErrorMode(SEM_NOGPFAULTERRORBOX);
    SetUnhandledExceptionFilter(filt);
    if (argv[2][0] == '3') CloseHandle(CreateThread(NULL, 0, waiter, NULL, 0, NULL));
    lg("exe: ExitProcess(3)");
    ExitProcess(3);
}
#endif
