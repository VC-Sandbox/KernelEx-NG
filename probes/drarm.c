/* drarm.c: does an execute breakpoint in DR3 survive on Windows 98 when it is set (a) on a thread created suspended,
 * before it ever ran, (b) on a running thread while suspended, (c) and does it survive the thread's first hit
 * (EXCEPTION_CONTINUE_EXECUTION with Eip moved to the return address, as tebole_ext.c does)?
 * Each thread calls target() 3 times; the unhandled-exception filter answers each hit. Output C:\DRARM.TXT.
 * (d)/(e): the thread first raises an exception that a vectored handler (kexnt's, when run with a Windows 10 profile)
 * continues, or that its own SEH frame handles - does DR3 survive that? */
#include <windows.h>
#include <stdio.h>
static volatile LONG g_hits, g_calls;
static FILE *g_f;
__attribute__((noinline)) int __cdecl target(void) { InterlockedIncrement(&g_calls); return 7; }
static LONG WINAPI filt(EXCEPTION_POINTERS *ep)
{
    PCONTEXT c = ep->ContextRecord;
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_SINGLE_STEP && c->Eip == (DWORD)target) {
        InterlockedIncrement(&g_hits);
        c->Eax = 42; c->Eip = *(DWORD *)c->Esp; c->Esp += 4; c->Dr6 = 0;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static BOOL arm(HANDLE h)
{
    CONTEXT c; c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(h, &c)) return FALSE;
    c.Dr3 = (DWORD)target; c.Dr7 = (c.Dr7 & ~(0xFUL << 28)) | (1UL << 6); c.Dr6 = 0;
    return SetThreadContext(h, &c);
}
static DWORD dr7_of(HANDLE h) { CONTEXT c; c.ContextFlags = CONTEXT_DEBUG_REGISTERS; return GetThreadContext(h, &c) ? c.Dr7 : 0xDEAD; }
static HANDLE g_go; static int g_raise;
static LONG CALLBACK veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0001234) return EXCEPTION_CONTINUE_EXECUTION;
    return filt(ep);
}
static DWORD WINAPI worker(LPVOID p)
{
    int i, r = 0;
    if (p) WaitForSingleObject(g_go, INFINITE);
    if (g_raise) RaiseException(0xE0001234, 0, 0, NULL);
    for (i = 0; i < 3; i++) r += target();
    return (DWORD)r;
}
static void run(const char *what, int mode)
{
    HANDLE t; DWORD tid, ret = 0, d1, d2; LONG h0 = g_hits, c0 = g_calls; BOOL a;
    ResetEvent(g_go);
    if (mode == 0) { t = CreateThread(NULL, 0, worker, NULL, CREATE_SUSPENDED, &tid); a = arm(t); d1 = dr7_of(t); ResumeThread(t); }
    else { t = CreateThread(NULL, 0, worker, (LPVOID)1, 0, &tid); Sleep(200); SuspendThread(t); a = arm(t); d1 = dr7_of(t); ResumeThread(t); Sleep(50); SetEvent(g_go); }
    WaitForSingleObject(t, 5000); GetExitCodeThread(t, &ret); d2 = dr7_of(t); CloseHandle(t);
    fprintf(g_f, "%-44s arm %d dr7 after arm %08lx, target calls %ld, breakpoint hits %ld, result %lu\n", what, a, d1, g_calls - c0, g_hits - h0, ret);
}
int main(void)
{
    g_f = fopen("C:\\DRARM.TXT", "a"); if (!g_f) return 1;
    SetUnhandledExceptionFilter(filt);
    g_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    run("(a) created suspended, armed before it ran", 0);
    run("(b) running thread, armed while suspended", 1);
    run("(a) again", 0);
    {   PVOID (WINAPI *add)(ULONG, PVECTORED_EXCEPTION_HANDLER) = (PVOID (WINAPI *)(ULONG, PVECTORED_EXCEPTION_HANDLER))GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), "AddVectoredExceptionHandler");
        fprintf(g_f, "AddVectoredExceptionHandler %s\n", add ? "present" : "missing");
        if (add) { add(1, veh); g_raise = 1; run("(d) raises, a VEH continues it, then calls", 0); g_raise = 0; run("(e) after (d), new thread", 0); }
    }
    fclose(g_f); return 0;
}
