/*
 * ntproc_ext.c - KernelEx-NG: NTDLL process functions Crashpad's handler needs to write a crash dump.
 *
 * Build 168 (W1): with the TransactNamedPipe fix (pipe_ext.c) Crashpad's handler starts for the first time, and the
 * first browser crash made the HANDLER crash: CHROME.EXE+16f715 called address 0 (EIP 7 after running the DOS
 * memory at 0..6) - crashpad util/win/nt_internals.cc resolves these with GET_FUNCTION_REQUIRED and calls the
 * result, and kexnt's NTDLL had no NtSuspendProcess. The browser then hung waiting for a dump that never came.
 * Crashpad also requires NtResumeProcess and RtlGetUnloadEventTraceEx (snapshot/win/process_snapshot_win.cc).
 *
 * NtSuspendProcess / NtResumeProcess: every thread of the process gets SuspendThread / ResumeThread (what NT does
 * per thread), found with Toolhelp and opened with KernelEx's OpenThread; the calling thread is never suspended.
 * RtlGetUnloadEventTraceEx: Windows 98 keeps no unloaded-module trace. The three pointers point at kexnt.dll data;
 * kexnt.dll has the same address in every process (fixed image base), as ntdll.dll has on NT, so the reader of
 * another process finds the same "no trace" (array pointer 0) there.
 */
#include "kexnt_common.h"
#include <tlhelp32.h>

FARPROC kex_prev_impl(const char *dll, const char *name);   /* gdiguard_ext.c */
DWORD kex_pid_of(HANDLE ph);                                /* proctime_ext.c: Windows 98 process id of a handle */
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);

#define ST_OK                     ((NTSTATUS)0x00000000L)
#define ST_INVALID_HANDLE         ((NTSTATUS)0xC0000008L)
#define ST_PROCESS_IS_TERMINATING ((NTSTATUS)0xC000010AL)
#define ST_UNSUCCESSFUL           ((NTSTATUS)0xC0000001L)

static NTSTATUS each_thread(HANDLE process, BOOL resume)
{
    typedef HANDLE (WINAPI *T_OT)(DWORD, BOOL, DWORD); static T_OT ot;
    DWORD pid, code = 0, me = GetCurrentThreadId(); HANDLE s; THREADENTRY32 te; int n = 0, bad = 0;
    if (!ot) ot = (T_OT)(void *)kex_prev_impl("KERNEL32.DLL", "OpenThread");
    if (process == GetCurrentProcess()) pid = GetCurrentProcessId();
    else if (!(pid = kex_pid_of(process))) return ST_INVALID_HANDLE;
    if (GetExitCodeProcess(process, &code) && code != STILL_ACTIVE) return ST_PROCESS_IS_TERMINATING;
    if (!ot || (s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)) == INVALID_HANDLE_VALUE) return ST_UNSUCCESSFUL;
    te.dwSize = sizeof(te);
    if (Thread32First(s, &te)) do {
        HANDLE t;
        if (te.th32OwnerProcessID != pid || te.th32ThreadID == me) continue;
        if (!(t = ot(THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID))) { bad++; continue; }
        if ((resume ? ResumeThread(t) : SuspendThread(t)) == 0xFFFFFFFFUL) bad++; else n++;
        CloseHandle(t);
    } while (Thread32Next(s, &te));
    CloseHandle(s);
    {   static LONG k; if (InterlockedIncrement(&k) <= 20)
            kex_crashnote(resume ? "NtResumeProcess (process, threads resumed, failed, -)" : "NtSuspendProcess (process, threads suspended, failed, -)",
                          pid, (DWORD)n, (DWORD)bad, 0); }
    return n || !bad ? ST_OK : ST_UNSUCCESSFUL;
}

NTSTATUS KEXAPI kex_NtSuspendProcess(HANDLE process) { return each_thread(process, FALSE); }
NTSTATUS KEXAPI kex_NtResumeProcess(HANDLE process) { return each_thread(process, TRUE); }

/* RTL_UNLOAD_EVENT_TRACE (32-bit): BaseAddress, SizeOfImage, Sequence, TimeDateStamp, CheckSum, ImageName[32],
 * Version[2] = 92 bytes; NT keeps 64 of them. Pointer 0 = no trace. */
static ULONG g_ue_size = 92, g_ue_count = 64;
static void *g_ue_array;
VOID KEXAPI kex_RtlGetUnloadEventTraceEx(PULONG *element_size, PULONG *element_count, PVOID *event_trace)
{
    if (element_size) *element_size = &g_ue_size;
    if (element_count) *element_count = &g_ue_count;
    if (event_trace) *event_trace = (PVOID)&g_ue_array;
}
PVOID KEXAPI kex_RtlGetUnloadEventTrace(void) { return NULL; }
