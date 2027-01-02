#include "../kexng_build.h"
#include "cpu486.h"
/*
 * kextest.c - self-test for kexnt.dll. Loads kexnt.dll with LoadLibrary and calls the
 * exports through GetProcAddress, so it exercises OUR implementations even on a system
 * (Wine, NT) that has native versions. Imports only Win98 SE kernel32/msvcrt functions.
 *
 *   kextest.exe            run all tests (put kexnt.dll next to it)
 *   kextest.exe stress     same, 10x longer threaded loops
 * Exit code = number of failed checks. Output also goes to kextest.log.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <setjmp.h>
#include <aclapi.h>
#include <sddl.h>
#include <psapi.h>
#include <objbase.h>
#include <winspool.h>
#include <commdlg.h>
#include <stdio.h>
#include <setjmp.h>
#include <stdlib.h>
#include <string.h>

static ULONG_PTR g_meas_data; static int g_meas_n;   /* build 195: WM_MEASUREITEM item data test */
static LRESULT CALLBACK meas_wp(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_MEASUREITEM && l) { MEASUREITEMSTRUCT *mi = (MEASUREITEMSTRUCT *)l; g_meas_data = mi->itemData; g_meas_n++; mi->itemHeight = 16; return TRUE; }
    return DefWindowProcA(h, m, w, l);
}
static FARPROC native_k32(const char *name)   /* KERNEL32's own export, found by walking its export table */
{
    BYTE *b = (BYTE *)GetModuleHandleA("KERNEL32.DLL");
    IMAGE_NT_HEADERS *nt; IMAGE_EXPORT_DIRECTORY *ex; DWORD *names, *funcs; WORD *ords; DWORD i;
    if (!b || ((IMAGE_DOS_HEADER *)b)->e_magic != IMAGE_DOS_SIGNATURE) return NULL;
    nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    ex = (IMAGE_EXPORT_DIRECTORY *)(b + nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
    names = (DWORD *)(b + ex->AddressOfNames); funcs = (DWORD *)(b + ex->AddressOfFunctions); ords = (WORD *)(b + ex->AddressOfNameOrdinals);
    for (i = 0; i < ex->NumberOfNames; i++)
        if (!strcmp((const char *)(b + names[i]), name)) return (FARPROC)(b + funcs[ords[i]]);
    return NULL;
}
static DWORD shared_free(void)   /* free bytes in the Windows 9x shared arena 80000000-BFFFFFFF */
{
    DWORD p = 0x80000000UL, fr = 0; MEMORY_BASIC_INFORMATION m;
    while (p < 0xC0000000UL && VirtualQuery((LPCVOID)p, &m, sizeof(m)) == sizeof(m) && m.RegionSize) {
        if (m.State == MEM_FREE) fr += (DWORD)m.RegionSize;
        p += (DWORD)m.RegionSize;
    }
    return fr;
}
static FILE *g_log;
static int g_fail, g_pass, g_scale = 1;

#define LOG(...) do { printf(__VA_ARGS__); if (g_log) { fprintf(g_log, __VA_ARGS__); fflush(g_log); } } while (0)
#define CHECK(c, ...) do { if (c) g_pass++; else { DWORD le_ = GetLastError(); g_fail++; LOG("  FAIL %s:%d: ", __FILE__, __LINE__); SetLastError(le_); LOG(__VA_ARGS__); LOG("\n"); } } while (0)

/* ---- function pointers resolved from kexnt.dll ---- */
static HMODULE kx;
#define FN(ret, name, args) static ret (WINAPI *p##name) args
FN(VOID, AcquireSRWLockExclusive, (PSRWLOCK));
FN(VOID, ReleaseSRWLockExclusive, (PSRWLOCK));
FN(VOID, AcquireSRWLockShared, (PSRWLOCK));
FN(VOID, ReleaseSRWLockShared, (PSRWLOCK));
FN(BOOLEAN, TryAcquireSRWLockExclusive, (PSRWLOCK));
FN(BOOLEAN, TryAcquireSRWLockShared, (PSRWLOCK));
FN(BOOL, SleepConditionVariableSRW, (PCONDITION_VARIABLE, PSRWLOCK, DWORD, ULONG));
FN(BOOL, SleepConditionVariableCS, (PCONDITION_VARIABLE, PCRITICAL_SECTION, DWORD));
FN(VOID, WakeConditionVariable, (PCONDITION_VARIABLE));
FN(VOID, WakeAllConditionVariable, (PCONDITION_VARIABLE));
FN(BOOL, WaitOnAddress, (volatile VOID *, PVOID, SIZE_T, DWORD));
FN(VOID, WakeByAddressSingle, (PVOID));
FN(VOID, WakeByAddressAll, (PVOID));
FN(BOOL, InitOnceExecuteOnce, (PINIT_ONCE, PINIT_ONCE_FN, PVOID, LPVOID *));
FN(BOOL, InitOnceBeginInitialize, (LPINIT_ONCE, DWORD, PBOOL, LPVOID *));
FN(BOOL, InitOnceComplete, (LPINIT_ONCE, DWORD, LPVOID));
FN(DWORD, FlsAlloc, (PFLS_CALLBACK_FUNCTION));
FN(BOOL, FlsFree, (DWORD));
FN(PVOID, FlsGetValue, (DWORD));
FN(BOOL, FlsSetValue, (DWORD, PVOID));
FN(BOOL, GetLogicalProcessorInformation, (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION, PDWORD));
FN(BOOL, GetLogicalProcessorInformationEx, (LOGICAL_PROCESSOR_RELATIONSHIP, PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, PDWORD));
FN(DWORD, GetActiveProcessorCount, (WORD));
FN(BOOL, K32GetModuleInformation, (HANDLE, HMODULE, LPMODULEINFO, DWORD));
FN(BOOL, K32EnumProcessModules, (HANDLE, HMODULE *, DWORD, LPDWORD));
FN(DWORD, K32GetModuleFileNameExA, (HANDLE, HMODULE, LPSTR, DWORD));
FN(DWORD, K32GetModuleBaseNameA, (HANDLE, HMODULE, LPSTR, DWORD));
FN(BOOL, K32GetProcessMemoryInfo, (HANDLE, PPROCESS_MEMORY_COUNTERS, DWORD));
FN(BOOL, K32QueryWorkingSetEx, (HANDLE, PVOID, DWORD));
FN(BOOL, QueryFullProcessImageNameW, (HANDLE, DWORD, LPWSTR, PDWORD));
FN(BOOL, InitializeProcThreadAttributeList, (LPPROC_THREAD_ATTRIBUTE_LIST, DWORD, DWORD, PSIZE_T));
FN(BOOL, UpdateProcThreadAttribute, (LPPROC_THREAD_ATTRIBUTE_LIST, DWORD, DWORD_PTR, PVOID, SIZE_T, PVOID, PSIZE_T));
FN(VOID, DeleteProcThreadAttributeList, (LPPROC_THREAD_ATTRIBUTE_LIST));
FN(VOID, GetCurrentThreadStackLimits, (PULONG_PTR, PULONG_PTR));
FN(ULONGLONG, GetTickCount64, (void));
FN(VOID, GetSystemTimePreciseAsFileTime, (LPFILETIME));
FN(BOOL, GetProductInfo, (DWORD, DWORD, DWORD, DWORD, PDWORD));
/* Phase 3b locale-name APIs */
typedef BOOL (CALLBACK *kt_LOCALE_ENUMPROCEX)(LPWSTR, DWORD, LPARAM);
FN(int, LCIDToLocaleName, (LCID, LPWSTR, int, DWORD));
FN(LCID, LocaleNameToLCID, (LPCWSTR, DWORD));
FN(int, GetUserDefaultLocaleName, (LPWSTR, int));
FN(int, GetSystemDefaultLocaleName, (LPWSTR, int));
FN(BOOL, IsValidLocaleName, (LPCWSTR));
FN(int, ResolveLocaleName, (LPCWSTR, LPWSTR, int));
FN(BOOL, EnumSystemLocalesEx, (kt_LOCALE_ENUMPROCEX, DWORD, LPARAM, LPVOID));
FN(int, GetLocaleInfoEx, (LPCWSTR, LCTYPE, LPWSTR, int));
FN(int, GetNumberFormatEx, (LPCWSTR, DWORD, LPCWSTR, const NUMBERFMTW *, LPWSTR, int));
FN(int, GetCurrencyFormatEx, (LPCWSTR, DWORD, LPCWSTR, const CURRENCYFMTW *, LPWSTR, int));
FN(int, GetDateFormatEx, (LPCWSTR, DWORD, const SYSTEMTIME *, LPCWSTR, LPWSTR, int, LPCWSTR));
FN(int, GetTimeFormatEx, (LPCWSTR, DWORD, const SYSTEMTIME *, LPCWSTR, LPWSTR, int));
FN(int, CompareStringEx, (LPCWSTR, DWORD, LPCWSTR, int, LPCWSTR, int, LPVOID, LPVOID, LPARAM));
FN(int, LCMapStringEx, (LPCWSTR, DWORD, LPCWSTR, int, LPWSTR, int, LPVOID, LPVOID, LPARAM));
FN(int, CompareStringOrdinal, (LPCWSTR, int, LPCWSTR, int, BOOL));
FN(BOOL, GetUserPreferredUILanguages, (DWORD, PULONG, PZZWSTR, PULONG));
FN(BOOL, SetThreadPreferredUILanguages, (DWORD, PCZZWSTR, PULONG));
FN(DWORD, KexNlsUnicodeBackend, (void));
/* vectored exception handling */
FN(PVOID, AddVectoredExceptionHandler, (ULONG, PVECTORED_EXCEPTION_HANDLER));
FN(ULONG, RemoveVectoredExceptionHandler, (PVOID));
FN(PVOID, AddVectoredContinueHandler, (ULONG, PVECTORED_EXCEPTION_HANDLER));
FN(ULONG, RemoveVectoredContinueHandler, (PVOID));
FN(LONG, KexVehState, (void));

static int resolve(void)
{
    int missing = 0;
#define R(name) do { *(FARPROC *)&p##name = GetProcAddress(kx, #name); if (!p##name) { LOG("  missing export %s\n", #name); missing++; } } while (0)
    R(AcquireSRWLockExclusive); R(ReleaseSRWLockExclusive); R(AcquireSRWLockShared); R(ReleaseSRWLockShared);
    R(TryAcquireSRWLockExclusive); R(TryAcquireSRWLockShared); R(SleepConditionVariableSRW); R(SleepConditionVariableCS);
    R(WakeConditionVariable); R(WakeAllConditionVariable); R(WaitOnAddress); R(WakeByAddressSingle); R(WakeByAddressAll);
    R(InitOnceExecuteOnce); R(InitOnceBeginInitialize); R(InitOnceComplete);
    R(FlsAlloc); R(FlsFree); R(FlsGetValue); R(FlsSetValue);
    R(GetLogicalProcessorInformation); R(GetLogicalProcessorInformationEx); R(GetActiveProcessorCount);
    R(K32GetModuleInformation); R(K32EnumProcessModules); R(K32GetModuleFileNameExA); R(K32GetModuleBaseNameA);
    R(K32GetProcessMemoryInfo); R(QueryFullProcessImageNameW); R(K32QueryWorkingSetEx);
    R(InitializeProcThreadAttributeList); R(UpdateProcThreadAttribute); R(DeleteProcThreadAttributeList);
    R(GetCurrentThreadStackLimits); R(GetTickCount64); R(GetSystemTimePreciseAsFileTime); R(GetProductInfo);
    R(LCIDToLocaleName); R(LocaleNameToLCID); R(GetUserDefaultLocaleName); R(GetSystemDefaultLocaleName);
    R(IsValidLocaleName); R(ResolveLocaleName); R(EnumSystemLocalesEx); R(GetLocaleInfoEx);
    R(GetNumberFormatEx); R(GetCurrencyFormatEx); R(GetDateFormatEx); R(GetTimeFormatEx);
    R(CompareStringEx); R(LCMapStringEx); R(CompareStringOrdinal); R(GetUserPreferredUILanguages);
    R(SetThreadPreferredUILanguages); R(KexNlsUnicodeBackend);
    R(AddVectoredExceptionHandler); R(RemoveVectoredExceptionHandler); R(AddVectoredContinueHandler);
    R(RemoveVectoredContinueHandler); R(KexVehState);
    return missing;
}

static void run_threads(int n, LPTHREAD_START_ROUTINE fn, void *arg)
{
    HANDLE h[16];
    DWORD tid;
    int i;
    for (i = 0; i < n; i++) h[i] = CreateThread(NULL, 0, fn, arg, 0, &tid);
    for (i = 0; i < n; i++) { WaitForSingleObject(h[i], INFINITE); CloseHandle(h[i]); }
}

/* ------------------------------- SRW ------------------------------- */
static SRWLOCK g_srw;
static volatile LONG g_counter, g_a, g_b, g_torn;

static DWORD WINAPI srw_excl_worker(LPVOID p)
{
    int i, n = 20000 * g_scale;
    for (i = 0; i < n; i++) {
        pAcquireSRWLockExclusive(&g_srw);
        LONG v = g_counter; if ((i & 63) == 0) Sleep(0); g_counter = v + 1;
        pReleaseSRWLockExclusive(&g_srw);
    }
    return 0;
}

static DWORD WINAPI srw_mixed_worker(LPVOID p)
{
    int i, n = 10000 * g_scale, writer = (int)(INT_PTR)p;
    for (i = 0; i < n; i++) {
        if ((i % 4) == 0 || writer) {
            pAcquireSRWLockExclusive(&g_srw);
            g_a++; if ((i & 31) == 0) Sleep(0); g_b++;
            pReleaseSRWLockExclusive(&g_srw);
        } else {
            pAcquireSRWLockShared(&g_srw);
            if (g_a != g_b) InterlockedIncrement(&g_torn);
            pReleaseSRWLockShared(&g_srw);
        }
    }
    return 0;
}

static void test_srw(void)
{
    LOG("[srw]\n");
    g_srw.Ptr = NULL; g_counter = 0;
    run_threads(4, srw_excl_worker, NULL);
    CHECK(g_counter == 4 * 20000 * g_scale, "exclusive counter %ld", g_counter);
    CHECK(g_srw.Ptr == NULL, "lock word not clean after use: %p", g_srw.Ptr);

    g_a = g_b = g_torn = 0;
    {
        HANDLE h[4]; DWORD t; int i;
        for (i = 0; i < 4; i++) h[i] = CreateThread(NULL, 0, srw_mixed_worker, (LPVOID)(INT_PTR)(i == 0), 0, &t);
        for (i = 0; i < 4; i++) { WaitForSingleObject(h[i], INFINITE); CloseHandle(h[i]); }
    }
    CHECK(g_torn == 0, "readers saw torn state %ld times", g_torn);
    CHECK(g_a == g_b, "a=%ld b=%ld", g_a, g_b);
    CHECK(g_srw.Ptr == NULL, "lock word not clean after mixed use: %p", g_srw.Ptr);

    CHECK(pTryAcquireSRWLockExclusive(&g_srw), "try excl on free lock");
    CHECK(!pTryAcquireSRWLockShared(&g_srw), "try shared while excl held");
    CHECK(!pTryAcquireSRWLockExclusive(&g_srw), "try excl while excl held");
    pReleaseSRWLockExclusive(&g_srw);
    CHECK(pTryAcquireSRWLockShared(&g_srw) && pTryAcquireSRWLockShared(&g_srw), "two shared");
    CHECK(!pTryAcquireSRWLockExclusive(&g_srw), "try excl while shared held");
    pReleaseSRWLockShared(&g_srw); pReleaseSRWLockShared(&g_srw);
    CHECK(g_srw.Ptr == NULL, "lock word after try tests: %p", g_srw.Ptr);

    SetLastError(1234);
    pAcquireSRWLockExclusive(&g_srw); pReleaseSRWLockExclusive(&g_srw);
    CHECK(GetLastError() == 1234, "SRW clobbered last error (%lu)", GetLastError());
}

/* --------------------------- condition variables --------------------------- */
#define QCAP 8
static CONDITION_VARIABLE g_not_empty, g_not_full;
static int g_q[QCAP], g_qh, g_qn;
static volatile LONG g_sum_in, g_sum_out, g_items_left;
static CRITICAL_SECTION g_cs;

static DWORD WINAPI producer(LPVOID p)
{
    int i, n = 5000 * g_scale;
    for (i = 1; i <= n; i++) {
        pAcquireSRWLockExclusive(&g_srw);
        while (g_qn == QCAP) pSleepConditionVariableSRW(&g_not_full, &g_srw, INFINITE, 0);
        g_q[(g_qh + g_qn++) % QCAP] = i;
        InterlockedExchangeAdd(&g_sum_in, i);
        pReleaseSRWLockExclusive(&g_srw);
        pWakeConditionVariable(&g_not_empty);
    }
    return 0;
}

static DWORD WINAPI consumer(LPVOID p)
{
    for (;;) {
        int v;
        pAcquireSRWLockExclusive(&g_srw);
        while (g_qn == 0 && g_items_left > 0) pSleepConditionVariableSRW(&g_not_empty, &g_srw, 100, 0);
        if (g_qn == 0) { pReleaseSRWLockExclusive(&g_srw); return 0; }
        v = g_q[g_qh]; g_qh = (g_qh + 1) % QCAP; g_qn--;
        g_items_left--;
        pReleaseSRWLockExclusive(&g_srw);
        pWakeConditionVariable(&g_not_full);
        InterlockedExchangeAdd(&g_sum_out, v);
    }
}

static volatile LONG g_cs_flag;
static DWORD WINAPI cs_waker(LPVOID p)
{
    Sleep(30);
    EnterCriticalSection(&g_cs); g_cs_flag = 1; LeaveCriticalSection(&g_cs);
    pWakeAllConditionVariable(&g_not_empty);
    return 0;
}

static void test_cv(void)
{
    HANDLE h[4]; DWORD t, t0, el; int i; BOOL r;
    LOG("[condition variables]\n");
    g_srw.Ptr = NULL; g_not_empty.Ptr = g_not_full.Ptr = NULL;
    g_qh = g_qn = 0; g_sum_in = g_sum_out = 0; g_items_left = 2 * 5000 * g_scale;
    h[0] = CreateThread(NULL, 0, producer, NULL, 0, &t);
    h[1] = CreateThread(NULL, 0, producer, NULL, 0, &t);
    h[2] = CreateThread(NULL, 0, consumer, NULL, 0, &t);
    h[3] = CreateThread(NULL, 0, consumer, NULL, 0, &t);
    for (i = 0; i < 4; i++) { CHECK(WaitForSingleObject(h[i], 60000) == WAIT_OBJECT_0, "pc thread %d hung", i); CloseHandle(h[i]); }
    {   /* 2 producers x (1..n): n*(n+1) exceeds 2^31 at scale 10 -> compare modulo 2^32 like the LONG sums */
        ULONGLONG n = 5000ULL * g_scale;
        LONG expect = (LONG)(DWORD)(n * (n + 1));
        CHECK(g_sum_in == g_sum_out && g_sum_in == expect,
              "producer/consumer sums in=%ld out=%ld expected=%ld", g_sum_in, g_sum_out, expect);
    }

    pAcquireSRWLockExclusive(&g_srw);
    t0 = GetTickCount();
    r = pSleepConditionVariableSRW(&g_not_empty, &g_srw, 60, 0);
    el = GetTickCount() - t0;
    CHECK(!r && GetLastError() == ERROR_TIMEOUT, "CV timeout result %d err %lu", r, GetLastError());
    CHECK(el >= 40 && el < 2000, "CV timeout elapsed %lu ms", el);
    CHECK(!pTryAcquireSRWLockExclusive(&g_srw), "lock not reacquired after CV timeout");
    pReleaseSRWLockExclusive(&g_srw);

    InitializeCriticalSection(&g_cs);
    g_cs_flag = 0;
    h[0] = CreateThread(NULL, 0, cs_waker, NULL, 0, &t);
    EnterCriticalSection(&g_cs);
    while (!g_cs_flag) if (!pSleepConditionVariableCS(&g_not_empty, &g_cs, 5000)) break;
    CHECK(g_cs_flag == 1, "SleepConditionVariableCS never woke");
    LeaveCriticalSection(&g_cs);
    WaitForSingleObject(h[0], INFINITE); CloseHandle(h[0]);
    DeleteCriticalSection(&g_cs);
}

/* ------------------------------ WaitOnAddress ------------------------------ */
static volatile LONG g_addr;
static volatile LONGLONG g_addr64;
static DWORD WINAPI addr_waker(LPVOID p)
{
    Sleep(30);
    InterlockedExchange(&g_addr, 1);
    pWakeByAddressSingle((PVOID)&g_addr);
    return 0;
}

static void test_wait_on_address(void)
{
    LONG cmp = 5; LONGLONG cmp64 = 7; HANDLE h; DWORD t, t0, el; BOOL r;
    LOG("[WaitOnAddress]\n");
    g_addr = 0;
    CHECK(pWaitOnAddress(&g_addr, &cmp, 4, INFINITE), "differing value must return TRUE at once");
    cmp = 0; t0 = GetTickCount();
    r = pWaitOnAddress(&g_addr, &cmp, 4, 50); el = GetTickCount() - t0;
    CHECK(!r && GetLastError() == ERROR_TIMEOUT, "timeout r=%d err=%lu", r, GetLastError());
    CHECK(el >= 30, "timeout elapsed %lu", el);
    h = CreateThread(NULL, 0, addr_waker, NULL, 0, &t);
    while (g_addr == 0) pWaitOnAddress(&g_addr, &cmp, 4, 5000);
    CHECK(g_addr == 1, "woken by WakeByAddressSingle");
    WaitForSingleObject(h, INFINITE); CloseHandle(h);
    g_addr64 = 0x100000000LL;
    CHECK(pWaitOnAddress(&g_addr64, &cmp64, 8, 0), "8-byte differing compare");
    cmp64 = 0x100000000LL;
    CHECK(!pWaitOnAddress(&g_addr64, &cmp64, 8, 0), "8-byte equal compare with 0 timeout must time out");
    CHECK(!pWaitOnAddress(&g_addr, &cmp, 3, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "size 3 rejected");
}

/* --------------------------------- InitOnce -------------------------------- */
static INIT_ONCE g_once;
static volatile LONG g_once_calls, g_once_ok;
static BOOL CALLBACK once_fn(PINIT_ONCE o, PVOID param, PVOID *ctx)
{
    InterlockedIncrement(&g_once_calls);
    Sleep(20);
    *ctx = (PVOID)0x1230;
    return TRUE;
}
static DWORD WINAPI once_worker(LPVOID p)
{
    LPVOID ctx = NULL;
    if (pInitOnceExecuteOnce(&g_once, once_fn, NULL, &ctx) && ctx == (PVOID)0x1230) InterlockedIncrement(&g_once_ok);
    return 0;
}
static int g_fail_first;
static BOOL CALLBACK once_fail_fn(PINIT_ONCE o, PVOID param, PVOID *ctx) { return g_fail_first++ > 0; }

static void test_init_once(void)
{
    INIT_ONCE o = INIT_ONCE_STATIC_INIT; BOOL pending; LPVOID ctx;
    LOG("[InitOnce]\n");
    g_once.Ptr = NULL; g_once_calls = g_once_ok = 0;
    run_threads(8, once_worker, NULL);
    CHECK(g_once_calls == 1, "init fn called %ld times", g_once_calls);
    CHECK(g_once_ok == 8, "%ld/8 threads saw the context", g_once_ok);

    g_fail_first = 0;
    CHECK(!pInitOnceExecuteOnce(&o, once_fail_fn, NULL, NULL), "failing init returns FALSE");
    CHECK(pInitOnceExecuteOnce(&o, once_fail_fn, NULL, NULL), "retry after failure succeeds");

    o.Ptr = NULL;
    CHECK(!pInitOnceBeginInitialize(&o, INIT_ONCE_CHECK_ONLY, &pending, &ctx), "check-only on uninitialised fails");
    CHECK(pInitOnceBeginInitialize(&o, INIT_ONCE_ASYNC, &pending, &ctx) && pending, "async begin #1");
    CHECK(pInitOnceBeginInitialize(&o, INIT_ONCE_ASYNC, &pending, &ctx) && pending, "async begin #2 (parallel allowed)");
    CHECK(pInitOnceComplete(&o, INIT_ONCE_ASYNC, (LPVOID)0x40), "async complete #1 wins");
    CHECK(!pInitOnceComplete(&o, INIT_ONCE_ASYNC, (LPVOID)0x80), "async complete #2 loses");
    CHECK(pInitOnceBeginInitialize(&o, INIT_ONCE_CHECK_ONLY, &pending, &ctx) && !pending && ctx == (LPVOID)0x40,
          "check-only after async completion (ctx=%p)", ctx);
    CHECK(!pInitOnceComplete(&o, 0, (LPVOID)0x41), "misaligned context rejected");
}

/* ----------------------------------- FLS ----------------------------------- */
static volatile LONG g_fls_cb_calls; static volatile PVOID g_fls_cb_last;
static void WINAPI fls_cb(PVOID v) { InterlockedIncrement(&g_fls_cb_calls); g_fls_cb_last = v; }
static DWORD g_fls_idx;
static DWORD WINAPI fls_worker(LPVOID p)
{
    if (pFlsGetValue(g_fls_idx) != NULL) return 1;          /* fresh thread starts empty */
    pFlsSetValue(g_fls_idx, p);
    return pFlsGetValue(g_fls_idx) == p ? 0 : 2;
}

static void test_fls(void)
{
    HANDLE h; DWORD t, code = 99;
    LOG("[FLS]\n");
    g_fls_idx = pFlsAlloc(fls_cb);
    CHECK(g_fls_idx != FLS_OUT_OF_INDEXES && g_fls_idx != 0, "FlsAlloc index %lu", g_fls_idx);
    SetLastError(77);
    CHECK(pFlsGetValue(g_fls_idx) == NULL && GetLastError() == 0, "unset value is NULL with error 0");
    CHECK(pFlsSetValue(g_fls_idx, (PVOID)0x11) && pFlsGetValue(g_fls_idx) == (PVOID)0x11, "set/get main thread");
    g_fls_cb_calls = 0;
    h = CreateThread(NULL, 0, fls_worker, (LPVOID)0x22, 0, &t);
    WaitForSingleObject(h, INFINITE); GetExitCodeThread(h, &code); CloseHandle(h);
    CHECK(code == 0, "worker FLS isolation code %lu", code);
    CHECK(g_fls_cb_calls == 1 && g_fls_cb_last == (PVOID)0x22, "thread-exit callback calls=%ld last=%p", g_fls_cb_calls, g_fls_cb_last);
    CHECK(pFlsGetValue(g_fls_idx) == (PVOID)0x11, "main value untouched by worker");
    CHECK(pFlsFree(g_fls_idx), "FlsFree");
    CHECK(g_fls_cb_calls == 2 && g_fls_cb_last == (PVOID)0x11, "FlsFree runs callback for live values (calls=%ld)", g_fls_cb_calls);
    CHECK(pFlsGetValue(g_fls_idx) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "freed index rejected");
    CHECK(!pFlsSetValue(1000, NULL), "out-of-range index rejected");
}

/* ------------------------------ system / psapi ------------------------------ */
static void test_sysinfo(void)
{
    SYSTEM_LOGICAL_PROCESSOR_INFORMATION lpi[16]; DWORD len = 0, i, cores = 0, caches = 0;
    BYTE exbuf[2048]; HMODULE mods[256]; MODULEINFO mi; char path[MAX_PATH], self[MAX_PATH];
    WCHAR wpath[MAX_PATH]; DWORD n; PROCESS_MEMORY_COUNTERS pmc; ULONG_PTR lo, hi; int local;
    FILETIME a, b; ULONGLONG ua, ub; DWORD type = 0;
    LOG("[sysinfo / psapi]\n");
    CHECK(!pGetLogicalProcessorInformation(NULL, &len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len, "LPI size query");
    CHECK(len <= sizeof(lpi) && pGetLogicalProcessorInformation(lpi, &len), "LPI fill (len %lu)", len);
    for (i = 0; i < len / sizeof(lpi[0]); i++) {
        if (lpi[i].Relationship == RelationProcessorCore) cores++;
        if (lpi[i].Relationship == RelationCache) {
            caches++;
            LOG("    cache L%u %s %lu KB line %u assoc %u\n", lpi[i].Cache.Level,
                lpi[i].Cache.Type == CacheData ? "D" : lpi[i].Cache.Type == CacheInstruction ? "I" : "U",
                lpi[i].Cache.Size / 1024, lpi[i].Cache.LineSize, lpi[i].Cache.Associativity);
        }
    }
    CHECK(cores == 1, "cores %lu", cores);
    {   /* process CPU times on a duplicated handle of this process (Chrome's ProcessMetrics) */
        typedef BOOL (WINAPI *T_GPT)(HANDLE, LPFILETIME, LPFILETIME, LPFILETIME, LPFILETIME);
        typedef BOOL (WINAPI *T_QPC)(HANDLE, PULONG64);
        T_GPT gpt = (T_GPT)(void *)GetProcAddress(kx, "GetProcessTimes");
        T_QPC qpc = (T_QPC)(void *)GetProcAddress(kx, "QueryProcessCycleTime");
        HANDLE dup = NULL; FILETIME c, e, k, u; ULONG64 cyc = 0; BOOL ok1, ok2;
        DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &dup, PROCESS_QUERY_INFORMATION, FALSE, 0);
        ok1 = gpt && dup && gpt(dup, &c, &e, &k, &u);
        ok2 = qpc && dup && qpc(dup, &cyc);
        LOG("    GetProcessTimes %d: created %08lx%08lx kernel %lu user %lu (100 ns), cycles %lu\n", ok1,
            ok1 ? c.dwHighDateTime : 0, ok1 ? c.dwLowDateTime : 0, ok1 ? k.dwLowDateTime : 0, ok1 ? u.dwLowDateTime : 0, (unsigned long)cyc);
        CHECK(ok1 && (c.dwHighDateTime || c.dwLowDateTime), "GetProcessTimes on a duplicated process handle");
        CHECK(ok2, "QueryProcessCycleTime on a duplicated process handle");
        if (dup) CloseHandle(dup);
    }
    {   /* NTDLL token functions and NtQuerySection, looked up the way programs do (GetProcAddress on ntdll) */
        typedef LONG (WINAPI *T_QS)(HANDLE, ULONG, PVOID, SIZE_T, PSIZE_T);
        typedef LONG (WINAPI *T_OPT)(HANDLE, DWORD, PHANDLE);
        typedef LONG (WINAPI *T_QIT)(HANDLE, ULONG, PVOID, ULONG, PULONG);
        typedef LONG (WINAPI *T_NC)(HANDLE);
        HMODULE nt = LoadLibraryA("NTDLL.DLL");             /* kextest itself does not import NTDLL */
        T_QS qs = nt ? (T_QS)(void *)GetProcAddress(nt, "NtQuerySection") : NULL;
        T_OPT opt = nt ? (T_OPT)(void *)GetProcAddress(nt, "NtOpenProcessToken") : NULL;
        T_QIT qit = nt ? (T_QIT)(void *)GetProcAddress(nt, "NtQueryInformationToken") : NULL;
        T_NC nc = nt ? (T_NC)(void *)GetProcAddress(nt, "NtClose") : NULL;
        FARPROC mine = GetProcAddress(kx, "NtQuerySection");
        HANDLE sec = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 65536, NULL), tok = NULL;
        DWORD info[4] = { 0, 0, 0, 0 }, elev = 0; SIZE_T got = 0; ULONG got2 = 0; LONG s1 = -1, s2 = -1, s3 = -1, s4 = -1;
        LOG("    ntdll %p: NtQuerySection %p (kexnt's %p), NtOpenProcessToken %p\n", (void *)nt, (void *)qs, (void *)mine, (void *)opt);
        {   /* the installed kexnt (C:\\WINDOWS\\KERNELEX) answers routed lookups; kx may be a test copy */
            MEMORY_BASIC_INFORMATION mb; char mod[MAX_PATH] = ""; int l;
            if (qs && VirtualQuery((void *)qs, &mb, sizeof(mb))) GetModuleFileNameA((HMODULE)mb.AllocationBase, mod, MAX_PATH);
            l = lstrlenA(mod);
            LOG("    NtQuerySection comes from %s\n", mod[0] ? mod : "(nowhere)");
            CHECK(l >= 9 && !lstrcmpiA(mod + l - 9, "KEXNT.DLL"), "GetProcAddress(ntdll, NtQuerySection) gives kexnt's");
            if (l >= 9 && !lstrcmpiA(mod + l - 9, "KEXNT.DLL") && sec) s1 = qs(sec, 0, info, sizeof(info), &got);
        }
        LOG("    NtQuerySection: status %08lx attributes %08lx size %lu\n", (unsigned long)s1, info[1], info[2]);
        CHECK(s1 == 0 && !(info[1] & 0x1000000) && info[2] >= 65536, "NtQuerySection on a 64 KB section");
        if (sec) CloseHandle(sec);
        if (opt) s2 = opt(GetCurrentProcess(), 8 /* TOKEN_QUERY */, &tok);
        if (!s2 && qit) s3 = qit(tok, 20 /* TokenElevation */, &elev, sizeof(elev), &got2);
        if (!s2 && nc) s4 = nc(tok);
        LOG("    NtOpenProcessToken %08lx, TokenElevation %08lx = %lu, NtClose %08lx\n", (unsigned long)s2, (unsigned long)s3, elev, (unsigned long)s4);
        CHECK(s2 == 0 && s3 == 0 && elev == 1 && s4 == 0, "NtOpenProcessToken / NtQueryInformationToken / NtClose");
    }
    {   /* kernel32.dll's file version follows the NT profile (Chromium's OSInfo::Kernel32Version) */
        typedef BOOL (WINAPI *T_GFV)(LPCWSTR, DWORD, DWORD, LPVOID);
        typedef VOID (WINAPI *T_SNV)(DWORD, DWORD, DWORD);
        T_GFV gfv = (T_GFV)(void *)GetProcAddress(kx, "GetFileVersionInfoW");
        T_SNV snv = (T_SNV)(void *)GetProcAddress(kx, "KexSetNtVersion");
        WCHAR wp[MAX_PATH]; char ap[MAX_PATH];
        DWORD sz, i, ms = 0, ls = 0; BYTE *buf; BOOL ok;
        GetSystemDirectoryA(ap, MAX_PATH - 16); lstrcatA(ap, "\\KERNEL32.DLL");
        MultiByteToWideChar(CP_ACP, 0, ap, -1, wp, MAX_PATH);
        sz = GetFileVersionInfoSizeW(wp, NULL);
        buf = sz ? (BYTE *)malloc(sz) : NULL;
        if (snv) snv(10, 0, 19044);                               /* what the api-ms shells pass under Windows 10 21H2 */
        ok = buf && gfv && gfv(wp, 0, sz, buf);
        LOG("    GetFileVersionInfoW: size %lu, result %d, error %lu\n", sz, ok, ok ? 0 : GetLastError());
        if (ok)
            for (i = 0; i + 16 <= sz; i += 4) if (*(DWORD *)(buf + i) == 0xFEEF04BDUL) { ms = *(DWORD *)(buf + i + 8); ls = *(DWORD *)(buf + i + 12); break; }
        LOG("    GetFileVersionInfoW(KERNEL32.DLL) under a 10.0.19044 profile: %lu.%lu.%lu.%lu\n", ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF);
        CHECK(ms == 0x000A0000 && (ls >> 16) == 19044, "kernel32.dll file version follows the NT profile");
        free(buf);
    }
    {   /* the user's identity: token user SID as a string and back (Chrome's per-user registry suffix) */
        typedef BOOL (WINAPI *T_GTI)(HANDLE, DWORD, LPVOID, DWORD, PDWORD);
        typedef BOOL (WINAPI *T_S2W)(PSID, LPWSTR *);
        typedef BOOL (WINAPI *T_W2S)(LPCWSTR, PSID *);
        T_GTI gti = (T_GTI)(void *)GetProcAddress(kx, "GetTokenInformation");
        T_S2W s2w = (T_S2W)(void *)GetProcAddress(kx, "ConvertSidToStringSidW");
        T_W2S w2s = (T_W2S)(void *)GetProcAddress(kx, "ConvertStringSidToSidW");
        DWORD need = 0, buf[32]; LPWSTR str = NULL; PSID back = NULL; char a[64] = "";
        BOOL ok1 = FALSE, ok2 = FALSE, ok3 = FALSE, small;
        small = gti && !gti((HANDLE)(ULONG_PTR)0xCAFE, 1 /* TokenUser */, NULL, 0, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER;
        if (gti && need <= sizeof(buf)) ok1 = gti((HANDLE)(ULONG_PTR)0xCAFE, 1, buf, sizeof(buf), &need);
        if (ok1 && s2w) ok2 = s2w((PSID)(ULONG_PTR)buf[0], &str);
        if (ok2) WideCharToMultiByte(CP_ACP, 0, str, -1, a, sizeof(a), NULL, NULL);
        if (ok2 && w2s) ok3 = w2s(str, &back) && EqualSid(back, (PSID)(ULONG_PTR)buf[0]);
        LOG("    token user: size query %d (%lu bytes), SID %s, back to SID %d\n", small, need, a, ok3);
        CHECK(small && ok1 && !lstrcmpA(a, "S-1-5-21-0-0-0-1000") && ok3, "token user SID as a string and back");
        if (str) LocalFree(str);
        if (back) LocalFree(back);
    }
    {   /* KernelEx 4.5.2 stubs Chrome imports: computer name, ReplaceFile */
        typedef BOOL (WINAPI *T_CNX)(int, LPWSTR, LPDWORD);
        typedef BOOL (WINAPI *T_RF)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, LPVOID, LPVOID);
        T_CNX cnx = (T_CNX)(void *)GetProcAddress(kx, "GetComputerNameExW");
        T_RF rf = (T_RF)(void *)GetProcAddress(kx, "ReplaceFileW");
        WCHAR nm[64]; DWORD n = 64; char got[16] = ""; HANDLE f; DWORD w; BOOL ok1, ok2 = FALSE;
        ok1 = cnx && cnx(0 /* ComputerNameNetBIOS */, nm, &n) && n > 0;
        LOG("    GetComputerNameExW: %d, %lu characters\n", ok1, n);
        CHECK(ok1, "GetComputerNameExW (NetBIOS name)");
        f = CreateFileA("C:\\KEXTEST\\RF_OLD.TMP", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) { WriteFile(f, "old", 3, &w, NULL); CloseHandle(f); }
        f = CreateFileA("C:\\KEXTEST\\RF_NEW.TMP", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) { WriteFile(f, "new", 3, &w, NULL); CloseHandle(f); }
        if (rf && rf(L"C:\\KEXTEST\\RF_OLD.TMP", L"C:\\KEXTEST\\RF_NEW.TMP", NULL, 0, NULL, NULL)) {
            f = CreateFileA("C:\\KEXTEST\\RF_OLD.TMP", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            if (f != INVALID_HANDLE_VALUE) { ReadFile(f, got, 3, &w, NULL); CloseHandle(f); }
            ok2 = !lstrcmpA(got, "new") && GetFileAttributesA("C:\\KEXTEST\\RF_NEW.TMP") == 0xFFFFFFFF;
        }
        LOG("    ReplaceFileW: content now \"%s\"\n", got);
        CHECK(ok2, "ReplaceFileW replaces the file");
        DeleteFileA("C:\\KEXTEST\\RF_OLD.TMP"); DeleteFileA("C:\\KEXTEST\\RF_NEW.TMP");
    }
    {   /* read-only shared memory stays read-only (Chromium's PlatformSharedMemoryRegion check) */
        typedef HANDLE (WINAPI *T_CFM)(HANDLE, LPSECURITY_ATTRIBUTES, DWORD, DWORD, DWORD, LPCSTR);
        typedef BOOL (WINAPI *T_DH)(HANDLE, HANDLE, HANDLE, LPHANDLE, DWORD, BOOL, DWORD);
        typedef BOOL (WINAPI *T_CH)(HANDLE);
        T_CFM cfm = (T_CFM)(void *)GetProcAddress(kx, "CreateFileMappingA");
        T_DH dh = (T_DH)(void *)GetProcAddress(kx, "DuplicateHandle");
        T_CH ch = (T_CH)(void *)GetProcAddress(kx, "CloseHandle");
        HANDLE w = NULL, ro = NULL, w2 = NULL, rw = NULL; BOOL ok1 = FALSE, ok2 = FALSE, ok3 = FALSE;
        if (cfm && dh && ch) {
            w = cfm(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
            ok1 = w && dh(GetCurrentProcess(), w, GetCurrentProcess(), &rw, FILE_MAP_READ | FILE_MAP_WRITE | 1, FALSE, 0);
            ok2 = w && dh(GetCurrentProcess(), w, GetCurrentProcess(), &ro, FILE_MAP_READ | 1 /* SECTION_QUERY */, FALSE, DUPLICATE_CLOSE_SOURCE);
            ok3 = ok2 && !dh(GetCurrentProcess(), ro, GetCurrentProcess(), &w2, FILE_MAP_WRITE, FALSE, 0) && GetLastError() == ERROR_ACCESS_DENIED;
            if (w2) ch(w2);
            if (ro) ch(ro);
            if (rw) ch(rw);
        }
        LOG("    section handles: writable copy %d, read-only copy %d, write access from read-only refused %d\n", ok1, ok2, ok3);
        CHECK(ok1 && ok2 && ok3, "read-only section handle cannot be duplicated for writing");
    }
    LOG("    %lu cache descriptors from CPUID\n", caches);
    len = sizeof(exbuf);
    CHECK(pGetLogicalProcessorInformationEx(RelationAll, (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)exbuf, &len), "LPIEx all");
    {   /* walk records: sizes must chain exactly to len */
        DWORD off = 0, recs = 0;
        while (off < len) { PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX e = (void *)(exbuf + off); if (!e->Size) break; off += e->Size; recs++; }
        CHECK(off == len && recs >= 4, "LPIEx record chain off=%lu len=%lu recs=%lu", off, len, recs);
    }
    CHECK(pGetActiveProcessorCount(0xFFFF) == 1, "active processors");

    GetModuleFileNameA(NULL, self, MAX_PATH);
    CHECK(pK32GetModuleInformation(GetCurrentProcess(), NULL, &mi, sizeof(mi)) &&
          mi.lpBaseOfDll == GetModuleHandleA(NULL) && mi.SizeOfImage > 0, "GetModuleInformation self");
    CHECK(pK32GetModuleInformation(GetCurrentProcess(), kx, &mi, sizeof(mi)) && mi.lpBaseOfDll == kx, "GetModuleInformation kexnt");
    CHECK(pK32EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &n) && n >= 2 * sizeof(HMODULE), "EnumProcessModules n=%lu", n);
    CHECK(mods[0] == GetModuleHandleA(NULL), "exe listed first (%p vs %p)", mods[0], GetModuleHandleA(NULL));
    {
        int found = 0; for (i = 0; i < n / sizeof(HMODULE) && i < 256; i++) found |= mods[i] == kx;
        CHECK(found, "kexnt.dll present in module list");
    }
    CHECK(pK32EnumProcessModules(GetCurrentProcess(), mods, sizeof(HMODULE), &n) && mods[0] == GetModuleHandleA(NULL),
          "small buffer still returns exe first and full size (%lu)", n);
    CHECK(pK32GetModuleFileNameExA(GetCurrentProcess(), NULL, path, MAX_PATH) == strlen(self) && !lstrcmpiA(path, self),
          "GetModuleFileNameExA self '%s'", path);
    CHECK(pK32GetModuleFileNameExA(GetCurrentProcess(), NULL, path, 4) == 3 && path[3] == 0, "truncation to 3 chars");
    CHECK(pK32GetModuleBaseNameA(GetCurrentProcess(), kx, path, MAX_PATH) && !lstrcmpiA(path, "kexnt.dll"), "base name '%s'", path);
    n = MAX_PATH;
    CHECK(pQueryFullProcessImageNameW(GetCurrentProcess(), 0, wpath, &n) && n == strlen(self), "QueryFullProcessImageNameW n=%lu", n);
    n = 2;
    CHECK(!pQueryFullProcessImageNameW(GetCurrentProcess(), 0, wpath, &n) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "QFPIN small buffer");
    CHECK(pK32GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc)) && pmc.PagefileUsage > 0, "memory info %lu KB",
          (unsigned long)(pmc.PagefileUsage / 1024));
    {   /* build 79: committed pages of this process report Valid (Chromium memory dumps) */
        static volatile BYTE pg[8192]; struct { void *va; ULONG_PTR attr; } ws[2];
        pg[0] = 1; ws[0].va = (void *)pg; ws[0].attr = 0xFF; ws[1].va = (void *)0x10; ws[1].attr = 0xFF;
        CHECK(pK32QueryWorkingSetEx(GetCurrentProcess(), ws, sizeof(ws)) && (ws[0].attr & 1) && !(ws[1].attr & 1),
              "QueryWorkingSetEx valid %lu / %lu", (unsigned long)ws[0].attr, (unsigned long)ws[1].attr);
    }

    {
        SIZE_T sz = 0; BYTE buf[256]; DWORD_PTR v = 1;
        CHECK(!pInitializeProcThreadAttributeList(NULL, 2, 0, &sz) && sz && sz <= sizeof(buf), "PTA size %lu", (unsigned long)sz);
        CHECK(pInitializeProcThreadAttributeList((LPPROC_THREAD_ATTRIBUTE_LIST)buf, 2, 0, &sz), "PTA init");
        CHECK(pUpdateProcThreadAttribute((LPPROC_THREAD_ATTRIBUTE_LIST)buf, 0, 0x20007, &v, sizeof(v), NULL, NULL), "PTA update");
        CHECK(!pUpdateProcThreadAttribute((LPPROC_THREAD_ATTRIBUTE_LIST)buf, 0, 0x20007, &v, sizeof(v), NULL, NULL), "PTA dup rejected");
        pDeleteProcThreadAttributeList((LPPROC_THREAD_ATTRIBUTE_LIST)buf);
    }
    pGetCurrentThreadStackLimits(&lo, &hi);
    CHECK(lo < (ULONG_PTR)&local && (ULONG_PTR)&local < hi, "stack limits %08lx < %p < %08lx", (unsigned long)lo, (void *)&local, (unsigned long)hi);
    CHECK(pGetTickCount64() > 0, "GetTickCount64");
    pGetSystemTimePreciseAsFileTime(&a); Sleep(15); pGetSystemTimePreciseAsFileTime(&b);
    ua = ((ULONGLONG)a.dwHighDateTime << 32) | a.dwLowDateTime; ub = ((ULONGLONG)b.dwHighDateTime << 32) | b.dwLowDateTime;
    CHECK(ub > ua && ub - ua >= 100000, "precise time advances (%lu us)", (unsigned long)((ub - ua) / 10));
    CHECK(pGetProductInfo(10, 0, 0, 0, &type) && type == PRODUCT_PROFESSIONAL, "GetProductInfo %lu", type);
}

/* ------------------------------ locale names ------------------------------ */
/* UTF-16 equals ASCII literal */
static int weq(const WCHAR *w, const char *a)
{
    while (*a) if (*w++ != (WCHAR)(unsigned char)*a++) return 0;
    return *w == 0;
}
/* printable copy of a UTF-16 string for the log (non-ASCII as '?') */
static const char *wa(const WCHAR *w)
{
    static char b[4][128]; static int k;
    char *o = b[k++ & 3]; int i;
    for (i = 0; w[i] && i < 127; i++) o[i] = w[i] < 128 ? (char)w[i] : '?';
    o[i] = 0;
    return o;
}

static int g_enum_n, g_enum_enus;
static BOOL CALLBACK enum_cb(LPWSTR name, DWORD flags, LPARAM lp)
{
    g_enum_n++;
    if (weq(name, "en-US")) g_enum_enus = 1;
    return TRUE;
}

static void test_locale(void)
{
    WCHAR w[128]; DWORD num = 0; ULONG n = 0, cnt = 0; int r;
    SYSTEMTIME st; NUMBERFMTW nf;
    LOG("[locale names]  unicode collation backend: %s\n", pKexNlsUnicodeBackend() ? "KernelEx" : "ANSI fallback");

    /* LCID <-> name (pure table, independent of the installed locale) */
    CHECK(pLCIDToLocaleName(0x0409, w, 128, 0) == 6 && weq(w, "en-US"), "LCIDToLocaleName(0409) '%s'", wa(w));
    CHECK(pLCIDToLocaleName(0x0407, w, 128, 0) == 6 && weq(w, "de-DE"), "LCIDToLocaleName(0407) '%s'", wa(w));
    CHECK(pLCIDToLocaleName(0x0009, w, 128, LOCALE_ALLOW_NEUTRAL_NAMES) == 3 && weq(w, "en"), "neutral 0009 '%s'", wa(w));
    CHECK(pLCIDToLocaleName(0x0009, w, 128, 0) == 6 && weq(w, "en-US"), "0009 without ALLOW_NEUTRAL '%s'", wa(w));
    CHECK(pLCIDToLocaleName(0x007F, w, 128, 0) == 1 && w[0] == 0, "invariant -> empty name");
    CHECK(pLCIDToLocaleName(0x0409, NULL, 0, 0) == 6, "size query");
    SetLastError(0);
    CHECK(!pLCIDToLocaleName(0x0409, w, 3, 0) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "small buffer (err %lu)", GetLastError());
    CHECK(!pLCIDToLocaleName(0x7777, w, 128, 0), "unknown LCID rejected");
    CHECK(pLocaleNameToLCID(L"en-US", 0) == 0x0409, "LocaleNameToLCID(en-US)");
    CHECK(pLocaleNameToLCID(L"EN-us", 0) == 0x0409, "name lookup is case-insensitive");
    CHECK(pLocaleNameToLCID(L"de", 0) == 0x0407, "de -> de-DE");
    CHECK(pLocaleNameToLCID(L"de", LOCALE_ALLOW_NEUTRAL_NAMES) == 0x0007, "de neutral -> 0007");
    CHECK(pLocaleNameToLCID(L"zh-Hans", 0) == 0x0804, "zh-Hans -> zh-CN (%04lx)", pLocaleNameToLCID(L"zh-Hans", 0));
    CHECK(pLocaleNameToLCID(L"", 0) == 0x007F, "invariant name");
    SetLastError(0);
    CHECK(pLocaleNameToLCID(L"xx-YY", 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "unknown name rejected");
    CHECK(pIsValidLocaleName(L"sl-SI") && !pIsValidLocaleName(L"bogus") && !pIsValidLocaleName(NULL), "IsValidLocaleName");
    CHECK(pResolveLocaleName(L"fr", w, 128) && weq(w, "fr-FR"), "ResolveLocaleName(fr) '%s'", wa(w));
    r = pGetUserDefaultLocaleName(w, 128);
    LOG("    user default locale %s (LCID %04lx), system %s\n", wa(w), (unsigned long)GetUserDefaultLCID(),
        pGetSystemDefaultLocaleName(w + 64, 64) ? wa(w + 64) : "?");
    CHECK(r > 1 && LANGIDFROMLCID(pLocaleNameToLCID(w, 0)) == LANGIDFROMLCID(GetUserDefaultLCID()), "user default name round-trips");
    g_enum_n = g_enum_enus = 0;
    CHECK(pEnumSystemLocalesEx(enum_cb, LOCALE_WINDOWS, 0, NULL) && g_enum_n > 0 && g_enum_enus, "EnumSystemLocalesEx %d locales", g_enum_n);

    /* GetLocaleInfoEx: computed NT6 types + Win98 ANSI data */
#define LI(name, type, want) CHECK(pGetLocaleInfoEx(L##name, type, w, 128) && weq(w, want), "GetLocaleInfoEx(%s, %s) '%s'", name, #type, wa(w))
    LI("en-US", LOCALE_SNAME, "en-US");
    LI("en-US", LOCALE_SPARENT, "en");
    LI("en", LOCALE_SPARENT, "");
    LI("en-US", LOCALE_SISO639LANGNAME, "en");
    LI("en-US", LOCALE_SISO3166CTRYNAME, "US");
    LI("es-ES_tradnl", LOCALE_SISO3166CTRYNAME, "ES");
    LI("en-US", LOCALE_SENGLANGUAGE | LOCALE_NOUSEROVERRIDE, "English");
    LI("en-US", LOCALE_SDECIMAL | LOCALE_NOUSEROVERRIDE, ".");
    LI("de-DE", LOCALE_SDECIMAL | LOCALE_NOUSEROVERRIDE, ",");
    LI("en-US", LOCALE_SNAN, "NaN");
    LI("en-US", LOCALE_IREADINGLAYOUT, "0");
    LI("ar-SA", LOCALE_IREADINGLAYOUT, "1");
    LI("de-DE", LOCALE_SSHORTTIME | LOCALE_NOUSEROVERRIDE, "HH:mm");
    LI("en-US", LOCALE_SENGLISHDISPLAYNAME | LOCALE_NOUSEROVERRIDE, "English (United States)");
    CHECK(pGetLocaleInfoEx(L"en-US", LOCALE_SPERMILLE, w, 128) == 2 && w[0] == 0x2030, "SPERMILLE U+2030");
    CHECK(pGetLocaleInfoEx(L"en-US", LOCALE_IDEFAULTANSICODEPAGE | LOCALE_RETURN_NUMBER, (LPWSTR)&num, 2) == 2 && num == 1252,
          "IDEFAULTANSICODEPAGE as number = %lu", num);
    CHECK(pGetLocaleInfoEx(L"en-US", LOCALE_SNAME, NULL, 0) == 6, "GetLocaleInfoEx size query");
    CHECK(!pGetLocaleInfoEx(L"xx-YY", LOCALE_SNAME, w, 128), "GetLocaleInfoEx unknown locale");

    /* formatting through the ANSI Win98 functions */
    CHECK(pGetNumberFormatEx(L"en-US", LOCALE_NOUSEROVERRIDE, L"1234.5", NULL, w, 128) && weq(w, "1,234.50"),
          "GetNumberFormatEx '%s'", wa(w));
    nf.NumDigits = 1; nf.LeadingZero = 1; nf.Grouping = 3; nf.lpDecimalSep = L","; nf.lpThousandSep = L"."; nf.NegativeOrder = 1;
    CHECK(pGetNumberFormatEx(L"en-US", 0, L"-1234.56", &nf, w, 128) && weq(w, "-1.234,6"), "GetNumberFormatEx custom '%s'", wa(w));
    CHECK(pGetCurrencyFormatEx(L"en-US", LOCALE_NOUSEROVERRIDE, L"1234.5", NULL, w, 128) && weq(w, "$1,234.50"),
          "GetCurrencyFormatEx '%s'", wa(w));
    memset(&st, 0, sizeof(st));
    st.wYear = 2026; st.wMonth = 10; st.wDay = 31; st.wDayOfWeek = 6; st.wHour = 13; st.wMinute = 5; st.wSecond = 9;
    CHECK(pGetDateFormatEx(L"en-US", 0, &st, L"yyyy-MM-dd", w, 128, NULL) == 11 && weq(w, "2026-10-31"), "GetDateFormatEx '%s'", wa(w));
    CHECK(pGetDateFormatEx(L"en-US", 0, &st, L"dddd, MMMM d", w, 128, NULL) && weq(w, "Saturday, October 31"),
          "GetDateFormatEx names '%s'", wa(w));
    CHECK(pGetDateFormatEx(L"en-US", 0, &st, L"yyyy-MM-dd", NULL, 0, NULL) == 11, "GetDateFormatEx size query");
    CHECK(pGetTimeFormatEx(L"en-US", 0, &st, L"HH:mm:ss", w, 128) == 9 && weq(w, "13:05:09"), "GetTimeFormatEx '%s'", wa(w));

    /* collation / mapping */
    CHECK(pCompareStringEx(L"en-US", 0, L"apple", -1, L"Banana", -1, NULL, NULL, 0) == CSTR_LESS_THAN, "CompareStringEx linguistic order");
    CHECK(pCompareStringEx(L"en-US", NORM_IGNORECASE, L"ABC", -1, L"abc", -1, NULL, NULL, 0) == CSTR_EQUAL, "NORM_IGNORECASE");
    CHECK(pCompareStringEx(L"en-US", LINGUISTIC_IGNORECASE, L"ABC", 3, L"abc", 3, NULL, NULL, 0) == CSTR_EQUAL, "LINGUISTIC_IGNORECASE");
    CHECK(pCompareStringEx(NULL, 0, L"b", -1, L"a", -1, NULL, NULL, 0) == CSTR_GREATER_THAN, "user-default locale (NULL name)");
    r = pLCMapStringEx(L"en-US", LCMAP_UPPERCASE, L"hello", -1, w, 128, NULL, NULL, 0);
    CHECK(r == 6 && weq(w, "HELLO"), "LCMapStringEx upper r=%d '%s'", r, wa(w));
    r = pLCMapStringEx(L"en-US", LCMAP_LOWERCASE, L"MiXeD", 5, w, 128, NULL, NULL, 0);
    CHECK(r == 5 && w[0] == 'm' && w[4] == 'd', "LCMapStringEx lower r=%d", r);
    CHECK(pLCMapStringEx(L"en-US", LCMAP_SORTKEY, L"abc", -1, NULL, 0, NULL, NULL, 0) > 0, "LCMapStringEx sort key size");
    CHECK(pCompareStringOrdinal(L"abc", -1, L"ABC", -1, TRUE) == CSTR_EQUAL, "ordinal ignore case");
    CHECK(pCompareStringOrdinal(L"abc", -1, L"ABC", -1, FALSE) == CSTR_GREATER_THAN, "ordinal exact 'a' > 'A'");
    CHECK(pCompareStringOrdinal(L"ab", -1, L"abc", -1, FALSE) == CSTR_LESS_THAN, "ordinal prefix shorter");
    CHECK(pCompareStringOrdinal(L"\x0434\x00E9", 2, L"\x0414\x00C9", 2, TRUE) == CSTR_EQUAL, "ordinal ignore case Cyrillic/Latin-1");

    /* UI languages */
    CHECK(pGetUserPreferredUILanguages(MUI_LANGUAGE_NAME, &cnt, NULL, &n) && cnt == 1 && n > 2, "UI languages size n=%lu", n);
    CHECK(n <= 128 && pGetUserPreferredUILanguages(MUI_LANGUAGE_NAME, &cnt, w, &n) && w[n - 1] == 0 && w[n - 2] == 0,
          "UI languages list '%s' double-NUL", wa(w));
    n = 128;
    CHECK(pGetUserPreferredUILanguages(MUI_LANGUAGE_ID, &cnt, w, &n) && n == 6 && w[4] == 0, "UI language id '%s'", wa(w));
    CHECK(pSetThreadPreferredUILanguages(MUI_LANGUAGE_NAME, L"en-US\0", &n), "SetThreadPreferredUILanguages accepted");
}

static int g_nopause;
static int finish(int code)
{
    if (g_log) { fclose(g_log); g_log = NULL; }
    if (!g_nopause) {   /* Win98 closes the console window on exit when started from Explorer */
        printf("\nPress Enter to close...");
        fflush(stdout);
        getchar();
    }
    return code;
}


/* ============================ vectored exception handling ============================ */
extern char kt_av_site[], kt_bp_site[];
/* build 120: the fault goes to a page this test reserved and never committed (an access violation on every
 * Windows). Builds up to 119 wrote to address 0, which faults in the VMware VM but NOT in the QEMU VM (kextest
 * 119 there: "order ''" - no exception at all, and the other-thread test passed only because nothing faulted).
 * movl %eax, (%ecx)  ->  89 01 (2 bytes) */
static volatile DWORD *g_av_page;
static void __attribute__((noinline)) do_av(void)
{ __asm__ __volatile__(".globl _kt_av_site\n_kt_av_site:\n\tmovl %%eax, (%%ecx)\n" :: "c"(g_av_page) : "eax", "memory"); }
#define KT_AV_LEN 2
static void __attribute__((noinline)) do_bp(void)
{ __asm__ __volatile__(".globl _kt_bp_site\n_kt_bp_site:\n\tint3\n\tnop\n" ::: "memory"); }

static char g_order[32];
static int  g_norder;
static volatile LONG g_veh_hits, g_bp_eip_delta = -99;
static void mark(char c) { if (g_norder < 31) g_order[g_norder++] = c; g_order[g_norder] = 0; }

static LONG CALLBACK veh_fix(PEXCEPTION_POINTERS ep)
{
    PEXCEPTION_RECORD r = ep->ExceptionRecord;
    InterlockedIncrement(&g_veh_hits);
    if (r->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && r->ExceptionAddress == (PVOID)kt_av_site) {
        mark('A'); ep->ContextRecord->Eip += KT_AV_LEN; return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (r->ExceptionCode == EXCEPTION_BREAKPOINT &&
        (ep->ContextRecord->Eip == (DWORD)kt_bp_site || ep->ContextRecord->Eip == (DWORD)kt_bp_site + 1)) {
        g_bp_eip_delta = (LONG)(ep->ContextRecord->Eip - (DWORD)kt_bp_site);
        mark('B'); ep->ContextRecord->Eip = (DWORD)kt_bp_site + 1; return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (r->ExceptionCode == 0xE0001234) { mark('R'); return EXCEPTION_CONTINUE_EXECUTION; }
    if (r->ExceptionCode == 0xE0005678) { mark('V'); return EXCEPTION_CONTINUE_SEARCH; }
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG CALLBACK veh_first(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0009999) mark('1');
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG CALLBACK veh_last(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0009999) { mark('2'); return EXCEPTION_CONTINUE_EXECUTION; }
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG CALLBACK vch(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0009999) mark('C');
    return EXCEPTION_CONTINUE_SEARCH;
}

/* A classic SEH frame registered by hand (GCC has no __try): proves the normal 9x path still runs. */
typedef struct seh_reg { struct seh_reg *prev; void *handler; } seh_reg;
static EXCEPTION_DISPOSITION __cdecl seh_handler(PEXCEPTION_RECORD r, void *frame, PCONTEXT c, void *dc)
{
    if (r->ExceptionCode == 0xE0005678 && !(r->ExceptionFlags & 6)) { mark('S'); return ExceptionContinueExecution; }
    return ExceptionContinueSearch;
}
static void raise_with_seh(DWORD code)
{
    seh_reg f;
    f.handler = (void *)seh_handler;
    __asm__ __volatile__("movl %%fs:0, %0" : "=r"(f.prev));
    __asm__ __volatile__("movl %0, %%fs:0" :: "r"(&f) : "memory");
    RaiseException(code, 0, 0, NULL);
    __asm__ __volatile__("movl %0, %%fs:0" :: "r"(f.prev) : "memory");
}
static DWORD WINAPI av_thread(LPVOID p) { do_av(); return 7; }

static void test_veh(void)
{
    PVOID h, h1, h2, hc;
    HANDLE th;
    DWORD code = 0, tid;
    LOG("[vectored exceptions]\n");
    h = pAddVectoredExceptionHandler(1, veh_fix);
    CHECK(h != NULL, "AddVectoredExceptionHandler");
    LOG("    hook state %ld (1 = KERNEL32 dispatcher hooked)\n", pKexVehState());
    {   /* big-file section hook (KERNEL32 map_section), same install machinery */
        typedef LONG (WINAPI *T_BA)(void); typedef LONG (WINAPI *T_BS)(PDWORD, PDWORD);
        T_BA ba = (T_BA)(void *)GetProcAddress(kx, "KexBigSecActivate");
        T_BS bs = (T_BS)(void *)GetProcAddress(kx, "KexBigSecState");
        if (!ba || !bs) CHECK(0, "kexnt exports KexBigSecActivate/KexBigSecState");
        else {
            LONG st = ba(); DWORD c = 0, f = 0;
            bs(&c, &f);
            LOG("    big-file section hook state %ld (1 = KERNEL32 section mapper hooked; -3 routine not found,\n"
                "      -5 no room in KERNEL32, -6/-9/-10/-12/-13/-14 KernelEx process storage, -8 foreign hook, -11 not writable)\n", st);
            CHECK(st == 1, "big-file section hook installs (state %ld)", st);
            {
                T_BA ea = (T_BA)(void *)GetProcAddress(kx, "KexTlsEntryActivate");
                LONG es = ea ? ea() : -99;
                LOG("    DLL entry hook state %ld (1 = KERNEL32 DLL-entry caller hooked: static TLS before DllMain)\n", es);
                CHECK(es == 1, "DLL entry hook installs (state %ld)", es);
            }
        }
    }
    if (pKexVehState() != 1) {
        CHECK(0, "VEH hook not active (needs KernelEx and Win98 SE KERNEL32 4.10.2222) - skipping fault tests");
        pRemoveVectoredExceptionHandler(h);
        return;
    }
    if (!g_av_page) {
        MEMORY_BASIC_INFORMATION mi;
        g_av_page = (volatile DWORD *)VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
        CHECK(g_av_page && VirtualQuery((LPCVOID)g_av_page, &mi, sizeof(mi)) && mi.State == MEM_RESERVE,
              "a reserved, uncommitted page to fault on (%p)", (void *)g_av_page);
    }
    g_norder = 0; g_order[0] = 0;
    do_av();
    CHECK(!strcmp(g_order, "A"), "access violation fixed by VEH (order '%s')", g_order);
    g_norder = 0; g_order[0] = 0;
    do_bp();
    CHECK(!strcmp(g_order, "B"), "int3 handled by VEH (order '%s')", g_order);
    CHECK(g_bp_eip_delta == 0, "int3 seen NT-style: context Eip = site%+ld (NT: +0)", g_bp_eip_delta);
    g_norder = 0; g_order[0] = 0;
    RaiseException(0xE0001234, 0, 0, NULL);
    CHECK(!strcmp(g_order, "R"), "RaiseException continued by VEH (order '%s')", g_order);
    g_norder = 0; g_order[0] = 0;
    raise_with_seh(0xE0005678);
    CHECK(!strcmp(g_order, "VS"), "VEH first, then SEH frame (order '%s')", g_order);

    h1 = pAddVectoredExceptionHandler(0, veh_last);      /* tail */
    h2 = pAddVectoredExceptionHandler(1, veh_first);     /* head */
    hc = pAddVectoredContinueHandler(0, vch);
    g_norder = 0; g_order[0] = 0;
    RaiseException(0xE0009999, 0, 0, NULL);
    CHECK(!strcmp(g_order, "12C"), "handler order + continue handler (order '%s')", g_order);
    CHECK(pRemoveVectoredExceptionHandler(h2) == 1 && pRemoveVectoredExceptionHandler(h2) == 0, "remove once");
    pRemoveVectoredExceptionHandler(h1); pRemoveVectoredContinueHandler(hc);

    g_norder = 0; g_order[0] = 0;
    th = CreateThread(NULL, 0, av_thread, NULL, 0, &tid);
    WaitForSingleObject(th, 5000); GetExitCodeThread(th, &code); CloseHandle(th);
    CHECK(code == 7 && !strcmp(g_order, "A"), "fault in another thread handled (exit %lu, order '%s')", code, g_order);

    CHECK(pRemoveVectoredExceptionHandler(h) == 1, "RemoveVectoredExceptionHandler");
    g_norder = 0; g_order[0] = 0;
    raise_with_seh(0xE0005678);
    CHECK(!strcmp(g_order, "S"), "after removal only SEH sees it (order '%s')", g_order);
}

/* ============================ version profiles (kexver.dll) ============================ */
static ULONGLONG vscm(ULONGLONG m, DWORD type, BYTE cond)
{
    int i;
    for (i = 0; i < 8; i++) if (type & (1u << i)) m |= (ULONGLONG)cond << (i * 3);
    return m;
}

/* ---------------- Chromium round: functions added for Chromium's imports ---------------- */
#define GP(type, name) type name = (type)(void *)GetProcAddress(kx, &(#name)[2])
typedef DWORD (WINAPI *T_GETTID)(HANDLE);
typedef VOID (WINAPI *T_SLINIT)(PSLIST_HEADER);
typedef PSLIST_ENTRY (WINAPI *T_SLPUSH)(PSLIST_HEADER, PSLIST_ENTRY);
typedef PSLIST_ENTRY (WINAPI *T_SLPOP)(PSLIST_HEADER);
typedef USHORT (WINAPI *T_SLDEPTH)(PSLIST_HEADER);
typedef BOOL (WINAPI *T_FIBHEX)(HANDLE, int, LPVOID, DWORD);
typedef BOOL (WINAPI *T_SFIBH)(HANDLE, int, LPVOID, DWORD);
typedef LONG (WINAPI *T_REGGETW)(HKEY, LPCWSTR, LPCWSTR, DWORD, LPDWORD, PVOID, LPDWORD);
typedef HRESULT (WINAPI *T_KFP)(const GUID *, DWORD, HANDLE, PWSTR *);
typedef PCSTR (WINAPI *T_NTOP)(INT, const void *, PSTR, SIZE_T);
typedef INT (WINAPI *T_PTON)(INT, PCSTR, PVOID);
typedef HRESULT (WINAPI *T_HSCREATE)(const WCHAR *, UINT32, void **);
typedef HRESULT (WINAPI *T_HSREF)(const WCHAR *, UINT32, void *, void **);
typedef PCWSTR (WINAPI *T_HSRAW)(void *, UINT32 *);
typedef HRESULT (WINAPI *T_HSDEL)(void *);
typedef BOOL (WINAPI *T_RAND)(PVOID, SIZE_T);
typedef BOOL (WINAPI *T_CPM)(LPVOID, DWORD, DWORD);
typedef LONG (WINAPI *T_GEOID)(DWORD);
typedef int (WINAPI *T_GEOINFO)(LONG, DWORD, LPWSTR, int, LANGID);
typedef LONG (WINAPI *T_NTQIP)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef VOID (WINAPI *T_RTLINIT)(void *, PCWSTR);
typedef ULONG (WINAPI *T_EVREG)(const GUID *, PVOID, PVOID, PULONGLONG);
typedef HRESULT (WINAPI *T_DPI)(HANDLE, int, UINT *, UINT *);

static DWORD WINAPI tid_thread(LPVOID p) { Sleep(300); return 0; }

static void test_chromium(void)
{
    GP(T_GETTID, p_GetThreadId);
    GP(T_GETTID, p_GetProcessIdOfThread);
    GP(T_SLINIT, p_InitializeSListHead);
    GP(T_SLPUSH, p_InterlockedPushEntrySList);
    GP(T_SLPOP, p_InterlockedPopEntrySList);
    GP(T_SLPOP, p_InterlockedFlushSList);
    GP(T_SLDEPTH, p_QueryDepthSList);
    GP(T_FIBHEX, p_GetFileInformationByHandleEx);
    GP(T_SFIBH, p_SetFileInformationByHandle);
    GP(T_REGGETW, p_RegGetValueW);
    GP(T_KFP, p_SHGetKnownFolderPath);
    GP(T_NTOP, p_inet_ntop);
    GP(T_PTON, p_inet_pton);
    GP(T_HSCREATE, p_WindowsCreateString);
    GP(T_HSREF, p_WindowsCreateStringReference);
    GP(T_HSRAW, p_WindowsGetStringRawBuffer);
    GP(T_HSDEL, p_WindowsDeleteString);
    GP(T_RAND, p_KexGenRandom);
    GP(T_CPM, p_CryptProtectMemory);
    GP(T_CPM, p_CryptUnprotectMemory);
    GP(T_GEOID, p_GetUserGeoID);
    GP(T_GEOINFO, p_GetGeoInfoW);
    GP(T_NTQIP, p_NtQueryInformationProcess);
    GP(T_RTLINIT, p_RtlInitUnicodeString);
    GP(T_EVREG, p_EventRegister);
    GP(T_DPI, p_GetDpiForMonitor);
    LOG("[Chromium round]\n");
    CHECK(p_GetThreadId && p_GetProcessIdOfThread && p_InitializeSListHead && p_InterlockedPushEntrySList &&
          p_InterlockedPopEntrySList && p_InterlockedFlushSList && p_QueryDepthSList && p_GetFileInformationByHandleEx &&
          p_SetFileInformationByHandle && p_RegGetValueW && p_SHGetKnownFolderPath && p_inet_ntop && p_inet_pton &&
          p_WindowsCreateString && p_WindowsCreateStringReference && p_WindowsGetStringRawBuffer && p_WindowsDeleteString &&
          p_KexGenRandom && p_CryptProtectMemory && p_CryptUnprotectMemory && p_GetUserGeoID && p_GetGeoInfoW &&
          p_NtQueryInformationProcess && p_RtlInitUnicodeString && p_EventRegister && p_GetDpiForMonitor, "new exports present");
    if (!(p_GetThreadId && p_InterlockedPushEntrySList && p_RegGetValueW && p_inet_ntop && p_WindowsCreateString &&
          p_KexGenRandom && p_CryptProtectMemory && p_NtQueryInformationProcess && p_SHGetKnownFolderPath &&
          p_GetFileInformationByHandleEx && p_SetFileInformationByHandle && p_GetGeoInfoW && p_EventRegister && p_GetDpiForMonitor)) return;

    {   /* thread / process ids from handles */
        DWORD tid = 0, got, gotp; HANDLE h = CreateThread(NULL, 0, tid_thread, NULL, 0, &tid);
        got = p_GetThreadId(h); gotp = p_GetProcessIdOfThread(h);
        CHECK(got == tid, "GetThreadId(handle) %08lx, CreateThread said %08lx", got, tid);
        CHECK(gotp == GetCurrentProcessId(), "GetProcessIdOfThread %08lx vs %08lx", gotp, GetCurrentProcessId());
        CHECK(p_GetThreadId(GetCurrentThread()) == GetCurrentThreadId(), "GetThreadId(pseudo handle)");
        CHECK(p_GetThreadId((HANDLE)0x12345) == 0, "GetThreadId(bad handle) must be 0");
        WaitForSingleObject(h, 5000); CloseHandle(h);
    }
    {   /* interlocked SLIST */
        static SLIST_HEADER hd __attribute__((aligned(8)));
        static SLIST_ENTRY e[3] __attribute__((aligned(8)));
        PSLIST_ENTRY a, b;
        p_InitializeSListHead(&hd);
        p_InterlockedPushEntrySList(&hd, &e[0]); p_InterlockedPushEntrySList(&hd, &e[1]); p_InterlockedPushEntrySList(&hd, &e[2]);
        CHECK(p_QueryDepthSList(&hd) == 3, "SLIST depth %u", p_QueryDepthSList(&hd));
        a = p_InterlockedPopEntrySList(&hd);
        CHECK(a == &e[2], "SLIST pop is LIFO");
        b = p_InterlockedFlushSList(&hd);
        CHECK(b == &e[1] && b->Next == &e[0] && !p_InterlockedPopEntrySList(&hd), "SLIST flush returns the chain");
    }
    {   /* file information by handle */
        char tmp[MAX_PATH], fn[MAX_PATH]; HANDLE f; DWORD w;
        struct { LONGLONG c, a, wr, ch; DWORD attr; } bi;
        struct { LONGLONG alloc, eof; DWORD links; BOOLEAN del, dir; } si;
        LONGLONG eof = 10;
        GetTempPathA(MAX_PATH, tmp); GetTempFileNameA(tmp, "kxf", 0, fn);
        f = CreateFileA(fn, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        WriteFile(f, "hello world, 25 bytes...", 25, &w, NULL);
        CHECK(p_GetFileInformationByHandleEx(f, 1, &si, sizeof(si)) && si.eof == 25 && !si.dir, "FileStandardInfo eof %ld", (long)si.eof);
        CHECK(p_GetFileInformationByHandleEx(f, 0, &bi, sizeof(bi)) && bi.wr != 0, "FileBasicInfo");
        CHECK(p_SetFileInformationByHandle(f, 6, &eof, sizeof(eof)) && GetFileSize(f, NULL) == 10, "FileEndOfFileInfo -> %lu", GetFileSize(f, NULL));
        CHECK(!p_SetFileInformationByHandle(f, 4, &w, 1) && GetLastError() == ERROR_NOT_SUPPORTED, "FileDispositionInfo reports not supported");
        CloseHandle(f); DeleteFileA(fn);
    }
    {   /* RegGetValueW (REG_SZ conversion, REG_DWORD, type filter) */
        WCHAR buf[MAX_PATH]; DWORD cb = sizeof(buf), type = 0, dw = 0, cbd = 4; LONG r;
        r = p_RegGetValueW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion", L"ProgramFilesDir",
                           0x02 /*RRF_RT_REG_SZ*/, &type, buf, &cb);
        CHECK(r == 0 && type == REG_SZ && buf[1] == L':' && cb == (lstrlenW(buf) + 1) * 2, "RegGetValueW ProgramFilesDir r=%ld", r);
        r = p_RegGetValueW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion", L"ProgramFilesDir",
                           0x10 /*RRF_RT_REG_DWORD*/, &type, &dw, &cbd);
        CHECK(r == ERROR_UNSUPPORTED_TYPE, "RegGetValueW type filter r=%ld", r);
    }
    {   /* known folders */
        static const GUID roaming = {0x3EB685DB,0x65F9,0x4CF6,{0xA0,0x3A,0xE3,0xEF,0x65,0x72,0x9F,0x3D}};
        static const GUID local = {0xF1B32785,0x6FBA,0x4FCF,{0x9D,0x55,0x7B,0x8E,0x7F,0x15,0x70,0x91}};
        PWSTR p = NULL; HRESULT hr = p_SHGetKnownFolderPath(&roaming, 0, NULL, &p);
        CHECK(hr == S_OK && p && p[1] == L':', "FOLDERID_RoamingAppData hr=%08lx", (unsigned long)hr);
        if (p) { char a[MAX_PATH]; WideCharToMultiByte(CP_ACP, 0, p, -1, a, MAX_PATH, NULL, NULL); LOG("  RoamingAppData = %s\n", a); CoTaskMemFree(p); }
        p = NULL; hr = p_SHGetKnownFolderPath(&local, 0x8000, NULL, &p);
        CHECK(hr == S_OK && p, "FOLDERID_LocalAppData hr=%08lx", (unsigned long)hr);
        if (p) { char a[MAX_PATH]; WideCharToMultiByte(CP_ACP, 0, p, -1, a, MAX_PATH, NULL, NULL); LOG("  LocalAppData   = %s\n", a); CoTaskMemFree(p); }
    }
    {   /* inet_ntop / inet_pton */
        BYTE v6[16], v4[4]; char s[64];
        CHECK(p_inet_pton(23, "2001:db8::1", v6) == 1 && v6[0] == 0x20 && v6[15] == 1, "inet_pton v6");
        CHECK(p_inet_ntop(23, v6, s, sizeof(s)) && !strcmp(s, "2001:db8::1"), "inet_ntop v6 '%s'", s);
        CHECK(p_inet_pton(2, "192.168.1.20", v4) == 1 && p_inet_ntop(2, v4, s, sizeof(s)) && !strcmp(s, "192.168.1.20"), "v4 round trip '%s'", s);
        CHECK(p_inet_pton(23, "::ffff:10.0.0.1", v6) == 1 && p_inet_ntop(23, v6, s, sizeof(s)) && !strcmp(s, "::ffff:10.0.0.1"), "v4-mapped '%s'", s);
        CHECK(p_inet_pton(2, "300.1.1.1", v4) == 0, "bad v4 rejected");
    }
    {   /* HSTRING */
        void *h = NULL, *r = NULL; BYTE hdr[24]; UINT32 n = 0; PCWSTR raw;
        CHECK(p_WindowsCreateString(L"chromium", 8, &h) == S_OK && h, "WindowsCreateString");
        raw = p_WindowsGetStringRawBuffer(h, &n);
        CHECK(n == 8 && raw && raw[0] == L'c' && raw[8] == 0, "raw buffer len %u", n);
        CHECK(p_WindowsCreateStringReference(L"ref", 3, hdr, &r) == S_OK && r == hdr, "fast-pass reference");
        CHECK(p_WindowsDeleteString(h) == S_OK && p_WindowsDeleteString(r) == S_OK, "delete");
        raw = p_WindowsGetStringRawBuffer(NULL, &n);
        CHECK(raw && !raw[0] && n == 0, "NULL HSTRING is empty");
    }
    {   /* random numbers + CryptProtectMemory */
        BYTE a[64], b[64], m[32], orig[32]; int i, same = 0, zero = 0;
        p_KexGenRandom(a, sizeof(a)); p_KexGenRandom(b, sizeof(b));
        for (i = 0; i < 64; i++) { same += a[i] == b[i]; zero += !a[i]; }
        CHECK(same < 8 && zero < 8, "random output looks random (same %d, zero %d)", same, zero);
        for (i = 0; i < 32; i++) m[i] = orig[i] = (BYTE)i;
        CHECK(p_CryptProtectMemory(m, 32, 0) && memcmp(m, orig, 32), "CryptProtectMemory changes data");
        CHECK(p_CryptUnprotectMemory(m, 32, 0) && !memcmp(m, orig, 32), "CryptUnprotectMemory restores it");
        CHECK(!p_CryptProtectMemory(m, 30, 0), "size not a multiple of 16 rejected");
    }
    {   /* misc */
        struct { LONG exit; PVOID peb; ULONG_PTR aff; LONG prio; ULONG_PTR pid, ppid; } pbi; ULONG rl = 0; LONG st;
        WCHAR iso[8] = { 0 }; LONG geo = p_GetUserGeoID(16); ULONGLONG eh = 0; UINT dx = 0, dy = 0;
        struct { USHORT l, m; PWSTR b; } us;
        st = p_NtQueryInformationProcess(GetCurrentProcess(), 0, &pbi, sizeof(pbi), &rl);
        CHECK(st == 0 && pbi.pid == GetCurrentProcessId() && pbi.peb, "NtQueryInformationProcess basic st=%08lx", (unsigned long)st);
        if (geo != -1) CHECK(p_GetGeoInfoW(geo, 4, iso, 8, 0) == 3, "GetGeoInfoW ISO2 for geo %ld", geo);
        LOG("  user GeoID %ld (%c%c)\n", geo, (char)iso[0], (char)iso[1]);
        p_RtlInitUnicodeString(&us, L"abc");
        CHECK(us.l == 6 && us.m == 8, "RtlInitUnicodeString lengths");
        CHECK(p_EventRegister(&IID_IUnknown, NULL, NULL, &eh) == 0 && eh, "EventRegister succeeds");
        CHECK(p_GetDpiForMonitor(NULL, 0, &dx, &dy) == S_OK && dx >= 72 && dx == dy, "GetDpiForMonitor %u", dx);
    }
}

/* ---------------- named pipes (pipe_ext.c) ---------------- */
typedef HANDLE (WINAPI *T_CNPW)(LPCWSTR, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, LPSECURITY_ATTRIBUTES);
typedef HANDLE (WINAPI *T_CFW)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef BOOL (WINAPI *T_CONN)(HANDLE, LPOVERLAPPED);
typedef BOOL (WINAPI *T_RF)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL (WINAPI *T_WF)(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL (WINAPI *T_GOR)(HANDLE, LPOVERLAPPED, LPDWORD, BOOL);
typedef BOOL (WINAPI *T_SNPHS)(HANDLE, LPDWORD, LPDWORD, LPDWORD);
typedef BOOL (WINAPI *T_TNP)(HANDLE, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL (WINAPI *T_CIOX)(HANDLE, LPOVERLAPPED);
typedef BOOL (WINAPI *T_PNP)(HANDLE, LPVOID, DWORD, LPDWORD, LPDWORD, LPDWORD);
typedef BOOL (WINAPI *T_H)(HANDLE);
typedef DWORD (WINAPI *T_GFT)(HANDLE);
typedef BOOL (WINAPI *T_GNPC)(HANDLE, PULONG);
typedef BOOL (WINAPI *T_WNPW)(LPCWSTR, DWORD);

static struct {
    T_CNPW CreateNamedPipeW; T_CFW CreateFileW; T_CONN ConnectNamedPipe; T_RF ReadFile; T_WF WriteFile;
    T_GOR GetOverlappedResult; T_SNPHS SetNamedPipeHandleState; T_TNP TransactNamedPipe; T_CIOX CancelIoEx;
    T_PNP PeekNamedPipe; T_H DisconnectNamedPipe; T_GFT GetFileType; T_GNPC GetNamedPipeClientProcessId;
    T_WNPW WaitNamedPipeW;
} np;

static BOOL np_resolve(void)
{
#define NPR(f) (*(FARPROC *)&np.f = GetProcAddress(kx, #f)) != NULL
    return NPR(CreateNamedPipeW) && NPR(CreateFileW) && NPR(ConnectNamedPipe) && NPR(ReadFile) && NPR(WriteFile) &&
           NPR(GetOverlappedResult) && NPR(SetNamedPipeHandleState) && NPR(TransactNamedPipe) && NPR(CancelIoEx) &&
           NPR(PeekNamedPipe) && NPR(DisconnectNamedPipe) && NPR(GetFileType) && NPR(GetNamedPipeClientProcessId) &&
           NPR(WaitNamedPipeW);
#undef NPR
}

/* overlapped read on h, waits up to ms; returns bytes or -1 (error in *err) */
static int np_read_ov(HANDLE h, void *buf, DWORD n, DWORD ms, DWORD *err)
{
    OVERLAPPED ov; DWORD got = 0;
    memset(&ov, 0, sizeof(ov)); ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    *err = 0;
    if (!np.ReadFile(h, buf, n, &got, &ov)) {
        *err = GetLastError();
        if (*err == ERROR_IO_PENDING) {
            if (WaitForSingleObject(ov.hEvent, ms) != WAIT_OBJECT_0) { np.CancelIoEx(h, &ov); np.GetOverlappedResult(h, &ov, &got, TRUE); *err = WAIT_TIMEOUT; CloseHandle(ov.hEvent); return -1; }
            *err = np.GetOverlappedResult(h, &ov, &got, FALSE) ? 0 : GetLastError();
        }
    }
    CloseHandle(ov.hEvent);
    return (*err && *err != ERROR_MORE_DATA) ? -1 : (int)got;
}

static HANDLE g_np_srv;
static DWORD WINAPI np_echo_thread(LPVOID p)         /* server side of the TransactNamedPipe test */
{
    char buf[64]; DWORD err, w; int n = np_read_ov(g_np_srv, buf, sizeof(buf), 5000, &err);
    if (n == 4 && !memcmp(buf, "ping", 4)) np.WriteFile(g_np_srv, "pong", 4, &w, NULL);
    return 0;
}

static DWORD WINAPI np_stream_writer(LPVOID p)       /* 100000 bytes through a 32 KB ring */
{
    HANDLE h = (HANDLE)p; BYTE b[3000]; DWORD i, w, sent = 0;
    while (sent < 100000) {
        DWORD k = 100000 - sent < sizeof(b) ? 100000 - sent : sizeof(b);
        for (i = 0; i < k; i++) b[i] = (BYTE)((sent + i) * 7);
        if (!np.WriteFile(h, b, k, &w, NULL) || w != k) return 1;
        sent += k;
    }
    return 0;
}

static const WCHAR NP_NAME_T[] = L"\\\\.\\pipe\\KexNgTest";

/* child mode: kextest pipechild */
static int pipe_child(void)
{
    HANDLE h; DWORD mode = PIPE_READMODE_MESSAGE, w, got = 0; char buf[64];
    if (!np_resolve()) return 2;
    if (!np.WaitNamedPipeW(NP_NAME_T, 5000)) return 3;
    h = np.CreateFileW(NP_NAME_T, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 4;
    if (!np.SetNamedPipeHandleState(h, &mode, NULL, NULL)) return 5;
    if (!np.WriteFile(h, "from child", 10, &w, NULL) || w != 10) return 6;
    if (!np.ReadFile(h, buf, sizeof(buf), &got, NULL) || got != 8 || memcmp(buf, "to child", 8)) return 7;
    CloseHandle(h);
    return 0;
}

static void test_pipes(void)
{
    HANDLE srv, cli, ev, th; OVERLAPPED ov; DWORD n = 0, err, r, avail, left, mode;
    char buf[128]; int k;
    LOG("[named pipes]\n");
    CHECK(np_resolve(), "pipe exports present");
    if (!np.CreateNamedPipeW) return;

    srv = np.CreateNamedPipeW(NP_NAME_T, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                              PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW error %lu", GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return;
    {
        HANDLE s2 = np.CreateNamedPipeW(NP_NAME_T, PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_TYPE_MESSAGE, 1, 0, 0, 0, NULL);
        CHECK(s2 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED, "second FIRST_PIPE_INSTANCE refused (%lu)", GetLastError());
        if (s2 != INVALID_HANDLE_VALUE) CloseHandle(s2);
    }
    CHECK(np.GetFileType(srv) == FILE_TYPE_PIPE, "GetFileType = FILE_TYPE_PIPE");

    ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    memset(&ov, 0, sizeof(ov)); ov.hEvent = ev;
    CHECK(!np.ConnectNamedPipe(srv, &ov) && GetLastError() == ERROR_IO_PENDING, "ConnectNamedPipe(overlapped) pending (%lu)", GetLastError());
    cli = np.CreateFileW(NP_NAME_T, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "client CreateFileW error %lu", GetLastError());
    if (cli == INVALID_HANDLE_VALUE) { CloseHandle(srv); return; }
    CHECK(WaitForSingleObject(ev, 3000) == WAIT_OBJECT_0 && np.GetOverlappedResult(srv, &ov, &n, FALSE), "connect completes");
    {
        ULONG pid = 0;
        CHECK(np.GetNamedPipeClientProcessId(srv, &pid) && pid == GetCurrentProcessId(), "GetNamedPipeClientProcessId");
    }
    {
        HANDLE c2 = np.CreateFileW(NP_NAME_T, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(c2 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PIPE_BUSY, "second client -> ERROR_PIPE_BUSY (%lu)", GetLastError());
    }

    /* messages: boundaries, peek, partial read */
    CHECK(np.WriteFile(cli, "hello", 5, &n, NULL) && n == 5, "client WriteFile");
    CHECK(np.WriteFile(cli, "world!!", 7, &n, NULL) && n == 7, "client WriteFile #2");
    CHECK(np.PeekNamedPipe(srv, buf, 3, &r, &avail, &left) && r == 3 && avail == 12 && left == 2,
          "PeekNamedPipe read %lu avail %lu left %lu", r, avail, left);
    k = np_read_ov(srv, buf, 3, 2000, &err);
    CHECK(k == 3 && err == ERROR_MORE_DATA && !memcmp(buf, "hel", 3), "partial message read -> ERROR_MORE_DATA (%d, %lu)", k, err);
    k = np_read_ov(srv, buf, sizeof(buf), 2000, &err);
    CHECK(k == 2 && !err && !memcmp(buf, "lo", 2), "rest of message (%d, %lu)", k, err);
    k = np_read_ov(srv, buf, sizeof(buf), 2000, &err);
    CHECK(k == 7 && !err && !memcmp(buf, "world!!", 7), "second message intact (%d, %lu)", k, err);

    /* pending read completed by a later write */
    memset(&ov, 0, sizeof(ov)); ov.hEvent = ev; ResetEvent(ev);
    CHECK(!np.ReadFile(srv, buf, sizeof(buf), &n, &ov) && GetLastError() == ERROR_IO_PENDING, "ReadFile pending");
    np.WriteFile(cli, "x", 1, &n, NULL);
    CHECK(np.GetOverlappedResult(srv, &ov, &n, TRUE) && n == 1 && buf[0] == 'x', "pending read completed (%lu)", n);

    /* cancel */
    memset(&ov, 0, sizeof(ov)); ov.hEvent = ev; ResetEvent(ev);
    np.ReadFile(srv, buf, sizeof(buf), &n, &ov);
    CHECK(np.CancelIoEx(srv, &ov), "CancelIoEx");
    CHECK((DWORD)ov.Internal == 0xC0000120UL, "the status is written when CancelIoEx returns (%08lx)", (DWORD)ov.Internal);
    CHECK(!np.GetOverlappedResult(srv, &ov, &n, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED, "cancelled read -> ERROR_OPERATION_ABORTED (%lu)", GetLastError());

    /* TransactNamedPipe (what Crashpad's client uses) */
    mode = PIPE_READMODE_MESSAGE;
    CHECK(np.SetNamedPipeHandleState(cli, &mode, NULL, NULL), "SetNamedPipeHandleState(message)");
    g_np_srv = srv;
    th = CreateThread(NULL, 0, np_echo_thread, NULL, 0, &r);
    n = 0; memset(buf, 0, sizeof(buf));
    CHECK(np.TransactNamedPipe(cli, "ping", 4, buf, sizeof(buf), &n, NULL) && n == 4 && !memcmp(buf, "pong", 4), "TransactNamedPipe ping/pong (%lu)", n);
    WaitForSingleObject(th, 5000); CloseHandle(th);

    /* client closes -> broken pipe; then disconnect */
    CloseHandle(cli);
    k = np_read_ov(srv, buf, sizeof(buf), 2000, &err);
    CHECK(k < 0 && err == ERROR_BROKEN_PIPE, "read after client closed -> ERROR_BROKEN_PIPE (%lu)", err);
    CHECK(np.DisconnectNamedPipe(srv), "DisconnectNamedPipe");

    /* another process */
    {
        STARTUPINFOA si; PROCESS_INFORMATION pi; char cmd[MAX_PATH + 16]; DWORD code = 99;
        memset(&ov, 0, sizeof(ov)); ov.hEvent = ev; ResetEvent(ev);
        np.ConnectNamedPipe(srv, &ov);
        GetModuleFileNameA(NULL, cmd, MAX_PATH); strcat(cmd, " pipechild");
        memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
        if (CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
            BOOL conn = WaitForSingleObject(ev, 10000) == WAIT_OBJECT_0;
            CHECK(conn, "child process connected");
            if (conn) {
                k = np_read_ov(srv, buf, sizeof(buf), 5000, &err);
                CHECK(k == 10 && !memcmp(buf, "from child", 10), "message from child (%d, %lu)", k, err);
                CHECK(np.WriteFile(srv, "to child", 8, &n, NULL) && n == 8, "reply to child");
            }
            WaitForSingleObject(pi.hProcess, 10000);
            GetExitCodeProcess(pi.hProcess, &code);
            CHECK(code == 0, "child process result %lu (0 = ok)", code);
            CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
        } else CHECK(0, "CreateProcess(kextest pipechild) error %lu", GetLastError());
        np.DisconnectNamedPipe(srv);
    }
    CloseHandle(srv);
    cli = np.CreateFileW(NP_NAME_T, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND, "pipe gone after server close (%lu)", GetLastError());

    {   /* "\\\\?\\pipe\\" (libuv) and "\\\\.\\pipe\\" are one pipe; CallNamedPipe; WerGetFlags (probes/pipename.c, werflags.c) */
        typedef BOOL (WINAPI *T_CALL)(LPCWSTR, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, DWORD);
        typedef HRESULT (WINAPI *T_WSET)(DWORD); typedef HRESULT (WINAPI *T_WGET)(HANDLE, DWORD *);
        T_CALL call = (T_CALL)GetProcAddress(kx, "CallNamedPipeW");
        T_WSET wset = (T_WSET)GetProcAddress(kx, "WerSetFlags"); T_WGET wget = (T_WGET)GetProcAddress(kx, "WerGetFlags");
        DWORD old = 0, now = 0;
        srv = np.CreateNamedPipeW(L"\\\\?\\pipe\\KexNgForm", PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE, 1, 0, 0, 0, NULL);
        CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW with the ? prefix (%lu)", GetLastError());
        CHECK(np.WaitNamedPipeW(L"\\\\.\\pipe\\KexNgForm", 100), "WaitNamedPipeW finds it with the . prefix (%lu)", GetLastError());
        cli = np.CreateFileW(L"\\\\.\\pipe\\KexNgForm", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileW opens it with the . prefix (%lu)", GetLastError());
        CHECK(call && !call(L"\\\\?\\pipe\\KexNgForm", "x", 1, buf, sizeof(buf), &n, 50) && GetLastError() == ERROR_SEM_TIMEOUT, "CallNamedPipeW: pipe in use (%lu)", GetLastError());
        if (cli != INVALID_HANDLE_VALUE) CloseHandle(cli);
        if (srv != INVALID_HANDLE_VALUE) CloseHandle(srv);
        CHECK(wset && wget && wget(GetCurrentProcess(), &old) == S_OK && wset(old | 0x20) == S_OK && wget(GetCurrentProcess(), &now) == S_OK && now == (old | 0x20),
              "WerGetFlags gives back what WerSetFlags set (%lx, %lx)", old, now);
        if (wset) wset(old);
    }

    /* byte mode stream larger than the ring */
    srv = np.CreateNamedPipeW(L"\\\\.\\pipe\\KexNgStream", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 0, 0, 0, NULL);
    cli = srv != INVALID_HANDLE_VALUE ? np.CreateFileW(L"\\\\.\\pipe\\KexNgStream", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL) : INVALID_HANDLE_VALUE;
    CHECK(srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE, "byte-mode pipe");
    if (srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE) {
        BYTE b[5000]; DWORD total = 0, bad = 0, i, wcode = 1;
        th = CreateThread(NULL, 0, np_stream_writer, cli, 0, &r);
        while (total < 100000) {
            if (!np.ReadFile(srv, b, sizeof(b), &n, NULL) || !n) break;
            for (i = 0; i < n; i++) if (b[i] != (BYTE)((total + i) * 7)) bad++;
            total += n;
        }
        WaitForSingleObject(th, 10000); GetExitCodeThread(th, &wcode); CloseHandle(th);
        CHECK(total == 100000 && !bad && wcode == 0, "100000 bytes streamed (%lu, %lu bad, writer %lu)", total, bad, wcode);
    }
    if (cli != INVALID_HANDLE_VALUE) CloseHandle(cli);
    if (srv != INVALID_HANDLE_VALUE) CloseHandle(srv);
    CloseHandle(ev);

    {   /* build 121: Windows 98 puts a new event at the address of an event just destroyed. A pipe whose server end
         * was closed must not claim such a new event as its end (build 120: Chrome's renderers had ordinary events
         * taken for dead pipe ends, and a dead pipe kept "alive" by them). kexnt's CloseHandle, as Chrome uses it. */
        T_H kclose = (T_H)GetProcAddress(kx, "CloseHandle");
        HANDLE s3, c3, evs[16]; int k, piped = 0, piped2 = 0; char b = 0; DWORD got = 0; BOOL rok;
        s3 = np.CreateNamedPipeW(L"\\\\.\\pipe\\KexNgStale", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 0, 0, 0, NULL);
        c3 = s3 != INVALID_HANDLE_VALUE ? np.CreateFileW(L"\\\\.\\pipe\\KexNgStale", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL) : INVALID_HANDLE_VALUE;
        CHECK(kclose && s3 != INVALID_HANDLE_VALUE && c3 != INVALID_HANDLE_VALUE, "pipe for the reused-address test");
        if (kclose && s3 != INVALID_HANDLE_VALUE && c3 != INVALID_HANDLE_VALUE) {
            kclose(s3);                                            /* server end destroyed, client still open */
            for (k = 0; k < 16; k++) { evs[k] = CreateEventA(NULL, TRUE, FALSE, NULL); if (np.GetFileType(evs[k]) == FILE_TYPE_PIPE) piped++; }
            CHECK(piped == 0, "new events after a pipe's server end closed are not pipe ends (%d of 16 taken for one)", piped);
            rok = np.ReadFile(c3, &b, 1, &got, NULL);
            CHECK(!rok && GetLastError() == ERROR_BROKEN_PIPE, "client read after the server end closed -> ERROR_BROKEN_PIPE (%d, %lu)", rok, GetLastError());
            kclose(c3);
            for (k = 0; k < 16; k++) { HANDLE e2 = CreateEventA(NULL, TRUE, FALSE, NULL); if (np.GetFileType(e2) == FILE_TYPE_PIPE) piped2++; kclose(e2); }
            CHECK(piped2 == 0, "new events after the client end closed too are not pipe ends (%d of 16)", piped2);
            /* a new pipe made now works (its end may sit at a dead end's old address) */
            s3 = np.CreateNamedPipeW(L"\\\\.\\pipe\\KexNgStale2", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 0, 0, 0, NULL);
            c3 = s3 != INVALID_HANDLE_VALUE ? np.CreateFileW(L"\\\\.\\pipe\\KexNgStale2", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL) : INVALID_HANDLE_VALUE;
            if (s3 != INVALID_HANDLE_VALUE && c3 != INVALID_HANDLE_VALUE) {
                DWORD w = 0, v = 0x4B584E47, rd = 0, n2 = 0;
                BOOL wok = np.WriteFile(c3, &v, 4, &w, NULL), rok2 = np.ReadFile(s3, &rd, 4, &n2, NULL);
                CHECK(wok && rok2 && w == 4 && n2 == 4 && rd == v, "new pipe after the dead one: 4 bytes through (%d %d %lu %lu %08lx)", wok, rok2, w, n2, rd);
            } else CHECK(0, "new pipe after the dead one (%lu)", GetLastError());
            if (c3 != INVALID_HANDLE_VALUE) kclose(c3);
            if (s3 != INVALID_HANDLE_VALUE) kclose(s3);
            for (k = 0; k < 16; k++) if (evs[k]) kclose(evs[k]);
        }
    }
}


/* ---------------- LoadLibrary of a DLL with static TLS (chrome.dll has one) ---------------- */
/* ---- kextest bigimage: which PE layout limit makes Windows 98 refuse chrome.dll (error 11)? ----
 * Writes synthetic DLLs (headers only; section contents are whatever the disk had - nothing is run)
 * to %TEMP%\KXBIG.DLL, extends them with SetEndOfFile, loads each with DONT_RESOLVE_DLL_REFERENCES
 * and deletes it again. */
typedef struct { DWORD va, vsize, raw, rawsize, flags; const char *name; } BIGSEC;
typedef struct { const char *what; int n; BIGSEC s[11]; } BIGCASE;
#define CODE 0x60000020
#define DATA 0xC0000040
#define RDAT 0x40000040
static const BIGCASE g_big[] = {
    { "control: 4 KB image", 1, {{0x1000, 0x1000, 0x400, 0x200, CODE, ".text"}} },
    { "A: 277 MB in memory, tiny file", 1, {{0x1000, 0x114A0000, 0x400, 0x200, CODE, ".text"}} },
    { "B: one 64 MB section in the file", 1, {{0x1000, 0x4000000, 0x400, 0x4000000, CODE, ".text"}} },
    { "C: one 240 MB section in the file", 1, {{0x1000, 0xF000000, 0x400, 0xF000000, CODE, ".text"}} },
    { "D: C + small section, file offset below 256 MB", 2, {{0x1000, 0xF000000, 0x400, 0xF000000, CODE, ".text"},
        {0xF001000, 0x1000, 0xF000400, 0x200, DATA, ".data"}} },
    { "E: C + small section, file offset above 256 MB", 2, {{0x1000, 0xF000000, 0x400, 0xF000000, CODE, ".text"},
        {0xF001000, 0x1000, 0x10000400, 0x200, DATA, ".data"}} },
    { "F: one section crossing the 256 MB file offset", 1, {{0x1000, 0x10100000, 0x400, 0x10100000, CODE, ".text"}} },
    { "G: chrome.dll 159 section table", 11, {
        {0x00001000, 0x0eb21776, 0x00000400, 0x0eb21800, CODE, ".text"},
        {0x0eb23000, 0x01d6dbac, 0x0eb21c00, 0x01d6dc00, RDAT, ".rdata"},
        {0x10891000, 0x002411d8, 0x1088f800, 0x000c5000, DATA, ".data"},
        {0x10ad3000, 0x00000060, 0x10954800, 0x00000200, RDAT, ".eh_fram"},
        {0x10ad4000, 0x00000080, 0x10954a00, 0x00000200, DATA, ".fptable"},
        {0x10ad5000, 0x000004ad, 0x10954c00, 0x00000600, DATA, ".tls"},
        {0x10ad6000, 0x00000028, 0x10955200, 0x00000200, DATA, "CPADinfo"},
        {0x10ad7000, 0x00000167, 0x10955400, 0x00000200, CODE, "malloc_h"},
        {0x10ad8000, 0x00000083, 0x10955600, 0x00000200, RDAT, "prot"},
        {0x10ad9000, 0x00024330, 0x10955800, 0x00024400, RDAT, ".rsrc"},
        {0x10afe000, 0x009aaa5c, 0x10979c00, 0x009aac00, 0x42000040, ".reloc"}} },
};

static void build_big_hdr(const BIGCASE *c, BYTE *hdr, DWORD *filesize)
{
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)hdr;
    IMAGE_NT_HEADERS32 *nt = (IMAGE_NT_HEADERS32 *)(hdr + 0x40);
    IMAGE_SECTION_HEADER *sh = (IMAGE_SECTION_HEADER *)(nt + 1);
    DWORD end = 0x400, top = 0; int i;
    memset(hdr, 0, 0x400);
    dos->e_magic = IMAGE_DOS_SIGNATURE; dos->e_lfanew = 0x40;
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt->FileHeader.NumberOfSections = (WORD)c->n;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER32);
    nt->FileHeader.Characteristics = 0x2122;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    nt->OptionalHeader.MajorLinkerVersion = 14;
    nt->OptionalHeader.ImageBase = 0x10000000;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.MajorOperatingSystemVersion = 4;
    nt->OptionalHeader.MajorSubsystemVersion = 4;
    nt->OptionalHeader.SizeOfHeaders = 0x400;
    nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_GUI;
    nt->OptionalHeader.SizeOfStackReserve = 0x100000; nt->OptionalHeader.SizeOfStackCommit = 0x1000;
    nt->OptionalHeader.SizeOfHeapReserve = 0x100000; nt->OptionalHeader.SizeOfHeapCommit = 0x1000;
    nt->OptionalHeader.NumberOfRvaAndSizes = 16;
    for (i = 0; i < c->n; i++) {
        memcpy(sh[i].Name, c->s[i].name, strlen(c->s[i].name) > 8 ? 8 : strlen(c->s[i].name));
        sh[i].Misc.VirtualSize = c->s[i].vsize; sh[i].VirtualAddress = c->s[i].va;
        sh[i].SizeOfRawData = c->s[i].rawsize; sh[i].PointerToRawData = c->s[i].raw;
        sh[i].Characteristics = c->s[i].flags;
        if (c->s[i].raw + c->s[i].rawsize > end) end = c->s[i].raw + c->s[i].rawsize;
        if (c->s[i].va + c->s[i].vsize > top) top = c->s[i].va + c->s[i].vsize;
        if (c->s[i].flags & IMAGE_SCN_CNT_CODE) nt->OptionalHeader.SizeOfCode += c->s[i].rawsize;
    }
    nt->OptionalHeader.SizeOfImage = (top + 0xFFF) & ~0xFFFu;
    nt->OptionalHeader.BaseOfCode = 0x1000;
    *filesize = end;
}

static BOOL write_big(const char *path, const BIGCASE *c, DWORD *filesize)
{
    BYTE hdr[0x400]; DWORD end, wr; HANDLE f;
    build_big_hdr(c, hdr, &end);
    *filesize = end;
    f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    if (!WriteFile(f, hdr, sizeof(hdr), &wr, NULL) || wr != sizeof(hdr) ||
        SetFilePointer(f, (LONG)end, NULL, FILE_BEGIN) == 0xFFFFFFFF || !SetEndOfFile(f)) {
        CloseHandle(f); DeleteFileA(path); return FALSE;
    }
    CloseHandle(f);
    return TRUE;
}

static int big_image(void)
{
    char dir[MAX_PATH], path[MAX_PATH]; ULARGE_INTEGER avail, tot, fr; unsigned i;
    GetTempPathA(MAX_PATH, dir);
    strcpy(path, dir); strcat(path, "KXBIG.DLL");
    LOG("[big images]  writing test DLLs to %s\n", path);
    if (GetDiskFreeSpaceExA(dir, &avail, &tot, &fr))
        LOG("    free space there: %lu MB\n", (unsigned long)(avail.QuadPart >> 20));
    else avail.QuadPart = 0xFFFFFFFFu;
    for (i = 0; i < sizeof(g_big) / sizeof(g_big[0]); i++) {
        const BIGCASE *c = &g_big[i]; DWORD fsz = 0, t0, t1, e1 = 0, e2 = 0; HMODULE h1, h2 = NULL;
        BYTE probe[0x400]; DWORD dummy;
        write_big(path, c, &fsz);       /* computes the size even when it fails */
        DeleteFileA(path);
        if ((ULONGLONG)fsz + (16u << 20) > avail.QuadPart) {
            LOG("    %-48s SKIPPED (needs %lu MB free)\n", c->what, fsz >> 20); continue;
        }
        if (!write_big(path, c, &fsz)) { LOG("    %-48s cannot write file (error %lu)\n", c->what, GetLastError()); continue; }
        (void)probe; (void)dummy;
        t0 = GetTickCount();
        SetLastError(0);
        h1 = LoadLibraryExA(path, NULL, DONT_RESOLVE_DLL_REFERENCES); e1 = GetLastError();
        t1 = GetTickCount();
        if (h1) FreeLibrary(h1);
        if (h1) {                       /* the full loader path too (no imports, no entry point) */
            SetLastError(0); h2 = LoadLibraryA(path); e2 = GetLastError();
            if (h2) FreeLibrary(h2);
        }
        LOG("    %-48s file %4lu MB  DONT_RESOLVE: %s err %lu (%lu ms)", c->what, fsz >> 20,
            h1 ? "ok    " : "FAILED", h1 ? 0 : e1, t1 - t0);
        if (h1) LOG("  LoadLibrary: %s err %lu", h2 ? "ok" : "FAILED", h2 ? 0 : e2);
        LOG("\n");
        DeleteFileA(path);
    }
    LOG("\n");
    return 0;
}

/* ---- kextest realimage [path]: which header field of the REAL chrome.dll does Windows 98 refuse? ----
 * Copies the DLL to %TEMP%\KXREAL.DLL, then for each variant rewrites only the first 0x400 bytes (headers),
 * loads with DONT_RESOLVE_DLL_REFERENCES (no code runs), frees it and restores the header. */
static const char *g_dirnames[16] = { "export", "import", "resource", "exception", "security", "basereloc",
    "debug", "arch", "globalptr", "TLS", "loadconfig", "boundimport", "IAT", "delayimport", "COM", "reserved" };

static BOOL put_hdr(const char *path, const BYTE *hdr)
{
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wr = 0;
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    WriteFile(f, hdr, 0x400, &wr, NULL);
    CloseHandle(f);
    return wr == 0x400;
}

/* child mode "kextest realtry <path> <flags>": one load attempt in a fresh process.
 * Exit code: 0 loaded, 1000 + error failed. */
static int real_try(const char *path, DWORD flags)
{
    HMODULE h; DWORD e;
    SetLastError(0);
    h = LoadLibraryExA(path, NULL, flags); e = GetLastError();
    if (h) { FreeLibrary(h); return 0; }
    return 1000 + (int)e;
}

static void mem_report(void)
{
    MEMORYSTATUS ms; ms.dwLength = sizeof(ms); GlobalMemoryStatus(&ms);
    LOG("    memory: RAM %lu MB (%lu free), page file %lu MB (%lu free), address space %lu MB free\n",
        (unsigned long)(ms.dwTotalPhys >> 20), (unsigned long)(ms.dwAvailPhys >> 20),
        (unsigned long)(ms.dwTotalPageFile >> 20), (unsigned long)(ms.dwAvailPageFile >> 20),
        (unsigned long)(ms.dwAvailVirtual >> 20));
}

/* run one load attempt of path in a separate kextest process (a failed load can leave memory behind) */
static DWORD child_load(const char *path, DWORD flags)
{
    char cmd[MAX_PATH * 2 + 32]; STARTUPINFOA si; PROCESS_INFORMATION pi; DWORD code = 0xFFFFFFFF;
    GetModuleFileNameA(NULL, cmd, MAX_PATH);
    sprintf(cmd + strlen(cmd), " realtry %s %lu", path, (unsigned long)flags);
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 0xFFFFFFFE;
    if (WaitForSingleObject(pi.hProcess, 120000) == WAIT_TIMEOUT) { TerminateProcess(pi.hProcess, 0xFFFF); code = 0xFFFFFFFD; }
    else GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return code;
}

static void log_child(const char *what, DWORD code)
{
    LOG("    %-44s ", what);
    if (code == 0) LOG("LOADS\n");
    else if (code >= 1000 && code < 0x10000) LOG("FAILED error %lu\n", code - 1000);
    else if (code == 0xFFFFFFFE) LOG("cannot start child process\n");
    else if (code == 0xFFFFFFFD) LOG("child hung (killed after 2 min)\n");
    else LOG("child crashed (%08lx)\n", code);
}

static void try_variant(const char *path, const BYTE *orig, const BYTE *hdr, const char *what)
{
    if (!put_hdr(path, hdr)) { LOG("    %-44s cannot write header (error %lu)\n", what, GetLastError()); return; }
    log_child(what, child_load(path, DONT_RESOLVE_DLL_REFERENCES));
    put_hdr(path, orig);
}

static void region_report(DWORD base, DWORD size)
{
    MEMORY_BASIC_INFORMATION mbi; DWORD a = base; int n = 0;
    LOG("    address range %08lx-%08lx before loading:\n", base, base + size);
    while (a < base + size && n < 8 && VirtualQuery((LPCVOID)(ULONG_PTR)a, &mbi, sizeof(mbi))) {
        LOG("      %08lx size %08lx %s\n", (unsigned long)(ULONG_PTR)mbi.BaseAddress, (unsigned long)mbi.RegionSize,
            mbi.State == MEM_FREE ? "free" : mbi.State == MEM_RESERVE ? "RESERVED" : "COMMITTED");
        a = (DWORD)(ULONG_PTR)mbi.BaseAddress + (DWORD)mbi.RegionSize; n++;
        if (!mbi.RegionSize) break;
    }
}

static int real_image(const char *src)
{
    char dir[MAX_PATH], path[MAX_PATH]; BYTE orig[0x400], v[0x400]; HANDLE f; DWORD rd = 0, fsz; int i;
    IMAGE_NT_HEADERS32 *nt; HMODULE h;
    LOG("[real image]  %s\n", src);
    f = CreateFileA(src, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) { LOG("    cannot open it (error %lu)\n\n", GetLastError()); return 1; }
    ReadFile(f, orig, sizeof(orig), &rd, NULL); CloseHandle(f);
    nt = (IMAGE_NT_HEADERS32 *)(orig + *(LONG *)(orig + 0x3C));
    if (rd != sizeof(orig) || *(WORD *)orig != IMAGE_DOS_SIGNATURE || (BYTE *)nt + sizeof(*nt) > orig + sizeof(orig) ||
        nt->Signature != IMAGE_NT_SIGNATURE) { LOG("    not a PE file\n\n"); return 1; }
    LOG("    ImageBase %08lx SizeOfImage %08lx entry %08lx checksum %08lx DllCharacteristics %04x\n",
        nt->OptionalHeader.ImageBase, nt->OptionalHeader.SizeOfImage, nt->OptionalHeader.AddressOfEntryPoint,
        nt->OptionalHeader.CheckSum, nt->OptionalHeader.DllCharacteristics);
    region_report(nt->OptionalHeader.ImageBase, nt->OptionalHeader.SizeOfImage);
    mem_report();
    (void)h;
    LOG("    each try below runs in its own new process\n");
    log_child("original file, DONT_RESOLVE", child_load(src, DONT_RESOLVE_DLL_REFERENCES));
    log_child("original file, DONT_RESOLVE (again)", child_load(src, DONT_RESOLVE_DLL_REFERENCES));
    log_child("original file, AS_DATAFILE", child_load(src, LOAD_LIBRARY_AS_DATAFILE));
    mem_report();

    GetTempPathA(MAX_PATH, dir); strcpy(path, dir); strcat(path, "KXREAL.DLL");
    SetFileAttributesA(path, FILE_ATTRIBUTE_NORMAL); DeleteFileA(path);
    LOG("    copying to %s ...\n", path);
    if (!CopyFileA(src, path, FALSE)) { LOG("    copy failed (error %lu)\n\n", GetLastError()); return 1; }
    SetFileAttributesA(path, FILE_ATTRIBUTE_NORMAL);

    nt = (IMAGE_NT_HEADERS32 *)(v + *(LONG *)(orig + 0x3C));
#define FRESH() memcpy(v, orig, sizeof(v))
    build_big_hdr(&g_big[7], v, &fsz);  /* kextest bigimage case G: same sections, nothing else */
    try_variant(path, orig, v, "synthetic header (bigimage G) on real data");
    FRESH(); try_variant(path, orig, v, "copy, unchanged");
    FRESH(); memset(nt->OptionalHeader.DataDirectory, 0, sizeof(nt->OptionalHeader.DataDirectory));
    try_variant(path, orig, v, "all 16 data directories zeroed");
    for (i = 0; i < 16; i++) {
        char what[64];
        FRESH();
        if (!nt->OptionalHeader.DataDirectory[i].VirtualAddress && !nt->OptionalHeader.DataDirectory[i].Size) continue;
        nt->OptionalHeader.DataDirectory[i].VirtualAddress = 0; nt->OptionalHeader.DataDirectory[i].Size = 0;
        sprintf(what, "only %s directory zeroed", g_dirnames[i]);
        try_variant(path, orig, v, what);
    }
    FRESH(); nt->OptionalHeader.DllCharacteristics = 0; try_variant(path, orig, v, "DllCharacteristics 0");
    FRESH(); nt->OptionalHeader.MajorOperatingSystemVersion = 4; nt->OptionalHeader.MinorOperatingSystemVersion = 0;
    nt->OptionalHeader.MajorSubsystemVersion = 4; nt->OptionalHeader.MinorSubsystemVersion = 0;
    try_variant(path, orig, v, "OS + subsystem version 4.0");
    FRESH(); nt->OptionalHeader.CheckSum = 0; try_variant(path, orig, v, "checksum 0");
    FRESH(); nt->OptionalHeader.ImageBase = 0x30000000; try_variant(path, orig, v, "ImageBase 30000000 (forces relocation)");
    /* the synthetic G file itself (no real data) as a control, in a child too */
    if (write_big(path, &g_big[7], &fsz)) log_child("synthetic G file (no real data), control", child_load(path, DONT_RESOLVE_DLL_REFERENCES));
    mem_report();
#undef FRESH
    DeleteFileA(path);
    LOG("\n");
    return 0;
}

/* ---- kextest rsrcimage: does Windows 98 refuse a resource directory placed past some RVA? ----
 * Small synthetic DLLs (no code, no imports): .text at 0x1000, .rsrc at RVA x with a tiny valid resource
 * tree (empty root, or one RT_VERSION entry with 4 bytes of data). Each load runs in its own process. */
static BOOL write_rsrc_dll(const char *path, DWORD x, BOOL one_entry)
{
    BYTE hdr[0x400], rs[0x200]; DWORD wr, rsize; HANDLE f;
    IMAGE_NT_HEADERS32 *nt = (IMAGE_NT_HEADERS32 *)(hdr + 0x40);
    IMAGE_SECTION_HEADER *sh = (IMAGE_SECTION_HEADER *)(nt + 1);
    DWORD *d = (DWORD *)rs;
    memset(hdr, 0, sizeof(hdr)); memset(rs, 0, sizeof(rs));
    ((IMAGE_DOS_HEADER *)hdr)->e_magic = IMAGE_DOS_SIGNATURE; ((IMAGE_DOS_HEADER *)hdr)->e_lfanew = 0x40;
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386; nt->FileHeader.NumberOfSections = 2;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER32); nt->FileHeader.Characteristics = 0x2122;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    nt->OptionalHeader.ImageBase = 0x10000000;
    nt->OptionalHeader.SectionAlignment = 0x1000; nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.MajorOperatingSystemVersion = 4; nt->OptionalHeader.MajorSubsystemVersion = 4;
    nt->OptionalHeader.SizeOfHeaders = 0x400; nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_GUI;
    nt->OptionalHeader.SizeOfStackReserve = 0x100000; nt->OptionalHeader.SizeOfStackCommit = 0x1000;
    nt->OptionalHeader.SizeOfHeapReserve = 0x100000; nt->OptionalHeader.SizeOfHeapCommit = 0x1000;
    nt->OptionalHeader.NumberOfRvaAndSizes = 16;
    nt->OptionalHeader.SizeOfImage = x + 0x1000;
    memcpy(sh[0].Name, ".text", 5); sh[0].Misc.VirtualSize = 0x10; sh[0].VirtualAddress = 0x1000;
    sh[0].SizeOfRawData = 0x200; sh[0].PointerToRawData = 0x400; sh[0].Characteristics = 0x60000020;
    rs[0x200 - 1] = 0;
    if (one_entry) {   /* root -> type 16 -> name 1 -> lang 0409 -> data entry */
        d[0x0C/4] = 1 << 16;                 d[0x10/4] = 16;    d[0x14/4] = 0x80000018;
        d[0x24/4] = 1 << 16;                 d[0x28/4] = 1;     d[0x2C/4] = 0x80000030;
        d[0x3C/4] = 1 << 16;                 d[0x40/4] = 0x409; d[0x44/4] = 0x48;
        d[0x48/4] = x + 0x60; d[0x4C/4] = 4; d[0x60/4] = 0x12345678;
        rsize = 0x64;
    } else rsize = 0x10;                     /* empty root directory */
    memcpy(sh[1].Name, ".rsrc", 5); sh[1].Misc.VirtualSize = rsize; sh[1].VirtualAddress = x;
    sh[1].SizeOfRawData = 0x200; sh[1].PointerToRawData = 0x600; sh[1].Characteristics = 0x40000040;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress = x;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].Size = rsize;
    f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    WriteFile(f, hdr, sizeof(hdr), &wr, NULL); WriteFile(f, rs, sizeof(rs), &wr, NULL);   /* .text = zeros */
    WriteFile(f, rs, sizeof(rs), &wr, NULL);
    CloseHandle(f);
    return TRUE;
}

static int rsrc_image(void)
{
    static const DWORD rvas[] = { 0x2000, 0x01000000, 0x04000000, 0x08000000, 0x0FFFF000,
                                  0x10000000, 0x10001000, 0x10AD9000, 0x20000000 };
    char dir[MAX_PATH], path[MAX_PATH]; unsigned i; int e;
    GetTempPathA(MAX_PATH, dir); strcpy(path, dir); strcat(path, "KXRSRC.DLL");
    LOG("[resource RVA]  %s, each load in its own process\n", path);
    for (e = 0; e < 2; e++)
        for (i = 0; i < sizeof(rvas) / sizeof(rvas[0]); i++) {
            char what[80];
            sprintf(what, "resources at RVA %08lx, %s", (unsigned long)rvas[i], e ? "one entry" : "empty root");
            if (!write_rsrc_dll(path, rvas[i], e)) { LOG("    %-44s cannot write (error %lu)\n", what, GetLastError()); continue; }
            log_child(what, child_load(path, DONT_RESOLVE_DLL_REFERENCES));
        }
    DeleteFileA(path);
    LOG("\n");
    return 0;
}

/* ---- kextest rsrcbisect [path]: which part of chrome.dll's resource tree does Windows 98 refuse? ----
 * Dumps the resource tree, copies the DLL to %TEMP%\KXRSRC2.DLL and, in that copy only, rewrites the
 * resource directory headers so that only some entries remain (first k types / one type / one name of a
 * type). Each variant is loaded in its own process. Error 11 = refused; 1157 = got past the check (the
 * copy has no chrome_elf.dll beside it, so its imports fail before any code could run). */
static BYTE *g_rs; static DWORD g_rslen, g_rsva, g_rsfo;

static const char *rs_name(DWORD e, char *buf)
{
    if (e & 0x80000000) {
        DWORD o = e & 0x7FFFFFFF; WORD n, i;
        if (o + 2 > g_rslen) { strcpy(buf, "\"?bad name\""); return buf; }
        n = *(WORD *)(g_rs + o); buf[0] = '"';
        for (i = 0; i < n && i < 24 && o + 2 + i * 2 + 2 <= g_rslen; i++) buf[1 + i] = (char)*(WORD *)(g_rs + o + 2 + i * 2);
        buf[1 + i] = '"'; buf[2 + i] = 0;
    } else sprintf(buf, "%lu", (unsigned long)e);
    return buf;
}

static DWORD rs_count(DWORD dir) { return dir + 16 > g_rslen ? 0 : (DWORD)*(WORD *)(g_rs + dir + 12) + *(WORD *)(g_rs + dir + 14); }

/* walk a subtree; returns number of data entries, adds sizes, counts problems */
static DWORD rs_walk(DWORD dir, int depth, DWORD *bytes, DWORD *bad)
{
    DWORD n = rs_count(dir), i, leaves = 0;
    if (depth > 3 || dir + 16 + n * 8 > g_rslen) { (*bad)++; return 0; }
    for (i = 0; i < n; i++) {
        DWORD off = *(DWORD *)(g_rs + dir + 16 + i * 8 + 4);
        if (off & 0x80000000) leaves += rs_walk(off & 0x7FFFFFFF, depth + 1, bytes, bad);
        else if (off + 16 > g_rslen) (*bad)++;
        else {
            DWORD rva = *(DWORD *)(g_rs + off), sz = *(DWORD *)(g_rs + off + 4);
            if (rva < g_rsva || rva + sz > g_rsva + g_rslen) (*bad)++;
            *bytes += sz; leaves++;
        }
    }
    return leaves;
}

static BOOL put_bytes(const char *path, DWORD off, const void *p, DWORD n)
{
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL); DWORD wr = 0;
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    SetFilePointer(f, (LONG)off, NULL, FILE_BEGIN); WriteFile(f, p, n, &wr, NULL); CloseHandle(f);
    return wr == n;
}

/* write directory 'dir' of the copy keeping only entries [first, first+cnt) moved to the front */
static void rs_keep(const char *path, DWORD dir, DWORD first, DWORD cnt)
{
    BYTE tmp[16 + 8 * 64]; WORD named = *(WORD *)(g_rs + dir + 12), nn = 0, ni = 0; DWORD i;
    if (cnt > 64) cnt = 64;
    memcpy(tmp, g_rs + dir, 16);
    for (i = 0; i < cnt; i++) { memcpy(tmp + 16 + i * 8, g_rs + dir + 16 + (first + i) * 8, 8); if (first + i < named) nn++; else ni++; }
    *(WORD *)(tmp + 12) = nn; *(WORD *)(tmp + 14) = ni;
    put_bytes(path, g_rsfo + dir, tmp, 16 + cnt * 8);
}
static void rs_restore(const char *path, DWORD dir) { put_bytes(path, g_rsfo + dir, g_rs + dir, 16 + rs_count(dir) * 8); }

static BOOL refused(DWORD code) { return code == 1000 + ERROR_BAD_FORMAT; }

static int rsrc_bisect(const char *src)
{
    char path[MAX_PATH], what[96], nm[40]; BYTE hdr[0x400]; HANDLE f; DWORD rd, rva, size, ntypes, t, k, code, tries = 0;
    IMAGE_NT_HEADERS32 *nt; IMAGE_SECTION_HEADER *sh; int i; int bad_types = 0;
    LOG("[resource bisect]  %s\n", src);
    f = CreateFileA(src, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) { LOG("    cannot open (error %lu)\n\n", GetLastError()); return 1; }
    ReadFile(f, hdr, sizeof(hdr), &rd, NULL);
    nt = (IMAGE_NT_HEADERS32 *)(hdr + *(LONG *)(hdr + 0x3C)); sh = IMAGE_FIRST_SECTION(nt);
    rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress;
    size = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].Size;
    for (i = 0; i < nt->FileHeader.NumberOfSections; i++)
        if (rva >= sh[i].VirtualAddress && rva < sh[i].VirtualAddress + sh[i].SizeOfRawData) break;
    if (!rva || i == nt->FileHeader.NumberOfSections) { LOG("    no resource section found\n\n"); CloseHandle(f); return 1; }
    g_rsva = rva; g_rslen = sh[i].SizeOfRawData - (rva - sh[i].VirtualAddress); g_rsfo = sh[i].PointerToRawData + (rva - sh[i].VirtualAddress);
    LOG("    resource dir rva %08lx size %08lx, in section %.8s (va %08lx raw %08lx), %lu bytes read\n",
        rva, size, sh[i].Name, sh[i].VirtualAddress, sh[i].PointerToRawData, g_rslen);
    g_rs = (BYTE *)malloc(g_rslen);
    SetFilePointer(f, (LONG)g_rsfo, NULL, FILE_BEGIN); ReadFile(f, g_rs, g_rslen, &rd, NULL); CloseHandle(f);
    LOG("    root: %u named + %u id types\n", *(WORD *)(g_rs + 12), *(WORD *)(g_rs + 14));
    ntypes = rs_count(0);
    for (t = 0; t < ntypes && t < 64; t++) {
        DWORD e = *(DWORD *)(g_rs + 16 + t * 8), off = *(DWORD *)(g_rs + 16 + t * 8 + 4), bytes = 0, bad = 0, leaves = 0, nn = 0;
        if (off & 0x80000000) { nn = rs_count(off & 0x7FFFFFFF); leaves = rs_walk(off & 0x7FFFFFFF, 1, &bytes, &bad); }
        LOG("    type %-12s %4lu names %4lu items %8lu bytes%s\n", rs_name(e, nm), nn, leaves, bytes, bad ? "  <-- odd entries" : "");
        if ((off & 0x80000000) && nn <= 6) {
            DWORD sd = off & 0x7FFFFFFF;
            for (k = 0; k < nn; k++) {
                DWORD e2 = *(DWORD *)(g_rs + sd + 16 + k * 8), o2 = *(DWORD *)(g_rs + sd + 16 + k * 8 + 4), b2 = 0, x2 = 0, l2 = 0;
                if (o2 & 0x80000000) l2 = rs_walk(o2 & 0x7FFFFFFF, 2, &b2, &x2);
                LOG("        name %-24s %lu lang(s) %lu bytes\n", rs_name(e2, nm), l2, b2);
            }
        }
    }
    GetTempPathA(MAX_PATH, path); strcat(path, "KXRSRC2.DLL");
    SetFileAttributesA(path, FILE_ATTRIBUTE_NORMAL); DeleteFileA(path);
    LOG("    copying to %s ...\n", path);
    if (!CopyFileA(src, path, FALSE)) { LOG("    copy failed (error %lu)\n\n", GetLastError()); return 1; }
    SetFileAttributesA(path, FILE_ATTRIBUTE_NORMAL);
    LOG("    (11 = refused; 1157 = passed the check, then could not find chrome_elf.dll - expected)\n");
    log_child("copy, unchanged", child_load(path, DONT_RESOLVE_DLL_REFERENCES));
    rs_keep(path, 0, 0, 0); log_child("no types at all", child_load(path, DONT_RESOLVE_DLL_REFERENCES)); rs_restore(path, 0);
    for (k = 1; k < ntypes && k <= 64; k++) {
        sprintf(what, "first %lu types only", k);
        rs_keep(path, 0, 0, k); log_child(what, code = child_load(path, DONT_RESOLVE_DLL_REFERENCES)); rs_restore(path, 0);
        if (refused(code)) break;
    }
    for (t = 0; t < ntypes && t < 64; t++) {
        DWORD off = *(DWORD *)(g_rs + 16 + t * 8 + 4);
        sprintf(what, "only type %s", rs_name(*(DWORD *)(g_rs + 16 + t * 8), nm));
        rs_keep(path, 0, t, 1); code = child_load(path, DONT_RESOLVE_DLL_REFERENCES); log_child(what, code);
        if (refused(code) && (off & 0x80000000) && bad_types++ < 3) {
            DWORD sd = off & 0x7FFFFFFF, nn = rs_count(sd);
            for (k = 0; k < nn && tries < 80; k++, tries++) {
                char n2[40];
                sprintf(what, "  only %s / %s", nm, rs_name(*(DWORD *)(g_rs + sd + 16 + k * 8), n2));
                rs_keep(path, sd, k, 1); log_child(what, child_load(path, DONT_RESOLVE_DLL_REFERENCES)); rs_restore(path, sd);
            }
            if (nn > 1) { /* first k names, to catch a count limit */
                for (k = 1; k < nn && k <= 64; k++) {
                    sprintf(what, "  %s: first %lu names", nm, k);
                    rs_keep(path, sd, 0, k); code = child_load(path, DONT_RESOLVE_DLL_REFERENCES); rs_restore(path, sd);
                    if (refused(code)) { log_child(what, code); break; }
                }
            }
        }
        rs_restore(path, 0);
    }
    DeleteFileA(path); free(g_rs);
    LOG("\n");
    return 0;
}

/* ---- kextest fileoffs: are section bytes stored past 256 MB in the file loaded correctly? ----
 * Synthetic DLL: .text at 0x1000, then section 2 at RVA 0x2000 (0x3000 bytes) whose file bytes sit at offset R
 * and hold a pattern (DWORD at file offset o = o ^ 0xA5C3E1F7). Kind "data" = writable data section,
 * "rsrc" = read-only section that is also the resource directory (empty root in its first 16 bytes - the
 * loader walks it at load time). Each file is loaded twice, each time in a new process: with kexnt's
 * big-file fix and with it switched off (KEXNG_NOBIGSEC=1), and the child compares the section bytes. */
#define OFF_KEY 0xA5C3E1F7UL
static BOOL write_off_dll(const char *path, DWORD R, BOOL rsrc)
{
    BYTE hdr[0x400], *buf; DWORD wr, i; HANDLE f; BOOL ok;
    IMAGE_NT_HEADERS32 *nt = (IMAGE_NT_HEADERS32 *)(hdr + 0x40);
    IMAGE_SECTION_HEADER *sh = (IMAGE_SECTION_HEADER *)(nt + 1);
    memset(hdr, 0, sizeof(hdr));
    ((IMAGE_DOS_HEADER *)hdr)->e_magic = IMAGE_DOS_SIGNATURE; ((IMAGE_DOS_HEADER *)hdr)->e_lfanew = 0x40;
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386; nt->FileHeader.NumberOfSections = 2;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER32); nt->FileHeader.Characteristics = 0x2122;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC; nt->OptionalHeader.ImageBase = 0x10000000;
    nt->OptionalHeader.SectionAlignment = 0x1000; nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.MajorOperatingSystemVersion = 4; nt->OptionalHeader.MajorSubsystemVersion = 4;
    nt->OptionalHeader.SizeOfHeaders = 0x400; nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_GUI;
    nt->OptionalHeader.SizeOfStackReserve = 0x100000; nt->OptionalHeader.SizeOfStackCommit = 0x1000;
    nt->OptionalHeader.SizeOfHeapReserve = 0x100000; nt->OptionalHeader.SizeOfHeapCommit = 0x1000;
    nt->OptionalHeader.NumberOfRvaAndSizes = 16; nt->OptionalHeader.SizeOfImage = 0x5000;
    memcpy(sh[0].Name, ".text", 5); sh[0].Misc.VirtualSize = 0x10; sh[0].VirtualAddress = 0x1000;
    sh[0].SizeOfRawData = 0x200; sh[0].PointerToRawData = 0x400; sh[0].Characteristics = 0x60000020;
    memcpy(sh[1].Name, rsrc ? ".rsrc" : ".data", 5); sh[1].Misc.VirtualSize = 0x3000; sh[1].VirtualAddress = 0x2000;
    sh[1].SizeOfRawData = 0x3000; sh[1].PointerToRawData = R; sh[1].Characteristics = rsrc ? 0x40000040 : 0xC0000040;
    if (rsrc) { nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress = 0x2000;
                nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].Size = 0x10; }
    if (!(buf = (BYTE *)malloc(0x3000))) return FALSE;
    for (i = 0; i < 0x3000; i += 4) *(DWORD *)(buf + i) = (R + i) ^ OFF_KEY;
    if (rsrc) memset(buf, 0, 16);                      /* empty resource root */
    f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) { free(buf); return FALSE; }
    ok = WriteFile(f, hdr, sizeof(hdr), &wr, NULL) && WriteFile(f, buf, 0x200, &wr, NULL) &&
         SetFilePointer(f, (LONG)R, NULL, FILE_BEGIN) != 0xFFFFFFFF && WriteFile(f, buf, 0x3000, &wr, NULL) && wr == 0x3000;
    CloseHandle(f); free(buf);
    return ok;
}

/* child "kextest offtry <path>": 0 ok, 2 bytes differ, 3 unreadable, 1000+error load failed;
 * +0x100000 when kexnt's big-file hook was live in this process */
static int off_try(const char *path)
{
    HMODULE h, kn; BYTE *p; IMAGE_NT_HEADERS32 *nt; IMAGE_SECTION_HEADER *sh; DWORD R, i, from; int r = 0, live = 0;
    typedef LONG (WINAPI *T_BS)(PDWORD, PDWORD); T_BS bs; DWORD calls = 0, fails = 0; LONG st = 99;
    int extra;
    SetLastError(0);
    h = LoadLibraryA(path);
    r = h ? 0 : 1000 + (int)GetLastError();
    if ((kn = GetModuleHandleA("KEXNT.DLL")) && (bs = (T_BS)(void *)GetProcAddress(kn, "KexBigSecState")))
        st = bs(&calls, &fails);
    live = st == 1 && calls > 0;
    /* bits 16-19: live + calls>0; 20-26: state+64; 27-29: prepare progress */
    extra = (live ? 0x10000 : 0) | ((int)((st + 64) & 0x7F) << 20) | (int)(((fails >> 24) & 7) << 27);
    if (!h) return r + extra;
    nt = (IMAGE_NT_HEADERS32 *)((BYTE *)h + ((IMAGE_DOS_HEADER *)h)->e_lfanew);
    sh = IMAGE_FIRST_SECTION(nt);
    R = sh[1].PointerToRawData; p = (BYTE *)h + 0x2000;
    from = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress ? 16 : 0;
    if (IsBadReadPtr(p, 0x3000)) r = 3;
    else for (i = from; i < 0x3000; i += 4) if (*(DWORD *)(p + i) != ((R + i) ^ OFF_KEY)) { r = 2; break; }
    FreeLibrary(h);
    return r + extra;
}

static void log_off(DWORD code)
{
    DWORD c = code & 0xFFFF; LONG st = (LONG)((code >> 20) & 0x7F) - 64; DWORD prep = (code >> 27) & 7;
    char b[64];
    if (code == 0xFFFFFFFE) { LOG("%-28s", "cannot start child"); return; }
    if (code == 0xFFFFFFFD) { LOG("%-28s", "child hung"); return; }
    if ((code & 0xC0000000) == 0xC0000000 && !(code & 0x30000000)) { sprintf(b, "CRASH %08lx", code); LOG("%-28s", b); return; }
    if (c == 0) strcpy(b, "ok");
    else if (c == 2) strcpy(b, "WRONG BYTES");
    else if (c == 3) strcpy(b, "UNREADABLE");
    else if (c >= 1000) sprintf(b, "load err %lu", c - 1000);
    else sprintf(b, "result %lu", c);
    if (code & 0x10000) strcat(b, " (fix used)");
    else sprintf(b + strlen(b), " [hook %ld p%lu]", st, prep);
    LOG("%-28s", b);
}

static DWORD child_cmd(const char *verb, const char *path)
{
    char cmd[MAX_PATH * 2 + 32]; STARTUPINFOA si; PROCESS_INFORMATION pi; DWORD code = 0xFFFFFFFF;
    GetModuleFileNameA(NULL, cmd, MAX_PATH);
    sprintf(cmd + strlen(cmd), " %s %s", verb, path);
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 0xFFFFFFFE;
    if (WaitForSingleObject(pi.hProcess, 120000) == WAIT_TIMEOUT) { TerminateProcess(pi.hProcess, 0xFFFF); code = 0xFFFFFFFD; }
    else GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return code;
}

static int file_offs(void)
{
    static const DWORD offs[] = { 0x600, 0x0FFF0000, 0x0FFFE000, 0x10000000, 0x10000600, 0x12345600 };
    char path[MAX_PATH]; unsigned i; int k;
    GetTempPathA(MAX_PATH, path); strcat(path, "KXOFF.DLL");
    LOG("[file offsets]  %s, each load in its own process\n", path);
    LOG("    %-30s %-28s %s\n", "section bytes at file offset", "with kexnt fix", "fix switched off");
    LOG("    ([hook N pM]: N = hook state, 1 live / 0 not started / -20 switched off / <0 install failed;\n"
        "     M = how far kexnt's LoadLibrary check got, 6 = decided the file needs the hook)\n");
    for (k = 0; k < 2; k++)
        for (i = 0; i < sizeof(offs) / sizeof(offs[0]); i++) {
            DWORD a, b;
            if (!write_off_dll(path, offs[i], k)) { LOG("    %08lx %s: cannot write (error %lu)\n", offs[i], k ? "rsrc" : "data", GetLastError()); continue; }
            SetEnvironmentVariableA("KEXNG_NOBIGSEC", NULL);
            a = child_cmd("offtry", path);
            SetEnvironmentVariableA("KEXNG_NOBIGSEC", "1");
            b = child_cmd("offtry", path);
            SetEnvironmentVariableA("KEXNG_NOBIGSEC", NULL);
            LOG("    %08lx %-4s (%s)          ", offs[i], k ? "rsrc" : "data",
                offs[i] + 0x3000 > 0x10000000 ? "past 256 MB " : "below 256 MB");
            log_off(a); LOG(" "); log_off(b); LOG("\n");
            if (offs[i] >= 0x0FFFE000 && !k && ((a & 0xFFFF) || !(a & 0x10000)))
                CHECK(0, "section at file offset %08lx loads correctly with the fix", offs[i]);
        }
    DeleteFileA(path);
    LOG("\n");
    return 0;
}

/* child mode: kextest tlschild - loads kextls.dll, checks its thread_local on this thread, on a thread
 * that existed before the load, and on a new thread; and that its TLS callback ran.
 * Exit code: 0 ok, 1000+error load failed, 3 export missing, 4 wrong here, 5 wrong on the old thread,
 * 6 wrong on a new thread, 7 TLS callback not called, 8 threads did not get separate copies,
 * 9 TLS not ready inside DllMain(PROCESS_ATTACH), 10 TLS callback ran after DllMain instead of before. */
typedef int (*T_GT)(void); typedef void (*T_ST)(int); typedef LONG (*T_CB)(int); typedef int (*T_GA)(int);
static T_GT g_gt; static T_ST g_st;
static HANDLE g_go;
static DWORD WINAPI tls_thread(LPVOID p)
{
    int r;
    /* build 120: no time limit - in the QEMU VM (all CPU emulated) loading the 40 extra TLS DLLs took longer than
     * the old 10 s, the thread gave up before the DLL was there and the test reported "TLS not working on an
     * older thread" (child result 5) although nothing was checked. */
    if (p) WaitForSingleObject(g_go, INFINITE);   /* the "old" thread: started before the load */
    if (!g_gt) return 99;
    r = g_gt();
    g_st(7);                                      /* must not change the main thread's copy */
    return r == 42 && g_gt() == 7 ? 0 : 1;
}
static HMODULE g_notls_base;
static int g_tls_moved;
static int tls_child(void)
{
    char path[MAX_PATH], *bs; HMODULE h; T_CB cb; HANDLE old, nw; DWORD c1 = 1, c2 = 1;
    g_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    old = CreateThread(NULL, 0, tls_thread, (LPVOID)1, 0, NULL);
    GetModuleFileNameA(NULL, path, MAX_PATH);
    if ((bs = strrchr(path, '\\'))) {   /* build 45: a TLS-less DLL at kextls.dll's address first, then freed */
        HMODULE n; bs[1] = 0; strcat(path, "kexnotls.dll");
        if (!(n = LoadLibraryA(path))) return 13;
        g_notls_base = n;
        FreeLibrary(n);
        bs[1] = 0; strcat(path, "kextls.dll");
    }
    {   /* build 47: Chromium had 40+ modules with static TLS before vk_swiftshader.dll; kexnt's table held 32 and the
         * rest silently got no TLS. Load 40 renamed copies of kextls.dll first (%TEMP%\\kxtlsNN.dll). */
        char tmp[MAX_PATH], cp[MAX_PATH]; int k;
        GetTempPathA(MAX_PATH, tmp);
        for (k = 0; k < 40; k++) {
            sprintf(cp, "%skxtls%02d.dll", tmp, k);
            /* build 50: files copied from the CD are read-only and CopyFile keeps that, so the next run could
             * neither delete nor overwrite them (LoadLibrary/CopyFile error 5) - clear the attribute first */
            SetFileAttributesA(cp, FILE_ATTRIBUTE_NORMAL);
            DeleteFileA(cp);
            {   BOOL copied = CopyFileA(path, cp, FALSE);
                if (copied) SetFileAttributesA(cp, FILE_ATTRIBUTE_NORMAL);
                /* build 48: say which step failed and why (%TEMP%\\kxtls.txt, read by the parent) */
                if (!copied || !LoadLibraryA(cp)) {
                    DWORD e = GetLastError(); char t[MAX_PATH + 160], why[MAX_PATH + 16]; HANDLE f; DWORD w;
                    sprintf(why, "%skxtls.txt", tmp);
                    sprintf(t, "copy %d (%s): %s failed, error %lu", k, cp, copied ? "LoadLibrary" : "CopyFile", e);
                    if ((f = CreateFileA(why, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL)) != INVALID_HANDLE_VALUE) { WriteFile(f, t, (DWORD)strlen(t), &w, NULL); CloseHandle(f); }
                    return 15;
                }
            }
        }
    }
    if (!(h = LoadLibraryA(path))) return 1000 + (int)GetLastError();
    { static int moved; moved = h != g_notls_base; g_tls_moved = moved; }
    g_gt = (T_GT)(void *)GetProcAddress(h, "get_tls"); g_st = (T_ST)(void *)GetProcAddress(h, "set_tls");
    cb = (T_CB)(void *)GetProcAddress(h, "get_cb");
    if (!g_gt || !g_st || !cb) return 3;
    if (g_gt() != 42) return 4;
    SetEvent(g_go);
    WaitForSingleObject(old, 120000); GetExitCodeThread(old, &c1);
    nw = CreateThread(NULL, 0, tls_thread, NULL, 0, NULL);
    WaitForSingleObject(nw, 120000); GetExitCodeThread(nw, &c2);
    if (c1) return 5;
    if (c2) return 6;
    if (cb(0) < 1 || cb(1) < 1) return 7;
    if (g_gt() != 42) return 8;
    {
        T_GA ga = (T_GA)(void *)GetProcAddress(h, "get_attach");
        if (!ga) return 3;
        if (ga(0) != 42) return 9;
        if (ga(1) < 1) return 10;
    }
    /* build 44: unload and load again (Chromium does this with vk_swiftshader.dll: Vulkan probed at startup and
     * again for chrome://gpu). The reloaded DLL's DllMain must see fresh TLS, not another module's slot. */
    g_st(7);
    FreeLibrary(h);
    if (!(h = LoadLibraryA(path))) return 1000 + (int)GetLastError();
    {
        T_GA ga = (T_GA)(void *)GetProcAddress(h, "get_attach");
        g_gt = (T_GT)(void *)GetProcAddress(h, "get_tls");
        if (!ga || !g_gt) return 3;
        if (ga(0) != 42) return 11;
        if (g_gt() != 42) return 12;
    }
    return g_tls_moved ? 14 : 0;
}

/* build 197: KXTLSOLE.EXE, a Windows 98 program (subsystem 4.0) in which OLE32 loads a DLL with static TLS through
 * Windows' own LoadLibrary after a modern DLL - as DirectShow loads K-Lite's VSFILTER.DLL in Windows Media Player
 * (std::bad_array_new_length before build 197: its thread-safe statics read another module's TLS slot). */
static void test_tls_ole(void)
{
    STARTUPINFOA si; PROCESS_INFORMATION pi; char cmd[MAX_PATH + 16], *bs; DWORD code = 99;
    LOG("[TLS DLL via OLE32]\n");
    GetModuleFileNameA(NULL, cmd, MAX_PATH);
    if ((bs = strrchr(cmd, '\\'))) strcpy(bs + 1, "KXTLSOLE.EXE");
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "CreateProcess(KXTLSOLE.EXE) %lu", GetLastError()); return; }
    WaitForSingleObject(pi.hProcess, 300000);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    if (code == 26) LOG("    OLE32 loaded the DLL, but its TLS was not set up before DllMain (VSFilter in WMP: bad_array_new_length)\n");
    else if (code == 27) LOG("    OLE32 loaded the DLL, but its thread_local reads another module's slot\n");
    else if (code == 28) LOG("    TLS set up on the loading thread only, not on a new thread\n");
    else if (code == 23) LOG("    CoGetClassObject failed\n");
    else if (code == 29) LOG("    api-ms-win-core-fibers-l1-1-1.dll did not load\n");
    else if (code == 20) LOG("    kextls.dll missing next to kextest\n");
    else if (code == 0) LOG("    thread_local ok in a DLL that OLE32 loaded into a Windows 98 program (inside DllMain, after the load, on a new thread)\n");
    else if (code > 0x10000) LOG("    KXTLSOLE.EXE crashed (exception %08lx)\n", code);
    else LOG("    KXTLSOLE.EXE result %lu\n", code);
    CHECK(code == 0, "a DLL with static TLS loaded by OLE32 in a Windows 98 program gets its TLS (result %lu)", code);
}

/* ---------------- LockFileEx with shared locks (lockfile_ext.c; SQLite's NT locking) ---------------- */
typedef BOOL (WINAPI *T_LFX)(HANDLE, DWORD, DWORD, DWORD, DWORD, LPOVERLAPPED);
typedef BOOL (WINAPI *T_ULFX)(HANDLE, DWORD, DWORD, DWORD, LPOVERLAPPED);
static void test_lockfile(void)
{
    GP(T_LFX, p_LockFileEx); GP(T_ULFX, p_UnlockFileEx);
    char tmp[MAX_PATH], fn[MAX_PATH]; HANDLE a, b; OVERLAPPED o; DWORD w; BOOL r;
    LOG("[LockFileEx shared locks]\n");
    CHECK(p_LockFileEx && p_UnlockFileEx, "LockFileEx/UnlockFileEx exported");
    if (!p_LockFileEx || !p_UnlockFileEx) return;
    GetTempPathA(MAX_PATH, tmp); GetTempFileNameA(tmp, "kxl", 0, fn);
    a = CreateFileA(fn, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, 0, NULL);
    b = CreateFileA(fn, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    { char z[1024] = { 0 }; WriteFile(a, z, sizeof(z), &w, NULL); }
    memset(&o, 0, sizeof(o)); o.Offset = 0x200;                       /* SQLite's SHARED range: 510 bytes */
    CHECK(p_LockFileEx(a, 1, 0, 510, 0, &o), "shared lock on handle A");
    CHECK(p_LockFileEx(b, 1, 0, 510, 0, &o), "a second shared lock on handle B (a clone connection)");
    {   /* build 132: SQLite WAL index - shared locks of ONE byte (the -shm DMS byte 0x80) on two handles. Uses the
         * kexnt.dll this process runs on (it recorded the file's path at CreateFile), not kextest's second copy. */
        OVERLAPPED o1; char sp[MAX_PATH]; HMODULE m = NULL; T_LFX p_LockFileEx_s = p_LockFileEx; T_ULFX p_UnlockFileEx_s = p_UnlockFileEx;
        if (GetWindowsDirectoryA(sp, MAX_PATH - 24)) { lstrcatA(sp, "\\KERNELEX\\KEXNT.DLL"); m = GetModuleHandleA(sp); }
        if (m) { p_LockFileEx_s = (T_LFX)(void *)GetProcAddress(m, "LockFileEx"); p_UnlockFileEx_s = (T_ULFX)(void *)GetProcAddress(m, "UnlockFileEx"); }
        if (!p_LockFileEx_s || !p_UnlockFileEx_s) { p_LockFileEx_s = p_LockFileEx; p_UnlockFileEx_s = p_UnlockFileEx; }
#define p_LockFileEx p_LockFileEx_s
#define p_UnlockFileEx p_UnlockFileEx_s
        memset(&o1, 0, sizeof(o1)); o1.Offset = 0x80;
        CHECK(p_LockFileEx(a, 1, 0, 1, 0, &o1), "1-byte shared lock on handle A");
        CHECK(p_LockFileEx(b, 1, 0, 1, 0, &o1), "1-byte shared lock on handle B as well (WAL: every connection)");
        CHECK(!p_LockFileEx(b, 3, 0, 1, 0, &o1), "exclusive lock refused while A holds it shared");
        CHECK(p_UnlockFileEx(a, 0, 1, 0, &o1) && p_UnlockFileEx(b, 0, 1, 0, &o1), "both 1-byte shared locks released");
        CHECK(p_LockFileEx(b, 3, 0, 1, 0, &o1), "exclusive lock after the shared holders left");
        p_UnlockFileEx(b, 0, 1, 0, &o1);
#undef p_LockFileEx
#undef p_UnlockFileEx
    }
    r = p_LockFileEx(b, 3, 0, 510, 0, &o);
    CHECK(!r, "exclusive lock on B fails while A and B read");
    CHECK(p_UnlockFileEx(a, 0, 510, 0, &o) && p_UnlockFileEx(b, 0, 510, 0, &o), "both shared locks released");
    CHECK(p_LockFileEx(b, 3, 0, 510, 0, &o), "exclusive lock on B once the readers are gone");
    CHECK(!p_LockFileEx(a, 1, 0, 510, 0, &o), "shared lock on A fails while B writes");
    CHECK(p_UnlockFileEx(b, 0, 510, 0, &o), "exclusive lock released");
    memset(&o, 0, sizeof(o)); o.Offset = 0xFFFFFFFCUL; o.OffsetHigh = 0x7FFFFFFFUL;    /* build 215: a signal byte above 4 GB (Groove 2010) */
    CHECK(p_LockFileEx(a, 3, 0, 1, 0, &o), "exclusive lock at 7FFFFFFF:FFFFFFFC");
    CHECK(!p_LockFileEx(b, 3, 0, 1, 0, &o), "the same byte refused on handle B");
    CHECK(p_UnlockFileEx(a, 0, 1, 0, &o) && p_LockFileEx(b, 3, 0, 1, 0, &o) && p_UnlockFileEx(b, 0, 1, 0, &o), "free again after the unlock");
    CloseHandle(a); CloseHandle(b); DeleteFileA(fn);
}

/* ---------------- 64-bit integers in VARIANTs, typed vectors (variant_ext.c; Groove 2010) ---------------- */
static void test_variant64(void)
{
    typedef struct { WORD vt, r[3]; ULONGLONG u; } V;
    typedef HRESULT (WINAPI *T1)(V *); typedef HRESULT (WINAPI *T2)(V *, const V *); typedef HRESULT (WINAPI *TC)(V *, const V *, USHORT, WORD);
    typedef void *(WINAPI *TV)(WORD, LONG, ULONG); typedef HRESULT (WINAPI *TG)(void *, WORD *); typedef HRESULT (WINAPI *TD)(void *);
    GP(T1, p_VariantClear); GP(T2, p_VariantCopy); GP(TC, p_VariantChangeType); GP(TV, p_SafeArrayCreateVector);
    HMODULE o = LoadLibraryA("OLEAUT32.DLL"); TG gv = o ? (TG)(void *)GetProcAddress(o, "SafeArrayGetVartype") : NULL; TD sd = o ? (TD)(void *)GetProcAddress(o, "SafeArrayDestroy") : NULL;
    V a, b; void *s; WORD t = 0;
    LOG("[64-bit VARIANTs]\n");
    CHECK(p_VariantClear && p_VariantCopy && p_VariantChangeType && p_SafeArrayCreateVector, "exported");
    if (!p_VariantClear || !p_VariantCopy || !p_VariantChangeType || !p_SafeArrayCreateVector) return;
    memset(&a, 0, sizeof(a)); memset(&b, 0, sizeof(b)); a.vt = 20; a.u = 0x123456789ABULL;
    CHECK(p_VariantCopy(&b, &a) == S_OK && b.vt == 20 && b.u == a.u, "VT_I8 copied");
    CHECK(p_VariantChangeType(&b, &a, 0, 5) == S_OK && b.vt == 5, "VT_I8 to VT_R8");
    CHECK(p_VariantChangeType(&b, &b, 0, 21) == S_OK && b.vt == 21 && b.u == a.u, "and back to VT_UI8, in place");
    CHECK(p_VariantClear(&a) == S_OK && a.vt == 0, "VT_I8 cleared");
    s = p_SafeArrayCreateVector(17, 0, 5);
    CHECK(s && gv && gv(s, &t) == S_OK && t == 17, "a vector knows its element type");
    if (s && sd) sd(s);
}

/* ---------------- directory handles (dirhandle_ext.c; Mozilla OS.File.stat on a folder) ---------------- */
typedef HANDLE (WINAPI *T_CFA)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef BOOL (WINAPI *T_GFIBH)(HANDLE, BY_HANDLE_FILE_INFORMATION *);
typedef BOOL (WINAPI *T_CH)(HANDLE);

/* information only (no pass/fail): does Windows 98's own gethostbyname answer in this program, and does
 * kexnt's DNS client? Mypal got WSAHOST_NOT_FOUND from the first in 2 ms (2026-11-02). Needs the network. */
static void test_dns(void)
{
    typedef int (WINAPI *T_ST)(WORD, void *);
    typedef struct { char *n; char **a; short t, l; char **list; } *(WINAPI *T_GH)(const char *);
    typedef int (WINAPI *T_GLE)(void);
    typedef DWORD (WINAPI *T_KL)(const char *);
    HMODULE w = LoadLibraryA("WSOCK32.DLL"); char wsa[512]; int k;
    static const char *names[] = { "google.com", "duckduckgo.com" };
    T_KL kl = (T_KL)(void *)GetProcAddress(kx, "KexDnsLookup");
    LOG("[DNS (information only, needs the network)]\n");
    if (!w) { LOG("    WSOCK32.DLL did not load\n"); return; }
    {
        T_ST st = (T_ST)(void *)GetProcAddress(w, (LPCSTR)115); T_GH gh = (T_GH)(void *)GetProcAddress(w, (LPCSTR)52);
        T_GLE gle = (T_GLE)(void *)GetProcAddress(w, (LPCSTR)111);
        if (!st || !gh || st(0x0101, wsa)) { LOG("    WSAStartup failed\n"); return; }
        {   /* the same clues kexnt logs inside Mypal: Winsock 2's name-space providers here */
            typedef int (WINAPI *T_ENS)(DWORD *, void *);
            HMODULE w2 = LoadLibraryA("WS2_32.DLL");
            T_ENS ens = w2 ? (T_ENS)(void *)GetProcAddress(w2, "WSAEnumNameSpaceProvidersA") : NULL;
            DWORD len = 0; int n = ens ? ens(&len, NULL) : -2;
            BYTE *b = len && len < 65536 ? (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, len) : NULL;
            if (b) n = ens(&len, b);
            LOG("    Winsock 2 name-space providers: %d\n", n);
            if (b) { int i; for (i = 0; i < n && i < 8; i++) { DWORD *e = (DWORD *)(b + i * 32);
                LOG("      ns %lu active %lu \"%s\"\n", e[4], e[5], e[7] && !IsBadStringPtrA((char *)e[7], 64) ? (char *)e[7] : "?"); }
                HeapFree(GetProcessHeap(), 0, b); }
        }
        for (k = 0; k < 2; k++) {
            DWORD t = GetTickCount(); void *h = gh(names[k]); int e = h ? 0 : (gle ? gle() : -1);
            unsigned char *a = h ? (unsigned char *)((char ***)h)[3][0] : NULL;
            if (a) LOG("    Windows gethostbyname(%s): %u.%u.%u.%u (%lu ms)\n", names[k], a[0], a[1], a[2], a[3], GetTickCount() - t);
            else LOG("    Windows gethostbyname(%s): failed, error %d (%lu ms)\n", names[k], e, GetTickCount() - t);
            if (kl) { DWORD ip; t = GetTickCount(); ip = kl(names[k]);
                LOG("    kexnt DNS client(%s): %s%lu.%lu.%lu.%lu (%lu ms)\n", names[k], ip ? "" : "nothing ", ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255, GetTickCount() - t); }
            else LOG("    kexnt has no KexDnsLookup export\n");
        }
    }
}

/* AddFontMemResourceEx really registers the font (KernelEx 4.5 faked it; Mypal drew web-font glyph numbers
 * as letters). Uses Arial from the Fonts folder as the "web font". 4 checks. */
static void test_fontmem(void)
{
    typedef HANDLE (WINAPI *T_AFM)(PVOID, DWORD, PVOID, DWORD *);
    typedef BOOL (WINAPI *T_RFM)(HANDLE);
    GP(T_AFM, p_AddFontMemResourceEx); GP(T_RFM, p_RemoveFontMemResourceEx);
    char path[MAX_PATH]; HANDLE f, h; DWORD size, rd = 0, n = 0; BYTE *buf;
    LOG("[web fonts]\n");
    CHECK(p_AddFontMemResourceEx && p_RemoveFontMemResourceEx, "AddFontMemResourceEx/RemoveFontMemResourceEx exported");
    if (!p_AddFontMemResourceEx || !p_RemoveFontMemResourceEx) return;
    GetWindowsDirectoryA(path, MAX_PATH); lstrcatA(path, "\\FONTS\\ARIAL.TTF");
    f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) { LOG("    %s not found - font checks skipped\n", path); return; }
    size = GetFileSize(f, NULL);
    buf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, size + 16);
    if (buf) ReadFile(f, buf, size, &rd, NULL);
    CloseHandle(f);
    if (!buf || rd != size) { LOG("    could not read %s\n", path); return; }
    h = p_AddFontMemResourceEx(buf, size, NULL, &n);
    CHECK(h != NULL && n >= 1, "AddFontMemResourceEx registers a TrueType font");
    CHECK(h && p_RemoveFontMemResourceEx(h), "RemoveFontMemResourceEx removes it");
    memcpy(buf, "OTTO", 4);
    h = p_AddFontMemResourceEx(buf, size, NULL, &n);
    CHECK(h == NULL, "CFF (OpenType/PostScript) font refused honestly");
    if (h) p_RemoveFontMemResourceEx(h);
    HeapFree(GetProcessHeap(), 0, buf);
}

/* the GDI guard (gdiguard_ext.c): the same call sequence cairo uses for an 8-bit surface. 3 checks. */
static int g_ew_n, g_ew_bad;
static BOOL CALLBACK ew_cb(HWND w, LPARAM p)
{
    typedef HDC (WINAPI *T_CCDC)(HDC);
    HDC dc = p ? ((T_CCDC)p)(NULL) : NULL;
    (void)w;
    static BOOL (WINAPI *ddc)(HDC);
    if (!ddc) { HMODULE g = LoadLibraryA("GDI32.DLL"); ddc = g ? (BOOL (WINAPI *)(HDC))(void *)GetProcAddress(g, "DeleteDC") : NULL; }
    if (!dc) g_ew_bad++; else if (ddc) ddc(dc);
    return ++g_ew_n < 40;
}
static void test_gdiguard(void)
{
    typedef HDC (WINAPI *T_CCDC)(HDC);
    typedef HBITMAP (WINAPI *T_CDIB)(HDC, const BITMAPINFO *, UINT, VOID **, HANDLE, DWORD);
    typedef BOOL (WINAPI *T_GF)(void);
    typedef HGDIOBJ (WINAPI *T_SO)(HDC, HGDIOBJ);
    GP(T_CCDC, p_CreateCompatibleDC); GP(T_CDIB, p_CreateDIBSection); GP(T_GF, p_GdiFlush); GP(T_SO, p_SelectObject);
    struct { BITMAPINFOHEADER h; RGBQUAD pal[256]; } bi; HDC dc; HBITMAP bm; HGDIOBJ old; void *bits = NULL; int i;
    volatile DWORD canary1 = 0x11223344, canary2 = 0x55667788;
    LOG("[GDI guard]\n");
    CHECK(p_CreateCompatibleDC && p_CreateDIBSection && p_GdiFlush && p_SelectObject, "CreateCompatibleDC/CreateDIBSection/GdiFlush/SelectObject exported");
    if (!p_CreateCompatibleDC || !p_CreateDIBSection || !p_GdiFlush || !p_SelectObject) return;
    memset(&bi, 0, sizeof(bi));
    bi.h.biSize = sizeof(bi.h); bi.h.biWidth = 86; bi.h.biHeight = -88; bi.h.biPlanes = 1; bi.h.biBitCount = 8; bi.h.biClrUsed = 256;
    for (i = 0; i < 256; i++) bi.pal[i].rgbRed = bi.pal[i].rgbGreen = bi.pal[i].rgbBlue = (BYTE)i;
    dc = p_CreateCompatibleDC(NULL);
    bm = dc ? p_CreateDIBSection(dc, (BITMAPINFO *)&bi, DIB_RGB_COLORS, &bits, NULL, 0) : NULL;
    p_GdiFlush();
    old = bm ? p_SelectObject(dc, bm) : NULL;
    CHECK(dc && bm && bits && old, "8-bit DIB section created and selected through the guard");
    {
        typedef BOOL (WINAPI *T_DO)(HGDIOBJ); typedef BOOL (WINAPI *T_DDC)(HDC);
        HMODULE g = LoadLibraryA("GDI32.DLL");
        T_DO dobj = g ? (T_DO)(void *)GetProcAddress(g, "DeleteObject") : NULL;
        T_DDC ddc = g ? (T_DDC)(void *)GetProcAddress(g, "DeleteDC") : NULL;
        if (old) p_SelectObject(dc, old);
        if (bm && dobj) dobj(bm);
        if (dc && ddc) ddc(dc);
    }
    CHECK(canary1 == 0x11223344 && canary2 == 0x55667788, "caller's stack intact after the guarded calls");
    {   /* USER32 and WINMM through the guard (2026-11-02), with guarded GDI calls nested inside a guarded callback */
        typedef HWND (WINAPI *T_GDW)(void); typedef BOOL (WINAPI *T_GWR)(HWND, LPRECT);
        typedef BOOL (WINAPI *T_EW)(WNDENUMPROC, LPARAM); typedef UINT (WINAPI *T_WNG)(void);
        T_GDW gdw = (T_GDW)(void *)GetProcAddress(kx, "GetDesktopWindow");
        T_GWR gwr = (T_GWR)(void *)GetProcAddress(kx, "GetWindowRect");
        T_EW ew = (T_EW)(void *)GetProcAddress(kx, "EnumWindows");
        T_WNG wng = (T_WNG)(void *)GetProcAddress(kx, "waveOutGetNumDevs");
        RECT r1, r2; HWND d = gdw ? gdw() : NULL; BOOL ok;
        memset(&r1, 0, sizeof(r1)); memset(&r2, 0, sizeof(r2));
        ok = d && d == GetDesktopWindow() && gwr && gwr(d, &r1) && GetWindowRect(d, &r2) && !memcmp(&r1, &r2, sizeof(r1));
        CHECK(ok, "USER32 GetDesktopWindow/GetWindowRect through the guard match Windows");
        g_ew_n = 0; g_ew_bad = 0;
        if (ew) ew(ew_cb, (LPARAM)p_CreateCompatibleDC);
        ok = ew && g_ew_n > 0 && !g_ew_bad;
        LOG("    EnumWindows through the guard: %d windows, a guarded CreateCompatibleDC in each callback\n", g_ew_n);
        CHECK(ok && canary1 == 0x11223344 && canary2 == 0x55667788, "guarded GDI calls nested inside a guarded USER32 callback");
        {   /* HWND_MESSAGE parent (Windows 2000+): a hidden top-level window on Windows 98 */
            typedef HWND (WINAPI *T_CWA)(DWORD, LPCSTR, LPCSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
            typedef BOOL (WINAPI *T_DW)(HWND);
            T_CWA cwa = (T_CWA)(void *)GetProcAddress(kx, "CreateWindowExA");
            T_DW dw = (T_DW)(void *)GetProcAddress(GetModuleHandleA("USER32.DLL"), "DestroyWindow");
            HWND mw = cwa ? cwa(0, "STATIC", "kextest message-only", 0, 0, 0, 0, 0, (HWND)(LONG_PTR)-3, NULL, NULL, NULL) : NULL;
            LOG("    CreateWindowEx with parent HWND_MESSAGE: %p\n", (void *)mw);
            CHECK(mw != NULL, "message-only window (HWND_MESSAGE) can be created");
            if (mw && dw) dw(mw);
            {   /* EnumDisplaySettingsW: Windows 2000 display fields set (Chrome's screen rotation) */
                typedef BOOL (WINAPI *T_EDS)(LPCWSTR, DWORD, DEVMODEW *);
                T_EDS eds = (T_EDS)(void *)GetProcAddress(kx, "EnumDisplaySettingsW");
                DEVMODEW dm; BOOL ok;
                memset(&dm, 0xCC, sizeof(dm)); dm.dmSize = sizeof(dm); dm.dmDriverExtra = 0;
                ok = eds && eds(NULL, ENUM_CURRENT_SETTINGS, &dm);
                LOG("    EnumDisplaySettingsW %d: %lux%lu %lu bpp %lu Hz, orientation %lu fields %08lx\n", ok,
                    ok ? dm.dmPelsWidth : 0, ok ? dm.dmPelsHeight : 0, ok ? dm.dmBitsPerPel : 0, ok ? dm.dmDisplayFrequency : 0,
                    ok ? (unsigned long)dm.dmDisplayOrientation : 0, ok ? dm.dmFields : 0);
                CHECK(ok && dm.dmDisplayOrientation <= 3, "EnumDisplaySettingsW gives a valid display orientation");
            }
            {   /* a class registered by a DLL, then CreateWindowEx with hInstance NULL (Chrome's browser window) */
                typedef ATOM (WINAPI *T_RCA)(const WNDCLASSA *);
                typedef BOOL (WINAPI *T_UCA)(LPCSTR, HINSTANCE);
                T_RCA rca = (T_RCA)(void *)GetProcAddress(kx, "RegisterClassA");
                T_UCA uca = (T_UCA)(void *)GetProcAddress(GetModuleHandleA("USER32.DLL"), "UnregisterClassA");
                WNDCLASSA wc; ATOM at; HWND w2;
                memset(&wc, 0, sizeof(wc));
                wc.lpfnWndProc = (WNDPROC)(void *)GetProcAddress(GetModuleHandleA("USER32.DLL"), "DefWindowProcA");
                wc.hInstance = (HINSTANCE)kx; wc.lpszClassName = "KexTestDllClass";
                at = rca ? rca(&wc) : 0;
                w2 = (at && cwa) ? cwa(0, (LPCSTR)(ULONG_PTR)at, "kextest", WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT,
                                       CW_USEDEFAULT, CW_USEDEFAULT, NULL, NULL, NULL, NULL) : NULL;
                LOG("    window of a DLL's class, no instance given: atom %04x hwnd %p\n", (unsigned)at, (void *)w2);
                CHECK(w2 != NULL, "CreateWindowEx finds a DLL's window class when hInstance is NULL");
                if (w2 && dw) dw(w2);
                if (at && uca) uca("KexTestDllClass", (HINSTANCE)kx);
            }
        }
        {
            HMODULE wm = LoadLibraryA("WINMM.DLL");
            T_WNG nat = wm ? (T_WNG)(void *)GetProcAddress(wm, "waveOutGetNumDevs") : NULL;
            UINT a = wng ? wng() : 0xFFFF, b = nat ? nat() : 0xFFFE;
            LOG("    waveOutGetNumDevs: %u through the guard, %u from WINMM\n", a, b);
            CHECK(a == b, "WINMM waveOutGetNumDevs through the guard matches Windows");
        }
        {   /* build 128: screen capture with SRCCOPY|CAPTUREBLT (Chrome's GDI screen capturer). Windows 98 copied nothing */
            typedef BOOL (WINAPI *T_BB)(HDC, int, int, int, int, HDC, int, int, DWORD);
            T_BB bb = (T_BB)(void *)GetProcAddress(kx, "BitBlt");
            HDC sdc = GetDC(NULL), mdc = CreateCompatibleDC(sdc); BITMAPINFO bi; void *bits = NULL; HBITMAP hb; int i, nz = 0; BOOL ok;
            memset(&bi, 0, sizeof(bi)); bi.bmiHeader.biSize = sizeof(bi.bmiHeader); bi.bmiHeader.biWidth = 256; bi.bmiHeader.biHeight = -256;
            bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
            hb = CreateDIBSection(sdc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
            if (hb && bb) {
                HGDIOBJ old = SelectObject(mdc, hb);
                ok = bb(mdc, 0, 0, 256, 256, sdc, 0, 0, SRCCOPY | 0x40000000 /* CAPTUREBLT */);
                for (i = 0; i < 256 * 256; i++) if (((DWORD *)bits)[i] & 0xFFFFFF) nz++;
                LOG("    screen -> DIB with SRCCOPY|CAPTUREBLT through kexnt: %d, %d of 65536 pixels not black\n", ok, nz);
                CHECK(ok && nz > 0, "BitBlt with CAPTUREBLT copies the screen (%d pixels)", nz);
                SelectObject(mdc, old); DeleteObject(hb);
            } else CHECK(0, "BitBlt export / DIB section");
            DeleteDC(mdc); ReleaseDC(NULL, sdc);
        }
        {   /* build 42: ANGLE (Chromium's GL) needs WindowFromDC(GetDC(NULL)) != NULL and that window in its own process,
             * or it demands Direct3D interop. kexnt reports the desktop window as the caller's. */
            typedef HWND (WINAPI *T_WFDC)(HDC);
            typedef DWORD (WINAPI *T_GWTP)(HWND, LPDWORD);
            T_WFDC wf = (T_WFDC)(void *)GetProcAddress(kx, "WindowFromDC");
            T_GWTP gw = (T_GWTP)(void *)GetProcAddress(kx, "GetWindowThreadProcessId");
            HDC sdc = GetDC(NULL); HWND sw = wf && sdc ? wf(sdc) : NULL; DWORD pid = 0, tid = 0;
            if (gw && sw) tid = gw(sw, &pid);
            LOG("    screen DC -> window %p, its process %08lx thread %08lx (this process %08lx)\n", (void *)sw, pid, tid, GetCurrentProcessId());
            CHECK(sw != NULL, "WindowFromDC(screen DC) is a window (ANGLE's display check)");
            CHECK(pid == GetCurrentProcessId(), "the screen's window counts as this process's (ANGLE's OpenGL backend without Direct3D)");
            if (sdc) ReleaseDC(NULL, sdc);
        }
    }
    {   /* build 197: EnumDisplaySettings reports the current mode and a refresh rate above 1 (Geometry Dash: 1/rate) */
        typedef BOOL (WINAPI *T_EDSW)(LPCWSTR, DWORD, DEVMODEW *); typedef BOOL (WINAPI *T_EDSA)(LPCSTR, DWORD, DEVMODEA *);
        T_EDSW edsw = (T_EDSW)(void *)GetProcAddress(kx, "EnumDisplaySettingsW"); T_EDSA edsa = (T_EDSA)(void *)GetProcAddress(kx, "EnumDisplaySettingsA");
        DEVMODEW dw; DEVMODEA da;
        CHECK(edsw && edsa, "kexnt exports EnumDisplaySettingsW/A");
        if (edsw && edsa) {
            memset(&dw, 0, sizeof(dw)); dw.dmSize = sizeof(dw);
            CHECK(edsw(NULL, ENUM_CURRENT_SETTINGS, &dw) && dw.dmPelsWidth == (DWORD)GetSystemMetrics(SM_CXSCREEN) && dw.dmPelsHeight == (DWORD)GetSystemMetrics(SM_CYSCREEN) && dw.dmBitsPerPel >= 4,
                  "EnumDisplaySettingsW(current) = the screen (%lux%lu %lu bpp)", dw.dmPelsWidth, dw.dmPelsHeight, dw.dmBitsPerPel);
            CHECK(dw.dmDisplayFrequency > 1 && (dw.dmFields & DM_DISPLAYFREQUENCY), "EnumDisplaySettingsW(current) refresh rate %lu Hz", dw.dmDisplayFrequency);
            memset(&da, 0, sizeof(da)); da.dmSize = sizeof(da);
            CHECK(edsa(NULL, 0, &da) && da.dmDisplayFrequency > 1, "EnumDisplaySettingsA(mode 0) refresh rate %lu Hz", da.dmDisplayFrequency);
        }
    }
    {   /* build 195: WM_MEASUREITEM item data of an owner-draw HASSTRINGS list box = the program's pointer (Outlook 2007) */
        typedef LRESULT (WINAPI *T_SM)(HWND, UINT, WPARAM, LPARAM);
        T_SM smw = (T_SM)(void *)GetProcAddress(kx, "SendMessageW"), sma = (T_SM)(void *)GetProcAddress(kx, "SendMessageA");
        static const WCHAR wtxt[] = L"Measured item"; static const char atxt[] = "Measured item";
        WNDCLASSA wc; HWND par, lb; ULONG_PTR dw = 0, da = 0; int nw = 0, na = 0;
        memset(&wc, 0, sizeof(wc)); wc.lpfnWndProc = meas_wp; wc.hInstance = GetModuleHandleA(NULL); wc.lpszClassName = "KexMeasTest";
        RegisterClassA(&wc);
        par = CreateWindowExA(0, "KexMeasTest", "", WS_OVERLAPPEDWINDOW, 0, 0, 200, 150, NULL, NULL, wc.hInstance, NULL);
        lb = par ? CreateWindowExA(0, "LISTBOX", "", WS_CHILD | LBS_OWNERDRAWVARIABLE | LBS_HASSTRINGS, 0, 0, 180, 100, par, (HMENU)0x1221, wc.hInstance, NULL) : NULL;
        if (lb && smw && sma) {
            g_meas_n = 0; g_meas_data = 0; smw(lb, LB_ADDSTRING, 0, (LPARAM)wtxt); dw = g_meas_data; nw = g_meas_n;
            g_meas_n = 0; g_meas_data = 0; sma(lb, LB_ADDSTRING, 0, (LPARAM)atxt); da = g_meas_data; na = g_meas_n;
        }
        LOG("    owner-draw HASSTRINGS list box, WM_MEASUREITEM item data: W %08lx (passed %08lx, %d), A %08lx (passed %08lx, %d)\n",
            (DWORD)dw, (DWORD)(ULONG_PTR)wtxt, nw, (DWORD)da, (DWORD)(ULONG_PTR)atxt, na);
        CHECK(nw == 1 && dw == (ULONG_PTR)wtxt, "WM_MEASUREITEM item data is the SendMessageW string pointer, as on NT");
        CHECK(na == 1 && da == (ULONG_PTR)atxt, "WM_MEASUREITEM item data is the SendMessageA string pointer, as on NT");
        if (par) DestroyWindow(par);
        UnregisterClassA("KexMeasTest", wc.hInstance);
    }
    {   /* build 194: the same object twice in a wait-any (Office 2007 MSO job queue): NT accepts it, Windows 98 fails 87 */
        typedef DWORD (WINAPI *T_WFMO)(DWORD, const HANDLE *, BOOL, DWORD);
        T_WFMO wf = (T_WFMO)(void *)GetProcAddress(kx, "WaitForMultipleObjects");
        HANDLE sem = CreateSemaphoreA(NULL, 0, 4, NULL), dup = NULL, ev = CreateEventA(NULL, TRUE, FALSE, NULL), hl[3];
        DWORD r1 = 0, r2 = 0;
        DuplicateHandle(GetCurrentProcess(), sem, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS);
        hl[0] = ev; hl[1] = sem; hl[2] = dup;
        if (wf) { r1 = wf(3, hl, FALSE, 0); ReleaseSemaphore(sem, 1, NULL); r2 = wf(3, hl, FALSE, 0); }
        LOG("    wait-any with a semaphore and its duplicate: %lu (empty), %lu (after release)\n", r1, r2);
        CHECK(wf && r1 == WAIT_TIMEOUT, "WaitForMultipleObjects wait-any with the same object twice times out like NT (%lu)", r1);
        CHECK(wf && r2 == WAIT_OBJECT_0 + 1, "... and reports the first index of the signalled object (%lu)", r2);
        if (dup) CloseHandle(dup); CloseHandle(sem); CloseHandle(ev);
    }
    {   /* kexnt's TlsAlloc for programs: a working slot (KernelEx extended when available), native slots left free */
        typedef DWORD (WINAPI *T_TA)(void);
        T_TA ta = (T_TA)(void *)GetProcAddress(kx, "TlsAlloc");
        DWORD t = ta ? ta() : TLS_OUT_OF_INDEXES, nat = TlsAlloc();
        BOOL ok = t != TLS_OUT_OF_INDEXES && TlsSetValue(t, (LPVOID)0x5A5A1234) && TlsGetValue(t) == (LPVOID)0x5A5A1234;
        LOG("    kexnt TlsAlloc gave slot %lu (79 and up = KernelEx extended)\n", t);
        CHECK(ok, "TlsAlloc through kexnt gives a usable slot");
        if (t != TLS_OUT_OF_INDEXES) {   /* build 192: Groove's CRYPTOPP.DLL throws when TlsFree of its slot fails */
            typedef BOOL (WINAPI *T_TF)(DWORD);
            T_TF tf = (T_TF)(void *)GetProcAddress(kx, "TlsFree");
            BOOL fr = tf ? tf(t) : TlsFree(t); DWORD fe = fr ? 0 : GetLastError();
            LOG("    TlsFree(%lu) = %d, error %lu\n", t, fr, fe);
            CHECK(fr, "TlsFree of the slot kexnt's TlsAlloc gave succeeds");
        }
        if (nat != TLS_OUT_OF_INDEXES) TlsFree(nat);
        {   /* an extended slot (79 and up): hold native ones until kexnt's TlsAlloc hands out an extended one */
            typedef BOOL (WINAPI *T_TF)(DWORD);
            T_TF tf = (T_TF)(void *)GetProcAddress(kx, "TlsFree");
            DWORD held[96], x = TLS_OUT_OF_INDEXES; int nh = 0, k;
            while (ta && nh < 96) { DWORD y = ta(); if (y == TLS_OUT_OF_INDEXES) break; if (y >= 79) { x = y; break; } held[nh++] = y; }
            if (x != TLS_OUT_OF_INDEXES) {
                BOOL fr = tf ? tf(x) : TlsFree(x); DWORD fe = fr ? 0 : GetLastError();
                LOG("    extended slot %lu (after %d native): TlsFree = %d, error %lu\n", x, nh, fr, fe);
                CHECK(fr, "TlsFree of a KernelEx extended TLS slot succeeds");
            } else LOG("    no extended slot obtained (%d native)\n", nh);
            for (k = 0; k < nh; k++) { if (tf) tf(held[k]); else TlsFree(held[k]); }
        }
    }
}

static void test_dirhandle(void)
{
    GP(T_CFA, p_CreateFileA); GP(T_GFIBH, p_GetFileInformationByHandle); GP(T_CH, p_CloseHandle);
    char dir[MAX_PATH]; HANDLE h; BY_HANDLE_FILE_INFORMATION fi;
    LOG("[directory handles]\n");
    CHECK(p_CreateFileA && p_GetFileInformationByHandle && p_CloseHandle, "CreateFileA/GetFileInformationByHandle/CloseHandle exported");
    if (!p_CreateFileA || !p_GetFileInformationByHandle || !p_CloseHandle) return;
    GetWindowsDirectoryA(dir, MAX_PATH);
    h = p_CreateFileA(dir, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFile(%s, BACKUP_SEMANTICS) opens the folder", dir);
    if (h == INVALID_HANDLE_VALUE) return;
    memset(&fi, 0, sizeof(fi));
    CHECK(p_GetFileInformationByHandle(h, &fi) && (fi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY), "GetFileInformationByHandle says directory (attr %lx)", fi.dwFileAttributes);
    CHECK(fi.ftLastWriteTime.dwLowDateTime || fi.ftLastWriteTime.dwHighDateTime, "folder has a write time");
    CHECK(p_CloseHandle(h), "CloseHandle on the folder handle");
    h = p_CreateFileA(dir, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE, "without BACKUP_SEMANTICS a folder still does not open (as on NT)");
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
}


/* [completion ports] (2026-11-10 build 20): kexnt's I/O completion ports with file association (iocp_ext.c),
 * the way Chromium's IO thread uses them (MessagePumpForIO::RegisterIOHandler); FILE_APPEND_DATA files
 * (Chromium's --log-file); GetProcAddress of kexnt functions published under PDH.DLL, which KernelEx loads
 * from its own folder (Chromium delay-loads PdhAddEnglishCounterW). */
typedef HANDLE (WINAPI *T_CICP)(HANDLE, HANDLE, ULONG_PTR, DWORD);
typedef BOOL (WINAPI *T_GQCS)(HANDLE, LPDWORD, PULONG_PTR, LPOVERLAPPED *, DWORD);
typedef BOOL (WINAPI *T_PQCS)(HANDLE, DWORD, ULONG_PTR, LPOVERLAPPED);
typedef BOOL (WINAPI *T_SFCNM)(HANDLE, UCHAR);
typedef struct { ULONG_PTR key; LPOVERLAPPED ov; ULONG_PTR internal; DWORD bytes; } K_OVE;
typedef BOOL (WINAPI *T_GQCSX)(HANDLE, K_OVE *, ULONG, PULONG, DWORD, BOOL);
typedef FARPROC (WINAPI *T_GPA)(HMODULE, LPCSTR);
static void test_iocp(void)
{
    GP(T_CFA, p_CreateFileA); GP(T_CH, p_CloseHandle); GP(T_RF, p_ReadFile); GP(T_WF, p_WriteFile);
    GP(T_CICP, p_CreateIoCompletionPort); GP(T_GQCS, p_GetQueuedCompletionStatus); GP(T_PQCS, p_PostQueuedCompletionStatus);
    GP(T_SFCNM, p_SetFileCompletionNotificationModes); GP(T_GQCSX, p_GetQueuedCompletionStatusEx); GP(T_GPA, p_GetProcAddress);
    char path[MAX_PATH], buf[16]; HANDLE f, port; OVERLAPPED o, *got; DWORD n, sz; ULONG_PTR key; K_OVE e[4]; ULONG rem;
    LOG("[completion ports]\n");
    CHECK(p_CreateFileA && p_CloseHandle && p_ReadFile && p_WriteFile && p_CreateIoCompletionPort && p_GetQueuedCompletionStatus &&
          p_PostQueuedCompletionStatus && p_SetFileCompletionNotificationModes && p_GetQueuedCompletionStatusEx && p_GetProcAddress,
          "completion port functions exported");
    if (!p_CreateFileA || !p_CloseHandle || !p_ReadFile || !p_WriteFile || !p_CreateIoCompletionPort || !p_GetQueuedCompletionStatus ||
        !p_PostQueuedCompletionStatus || !p_SetFileCompletionNotificationModes || !p_GetQueuedCompletionStatusEx || !p_GetProcAddress) return;
    GetTempPathA(MAX_PATH - 20, path); lstrcatA(path, "kxiocp.tmp");
    f = p_CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "overlapped file opens");
    if (f == INVALID_HANDLE_VALUE) return;
    port = p_CreateIoCompletionPort(f, NULL, 0x1234, 1);
    CHECK(port != NULL, "CreateIoCompletionPort(file) gives a port (error %lu)", GetLastError());
    if (port) {
        memset(&o, 0, sizeof(o));
        CHECK(p_WriteFile(f, "0123456789", 10, &n, &o) || GetLastError() == ERROR_IO_PENDING, "overlapped WriteFile");
        got = NULL; key = 0; n = 0;
        CHECK(p_GetQueuedCompletionStatus(port, &n, &key, &got, 2000) && key == 0x1234 && got == &o && n == 10,
              "write completion packet: key %lx overlapped ok %d bytes %lu", (unsigned long)key, got == &o, n);
        memset(&o, 0, sizeof(o)); o.Offset = 2; memset(buf, 0, sizeof(buf));
        CHECK(p_ReadFile(f, buf, 4, &n, &o) || GetLastError() == ERROR_IO_PENDING, "overlapped ReadFile");
        got = NULL;
        CHECK(p_GetQueuedCompletionStatus(port, &n, &key, &got, 2000) && got == &o && n == 4 && !memcmp(buf, "2345", 4),
              "read completion packet: %lu bytes \"%.4s\"", n, buf);
        got = &o;
        CHECK(!p_GetQueuedCompletionStatus(port, &n, &key, &got, 0) && GetLastError() == WAIT_TIMEOUT && got == NULL,
              "empty port: FALSE, WAIT_TIMEOUT, no OVERLAPPED");
        CHECK(p_PostQueuedCompletionStatus(port, 7, 99, (LPOVERLAPPED)(ULONG_PTR)0x100) && p_PostQueuedCompletionStatus(port, 8, 98, NULL),
              "PostQueuedCompletionStatus twice");
        rem = 0;
        CHECK(p_GetQueuedCompletionStatusEx(port, e, 4, &rem, 1000, FALSE) && rem == 2 && e[0].key == 99 && e[0].bytes == 7 && e[1].key == 98,
              "GetQueuedCompletionStatusEx takes both, in order (%lu)", rem);
        CHECK(p_SetFileCompletionNotificationModes(f, 1), "SetFileCompletionNotificationModes(SKIP_ON_SUCCESS)");
        memset(&o, 0, sizeof(o)); o.Offset = 10;
        CHECK(p_WriteFile(f, "ab", 2, &n, &o), "write completing at once");
        CHECK(!p_GetQueuedCompletionStatus(port, &n, &key, &got, 0), "... queues no packet when the handle skips them");
        CHECK(p_CloseHandle(port), "CloseHandle(port)");
    }
    p_CloseHandle(f);
    /* FILE_APPEND_DATA: write access, at the end */
    f = p_CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "CreateFile(FILE_APPEND_DATA) opens");
    if (f != INVALID_HANDLE_VALUE) {
        CHECK(p_WriteFile(f, "XY", 2, &n, NULL) && n == 2, "append-only handle can write (error %lu)", GetLastError());
        sz = GetFileSize(f, NULL);
        CHECK(sz == 14, "appended at the end: size %lu (14)", sz);
        p_CloseHandle(f);
    }
    /* build 22: base::File::Lock's whole-file range (0, 2^64-1) on Win98 (leveldb LOCK files) */
    {
        typedef BOOL (WINAPI *T_LFE)(HANDLE, DWORD, DWORD, DWORD, DWORD, LPOVERLAPPED);
        typedef BOOL (WINAPI *T_UFE)(HANDLE, DWORD, DWORD, DWORD, LPOVERLAPPED);
        GP(T_LFE, p_LockFileEx); GP(T_UFE, p_UnlockFileEx);
        f = p_CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_ALWAYS, 0, NULL);
        if (f != INVALID_HANDLE_VALUE && p_LockFileEx && p_UnlockFileEx) {
            memset(&o, 0, sizeof(o));
            CHECK(p_LockFileEx(f, 3, 0, MAXDWORD, MAXDWORD, &o), "LockFileEx(exclusive, whole file 2^64-1) (error %lu)", GetLastError());
            memset(&o, 0, sizeof(o));
            CHECK(p_UnlockFileEx(f, 0, MAXDWORD, MAXDWORD, &o), "UnlockFileEx(whole file) (error %lu)", GetLastError());
            memset(&o, 0, sizeof(o));
            CHECK(p_LockFileEx(f, 1, 0, MAXDWORD, MAXDWORD, &o) && p_UnlockFileEx(f, 0, MAXDWORD, MAXDWORD, &o), "shared whole-file lock and unlock");
        }
        if (f != INVALID_HANDLE_VALUE) p_CloseHandle(f);
        /* sockets cannot join a port (kexnt could never complete their I/O): refused like KernelEx 4.5 */
        {
            typedef int (WINAPI *T_WS)(WORD, void *); typedef UINT_PTR (WINAPI *T_SO)(int, int, int);
            typedef int (WINAPI *T_CS)(UINT_PTR); typedef int (WINAPI *T_WC)(void);
            HMODULE w = LoadLibraryA("WS2_32.DLL"); BYTE wd[512]; UINT_PTR sk;
            T_WS ws = w ? (T_WS)(void *)GetProcAddress(w, "WSAStartup") : NULL;
            T_SO so = w ? (T_SO)(void *)GetProcAddress(w, "socket") : NULL;
            T_CS cs = w ? (T_CS)(void *)GetProcAddress(w, "closesocket") : NULL;
            T_WC wc = w ? (T_WC)(void *)GetProcAddress(w, "WSACleanup") : NULL;
            if (ws && so && cs && wc && !ws(0x0202, wd)) {
                sk = so(2 /*AF_INET*/, 1 /*SOCK_STREAM*/, 0);
                if (sk != (UINT_PTR)~0) {
                    port = p_CreateIoCompletionPort((HANDLE)sk, NULL, 1, 1);
                    CHECK(port == NULL, "a socket is refused by CreateIoCompletionPort (error %lu)", GetLastError());
                    if (port) p_CloseHandle(port);
                    cs(sk);
                }
                {   /* build 27: Win98 has no IPv6; WSASocketW(AF_INET6) used to never return (Chromium's IPv6 probe) */
                    typedef UINT_PTR (WINAPI *T_WSW)(int, int, int, void *, UINT, DWORD);
                    T_WSW wsw = (T_WSW)(void *)GetProcAddress(w, "WSASocketW");
                    T_WC gle = (T_WC)(void *)GetProcAddress(w, "WSAGetLastError");
                    DWORD t0 = GetTickCount(); int e;
                    sk = so(23 /*AF_INET6*/, 2 /*SOCK_DGRAM*/, 17);
                    e = gle ? gle() : 0;
                    CHECK(sk == (UINT_PTR)~0 && e == 10047, "socket(AF_INET6) is refused with WSAEAFNOSUPPORT (got %lu, error %d)", (unsigned long)sk, e);
                    if (sk != (UINT_PTR)~0) cs(sk);
                    if (wsw) {
                        sk = wsw(23, 2, 17, NULL, 0, 1 /*WSA_FLAG_OVERLAPPED*/);
                        e = gle ? gle() : 0;
                        CHECK(sk == (UINT_PTR)~0 && e == 10047 && GetTickCount() - t0 < 2000,
                              "WSASocketW(AF_INET6) returns at once with WSAEAFNOSUPPORT (error %d)", e);
                        if (sk != (UINT_PTR)~0) cs(sk);
                        sk = wsw(2, 2, 17, NULL, 0, 1);
                        CHECK(sk != (UINT_PTR)~0, "WSASocketW(AF_INET, UDP) still works (error %d)", gle ? gle() : 0);
                        if (sk != (UINT_PTR)~0) cs(sk);
                    }
                }
                wc();
            }
        }
    }
    {   /* build 23: a read-only view of a file follows WriteFile on the same handle (SQLite memory-mapped I/O) */
        typedef HANDLE (WINAPI *T_CFMA2)(HANDLE, LPSECURITY_ATTRIBUTES, DWORD, DWORD, DWORD, LPCSTR);
        typedef LPVOID (WINAPI *T_MVOF2)(HANDLE, DWORD, DWORD, DWORD, SIZE_T);
        typedef BOOL (WINAPI *T_UVOF2)(LPCVOID);
        GP(T_CFMA2, p_CreateFileMappingA); GP(T_MVOF2, p_MapViewOfFile); GP(T_UVOF2, p_UnmapViewOfFile);
        static char blk[8192]; HANDLE m; char *v;
        f = p_CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, 0, NULL);
        if (f != INVALID_HANDLE_VALUE && p_CreateFileMappingA && p_MapViewOfFile && p_UnmapViewOfFile) {
            memset(blk, 'a', sizeof(blk));
            p_WriteFile(f, blk, sizeof(blk), &n, NULL);
            m = p_CreateFileMappingA(f, NULL, PAGE_READONLY, 0, 0, NULL);
            v = m ? (char *)p_MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0) : NULL;
            CHECK(v != NULL && v[0] == 'a' && v[8191] == 'a', "read-only view of a written file shows its content");
            if (v) {
                CHECK(!((ULONG_PTR)v & 0xFFFF), "... on a 64 KB boundary (%p)", v);
                memset(&o, 0, sizeof(o)); o.Offset = 4000;
                CHECK(p_WriteFile(f, "HELLO", 5, &n, &o) && !memcmp(v + 4000, "HELLO", 5), "WriteFile at an offset appears in the view (NT cache coherence)");
                SetFilePointer(f, 100, NULL, FILE_BEGIN);
                CHECK(p_WriteFile(f, "xyz", 3, &n, NULL) && !memcmp(v + 100, "xyz", 3) && v[99] == 'a' && v[103] == 'a', "WriteFile at the file position appears in the view");
                { typedef BOOL (WINAPI *T_FVOF)(LPCVOID, SIZE_T); GP(T_FVOF, p_FlushViewOfFile);
                  CHECK(p_FlushViewOfFile && p_FlushViewOfFile(v, 0), "FlushViewOfFile on that view (SQLite after each commit) (error %lu)", GetLastError()); }
                CHECK(p_UnmapViewOfFile(v), "UnmapViewOfFile of that view");
            }
            if (m) p_CloseHandle(m);
        }
        if (f != INVALID_HANDLE_VALUE) p_CloseHandle(f);
    }
    DeleteFileA(path);
    {
        HMODULE pdh = LoadLibraryA("PDH.DLL");
        char m[MAX_PATH] = "";
        if (!pdh) {                          /* kextest itself may run without KernelEx's KnownDLLs: KernelEx's own copy */
            HKEY k; DWORD t, n = MAX_PATH - 10;
            if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx", 0, KEY_READ, &k) == ERROR_SUCCESS) {
                if (RegQueryValueExA(k, "InstallDir", NULL, &t, (BYTE *)m, &n) == ERROR_SUCCESS && t == REG_SZ) {
                    lstrcatA(m, "\\PDH.DLL"); pdh = LoadLibraryA(m);
                }
                RegCloseKey(k);
            }
            m[0] = 0;
        }
        if (pdh) GetModuleFileNameA(pdh, m, MAX_PATH);
        LOG("    PDH.DLL loaded from %s\n", pdh ? m : "(not loadable)");
        if (pdh) {
            FARPROC a = p_GetProcAddress(pdh, "PdhAddEnglishCounterW"), b = p_GetProcAddress(pdh, "PdhOpenQueryW");
            CHECK(a != NULL, "GetProcAddress(PDH, PdhAddEnglishCounterW) found (Chromium delay-loads it)");
            CHECK(b != NULL, "GetProcAddress(PDH, PdhOpenQueryW) still PDH's own");
        }
    }
    {   /* [build 21] ReadDirectoryChangesW: pending, aborted by CloseHandle with a completion packet */
        typedef BOOL (WINAPI *T_RDCW)(HANDLE, LPVOID, DWORD, BOOL, DWORD, LPDWORD, LPOVERLAPPED, LPOVERLAPPED_COMPLETION_ROUTINE);
        GP(T_RDCW, p_ReadDirectoryChangesW);
        char dir[MAX_PATH]; DWORD buf[256]; HANDLE d;
        CHECK(p_ReadDirectoryChangesW != NULL, "ReadDirectoryChangesW exported");
        GetTempPathA(MAX_PATH, dir);
        d = p_CreateFileA(dir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                          FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
        if (p_ReadDirectoryChangesW && d != INVALID_HANDLE_VALUE) {
            port = p_CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
            CHECK(port && p_CreateIoCompletionPort(d, port, 77, 1) == port, "folder handle joins a port");
            memset(&o, 0, sizeof(o));
            CHECK(p_ReadDirectoryChangesW(d, buf, sizeof(buf), TRUE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &o, NULL), "ReadDirectoryChangesW(overlapped) accepted");
            CHECK(!p_GetQueuedCompletionStatus(port, &n, &key, &got, 0) && got == NULL, "... and pending");
            p_CloseHandle(d);
            got = NULL; key = 0;
            CHECK(!p_GetQueuedCompletionStatus(port, &n, &key, &got, 1000) && got == &o && key == 77 && GetLastError() == ERROR_OPERATION_ABORTED,
                  "closing the folder completes it: aborted (error %lu, key %lu)", GetLastError(), (unsigned long)key);
            if (port) p_CloseHandle(port);
        } else if (d != INVALID_HANDLE_VALUE) p_CloseHandle(d);
    }
    {   /* [build 21] CryptProtectData / CryptUnprotectData (Chromium os_crypt) */
        typedef struct { DWORD cb; BYTE *pb; } KB;
        typedef BOOL (WINAPI *T_CPD)(KB *, LPCWSTR, KB *, PVOID, PVOID, DWORD, KB *);
        typedef BOOL (WINAPI *T_CUD)(KB *, LPWSTR *, KB *, PVOID, PVOID, DWORD, KB *);
        GP(T_CPD, p_CryptProtectData); GP(T_CUD, p_CryptUnprotectData);
        KB in, out, back, ent; LPWSTR desc = NULL;
        LOG("[DPAPI]\n");
        CHECK(p_CryptProtectData && p_CryptUnprotectData, "CryptProtectData/CryptUnprotectData exported");
        if (p_CryptProtectData && p_CryptUnprotectData) {
            in.cb = 32; in.pb = (BYTE *)"0123456789abcdef0123456789ABCDEF";
            ent.cb = 4; ent.pb = (BYTE *)"salt";
            CHECK(p_CryptProtectData(&in, L"key", NULL, NULL, NULL, 1, &out) && out.cb > 32 && memcmp(out.pb + 18, in.pb, 32), "protect: %lu bytes", out.cb);
            CHECK(p_CryptUnprotectData(&out, &desc, NULL, NULL, NULL, 1, &back) && back.cb == 32 && !memcmp(back.pb, in.pb, 32), "unprotect gives the data back");
            if (back.pb) LocalFree(back.pb);
            if (desc) LocalFree(desc);
            out.pb[30] ^= 1; back.pb = NULL;
            CHECK(!p_CryptUnprotectData(&out, NULL, NULL, NULL, NULL, 1, &back), "a changed blob is refused");
            LocalFree(out.pb);
            CHECK(p_CryptProtectData(&in, NULL, &ent, NULL, NULL, 1, &out), "protect with entropy");
            back.pb = NULL;
            CHECK(!p_CryptUnprotectData(&out, NULL, NULL, NULL, NULL, 1, &back), "... needs the same entropy");
            CHECK(p_CryptUnprotectData(&out, NULL, &ent, NULL, NULL, 1, &back) && back.cb == 32, "... and opens with it");
            if (back.pb) LocalFree(back.pb);
            LocalFree(out.pb);
        }
    }
}

/* [system fonts] (build 20): SystemParametersInfoW(SPI_GETNONCLIENTMETRICS) with a real NONCLIENTMETRICSW
 * (Chromium's UI fonts, ui/gfx/system_fonts_win.cc). KernelEx passed the W buffer to the A function. */
typedef BOOL (WINAPI *T_SPIW)(UINT, UINT, PVOID, UINT);
static int face_ok(const WCHAR *f) { int i; if (!f[0]) return 0; for (i = 0; f[i]; i++) if (f[i] < 0x20 || f[i] > 0x7E) return 0; return i < LF_FACESIZE; }
/* build 29: UnregisterWaitEx(wait, event) must signal the event (Chromium's ObjectWatcher::StopWatching waits on it) */
static volatile LONG g_waitcb;
static VOID CALLBACK wait_cb(PVOID ctx, BOOLEAN fired) { (void)ctx; (void)fired; InterlockedIncrement(&g_waitcb); }
static void test_waits(void)
{
    typedef BOOL (WINAPI *T_RW)(PHANDLE, HANDLE, WAITORTIMERCALLBACK, PVOID, ULONG, ULONG);
    typedef BOOL (WINAPI *T_UW)(HANDLE, HANDLE);
    HMODULE k = GetModuleHandleA("KERNEL32.DLL");
    T_RW rw = (T_RW)(void *)GetProcAddress(k, "RegisterWaitForSingleObject");
    T_UW uw = (T_UW)(void *)GetProcAddress(k, "UnregisterWaitEx");
    HANDLE obj = CreateEventA(NULL, TRUE, FALSE, NULL), done = CreateEventA(NULL, TRUE, FALSE, NULL), w = NULL;
    LOG("[thread-pool waits]\n");
    if (!rw || !uw) { CHECK(0, "RegisterWaitForSingleObject / UnregisterWaitEx present"); return; }
    /* never fired, run-in-wait-thread + once: what ObjectWatcher registers */
    CHECK(rw(&w, obj, wait_cb, NULL, INFINITE, 0x4 /*WT_EXECUTEINWAITTHREAD*/ | 0x8 /*WT_EXECUTEONLYONCE*/), "RegisterWaitForSingleObject (error %lu)", GetLastError());
    if (w) {
        BOOL r = uw(w, done); DWORD e = GetLastError();
        CHECK(r || e == ERROR_IO_PENDING, "UnregisterWaitEx(event) returns TRUE or ERROR_IO_PENDING (error %lu)", e);
        CHECK(WaitForSingleObject(done, 3000) == WAIT_OBJECT_0, "UnregisterWaitEx signals its completion event");
    }
    /* fired once already, then unregistered */
    ResetEvent(done); w = NULL; g_waitcb = 0;
    if (rw(&w, obj, wait_cb, NULL, INFINITE, 0x4 | 0x8)) {
        DWORD t0 = GetTickCount();
        SetEvent(obj);
        while (!g_waitcb && GetTickCount() - t0 < 3000) Sleep(10);
        CHECK(g_waitcb == 1, "the wait callback ran once (%ld)", g_waitcb);
        uw(w, done);
        CHECK(WaitForSingleObject(done, 3000) == WAIT_OBJECT_0, "UnregisterWaitEx after the callback signals its event");
    }
    {   /* timeout fires once with TRUE; an auto-reset event signalled before registering is not consumed by it */
        static volatile LONG timed; HANDLE ar = CreateEventA(NULL, FALSE, TRUE, NULL); DWORD t0 = GetTickCount();
        w = NULL; g_waitcb = 0;
        if (rw(&w, done, wait_cb, NULL, 100, 0x4 | 0x8)) {    /* "done" is not signalled now */
            ResetEvent(done);
            while (!g_waitcb && GetTickCount() - t0 < 3000) Sleep(10);
            CHECK(g_waitcb == 1, "a 100 ms wait times out and calls back once (%ld)", g_waitcb);
            uw(w, NULL);
        }
        w = NULL;
        if (rw(&w, obj, wait_cb, NULL, INFINITE, 0x4 | 0x8)) { ResetEvent(obj); uw(w, INVALID_HANDLE_VALUE); }
        CHECK(WaitForSingleObject(ar, 0) == WAIT_OBJECT_0, "registering a wait does not consume another event's signal");
        (void)timed; CloseHandle(ar);
    }
    CloseHandle(obj); CloseHandle(done);
}

/* build 35: UpdateLayeredWindow(ULW_ALPHA) - Windows 98 cannot blend, so kexnt shapes the window from the alpha
 * channel (Chromium's menus: transparent shadow pixels came out black) */
static void test_layered(void)
{
    typedef BOOL (WINAPI *T_ULW)(HWND, HDC, POINT *, SIZE *, HDC, POINT *, COLORREF, BLENDFUNCTION *, DWORD);
    T_ULW ulw = (T_ULW)(void *)GetProcAddress(GetModuleHandleA("USER32.DLL"), "UpdateLayeredWindow");
    BITMAPINFO bi; void *bits = NULL; HDC mem; HBITMAP bm, old; HWND w; int x, y, r; HRGN rgn;
    LOG("[layered windows]\n");
    if (!ulw) { CHECK(0, "UpdateLayeredWindow present"); return; }
    w = CreateWindowExA(0x00080000 /*WS_EX_LAYERED*/ | WS_EX_TOOLWINDOW, "STATIC", "", WS_POPUP, 10, 10, 64, 64, NULL, NULL, NULL, NULL);
    ZeroMemory(&bi, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(bi.bmiHeader); bi.bmiHeader.biWidth = 64; bi.bmiHeader.biHeight = -64;
    bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32; bi.bmiHeader.biCompression = BI_RGB;
    mem = CreateCompatibleDC(NULL);
    bm = CreateDIBSection(mem, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (!w || !mem || !bm || !bits) { CHECK(0, "layered test setup (window %p dib %p)", (void *)w, bits); goto out; }
    old = (HBITMAP)SelectObject(mem, bm);
    for (y = 0; y < 64; y++) for (x = 0; x < 64; x++) {      /* opaque disc of radius 28, transparent outside */
        DWORD *p = (DWORD *)bits + y * 64 + x; int dx = x - 32, dy = y - 32;
        *p = (dx * dx + dy * dy <= 28 * 28) ? 0xFF4080C0UL : 0x00000000UL;
    }
    {
        POINT pt = {10, 10}, z = {0, 0}; SIZE sz = {64, 64}; BLENDFUNCTION bf = {AC_SRC_OVER, 0, 255, 1 /*AC_SRC_ALPHA*/};
        ShowWindow(w, SW_SHOWNOACTIVATE);
        ulw(w, NULL, &pt, &sz, mem, &z, 0, &bf, 2 /*ULW_ALPHA*/);
    }
    rgn = CreateRectRgn(0, 0, 0, 0);
    r = GetWindowRgn(w, rgn);
    CHECK(r == SIMPLEREGION || r == COMPLEXREGION, "per-pixel alpha shapes the window (GetWindowRgn %d)", r);
    CHECK(!PtInRegion(rgn, 1, 1) && !PtInRegion(rgn, 62, 62) && PtInRegion(rgn, 32, 32),
          "transparent corners cut out, opaque middle kept");
    DeleteObject(rgn);
    SelectObject(mem, old);
out:
    if (bm) DeleteObject(bm);
    if (mem) DeleteDC(mem);
    if (w) DestroyWindow(w);
}

/* build 132: UpdateLayeredWindow from a thread that does not own the window must not wait for the owner (Firefox's
 * Renderer thread vs. its main thread waiting in FlushRendering - deadlock at the first popup) */
static HWND g_lx_w; static HANDLE g_lx_ready, g_lx_go; static RECT g_lx_after;
static DWORD WINAPI lx_owner(LPVOID p)
{
    MSG m; DWORD t;
    (void)p;
    g_lx_w = CreateWindowExA(0x00080000 /*WS_EX_LAYERED*/ | WS_EX_TOOLWINDOW, "STATIC", "", WS_POPUP, 10, 10, 64, 64, NULL, NULL, NULL, NULL);
    if (g_lx_w) ShowWindow(g_lx_w, SW_SHOWNOACTIVATE);
    SetEvent(g_lx_ready);
    WaitForSingleObject(g_lx_go, 10000);                    /* blocked, no message loop - like Firefox's main thread */
    for (t = GetTickCount(); GetTickCount() - t < 500; Sleep(10)) while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m);
    if (g_lx_w) { GetWindowRect(g_lx_w, &g_lx_after); DestroyWindow(g_lx_w); }
    return 0;
}
static void test_layered_xthread(void)
{
    typedef BOOL (WINAPI *T_ULW)(HWND, HDC, POINT *, SIZE *, HDC, POINT *, COLORREF, BLENDFUNCTION *, DWORD);
    T_ULW ulw = (T_ULW)(void *)GetProcAddress(GetModuleHandleA("USER32.DLL"), "UpdateLayeredWindow");
    BITMAPINFO bi; void *bits = NULL; HDC mem; HBITMAP bm, old; HANDLE th; DWORD t0, dt, tid;
    POINT pt = {30, 40}, z = {0, 0}; SIZE sz = {64, 64}; BLENDFUNCTION bf = {AC_SRC_OVER, 0, 255, 1};
    LOG("[layered window updated from another thread]\n");
    if (!ulw) { CHECK(0, "UpdateLayeredWindow present"); return; }
    g_lx_ready = CreateEventA(NULL, TRUE, FALSE, NULL); g_lx_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    th = CreateThread(NULL, 0, lx_owner, NULL, 0, &tid);
    WaitForSingleObject(g_lx_ready, 5000);
    ZeroMemory(&bi, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(bi.bmiHeader); bi.bmiHeader.biWidth = 64; bi.bmiHeader.biHeight = -64;
    bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32; bi.bmiHeader.biCompression = BI_RGB;
    mem = CreateCompatibleDC(NULL); bm = CreateDIBSection(mem, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (!g_lx_w || !mem || !bm || !bits) { CHECK(0, "setup (window %p dib %p)", (void *)g_lx_w, bits); SetEvent(g_lx_go); goto out; }
    old = (HBITMAP)SelectObject(mem, bm);
    memset(bits, 0xFF, 64 * 64 * 4);
    t0 = GetTickCount(); ulw(g_lx_w, NULL, &pt, &sz, mem, &z, 0, &bf, 2); dt = GetTickCount() - t0;
    CHECK(dt < 2000, "returns while the owner thread waits (%lu ms)", dt);
    SetEvent(g_lx_go);
    WaitForSingleObject(th, 15000);
    CHECK(g_lx_after.left == 30 && g_lx_after.top == 40, "the move is done by the owner thread afterwards (%ld,%ld)", g_lx_after.left, g_lx_after.top);
    SelectObject(mem, old);
out:
    if (th) { WaitForSingleObject(th, 15000); CloseHandle(th); }
    if (bm) DeleteObject(bm);
    if (mem) DeleteDC(mem);
    CloseHandle(g_lx_ready); CloseHandle(g_lx_go);
}

/* build 132: CLSID_ApplicationAssociationRegistration (Firefox 115's URI fixup needs it, assoc_ext.c) */
static void test_assocreg(void)
{
    typedef HRESULT (WINAPI *T_CI)(LPVOID);
    typedef HRESULT (WINAPI *T_CCI)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID *);
    typedef void (WINAPI *T_CTMF)(LPVOID);
    static const GUID clsid = {0x591209c7,0x767b,0x42b2,{0x9f,0xba,0x44,0xee,0x46,0x15,0xf2,0xc7}};
    static const GUID iid   = {0x4e530b0a,0xe611,0x4c77,{0xa3,0xac,0x90,0x31,0xd0,0x22,0x28,0x1b}};
    typedef struct { void **vt; } OBJ;
    typedef HRESULT (WINAPI *T_QCD)(OBJ *, LPCWSTR, int, int, LPWSTR *);
    typedef ULONG (WINAPI *T_REL)(OBJ *);
    HMODULE ole = LoadLibraryA("OLE32.DLL");
    T_CI ci = ole ? (T_CI)(void *)GetProcAddress(ole, "CoInitialize") : NULL;
    T_CCI cci = ole ? (T_CCI)(void *)GetProcAddress(ole, "CoCreateInstance") : NULL;
    T_CTMF ctmf = ole ? (T_CTMF)(void *)GetProcAddress(ole, "CoTaskMemFree") : NULL;
    OBJ *o = NULL; HRESULT hr; LPWSTR s = NULL;
    LOG("[application association registration]\n");
    if (!ci || !cci) { CHECK(0, "OLE32 CoCreateInstance found"); return; }
    ci(NULL);
    hr = cci(&clsid, NULL, 1 /*CLSCTX_INPROC_SERVER*/, &iid, (void **)&o);
    CHECK(hr == S_OK && o, "CoCreateInstance(CLSID_ApplicationAssociationRegistration) %08lx", (unsigned long)hr);
    if (!o) return;
    hr = ((T_QCD)o->vt[3])(o, L"kexng-no-such-scheme", 1 /*AT_URLPROTOCOL*/, 1 /*AL_EFFECTIVE*/, &s);
    CHECK(hr == (HRESULT)0x80070483L && !s, "unknown protocol -> ERROR_NO_ASSOCIATION (%08lx)", (unsigned long)hr);
    hr = ((T_QCD)o->vt[3])(o, L".txt", 0 /*AT_FILEEXTENSION*/, 1, &s);
    CHECK(hr == S_OK && s && s[0], ".txt has a ProgID (%08lx)", (unsigned long)hr);
    if (s && ctmf) ctmf(s);
    ((T_REL)o->vt[2])(o);
}

static void test_spi(void)
{
    GP(T_SPIW, p_SystemParametersInfoW);
    NONCLIENTMETRICSW m; NONCLIENTMETRICSA a; LOGFONTW lf;
    LOG("[system fonts]\n");
    CHECK(p_SystemParametersInfoW != NULL, "SystemParametersInfoW exported");
    if (!p_SystemParametersInfoW) return;
    memset(&m, 0x5A, sizeof(m)); m.cbSize = sizeof(m);
    memset(&a, 0, sizeof(a)); a.cbSize = FIELD_OFFSET(NONCLIENTMETRICSA, iPaddedBorderWidth);   /* Win98's own size (340) */
    SystemParametersInfoA(SPI_GETNONCLIENTMETRICS, a.cbSize, &a, 0);
    CHECK(p_SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(m), &m, 0), "SPI_GETNONCLIENTMETRICS (W, %u bytes)", (unsigned)sizeof(m));
    LOG("    message font %ld \"%ls\", menu font %ld \"%ls\", caption %ld \"%ls\" (A: message %ld \"%s\")\n",
        m.lfMessageFont.lfHeight, m.lfMessageFont.lfFaceName, m.lfMenuFont.lfHeight, m.lfMenuFont.lfFaceName,
        m.lfCaptionFont.lfHeight, m.lfCaptionFont.lfFaceName, a.lfMessageFont.lfHeight, a.lfMessageFont.lfFaceName);
    CHECK(m.lfMessageFont.lfHeight == a.lfMessageFont.lfHeight && face_ok(m.lfMessageFont.lfFaceName), "message font matches the ANSI one");
    CHECK(m.lfMenuFont.lfHeight == a.lfMenuFont.lfHeight && face_ok(m.lfMenuFont.lfFaceName), "menu font matches the ANSI one");
    CHECK(m.lfStatusFont.lfHeight == a.lfStatusFont.lfHeight && face_ok(m.lfStatusFont.lfFaceName), "status font matches the ANSI one");
    CHECK(m.iMenuHeight == a.iMenuHeight && m.iCaptionHeight == a.iCaptionHeight, "metrics match");
    memset(&lf, 0, sizeof(lf));
    CHECK(p_SystemParametersInfoW(SPI_GETICONTITLELOGFONT, sizeof(lf), &lf, 0) && lf.lfHeight && face_ok(lf.lfFaceName), "SPI_GETICONTITLELOGFONT (W): %ld \"%ls\"", lf.lfHeight, lf.lfFaceName);
}

/* [DirectWrite] (2026-11-02): the user's own Windows 10 DWrite.dll (installed by KEXSETUP from the WIN10
 * folder) on top of KernelEx-NG. Factory, system font collection (from the NT font list kexnt keeps),
 * Arial's glyph ids, a text layout, and the glyph rasterizer Chrome's Skia uses (IDWriteGlyphRunAnalysis). */
#define COBJMACROS
#include <dwrite.h>
static const GUID kIID_IDWriteFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
/* blocks up to 64 KB of the process heap come cleared, also ones used before (Geometry Dash 2.204 reads fields it never set) */
static void test_heap_clear(void)
{
    static const SIZE_T sz[] = { 24, 1244, 65536 }; int i, k, dirty; SIZE_T j; BYTE *p[24]; HANDLE h = GetProcessHeap();
    LOG("[cleared memory]\n");
    if (!(__readfsdword(0x18) & 0x80000000UL)) return;
    for (i = 0; i < 3; i++) {
        for (k = 0; k < 24; k++) if ((p[k] = (BYTE *)HeapAlloc(h, 0, sz[i]))) memset(p[k], 0xA5, sz[i]);
        for (k = 0; k < 24; k++) if (p[k]) HeapFree(h, 0, p[k]);
        for (k = dirty = 0; k < 24; k++) if ((p[k] = (BYTE *)HeapAlloc(h, 0, sz[i]))) { for (j = 0; j < sz[i] && !p[k][j]; j++) ; dirty += j < sz[i]; }
        for (k = 0; k < 24; k++) if (p[k]) HeapFree(h, 0, p[k]);
        CHECK(!dirty, "blocks of %lu bytes from the process heap are cleared (%d of 24 are not)", (unsigned long)sz[i], dirty);
    }
}
typedef struct { HANDLE ready, go, th; DWORD *tdb; } DWWAIT;
static DWORD WINAPI dwrite_waiter(LPVOID p)
{
    DWWAIT *w = (DWWAIT *)p;
    if (GetVersion() & 0x80000000UL) w->tdb = (DWORD *)((BYTE *)(ULONG_PTR)__readfsdword(0x18) - 8);
    SetEvent(w->ready); WaitForSingleObject(w->go, 60000); return 0;
}
static void test_dwrite(void)
{
    DWWAIT w; DWORD was[(0x210 - 0x1D0) / 4];
    typedef HRESULT (WINAPI *T_DCF)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
    HMODULE h; T_DCF dcf; IDWriteFactory *f = NULL; IDWriteFontCollection *coll = NULL; IDWriteFontFamily *fam = NULL;
    IDWriteFont *font = NULL; IDWriteFontFace *face = NULL; IDWriteTextFormat *fmt = NULL; IDWriteTextLayout *lay = NULL;
    IDWriteGlyphRunAnalysis *ana = NULL; HRESULT hr; UINT32 idx = 0, nfam = 0; BOOL exists = FALSE; DWORD t0;
    char path[MAX_PATH];
    LOG("[DirectWrite]\n");
    GetSystemDirectoryA(path, sizeof(path) - 16);            /* the SYSTEM copy, not the placeholder next to kextest */
    lstrcatA(path, "\\DWRITE.DLL");
    memset(&w, 0, sizeof(w)); w.ready = CreateEventA(NULL, FALSE, FALSE, NULL); w.go = CreateEventA(NULL, FALSE, FALSE, NULL);
    if ((w.th = CreateThread(NULL, 0, dwrite_waiter, &w, 0, &t0))) { WaitForSingleObject(w.ready, 10000); if (w.tdb) memcpy(was, &w.tdb[0x1D0 / 4], sizeof(was)); }
    h = LoadLibraryA(path);
    if (!h) { LOG("    no dwrite.dll (error %lu)\n", GetLastError()); CHECK(0, "dwrite.dll loads"); return; }
    GetModuleFileNameA(h, path, sizeof(path));
    {   /* its thread_local data (compiled code reads fs:[2Ch][index], 80 entries) must not land behind the array in another thread's record */
        BYTE *b = (BYTE *)h; IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew); DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress, k;
        if (rva) LOG("    thread-local slot %lu\n", *(DWORD *)(ULONG_PTR)((IMAGE_TLS_DIRECTORY *)(b + rva))->AddressOfIndex);
        if (w.th && w.tdb) {
            for (k = 0; k < sizeof(was) / 4 && w.tdb[0x1D0 / 4 + k] == was[k]; k++) ;
            CHECK(k == sizeof(was) / 4, "loading dwrite.dll leaves another thread's record behind its 80 TLS slots alone (offset %03lx is %08lx)", 0x1D0 + 4 * k, k < sizeof(was) / 4 ? w.tdb[0x1D0 / 4 + k] : 0);
            memcpy(&w.tdb[0x1D0 / 4], was, sizeof(was));       /* else a blue screen when it ends: 0E at VWIN32(05)+2363, builds up to 218 */
        }
        if (w.th) { SetEvent(w.go); WaitForSingleObject(w.th, 10000); CloseHandle(w.th); }
        CloseHandle(w.go); CloseHandle(w.ready);
    }
    dcf = (T_DCF)(void *)GetProcAddress(h, "DWriteCreateFactory");
    t0 = GetTickCount();
    hr = dcf ? dcf(DWRITE_FACTORY_TYPE_SHARED, &kIID_IDWriteFactory, (IUnknown **)&f) : E_FAIL;
    if (hr == E_NOTIMPL || hr == (HRESULT)0x80004001) {
        LOG("    %s is KernelEx-NG's placeholder - copy DWrite.dll and TextShaping.dll from your Windows 10\n"
            "    (C:\\Windows\\SysWOW64) next to KEXSETUP.EXE as DWRITE.W10 / TEXTSHAPING.W10 and run KEXSETUP again\n", path);
        return;
    }
    LOG("    %s: DWriteCreateFactory %08lx in %lu ms\n", path, (unsigned long)hr, GetTickCount() - t0);
    CHECK(SUCCEEDED(hr) && f, "DWriteCreateFactory(SHARED, IDWriteFactory)");
    if (!f) return;
    t0 = GetTickCount();
    hr = IDWriteFactory_GetSystemFontCollection(f, &coll, FALSE);
    if (coll) nfam = IDWriteFontCollection_GetFontFamilyCount(coll);
    LOG("    system font collection %08lx: %u families in %lu ms\n", (unsigned long)hr, nfam, GetTickCount() - t0);
    CHECK(SUCCEEDED(hr) && nfam > 0, "system font collection has fonts");
    if (coll) IDWriteFontCollection_FindFamilyName(coll, L"Arial", &idx, &exists);
    CHECK(exists, "Arial found in the system font collection");
    if (exists && SUCCEEDED(IDWriteFontCollection_GetFontFamily(coll, idx, &fam)) &&
        SUCCEEDED(IDWriteFontFamily_GetFirstMatchingFont(fam, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, &font)))
        IDWriteFont_CreateFontFace(font, &face);
    {
        UINT32 cps[5] = { 'H', 'e', 'l', 'l', 'o' }; UINT16 gi[5] = { 0 };
        hr = face ? IDWriteFontFace_GetGlyphIndices(face, cps, 5, gi) : E_FAIL;
        LOG("    Arial glyph ids for \"Hello\": %u %u %u %u %u\n", gi[0], gi[1], gi[2], gi[3], gi[4]);
        CHECK(SUCCEEDED(hr) && gi[0] && gi[1] && gi[2] == gi[3], "glyph ids from the Arial font face");
        if (face && gi[0]) {
            DWRITE_GLYPH_RUN run; FLOAT adv[5] = { 10, 10, 10, 10, 10 }; RECT r = { 0, 0, 0, 0 };
            memset(&run, 0, sizeof(run));
            run.fontFace = face; run.fontEmSize = 24.0f; run.glyphCount = 5; run.glyphIndices = gi; run.glyphAdvances = adv;
            hr = IDWriteFactory_CreateGlyphRunAnalysis(f, &run, 1.0f, NULL, DWRITE_RENDERING_MODE_ALIASED, DWRITE_MEASURING_MODE_NATURAL, 0.0f, 24.0f, &ana);
            if (ana) hr = IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(ana, DWRITE_TEXTURE_ALIASED_1x1, &r);
            if (ana && r.right > r.left && r.bottom > r.top) {
                UINT32 sz = (UINT32)((r.right - r.left) * (r.bottom - r.top)), on = 0, i;
                BYTE *px = (BYTE *)malloc(sz);
                if (px && SUCCEEDED(IDWriteGlyphRunAnalysis_CreateAlphaTexture(ana, DWRITE_TEXTURE_ALIASED_1x1, &r, px, sz)))
                    for (i = 0; i < sz; i++) on += px[i] != 0;
                LOG("    \"Hello\" at 24 px: %ldx%ld pixels, %u of them inked\n", r.right - r.left, r.bottom - r.top, on);
                CHECK(on > 20 && on < sz, "glyphs rasterized (IDWriteGlyphRunAnalysis)");
                free(px);
            } else CHECK(0, "glyph run analysis (hr %08lx)", (unsigned long)hr);
        }
    }
    hr = IDWriteFactory_CreateTextFormat(f, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 16.0f, L"en-us", &fmt);
    if (fmt) hr = IDWriteFactory_CreateTextLayout(f, L"KernelEx-NG on Windows 98", 25, fmt, 400.0f, 100.0f, &lay);
    if (lay) {
        DWRITE_TEXT_METRICS m;
        hr = IDWriteTextLayout_GetMetrics(lay, &m);
        LOG("    text layout: %08lx, width %d.%02d px, %u line(s)\n", (unsigned long)hr, (int)m.width, (int)(m.width * 100) % 100, m.lineCount);
        CHECK(SUCCEEDED(hr) && m.width > 50.0f && m.width < 400.0f && m.lineCount == 1, "text layout measures a line");
    } else CHECK(0, "text format / layout (hr %08lx)", (unsigned long)hr);
    if (lay) IDWriteTextLayout_Release(lay);
    if (fmt) IDWriteTextFormat_Release(fmt);
    if (ana) IDWriteGlyphRunAnalysis_Release(ana);
    if (face) IDWriteFontFace_Release(face);
    if (font) IDWriteFont_Release(font);
    if (fam) IDWriteFontFamily_Release(fam);
    if (coll) IDWriteFontCollection_Release(coll);
    IDWriteFactory_Release(f);
}

static void test_tls_dll(void)
{
    STARTUPINFOA si; PROCESS_INFORMATION pi; char cmd[MAX_PATH + 16]; DWORD code = 99;
    LOG("[TLS DLL]\n");
    GetModuleFileNameA(NULL, cmd, MAX_PATH); strcat(cmd, " tlschild");
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "CreateProcess(tlschild) %lu", GetLastError()); return; }
    WaitForSingleObject(pi.hProcess, 300000);     /* build 120: was 15 s - too short in an emulated VM (result 259) */
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    if (code == STILL_ACTIVE) LOG("    the child was still running after 300 s\n");
    if (code >= 1000 && code < 0x10000) LOG("    LoadLibrary(kextls.dll) FAILED, error %lu\n", code - 1000);
    else if (code == 4) LOG("    loaded, but the TLS variable was wrong (TLS not initialised)\n");
    else if (code == 5) LOG("    TLS works on the loading thread, but not on a thread that existed before the load\n");
    else if (code == 6) LOG("    TLS works on the loading thread, but not on a thread created later\n");
    else if (code == 7) LOG("    TLS works, but the DLL's TLS callback was not called\n");
    else if (code == 8) LOG("    threads share one TLS copy instead of one each\n");
    else if (code == 9) LOG("    TLS works after LoadLibrary, but not yet inside the DLL's DllMain (NT: before)\n");
    else if (code == 10) LOG("    TLS callback ran after DllMain (NT: before)\n");
    else if (code == 13) LOG("    kexnotls.dll missing next to kextest\n");
    else if (code == 15) {
        char tmp[MAX_PATH], why[MAX_PATH + 16], t[MAX_PATH + 160]; HANDLE f; DWORD r = 0;
        GetTempPathA(MAX_PATH, tmp); sprintf(why, "%skxtls.txt", tmp); t[0] = 0;
        if ((f = CreateFileA(why, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL)) != INVALID_HANDLE_VALUE) { ReadFile(f, t, sizeof(t) - 1, &r, NULL); t[r] = 0; CloseHandle(f); }
        LOG("    could not copy/load the 40 extra TLS DLLs in %%TEMP%%: %s\n", t[0] ? t : "(no detail)");
    }
    else if (code == 14) LOG("    (kextls.dll did not land at the freed kexnotls.dll address - address-reuse case not tested)\n");
    else if (code == 11) LOG("    after FreeLibrary + LoadLibrary again: TLS not set up inside DllMain\n");
    else if (code == 12) LOG("    after FreeLibrary + LoadLibrary again: TLS kept the old value instead of a fresh copy\n");
    else if (code == 0) LOG("    thread_local ok inside DllMain (also as the 41st TLS DLL, and at a reused address), on the loading thread, an older and a new thread, and after a reload; callbacks ran first\n");
    else if (code > 0x10000) LOG("    the child crashed (exception %08lx) - TLS not initialised\n", code);
    else LOG("    child result %lu\n", code);
    CHECK(code == 0 || code == 14, "LoadLibrary of a DLL with static TLS works (child result %lu)", code);
}

/* ---------------- stub DLLs installed by KEXSETUP (long names must survive) ---------------- */
static void test_stubs(void)
{
    char me[MAX_PATH], list[MAX_PATH], line[MAX_PATH], sys[MAX_PATH], path[MAX_PATH], *p; FILE *f; int n = 0;
    LOG("[stub DLLs]\n");
    GetModuleFileNameA(NULL, me, sizeof(me));
    if ((p = strrchr(me, '\\'))) *p = 0;
    sprintf(list, "%s\\stub_dlls.txt", me);
    if (!(f = fopen(list, "r"))) { LOG("    (stub_dlls.txt not next to kextest - skipped)\n"); return; }
    GetSystemDirectoryA(sys, sizeof(sys));
    while (fgets(line, sizeof(line), f)) {
        HMODULE h; DWORD a, e;
        if ((p = strpbrk(line, " \t\r\n"))) *p = 0;
        if (!line[0]) continue;
        sprintf(path, "%s\\%s", sys, line);
        a = GetFileAttributesA(path);
        CHECK(a != 0xFFFFFFFF, "%s missing in SYSTEM under its long name - run KEXSETUP again", line);
        if (a == 0xFFFFFFFF) continue;
        if (strstr(line, ".cpl")) { n++; continue; }
        {   /* build 131: a name KernelEx's KnownDLLs sends to a real Windows 10 DLL (KEXSETUP's Windows 10 DWrite.dll)
             * is not our stub any more - its presence is enough here (loading Windows 10 DWrite into kextest, which
             * holds a second kexnt.dll copy, hung Windows 98) */
            HKEY k; char nm[MAX_PATH], v[MAX_PATH], *d; DWORD sz = sizeof(v); LONG q = 1;
            lstrcpynA(nm, line, sizeof(nm)); if ((d = strrchr(nm, '.'))) *d = 0;
            if (RegOpenKeyA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KnownDLLs", &k) == ERROR_SUCCESS) {
                q = RegQueryValueExA(k, nm, NULL, NULL, (BYTE *)v, &sz); RegCloseKey(k); }
            if (q == ERROR_SUCCESS) { LOG("    %s: KernelEx KnownDLLs -> %s (the Windows 10 DLL) - not loaded here\n", line, v); n++; continue; }
        }
        SetLastError(0);
        h = LoadLibraryA(line); e = GetLastError();
        CHECK(h != NULL, "LoadLibrary(%s) error %lu", line, e);
        if (h) { FreeLibrary(h); n++; }
    }
    fclose(f);
    LOG("    %d stub DLL(s) present and loadable\n", n);
}

/* ---------------- child processes as Chromium launches them (procspawn_ext.c) ---------------- */
typedef BOOL (WINAPI *T_SHI)(HANDLE, DWORD, DWORD);
typedef BOOL (WINAPI *T_GHI)(HANDLE, LPDWORD);
typedef BOOL (WINAPI *T_CPW2)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID,
                              LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
typedef LONG (WINAPI *T_NQO)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef BOOL (WINAPI *T_DH2)(HANDLE, HANDLE, HANDLE, LPHANDLE, DWORD, BOOL, DWORD);
/* the NT type name of a handle through kexnt's NtQueryObject, as Chromium's GetObjectTypeName asks */
static int nt_type_is(HANDLE h, const char *want)
{
    T_NQO q = kx ? (T_NQO)(void *)GetProcAddress(kx, "NtQueryObject") : NULL;
    BYTE buf[200]; ULONG got = 0; WORD n; const WCHAR *w; int i;
    if (!q || q(h, 2, buf, sizeof(buf), &got) != 0) return 0;
    n = *(WORD *)buf / 2; w = *(const WCHAR **)(buf + 4);
    for (i = 0; i < n && want[i]; i++) if (w[i] != (WCHAR)want[i]) return 0;
    return i == n && !want[i];
}
static int inh_child(const char *hs, const char *ss, const char *xs)
{
    HANDLE h = (HANDLE)(ULONG_PTR)strtoul(hs, NULL, 16); char v[16];
    if (!SetEvent(h)) return 2;                         /* the inherited handle has the same value here */
    if (GetEnvironmentVariableA("KEXINH", v, sizeof(v)) != 3 || strcmp(v, "yes")) return 3;
    if (xs && strtoul(xs, NULL, 16)) SetEvent((HANDLE)(ULONG_PTR)strtoul(xs, NULL, 16)); /* NOT in the handle list: must not reach the parent's event */
    if (ss && strtoul(ss, NULL, 16)) {                 /* an inherited read-only section, as Chromium passes them */
        HANDLE sh = (HANDLE)(ULONG_PTR)strtoul(ss, NULL, 16), w = NULL;
        char dllpath[MAX_PATH], *bs; T_DH2 dh;
        GetModuleFileNameA(NULL, dllpath, MAX_PATH);
        if ((bs = strrchr(dllpath, '\\'))) { bs[1] = 0; strcat(dllpath, "kexnt.dll"); }
        if (!(kx = LoadLibraryA(dllpath))) return 4;
        if (!nt_type_is(sh, "Section")) return 5;
        dh = (T_DH2)(void *)GetProcAddress(kx, "DuplicateHandle");
        if (!dh) return 6;
        if (dh(GetCurrentProcess(), sh, GetCurrentProcess(), &w, FILE_MAP_WRITE, FALSE, 0)) { CloseHandle(w); return 7; }
    }
    return 0;
}
static HANDLE g_ro_sec;
static void test_spawn(void)
{
    T_SHI shi = (T_SHI)(void *)GetProcAddress(kx, "SetHandleInformation");
    T_GHI ghi = (T_GHI)(void *)GetProcAddress(kx, "GetHandleInformation");
    T_CPW2 cpw = (T_CPW2)(void *)GetProcAddress(kx, "CreateProcessW");
    HANDLE ev, unl; DWORD fl = 99, fl2 = 99, code = 99; BOOL ok1, ok2, ok3;
    SECURITY_ATTRIBUTES isa = { sizeof(isa), NULL, TRUE };
    LOG("[child processes]\n");
    CHECK(shi && ghi && cpw, "kexnt exports SetHandleInformation / GetHandleInformation / CreateProcessW");
    if (!shi || !ghi || !cpw) return;
    ev = CreateEventA(NULL, TRUE, FALSE, NULL);          /* not inheritable */
    unl = CreateEventA(&isa, TRUE, FALSE, NULL);         /* inheritable but left out of the handle list */
    {   /* NtQueryObject type names (Chromium's GetObjectTypeName) */
        HANDLE sec = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
        CHECK(nt_type_is(ev, "Event"), "NtQueryObject(event) type Event");
        CHECK(sec && nt_type_is(sec, "Section"), "NtQueryObject(mapping) type Section");
        CHECK(nt_type_is(GetCurrentProcess(), "Process"), "NtQueryObject(GetCurrentProcess()) type Process");
        if (sec) {
            T_DH2 dh = (T_DH2)(void *)GetProcAddress(kx, "DuplicateHandle");
            if (dh && dh(GetCurrentProcess(), sec, GetCurrentProcess(), &g_ro_sec, FILE_MAP_READ, TRUE, 0)) {
                LOG("    read-only section copy %p for the child\n", g_ro_sec);
            }
            CloseHandle(sec);
        }
    }
    ok1 = ghi(ev, &fl);
    ok2 = shi(ev, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    ok3 = ghi(ev, &fl2);
    LOG("    GetHandleInformation %d -> %lu, SetHandleInformation(INHERIT) %d (error %lu), then %lu\n",
        ok1, fl, ok2, ok2 ? 0 : GetLastError(), fl2);
    CHECK(ok1 && fl == 0, "new event not inheritable (%d, %lu)", ok1, fl);
    CHECK(ok2, "SetHandleInformation(HANDLE_FLAG_INHERIT) %lu", GetLastError());
    CHECK(ok3 && fl2 == HANDLE_FLAG_INHERIT, "inherit flag reported back (%lu)", fl2);
    {
        STARTUPINFOEXW si; PROCESS_INFORMATION pi; WCHAR cmd[MAX_PATH + 64]; char me[MAX_PATH], win[MAX_PATH];
        WCHAR env[600]; int n; SIZE_T asz = 0; BYTE attrs[256]; HANDLE list[2]; int nl = 1; BOOL r;
        GetModuleFileNameA(NULL, me, MAX_PATH);
        n = MultiByteToWideChar(CP_ACP, 0, me, -1, cmd, MAX_PATH) - 1;
        swprintf(cmd + n, 64, L" inhchild %lx %lx %lx", (unsigned long)(ULONG_PTR)ev, (unsigned long)(ULONG_PTR)g_ro_sec,
                 (unsigned long)(ULONG_PTR)unl);
        GetWindowsDirectoryA(win, MAX_PATH);
        n = swprintf(env, 600, L"KEXINH=yes") + 1;
        n += swprintf(env + n, 600 - n, L"windir=%hs", win) + 1;
        n += swprintf(env + n, 600 - n, L"PATH=%hs;%hs\\COMMAND", win, win) + 1;
        env[n] = 0;
        memset(&si, 0, sizeof(si)); si.StartupInfo.cb = sizeof(si);
        pInitializeProcThreadAttributeList(NULL, 1, 0, &asz);
        si.lpAttributeList = asz <= sizeof(attrs) ? (LPPROC_THREAD_ATTRIBUTE_LIST)attrs : NULL;
        list[0] = ev;
        if (g_ro_sec) list[nl++] = g_ro_sec;               /* Chromium lists every handle the child needs */
        if (si.lpAttributeList) {
            pInitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &asz);
            pUpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, list, nl * sizeof(HANDLE), NULL, NULL);
        }
        si.StartupInfo.dwFlags = STARTF_USESHOWWINDOW; si.StartupInfo.wShowWindow = SW_HIDE;
        si.StartupInfo.lpDesktop = (LPWSTR)L"";
        r = cpw(NULL, cmd, NULL, NULL, TRUE, EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | 0x01000000,
                env, NULL, &si.StartupInfo, &pi);
        CHECK(r, "CreateProcessW with STARTUPINFOEX + HANDLE_LIST + unicode environment: error %lu", r ? 0 : GetLastError());
        if (r) {
            DWORD w = WaitForSingleObject(ev, 10000);
            WaitForSingleObject(pi.hProcess, 10000);
            GetExitCodeProcess(pi.hProcess, &code);
            LOG("    child: signalled the inherited event %s, exit code %lu (0 ok, 2 handle not inherited, 3 environment, 5 section type, 7 read-only section writable)\n",
                w == WAIT_OBJECT_0 ? "yes" : "no", code);
            CHECK(w == WAIT_OBJECT_0 && code == 0, "child used the inherited handle value and saw the environment (%lu)", code);
            {   DWORD wu = unl ? WaitForSingleObject(unl, 0) : 99, fu = 99;
                ghi(unl, &fu);
                LOG("    handle left out of the list: reached the child %s, still inheritable in the parent afterwards %s\n",
                    wu == WAIT_OBJECT_0 ? "YES" : "no", fu == HANDLE_FLAG_INHERIT ? "yes" : "NO");
                CHECK(unl && wu == WAIT_TIMEOUT, "handle not in PROC_THREAD_ATTRIBUTE_HANDLE_LIST was inherited (%lu)", wu);
                CHECK(fu == HANDLE_FLAG_INHERIT, "parent's inherit flag restored after CreateProcess (%lu)", fu);
            }
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (si.lpAttributeList) pDeleteProcThreadAttributeList(si.lpAttributeList);
    }
    if (g_ro_sec) CloseHandle(g_ro_sec);
    if (unl) CloseHandle(unl);
    CloseHandle(ev);
}

/* ---------------- shared memory as Chromium creates it (shm_ext.c) ---------------- */
typedef HANDLE (WINAPI *T_CFMW)(HANDLE, LPSECURITY_ATTRIBUTES, DWORD, DWORD, DWORD, LPCWSTR);
typedef BOOL (WINAPI *T_IACL)(PACL, DWORD, DWORD);
typedef BOOL (WINAPI *T_ISD)(PSECURITY_DESCRIPTOR, DWORD);
typedef BOOL (WINAPI *T_SSDD)(PSECURITY_DESCRIPTOR, BOOL, PACL, BOOL);

static void test_shm(void)
{
    GP(T_CFMW, p_CreateFileMappingW);
    HMODULE adv = GetModuleHandleA("ADVAPI32.DLL");
    T_IACL iacl = (T_IACL)(void *)GetProcAddress(adv, "InitializeAcl");
    T_ISD isd = (T_ISD)(void *)GetProcAddress(adv, "InitializeSecurityDescriptor");
    T_SSDD ssdd = (T_SSDD)(void *)GetProcAddress(adv, "SetSecurityDescriptorDacl");
    ACL acl; SECURITY_DESCRIPTOR sd; SECURITY_ATTRIBUTES sa; HANDLE h, h2 = NULL, n1, n2; DWORD e; BYTE *v;

    LOG("[shared memory (Chromium)]\n");
    CHECK(p_CreateFileMappingW != NULL, "CreateFileMappingW exported by kexnt");
    if (!p_CreateFileMappingW) return;

    /* what Win98 itself does (information only) */
    SetLastError(ERROR_ALREADY_EXISTS);
    h = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x8000, NULL);
    e = GetLastError();
    LOG("    native CreateFileMappingA: handle %p, last error left at %lu%s\n", h, e,
        e == ERROR_ALREADY_EXISTS ? " (stale - this is what broke Chromium)" : "");
    if (h) CloseHandle(h);
    memset(&acl, 0, sizeof(acl)); memset(&sd, 0, sizeof(sd));
    LOG("    ADVAPI32 as this program sees it: InitializeAcl %s, InitializeSecurityDescriptor %s, SetSecurityDescriptorDacl %s\n",
        iacl ? (iacl(&acl, sizeof(acl), ACL_REVISION) ? "ok" : "FALSE") : "missing",
        isd ? (isd(&sd, SECURITY_DESCRIPTOR_REVISION) ? "ok" : "FALSE") : "missing",
        ssdd ? (ssdd(&sd, TRUE, &acl, FALSE) ? "ok" : "FALSE") : "missing");

    {   /* where GetProcAddress points, the way chrome_elf's delay-load helper asks */
        HMODULE a2 = LoadLibraryExA("ADVAPI32.dll", NULL, 0);
        const char *fn[3] = { "InitializeAcl", "InitializeSecurityDescriptor", "SetSecurityDescriptorDacl" };
        int k;
        for (k = 0; k < 3; k++) {
            FARPROC f = GetProcAddress(a2, fn[k]); MEMORY_BASIC_INFORMATION m; char mod[MAX_PATH] = "?";
            if (f && VirtualQuery((LPCVOID)f, &m, sizeof(m)) && m.AllocationBase)
                GetModuleFileNameA((HMODULE)m.AllocationBase, mod, sizeof(mod));
            LOG("    GetProcAddress(ADVAPI32, %s) = %p in %s\n", fn[k], (void *)f, mod);
        }
    }

    {   /* kexnt's own versions (sec_ext.c), the ones routed under ADVAPI32 */
        GP(T_IACL, p_InitializeAcl);
        GP(T_ISD, p_InitializeSecurityDescriptor);
        GP(T_SSDD, p_SetSecurityDescriptorDacl);
        ACL a2; SECURITY_DESCRIPTOR s2;
        CHECK(p_InitializeAcl && p_InitializeSecurityDescriptor && p_SetSecurityDescriptorDacl, "kexnt security exports");
        if (p_InitializeAcl && p_InitializeSecurityDescriptor && p_SetSecurityDescriptorDacl) {
            CHECK(p_InitializeAcl(&a2, sizeof(a2), ACL_REVISION) && a2.AclRevision == ACL_REVISION && a2.AclSize == 8 && !a2.AceCount,
                  "kexnt InitializeAcl(8, ACL_REVISION)");
            CHECK(!p_InitializeAcl(&a2, 4, ACL_REVISION) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "InitializeAcl(4) refused");
            CHECK(p_InitializeSecurityDescriptor(&s2, SECURITY_DESCRIPTOR_REVISION) && s2.Revision == 1 && !s2.Control,
                  "kexnt InitializeSecurityDescriptor");
            CHECK(p_SetSecurityDescriptorDacl(&s2, TRUE, &a2, FALSE) && (s2.Control & SE_DACL_PRESENT) && s2.Dacl == &a2,
                  "kexnt SetSecurityDescriptorDacl(empty DACL)");
        }
    }

    {   /* KernelEx token placeholder handle */
        typedef BOOL (WINAPI *T_CH)(HANDLE);
        T_CH ch = (T_CH)(void *)GetProcAddress(kx, "CloseHandle");
        CHECK(ch && ch((HANDLE)0xCAFE), "CloseHandle(token placeholder 0xCAFE) succeeds");
        CHECK(ch && !ch((HANDLE)0x12345678), "CloseHandle(bogus handle) still fails");
    }

    /* Chromium's sequence */
    sa.nLength = sizeof(sa); sa.lpSecurityDescriptor = &sd; sa.bInheritHandle = FALSE;
    SetLastError(ERROR_ALREADY_EXISTS);                                   /* stale value as in chrome */
    h = p_CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, 0x8000, NULL);
    e = GetLastError();
    CHECK(h != NULL, "CreateFileMappingW(anonymous, empty-DACL sa) error %lu", e);
    CHECK(e == 0, "last error after a new mapping is 0 (got %lu)", e);
    if (!h) return;
    CHECK(DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &h2, 0x20007, FALSE, 0) && h2,
          "DuplicateHandle(mapping, FILE_MAP_READ|WRITE|SECTION_QUERY) error %lu", GetLastError());
    CloseHandle(h);
    CHECK(GetLastError() != ERROR_ALREADY_EXISTS, "no ERROR_ALREADY_EXISTS after duplicate+close");
    if (h2) {
        v = MapViewOfFile(h2, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0x8000);
        CHECK(v != NULL, "MapViewOfFile(duplicate) error %lu", GetLastError());
        if (v) {
            MEMORY_BASIC_INFORMATION mbi; SIZE_T q; DWORD mapped;
            v[0] = 0x5A; v[0x7FFF] = 0xA5; CHECK(v[0] == 0x5A && v[0x7FFF] == 0xA5, "view read/write");
            memset(&mbi, 0xFF, sizeof(mbi));
            q = VirtualQuery(v, &mbi, sizeof(mbi));
            /* what Chromium computes (base/memory/platform_shared_memory_mapper_win.cc) */
            mapped = q ? (DWORD)((BYTE *)mbi.AllocationBase + mbi.RegionSize - v) : 0;
            LOG("    view %p: VirtualQuery ret %lu base %p allocbase %p size %08lx state %08lx protect %08lx type %08lx\n",
                v, (DWORD)q, mbi.BaseAddress, mbi.AllocationBase, (DWORD)mbi.RegionSize, mbi.State, mbi.Protect, mbi.Type);
            CHECK(q == sizeof(mbi) && mapped >= 0x8000, "Chromium's mapped size %lu (needs >= 32768)", mapped);
            UnmapViewOfFile(v);
        }
        {   /* the same section mapped twice in one process (Chromium in-process users of one region) */
            typedef LPVOID (WINAPI *T_MV)(HANDLE, DWORD, DWORD, DWORD, SIZE_T);
            typedef BOOL (WINAPI *T_UV)(LPCVOID);
            T_MV mv = (T_MV)(void *)GetProcAddress(kx, "MapViewOfFile");
            T_UV uv = (T_UV)(void *)GetProcAddress(kx, "UnmapViewOfFile");
            if (mv && uv) {
                volatile BYTE *a = (volatile BYTE *)mv(h2, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0x8000);
                volatile BYTE *b = (volatile BYTE *)mv(h2, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0x8000);
                BOOL still = FALSE;
                BOOL both = FALSE;
                LOG("    same section twice: %p and %p (%s)\n", (void *)a, (void *)b,
                    a && b && a != b ? "two addresses - KEXALIAS.VXD alias" : "ONE address - KEXALIAS.VXD not working");
                if (a && b) {
                    {   /* what Chromium computes: RegionSize - (view - AllocationBase) must cover the request */
                        typedef SIZE_T (WINAPI *T_VQ)(LPCVOID, PMEMORY_BASIC_INFORMATION, SIZE_T);
                        T_VQ vq = (T_VQ)(void *)GetProcAddress(kx, "VirtualQuery");
                        MEMORY_BASIC_INFORMATION q2; DWORD span = 0;
                        if (vq && b && vq((LPCVOID)b, &q2, sizeof(q2)))
                            span = (DWORD)(q2.RegionSize - ((BYTE *)b - (BYTE *)q2.AllocationBase));
                        CHECK(span >= 0x8000, "Chromium's size of the second view: %lu (needs >= 32768)", span);
                        if (span < 0x8000) {   /* build 41: how Windows describes the first view, region by region */
                            MEMORY_BASIC_INFORMATION r1; BYTE *p = (BYTE *)a; int k;
                            for (k = 0; k < 8 && VirtualQuery(p, &r1, sizeof(r1)) && r1.RegionSize && r1.AllocationBase == (void *)a; k++, p += r1.RegionSize)
                                LOG("      region %p size %08lx state %08lx protect %08lx\n", r1.BaseAddress, (DWORD)r1.RegionSize, r1.State, r1.Protect);
                        }
                    }
                    a[16] = 0x77;
                    both = b[16] == 0x77;
                    b[100] = 0x55; both = both && a[100] == 0x55;
                    uv((LPCVOID)a);
                    still = !IsBadReadPtr((const void *)b, 32) && b[16] == 0x77;
                    uv((LPCVOID)b);
                }
                CHECK(a && b && still, "second view still usable after the first is unmapped (%p %p %d)", (void *)a, (void *)b, still);
                CHECK(a && b && a != b, "second view of one section gets its own address (Chromium's data pipes need it)");
                CHECK(both, "the two views show the same memory");
                CHECK(!((DWORD)(ULONG_PTR)b & 0xFFFF), "the second view (alias) starts on a 64 KB boundary: %p", (void *)b);
            }
            if (mv && uv) {   /* build 33: Chromium unmaps AlignDown(view, 64 KB); small views share 64 KB windows on 9x.
                               * Each unmap must hit exactly its own view - the others keep their memory. */
                HANDLE sh[8]; volatile BYTE *sv[8]; int k, j, ok_all = 1, unal = 0, unm = 1;
                for (k = 0; k < 8; k++) {
                    sh[k] = p_CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
                    sv[k] = sh[k] ? (volatile BYTE *)mv(sh[k], FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0) : NULL;
                    if (sv[k]) { sv[k][0] = (BYTE)(0xC0 + k); if ((DWORD)(ULONG_PTR)sv[k] & 0xFFFF) unal++; } else ok_all = 0;
                }
                for (k = 7; k >= 0 && ok_all; k--) {
                    LPCVOID al = (LPCVOID)((DWORD)(ULONG_PTR)sv[k] & ~0xFFFFUL);
                    if (!uv(al)) unm = 0;
                    for (j = 0; j < k; j++)
                        if (IsBadReadPtr((const void *)sv[j], 1) || sv[j][0] != (BYTE)(0xC0 + j)) ok_all = 0;
                }
                LOG("    8 small sections: %d views not 64 KB aligned\n", unal);
                CHECK(ok_all && unm, "unmapping AlignDown(view, 64 KB) releases exactly that view (all 8: %d, unmaps ok %d)", ok_all, unm);
                for (k = 0; k < 8; k++) if (sh[k]) CloseHandle(sh[k]);
            }
            if (mv && uv) {   /* build 38b: which step keeps a released section alive? 4 MB sections, shared-arena free
                               * space measured after each step (KB lost vs the start). N = Windows' own KERNEL32 (export
                               * table walked by hand, so nothing in between), K = through kexnt. */
                typedef BOOL (WINAPI *T_CH)(HANDLE);
                typedef HANDLE (WINAPI *T_CFM)(HANDLE, LPSECURITY_ATTRIBUTES, DWORD, DWORD, DWORD, LPCSTR);
                typedef LPVOID (WINAPI *T_MVN)(HANDLE, DWORD, DWORD, DWORD, SIZE_T);
                typedef BOOL (WINAPI *T_UVN)(LPCVOID);
                typedef LONG (WINAPI *T_RC)(void);
                T_CH ch = (T_CH)(void *)GetProcAddress(kx, "CloseHandle");
                T_RC rc = (T_RC)(void *)GetProcAddress(kx, "KexShmRefcounted");
                T_CFM ncfm = (T_CFM)native_k32("CreateFileMappingA");
                T_MVN nmv = (T_MVN)native_k32("MapViewOfFile");
                T_UVN nuv = (T_UVN)native_k32("UnmapViewOfFile");
                T_CH nch = (T_CH)native_k32("CloseHandle");
                DWORD f0; HANDLE s2; BYTE *x, *y; volatile BYTE *a2, *b2; long d1, d2, d3; BOOL r1, r2;
#define LOST() ((long)(f0 >> 10) - (long)(shared_free() >> 10))
                LOG("    kexnt: Windows counts views per process: %ld\n", rc ? rc() : -1L);
                {   /* build 39: Chromium maps tiny regions (8 bytes) twice - the alias must cover only committed pages */
                    HANDLE t8 = p_CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 8, NULL);
                    volatile BYTE *ta = t8 ? (volatile BYTE *)mv(t8, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 8) : NULL;
                    volatile BYTE *tb = t8 ? (volatile BYTE *)mv(t8, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 8) : NULL;
                    if (ta) ta[3] = 0x5C;
                    CHECK(ta && tb && ta != tb && tb[3] == 0x5C, "8-byte section mapped twice: second view %p of %p", (void *)tb, (void *)ta);
                    if (tb) uv((LPCVOID)tb);
                    if (ta) uv((LPCVOID)ta);
                    if (t8) { if (ch) ch(t8); else CloseHandle(t8); }
                }
                if (ncfm && nmv && nuv && nch) {
                    /* N1: one view */
                    f0 = shared_free(); s2 = ncfm(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x400000, NULL);
                    x = s2 ? (BYTE *)nmv(s2, FILE_MAP_WRITE, 0, 0, 0) : NULL; if (x) x[0] = 1;
                    if (x) nuv(x); if (s2) nch(s2);
                    LOG("    leak test N1 (native, map, unmap, close): %ld KB lost\n", LOST());
                    /* N2: map twice, unmap, unmap, close */
                    f0 = shared_free(); s2 = ncfm(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x400000, NULL);
                    x = s2 ? (BYTE *)nmv(s2, FILE_MAP_WRITE, 0, 0, 0) : NULL;
                    y = s2 ? (BYTE *)nmv(s2, FILE_MAP_WRITE, 0, 0, 0) : NULL;
                    r1 = x ? nuv(x) : 0; r2 = y ? nuv(y) : 0; d1 = LOST();
                    if (s2) nch(s2); d2 = LOST();
                    LOG("    leak test N2 (native, map x2 %p %p, unmap %d, unmap %d, close): %ld KB lost before close, %ld after\n",
                        x, y, r1, r2, d1, d2);
                    /* N3: map twice, unmap ONCE, close */
                    f0 = shared_free(); s2 = ncfm(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x400000, NULL);
                    x = s2 ? (BYTE *)nmv(s2, FILE_MAP_WRITE, 0, 0, 0) : NULL;
                    y = s2 ? (BYTE *)nmv(s2, FILE_MAP_WRITE, 0, 0, 0) : NULL;
                    r1 = x ? nuv(x) : 0; if (s2) nch(s2); d1 = LOST();
                    r2 = y ? nuv(y) : 0; d2 = LOST();
                    LOG("    leak test N3 (native, map x2, unmap %d, close): %ld KB lost; 2nd unmap %d: %ld KB lost\n", r1, d1, r2, d2);
                }
                /* K1: one view through kexnt */
                f0 = shared_free(); s2 = p_CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x400000, NULL);
                a2 = s2 ? (volatile BYTE *)mv(s2, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0) : NULL; if (a2) a2[0] = 1;
                if (a2) uv((LPCVOID)a2); if (s2) { if (ch) ch(s2); else CloseHandle(s2); }
                LOG("    leak test K1 (kexnt, 1 view %p): %ld KB lost\n", (void *)a2, LOST());
                /* K2: two views through kexnt, the alias unmapped first (Chromium's usual order) */
                f0 = shared_free(); s2 = p_CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x400000, NULL);
                a2 = s2 ? (volatile BYTE *)mv(s2, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0) : NULL;
                b2 = s2 ? (volatile BYTE *)mv(s2, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0) : NULL;
                if (a2) a2[0] = 1;
                r2 = b2 ? uv((LPCVOID)b2) : 0; d1 = LOST();
                r1 = a2 ? uv((LPCVOID)a2) : 0; d2 = LOST();
                if (s2) { if (ch) ch(s2); else CloseHandle(s2); }
                d3 = LOST();
                LOG("    leak test K2 (kexnt, 2 views %p %p): unmap 2nd %d -> %ld KB lost, unmap 1st %d -> %ld, close -> %ld\n",
                    (void *)a2, (void *)b2, r2, d1, r1, d2, d3);
                CHECK(a2 && b2 && d3 < 1024, "a section mapped twice is really freed after both unmaps and close (%ld KB lost)", d3);
                /* K3: two views, the real one unmapped first */
                f0 = shared_free(); s2 = p_CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x400000, NULL);
                a2 = s2 ? (volatile BYTE *)mv(s2, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0) : NULL;
                b2 = s2 ? (volatile BYTE *)mv(s2, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0) : NULL;
                r1 = a2 ? uv((LPCVOID)a2) : 0; d1 = LOST();
                r2 = b2 ? uv((LPCVOID)b2) : 0; d2 = LOST();
                if (s2) { if (ch) ch(s2); else CloseHandle(s2); }
                d3 = LOST();
                LOG("    leak test K3 (kexnt, 2 views %p %p): unmap 1st %d -> %ld KB lost, unmap 2nd %d -> %ld, close -> %ld\n",
                    (void *)a2, (void *)b2, r1, d1, r2, d2, d3);
#undef LOST
            }
        }
        CloseHandle(h2);
    }

    /* named objects + NT namespace prefix */
    n1 = p_CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE | SEC_COMMIT, 0, 4096, L"Local\\KexNgShmTest");
    e = GetLastError();
    CHECK(n1 && e == 0, "named mapping (Local\\, PAGE_EXECUTE_READWRITE) %p error %lu", n1, e);
    n2 = p_CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, L"KexNgShmTest");
    e = GetLastError();
    CHECK(n2 && e == ERROR_ALREADY_EXISTS, "same name again -> ERROR_ALREADY_EXISTS (%p, %lu)", n2, e);
    if (n1) CloseHandle(n1);
    if (n2) CloseHandle(n2);
}

/* ---------------- NT native registry (ntreg_ext.c) ---------------- */
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } T_USTR;
typedef struct { ULONG Length; HANDLE Root; T_USTR *Name; ULONG Attr; PVOID Sd, Sqos; } T_OA;
typedef LONG (WINAPI *T_NTCK)(PHANDLE, ACCESS_MASK, T_OA *, ULONG, T_USTR *, ULONG, PULONG);
typedef LONG (WINAPI *T_NTOKX)(PHANDLE, ACCESS_MASK, T_OA *, ULONG);
typedef LONG (WINAPI *T_NTQVK)(HANDLE, T_USTR *, ULONG, PVOID, ULONG, PULONG);
typedef LONG (WINAPI *T_NTSVK)(HANDLE, T_USTR *, ULONG, ULONG, PVOID, ULONG);
typedef LONG (WINAPI *T_NTH)(HANDLE);
typedef LONG (WINAPI *T_FCU)(T_USTR *);
typedef VOID (WINAPI *T_FREEU)(T_USTR *);

static void us(T_USTR *u, const WCHAR *s) { USHORT n = 0; while (s[n]) n++; u->Buffer = (PWSTR)s; u->Length = n * 2; u->MaximumLength = n * 2 + 2; }
static void oa(T_OA *o, HANDLE root, T_USTR *n) { memset(o, 0, sizeof(*o)); o->Length = sizeof(*o); o->Root = root; o->Name = n; o->Attr = 0x40; }

static void test_ntreg(void)
{
    GP(T_NTCK, p_NtCreateKey);
    GP(T_NTOKX, p_NtOpenKeyEx);
    GP(T_NTQVK, p_NtQueryValueKey);
    GP(T_NTSVK, p_NtSetValueKey);
    GP(T_NTH, p_NtDeleteKey);
    GP(T_NTH, p_NtClose);
    GP(T_FCU, p_RtlFormatCurrentUserKeyPath);
    GP(T_FREEU, p_RtlFreeUnicodeString);
    T_USTR cu, n, v; T_OA o; HANDLE k = NULL, k2 = NULL, kc = NULL; ULONG disp = 0, need = 0; LONG s;
    WCHAR path[260]; BYTE buf[256]; HKEY hk; char sbuf[64]; DWORD t, sz;

    LOG("[NT registry]\n");
    CHECK(p_NtCreateKey && p_NtOpenKeyEx && p_NtQueryValueKey && p_NtSetValueKey && p_NtDeleteKey && p_NtClose &&
          p_RtlFormatCurrentUserKeyPath && p_RtlFreeUnicodeString, "NT registry exports present");
    if (!(p_NtCreateKey && p_NtOpenKeyEx && p_NtQueryValueKey && p_NtSetValueKey && p_NtDeleteKey && p_NtClose &&
          p_RtlFormatCurrentUserKeyPath && p_RtlFreeUnicodeString)) return;

    s = p_RtlFormatCurrentUserKeyPath(&cu);
    CHECK(s == 0 && cu.Buffer && cu.Length > 30, "RtlFormatCurrentUserKeyPath %08lx", s);
    if (s) return;
    memcpy(path, cu.Buffer, cu.Length); path[cu.Length / 2] = 0;
    p_RtlFreeUnicodeString(&cu);
    lstrcatW(path, L"\\Software\\KexNgTest");

    /* create \REGISTRY\USER\<sid>\Software\KexNgTest -> HKCU\Software\KexNgTest */
    us(&n, path); oa(&o, NULL, &n);
    s = p_NtCreateKey(&k, KEY_ALL_ACCESS, &o, 0, NULL, 0, &disp);
    CHECK(s == 0 && k, "NtCreateKey(HKCU path) %08lx", s);
    if (s) return;
    CHECK(disp == 1 || disp == 2, "NtCreateKey disposition %lu", disp);
    if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\KexNgTest", 0, KEY_READ, &hk) == 0) { g_pass++; RegCloseKey(hk); }
    else CHECK(0, "key visible as HKCU\\Software\\KexNgTest");

    /* string value round trip */
    us(&v, L"Str");
    s = p_NtSetValueKey(k, &v, 0, REG_SZ, (PVOID)L"hello", 12);
    CHECK(s == 0, "NtSetValueKey(REG_SZ) %08lx", s);
    sz = sizeof(sbuf); sbuf[0] = 0;
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\KexNgTest", 0, KEY_READ, &hk) == 0 &&
          RegQueryValueExA(hk, "Str", NULL, &t, (BYTE *)sbuf, &sz) == 0 && t == REG_SZ && !lstrcmpA(sbuf, "hello"),
          "Win32 reads back \"%s\"", sbuf);
    RegCloseKey(hk);
    s = p_NtQueryValueKey(k, &v, 2, NULL, 0, &need);
    CHECK(s == (LONG)0xC0000023 && need == 12 + 12, "NtQueryValueKey(size probe) %08lx need %lu", s, need);
    s = p_NtQueryValueKey(k, &v, 2, buf, sizeof(buf), &need);
    CHECK(s == 0 && ((ULONG *)buf)[1] == REG_SZ && ((ULONG *)buf)[2] == 12 && !lstrcmpW((WCHAR *)(buf + 12), L"hello"),
          "KeyValuePartialInformation %08lx", s);
    s = p_NtQueryValueKey(k, &v, 1, buf, sizeof(buf), &need);
    CHECK(s == 0 && ((ULONG *)buf)[4] == 6 && ((ULONG *)buf)[3] == 12 &&
          !lstrcmpW((WCHAR *)(buf + ((ULONG *)buf)[2]), L"hello"), "KeyValueFullInformation %08lx", s);
    s = p_NtQueryValueKey(k, &v, 2, buf, 14, &need);
    CHECK(s == (LONG)0x80000005 && ((ULONG *)buf)[2] == 12, "short buffer -> STATUS_BUFFER_OVERFLOW %08lx", s);

    /* DWORD value + missing value */
    {
        DWORD d = 0x12345678; us(&v, L"Num");
        CHECK(p_NtSetValueKey(k, &v, 0, REG_DWORD, &d, 4) == 0, "NtSetValueKey(REG_DWORD)");
        s = p_NtQueryValueKey(k, &v, 2, buf, sizeof(buf), &need);
        CHECK(s == 0 && ((ULONG *)buf)[1] == REG_DWORD && *(DWORD *)(buf + 12) == 0x12345678, "DWORD read back %08lx", s);
        us(&v, L"NoSuchValue");
        s = p_NtQueryValueKey(k, &v, 2, buf, sizeof(buf), &need);
        CHECK(s == (LONG)0xC0000034, "missing value -> OBJECT_NAME_NOT_FOUND %08lx", s);
    }

    /* relative child, open via HKLM-style absolute path fails cleanly, parent delete refused */
    us(&n, L"Child"); oa(&o, k, &n);
    s = p_NtCreateKey(&kc, KEY_ALL_ACCESS, &o, 0, NULL, 0, &disp);
    CHECK(s == 0 && kc, "NtCreateKey(relative child) %08lx", s);
    s = p_NtDeleteKey(k);
    CHECK(s == (LONG)0xC0000121, "NtDeleteKey(with subkey) refused %08lx", s);
    if (kc) { CHECK(p_NtDeleteKey(kc) == 0, "NtDeleteKey(child)"); CHECK(p_NtClose(kc) == 0, "NtClose(child)"); }

    us(&n, L"\\Registry\\Machine\\Software\\KexNgNoSuchKey\\X"); oa(&o, NULL, &n);
    s = p_NtOpenKeyEx(&k2, KEY_READ, &o, 0);
    CHECK(s == (LONG)0xC0000034 && !k2, "NtOpenKeyEx(missing) %08lx", s);
    s = p_NtCreateKey(&k2, KEY_ALL_ACCESS, &o, 0, NULL, 0, &disp);
    CHECK(s == (LONG)0xC0000034 && !k2, "NtCreateKey(missing parent) %08lx", s);
    us(&n, L"\\Registry\\Machine\\Software\\Microsoft"); oa(&o, NULL, &n);
    s = p_NtOpenKeyEx(&k2, KEY_READ, &o, 0);
    CHECK(s == 0 && k2, "NtOpenKeyEx(HKLM\\Software\\Microsoft) %08lx", s);
    if (k2) CHECK(p_NtClose(k2) == 0, "NtClose(HKLM key)");

    CHECK(p_NtDeleteKey(k) == 0, "NtDeleteKey(test key)");
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\KexNgTest", 0, KEY_READ, &hk) != 0, "test key gone");
    CHECK(p_NtClose(k) == 0, "NtClose(deleted key)");

    {   /* NtClose on ordinary kernel handles */
        HANDLE e = CreateEventA(NULL, FALSE, FALSE, NULL);
        CHECK(p_NtClose(e) == 0, "NtClose(event)");
        CHECK(p_NtClose(e) == (LONG)0xC0000008, "NtClose(closed handle) -> INVALID_HANDLE");
    }
}

static void test_versions(void)
{
    static const struct { DWORD maj, min, build; WORD sp; BYTE type; const char *name; } exp[] = {
        { 6, 1, 7601, 1, 1, "Windows 7 SP1" }, { 6, 1, 7601, 1, 3, "Server 2008 R2 SP1" },
        { 6, 2, 9200, 0, 1, "Windows 8" }, { 6, 2, 9200, 0, 3, "Server 2012" },
        { 6, 3, 9600, 0, 1, "Windows 8.1" }, { 6, 3, 9600, 0, 3, "Server 2012 R2" },
        { 10, 0, 10586, 0, 1, "Windows 10 1511" }, { 10, 0, 14393, 0, 1, "Windows 10 1607" },
        { 10, 0, 14393, 0, 3, "Server 2016" }, { 10, 0, 17763, 0, 1, "Windows 10 1809" },
        { 10, 0, 17763, 0, 3, "Server 2019" }, { 10, 0, 19044, 0, 1, "Windows 10 21H2" },
        { 10, 0, 20348, 0, 3, "Server 2022" }, { 10, 0, 26100, 0, 1, "Windows 11 24H2" },
        { 10, 0, 26100, 0, 3, "Server 2025" }, { 5, 1, 2600, 3, 1, "Windows XP SP3" } };
#define NEXP (sizeof(exp) / sizeof(exp[0]))
    typedef PVOID (WINAPI *pfnFunc)(DWORD, LPCSTR, LPCSTR);
    typedef DWORD (WINAPI *pfnCount)(void);
    char path[MAX_PATH], *bs;
    HMODULE kv;
    pfnFunc fn; pfnCount cnt;
    DWORD i;
    LOG("[version profiles]\n");
    GetModuleFileNameA(NULL, path, MAX_PATH);
    if ((bs = strrchr(path, '\\'))) bs[1] = 0; else path[0] = 0;
    strcat(path, "kexver.dll");
    kv = LoadLibraryA(path);
    CHECK(kv != NULL, "load %s", path);
    if (!kv) return;
    fn = (pfnFunc)GetProcAddress(kv, "KexVerProfileFunc");
    cnt = (pfnCount)GetProcAddress(kv, "KexVerProfileCount");
    CHECK(fn && cnt && cnt() == NEXP, "kexver has %u profiles", (unsigned)NEXP);
    if (!fn || !cnt) return;
    for (i = 0; i < NEXP; i++) {
        DWORD (WINAPI *gv)(void) = (DWORD (WINAPI *)(void))fn(i, "KERNEL32.DLL", "GetVersion");
        BOOL (WINAPI *gvw)(LPOSVERSIONINFOEXW) = (BOOL (WINAPI *)(LPOSVERSIONINFOEXW))fn(i, "KERNEL32.DLL", "GetVersionExW");
        BOOL (WINAPI *gva)(LPOSVERSIONINFOA) = (BOOL (WINAPI *)(LPOSVERSIONINFOA))fn(i, "KERNEL32.DLL", "GetVersionExA");
        BOOL (WINAPI *vvi)(LPOSVERSIONINFOEXW, DWORD, ULONGLONG) =
            (BOOL (WINAPI *)(LPOSVERSIONINFOEXW, DWORD, ULONGLONG))fn(i, "KERNEL32.DLL", "VerifyVersionInfoW");
        LONG (WINAPI *rgv)(LPOSVERSIONINFOEXW) = (LONG (WINAPI *)(LPOSVERSIONINFOEXW))fn(i, "NTDLL.DLL", "RtlGetVersion");
        VOID (WINAPI *rnv)(PDWORD, PDWORD, PDWORD) = (VOID (WINAPI *)(PDWORD, PDWORD, PDWORD))fn(i, "NTDLL.DLL", "RtlGetNtVersionNumbers");
        OSVERSIONINFOEXW w; OSVERSIONINFOA a; OSVERSIONINFOEXW q;
        DWORD v, M = 0, m = 0, b = 0;
        BOOL is7sp1, is8, is81, is10, isserver, is11;
        ULONGLONG mask;
        if (!gv || !gvw || !gva || !vvi || !rgv || !rnv) { CHECK(0, "profile %lu: missing functions", i); continue; }
        memset(&w, 0, sizeof(w)); w.dwOSVersionInfoSize = sizeof(w);
        a.dwOSVersionInfoSize = sizeof(a);
        v = gv();
        CHECK(gvw(&w) && w.dwMajorVersion == exp[i].maj && w.dwMinorVersion == exp[i].min && w.dwBuildNumber == exp[i].build
              && w.dwPlatformId == 2 && w.wProductType == exp[i].type, "%s: GetVersionExW", exp[i].name);
        CHECK(gva(&a) && a.dwMajorVersion == exp[i].maj && a.dwBuildNumber == exp[i].build, "%s: GetVersionExA", exp[i].name);
        CHECK(v == ((exp[i].build << 16) | (exp[i].min << 8) | exp[i].maj), "%s: GetVersion %08lx", exp[i].name, v);
        memset(&w, 0, sizeof(w)); w.dwOSVersionInfoSize = sizeof(w);
        CHECK(rgv(&w) == 0 && w.dwMajorVersion == exp[i].maj && w.dwBuildNumber == exp[i].build, "%s: RtlGetVersion", exp[i].name);
        rnv(&M, &m, &b);
        CHECK(M == exp[i].maj && m == exp[i].min && b == (exp[i].build | 0xF0000000UL), "%s: RtlGetNtVersionNumbers", exp[i].name);
#define ISVER(maj_, min_, sp_) (memset(&q, 0, sizeof(q)), q.dwOSVersionInfoSize = sizeof(q), q.dwMajorVersion = maj_, \
        q.dwMinorVersion = min_, q.wServicePackMajor = sp_, \
        mask = vscm(vscm(vscm(0, VER_MAJORVERSION, VER_GREATER_EQUAL), VER_MINORVERSION, VER_GREATER_EQUAL), VER_SERVICEPACKMAJOR, VER_GREATER_EQUAL), \
        vvi(&q, VER_MAJORVERSION | VER_MINORVERSION | VER_SERVICEPACKMAJOR, mask))
        is7sp1 = ISVER(6, 1, 1); is8 = ISVER(6, 2, 0); is81 = ISVER(6, 3, 0); is10 = ISVER(10, 0, 0);
        memset(&q, 0, sizeof(q)); q.dwOSVersionInfoSize = sizeof(q); q.wProductType = VER_NT_WORKSTATION;
        isserver = !vvi(&q, VER_PRODUCT_TYPE, vscm(0, VER_PRODUCT_TYPE, VER_EQUAL));
        memset(&q, 0, sizeof(q)); q.dwOSVersionInfoSize = sizeof(q); q.dwBuildNumber = 22000;
        is11 = vvi(&q, VER_BUILDNUMBER, vscm(0, VER_BUILDNUMBER, VER_GREATER_EQUAL));
        {
#define VGE(a, b) (exp[i].maj > (a) || (exp[i].maj == (a) && exp[i].min >= (b)))
            BOOL e7 = VGE(6, 1), e8 = VGE(6, 2), e81 = VGE(6, 3), e10 = VGE(10, 0), e11 = exp[i].build >= 22000;
            CHECK(is7sp1 == e7 && is8 == e8 && is81 == e81 && is10 == e10 && isserver == (exp[i].type == 3) && is11 == e11,
                  "%s: IsWindows7SP1/8/8.1/10/Server/build>=22000 = %d%d%d%d%d%d", exp[i].name, is7sp1, is8, is81, is10, isserver, is11);
            if (!e11) CHECK(GetLastError() == ERROR_OLD_WIN_VERSION, "%s: failed check sets ERROR_OLD_WIN_VERSION", exp[i].name);
        }
    }
}


/* build 39: Core Audio (KEXAUDIO.DLL): enumerator -> default render endpoint -> IAudioClient in shared, event-driven
 * mode -> 0.6 s of a 440 Hz tone through IAudioRenderClient, play position from IAudioClock. Audible. */
#define COBJMACROS
#include <mmdeviceapi.h>
#include <audioclient.h>
static const GUID kt_CLSID_MMDE = {0xBCDE0395,0xE52F,0x467C,{0x8E,0x3D,0xC4,0x57,0x92,0x91,0x69,0x2E}};
static const GUID kt_IID_MMDE   = {0xA95664D2,0x9614,0x4F35,{0xA7,0x46,0xDE,0x8D,0xB6,0x36,0x17,0xE6}};
static const GUID kt_IID_AC     = {0x1CB9AD4C,0xDBFA,0x4C32,{0xB1,0x78,0xC2,0xF5,0x68,0xA7,0x03,0xB2}};
static const GUID kt_IID_ARC    = {0xF294ACFC,0x3146,0x4483,{0xA7,0xBF,0xAD,0xDC,0xA7,0xC2,0x60,0xE2}};
static const GUID kt_IID_ACK    = {0xCD63314F,0x3FBA,0x4A1B,{0x81,0x2C,0xEF,0x96,0x35,0x87,0x28,0xE7}};
static void test_coreaudio(void)
{
    IMMDeviceEnumerator *en = NULL; IMMDevice *dev = NULL; IAudioClient *cl = NULL; IAudioRenderClient *rc = NULL;
    IAudioClock *ck = NULL; WAVEFORMATEX *mix = NULL; HRESULT hr; HANDLE ev = NULL; LPWSTR id = NULL;
    REFERENCE_TIME defp = 0, minp = 0; UINT32 buf = 0, pad = 0, written = 0, goal; UINT64 freq = 0, pos = 0, qpc = 0;
    double ph = 0; int started = 0, k;
    LOG("[Core Audio]\n");
    hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    hr = CoCreateInstance(&kt_CLSID_MMDE, NULL, CLSCTX_INPROC_SERVER, &kt_IID_MMDE, (void **)&en);
    CHECK(SUCCEEDED(hr) && en, "CoCreateInstance(MMDeviceEnumerator) = %08lx (KEXAUDIO.DLL registered by KEXSETUP?)", hr);
    if (!en) return;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    CHECK(SUCCEEDED(hr) && dev, "default render endpoint: %08lx", hr);
    if (!dev) goto out;
    if (SUCCEEDED(IMMDevice_GetId(dev, &id)) && id) { char a[200]; WideCharToMultiByte(CP_ACP, 0, id, -1, a, 200, NULL, NULL); LOG("    endpoint id %s\n", a); CoTaskMemFree(id); }
    hr = IMMDevice_Activate(dev, &kt_IID_AC, CLSCTX_INPROC_SERVER, NULL, (void **)&cl);
    CHECK(SUCCEEDED(hr) && cl, "IMMDevice::Activate(IAudioClient) = %08lx", hr);
    if (!cl) goto out;
    hr = IAudioClient_GetMixFormat(cl, &mix);
    CHECK(SUCCEEDED(hr) && mix, "GetMixFormat = %08lx", hr);
    if (!mix) goto out;
    IAudioClient_GetDevicePeriod(cl, &defp, &minp);
    LOG("    mix format: %lu Hz, %u channels, %u bits, tag %04x; device period %lu us\n", mix->nSamplesPerSec, mix->nChannels,
        mix->wBitsPerSample, mix->wFormatTag, (DWORD)(defp / 10));
    hr = IAudioClient_Initialize(cl, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_EVENTCALLBACK, 0, 0, mix, NULL);
    CHECK(SUCCEEDED(hr), "IAudioClient::Initialize(shared, event) = %08lx", hr);
    if (FAILED(hr)) goto out;
    ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK(SUCCEEDED(IAudioClient_SetEventHandle(cl, ev)), "SetEventHandle");
    IAudioClient_GetBufferSize(cl, &buf);
    hr = IAudioClient_GetService(cl, &kt_IID_ARC, (void **)&rc);
    CHECK(SUCCEEDED(hr) && rc, "GetService(IAudioRenderClient) = %08lx", hr);
    hr = IAudioClient_GetService(cl, &kt_IID_ACK, (void **)&ck);
    CHECK(SUCCEEDED(hr) && ck, "GetService(IAudioClock) = %08lx", hr);
    if (!rc || !ck) goto out;
    IAudioClock_GetFrequency(ck, &freq);
    goal = mix->nSamplesPerSec * 6 / 10;                          /* 0.6 s */
    for (k = 0; k < 400 && written < goal; k++) {
        BYTE *d = NULL; UINT32 n, i, c;
        if (started) WaitForSingleObject(ev, 200);
        IAudioClient_GetCurrentPadding(cl, &pad);
        n = buf - pad; if (n > goal - written) n = goal - written;
        if (!n) continue;
        if (FAILED(IAudioRenderClient_GetBuffer(rc, n, &d)) || !d) break;
        for (i = 0; i < n; i++) {
            float v = (float)(ph < 0.5 ? 0.8 * ph - 0.2 : 0.6 - 0.8 * ph);   /* 440 Hz triangle (no libm: its sin uses SSE) */
            ph += 440.0 / mix->nSamplesPerSec; if (ph >= 1.0) ph -= 1.0;
            for (c = 0; c < mix->nChannels; c++) ((float *)d)[i * mix->nChannels + c] = v;
        }
        IAudioRenderClient_ReleaseBuffer(rc, n, 0);
        written += n;
        if (!started) { hr = IAudioClient_Start(cl); CHECK(SUCCEEDED(hr), "IAudioClient::Start = %08lx", hr); started = 1; }
    }
    for (k = 0; k < 50; k++) { IAudioClient_GetCurrentPadding(cl, &pad); if (!pad) break; Sleep(20); }
    Sleep(250);
    IAudioClock_GetPosition(ck, &pos, &qpc);
    LOG("    played %lu of %lu frames written (clock frequency %lu, buffer %lu frames) - you should have heard a short beep\n",
        (DWORD)pos, (DWORD)written, (DWORD)freq, (DWORD)buf);
    CHECK(written >= goal && pos >= goal / 2, "the tone was played (position %lu of %lu frames)", (DWORD)pos, (DWORD)written);
    IAudioClient_Stop(cl);
    CHECK(SUCCEEDED(IAudioClient_Reset(cl)), "IAudioClient::Reset");
    IAudioClient_GetCurrentPadding(cl, &pad);
    CHECK(pad == 0, "padding 0 after Reset (%lu)", (DWORD)pad);
out:
    if (ck) IAudioClock_Release(ck);
    if (rc) IAudioRenderClient_Release(rc);
    if (cl) IAudioClient_Release(cl);
    if (mix) CoTaskMemFree(mix);
    if (dev) IMMDevice_Release(dev);
    if (en) IMMDeviceEnumerator_Release(en);
    if (ev) CloseHandle(ev);
}


/* build 128: microphone (capture endpoint over waveIn), "what is playing" loopback (render endpoint + LOOPBACK, and
 * process loopback through MMDEVAPI.DLL #17 ActivateAudioInterfaceAsync), endpoint and stream volume interfaces. */
#include <endpointvolume.h>
static const GUID kt_IID_ACC  = {0xC8ADBD64,0xE71E,0x48A0,{0xA4,0xDE,0x18,0x5C,0x39,0x5C,0xD3,0x17}};
static const GUID kt_IID_SAV  = {0x87CE5498,0x68D6,0x44E5,{0x92,0x15,0x6D,0xA4,0x7E,0xF8,0x83,0xD8}};
static const GUID kt_IID_AEV  = {0x5CDF2C82,0x841E,0x4546,{0x97,0x22,0x0C,0xF7,0x40,0x78,0x22,0x9A}};
static const GUID kt_IID_AAH  = {0x41D949AB,0x9862,0x444A,{0x80,0xF6,0xC2,0x61,0x33,0x4D,0xA5,0xEB}};
typedef struct { void **vt; volatile LONG ref; HANDLE done; HRESULT hr; IUnknown *unk; } KT_AH;
static HRESULT STDMETHODCALLTYPE ah_qi(KT_AH *t, REFIID iid, void **pv) { *pv = t; InterlockedIncrement(&t->ref); return S_OK; }
static ULONG STDMETHODCALLTYPE ah_addref(KT_AH *t) { return InterlockedIncrement(&t->ref); }
static ULONG STDMETHODCALLTYPE ah_release(KT_AH *t) { return InterlockedDecrement(&t->ref); }
typedef struct { void **vt; } KT_OP;
static HRESULT STDMETHODCALLTYPE ah_done(KT_AH *t, KT_OP *op)
{
    typedef HRESULT (STDMETHODCALLTYPE *T_GR)(KT_OP *, HRESULT *, IUnknown **);
    ((T_GR)op->vt[3])(op, &t->hr, &t->unk);
    SetEvent(t->done);
    return S_OK;
}
static void *kt_ah_vt[] = { (void *)ah_qi, (void *)ah_addref, (void *)ah_release, (void *)ah_done };
/* level of n float samples */
static double kt_rms(const float *x, UINT32 n) { double s = 0; UINT32 i; for (i = 0; i < n; i++) s += (double)x[i] * x[i]; return n ? s / n : 0; }
/* play a tone on the render endpoint for ms while reading cap (a loopback client, polled); returns mean square of what
 * came back after the first 300 ms, and the frames read */
static double kt_tone_and_read(IMMDevice *rdev, IAudioClient *cap, int ms, DWORD *got)
{
    IAudioClient *rc = NULL; IAudioRenderClient *rr = NULL; IAudioCaptureClient *cc = NULL; WAVEFORMATEX *mix = NULL;
    UINT32 buf = 0, pad, i, c; double ph = 0, sum = 0; UINT32 nsum = 0; DWORD t0; HRESULT hr;
    *got = 0;
    if (FAILED(IMMDevice_Activate(rdev, &kt_IID_AC, CLSCTX_INPROC_SERVER, NULL, (void **)&rc)) || !rc) return -1;
    if (FAILED(IAudioClient_GetMixFormat(rc, &mix)) || FAILED(IAudioClient_Initialize(rc, AUDCLNT_SHAREMODE_SHARED, 0, 2000000, 0, mix, NULL)) ||
        FAILED(IAudioClient_GetService(rc, &kt_IID_ARC, (void **)&rr)) || FAILED(IAudioClient_GetService(cap, &kt_IID_ACC, (void **)&cc))) { sum = -2; goto out; }
    IAudioClient_GetBufferSize(rc, &buf);
    IAudioClient_Start(rc); hr = IAudioClient_Start(cap);
    CHECK(SUCCEEDED(hr), "loopback IAudioClient::Start = %08lx", hr);
    t0 = GetTickCount();
    while (GetTickCount() - t0 < (DWORD)ms) {
        BYTE *d = NULL; UINT32 n, fr = 0; DWORD fl = 0;
        IAudioClient_GetCurrentPadding(rc, &pad);
        n = buf - pad;
        if (n && SUCCEEDED(IAudioRenderClient_GetBuffer(rr, n, &d)) && d) {
            for (i = 0; i < n; i++) {
                float v = (float)(ph < 0.5 ? 0.8 * ph - 0.2 : 0.6 - 0.8 * ph);
                ph += 440.0 / mix->nSamplesPerSec; if (ph >= 1.0) ph -= 1.0;
                for (c = 0; c < mix->nChannels; c++) ((float *)d)[i * mix->nChannels + c] = v;
            }
            IAudioRenderClient_ReleaseBuffer(rr, n, 0);
        }
        while (IAudioCaptureClient_GetNextPacketSize(cc, &fr) == S_OK && fr) {
            if (IAudioCaptureClient_GetBuffer(cc, &d, &fr, &fl, NULL, NULL) != S_OK) break;
            if (GetTickCount() - t0 > 300) { sum += kt_rms((float *)d, fr * 2) * fr; nsum += fr; }
            *got += fr;
            IAudioCaptureClient_ReleaseBuffer(cc, fr);
        }
        Sleep(10);
    }
    IAudioClient_Stop(cap); IAudioClient_Stop(rc);
    sum = nsum ? sum / nsum : 0;
out:
    if (cc) IAudioCaptureClient_Release(cc);
    if (rr) IAudioRenderClient_Release(rr);
    if (rc) IAudioClient_Release(rc);
    if (mix) CoTaskMemFree(mix);
    return sum;
}
/* build 128: GetAdaptersAddresses through kexnt (was ERROR_NO_DATA: WebRTC had no network for ICE candidates) */
/* build 131: NT loader / memory / C-library names in NTDLL (ntldr_ext.c, ntcrt_ext.c) and PSAPI (psapi_ng.c) - what
 * Supermium 150's XP wrappers import or look up. Called through kexnt's exports and through GetProcAddress on the
 * system DLLs (the KernelEx resolver path a program takes). */
/* build 131: VirtualQuery reports a loaded module's pages as MEM_IMAGE (VCRUNTIME140 _except_handler3 needs it) */
static void test_vq_image(void)
{
    typedef SIZE_T (WINAPI *T_VQ)(LPCVOID, PMEMORY_BASIC_INFORMATION, SIZE_T);
    T_VQ VQ = (T_VQ)(void *)GetProcAddress(kx, "VirtualQuery");
    MEMORY_BASIC_INFORMATION m; int local = 0; void *hp = HeapAlloc(GetProcessHeap(), 0, 64);
    static const char ro[] = "read-only data in this image";
    if (!VQ) { CHECK(0, "kexnt exports VirtualQuery"); return; }
    LOG("[VirtualQuery: MEM_IMAGE for module pages]\n");
    CHECK(VQ((void *)test_vq_image, &m, sizeof(m)) && m.Type == MEM_IMAGE, "code of this EXE: Type %08lx (MEM_IMAGE 01000000)", (unsigned long)m.Type);
    CHECK(VQ(ro, &m, sizeof(m)) && m.Type == MEM_IMAGE, "read-only data of this EXE: Type %08lx", (unsigned long)m.Type);
    CHECK(VQ((void *)GetModuleHandleA("KERNEL32.DLL"), &m, sizeof(m)) && m.Type == MEM_IMAGE, "KERNEL32 header: Type %08lx", (unsigned long)m.Type);
    CHECK(VQ(&local, &m, sizeof(m)) && m.Type != MEM_IMAGE, "stack: Type %08lx (not MEM_IMAGE)", (unsigned long)m.Type);
    CHECK(hp && VQ(hp, &m, sizeof(m)) && m.Type != MEM_IMAGE, "heap: Type %08lx (not MEM_IMAGE)", (unsigned long)m.Type);
    if (hp) HeapFree(GetProcessHeap(), 0, hp);
}

static void test_ntldr(void)
{
    typedef struct { USHORT l, m; PCHAR b; } AS; typedef struct { USHORT l, m; PWSTR b; } US;
    typedef LONG (WINAPI *T_LGPA)(HMODULE, AS *, ULONG, PVOID *);
    typedef LONG (WINAPI *T_LLD)(PWSTR, PULONG, US *, PVOID *);
    typedef SIZE_T (WINAPI *T_RCM)(const void *, const void *, SIZE_T);
    typedef ULONGLONG (WINAPI *T_VSCM)(ULONGLONG, DWORD, BYTE);
    typedef LONG (WINAPI *T_NAVM)(HANDLE, PVOID *, ULONG_PTR, PSIZE_T, ULONG, ULONG);
    typedef PVOID (WINAPI *T_PC2FH)(PVOID, PVOID *);
    typedef wchar_t *(__cdecl *T_WSTR)(const wchar_t *, const wchar_t *);
    typedef BOOL (WINAPI *T_GMI)(HANDLE, HMODULE, LPVOID, DWORD);
    typedef DWORD (WINAPI *T_GMFN)(HANDLE, LPVOID, LPWSTR, DWORD);
    HMODULE nt = LoadLibraryA("NTDLL.DLL"), ps;
    T_LGPA lgpa = (T_LGPA)(void *)GetProcAddress(nt, "LdrGetProcedureAddress");
    T_LLD lld = (T_LLD)(void *)GetProcAddress(nt, "LdrLoadDll");
    T_RCM rcm = (T_RCM)(void *)GetProcAddress(nt, "RtlCompareMemory");
    T_VSCM vscm = (T_VSCM)(void *)GetProcAddress(nt, "VerSetConditionMask");
    T_NAVM navm = (T_NAVM)(void *)GetProcAddress(nt, "NtAllocateVirtualMemory");
    T_PC2FH pc = (T_PC2FH)(void *)GetProcAddress(nt, "RtlPcToFileHeader");
    T_WSTR wss = (T_WSTR)(void *)GetProcAddress(nt, "wcsstr");
    LOG("[NTDLL loader / C library names, PSAPI additions]\n");
    CHECK(lgpa && lld && rcm && vscm && navm && pc && wss, "NTDLL exports through KernelEx: Ldr* %p %p RtlCompareMemory %p VerSetConditionMask %p NtAllocateVirtualMemory %p RtlPcToFileHeader %p wcsstr %p",
          (void *)lgpa, (void *)lld, (void *)rcm, (void *)vscm, (void *)navm, (void *)pc, (void *)wss);
    if (lld && lgpa) {
        WCHAR k32[] = L"kernel32.dll"; US u; AS a; PVOID h = NULL, p = NULL; LONG st;
        u.b = k32; u.l = sizeof(k32) - 2; u.m = sizeof(k32);
        st = lld(NULL, NULL, &u, &h);
        CHECK(st == 0 && h == (PVOID)GetModuleHandleA("KERNEL32.DLL"), "LdrLoadDll(kernel32) -> %08lx %p", (unsigned long)st, h);
        a.b = "GetTickCount"; a.l = 12; a.m = 13;
        st = lgpa((HMODULE)h, &a, 0, &p);
        CHECK(st == 0 && p != NULL, "LdrGetProcedureAddress(GetTickCount) -> %08lx %p", (unsigned long)st, p);
        a.b = "NoSuchFunctionHere"; a.l = 18; a.m = 19; p = (PVOID)1;
        st = lgpa((HMODULE)h, &a, 0, &p);
        CHECK(st == (LONG)0xC0000139 && p == NULL, "LdrGetProcedureAddress(missing) -> %08lx (STATUS_ENTRYPOINT_NOT_FOUND)", (unsigned long)st);
        a.b = "wcsstr"; a.l = 6; a.m = 7;
        st = lgpa(nt, &a, 0, &p);
        CHECK(st == 0 && p != NULL, "LdrGetProcedureAddress(ntdll, wcsstr) -> %08lx %p", (unsigned long)st, p);
    }
    if (wss) { static const wchar_t hay[] = L"C:\\x\\obs64.exe"; CHECK(wss(hay, L"obs64") == hay + 5, "NTDLL wcsstr"); }
    if (rcm) CHECK(rcm("abcdef", "abcxef", 6) == 3, "RtlCompareMemory counts the equal leading bytes");
    if (vscm) CHECK(vscm(0, VER_MAJORVERSION, VER_GREATER_EQUAL) == ((ULONGLONG)VER_GREATER_EQUAL << 3), "VerSetConditionMask(major, >=)");
    if (navm) {
        PVOID b = NULL; SIZE_T n = 5000; LONG st = navm(GetCurrentProcess(), &b, 0, &n, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(st == 0 && b && n == 8192, "NtAllocateVirtualMemory 5000 bytes -> %08lx %p %lu", (unsigned long)st, b, (unsigned long)n);
        if (b) VirtualFree(b, 0, MEM_RELEASE);
    }
    if (pc) { PVOID base = NULL; PVOID r = pc((PVOID)test_ntldr, &base); CHECK(r == GetModuleHandleA(NULL) && base == r, "RtlPcToFileHeader(own code) = exe base"); }
    ps = LoadLibraryA("PSAPI.DLL");
    {   T_GMI gmi = ps ? (T_GMI)(void *)GetProcAddress(ps, "GetModuleInformation") : NULL;
        T_GMFN gmf = ps ? (T_GMFN)(void *)GetProcAddress(ps, "GetMappedFileNameW") : NULL;
        struct { LPVOID base; DWORD size; LPVOID entry; } mi = { 0, 0, 0 }; WCHAR w[MAX_PATH]; DWORD n;
        CHECK(gmi && gmf, "PSAPI.DLL GetModuleInformation %p GetMappedFileNameW %p (KernelEx-NG psapi)", (void *)gmi, (void *)gmf);
        if (gmi) CHECK(gmi(GetCurrentProcess(), GetModuleHandleA(NULL), &mi, sizeof(mi)) && mi.base == GetModuleHandleA(NULL) && mi.size, "GetModuleInformation(exe)");
        if (gmf) { n = gmf(GetCurrentProcess(), (LPVOID)test_ntldr, w, MAX_PATH);
                   CHECK(n > 8 && !memcmp(w, L"\\Device\\", 16), "GetMappedFileNameW(own code) = %ls", n ? w : L"(none)"); }
    }
}
/* build 131: thread-pool work and wait objects (tpwork_ext.c) - MSVCP140/CONCRT140 14.52 import them */
static volatile LONG g_tpw_runs; static volatile DWORD g_tpw_result = 0xFFFF;
static VOID CALLBACK tpw_cb(PVOID inst, PVOID ctx, PVOID w) { (void)inst; (void)w; InterlockedIncrement(&g_tpw_runs); InterlockedExchangeAdd((LONG *)ctx, 1); }
static VOID CALLBACK tpwait_cb(PVOID inst, PVOID ctx, PVOID w, DWORD r) { (void)inst; (void)ctx; (void)w; g_tpw_result = r; }
static void test_tpwork(void)
{
    typedef PVOID (WINAPI *T_CW)(PVOID, PVOID, PVOID); typedef VOID (WINAPI *T_SW)(PVOID); typedef VOID (WINAPI *T_WW)(PVOID, BOOL);
    typedef VOID (WINAPI *T_STW)(PVOID, HANDLE, const FILETIME *);
    T_CW cw = (T_CW)(void *)GetProcAddress(kx, "CreateThreadpoolWork"); T_SW sw = (T_SW)(void *)GetProcAddress(kx, "SubmitThreadpoolWork");
    T_WW ww = (T_WW)(void *)GetProcAddress(kx, "WaitForThreadpoolWorkCallbacks"); T_SW cl = (T_SW)(void *)GetProcAddress(kx, "CloseThreadpoolWork");
    T_CW cwt = (T_CW)(void *)GetProcAddress(kx, "CreateThreadpoolWait"); T_STW stw = (T_STW)(void *)GetProcAddress(kx, "SetThreadpoolWait");
    T_WW wwt = (T_WW)(void *)GetProcAddress(kx, "WaitForThreadpoolWaitCallbacks"); T_SW clt = (T_SW)(void *)GetProcAddress(kx, "CloseThreadpoolWait");
    LONG sum = 0; int i; PVOID w;
    LOG("[thread-pool work and wait objects]\n");
    if (!cw || !sw || !ww || !cl || !cwt || !stw || !wwt || !clt) { CHECK(0, "kexnt exports the thread-pool work/wait functions"); return; }
    w = cw((PVOID)tpw_cb, (PVOID)&sum, NULL);
    CHECK(w != NULL, "CreateThreadpoolWork");
    if (!w) return;
    for (i = 0; i < 10; i++) sw(w);
    ww(w, FALSE);
    CHECK(sum == 10, "10 submissions -> 10 callbacks before WaitForThreadpoolWorkCallbacks returns (%ld)", sum);
    cl(w);
    {   HANDLE e = CreateEventA(NULL, TRUE, FALSE, NULL); PVOID t = cwt((PVOID)tpwait_cb, NULL, NULL); FILETIME ft; LONGLONG rel = -2000000;  /* 200 ms */
        CHECK(t != NULL, "CreateThreadpoolWait");
        if (t) {
            stw(t, e, NULL); SetEvent(e); Sleep(300); wwt(t, FALSE);
            CHECK(g_tpw_result == WAIT_OBJECT_0, "wait callback on a signalled event: WAIT_OBJECT_0 (%lu)", g_tpw_result);
            ResetEvent(e); g_tpw_result = 0xFFFF;
            ft.dwLowDateTime = (DWORD)rel; ft.dwHighDateTime = (DWORD)(rel >> 32);
            stw(t, e, &ft); Sleep(800); wwt(t, FALSE);
            CHECK(g_tpw_result == WAIT_TIMEOUT, "wait callback after its timeout: WAIT_TIMEOUT (%lu)", g_tpw_result);
            clt(t);
        }
        CloseHandle(e);
    }
}
static void test_adapters(void)
{
    typedef ULONG (WINAPI *T_GAA)(ULONG, ULONG, PVOID, PVOID, PULONG);
    T_GAA gaa = (T_GAA)GetProcAddress(kx, "GetAdaptersAddresses"); ULONG sz = 0, r; BYTE *b; int n = 0;
    LOG("[network adapters]\n");
    if (!gaa) { CHECK(0, "kexnt GetAdaptersAddresses export"); return; }
    r = gaa(0 /* AF_UNSPEC */, 0x10 /* INCLUDE_PREFIX */ | 0x80 /* INCLUDE_GATEWAYS */, NULL, NULL, &sz);
    CHECK(r == ERROR_BUFFER_OVERFLOW && sz > 0, "GetAdaptersAddresses size query: %lu, %lu bytes", r, sz);
    if (r != ERROR_BUFFER_OVERFLOW || !(b = (BYTE *)HeapAlloc(GetProcessHeap(), 0, sz))) return;
    r = gaa(0, 0x90, NULL, b, &sz);
    CHECK(r == 0, "GetAdaptersAddresses = %lu", r);
    if (!r) {
        /* walk with the Vista layout offsets: Next +8, AdapterName +12, FirstUnicast +16, FirstDns +28, FriendlyName +40,
         * IfType +64, OperStatus +68, FirstGateway +164 */
        BYTE *a;
        for (a = b; a; a = *(BYTE **)(a + 8)) {
            BYTE *u = *(BYTE **)(a + 16); char ip[40] = "-", fr[80] = "";
            WideCharToMultiByte(CP_ACP, 0, *(WCHAR **)(a + 40), -1, fr, sizeof(fr), NULL, NULL);
            if (u) { struct { short fam; unsigned short port; BYTE a[4]; } *sa = *(void **)(u + 12);
                     wsprintfA(ip, "%u.%u.%u.%u/%u", sa->a[0], sa->a[1], sa->a[2], sa->a[3], u[44]); }
            LOG("    adapter %d: \"%s\" %s, type %lu, status %lu, gateway %s, DNS %s\n", n, fr, ip, *(DWORD *)(a + 64), *(DWORD *)(a + 68),
                *(void **)(a + 164) ? "yes" : "no", *(void **)(a + 28) ? "yes" : "no");
            CHECK(u && *(DWORD *)(a + 68) == 1, "adapter %d has an IPv4 address and is up", n);
            n++;
        }
        CHECK(n >= 1, "at least one network adapter (%d)", n);
    }
    HeapFree(GetProcessHeap(), 0, b);
}
static void test_capture(void)
{
    IMMDeviceEnumerator *en = NULL; IMMDevice *dev = NULL, *rdev = NULL; IAudioClient *cl = NULL; IAudioCaptureClient *cc = NULL;
    ISimpleAudioVolume *sv = NULL; IAudioEndpointVolume *epv = NULL; HRESULT hr; HANDLE ev = NULL; WAVEFORMATEX *mix = NULL;
    WAVEFORMATEX f; DWORD frames = 0, packets = 0, got; DWORD t0; double ms;
    LOG("[microphone and loopback]\n");
    hr = CoCreateInstance(&kt_CLSID_MMDE, NULL, CLSCTX_INPROC_SERVER, &kt_IID_MMDE, (void **)&en);
    if (!en) { CHECK(0, "MMDeviceEnumerator %08lx", hr); return; }
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eCapture, eCommunications, &dev);
    {   typedef UINT (WINAPI *T_WIN)(void); T_WIN wn = (T_WIN)GetProcAddress(LoadLibraryA("WINMM.DLL"), "waveInGetNumDevs");
        if (!wn || wn() == 0) { LOG("    no waveIn device - capture part skipped\n"); goto loop; } }
    CHECK(SUCCEEDED(hr) && dev, "default capture endpoint: %08lx", hr);
    if (!dev) goto loop;
    hr = IMMDevice_Activate(dev, &kt_IID_AEV, CLSCTX_ALL, NULL, (void **)&epv);
    CHECK(SUCCEEDED(hr) && epv, "capture endpoint: IAudioEndpointVolume %08lx", hr);
    hr = IMMDevice_Activate(dev, &kt_IID_AC, CLSCTX_INPROC_SERVER, NULL, (void **)&cl);
    CHECK(SUCCEEDED(hr) && cl, "capture endpoint: IAudioClient %08lx", hr);
    if (!cl) goto loop;
    if (SUCCEEDED(IAudioClient_GetMixFormat(cl, &mix)) && mix) LOG("    capture mix format: %lu Hz, %u channels\n", mix->nSamplesPerSec, mix->nChannels);
    /* what Chrome asks for a microphone: 16-bit; here 16 kHz mono so the converter is used */
    f.wFormatTag = WAVE_FORMAT_PCM; f.nChannels = 1; f.nSamplesPerSec = 16000; f.wBitsPerSample = 16; f.nBlockAlign = 2; f.nAvgBytesPerSec = 32000; f.cbSize = 0;
    hr = IAudioClient_Initialize(cl, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_EVENTCALLBACK | AUDCLNT_STREAMFLAGS_NOPERSIST, 1000000, 0, &f, NULL);
    CHECK(SUCCEEDED(hr), "capture Initialize(16 kHz mono 16-bit, event) = %08lx", hr);
    if (FAILED(hr)) goto loop;
    ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK(SUCCEEDED(IAudioClient_SetEventHandle(cl, ev)), "capture SetEventHandle");
    CHECK(SUCCEEDED(IAudioClient_GetService(cl, &kt_IID_ACC, (void **)&cc)) && cc, "GetService(IAudioCaptureClient)");
    CHECK(SUCCEEDED(IAudioClient_GetService(cl, &kt_IID_SAV, (void **)&sv)) && sv, "GetService(ISimpleAudioVolume)");
    if (!cc) goto loop;
    hr = IAudioClient_Start(cl);
    CHECK(SUCCEEDED(hr), "capture Start = %08lx", hr);
    t0 = GetTickCount();
    while (GetTickCount() - t0 < 1500) {
        BYTE *d; UINT32 n; DWORD fl; UINT64 dp, qp;
        WaitForSingleObject(ev, 200);
        while (IAudioCaptureClient_GetBuffer(cc, &d, &n, &fl, &dp, &qp) == S_OK) { frames += n; packets++; IAudioCaptureClient_ReleaseBuffer(cc, n); }
    }
    ms = (GetTickCount() - t0);
    IAudioClient_Stop(cl);
    LOG("    captured %lu frames in %lu packets in %.0f ms (expected about %.0f)\n", frames, packets, ms, ms * 16.0);
    CHECK(frames > ms * 16.0 * 0.6 && frames < ms * 16.0 * 1.3, "microphone delivers 16 kHz (%lu frames in %.0f ms)", frames, ms);
loop:
    if (sv) { ISimpleAudioVolume_Release(sv); sv = NULL; }
    if (cc) { IAudioCaptureClient_Release(cc); cc = NULL; }
    if (cl) { IAudioClient_Release(cl); cl = NULL; }
    if (mix) { CoTaskMemFree(mix); mix = NULL; }
    /* endpoint loopback: render endpoint, LOOPBACK flag, polled */
    if (FAILED(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &rdev)) || !rdev) { LOG("    no render endpoint - loopback skipped\n"); goto out; }
    if (SUCCEEDED(IMMDevice_Activate(rdev, &kt_IID_AC, CLSCTX_INPROC_SERVER, NULL, (void **)&cl)) && cl && SUCCEEDED(IAudioClient_GetMixFormat(cl, &mix))) {
        double e;
        hr = IAudioClient_Initialize(cl, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_LOOPBACK, 1000000, 0, mix, NULL);
        CHECK(SUCCEEDED(hr), "render endpoint + LOOPBACK: Initialize = %08lx", hr);
        if (SUCCEEDED(hr)) {
            e = kt_tone_and_read(rdev, cl, 1200, &got);
            LOG("    loopback while a tone plays: %lu frames, level %.4f (mean square)\n", got, e);
            CHECK(got > mix->nSamplesPerSec / 2 && e > 0.005, "loopback hears the tone this process plays (%lu frames, level %.4f)", got, e);
        }
        IAudioClient_Release(cl); cl = NULL; CoTaskMemFree(mix); mix = NULL;
    }
    {   /* process loopback through MMDEVAPI.DLL #17: this process's tree -> hears it; all but this tree -> silence */
        typedef HRESULT (WINAPI *T_AAIA)(LPCWSTR, REFIID, PROPVARIANT *, void *, void **);
        HMODULE mm = LoadLibraryA("MMDEVAPI.DLL"); T_AAIA aaia = mm ? (T_AAIA)GetProcAddress(mm, (LPCSTR)17) : NULL; int mode;
        CHECK(aaia != NULL, "MMDEVAPI.DLL ordinal 17 (ActivateAudioInterfaceAsync) present");
        for (mode = 0; aaia && mode < 2; mode++) {
            DWORD prm[3]; PROPVARIANT pv; KT_AH h; void *op = NULL; double e;
            prm[0] = 1; prm[1] = GetCurrentProcessId(); prm[2] = mode;
            memset(&pv, 0, sizeof(pv)); pv.vt = VT_BLOB; pv.blob.cbSize = 12; pv.blob.pBlobData = (BYTE *)prm;
            h.vt = kt_ah_vt; h.ref = 1; h.done = CreateEventA(NULL, TRUE, FALSE, NULL); h.hr = E_FAIL; h.unk = NULL;
            hr = aaia(L"VAD\\Process_Loopback", &kt_IID_AC, &pv, &h, &op);
            CHECK(SUCCEEDED(hr) && WaitForSingleObject(h.done, 2000) == WAIT_OBJECT_0 && SUCCEEDED(h.hr) && h.unk,
                  "process loopback (%s this process): activated %08lx / %08lx", mode ? "excluding" : "including", hr, h.hr);
            if (h.unk) {
                IAudioClient *pl = NULL; WAVEFORMATEX pf;
                h.unk->lpVtbl->QueryInterface(h.unk, &kt_IID_AC, (void **)&pl); h.unk->lpVtbl->Release(h.unk);
                pf.wFormatTag = WAVE_FORMAT_IEEE_FLOAT; pf.nChannels = 2; pf.nSamplesPerSec = 48000; pf.wBitsPerSample = 32; pf.nBlockAlign = 8; pf.nAvgBytesPerSec = 384000; pf.cbSize = 0;
                if (pl && SUCCEEDED(IAudioClient_Initialize(pl, AUDCLNT_SHAREMODE_SHARED, 0, 1000000, 0, &pf, NULL))) {
                    e = kt_tone_and_read(rdev, pl, 1200, &got);
                    LOG("    process loopback %s this process: %lu frames at 48 kHz, level %.4f\n", mode ? "excluding" : "including", got, e);
                    if (!mode) CHECK(got > 24000 && e > 0.005, "process loopback including this process hears its tone (%lu, %.4f)", got, e);
                    else CHECK(got > 24000 && e < 0.0001, "process loopback excluding this process: silence (%lu, %.6f)", got, e);
                } else CHECK(0, "process loopback Initialize(48 kHz float)");
                if (pl) IAudioClient_Release(pl);
            }
            if (op) ((IUnknown *)op)->lpVtbl->Release((IUnknown *)op);
            CloseHandle(h.done);
        }
    }
out:
    if (epv) IAudioEndpointVolume_Release(epv);
    if (rdev) IMMDevice_Release(rdev);
    if (dev) IMMDevice_Release(dev);
    if (en) IMMDeviceEnumerator_Release(en);
    if (ev) CloseHandle(ev);
}

/* build 40: OpenGL as a program sees it (SoftGPU / any ICD): pixel format, legacy context, version strings,
 * WGL extensions, a 3.x context through wglCreateContextAttribsARB (what Chromium's ANGLE "gl" backend needs),
 * and a short clear+swap loop to tell a hardware path (VMware SVGA3D) from software rendering. Information only. */
typedef const unsigned char *(WINAPI *T_GLGS)(unsigned int);
typedef HGLRC (WINAPI *T_WCC)(HDC);
typedef BOOL (WINAPI *T_WMC)(HDC, HGLRC);
typedef BOOL (WINAPI *T_WDC)(HGLRC);
typedef PROC (WINAPI *T_WGPA)(LPCSTR);
typedef const char *(WINAPI *T_WGES)(HDC);
typedef HGLRC (WINAPI *T_WCCA)(HDC, HGLRC, const int *);
typedef void (WINAPI *T_GLCC)(float, float, float, float);
typedef void (WINAPI *T_GLC)(unsigned int);
typedef void (WINAPI *T_GLF)(void);
static LRESULT CALLBACK gl_wndproc(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcA(h, m, w, l); }
static void gl_info(T_GLGS gs, const char *what)
{
    const char *v = (const char *)gs(0x1F00), *r = (const char *)gs(0x1F01), *ver = (const char *)gs(0x1F02);
    LOG("    %s: vendor \"%s\", renderer \"%s\", version \"%s\"\n", what, v ? v : "?", r ? r : "?", ver ? ver : "?");
}
/* Direct3D 10/11 through WineD3D (Wine's Direct3D on OpenGL): which feature level it would offer on this OpenGL.
 * Mirrors the rules of Wine's dlls/wined3d (shader_glsl_get_shader_model, feature_level_from_caps): an extension
 * counts when the driver lists it or when the GL version includes it in core. Run on the current context.
 * Information only (nothing ships WineD3D yet); decides whether a WineD3D port is worth it on this machine. */
typedef void (WINAPI *T_GLGI)(unsigned int, int *);
typedef const unsigned char *(WINAPI *T_GLGSI)(unsigned int, unsigned int);
static const struct { const char *name, *alt; int core; } wd3d_ext[] = {   /* core: GL version * 10 that includes it */
    { "GL_ARB_vertex_shader", NULL, 20 },             /* 0 */
    { "GL_ARB_shader_texture_lod", NULL, 999 },       /* 1 */
    { "GL_EXT_gpu_shader4", NULL, 999 },              /* 2 */
    { "GL_ARB_occlusion_query", NULL, 15 },           /* 3 */
    { "GL_ARB_texture_mirror_clamp_to_edge", "GL_EXT_texture_mirror_clamp", 44 }, /* 4 */
    { "GL_EXT_blend_equation_separate", NULL, 20 },   /* 5 */
    { "GL_EXT_blend_func_separate", NULL, 14 },       /* 6 */
    { "GL_ARB_shader_bit_encoding", NULL, 33 },       /* 7  SM4 */
    { "GL_ARB_texture_swizzle", "GL_EXT_texture_swizzle", 33 },
    { "GL_EXT_shader_integer_mix", NULL, 45 },
    { "GL_ARB_polygon_offset_clamp", "GL_EXT_polygon_offset_clamp", 46 }, /* 10 FL10 gate */
    { "GL_ARB_sampler_objects", NULL, 33 },           /* 11 FL10 gate */
    { "GL_ARB_texture_cube_map_array", NULL, 40 },    /* 12 FL10_1 */
    { "GL_ARB_draw_buffers_blend", NULL, 40 },        /* 13 FL10_1 */
    { "GL_ARB_compute_shader", NULL, 43 },            /* 14 SM5 ... */
    { "GL_ARB_cull_distance", NULL, 45 },
    { "GL_ARB_derivative_control", NULL, 45 },
    { "GL_ARB_gpu_shader5", NULL, 40 },
    { "GL_ARB_shader_atomic_counters", NULL, 42 },
    { "GL_ARB_shader_image_load_store", NULL, 42 },
    { "GL_ARB_shader_image_size", NULL, 43 },
    { "GL_ARB_shading_language_packing", NULL, 42 },
    { "GL_ARB_tessellation_shader", NULL, 40 },
    { "GL_ARB_texture_gather", NULL, 40 },
    { "GL_ARB_transform_feedback3", NULL, 40 },       /* 24 ... SM5 */
    { "GL_ARB_draw_indirect", NULL, 40 },             /* 25 FL11 */
    { "GL_ARB_texture_compression_bptc", NULL, 42 },  /* 26 FL11 */
};
#define WD3D_N (sizeof(wd3d_ext) / sizeof(wd3d_ext[0]))
static int wd3d_listed(const char *all, const char *name)
{
    size_t n = strlen(name); const char *p = all;
    while (all && (p = strstr(p, name)) != NULL) {
        if ((p == all || p[-1] == ' ') && (p[n] == ' ' || p[n] == 0)) return 1;
        p += n;
    }
    return 0;
}
static void test_wined3d_level(HMODULE gl, T_WGPA wgpa, T_GLGS gs, const char *ctx)
{
    T_GLGI gi = (T_GLGI)(void *)GetProcAddress(gl, "glGetIntegerv");
    T_GLGSI gsi = (T_GLGSI)(void *)wgpa("glGetStringi");
    const char *ver = (const char *)gs(0x1F02), *sl = (const char *)gs(0x8B8C), *ex = (const char *)gs(0x1F03);
    char *all = NULL; int has[WD3D_N], glv = 0, slv = 0, maj = 0, mnr = 0, tex = 0, bufs = 1, sm, i, n = 0;
    const char *lvl; char miss[600]; size_t ml = 0;
    if (!gi || !ver) { LOG("    WineD3D prediction: no glGetIntegerv/version - skipped\n"); return; }
    if (sscanf(ver, "%d.%d", &maj, &mnr) == 2) glv = maj * 10 + mnr;
    if (sl && sscanf(sl, "%d.%d", &maj, &mnr) == 2) slv = maj * 100 + mnr;
    if (glv < 30 && slv > 130) slv = 130;
    if (ex) all = (char *)ex;
    else if (gsi) {   /* core profile: no GL_EXTENSIONS string, list them one by one */
        size_t len = 1, pos = 0; gi(0x821D, &n);
        for (i = 0; i < n; i++) { const char *e = (const char *)gsi(0x1F03, i); if (e) len += strlen(e) + 1; }
        all = (char *)HeapAlloc(GetProcessHeap(), 0, len);
        for (i = 0; all && i < n; i++) { const char *e = (const char *)gsi(0x1F03, i); if (e) { memcpy(all + pos, e, strlen(e)); pos += strlen(e); all[pos++] = ' '; } }
        if (all) all[pos] = 0;
    }
    for (i = 0; i < (int)WD3D_N; i++)
        has[i] = glv >= wd3d_ext[i].core || wd3d_listed(all, wd3d_ext[i].name) || (wd3d_ext[i].alt && wd3d_listed(all, wd3d_ext[i].alt));
    gi(0x0D33, &tex);                                   /* GL_MAX_TEXTURE_SIZE */
    if (glv >= 20 || wd3d_listed(all, "GL_ARB_draw_buffers")) gi(0x8824, &bufs);   /* GL_MAX_DRAW_BUFFERS */
    if (slv >= 150 && has[7] && has[8] && has[9]) {
        sm = 4;
        for (i = 14; i <= 24 && has[i]; i++) ;
        if (i > 24) sm = 5;
    } else sm = (slv >= 130 || has[2] || has[1]) ? 3 : 2;
    if (!has[0]) sm = 0;
    if (glv >= 32 && has[10] && has[11] && sm >= 5 && has[25] && has[26]) lvl = "11_1";
    else if (glv >= 32 && has[10] && has[11] && sm >= 4) lvl = (has[12] && has[13]) ? "10_1" : "10_0";
    else if (sm >= 3 && tex >= 4096 && bufs >= 4) lvl = "9_3";
    else if (sm >= 2) lvl = (has[3] && has[4] && has[5] && has[6]) ? "9_2" : "9_1";
    else lvl = "below 9_1";
    miss[0] = 0;
    for (i = 7; i < (int)WD3D_N; i++) if (!has[i] && ml + strlen(wd3d_ext[i].name) + 2 < sizeof(miss)) {
        ml += wsprintfA(miss + ml, " %s", wd3d_ext[i].name + 3);
    }
    LOG("    WineD3D prediction (%s): GL %d.%d, GLSL %d.%02d, shader model %d, max texture %d, draw buffers %d -> Direct3D feature level %s\n",
        ctx, glv / 10, glv % 10, slv / 100, slv % 100, sm, tex, bufs, lvl);
    LOG("    WineD3D: missing for 10_0..11_1:%s\n", miss[0] ? miss : " nothing");
    if (all && all != ex) HeapFree(GetProcessHeap(), 0, all);
}

static void test_opengl(void)
{
    HMODULE gl = LoadLibraryA("OPENGL32.DLL");
    WNDCLASSA wc; HWND w; HDC dc; PIXELFORMATDESCRIPTOR pfd; int pf; HGLRC rc = NULL, rc3 = NULL;
    T_WCC wcc; T_WMC wmc; T_WDC wdc; T_WGPA wgpa; T_GLGS gs;
    LOG("[OpenGL]\n");
    if (!gl) { LOG("    OPENGL32.DLL not loadable (error %lu) - skipped\n", GetLastError()); return; }
    wcc = (T_WCC)(void *)GetProcAddress(gl, "wglCreateContext"); wmc = (T_WMC)(void *)GetProcAddress(gl, "wglMakeCurrent");
    wdc = (T_WDC)(void *)GetProcAddress(gl, "wglDeleteContext"); wgpa = (T_WGPA)(void *)GetProcAddress(gl, "wglGetProcAddress");
    gs = (T_GLGS)(void *)GetProcAddress(gl, "glGetString");
    if (!wcc || !wmc || !wdc || !wgpa || !gs) { LOG("    OPENGL32.DLL lacks wgl/gl entry points - skipped\n"); return; }
    memset(&wc, 0, sizeof(wc)); wc.lpfnWndProc = gl_wndproc; wc.hInstance = GetModuleHandleA(NULL); wc.lpszClassName = "KexGlTest";
    RegisterClassA(&wc);
    w = CreateWindowA("KexGlTest", "kextest OpenGL", WS_POPUP | WS_VISIBLE, 0, 0, 256, 256, NULL, NULL, wc.hInstance, NULL);
    dc = w ? GetDC(w) : NULL;
    if (!dc) { LOG("    no window/DC - skipped\n"); return; }
    memset(&pfd, 0, sizeof(pfd)); pfd.nSize = sizeof(pfd); pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER; pfd.iPixelType = PFD_TYPE_RGBA;
    pfd.cColorBits = 32; pfd.cDepthBits = 24; pfd.cStencilBits = 8; pfd.iLayerType = PFD_MAIN_PLANE;
    pf = ChoosePixelFormat(dc, &pfd);
    CHECK(pf > 0 && SetPixelFormat(dc, pf, &pfd), "OpenGL pixel format (ChoosePixelFormat %d, error %lu)", pf, GetLastError());
    if (pf > 0) {
        PIXELFORMATDESCRIPTOR d; DescribePixelFormat(dc, pf, sizeof(d), &d);
        LOG("    pixel format %d: color %u, depth %u, stencil %u, flags %08lx%s\n", pf, d.cColorBits, d.cDepthBits, d.cStencilBits, d.dwFlags,
            (d.dwFlags & PFD_GENERIC_FORMAT) ? " (GENERIC = Microsoft software OpenGL)" : " (ICD)");
    }
    rc = wcc(dc);
    CHECK(rc && wmc(dc, rc), "wglCreateContext + wglMakeCurrent (error %lu)", GetLastError());
    if (!rc) goto out;
    gl_info(gs, "legacy context");
    {
        T_WGES ges = (T_WGES)(void *)wgpa("wglGetExtensionsStringARB");
        const char *ex = ges ? ges(dc) : NULL, *glx = (const char *)gs(0x1F03);
        LOG("    WGL extensions: %s\n", ex ? ex : "(wglGetExtensionsStringARB missing)");
        LOG("    GL extensions: %u characters\n", glx ? (unsigned)strlen(glx) : 0);
    }
    {
        T_WCCA cca = (T_WCCA)(void *)wgpa("wglCreateContextAttribsARB");
        static const int core33[] = { 0x2091, 3, 0x2092, 3, 0x9126, 1, 0 };          /* 3.3 core */
        static const int compat32[] = { 0x2091, 3, 0x2092, 2, 0x9126, 2, 0 };        /* 3.2 compatibility */
        LOG("    wglCreateContextAttribsARB: %s\n", cca ? "present" : "MISSING (ANGLE's GL backend needs it)");
        if (cca) {
            const char *how = "3.3 core";
            rc3 = cca(dc, NULL, core33);
            if (!rc3) { how = "3.2 compatibility"; rc3 = cca(dc, NULL, compat32); }
            if (rc3 && wmc(dc, rc3)) { gl_info(gs, how); test_wined3d_level(gl, wgpa, gs, how); }
            else LOG("    no 3.x context (error %lu)\n", GetLastError());
        }
        if (!rc3) test_wined3d_level(gl, wgpa, gs, "legacy context");
    }
    {   /* 120 frames of clear + SwapBuffers on a 256x256 window */
        T_GLCC cc = (T_GLCC)(void *)GetProcAddress(gl, "glClearColor"); T_GLC clr = (T_GLC)(void *)GetProcAddress(gl, "glClear");
        T_GLF fin = (T_GLF)(void *)GetProcAddress(gl, "glFinish");
        if (cc && clr && fin) {
            DWORD t0 = GetTickCount(), t; int i;
            for (i = 0; i < 120; i++) { cc((float)(i & 1), 0.3f, 0.6f, 1.0f); clr(0x4000); SwapBuffers(dc); }
            fin(); t = GetTickCount() - t0;
            LOG("    120 clear+swap frames (256x256): %lu ms (%lu fps)\n", t, t ? 120000 / t : 0);
        }
    }
out:
    wmc(NULL, NULL);
    if (rc3) wdc(rc3);
    if (rc) wdc(rc);
    ReleaseDC(w, dc); DestroyWindow(w);
}

/* build 41: how fast a full frame reaches the screen - the 2D path every program uses today (Chromium's software
 * compositor: a DIB section BitBlt'ed to the window, or SetDIBitsToDevice / StretchDIBits) against the OpenGL path
 * (upload the frame as a texture, draw it, SwapBuffers - what GPU compositing does). 800x600, 32 bpp. Run once with
 * VMware "Accelerate 3D graphics" off and once on to see what each costs. Information only. */
typedef void (WINAPI *T_GLGT)(int, unsigned int *);
typedef void (WINAPI *T_GLBT)(unsigned int, unsigned int);
typedef void (WINAPI *T_GLTPI)(unsigned int, unsigned int, int);
typedef void (WINAPI *T_GLTI)(unsigned int, int, int, int, int, int, unsigned int, unsigned int, const void *);
typedef void (WINAPI *T_GLTSI)(unsigned int, int, int, int, int, int, unsigned int, unsigned int, const void *);
typedef void (WINAPI *T_GLE)(unsigned int);
typedef void (WINAPI *T_GL2F)(float, float);
typedef void (WINAPI *T_GLVP)(int, int, int, int);
typedef void (WINAPI *T_GLRP)(int, int, int, int, unsigned int, unsigned int, void *);
typedef unsigned int (WINAPI *T_GLGE)(void);
#define BW 800
#define BH 600
static void pump(void) { MSG m; while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m); }
static void bench_line(const char *what, int frames, DWORD ms)
{
    DWORD mbs = ms ? (DWORD)((unsigned __int64)frames * BW * BH * 4 / 1024 * 1000 / 1024 / ms) : 0;
    LOG("    %-44s %3d frames in %5lu ms = %4lu fps (%lu MB/s)\n", what, frames, ms, ms ? (DWORD)(frames * 1000UL / ms) : 0, mbs);
}
static void test_draw_speed(void)
{
    WNDCLASSA wc; HWND w; HDC dc, mdc; BITMAPINFO bi; void *bits = NULL; HBITMAP dib, old; DWORD *px, t0; int i, y;
    LOG("[drawing speed]\n");
    memset(&wc, 0, sizeof(wc)); wc.lpfnWndProc = gl_wndproc; wc.hInstance = GetModuleHandleA(NULL); wc.lpszClassName = "KexDrawTest";
    RegisterClassA(&wc);
    {
        HDC sdc = GetDC(NULL);
        LOG("    screen %dx%d, %d bits per pixel\n", GetDeviceCaps(sdc, HORZRES), GetDeviceCaps(sdc, VERTRES), GetDeviceCaps(sdc, BITSPIXEL) * GetDeviceCaps(sdc, PLANES));
        ReleaseDC(NULL, sdc);
    }
    /* --- 2D (GDI) */
    w = CreateWindowA("KexDrawTest", "kextest 2D", WS_POPUP | WS_VISIBLE, 0, 0, BW, BH, NULL, NULL, wc.hInstance, NULL);
    dc = w ? GetDC(w) : NULL;
    if (!dc) { LOG("    no window - skipped\n"); return; }
    pump();
    memset(&bi, 0, sizeof(bi)); bi.bmiHeader.biSize = sizeof(bi.bmiHeader); bi.bmiHeader.biWidth = BW; bi.bmiHeader.biHeight = -BH;
    bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32; bi.bmiHeader.biCompression = BI_RGB;
    dib = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    mdc = CreateCompatibleDC(dc);
    if (!dib || !mdc || !bits) { LOG("    no DIB section - skipped\n"); goto out2d; }
    old = (HBITMAP)SelectObject(mdc, dib);
    px = (DWORD *)bits;
    for (y = 0; y < BH; y++) for (i = 0; i < BW; i++) px[y * BW + i] = (DWORD)((i * 255 / BW) << 16 | (y * 255 / BH) << 8 | 0x40);
    t0 = GetTickCount();
    for (i = 0; i < 60; i++) { px[(i * 7 % BH) * BW] ^= 0xFFFFFF; BitBlt(dc, 0, 0, BW, BH, mdc, 0, 0, SRCCOPY); GdiFlush(); }
    bench_line("2D: DIB section -> window (BitBlt)", 60, GetTickCount() - t0);
    t0 = GetTickCount();
    for (i = 0; i < 60; i++) { px[(i * 7 % BH) * BW] ^= 0xFFFFFF; SetDIBitsToDevice(dc, 0, 0, BW, BH, 0, 0, 0, BH, bits, &bi, DIB_RGB_COLORS); GdiFlush(); }
    bench_line("2D: memory -> window (SetDIBitsToDevice)", 60, GetTickCount() - t0);
    t0 = GetTickCount();
    for (i = 0; i < 60; i++) { px[(i * 7 % BH) * BW] ^= 0xFFFFFF; StretchDIBits(dc, 0, 0, BW, BH, 0, 0, BW, BH, bits, &bi, DIB_RGB_COLORS, SRCCOPY); GdiFlush(); }
    bench_line("2D: memory -> window (StretchDIBits 1:1)", 60, GetTickCount() - t0);
    t0 = GetTickCount();
    for (i = 0; i < 60; i++) { BitBlt(mdc, 0, 0, BW, BH, dc, 0, 0, SRCCOPY); GdiFlush(); }
    bench_line("2D: window -> memory (BitBlt, read back)", 60, GetTickCount() - t0);
    SelectObject(mdc, old);
out2d:
    if (mdc) DeleteDC(mdc);
    if (dib) DeleteObject(dib);
    ReleaseDC(w, dc); DestroyWindow(w);

    /* --- OpenGL: texture upload + textured quad + SwapBuffers */
    {
        HMODULE gl = LoadLibraryA("OPENGL32.DLL");
        PIXELFORMATDESCRIPTOR pfd; int pf; HGLRC rc = NULL; unsigned int tex = 0; DWORD *buf;
        T_WCC wcc; T_WMC wmc; T_WDC wdc; T_GLGT gt; T_GLBT bt; T_GLTPI tpi; T_GLTI ti; T_GLTSI tsi; T_GLE en, beg; T_GLF end, fin;
        T_GL2F tc, vx; T_GLVP vp; T_GLRP rp; T_GLGE ge;
        if (!gl) { LOG("    OpenGL: OPENGL32.DLL not loadable - skipped\n"); return; }
        wcc = (T_WCC)(void *)GetProcAddress(gl, "wglCreateContext"); wmc = (T_WMC)(void *)GetProcAddress(gl, "wglMakeCurrent");
        wdc = (T_WDC)(void *)GetProcAddress(gl, "wglDeleteContext");
        gt = (T_GLGT)(void *)GetProcAddress(gl, "glGenTextures"); bt = (T_GLBT)(void *)GetProcAddress(gl, "glBindTexture");
        tpi = (T_GLTPI)(void *)GetProcAddress(gl, "glTexParameteri"); ti = (T_GLTI)(void *)GetProcAddress(gl, "glTexImage2D");
        tsi = (T_GLTSI)(void *)GetProcAddress(gl, "glTexSubImage2D"); en = (T_GLE)(void *)GetProcAddress(gl, "glEnable");
        beg = (T_GLE)(void *)GetProcAddress(gl, "glBegin"); end = (T_GLF)(void *)GetProcAddress(gl, "glEnd");
        fin = (T_GLF)(void *)GetProcAddress(gl, "glFinish"); tc = (T_GL2F)(void *)GetProcAddress(gl, "glTexCoord2f");
        vx = (T_GL2F)(void *)GetProcAddress(gl, "glVertex2f"); vp = (T_GLVP)(void *)GetProcAddress(gl, "glViewport");
        rp = (T_GLRP)(void *)GetProcAddress(gl, "glReadPixels"); ge = (T_GLGE)(void *)GetProcAddress(gl, "glGetError");
        if (!wcc || !wmc || !wdc || !gt || !bt || !tpi || !ti || !tsi || !en || !beg || !end || !fin || !tc || !vx || !vp || !rp || !ge) {
            LOG("    OpenGL: entry points missing - skipped\n"); return;
        }
        if (!(buf = (DWORD *)malloc(BW * BH * 4))) return;
        for (y = 0; y < BH; y++) for (i = 0; i < BW; i++) buf[y * BW + i] = 0xFF000000u | (DWORD)((i * 255 / BW) << 16 | (y * 255 / BH) << 8 | 0x40);
        w = CreateWindowA("KexDrawTest", "kextest GL", WS_POPUP | WS_VISIBLE, 0, 0, BW, BH, NULL, NULL, wc.hInstance, NULL);
        dc = w ? GetDC(w) : NULL;
        if (!dc) { free(buf); return; }
        pump();
        memset(&pfd, 0, sizeof(pfd)); pfd.nSize = sizeof(pfd); pfd.nVersion = 1;
        pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER; pfd.iPixelType = PFD_TYPE_RGBA; pfd.cColorBits = 32;
        pf = ChoosePixelFormat(dc, &pfd);
        if (pf > 0 && SetPixelFormat(dc, pf, &pfd) && (rc = wcc(dc)) != NULL && wmc(dc, rc)) {
            unsigned char c[4] = {0, 0, 0, 0}; unsigned int err; int npot, tw = BW, th = BH; float su = 1, sv = 1;
            {   /* build 207: an 800x600 texture needs GL 2.0 or ARB_texture_non_power_of_two - an ATI GL 1.3 driver on
                 * real hardware answers GL_INVALID_VALUE. Then: a 1024x1024 texture, filled in its corner. */
                T_GLGS gs = (T_GLGS)(void *)GetProcAddress(gl, "glGetString");
                const char *ver = gs ? (const char *)gs(0x1F02) : NULL, *ext = gs ? (const char *)gs(0x1F03) : NULL;
                npot = (ver && ver[0] >= '2' && ver[0] <= '9') || (ext && strstr(ext, "GL_ARB_texture_non_power_of_two"));
                if (!npot) { tw = th = 1024; su = (float)BW / tw; sv = (float)BH / th; }
                LOG("    OpenGL %s: texture %dx%d (%s)\n", ver ? ver : "?", tw, th, npot ? "any size" : "powers of two only");
            }
            vp(0, 0, BW, BH);
            gt(1, &tex); bt(0x0DE1, tex);
            tpi(0x0DE1, 0x2801, 0x2600); tpi(0x0DE1, 0x2800, 0x2600);       /* MIN/MAG filter NEAREST */
            ti(0x0DE1, 0, 0x8058 /* RGBA8 */, tw, th, 0, 0x80E1 /* BGRA */, 0x1401, npot ? buf : NULL);
            if (!npot) tsi(0x0DE1, 0, 0, 0, BW, BH, 0x80E1, 0x1401, buf);
            en(0x0DE1);
#define QUAD() do { beg(7 /* GL_QUADS */); tc(0, sv); vx(-1, -1); tc(su, sv); vx(1, -1); tc(su, 0); vx(1, 1); tc(0, 0); vx(-1, 1); end(); } while (0)
            QUAD(); fin();
            rp(BW / 2, BH / 2, 1, 1, 0x80E1, 0x1401, c);
            err = ge();
            LOG("    OpenGL: frame drawn as a texture, centre pixel %02x%02x%02x (expected about %02x%02x%02x), GL error %u\n",
                c[2], c[1], c[0], 0x7f, 0x7f, 0x40, err);
            {   /* build 153: OpenGL 1.x (Windows 98's own "GDI Generic" - what a 486/Pentium VM gets when the SoftGPU Mesa
                 * driver cannot run) has no non-power-of-two textures: GL_INVALID_VALUE (1281) is that driver's answer */
                T_GLGS gs = (T_GLGS)(void *)GetProcAddress(gl, "glGetString");
                const unsigned char *ver = gs ? gs(0x1F02 /* GL_VERSION */) : NULL;
                if (err == 0x0501 && ver && ver[0] == '1' && ver[1] == '.')
                    LOG("    (OpenGL %s has no non-power-of-two textures - texture check skipped)\n", (const char *)ver);
                else CHECK(err == 0, "OpenGL texture upload + draw without a GL error (%u)", err);
            }
            t0 = GetTickCount();
            for (i = 0; i < 60; i++) { QUAD(); SwapBuffers(dc); }
            fin();
            bench_line("GL: draw the same texture + SwapBuffers", 60, GetTickCount() - t0);
            t0 = GetTickCount();
            for (i = 0; i < 60; i++) { buf[(i * 7 % BH) * BW] ^= 0xFFFFFF; tsi(0x0DE1, 0, 0, 0, BW, BH, 0x80E1, 0x1401, buf); QUAD(); SwapBuffers(dc); }
            fin();
            bench_line("GL: upload whole frame + draw + SwapBuffers", 60, GetTickCount() - t0);
            t0 = GetTickCount();
            for (i = 0; i < 60; i++) { buf[(i * 7 % BH) * BW] ^= 0xFFFFFF; tsi(0x0DE1, 0, 0, i * 7 % BH, BW, 1, 0x80E1, 0x1401, buf + (i * 7 % BH) * BW); QUAD(); SwapBuffers(dc); }
            fin();
            bench_line("GL: upload 1 row + draw + SwapBuffers", 60, GetTickCount() - t0);
            t0 = GetTickCount();
            for (i = 0; i < 20; i++) rp(0, 0, BW, BH, 0x80E1, 0x1401, buf);
            bench_line("GL: read the frame back (glReadPixels)", 20, GetTickCount() - t0);
#undef QUAD
        } else LOG("    OpenGL: no context on the 800x600 window (error %lu) - skipped\n", GetLastError());
        wmc(NULL, NULL);
        if (rc) wdc(rc);
        ReleaseDC(w, dc); DestroyWindow(w); free(buf);
    }
}

/* build 45: a "sheet of glass" OpenGL window (DwmExtendFrameIntoClientArea all -1, as Chromium's menus with GPU
 * compositing) gets shaped from its alpha at SwapBuffers: left half transparent -> window region = right half. */
/* build 50: delete-on-close by handle (Chromium downloads/cache) and the path of a handle */
/* build 58: IFileSaveDialog / IFileOpenDialog from kexnt (Chrome's Save As), SHCreateItemFromParsingName.
 * Only the object is tested (no dialog is shown). */
/* build 59: Chromium saw "critical" memory pressure all the time (Windows 98 counts the disk cache as used) */
/* build 106: everything needed to name the owner of the big RAM blocks of the shared arena, without guessing:
 * machine/VM, display adapter and its driver, SoftGPU/vmdisp9x settings, static and loaded VxDs, running programs,
 * per block: physically contiguous or not, its first bytes, and every DWORD in the system arena (VxD memory, via
 * KEXALIAS.VXD 6) or in the shared arena that points into it - the owner keeps such a pointer. */
static DWORD g_memblk[8][2]; static int g_nbig;
#include <tlhelp32.h>
static void reg_dump(HKEY root, const char *path, int depth, const char *indent)
{
    HKEY k; DWORD i; char ind[32];
    if (RegOpenKeyExA(root, path, 0, KEY_READ, &k) != ERROR_SUCCESS) return;
    LOG("%s[%s]\n", indent, path);
    for (i = 0; i < 64; i++) {
        char n[128]; BYTE v[260]; DWORD nl = sizeof(n), vl = sizeof(v) - 2, t;
        LONG r = RegEnumValueA(k, i, n, &nl, NULL, &t, v, &vl);
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r != ERROR_SUCCESS) continue;
        if (t == REG_SZ || t == REG_EXPAND_SZ) { v[vl < sizeof(v) - 1 ? vl : sizeof(v) - 1] = 0; LOG("%s  %s = \"%s\"\n", indent, n[0] ? n : "(default)", (char *)v); }
        else if (vl == 4) LOG("%s  %s = %lu (0x%lx)\n", indent, n, *(DWORD *)v, *(DWORD *)v);
        else { DWORD j; LOG("%s  %s = (%lu bytes)", indent, n, vl); for (j = 0; j < vl && j < 16; j++) LOG(" %02x", v[j]); LOG("\n"); }
    }
    if (depth > 0) {
        lstrcpynA(ind, indent, 28); lstrcatA(ind, "  ");
        for (i = 0; i < 48; i++) {
            char sub[128], full[400]; DWORD sl = sizeof(sub); FILETIME ft;
            if (RegEnumKeyExA(k, i, sub, &sl, NULL, NULL, NULL, &ft) != ERROR_SUCCESS) break;
            if (lstrlenA(path) + lstrlenA(sub) + 2 >= (int)sizeof(full)) continue;
            lstrcpyA(full, path); lstrcatA(full, "\\"); lstrcatA(full, sub);
            reg_dump(root, full, depth - 1, ind);
        }
    }
    RegCloseKey(k);
}
typedef struct { DWORD ddb, ctl; char name[9]; } VXDI;
static VXDI g_vx[512]; static int g_nvx;
static const char *near_vxd(DWORD a, DWORD *dist)
{
    int i, best = -1; DWORD bd = 0xFFFFFFFF;
    for (i = 0; i < g_nvx; i++) {
        DWORD c[2]; int j; c[0] = g_vx[i].ddb; c[1] = g_vx[i].ctl;
        for (j = 0; j < 2; j++) if (c[j] && c[j] <= a && a - c[j] < bd) { bd = a - c[j]; best = i; }
    }
    *dist = bd;
    return best >= 0 && bd < (1u << 20) ? g_vx[best].name : "(none within 1 MB - VMM/heap memory)";
}
static void who_owns(DWORD total_phys)
{
    HANDLE d = CreateFileA("\\\\.\\KEXALIAS.VXD", 0, 0, NULL, 0, 0, NULL), sn;
    DWORD ver = 0, got = 0, i; int b;
    LOG("[who holds the memory]\n");
    {   unsigned int r[4] = { 0 }; char vend[13] = { 0 };
        cpu486_cpuid(1, 0, r);                                 /* zeros on a 486 without CPUID */
        if (r[2] & 0x80000000u) {
            cpu486_cpuid(0x40000000, 0, r);
            memcpy(vend, &r[1], 4); memcpy(vend + 4, &r[2], 4); memcpy(vend + 8, &r[3], 4);
            LOG("    hypervisor (CPUID 40000000h): \"%s\"\n", vend);
        } else LOG("    CPUID says: no hypervisor bit\n");
    }
    LOG("    display adapter and driver (registry):\n");
    reg_dump(HKEY_LOCAL_MACHINE, "System\\CurrentControlSet\\Services\\Class\\Display", 2, "      ");
    LOG("    PCI devices:\n");
    {   HKEY k; if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Enum\\PCI", 0, KEY_READ, &k) == ERROR_SUCCESS) {
            for (i = 0; i < 64; i++) {
                char sub[128], path[300], inst[128], desc[200]; DWORD sl = sizeof(sub), il = sizeof(inst), dl = sizeof(desc), t; FILETIME ft; HKEY k2, k3;
                if (RegEnumKeyExA(k, i, sub, &sl, NULL, NULL, NULL, &ft) != ERROR_SUCCESS) break;
                desc[0] = 0;
                wsprintfA(path, "Enum\\PCI\\%s", sub);
                if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &k2) == ERROR_SUCCESS) {
                    if (RegEnumKeyExA(k2, 0, inst, &il, NULL, NULL, NULL, &ft) == ERROR_SUCCESS && RegOpenKeyExA(k2, inst, 0, KEY_READ, &k3) == ERROR_SUCCESS) {
                        if (RegQueryValueExA(k3, "DeviceDesc", NULL, &t, (BYTE *)desc, &dl) != ERROR_SUCCESS) desc[0] = 0;
                        RegCloseKey(k3);
                    }
                    RegCloseKey(k2);
                }
                LOG("      %s  \"%s\"\n", sub, desc);
            }
            RegCloseKey(k);
        } }
    LOG("    display/3D driver settings (registry):\n");
    reg_dump(HKEY_LOCAL_MACHINE, "Software\\VMWSVGA", 2, "      ");
    reg_dump(HKEY_LOCAL_MACHINE, "Software\\vmdisp9x", 2, "      ");
    reg_dump(HKEY_LOCAL_MACHINE, "Software\\SoftGPU", 2, "      ");
    reg_dump(HKEY_LOCAL_MACHINE, "Software\\VBox", 1, "      ");
    LOG("    VxDs started from the registry (Services\\VxD, StaticVxD):\n");
    {   HKEY k; if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "System\\CurrentControlSet\\Services\\VxD", 0, KEY_READ, &k) == ERROR_SUCCESS) {
            for (i = 0; i < 200; i++) {
                char sub[128], v[260]; DWORD sl = sizeof(sub), vl = sizeof(v), t; FILETIME ft; HKEY k2;
                if (RegEnumKeyExA(k, i, sub, &sl, NULL, NULL, NULL, &ft) != ERROR_SUCCESS) break;
                if (RegOpenKeyExA(k, sub, 0, KEY_READ, &k2) != ERROR_SUCCESS) continue;
                if (RegQueryValueExA(k2, "StaticVxD", NULL, &t, (BYTE *)v, &vl) == ERROR_SUCCESS) LOG("      %-12s %s\n", sub, v);
                RegCloseKey(k2);
            }
            RegCloseKey(k);
        } }
    if (d != INVALID_HANDLE_VALUE) DeviceIoControl(d, 3, NULL, 0, &ver, 4, &got, NULL);
    if (ver >= 6) {
        static DWORD buf[4 + 512 * 6];
        if (DeviceIoControl(d, 5, NULL, 0, buf, sizeof(buf), &got, NULL)) {
            DWORD n = buf[0], *o = buf + 1;
            LOG("    VxDs loaded now (%lu; DDB, control procedure, init order, device id):\n", n);
            for (i = 0; i < n && g_nvx < 512; i++, o += 6) {
                VXDI *v = &g_vx[g_nvx++];
                v->ddb = o[0]; v->ctl = o[3]; memcpy(v->name, &o[1], 8); v->name[8] = 0;
                { int j; for (j = 7; j >= 0 && (v->name[j] == ' ' || !v->name[j]); j--) v->name[j] = 0; for (j = 0; v->name[j]; j++) if (v->name[j] < 32 || v->name[j] > 126) v->name[j] = '?'; }
                LOG("      %-8s DDB %08lx  control %08lx  order %08lx  id %04lx\n", v->name, o[0], o[3], o[4], o[5]);
            }
        } else LOG("    VxD list: KEXALIAS.VXD refused (error %lu)\n", GetLastError());
    } else LOG("    VxD list / pointer search need KEXALIAS.VXD 6 (loaded: %lu) - did KEXSETUP + restart run?\n", ver);
    LOG("    programs running now:\n");
    sn = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (sn != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32 pe; pe.dwSize = sizeof(pe);
        if (Process32First(sn, &pe)) do { LOG("      %08lx  threads %2lu  %s\n", pe.th32ProcessID, pe.cntThreads, pe.szExeFile); pe.dwSize = sizeof(pe); } while (Process32Next(sn, &pe));
        CloseHandle(sn);
    }
    for (b = 0; b < g_nbig; b++) {
        DWORD base = g_memblk[b][0], size = g_memblk[b][1], runs = 0, prev = 0, np = 0, pg, first = 0, last = 0;
        LOG("    block %08lx (%lu MB):\n", base, size >> 20);
        if (ver >= 5) {
            for (pg = 0; pg < size >> 12; pg += 64) {
                DWORD in[2], pt[64], k, cnt = (size >> 12) - pg < 64 ? (size >> 12) - pg : 64;
                in[0] = base + (pg << 12); in[1] = cnt;
                if (!DeviceIoControl(d, 4, in, 8, pt, cnt * 4, &got, NULL)) break;
                for (k = 0; k < cnt; k++) {
                    DWORD ph = pt[k] & 0xFFFFF000UL;
                    if (!(pt[k] & 1)) { np++; prev = 0; continue; }
                    if (!first) first = ph;
                    if (!prev || ph != prev + 0x1000) runs++;
                    prev = ph; last = ph;
                }
            }
            LOG("      physical pages: %lu separate run(s)%s, %lu not present, physical %08lx ... %08lx\n", runs,
                runs == 1 ? " = ONE physically contiguous block (allocated in one piece, typical of a driver buffer)" : "", np, first, last);
        }
        if (!IsBadReadPtr((void *)(ULONG_PTR)base, 4096)) {
            BYTE *p = (BYTE *)(ULONG_PTR)base; int j, run = 0; char str[80];
            LOG("      first bytes:"); for (j = 0; j < 64; j++) LOG("%s%02x", (j % 16) ? " " : "\n        ", p[j]); LOG("\n");
            LOG("      text in its first 64 KB:");
            for (j = 0; j < 65536 && !IsBadReadPtr(p + j, 1); j++) {
                if (p[j] >= 32 && p[j] < 127) { if (run < 79) str[run] = (char)p[j]; run++; }
                else { if (run >= 6) { str[run < 79 ? run : 79] = 0; LOG(" \"%s\"", str); } run = 0; }
            }
            LOG("\n");
        }
        if (ver >= 6) {   /* build 107: exact values only - the block's own address, the addresses in its header,
                           * its first physical address (what a driver gives the virtual GPU) */
            DWORD vals[6], nv = 0, v, a, j; static DWORD out[2 + 128];
            vals[nv++] = base;
            if (!IsBadReadPtr((void *)(ULONG_PTR)base, 8)) { vals[nv++] = ((DWORD *)(ULONG_PTR)base)[0]; vals[nv++] = ((DWORD *)(ULONG_PTR)base)[1]; }
            {   DWORD in[2], pt = 0; in[0] = base; in[1] = 1;
                if (DeviceIoControl(d, 4, in, 8, &pt, 4, &got, NULL) && (pt & 1)) { vals[nv++] = pt & 0xFFFFF000UL; vals[nv++] = (pt & 0xFFFFF000UL) >> 12; } }
            for (v = 0; v < nv; v++) {
                DWORD hits = 0;
                if (!vals[v]) continue;
                for (j = 0; j < v; j++) if (vals[j] == vals[v]) break;
                if (j < v) continue;
                LOG("      exact value %08lx stored at:\n", vals[v]);
                for (a = 0xC0000000UL; a >= 0xC0000000UL; a += 0x04000000UL) {
                    DWORD in[5]; in[0] = vals[v]; in[1] = vals[v] + 1; in[2] = a; in[3] = a >= 0xFC000000UL ? 0xFFFFF000UL : a + 0x04000000UL; in[4] = total_phys + (16u << 20);
                    if (DeviceIoControl(d, 6, in, 20, out, sizeof(out), &got, NULL))
                        for (i = 0; i < out[1] && i < 64; i++, hits++) if (hits < 24) {
                            DWORD dist; const char *nm = near_vxd(out[2 + i * 2], &dist);
                            LOG("        %08lx  (VxD with its DDB/code just below: %s, %lu KB further)\n", out[2 + i * 2], nm, dist >> 10);
                        }
                    if (a >= 0xFC000000UL) break;
                }
                for (a = 0x80000000UL; a < 0xC0000000UL; ) {
                    MEMORY_BASIC_INFORMATION m; DWORD next, x;
                    if (!VirtualQuery((LPCVOID)(ULONG_PTR)a, &m, sizeof(m)) || !m.RegionSize) break;
                    next = a + (DWORD)m.RegionSize;
                    if (m.State == MEM_COMMIT && !(m.Protect & (PAGE_NOACCESS | PAGE_GUARD)) && m.RegionSize <= (64u << 20))
                        for (x = a; x < next; x += 4096) {
                            DWORD *q = (DWORD *)(ULONG_PTR)x, k;
                            if (IsBadReadPtr(q, 4096)) continue;
                            for (k = 0; k < 1024; k++) if (q[k] == vals[v] && (DWORD *)&vals[v] != q + k) {
                                if (hits < 24) LOG("        %08lx  (shared arena, region %08lx)\n", x + k * 4, (DWORD)(ULONG_PTR)m.AllocationBase);
                                hits++;
                            }
                        }
                    if (next <= a) break;
                    a = next;
                }
                LOG("        %lu place(s)\n", hits);
            }
        }
        if (0) {
            DWORD a, total_hits = 0, pages = 0;
            static DWORD out[2 + 128];
            LOG("      pointers into it from Windows' system area (VxDs):\n");
            for (a = 0xC0000000UL; a >= 0xC0000000UL && a < 0xFFFFF000UL; a += 0x04000000UL) {
                DWORD in[5]; in[0] = base; in[1] = base + size; in[2] = a; in[3] = a >= 0xFC000000UL ? 0xFFFFF000UL : a + 0x04000000UL; in[4] = total_phys + (16u << 20);
                if (!DeviceIoControl(d, 6, in, 20, out, sizeof(out), &got, NULL)) { LOG("        %08lx: refused (%lu)\n", a, GetLastError()); continue; }
                pages += out[0];
                for (i = 0; i < out[1] && i < 64 && total_hits + i < 40; i++) {
                    DWORD dist; const char *nm = near_vxd(out[2 + i * 2], &dist);
                    LOG("        at %08lx value %08lx  (nearest VxD below: %s, %lu KB further)\n", out[2 + i * 2], out[3 + i * 2], nm, dist >> 10);
                }
                total_hits += out[1];
                if (a + 0x04000000UL < a) break;
            }
            LOG("        %lu pointer(s) found in %lu MB of system memory read\n", total_hits, pages >> 8);
        }
        if (0) {   DWORD a, hits = 0;
            LOG("      pointers into it from the shared arena (16-bit Windows, shared DLL data, other blocks):\n");
            for (a = 0x80000000UL; a < 0xC0000000UL; ) {
                MEMORY_BASIC_INFORMATION m; DWORD next, x;
                if (!VirtualQuery((LPCVOID)(ULONG_PTR)a, &m, sizeof(m)) || !m.RegionSize) break;
                next = a + (DWORD)m.RegionSize;
                if (m.State == MEM_COMMIT && !(a >= base && a < base + size) && !(m.Protect & (PAGE_NOACCESS | PAGE_GUARD)) && m.RegionSize <= (64u << 20)) {
                    for (x = a; x < next; x += 4096) {
                        DWORD *q = (DWORD *)(ULONG_PTR)x, k;
                        if (IsBadReadPtr(q, 4096)) continue;
                        for (k = 0; k < 1024; k++) if (q[k] - base < size) {
                            if (hits < 20) { char mod[MAX_PATH] = ""; GetModuleFileNameA((HMODULE)m.AllocationBase, mod, sizeof(mod));
                                LOG("        at %08lx value %08lx  (region %08lx %s)\n", x + k * 4, q[k], (DWORD)(ULONG_PTR)m.AllocationBase, mod); }
                            hits++;
                        }
                    }
                }
                if (next <= a) break;
                a = next;
            }
            LOG("        %lu pointer(s) found\n", hits);
        }
    }
    if (d != INVALID_HANDLE_VALUE) CloseHandle(d);
}

/* build 105: where the RAM is before any program runs. Windows 98's memory-manager counters (bytes; System Monitor
 * names), and every big committed block of the shared arena 80000000-BFFFFFFF (the same in every process): a sample
 * of its pages is looked up in the page tables through KEXALIAS.VXD (IOCTL 4) - physical address inside the RAM
 * size = it uses RAM, beyond it = device memory (e.g. the video card's), not present = swapped out / not touched.
 * Information only (the build 104 Chrome run: ~590 MB of 1 GB was already in use when Chrome started). */
static void mem_where(DWORD total_phys)
{
    HKEY k; DWORD i, a, ver = 0, got = 0, sh_commit = 0;
    HANDLE d = CreateFileA("\\\\.\\KEXALIAS.VXD", 0, 0, NULL, 0, 0, NULL);
    if (RegOpenKeyExA(HKEY_DYN_DATA, "PerfStats\\StatData", 0, KEY_READ, &k) == ERROR_SUCCESS) {
        LOG("    Windows 98 memory manager (System Monitor):");
        for (i = 0; i < 200; i++) {
            char nm[64]; DWORD nl = sizeof(nm), t, v = 0, vl = sizeof(v);
            LONG r = RegEnumValueA(k, i, nm, &nl, NULL, &t, (BYTE *)&v, &vl);
            if (r == ERROR_NO_MORE_ITEMS) break;
            if (r != ERROR_SUCCESS || vl != 4 || memcmp(nm, "VMM\\cpg", 7)) continue;
            LOG("%s %s %lu MB", (got++ % 4) ? "," : "\n     ", nm + 4, v >> 20);
        }
        LOG("\n");
        RegCloseKey(k);
    }
    if (d != INVALID_HANDLE_VALUE) DeviceIoControl(d, 3, NULL, 0, &ver, 4, &got, NULL);
    LOG("    shared arena blocks of 4 MB or more (base, size, of 64 sampled pages: in RAM / device memory / not present, first physical address)%s\n",
        ver >= 5 ? "" : " - KEXALIAS.VXD older than 5, no page lookup");
    for (a = 0x80000000UL; a < 0xC0000000UL; ) {
        MEMORY_BASIC_INFORMATION m; DWORD base, size = 0, next;
        if (!VirtualQuery((LPCVOID)(ULONG_PTR)a, &m, sizeof(m)) || !m.RegionSize) break;
        base = (DWORD)(ULONG_PTR)m.AllocationBase;
        if (m.State != MEM_COMMIT) { next = a + (DWORD)m.RegionSize; if (next <= a) break; a = next; continue; }
        /* one allocation: all regions with the same allocation base, committed part only */
        next = a;
        for (;;) {
            if (!VirtualQuery((LPCVOID)(ULONG_PTR)next, &m, sizeof(m)) || !m.RegionSize || (DWORD)(ULONG_PTR)m.AllocationBase != base || m.State == MEM_FREE) break;
            if (m.State == MEM_COMMIT) size += (DWORD)m.RegionSize;
            if (next + (DWORD)m.RegionSize <= next || next + (DWORD)m.RegionSize >= 0xC0000000UL) { next = 0xC0000000UL; break; }
            next += (DWORD)m.RegionSize;
        }
        sh_commit += size;
        if (size >= (4u << 20)) {
            DWORD ram = 0, dev = 0, np = 0, first = 0xFFFFFFFF, j;
            if (ver >= 5)
                for (j = 0; j < 64; j++) {
                    DWORD in[2], pte = 0, ret = 0, pa = a + (DWORD)(((unsigned __int64)size * j / 64) & ~0xFFFUL);
                    MEMORY_BASIC_INFORMATION q;
                    if (!VirtualQuery((LPCVOID)(ULONG_PTR)pa, &q, sizeof(q)) || q.State != MEM_COMMIT) continue;
                    in[0] = pa; in[1] = 1;
                    if (!DeviceIoControl(d, 4, in, 8, &pte, 4, &ret, NULL)) continue;
                    if (!(pte & 1)) { np++; continue; }
                    if (first == 0xFFFFFFFF) first = pte & 0xFFFFF000UL;
                    if ((pte & 0xFFFFF000UL) < total_phys + (16u << 20)) ram++; else dev++;
                }
            LOG("      %08lx %5lu MB: RAM %2lu, device %2lu, not present %2lu, first physical %08lx\n", a, size >> 20, ram, dev, np, first);
            if (size >= (16u << 20) && ram >= 48 && g_nbig < 8) { g_memblk[g_nbig][0] = a; g_memblk[g_nbig][1] = size; g_nbig++; }
        }
        if (next <= a) break;
        a = next;
    }
    LOG("    shared arena committed in all: %lu MB\n", sh_commit >> 20);
    if (d != INVALID_HANDLE_VALUE) CloseHandle(d);
    who_owns(total_phys);
}

static void test_memory_status(void)
{
    typedef struct { DWORD len, load; unsigned __int64 tp, ap, tpf, apf, tv, av, ax; } MSX;
    typedef BOOL (WINAPI *T_G)(MSX *);
    T_G g = (T_G)(void *)GetProcAddress(kx, "GlobalMemoryStatusEx");
    MEMORYSTATUS n; MSX m; HKEY k; DWORD v, t, sz; int i;
    static const char *const names[6] = { "VCACHE\\cCurPages", "VCACHE\\cMinPages", "VCACHE\\cMacPages", "VMM\\cpgDiskcache", "VMM\\cpgDiskcacheMin", "VMM\\cpgFree" };
    LOG("[memory status]\n");
    n.dwLength = sizeof(n); GlobalMemoryStatus(&n);
    LOG("    Windows 98: total %lu MB, available %lu MB, load %lu%%\n", n.dwTotalPhys >> 20, n.dwAvailPhys >> 20, n.dwMemoryLoad);
    {   /* build 116: what limits the swap file (Chrome ran out of commit with "page file free 0 of 1024 MB") */
        static const char *keys[] = { "PagingDrive", "PagingFile", "MinPagingFileSize", "MaxPagingFileSize", "ConservativeSwapfileUsage", "LocalLoadHigh", NULL };
        char v[128]; int q;
        LOG("    page file as GlobalMemoryStatus reports it: total %lu MB, free %lu MB\n", (unsigned long)(n.dwTotalPageFile >> 20), (unsigned long)(n.dwAvailPageFile >> 20));
        for (q = 0; keys[q]; q++) {
            GetPrivateProfileStringA("386Enh", keys[q], "(not set)", v, sizeof(v), "SYSTEM.INI");
            LOG("    SYSTEM.INI [386Enh] %s = %s\n", keys[q], v);
        }
        GetPrivateProfileStringA("vcache", "MaxFileCache", "(not set)", v, sizeof(v), "SYSTEM.INI");
        LOG("    SYSTEM.INI [vcache] MaxFileCache = %s\n", v);
        {   /* build 130: build 129 run - MinPagingFileSize=4096000 set, yet the swap file was 112 MB at start and
             * stopped growing at 1432-1452 MB while Chrome ran out of commit. Say what Windows really has. */
            DWORD mink = GetPrivateProfileIntA("386Enh", "MinPagingFileSize", 0, "SYSTEM.INI"), cur = 0, ty, cb = sizeof(cur); HKEY hk;
            if (RegOpenKeyExA(HKEY_DYN_DATA, "PerfStats\\StartStat", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
                RegQueryValueExA(hk, "VMM\\cpgSwapfile", NULL, &ty, (BYTE *)&cur, &cb); RegCloseKey(hk); }
            cur = 0; cb = sizeof(cur);
            if (RegOpenKeyExA(HKEY_DYN_DATA, "PerfStats\\StatData", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
                RegQueryValueExA(hk, "VMM\\cpgSwapfile", NULL, &ty, (BYTE *)&cur, &cb); RegCloseKey(hk); }
            LOG("    swap file now (VMM\\cpgSwapfile): %lu MB; MinPagingFileSize asks for %lu MB\n", (unsigned long)(cur >> 20), (unsigned long)(mink >> 10));
            if (mink && cur && (cur >> 10) + (16u << 10) < mink)
                LOG("    NOTE: Windows did NOT apply MinPagingFileSize (swap file smaller than the minimum set) - set the size in Control Panel >"
                    " System > Performance > Virtual Memory instead (2000 MB, minimum = maximum) and run kextest again\n");
        }
    }
    if (RegOpenKeyExA(HKEY_DYN_DATA, "PerfStats\\StartStat", 0, KEY_READ, &k) == ERROR_SUCCESS) {
        for (i = 0; i < 6; i++) { sz = sizeof(v); RegQueryValueExA(k, names[i], NULL, &t, (BYTE *)&v, &sz); }
        RegCloseKey(k);
    }
    if (RegOpenKeyExA(HKEY_DYN_DATA, "PerfStats\\StatData", 0, KEY_READ, &k) == ERROR_SUCCESS) {
        LOG("    counters:");
        for (i = 0; i < 6; i++) { sz = sizeof(v); v = 0; if (RegQueryValueExA(k, names[i], NULL, &t, (BYTE *)&v, &sz) == ERROR_SUCCESS) LOG(" %s=%lu", names[i], v); else LOG(" %s=(none)", names[i]); }
        LOG("\n");
        RegCloseKey(k);
    } else LOG("    HKEY_DYN_DATA\\PerfStats\\StatData not readable\n");
    mem_where(n.dwTotalPhys);
    if (!g) { CHECK(0, "kexnt exports GlobalMemoryStatusEx"); return; }
    memset(&m, 0, sizeof(m)); m.len = sizeof(m);
    CHECK(g(&m), "GlobalMemoryStatusEx through kexnt");
    LOG("    kexnt: total %lu MB, available %lu MB (disk cache above its minimum counted), load %lu%%\n",
        (DWORD)(m.tp >> 20), (DWORD)(m.ap >> 20), m.load);
    CHECK(m.ap + (4u << 20) >= n.dwAvailPhys && m.ap <= m.tp, "available memory: at least Windows 98's figure, at most the total");
    {   /* build 60: Windows 98's SwitchToThread is a stub that yields nothing */
        typedef BOOL (WINAPI *T_S)(void); T_S sw = (T_S)(void *)GetProcAddress(kx, "SwitchToThread");
        DWORD t0 = GetTickCount(); int i, ok = 1;
        if (!sw) { CHECK(0, "kexnt exports SwitchToThread"); return; }
        for (i = 0; i < 1000; i++) if (!sw()) ok = 0;
        LOG("    [yield] 1000 x SwitchToThread through kexnt: %lu ms\n", GetTickCount() - t0);
        CHECK(ok, "SwitchToThread returns TRUE (it yields now)");
    }
    {   /* build 61: cached timeGetTime must never go backwards and must keep pace with the clock */
        typedef DWORD (WINAPI *T_T)(void); T_T tg = (T_T)(void *)GetProcAddress(kx, "timeGetTime");
        DWORD a, b, prev, v, g0, g1; long n = 0; int back = 0, off, t;
        if (!tg) { CHECK(0, "kexnt exports timeGetTime"); return; }
        for (t = 0; t < 3; t++) {   /* a pause of the machine between the two readings at either end counts as a difference: a cache that is wrong is wrong each time */
            g0 = GetTickCount(); a = prev = tg(); n = 0;
            while (GetTickCount() - g0 < 2500) { v = tg(); if ((LONG)(v - prev) < 0) back++; prev = v; n++; }
            b = tg(); g1 = GetTickCount(); off = (int)((b - a) - (g1 - g0));
            LOG("    [timeGetTime] %ld calls in 2.5 s through kexnt, went backwards %d times, %lu ms vs GetTickCount %lu ms\n", n, back, b - a, g1 - g0);
            if (off > -60 && off < 60) break;
        }
        CHECK(back == 0, "cached timeGetTime never goes backwards");
        CHECK(off > -60 && off < 60, "cached timeGetTime keeps pace with GetTickCount (%d ms off, three times)", off);
    }
}

/* build 63: Chromium's COM threads wait with MsgWaitForMultipleObjectsEx(1, &event, t, QS_ALLINPUT = 0x1CFF, 0) */
typedef DWORD (WINAPI *T_MWX)(DWORD, const HANDLE *, DWORD, DWORD, DWORD);
static HANDLE g_mw_ev; static T_MWX g_mw_fn; static DWORD g_mw_mask, g_mw_res, g_mw_ms;
static DWORD WINAPI mw_thread(LPVOID p)
{
    MSG m; DWORD t0;
    PeekMessageA(&m, NULL, 0, 0, PM_NOREMOVE);          /* give the thread a message queue, as COM does */
    t0 = GetTickCount();
    g_mw_res = g_mw_fn(1, &g_mw_ev, 3000, g_mw_mask, 0);
    g_mw_ms = GetTickCount() - t0;
    return 0;
}
static void mw_try(const char *who, T_MWX fn, DWORD mask)
{
    HANDLE th; DWORD tid;
    g_mw_ev = CreateEventA(NULL, FALSE, FALSE, NULL); g_mw_fn = fn; g_mw_mask = mask; g_mw_res = 0xDEAD; g_mw_ms = 0;
    th = CreateThread(NULL, 0, mw_thread, NULL, 0, &tid);
    Sleep(200); SetEvent(g_mw_ev);
    WaitForSingleObject(th, 5000); CloseHandle(th); CloseHandle(g_mw_ev);
    LOG("    MsgWaitForMultipleObjectsEx(1 event, mask %04lx) %s: result %08lx after %lu ms (event set at 200 ms)\n", mask, who, g_mw_res, g_mw_ms);
}
static void test_msgwait(void)
{
    T_MWX k = (T_MWX)(void *)GetProcAddress(kx, "MsgWaitForMultipleObjectsEx");
    T_MWX n = (T_MWX)(void *)GetProcAddress(GetModuleHandleA("USER32.DLL"), "MsgWaitForMultipleObjectsEx");
    LOG("[message waits]\n");
    if (n) { mw_try("Windows 98", n, 0x04FF); mw_try("Windows 98", n, 0x1CFF); }
    if (!k) { CHECK(0, "kexnt exports MsgWaitForMultipleObjectsEx"); return; }
    mw_try("kexnt", k, 0x1CFF);
    CHECK(g_mw_res == WAIT_OBJECT_0 && g_mw_ms < 1500, "a thread waiting with Windows 10's QS_ALLINPUT wakes when its event is set");
}

static void test_file_dialog(void)
{
    typedef HRESULT (WINAPI *T_CCI)(const GUID *, void *, DWORD, const GUID *, void **);
    typedef HRESULT (WINAPI *T_SCI)(LPCWSTR, void *, const GUID *, void **);
    static const GUID clsid_save = {0xC0B4E2F3,0xBA21,0x4773,{0x8D,0xBA,0x33,0x5E,0xC9,0x46,0xEB,0x8B}};
    static const GUID iid_save = {0x84BCCD23,0x5FDE,0x4CDB,{0xAE,0xA4,0xAF,0x64,0xB8,0x3D,0x78,0xAB}};
    static const GUID iid_item = {0x43826D1E,0xE718,0x42EE,{0xBC,0x55,0xA1,0xE2,0x61,0xC3,0x7B,0xFE}};
    T_CCI cci = (T_CCI)(void *)GetProcAddress(kx, "CoCreateInstance");
    T_SCI sci = (T_SCI)(void *)GetProcAddress(kx, "SHCreateItemFromParsingName");
    void *dlg = NULL, *item = NULL; HRESULT hr; DWORD opts = 0; WCHAR *name = NULL, *path = NULL;
    LOG("[file dialog]\n");
    if (!cci || !sci) { CHECK(0, "kexnt exports CoCreateInstance and SHCreateItemFromParsingName"); return; }
    hr = cci(&clsid_save, NULL, 1, &iid_save, &dlg);
    CHECK(hr == 0 && dlg, "CoCreateInstance(CLSID_FileSaveDialog) gives an IFileSaveDialog");
    if (dlg) {
        void **vt = *(void ***)dlg;
        ((HRESULT (WINAPI *)(void *, DWORD *))vt[10])(dlg, &opts);                       /* GetOptions */
        CHECK(opts & 2, "save dialog defaults include FOS_OVERWRITEPROMPT");
        ((HRESULT (WINAPI *)(void *, LPCWSTR))vt[15])(dlg, L"report.txt");               /* SetFileName */
        hr = ((HRESULT (WINAPI *)(void *, WCHAR **))vt[16])(dlg, &name);                 /* GetFileName */
        CHECK(hr == 0 && name && !lstrcmpW(name, L"report.txt"), "SetFileName / GetFileName round trip");
        if (name) CoTaskMemFree(name);
        ((ULONG (WINAPI *)(void *))vt[2])(dlg);
    }
    hr = sci(L"C:\\WINDOWS", NULL, &iid_item, &item);
    CHECK(hr == 0 && item, "SHCreateItemFromParsingName(C:\\WINDOWS)");
    if (item) {
        void **vt = *(void ***)item;
        hr = ((HRESULT (WINAPI *)(void *, DWORD, WCHAR **))vt[5])(item, 0x80058000, &path);   /* GetDisplayName(FILESYSPATH) */
        CHECK(hr == 0 && path && !lstrcmpiW(path, L"C:\\WINDOWS"), "IShellItem::GetDisplayName gives the path back");
        if (path) CoTaskMemFree(path);
        ((ULONG (WINAPI *)(void *))vt[2])(item);
    }
}

/* build 69: closes the Save dialog test_file_dialog2 opens, after reading what its name box shows */
static char g_dlg_name[128]; static volatile LONG g_dlg_seen;
static BOOL CALLBACK dlg_find(HWND w, LPARAM lp)
{
    char cls[32]; DWORD pid = 0;
    GetWindowThreadProcessId(w, &pid);
    if (pid != GetCurrentProcessId() || !IsWindowVisible(w)) return TRUE;
    cls[0] = 0; GetClassNameA(w, cls, sizeof(cls));
    if (lstrcmpA(cls, "#32770")) return TRUE;
    *(HWND *)lp = w; return FALSE;
}
static DWORD WINAPI dlg_closer(LPVOID p)
{
    int i;
    for (i = 0; i < 100; i++) {                       /* up to 10 s */
        HWND d = NULL; Sleep(100);
        EnumWindows(dlg_find, (LPARAM)&d);
        if (d) {
            Sleep(300);
            if (!g_dlg_seen) { g_dlg_name[0] = 0; GetDlgItemTextA(d, 0x480 /* edt1 */, g_dlg_name, sizeof(g_dlg_name)); g_dlg_seen = 1; }
            PostMessageA(d, WM_COMMAND, IDCANCEL, 0);
        } else if (g_dlg_seen) break;
    }
    return 0;
}
static void test_file_dialog2(void)
{
    typedef HRESULT (WINAPI *T_CCI)(const GUID *, void *, DWORD, const GUID *, void **);
    typedef HRESULT (WINAPI *T_SCI)(LPCWSTR, void *, const GUID *, void **);
    static const GUID clsid_save = {0xC0B4E2F3,0xBA21,0x4773,{0x8D,0xBA,0x33,0x5E,0xC9,0x46,0xEB,0x8B}};
    static const GUID iid_save = {0x84BCCD23,0x5FDE,0x4CDB,{0xAE,0xA4,0xAF,0x64,0xB8,0x3D,0x78,0xAB}};
    static const GUID iid_item = {0x43826D1E,0xE718,0x42EE,{0xBC,0x55,0xA1,0xE2,0x61,0xC3,0x7B,0xFE}};
    static const GUID clsid_fop = {0x3AD05575,0x8857,0x4850,{0x92,0x77,0x11,0xB8,0x5B,0xDB,0x8E,0x09}};
    static const GUID iid_fop = {0x947AAB5F,0x0A5C,0x4C13,{0xB4,0xD6,0x4B,0xF7,0x83,0x6F,0xC9,0xF8}};
    T_CCI cci = (T_CCI)(void *)GetProcAddress(kx, "CoCreateInstance");
    T_SCI sci = (T_SCI)(void *)GetProcAddress(kx, "SHCreateItemFromParsingName");
    void *dlg = NULL, *fop = NULL, *src = NULL, *dir = NULL; HRESULT hr; HANDLE th, f; DWORD n;
    char tmp[MAX_PATH], a[MAX_PATH], b[MAX_PATH]; WCHAR wa[MAX_PATH], wt[MAX_PATH]; BOOL ab = TRUE;
    if (!cci || !sci) return;
    /* 1. the Save dialog really shown (closed again by a helper thread): does the suggested name appear? */
    hr = cci(&clsid_save, NULL, 1, &iid_save, &dlg);
    if (hr == 0 && dlg) {
        void **vt = *(void ***)dlg;
        ((HRESULT (WINAPI *)(void *, LPCWSTR))vt[15])(dlg, L"kextest picture.jpg");      /* SetFileName */
        ((HRESULT (WINAPI *)(void *, LPCWSTR))vt[22])(dlg, L"");                         /* SetDefaultExtension "" as Chrome */
        {   /* build 74: like Chrome - file types and a start folder (Chrome's name box came up empty) */
            static const WCHAR *spec[4] = { L"JPEG Image", L"*.jpg;*.jpeg;*.jpe;*.jfif", L"All Files", L"*.*" };
            void *fold = NULL;
            ((HRESULT (WINAPI *)(void *, UINT, const void *))vt[4])(dlg, 2, spec);           /* SetFileTypes */
            ((HRESULT (WINAPI *)(void *, UINT))vt[5])(dlg, 1);                                 /* SetFileTypeIndex */
            if (sci(L"C:\\WINDOWS\\Desktop", NULL, &iid_item, &fold) == 0 && fold) {
                ((HRESULT (WINAPI *)(void *, void *))vt[12])(dlg, fold);                       /* SetFolder */
                ((ULONG (WINAPI *)(void *))(*(void ***)fold)[2])(fold);
            }
        }
        th = CreateThread(NULL, 0, dlg_closer, NULL, 0, &n);
        hr = ((HRESULT (WINAPI *)(void *, HWND))vt[3])(dlg, NULL);                       /* Show */
        if (th) { WaitForSingleObject(th, 12000); CloseHandle(th); }
        LOG("    Save dialog shown and cancelled: result %08lx, name box held \"%s\"\n", (unsigned long)hr, g_dlg_seen ? g_dlg_name : "(dialog not seen)");
        CHECK(hr == (HRESULT)0x800704C7L, "Save dialog: Cancel gives ERROR_CANCELLED");
        CHECK(g_dlg_seen && !lstrcmpiA(g_dlg_name, "kextest picture.jpg"), "Save dialog shows the suggested file name");
        ((ULONG (WINAPI *)(void *))vt[2])(dlg);
    }
    /* 2. IFileOperation: move a file to another name, the way Chromium finishes a download */
    GetTempPathA(MAX_PATH, tmp); n = lstrlenA(tmp); if (n > 3 && tmp[n - 1] == '\\') tmp[n - 1] = 0;
    wsprintfA(a, "%s\\kxfop1.tmp", tmp); wsprintfA(b, "%s\\kxfop picture.jpg", tmp);
    DeleteFileA(b);
    f = CreateFileA(a, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (f != INVALID_HANDLE_VALUE) { WriteFile(f, "abc", 3, &n, NULL); CloseHandle(f); }
    MultiByteToWideChar(CP_ACP, 0, a, -1, wa, MAX_PATH); MultiByteToWideChar(CP_ACP, 0, tmp, -1, wt, MAX_PATH);
    hr = cci(&clsid_fop, NULL, 1, &iid_fop, &fop);
    CHECK(hr == 0 && fop, "CoCreateInstance(CLSID_FileOperation) gives an IFileOperation");
    if (fop) {
        void **vt = *(void ***)fop;
        sci(wa, NULL, &iid_item, &src); sci(wt, NULL, &iid_item, &dir);
        ((HRESULT (WINAPI *)(void *, DWORD))vt[5])(fop, 0x0614);                          /* SetOperationFlags */
        hr = ((HRESULT (WINAPI *)(void *, void *, void *, LPCWSTR, void *))vt[14])(fop, src, dir, L"kxfop picture.jpg", NULL);   /* MoveItem */
        CHECK(hr == 0, "IFileOperation::MoveItem queued");
        hr = ((HRESULT (WINAPI *)(void *))vt[21])(fop);                                   /* PerformOperations */
        ((HRESULT (WINAPI *)(void *, BOOL *))vt[22])(fop, &ab);                           /* GetAnyOperationsAborted */
        CHECK(hr == 0 && !ab, "IFileOperation::PerformOperations succeeded, nothing aborted");
        CHECK(GetFileAttributesA(b) != 0xFFFFFFFF && GetFileAttributesA(a) == 0xFFFFFFFF, "the file is at its new name, the old one is gone");
        if (src) ((ULONG (WINAPI *)(void *))(*(void ***)src)[2])(src);
        if (dir) ((ULONG (WINAPI *)(void *))(*(void ***)dir)[2])(dir);
        ((ULONG (WINAPI *)(void *))vt[2])(fop);
    }
    DeleteFileA(a); DeleteFileA(b);
}

static void test_handle_path(void)
{
    typedef HANDLE (WINAPI *T_CFW)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *T_SFIBH)(HANDLE, int, LPVOID, DWORD); typedef BOOL (WINAPI *T_CH)(HANDLE);
    typedef DWORD (WINAPI *T_GFPN)(HANDLE, LPWSTR, DWORD, DWORD);
    T_CFW cfw = (T_CFW)(void *)GetProcAddress(kx, "CreateFileW");
    T_SFIBH sfi = (T_SFIBH)(void *)GetProcAddress(kx, "SetFileInformationByHandle");
    T_CH ch = (T_CH)(void *)GetProcAddress(kx, "CloseHandle");
    T_GFPN gfp = (T_GFPN)(void *)GetProcAddress(kx, "GetFinalPathNameByHandleW");
    char tmp[MAX_PATH], pa[MAX_PATH]; WCHAR pw[MAX_PATH], got[MAX_PATH + 8]; HANDLE h; BYTE yes = 1, no = 0; DWORD n;
    LOG("[file handles]\n");
    if (!cfw || !sfi || !ch || !gfp) { CHECK(0, "kexnt CreateFileW / SetFileInformationByHandle / CloseHandle / GetFinalPathNameByHandleW exported"); return; }
    GetTempPathA(MAX_PATH, tmp); sprintf(pa, "%skxdel.tmp", tmp);
    MultiByteToWideChar(CP_ACP, 0, pa, -1, pw, MAX_PATH);
    h = cfw(pw, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW %s", pa);
    if (h == INVALID_HANDLE_VALUE) return;
    n = gfp(h, got, MAX_PATH + 8, 0);
    LOG("    GetFinalPathNameByHandleW: %lu, \"%ls\"\n", n, n ? got : L"");
    CHECK(n > 4 && !lstrcmpiW(got + 4, pw), "GetFinalPathNameByHandleW gives the file's path (\\\\?\\ + path)");
    CHECK(sfi(h, 4, &yes, 1), "SetFileInformationByHandle(FileDispositionInfo, delete) accepted");
    CHECK(sfi(h, 4, &no, 1) && sfi(h, 4, &yes, 1), "delete flag can be cleared and set again");
    ch(h);
    CHECK(GetFileAttributesA(pa) == 0xFFFFFFFF, "file marked delete-on-close is gone after CloseHandle");
    h = cfw(pw, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) { sfi(h, 4, &yes, 1); sfi(h, 4, &no, 1); ch(h); }
    CHECK(GetFileAttributesA(pa) != 0xFFFFFFFF, "file whose delete flag was cleared again is kept");
    DeleteFileA(pa);
}

static BOOL CALLBACK dres_cb(HMODULE m, LPCWSTR t, LPWSTR n, LONG_PTR lp)
{
    struct { ULONG_PTR name; int n; } *c = (void *)lp;
    if (!c->n++) c->name = (ULONG_PTR)n;
    return TRUE;
}

/* build 85: positional file I/O (OVERLAPPED offset) from several threads on ONE handle. Windows 98 has no
 * positional I/O for disk files; kexnt seeks and reads - that pair must not be split by another thread
 * (Chrome: scripts read back with bytes from the wrong place -> "SyntaxError: Invalid or unexpected token"). */
typedef BOOL (WINAPI *T_RFP)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
static char g_pwhy[200]; static T_RFP g_prf, g_pwf; static HANDLE g_pfile, g_pdup; static volatile LONG g_pbad, g_pdone;
#define PIO_SIZE (512 * 1024)
static DWORD WINAPI pio_reader(LPVOID arg)
{
    DWORD seed = (DWORD)(ULONG_PTR)arg * 2654435761u + 1, i, k; static DWORD bufs[8][1024]; DWORD *buf = bufs[(ULONG_PTR)arg & 7];
    for (i = 0; i < 1500; i++) {
        OVERLAPPED ov; DWORD got = 0, off, n;
        seed = seed * 1103515245u + 12345u; off = ((seed >> 8) % (PIO_SIZE / 4 - 1024)) * 4;
        seed = seed * 1103515245u + 12345u; n = (((seed >> 8) % 1024) + 1) * 4;
        ZeroMemory(&ov, sizeof(ov)); ov.Offset = off;
        {   HANDLE fh = ((ULONG_PTR)arg & 1) && g_pdup ? g_pdup : g_pfile; BOOL ok = g_prf(fh, buf, n, &got, &ov); DWORD le = GetLastError();
            if (!ok || got != n) {
                if (InterlockedIncrement(&g_pbad) == 1) sprintf(g_pwhy, "read %s: ok %d error %lu, got %lu of %lu at %lu", fh == g_pfile ? "handle" : "duplicate", ok, le, got, n, off);
                continue;
            }
        }
        for (k = 0; k < n / 4; k++) if (buf[k] != off + k * 4) {
            if (InterlockedIncrement(&g_pbad) == 1) sprintf(g_pwhy, "read at %lu (%lu bytes): word %lu holds %lu (that is offset %lu), expected %lu", off, n, k, buf[k], buf[k], off + k * 4);
            break;
        }
    }
    InterlockedIncrement(&g_pdone);
    return 0;
}
static DWORD WINAPI pio_writer(LPVOID arg)
{
    DWORD t = (DWORD)(ULONG_PTR)arg, b, k; static DWORD bufs[4][1024]; DWORD *buf = bufs[t & 3];
    for (b = t; b < PIO_SIZE / 4096; b += 4) {
        OVERLAPPED ov; DWORD put = 0;
        for (k = 0; k < 1024; k++) buf[k] = b * 4096 + k * 4;
        ZeroMemory(&ov, sizeof(ov)); ov.Offset = b * 4096;
        if (!g_pwf(g_pfile, buf, 4096, &put, &ov) || put != 4096) InterlockedIncrement(&g_pbad);
    }
    InterlockedIncrement(&g_pdone);
    return 0;
}
static void test_positional_io(void)
{
    char tmp[MAX_PATH], pa[MAX_PATH]; HANDLE th[8]; DWORD i, tid, bad_w, k, got; static DWORD chk[1024];
    LOG("[positional file I/O from several threads]\n");
    g_prf = (T_RFP)(void *)GetProcAddress(kx, "ReadFile"); g_pwf = (T_RFP)(void *)GetProcAddress(kx, "WriteFile");
    if (!g_prf || !g_pwf) { CHECK(0, "kexnt ReadFile / WriteFile exported"); return; }
    GetTempPathA(MAX_PATH, tmp); sprintf(pa, "%skxpio.tmp", tmp);
    g_pfile = CreateFileA(pa, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(g_pfile != INVALID_HANDLE_VALUE, "create %s", pa);
    if (g_pfile == INVALID_HANDLE_VALUE) return;
    g_pbad = 0; g_pdone = 0;                         /* 4 threads write interleaved 4 KB blocks at their offsets */
    for (i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, pio_writer, (LPVOID)(ULONG_PTR)i, 0, &tid);
    WaitForMultipleObjects(4, th, TRUE, 60000);
    for (i = 0; i < 4; i++) CloseHandle(th[i]);
    bad_w = 0;
    SetFilePointer(g_pfile, 0, NULL, FILE_BEGIN);
    for (i = 0; i < PIO_SIZE / 4096; i++) {
        if (!ReadFile(g_pfile, chk, 4096, &got, NULL) || got != 4096) { bad_w++; continue; }
        for (k = 0; k < 1024; k++) if (chk[k] != i * 4096 + k * 4) { bad_w++; break; }
    }
    LOG("    4 threads wrote 128 blocks at their offsets: %lu write errors, %lu blocks with wrong content\n", (DWORD)g_pbad, bad_w);
    CHECK(!g_pbad && !bad_w, "positional writes from 4 threads land at their own offsets (%ld errors, %lu bad blocks)", (long)g_pbad, bad_w);
    g_pbad = 0; g_pdone = 0;                         /* 6 threads read random ranges and check every value */
    for (i = 0; i < 6; i++) th[i] = CreateThread(NULL, 0, pio_reader, (LPVOID)(ULONG_PTR)i, 0, &tid);
    WaitForMultipleObjects(6, th, TRUE, 120000);
    for (i = 0; i < 6; i++) CloseHandle(th[i]);
    LOG("    6 threads x 1500 reads at random offsets: %ld wrong or short\n", (long)g_pbad);
    if (g_pbad) LOG("      first one: %s\n", g_pwhy);
    CHECK(!g_pbad, "positional reads from 6 threads return the bytes at their own offsets (%ld wrong)", (long)g_pbad);
    /* build 99: half the threads read through a DuplicateHandle copy - the same Windows 98 file object and so the
     * same file pointer (Chromium's base::File::Duplicate); the seek+read lock has to cover both handles */
    if (DuplicateHandle(GetCurrentProcess(), g_pfile, GetCurrentProcess(), &g_pdup, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
        g_pbad = 0; g_pdone = 0; g_pwhy[0] = 0;
        for (i = 0; i < 6; i++) th[i] = CreateThread(NULL, 0, pio_reader, (LPVOID)(ULONG_PTR)(i + 8), 0, &tid);
        WaitForMultipleObjects(6, th, TRUE, 120000);
        for (i = 0; i < 6; i++) CloseHandle(th[i]);
        LOG("    6 threads x 1500 reads, half through a duplicated handle: %ld wrong or short\n", (long)g_pbad);
        if (g_pbad) LOG("      first one: %s\n", g_pwhy);
        CHECK(!g_pbad, "positional reads through a handle and its duplicate return the right bytes (%ld wrong)", (long)g_pbad);
        CloseHandle(g_pdup); g_pdup = NULL;
    } else CHECK(0, "DuplicateHandle of a file");
    CloseHandle(g_pfile); DeleteFileA(pa);
}

/* build 92: a file grown past its end reads back zeros in the new part (NT does that; Windows 98 leaves old disk
 * contents there - Chromium's metrics files and disk cache entries came back with garbage in them) */
static int zero_range(HANDLE f, DWORD from, DWORD to)
{
    static BYTE b[8192]; DWORD got, k, pos = from;
    SetFilePointer(f, (LONG)from, NULL, FILE_BEGIN);
    while (pos < to) {
        DWORD want = to - pos > sizeof(b) ? sizeof(b) : to - pos;
        if (!ReadFile(f, b, want, &got, NULL) || got != want) return 0;
        for (k = 0; k < got; k++) if (b[k]) return 0;
        pos += got;
    }
    return 1;
}
static void test_zero_grow(void)
{
    typedef BOOL (WINAPI *T_SEOF)(HANDLE); typedef HANDLE (WINAPI *T_CFMA)(HANDLE, LPSECURITY_ATTRIBUTES, DWORD, DWORD, DWORD, LPCSTR);
    T_SEOF seof = (T_SEOF)(void *)GetProcAddress(kx, "SetEndOfFile");
    T_CFMA cfm = (T_CFMA)(void *)GetProcAddress(kx, "CreateFileMappingA");
    T_RFP wf = (T_RFP)(void *)GetProcAddress(kx, "WriteFile");
    char tmp[MAX_PATH], pa[MAX_PATH], pj[MAX_PATH]; HANDLE f, m; DWORD put, i; OVERLAPPED ov; BYTE one = 0x5A;
    static BYTE junk[65536]; int raw;
    LOG("[file grown past its end: new part is zeros]\n");
    if (!seof || !cfm || !wf) { CHECK(0, "kexnt SetEndOfFile / CreateFileMappingA / WriteFile exported"); return; }
    GetTempPathA(MAX_PATH, tmp); sprintf(pa, "%skxzero.tmp", tmp); sprintf(pj, "%skxjunk.tmp", tmp);
    /* leave non-zero data in free disk space first, so a grown file would pick it up on plain Windows 98 */
    memset(junk, 0xA5, sizeof(junk));
    f = CreateFileA(pj, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (f != INVALID_HANDLE_VALUE) { for (i = 0; i < 64; i++) WriteFile(f, junk, sizeof(junk), &put, NULL); CloseHandle(f); }
    DeleteFileA(pj);
    f = CreateFileA(pa, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "create %s", pa);
    if (f == INVALID_HANDLE_VALUE) return;
    WriteFile(f, "0123456789", 10, &put, NULL);
    /* what Windows itself does (information only) */
    SetFilePointer(f, 300000, NULL, FILE_BEGIN); SetEndOfFile(f);
    raw = zero_range(f, 10, 300000);
    LOG("    Windows' own SetEndOfFile: new part %s\n", raw ? "zeros" : "NOT zeros (old disk contents)");
    SetFilePointer(f, 10, NULL, FILE_BEGIN); SetEndOfFile(f);
    /* 1: seek past the end, write */
    SetFilePointer(f, 200000, NULL, FILE_BEGIN);
    CHECK(wf(f, &one, 1, &put, NULL) && put == 1, "write 1 byte at 200000 after a seek past the end");
    CHECK(zero_range(f, 10, 200000), "the bytes from the old end (10) to 200000 read back as zeros");
    /* 2: write at an offset (OVERLAPPED) past the end */
    memset(&ov, 0, sizeof(ov)); ov.Offset = 400000;
    CHECK(wf(f, &one, 1, &put, &ov), "write at offset 400000 (OVERLAPPED) past the end");
    CHECK(zero_range(f, 200001, 400000), "the bytes from 200001 to 400000 read back as zeros");
    /* 2b: Offset and OffsetHigh 0xFFFFFFFF = at the end of the file, wherever the file pointer is (Java's append mode) */
    {   BYTE two[2] = { 0xA1, 0xA2 }, back[2] = { 0, 0 }; DWORD got = 0;
        SetFilePointer(f, 5, NULL, FILE_BEGIN);
        memset(&ov, 0, sizeof(ov)); ov.Offset = ov.OffsetHigh = 0xFFFFFFFF; put = 0;
        CHECK(wf(f, &two[0], 1, &put, &ov) && put == 1, "write at the end of the file (OVERLAPPED offset -1)");
        memset(&ov, 0, sizeof(ov)); ov.Offset = ov.OffsetHigh = 0xFFFFFFFF; put = 0;
        CHECK(wf(f, &two[1], 1, &put, &ov) && put == 1, "a second write at the end follows the first");
        SetFilePointer(f, 400001, NULL, FILE_BEGIN);
        CHECK(GetFileSize(f, NULL) == 400003 && ReadFile(f, back, 2, &got, NULL) && got == 2 && back[0] == 0xA1 && back[1] == 0xA2,
              "both bytes are at 400001 and 400002, nothing else changed size");
        SetFilePointer(f, 400001, NULL, FILE_BEGIN); SetEndOfFile(f);
    }
    /* 3: SetEndOfFile further out */
    SetFilePointer(f, 700000, NULL, FILE_BEGIN);
    CHECK(seof(f), "SetEndOfFile at 700000");
    CHECK(GetFileSize(f, NULL) == 700000 && zero_range(f, 400001, 700000), "file is 700000 bytes, new part zeros");
    /* 4: a writable mapping bigger than the file */
    m = cfm(f, NULL, PAGE_READWRITE, 0, 1000000, NULL);
    CHECK(m != NULL, "CreateFileMapping 1000000 bytes on a 700000-byte file");
    if (m) {
        BYTE *v = (BYTE *)MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0); int ok = v != NULL;
        if (v) { for (i = 700000; i < 1000000; i++) if (v[i]) { ok = 0; break; } UnmapViewOfFile(v); }
        CloseHandle(m);
        CHECK(ok, "the mapping's part past the old end is zeros");
    }
    CloseHandle(f); DeleteFileA(pa);
}

/* build 85: resources of a module loaded as a data file (Chrome's download-icon reader crashed in KERNEL32) */
static void test_datafile_res(void)
{
    typedef BOOL (WINAPI *T_ERNW)(HMODULE, LPCWSTR, ENUMRESNAMEPROCW, LONG_PTR);
    typedef HRSRC (WINAPI *T_FRW)(HMODULE, LPCWSTR, LPCWSTR);
    typedef HGLOBAL (WINAPI *T_LR)(HMODULE, HRSRC); typedef DWORD (WINAPI *T_SR)(HMODULE, HRSRC);
    typedef LPVOID (WINAPI *T_LKR)(HGLOBAL); typedef HANDLE (WINAPI *T_LIW)(HINSTANCE, LPCWSTR, UINT, int, int, UINT);
    T_ERNW ern = (T_ERNW)(void *)GetProcAddress(kx, "EnumResourceNamesW");
    T_FRW frw = (T_FRW)(void *)GetProcAddress(kx, "FindResourceW");
    T_LR lr = (T_LR)(void *)GetProcAddress(kx, "LoadResource"); T_SR sr = (T_SR)(void *)GetProcAddress(kx, "SizeofResource");
    T_LKR lkr = (T_LKR)(void *)GetProcAddress(kx, "LockResource"); T_LIW liw = (T_LIW)(void *)GetProcAddress(kx, "LoadImageW");
    char path[MAX_PATH]; HMODULE h; HRSRC r; HGLOBAL g; BYTE *p; DWORD sz; HANDLE ic;
    struct ctx { ULONG_PTR name; int n; } c = { 0, 0 };
    LOG("[resources of a data-file module]\n");
    if (!ern || !frw || !lr || !sr || !lkr || !liw) { CHECK(0, "kexnt resource functions / LoadImageW exported"); return; }
    GetWindowsDirectoryA(path, MAX_PATH); lstrcatA(path, "\\NOTEPAD.EXE");
    h = LoadLibraryExA(path, NULL, LOAD_LIBRARY_AS_DATAFILE);
    LOG("    LoadLibraryEx(%s, AS_DATAFILE) = %p\n", path, (void *)h);
    CHECK(h != NULL, "NOTEPAD.EXE loads as a data file");
    if (!h) return;
    c.n = 0;
    CHECK(ern(h, (LPCWSTR)RT_GROUP_ICON, dres_cb, (LONG_PTR)&c), "EnumResourceNamesW(RT_GROUP_ICON) on the data-file module");
    LOG("    icon groups: %d, first %s%lu\n", c.n, c.name >= 0x10000 ? "(named) " : "#", (DWORD)(c.name >= 0x10000 ? 0 : c.name));
    CHECK(c.n > 0, "NOTEPAD.EXE has an icon group");
    if (c.n > 0 && c.name < 0x10000) {
        r = frw(h, (LPCWSTR)c.name, (LPCWSTR)RT_GROUP_ICON);
        g = r ? lr(h, r) : NULL; sz = r ? sr(h, r) : 0; p = g ? (BYTE *)lkr(g) : NULL;
        LOG("    FindResourceW %p, LoadResource %p, SizeofResource %lu, first words %04x %04x %04x\n", (void *)r, (void *)g, sz,
            p ? ((WORD *)p)[0] : 0, p ? ((WORD *)p)[1] : 0, p ? ((WORD *)p)[2] : 0);
        CHECK(p && sz >= 6 && ((WORD *)p)[0] == 0 && ((WORD *)p)[1] == 1 && ((WORD *)p)[2] >= 1 && sz >= 6u + 14u * ((WORD *)p)[2],
              "the icon group read back is a valid GRPICONDIR");
        ic = liw(h, (LPCWSTR)c.name, IMAGE_ICON, 32, 32, 0);
        LOG("    LoadImageW(data-file module, icon, 32x32) = %p\n", ic);
        CHECK(ic != NULL, "LoadImageW gives the icon of a data-file module");
        if (ic) DestroyIcon((HICON)ic);
    }
    CHECK(liw(h, (LPCWSTR)(ULONG_PTR)0x7FFF, IMAGE_ICON, 32, 32, 0) == NULL, "LoadImageW of a missing icon returns NULL (no crash)");
    FreeLibrary(h);
}


/* build 86: a read-only mapping of a big read-only file is one mapping object for every process (Win98 made a
 * new copy in the 1 GB shared arena per CreateFileMapping: resources.pak + icudtl.dat = 34 MB per Chrome process) */
static void test_ro_share(void)
{
    typedef HANDLE (WINAPI *T_CFW)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
    typedef HANDLE (WINAPI *T_CFMW)(HANDLE, LPSECURITY_ATTRIBUTES, DWORD, DWORD, DWORD, LPCWSTR);
    typedef LPVOID (WINAPI *T_MV)(HANDLE, DWORD, DWORD, DWORD, SIZE_T); typedef BOOL (WINAPI *T_UV)(LPCVOID);
    T_CFW cfw = (T_CFW)(void *)GetProcAddress(kx, "CreateFileW");
    T_CFMW cfm = (T_CFMW)(void *)GetProcAddress(kx, "CreateFileMappingW");
    T_MV mv = (T_MV)(void *)GetProcAddress(kx, "MapViewOfFile"); T_UV uv = (T_UV)(void *)GetProcAddress(kx, "UnmapViewOfFile");
    char tmp[MAX_PATH], pa[MAX_PATH]; WCHAR pw[MAX_PATH]; HANDLE f, f1, f2, m1, m2; BYTE *v1, *v2; DWORD i, w, e2; static BYTE blk[65536];
    MEMORY_BASIC_INFORMATION q1, q2;
    LOG("[read-only file mappings shared]\n");
    if (!cfw || !cfm || !mv || !uv) { CHECK(0, "kexnt CreateFileW / CreateFileMappingW / MapViewOfFile exported"); return; }
    GetTempPathA(MAX_PATH, tmp); sprintf(pa, "%skxroshr.tmp", tmp);
    f = CreateFileA(pa, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) { CHECK(0, "create %s", pa); return; }
    for (i = 0; i < 32; i++) { DWORD k; for (k = 0; k < sizeof(blk); k++) blk[k] = (BYTE)(i * 7 + k); WriteFile(f, blk, sizeof(blk), &w, NULL); }
    CloseHandle(f);
    MultiByteToWideChar(CP_ACP, 0, pa, -1, pw, MAX_PATH);
    f1 = cfw(pw, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    f2 = cfw(pw, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    m1 = f1 != INVALID_HANDLE_VALUE ? cfm(f1, NULL, PAGE_READONLY, 0, 0, NULL) : NULL;
    m2 = f2 != INVALID_HANDLE_VALUE ? cfm(f2, NULL, PAGE_READONLY, 0, 0, NULL) : NULL; e2 = GetLastError();
    v1 = m1 ? (BYTE *)mv(m1, FILE_MAP_READ, 0, 0, 0) : NULL;
    v2 = m2 ? (BYTE *)mv(m2, FILE_MAP_READ, 0, 0, 0) : NULL;
    ZeroMemory(&q1, sizeof(q1)); ZeroMemory(&q2, sizeof(q2));
    if (v1) VirtualQuery(v1, &q1, sizeof(q1));
    if (v2) VirtualQuery(v2, &q2, sizeof(q2));
    LOG("    two read-only mappings of one 2 MB file: views %p %p, last error after the 2nd %lu\n", (void *)v1, (void *)v2, e2);
    CHECK(m1 && m2 && v1 && v2, "two read-only mappings of the same file map");
    CHECK(e2 == 0, "an unnamed mapping never reports ERROR_ALREADY_EXISTS (%lu)", e2);
    CHECK(v1 && v2 && !memcmp(v1, v2, 2u << 20) && v1[65536 * 5 + 3] == (BYTE)(5 * 7 + 3), "both views show the file's bytes");
    if (v1) uv(v1); if (v2) uv(v2);
    if (m1) CloseHandle(m1); if (m2) CloseHandle(m2);
    if (f1 != INVALID_HANDLE_VALUE) CloseHandle(f1); if (f2 != INVALID_HANDLE_VALUE) CloseHandle(f2);
    DeleteFileA(pa);
}


/* build 89: kexnt only for modern programs. KXLEGACY.EXE is a Windows 98 program (subsystem 4.0): kexnt must
 * count it as one and stay out of it; kextest itself (marker export) counts as modern. */
static void test_gate(void)
{
    typedef VOID (WINAPI *T_GI)(PDWORD, PDWORD);
    T_GI gi = (T_GI)(void *)GetProcAddress(kx, "KexGateInfo");
    DWORD st = 0, why = 0, code = 99; char me[MAX_PATH], *bs; STARTUPINFOA si; PROCESS_INFORMATION pi;
    LOG("[kexnt only for modern programs]\n");
    if (!gi) { CHECK(0, "kexnt exports KexGateInfo"); return; }
    gi(&st, &why);
    LOG("    this process: %s (reason %lu: 1 subsystem 5+, 2 NT profile, 3 marker, 4 gate off)\n", st == 2 ? "modern" : st == 1 ? "Windows 9x program" : "?", why);
    CHECK(st == 2, "kextest counts as a modern program (%lu)", st);
    GetModuleFileNameA(NULL, me, MAX_PATH);
    if ((bs = strrchr(me, '\\'))) strcpy(bs + 1, "KXLEGACY.EXE");
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    if (GetFileAttributesA(me) == 0xFFFFFFFF) { CHECK(0, "%s present", me); return; }
    if (CreateProcessA(me, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 15000); GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
    LOG("    KXLEGACY.EXE (subsystem 4.0): exit code %lu (1 = kexnt counts it as a Windows 9x program and stays out,\n"
        "      2 = counted as modern, 8 = kexnt not loaded there at all, 9 = KexGateInfo missing)\n", code);
    CHECK(code == 1 || code == 8, "a Windows 98 program is left to plain KernelEx (%lu)", code);
}

/* build 95: byte-stream integrity of kexnt pipes under load, the way Chromium's mojo channels use them: byte mode,
 * overlapped on both ends, both directions at once, writes larger than the 32 KB ring (queued, partial) and
 * reads of random sizes. Every byte carries its stream position, so a lost, doubled or reordered piece shows. */
#define PST_BYTES (6u << 20)
typedef struct { HANDLE h; int dir; volatile LONG bad, err; DWORD first_bad; } PST;
static BYTE pst_byte(int dir, DWORD pos) { DWORD x = (pos + 1) * 2654435761u ^ (dir ? 0x5bd1e995u : 0); return (BYTE)(x >> 13); }
static DWORD WINAPI pst_writer(LPVOID a)
{
    PST *t = (PST *)a; static BYTE wbuf[2][70000]; BYTE *b = wbuf[t->dir]; DWORD pos = 0, seed = 1234 + t->dir, n, i, put;
    OVERLAPPED ov; HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    while (pos < PST_BYTES) {
        seed = seed * 1103515245u + 12345u; n = 1 + (seed >> 8) % 70000u; if (n > PST_BYTES - pos) n = PST_BYTES - pos;
        for (i = 0; i < n; i++) b[i] = pst_byte(t->dir, pos + i);
        memset(&ov, 0, sizeof(ov)); ov.hEvent = ev; put = 0;
        if (!np.WriteFile(t->h, b, n, &put, &ov)) {
            if (GetLastError() != ERROR_IO_PENDING || !np.GetOverlappedResult(t->h, &ov, &put, TRUE)) { InterlockedIncrement(&t->err); break; }
        } else np.GetOverlappedResult(t->h, &ov, &put, TRUE);
        if (put != n) { InterlockedIncrement(&t->err); break; }
        pos += n;
    }
    CloseHandle(ev); return 0;
}
static DWORD WINAPI pst_reader(LPVOID a)
{
    PST *t = (PST *)a; static BYTE rbuf[2][50000]; BYTE *b = rbuf[t->dir]; DWORD pos = 0, seed = 777 + t->dir, n, i, got;
    OVERLAPPED ov; HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    while (pos < PST_BYTES) {
        seed = seed * 1103515245u + 12345u; n = 1 + (seed >> 8) % 50000u;
        memset(&ov, 0, sizeof(ov)); ov.hEvent = ev; got = 0;
        if (!np.ReadFile(t->h, b, n, &got, &ov)) {
            if (GetLastError() != ERROR_IO_PENDING || !np.GetOverlappedResult(t->h, &ov, &got, TRUE)) { InterlockedIncrement(&t->err); break; }
        } else np.GetOverlappedResult(t->h, &ov, &got, TRUE);
        if (!got || got > n) { InterlockedIncrement(&t->err); break; }
        for (i = 0; i < got; i++) if (b[i] != pst_byte(!t->dir, pos + i)) { if (!t->bad) t->first_bad = pos + i; InterlockedIncrement(&t->bad); break; }
        pos += got;
        if (t->bad) break;
    }
    CloseHandle(ev); return 0;
}
static void test_pipe_stream(void)
{
    static const WCHAR name[] = L"\\\\.\\pipe\\kxstress";
    HANDLE srv, cli, ev, th[4]; OVERLAPPED ov; DWORD n, t0, tid, i; PST w0, w1, r0, r1;
    LOG("[pipe byte stream under load]\n");
    if (!np_resolve() || !np.CreateNamedPipeW) { CHECK(0, "pipe exports present"); return; }
    srv = np.CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                              PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    if (srv == INVALID_HANDLE_VALUE) { CHECK(0, "CreateNamedPipeW (byte) %lu", GetLastError()); return; }
    ev = CreateEventA(NULL, TRUE, FALSE, NULL); memset(&ov, 0, sizeof(ov)); ov.hEvent = ev;
    np.ConnectNamedPipe(srv, &ov);
    cli = np.CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    if (cli == INVALID_HANDLE_VALUE) { CHECK(0, "client open %lu", GetLastError()); CloseHandle(srv); return; }
    WaitForSingleObject(ev, 3000); np.GetOverlappedResult(srv, &ov, &n, FALSE);
    memset(&w0, 0, sizeof(w0)); w1 = r0 = r1 = w0;
    w0.h = srv; w0.dir = 0; r1.h = cli; r1.dir = 1;     /* server -> client: r1 checks dir 0 bytes */
    w1.h = cli; w1.dir = 1; r0.h = srv; r0.dir = 0;     /* client -> server: r0 checks dir 1 bytes */
    t0 = GetTickCount();
    th[0] = CreateThread(NULL, 0, pst_writer, &w0, 0, &tid); th[1] = CreateThread(NULL, 0, pst_writer, &w1, 0, &tid);
    th[2] = CreateThread(NULL, 0, pst_reader, &r0, 0, &tid); th[3] = CreateThread(NULL, 0, pst_reader, &r1, 0, &tid);
    if (WaitForMultipleObjects(4, th, TRUE, 120000) == WAIT_TIMEOUT) { LOG("    timed out after 120 s\n"); CHECK(0, "pipe stress finished in 120 s"); }
    for (i = 0; i < 4; i++) CloseHandle(th[i]);
    LOG("    2 x %u MB both ways in %lu ms: write errors %ld/%ld, read errors %ld/%ld, bad bytes %ld (at %lu) / %ld (at %lu)\n",
        PST_BYTES >> 20, GetTickCount() - t0, w0.err, w1.err, r0.err, r1.err, r0.bad, r0.first_bad, r1.bad, r1.first_bad);
    CHECK(!w0.err && !w1.err && !r0.err && !r1.err, "pipe stress: no I/O errors");
    CHECK(!r0.bad && !r1.bad, "pipe stress: every byte arrived in order and intact both ways");
    CloseHandle(cli); CloseHandle(srv); CloseHandle(ev);
}

/* build 96: job objects with "kill on job close" (Chromium's helpers must end with the browser) */
typedef HANDLE (WINAPI *T_CJO)(LPSECURITY_ATTRIBUTES, LPCWSTR);
typedef BOOL (WINAPI *T_APJ)(HANDLE, HANDLE);
typedef BOOL (WINAPI *T_SIJ)(HANDLE, int, LPVOID, DWORD);
typedef BOOL (WINAPI *T_CH)(HANDLE);
static HANDLE job_sleeper(T_CJO cjo, T_APJ apj, T_SIJ sij, HANDLE *job_out, DWORD *pid)
{
    char me[MAX_PATH], cmd[MAX_PATH + 32]; STARTUPINFOA si; PROCESS_INFORMATION pi; BYTE lim[112]; HANDLE job;
    GetModuleFileNameA(NULL, me, MAX_PATH); sprintf(cmd, "\"%s\" sleeper", me);
    job = cjo(NULL, NULL); if (!job) return NULL;
    memset(lim, 0, sizeof(lim)); *(DWORD *)(lim + 16) = 0x2000;   /* JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE */
    sij(job, 9, lim, sizeof(lim));
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) return NULL;
    apj(job, pi.hProcess); ResumeThread(pi.hThread); CloseHandle(pi.hThread);
    *job_out = job; *pid = pi.dwProcessId;
    return pi.hProcess;
}
static int job_owner_child(void)            /* "jobowner": own a job with a sleeper, publish its pid, wait to be killed */
{
    T_CJO cjo = (T_CJO)(void *)GetProcAddress(kx, "CreateJobObjectW"); T_APJ apj = (T_APJ)(void *)GetProcAddress(kx, "AssignProcessToJobObject");
    T_SIJ sij = (T_SIJ)(void *)GetProcAddress(kx, "SetInformationJobObject");
    HANDLE job = NULL, p, m; DWORD pid = 0, *pp;
    if (!cjo || !apj || !sij) return 2;
    p = job_sleeper(cjo, apj, sij, &job, &pid);
    m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, "KXJOBTEST_PID");
    pp = m ? (DWORD *)MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0) : NULL;
    if (pp) *pp = p ? pid : 0xFFFFFFFF;
    Sleep(60000);
    return 0;
}
static void test_jobs(void)
{
    T_CJO cjo = (T_CJO)(void *)GetProcAddress(kx, "CreateJobObjectW"); T_APJ apj = (T_APJ)(void *)GetProcAddress(kx, "AssignProcessToJobObject");
    T_SIJ sij = (T_SIJ)(void *)GetProcAddress(kx, "SetInformationJobObject"); T_CH ch = (T_CH)(void *)GetProcAddress(kx, "CloseHandle");
    HANDLE job = NULL, p, m, owner, gc; DWORD pid = 0, w, *pp, t; char me[MAX_PATH], cmd[MAX_PATH + 32]; STARTUPINFOA si; PROCESS_INFORMATION pi;
    LOG("[job objects: kill on job close]\n");
    if (!cjo || !apj || !sij || !ch) { CHECK(0, "kexnt job functions exported"); return; }
    p = job_sleeper(cjo, apj, sij, &job, &pid);
    CHECK(p != NULL, "job made, sleeper child started and assigned");
    if (p) {
        Sleep(500);
        CHECK(WaitForSingleObject(p, 0) == WAIT_TIMEOUT, "the child runs while the job is open");
        ch(job);
        w = WaitForSingleObject(p, 5000);
        LOG("    job handle closed: child %s\n", w == WAIT_OBJECT_0 ? "ended" : "STILL RUNNING");
        CHECK(w == WAIT_OBJECT_0, "closing the job's last handle ends its processes");
        if (w != WAIT_OBJECT_0) TerminateProcess(p, 0);
        CloseHandle(p);
    }
    /* the owner dies without kexnt seeing it (killed from outside): the member must notice by itself */
    m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, "KXJOBTEST_PID");
    pp = m ? (DWORD *)MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0) : NULL;
    if (!pp) { CHECK(0, "test mapping"); return; }
    *pp = 0;
    GetModuleFileNameA(NULL, me, MAX_PATH); sprintf(cmd, "\"%s\" jobowner", me);
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "start job owner"); return; }
    owner = pi.hProcess; CloseHandle(pi.hThread);
    for (t = 0; t < 100 && !*pp; t++) Sleep(100);
    gc = (*pp && *pp != 0xFFFFFFFF) ? OpenProcess(SYNCHRONIZE | PROCESS_TERMINATE, FALSE, *pp) : NULL;
    CHECK(gc != NULL, "job owner started its member (pid %08lx)", *pp);
    TerminateProcess(owner, 1);                          /* from outside: the owner's kexnt never sees it */
    WaitForSingleObject(owner, 5000); CloseHandle(owner);
    if (gc) {
        w = WaitForSingleObject(gc, 8000);
        LOG("    owner killed from outside: its job member %s\n", w == WAIT_OBJECT_0 ? "ended by itself" : "STILL RUNNING");
        CHECK(w == WAIT_OBJECT_0, "a job member ends when the job's owner was killed");
        if (w != WAIT_OBJECT_0) TerminateProcess(gc, 0);
        CloseHandle(gc);
    }
    UnmapViewOfFile(pp); CloseHandle(m);
}


/* build 98: are a thread's SSE (XMM0-7, MXCSR) and x87 registers kept when Windows 98 switches threads? Chrome's
 * renderer parses streamed scripts and marks/sweeps the JS heap on worker threads with SSE code; with those threads
 * off (--single-threaded) Discord loads, with them on its scripts come out as "Invalid or unexpected token". Each
 * worker loads its own pattern into the registers, spins (gets pre-empted by the others), and checks them. Run plain,
 * with a Sleep inside, and with another thread stopping it as kexnt's profiler (CONTEXT_CONTROL) and hang logger
 * (CONTEXT_FULL) do. */
typedef struct { int id; volatile LONG stop, rounds, bad_xmm, bad_csr, bad_x87; void *sleepfn; DWORD spins; } SIMDT;
static int simd_round_cpu486_guarded(SIMDT *t)
{
    /* one block, addressed through ESI only: pat 0..143, out 144..287, spins 288, sleep 292, mxcsr in 296, out 300 */
    DWORD blk[76] __attribute__((aligned(16))); DWORD *pat = blk, *out = blk + 36, want = 0x1F80 | ((t->id & 3) << 13), csr = 0x1F80;
    int i, bad = 0;
    for (i = 0; i < 32; i++) pat[i] = 0x9E3779B9u * (DWORD)(t->id * 64 + i + 1) ^ (DWORD)t->rounds;
    ((double *)(pat + 32))[0] = 1.25 + t->id; ((double *)(pat + 32))[1] = -3.5 - t->id * 7;
    memset(out, 0, 36 * 4);
    blk[72] = t->spins; blk[73] = (DWORD)(ULONG_PTR)t->sleepfn; blk[74] = want; blk[75] = 0;
    __asm__ volatile(
        "mov 292(%0),%%ebx\n\t"
        "ldmxcsr 296(%0)\n\t"
        "fldl 128(%0)\n\tfldl 136(%0)\n\t"
        "movups 0(%0),%%xmm0\n\tmovups 16(%0),%%xmm1\n\tmovups 32(%0),%%xmm2\n\tmovups 48(%0),%%xmm3\n\t"
        "movups 64(%0),%%xmm4\n\tmovups 80(%0),%%xmm5\n\tmovups 96(%0),%%xmm6\n\tmovups 112(%0),%%xmm7\n\t"
        "mov 288(%0),%%ecx\n"
        "1:\n\tdec %%ecx\n\tjnz 1b\n\t"
        "test %%ebx,%%ebx\n\tjz 2f\n\tpush $1\n\tcall *%%ebx\n"
        "2:\n\t"
        "movups %%xmm0,144(%0)\n\tmovups %%xmm1,160(%0)\n\tmovups %%xmm2,176(%0)\n\tmovups %%xmm3,192(%0)\n\t"
        "movups %%xmm4,208(%0)\n\tmovups %%xmm5,224(%0)\n\tmovups %%xmm6,240(%0)\n\tmovups %%xmm7,256(%0)\n\t"
        "fstpl 272(%0)\n\tfstpl 280(%0)\n\t"
        "stmxcsr 300(%0)\n\t"
        : : "S"(blk) : "eax", "ebx", "ecx", "edx", "memory", "cc");
    __asm__ volatile("ldmxcsr %0" : : "m"(csr));
    for (i = 0; i < 32; i++) if (out[i] != pat[i]) bad++;
    if (bad) InterlockedIncrement(&t->bad_xmm);
    if ((blk[75] & 0xFFC0) != (want & 0xFFC0)) InterlockedIncrement(&t->bad_csr);
    if (out[32] != pat[34] || out[33] != pat[35] || out[34] != pat[32] || out[35] != pat[33]) InterlockedIncrement(&t->bad_x87);
    return bad;
}
static DWORD WINAPI simd_worker(LPVOID p) { SIMDT *t = p; while (!t->stop) { simd_round_cpu486_guarded(t); InterlockedIncrement(&t->rounds); } return 0; }
static int cpu_has_sse(void)
{
    unsigned r[4];
    if (!cpu486_cpuid(1, 0, r)) return 0;
    return (r[3] >> 25) & 1;
}
/* build 130: the illegal instruction in a Discord call (build 129, crash3 x2) was VZEROUPPER at CHROME.DLL+10db8f9 =
 * Opus' celt/x86/pitch_avx.c. Opus picks its AVX2 code from CPUID alone (opus_select_arch, chrome.dll 192dfc20:
 * leaf 1 ECX bits 28 AVX + 12 FMA, leaf 7 EBX bit 5 AVX2) and never asks whether the OS saves the AVX registers
 * (OSXSAVE / XGETBV). Windows 98 never turns AVX on, so every VEX instruction faults. The VM must not advertise AVX
 * (VMware .vmx: cpuid.1.ecx = "--00:----:----:----:---0:----:----:----"). This check says which case this PC is. */
static void test_cpu_avx(void)
{
    DWORD c1, c7 = 0, b7 = 0, maxl; unsigned r[4]; int avx, fma, osx, avx2, usable = 0;
    LOG("[CPU: AVX advertised vs. usable under Windows 98]\n");
    if (!cpu486_cpuid(0, 0, r)) { LOG("    no CPUID - skipped\n"); CHECK(1, ""); return; }
    maxl = r[0];
    cpu486_cpuid(1, 0, r); c1 = r[2];
    if (maxl >= 7) { cpu486_cpuid(7, 0, r); b7 = r[1]; c7 = r[2]; }
    avx = (c1 >> 28) & 1; { int f16c = (c1 >> 29) & 1; if (f16c && !avx) LOG("    F16C advertised without AVX\n"); avx |= f16c; } fma = (c1 >> 12) & 1; osx = (c1 >> 27) & 1; avx2 = (b7 >> 5) & 1;
    if (osx) { DWORD lo, hi; __asm__ volatile(".byte 0x0f,0x01,0xd0" : "=a"(lo), "=d"(hi) : "c"(0)); usable = (lo & 6) == 6; }
    LOG("    CPUID leaf 1 ECX %08lx: AVX %d FMA %d OSXSAVE %d; leaf 7 EBX %08lx: AVX2 %d; AVX switched on by Windows: %s\n",
        (unsigned long)c1, avx, fma, osx, (unsigned long)b7, avx2, usable ? "yes" : "no");
    if (!avx) { LOG("    AVX not advertised - programs that trust CPUID alone (Opus voice in Chrome) take their SSE code\n"); CHECK(1, ""); return; }
    CHECK(usable, "the CPU advertises AVX%s%s but Windows 98 cannot run AVX instructions: Chrome's Opus voice encoder "
          "(Discord calls) dies with an invalid instruction. VMware: power the VM off and add to its .vmx file the line  "
          "cpuid.1.ecx = \"--00:----:----:----:---0:----:----:----\"  (hides AVX, F16C and FMA; see README Test 6)",
          fma ? "+FMA" : "", avx2 ? "+AVX2" : "");
}
static void test_simd_state(void)
{
    static const char *mode[4] = { "pre-empted only", "Sleep(1) between load and check", "stopped by a sampler (CONTEXT_CONTROL, as kexnt's profiler)", "stopped by a sampler (CONTEXT_FULL, as kexnt's hang logger)" };
    SIMDT t[4]; HANDLE h[4]; int m, i; DWORD spins = 2000000, t0;
    void *slp = (void *)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), "Sleep");
    LOG("[SSE/x87 registers kept across thread switches]\n");
    if (!cpu_has_sse()) { LOG("    CPU has no SSE - skipped\n"); return; }
    t0 = GetTickCount(); { SIMDT c; memset(&c, 0, sizeof(c)); c.spins = spins; simd_round_cpu486_guarded(&c); }
    t0 = GetTickCount() - t0; if (t0 < 5) spins *= 4;
    for (m = 0; m < 4; m++) {
        LONG rounds = 0, bx = 0, bc = 0, b8 = 0, samples = 0;
        for (i = 0; i < 4; i++) { memset(&t[i], 0, sizeof(t[i])); t[i].id = i + 1; t[i].spins = spins; t[i].sleepfn = m == 1 ? slp : NULL;
            h[i] = CreateThread(NULL, 0, simd_worker, &t[i], 0, NULL); }
        t0 = GetTickCount();
        while (GetTickCount() - t0 < 1500u * g_scale) {
            if (m >= 2) {
                for (i = 0; i < 4; i++) { CONTEXT c; memset(&c, 0, sizeof(c)); c.ContextFlags = m == 2 ? CONTEXT_CONTROL : CONTEXT_FULL;
                    if (SuspendThread(h[i]) != 0xFFFFFFFF) { GetThreadContext(h[i], &c); ResumeThread(h[i]); samples++; } }
                Sleep(2);
            } else Sleep(50);
        }
        for (i = 0; i < 4; i++) t[i].stop = 1;
        WaitForMultipleObjects(4, h, TRUE, 30000);
        for (i = 0; i < 4; i++) { rounds += t[i].rounds; bx += t[i].bad_xmm; bc += t[i].bad_csr; b8 += t[i].bad_x87; CloseHandle(h[i]); }
        LOG("    %s: %ld rounds, XMM changed %ld, MXCSR changed %ld, x87 changed %ld (%ld samples)\n", mode[m], rounds, bx, bc, b8, samples);
        CHECK(rounds > 8 && !bx && !bc && !b8, "%s: registers kept (rounds %ld, xmm %ld, mxcsr %ld, x87 %ld)", mode[m], rounds, bx, bc, b8);
    }
}


/* build 101: Discord's scripts reached V8 as ZEROS of the right length (build 100, 145 of 145). Chromium's data pipe
 * maps its buffer twice in the browser (the second view is a KEXALIAS alias); when the browser writes only through
 * the alias, the section's own page-table entry never gets its "dirty" bit, and after the alias is gone Windows 98's
 * pager may drop the page unsaved under memory pressure - the renderer then reads a fresh zero page.
 * Here: section, two views, write a pattern ONLY through the second (alias), release it, then fill most of the free
 * RAM so Windows has to page, and read the section back through the first view (and through a fresh third view). */
static void test_alias_dirty(void)
{
    typedef HANDLE (WINAPI *T_CFM)(HANDLE, LPSECURITY_ATTRIBUTES, DWORD, DWORD, DWORD, LPCSTR);
    typedef LPVOID (WINAPI *T_MV)(HANDLE, DWORD, DWORD, DWORD, SIZE_T);
    typedef BOOL (WINAPI *T_UV)(LPCVOID);
    T_CFM cfm = (T_CFM)(void *)GetProcAddress(kx, "CreateFileMappingA");
    T_MV mv = (T_MV)(void *)GetProcAddress(kx, "MapViewOfFile");
    T_UV uv = (T_UV)(void *)GetProcAddress(kx, "UnmapViewOfFile");
    enum { SZ = 2 << 20 };
    HANDLE s; DWORD *a, *b, *c, i, bad_a = 0, bad_c = 0, ver = 0, got = 0; MEMORYSTATUS ms; BYTE *hog[256]; int nh = 0, k;
    HANDLE d = CreateFileA("\\\\.\\KEXALIAS.VXD", 0, 0, NULL, 0, 0, NULL);
    LOG("[shared memory written only through a second view, then memory pressure]\n");
    if (d != INVALID_HANDLE_VALUE) { DeviceIoControl(d, 3, NULL, 0, &ver, sizeof(ver), &got, NULL); CloseHandle(d); }
    LOG("    KEXALIAS.VXD version %lu (4 = keeps pages written through a second view)\n", ver);
    if (!cfm || !mv || !uv) { CHECK(0, "kexnt section exports"); return; }
    s = cfm(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, SZ, NULL);
    a = s ? (DWORD *)mv(s, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, SZ) : NULL;
    b = a ? (DWORD *)mv(s, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, SZ) : NULL;
    if (!a || !b || a == b) { LOG("    no second view (%p %p) - skipped\n", (void *)a, (void *)b); if (a) uv(a); if (b && b != a) uv(b); if (s) CloseHandle(s); return; }
    for (i = 0; i < SZ / 4; i++) b[i] = 0xA5000000u | i;      /* written ONLY through the alias */
    uv(b);                                                     /* the alias goes, as when the browser hands the pipe on */
    GlobalMemoryStatus(&ms);
    if (g_scale == 1) LOG("    (memory pressure part only with STRESS.BAT - it swaps everything else out for a while)\n");
    else
    {   DWORD want = ms.dwAvailPhys + (48u << 20), have = 0;   /* push past the free RAM so Windows pages */
        while (have < want && nh < 256) {
            BYTE *p = (BYTE *)VirtualAlloc(NULL, 4u << 20, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (!p) break;
            for (k = 0; k < (4 << 20); k += 4096) p[k] = (BYTE)k | 1;
            hog[nh++] = p; have += 4u << 20;
        }
        LOG("    filled %lu MB (free RAM was %lu MB)\n", have >> 20, ms.dwAvailPhys >> 20);
    }
    for (k = 0; k < nh; k++) VirtualFree(hog[k], 0, MEM_RELEASE);
    for (i = 0; i < SZ / 4; i++) if (a[i] != (0xA5000000u | i)) bad_a++;
    c = (DWORD *)mv(s, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, SZ);
    if (c) { for (i = 0; i < SZ / 4; i++) if (c[i] != (0xA5000000u | i)) bad_c++; uv(c); }
    LOG("    read back after the pressure: %lu wrong words through the first view, %lu through a new view (of %u)\n", bad_a, bad_c, SZ / 4);
    CHECK(!bad_a && !bad_c, "data written through a second view survives memory pressure (%lu / %lu wrong)", bad_a, bad_c);
    uv(a); CloseHandle(s);
}

/* build 94: DuplicateHandle(DUPLICATE_CLOSE_SOURCE) on a handle inside a child that has already ended. Windows 98
 * reads the dead process's freed environment block and the CALLER crashes in KERNEL32 (build 93: Chrome's browser
 * process, right after a tab process ended). NT and kexnt refuse it. */
static void test_dead_dup(void)
{
    typedef BOOL (WINAPI *T_DH)(HANDLE, HANDLE, HANDLE, LPHANDLE, DWORD, BOOL, DWORD);
    T_DH dh = (T_DH)(void *)GetProcAddress(kx, "DuplicateHandle");
    char me[MAX_PATH], *bs; STARTUPINFOA si; PROCESS_INFORMATION pi; BOOL r; DWORD le; HANDLE out = NULL;
    LOG("[handle operations on a process that has ended]\n");
    if (!dh) { CHECK(0, "kexnt exports DuplicateHandle"); return; }
    GetModuleFileNameA(NULL, me, MAX_PATH);
    if ((bs = strrchr(me, '\\'))) strcpy(bs + 1, "KXLEGACY.EXE");
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    if (!CreateProcessA(me, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "start %s", me); return; }
    WaitForSingleObject(pi.hProcess, 15000); Sleep(200);
    LOG("    child ended; closing its handle 4 from here (DUPLICATE_CLOSE_SOURCE) - Windows 98 itself would crash this process\n");
    r = dh(pi.hProcess, (HANDLE)4, NULL, NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE); le = GetLastError();
    LOG("    result %d, error %lu\n", r, le);
    CHECK(!r, "close-source DuplicateHandle in an ended process is refused, no crash (%d, %lu)", r, le);
    r = dh(GetCurrentProcess(), GetCurrentProcess(), pi.hProcess, &out, 0, FALSE, DUPLICATE_SAME_ACCESS); le = GetLastError();
    CHECK(!r, "DuplicateHandle INTO an ended process is refused (%d, %lu)", r, le);
    r = dh(GetCurrentProcess(), pi.hThread, GetCurrentProcess(), &out, 0, FALSE, DUPLICATE_SAME_ACCESS);
    CHECK(r, "a duplicate within this process still works");
    if (r) CloseHandle(out);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
}

/* build 48: Chromium puts only CF_UNICODETEXT on the clipboard; Windows 98 never converts it to CF_TEXT */
static void test_clipboard(void)
{
    typedef HANDLE (WINAPI *T_SCD)(UINT, HANDLE); typedef HANDLE (WINAPI *T_GCD)(UINT); typedef BOOL (WINAPI *T_ICFA)(UINT);
    T_SCD scd = (T_SCD)(void *)GetProcAddress(kx, "SetClipboardData");
    T_GCD gcd = (T_GCD)(void *)GetProcAddress(kx, "GetClipboardData");
    T_ICFA icfa = (T_ICFA)(void *)GetProcAddress(kx, "IsClipboardFormatAvailable");
    static const WCHAR txt[] = L"kexng clipboard";
    HGLOBAL g; HANDLE r; int ok_a = 0, ok_w = 0;
    LOG("[clipboard]\n");
    if (!scd || !gcd || !icfa) { CHECK(0, "kexnt clipboard functions exported"); return; }
    if (!OpenClipboard(NULL)) { LOG("    OpenClipboard failed (%lu) - skipped\n", GetLastError()); return; }
    EmptyClipboard();
    g = GlobalAlloc(GMEM_MOVEABLE | GMEM_DDESHARE, sizeof(txt));
    if (g) { memcpy(GlobalLock(g), txt, sizeof(txt)); GlobalUnlock(g); }
    CHECK(g && scd(CF_UNICODETEXT, g) != NULL, "SetClipboardData(CF_UNICODETEXT)");
    if ((r = GetClipboardData(CF_TEXT)) != NULL) { const char *a = (const char *)GlobalLock(r); ok_a = a && !strcmp(a, "kexng clipboard"); GlobalUnlock(r); }
    CHECK(ok_a, "Unicode text put on the clipboard can be read as CF_TEXT (Notepad, 9x programs)");
    EmptyClipboard();
    g = GlobalAlloc(GMEM_MOVEABLE | GMEM_DDESHARE, 16);
    if (g) { strcpy((char *)GlobalLock(g), "ansi text"); GlobalUnlock(g); SetClipboardData(CF_TEXT, g); }
    CHECK(icfa(CF_UNICODETEXT), "CF_UNICODETEXT reported available when only CF_TEXT is there");
    if ((r = gcd(CF_UNICODETEXT)) != NULL) { const WCHAR *w = (const WCHAR *)GlobalLock(r); ok_w = w && !lstrcmpW(w, L"ansi text"); GlobalUnlock(r); }
    CHECK(ok_w, "CF_TEXT from a 9x program can be read as CF_UNICODETEXT (pasting into Chrome)");
    EmptyClipboard();
    CloseClipboard();
}

/* build 53: is the back buffer kept across SwapBuffers? Chromium draws only the changed part of a frame. */
static void test_gl_keepback(void)
{
    typedef void (WINAPI *T_RP)(int, int, int, int, unsigned, unsigned, void *);
    typedef void (WINAPI *T_RB)(unsigned);
    HMODULE gl = LoadLibraryA("OPENGL32.DLL");
    typedef BOOL (WINAPI *T_SB)(HDC); T_SB sb = (T_SB)(void *)GetProcAddress(kx, "SwapBuffers");
    T_SB nsb = (T_SB)(void *)GetProcAddress(GetModuleHandleA("GDI32.DLL"), "SwapBuffers");
    T_WCC wcc; T_WMC wmc; T_WDC wdc; T_GLCC cc; T_GLC clr; T_GLF fin; T_RP rp; T_RB rb;
    WNDCLASSA wc; HWND w; HDC dc; PIXELFORMATDESCRIPTOR pfd; int pf; HGLRC rc; DWORD px = 0, px2 = 0;
    LOG("[GL back buffer]\n");
    if (!gl || !sb || !nsb) { LOG("    OpenGL / SwapBuffers not available - skipped\n"); return; }
    {   /* build 55b: OPENGL32's USER32 GetDC slot should now lead into kexnt's guard */
        BYTE *b = (BYTE *)gl; IMAGE_NT_HEADERS32 *nt = (IMAGE_NT_HEADERS32 *)(b + *(LONG *)(b + 0x3C));
        IMAGE_NT_HEADERS32 *knt = (IMAGE_NT_HEADERS32 *)((BYTE *)kx + *(LONG *)((BYTE *)kx + 0x3C));
        IMAGE_IMPORT_DESCRIPTOR *d = (IMAGE_IMPORT_DESCRIPTOR *)(b + nt->OptionalHeader.DataDirectory[1].VirtualAddress);
        DWORD lo = (DWORD)(ULONG_PTR)kx, hi = lo + knt->OptionalHeader.SizeOfImage, v = 0;
        for (; d->Name; d++) if (!lstrcmpiA((char *)b + d->Name, "USER32.dll") && d->OriginalFirstThunk) {
            DWORD *ilt = (DWORD *)(b + d->OriginalFirstThunk), *iat = (DWORD *)(b + d->FirstThunk);
            for (; *ilt; ilt++, iat++) if (!(*ilt & 0x80000000) && !lstrcmpA((char *)b + *ilt + 2, "GetDC")) v = *iat;
        }
        {   /* the guard may live in the KernelEx folder's kexnt (system-wide), not this test copy */
            MEMORY_BASIC_INFORMATION mb; char mn[MAX_PATH] = "?";
            if (v && VirtualQuery((LPCVOID)(ULONG_PTR)v, &mb, sizeof(mb))) GetModuleFileNameA((HMODULE)mb.AllocationBase, mn, MAX_PATH);
            LOG("    OPENGL32 import GetDC -> %08lx in %s (%s)\n", v, mn,
                (v >= lo && v < hi) || strstr(mn, "KEXNT") || strstr(mn, "kexnt") ? "kexnt guard" : "not guarded");
        }
    }
    wcc = (T_WCC)(void *)GetProcAddress(gl, "wglCreateContext"); wmc = (T_WMC)(void *)GetProcAddress(gl, "wglMakeCurrent");
    wdc = (T_WDC)(void *)GetProcAddress(gl, "wglDeleteContext"); cc = (T_GLCC)(void *)GetProcAddress(gl, "glClearColor");
    clr = (T_GLC)(void *)GetProcAddress(gl, "glClear"); fin = (T_GLF)(void *)GetProcAddress(gl, "glFinish");
    rp = (T_RP)(void *)GetProcAddress(gl, "glReadPixels"); rb = (T_RB)(void *)GetProcAddress(gl, "glReadBuffer");
    if (!wcc || !wmc || !wdc || !cc || !clr || !fin || !rp || !rb) return;
    memset(&wc, 0, sizeof(wc)); wc.lpfnWndProc = gl_wndproc; wc.hInstance = GetModuleHandleA(NULL); wc.lpszClassName = "KexKeepBack";
    RegisterClassA(&wc);
    w = CreateWindowA("KexKeepBack", "kextest back buffer", WS_POPUP | WS_VISIBLE, 60, 60, 128, 128, NULL, NULL, wc.hInstance, NULL);
    dc = w ? GetDC(w) : NULL;
    if (!dc) return;
    memset(&pfd, 0, sizeof(pfd)); pfd.nSize = sizeof(pfd); pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER; pfd.iPixelType = PFD_TYPE_RGBA; pfd.cColorBits = 32;
    pf = ChoosePixelFormat(dc, &pfd);
    if (pf <= 0 || !SetPixelFormat(dc, pf, &pfd) || !(rc = wcc(dc)) || !wmc(dc, rc)) { LOG("    no GL context - skipped\n"); ReleaseDC(w, dc); DestroyWindow(w); return; }
    rb(0x0405 /* BACK */);
    /* Windows' own SwapBuffers: frame 1 red, frame 2 green, then what is in the back buffer? */
    cc(1, 0, 0, 1); clr(0x4000); fin(); nsb(dc);
    cc(0, 1, 0, 1); clr(0x4000); fin(); nsb(dc);
    rb(0x0405); rp(64, 64, 1, 1, 0x80E1 /* BGRA */, 0x1401, &px);
    LOG("    driver alone: after red, green swapped, the back buffer holds %06lx (%s)\n", px & 0xFFFFFF,
        (px & 0xFFFFFF) == 0x00FF00 ? "the last frame - copy swap" : (px & 0xFFFFFF) == 0xFF0000 ? "the frame before last - flip swap" : "something else");
    /* kexnt's SwapBuffers: the back buffer must hold the frame just shown */
    cc(0, 0, 1, 1); clr(0x4000); fin(); sb(dc);
    cc(1, 1, 0, 1); clr(0x4000); fin(); sb(dc);
    rb(0x0405); rp(64, 64, 1, 1, 0x80E1, 0x1401, &px2);
    LOG("    through kexnt: after blue, yellow swapped, the back buffer holds %06lx\n", px2 & 0xFFFFFF);
    CHECK((px2 & 0xFFFFFF) == 0xFFFF00, "back buffer keeps the frame just shown after SwapBuffers (partial redraws stay correct)");
    wmc(NULL, NULL); wdc(rc); ReleaseDC(w, dc); DestroyWindow(w);
}

static void test_glass(void)
{
    typedef HRESULT (WINAPI *T_DEF)(HWND, const int *);
    typedef void (WINAPI *T_SC)(int, int, int, int);
    HMODULE dwm = LoadLibraryA("DWMAPI.DLL"), gl = LoadLibraryA("OPENGL32.DLL");
    T_DEF def = dwm ? (T_DEF)(void *)GetProcAddress(dwm, "DwmExtendFrameIntoClientArea") : NULL;
    T_WCC wcc; T_WMC wmc; T_WDC wdc; T_GLCC cc; T_GLC clr; T_GLE en; T_SC sc; T_GLF fin;
    typedef BOOL (WINAPI *T_SB)(HDC); T_SB sb = (T_SB)(void *)GetProcAddress(kx, "SwapBuffers");
    WNDCLASSA wc; HWND w; HDC dc; PIXELFORMATDESCRIPTOR pfd, d; int pf; HGLRC rc; HRGN rg; RECT box; int kind;
    LOG("[glass windows]\n");
    if (!def || !gl || !sb) { LOG("    dwmapi / OpenGL / kexnt SwapBuffers not available - skipped\n"); return; }
    wcc = (T_WCC)(void *)GetProcAddress(gl, "wglCreateContext"); wmc = (T_WMC)(void *)GetProcAddress(gl, "wglMakeCurrent");
    wdc = (T_WDC)(void *)GetProcAddress(gl, "wglDeleteContext"); cc = (T_GLCC)(void *)GetProcAddress(gl, "glClearColor");
    clr = (T_GLC)(void *)GetProcAddress(gl, "glClear"); en = (T_GLE)(void *)GetProcAddress(gl, "glEnable");
    sc = (T_SC)(void *)GetProcAddress(gl, "glScissor"); fin = (T_GLF)(void *)GetProcAddress(gl, "glFinish");
    if (!wcc || !wmc || !wdc || !cc || !clr || !en || !sc || !fin) return;
    memset(&wc, 0, sizeof(wc)); wc.lpfnWndProc = gl_wndproc; wc.hInstance = GetModuleHandleA(NULL); wc.lpszClassName = "KexGlass";
    RegisterClassA(&wc);
    w = CreateWindowA("KexGlass", "kextest glass", WS_POPUP | WS_VISIBLE, 40, 40, 200, 100, NULL, NULL, wc.hInstance, NULL);
    dc = w ? GetDC(w) : NULL;
    if (!dc) return;
    memset(&pfd, 0, sizeof(pfd)); pfd.nSize = sizeof(pfd); pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER; pfd.iPixelType = PFD_TYPE_RGBA;
    pfd.cColorBits = 32; pfd.cAlphaBits = 8;
    pf = ChoosePixelFormat(dc, &pfd);
    DescribePixelFormat(dc, pf, sizeof(d), &d);
    if (pf <= 0 || !SetPixelFormat(dc, pf, &pfd) || !(rc = wcc(dc)) || !wmc(dc, rc)) { LOG("    no GL context - skipped\n"); ReleaseDC(w, dc); DestroyWindow(w); return; }
    { int m[4] = { -1, -1, -1, -1 }; def(w, m); }
    cc(0, 0, 0, 0); clr(0x4000);                                  /* all transparent ... */
    en(0x0C11 /* SCISSOR_TEST */); sc(100, 0, 100, 100); cc(0.2f, 0.4f, 0.8f, 1.0f); clr(0x4000);   /* ... right half opaque */
    fin(); sb(dc);
    rg = CreateRectRgn(0, 0, 0, 0);
    kind = GetWindowRgn(w, rg);
    GetRgnBox(rg, &box);
    LOG("    pixel format %d has %u alpha bits; window region type %d, box %ld,%ld-%ld,%ld\n", pf, d.cAlphaBits, kind,
        box.left, box.top, box.right, box.bottom);
    if (d.cAlphaBits) CHECK(kind != ERROR && box.left >= 95 && box.left <= 105 && box.right == 200, "glass window shaped from its alpha (opaque right half only)");
    else LOG("    (this OpenGL driver gives no alpha channel - nothing to shape)\n");
    DeleteObject(rg);
    wmc(NULL, NULL); wdc(rc); ReleaseDC(w, dc); DestroyWindow(w);
}

/* build 89: kexnt treats this test program as a modern one (gate_ext.c) */
__declspec(dllexport) int KexNG_ModernProcess = 1;


/* ---------------- build 123: address space above 2 GB for large address aware programs ---------------- */
typedef LPVOID (WINAPI *T_VA3)(LPVOID, SIZE_T, DWORD, DWORD);
typedef BOOL (WINAPI *T_VF3)(LPVOID, SIZE_T, DWORD);
typedef BOOL (WINAPI *T_VP3)(LPVOID, SIZE_T, DWORD, PDWORD);
typedef BOOL (WINAPI *T_TP3)(HANDLE, UINT);
typedef VOID (WINAPI *T_EP3)(UINT);
static T_VA3 lva; static T_VF3 lvf; static T_VP3 lvp; static T_TP3 ltp; static T_EP3 lep;
static BOOL laa_resolve(void)
{
    /* build 131: the kexnt.dll this process actually runs on (KernelEx's KnownDLLs copy in WINDOWS\KERNELEX), not
     * kextest's second copy (kx): kx's own calls to KERNEL32's VirtualAlloc land in the system copy, which lends the
     * block above 2 GB and keeps it in ITS table - kx then refused to commit in it ("commit 64 KB inside it" FAILED
     * since build 123, the "pre-existing" [above 2 GB] failure). A real program has one kexnt.dll. */
    char sp[MAX_PATH]; HMODULE m = NULL;
    if (GetWindowsDirectoryA(sp, MAX_PATH - 24)) { lstrcatA(sp, "\\KERNELEX\\KEXNT.DLL"); m = GetModuleHandleA(sp); }
    if (!m) m = kx;
    LOG("    memory functions from %s\n", m == kx ? "kextest's kexnt.dll copy" : sp);
    lva = (T_VA3)GetProcAddress(m, "VirtualAlloc"); lvf = (T_VF3)GetProcAddress(m, "VirtualFree");
    lvp = (T_VP3)GetProcAddress(m, "VirtualProtect"); ltp = (T_TP3)GetProcAddress(m, "TerminateProcess");
    lep = (T_EP3)GetProcAddress(m, "ExitProcess");
    return lva && lvf && lvp && ltp && lep;
}
#define LAA_FILL 1200
static DWORD laa_priv[LAA_FILL]; static int laa_npriv;
/* reserve 2 MB blocks through kexnt until one lands above 2 GB (returned) or nothing more comes */
static DWORD laa_fill(void)
{
    laa_npriv = 0;
    while (laa_npriv < LAA_FILL) {
        DWORD r = (DWORD)(ULONG_PTR)lva(NULL, 0x200000, MEM_RESERVE, PAGE_NOACCESS);
        if (!r) return 0;
        if (r >= 0x80000000UL) return r;
        laa_priv[laa_npriv++] = r;
    }
    return 0;
}
static void laa_unfill(void) { while (laa_npriv) VirtualFree((LPVOID)(ULONG_PTR)laa_priv[--laa_npriv], 0, MEM_RELEASE); }
static DWORD laa_shared_free(void)
{
    DWORD a = 0x80000000UL, fr = 0; MEMORY_BASIC_INFORMATION m;
    while (a < 0xC0000000UL && VirtualQuery((LPCVOID)(ULONG_PTR)a, &m, sizeof(m)) && m.RegionSize) {
        if (m.State == MEM_FREE) fr += (DWORD)m.RegionSize;
        a = (DWORD)(ULONG_PTR)m.BaseAddress + (DWORD)m.RegionSize;
    }
    return fr;
}
static DWORD laa_state(DWORD a) { MEMORY_BASIC_INFORMATION m; return VirtualQuery((LPCVOID)(ULONG_PTR)a, &m, sizeof(m)) ? m.State : 0; }
/* child: fill, take 4 blocks above 2 GB, write them to the file, then end the way it was told */
static int laa_child(const char *mode, const char *file)
{
    char dllpath[MAX_PATH], *bs; DWORD b[4], first; int i; FILE *f;
    GetModuleFileNameA(NULL, dllpath, MAX_PATH);
    if ((bs = strrchr(dllpath, '\\'))) { bs[1] = 0; strcat(dllpath, "kexnt.dll"); }
    if (!(kx = LoadLibraryA(dllpath)) || !laa_resolve()) return 11;
    {   typedef VOID (WINAPI *T_PNM)(void); T_PNM pnm = (T_PNM)GetProcAddress(kx, "KexPatchNtModules");
        if (pnm) pnm(); }                             /* NT 6+ program state, as in Chrome (api-ms shells do this) */
    if (!(first = laa_fill())) return 12;
    b[0] = first;
    for (i = 1; i < 4; i++) if (!(b[i] = (DWORD)(ULONG_PTR)lva(NULL, 0x200000, MEM_RESERVE, PAGE_NOACCESS)) || b[i] < 0x80000000UL) return 13;
    if (!lva((LPVOID)(ULONG_PTR)b[0], 0x100000, MEM_COMMIT, PAGE_READWRITE)) return 14;
    memset((void *)(ULONG_PTR)b[0], 0x77, 0x100000);
    if (!(f = fopen(file, "w"))) return 15;
    fprintf(f, "%08lx %08lx %08lx %08lx\n", b[0], b[1], b[2], b[3]); fclose(f);
    if (!strcmp(mode, "exit")) { lep(0); return 0; }
    if (!strcmp(mode, "closes")) {                    /* every handle of this process is closed behind kexnt's back; the memory must stay */
        DWORD h, k; for (i = 1; i < 4; i++) if (!lva((LPVOID)(ULONG_PTR)b[i], 0x10000, MEM_COMMIT, PAGE_READWRITE)) return 18; else memset((void *)(ULONG_PTR)b[i], 0x77, 0x10000);
        for (h = 4; h < 0x400; h += 4) { typedef BOOL (WINAPI *T_CLH)(HANDLE); T_CLH c = (T_CLH)(void *)GetProcAddress(kx, "CloseHandle"); if (h & 4) c((HANDLE)(ULONG_PTR)h); else CloseHandle((HANDLE)(ULONG_PTR)h); }
        for (k = 0; k < 14; k++) { Sleep(500); for (i = 0; i < 4; i++) if (laa_state(b[i]) != MEM_COMMIT || IsBadReadPtr((void *)(ULONG_PTR)b[i], 0x10000) || *(volatile BYTE *)(ULONG_PTR)(b[i] + 0xFFFF) != 0x77) return 20 + i; }
        return lvf((LPVOID)(ULONG_PTR)b[3], 0, MEM_RELEASE) ? 0 : 19;
    }
    if (!strcmp(mode, "selfterm")) { ltp(GetCurrentProcess(), 0); return 0; }
    if (!strcmp(mode, "crash")) {
        BYTE *r = (BYTE *)VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_NOACCESS);
        SetErrorMode(SEM_NOGPFAULTERRORBOX | SEM_FAILCRITICALERRORS);
        *(volatile BYTE *)r = 1;
        return 16;
    }
    Sleep(60000);                                     /* "wait": the parent ends it */
    return 17;
}
static void laa_child_run(const char *mode)
{
    char exe[MAX_PATH], cmd[MAX_PATH * 2], tmp[MAX_PATH]; STARTUPINFOA si; PROCESS_INFORMATION pi;
    DWORD b[4] = {0, 0, 0, 0}, code = 99, t, w, freed = 0, ms = 0; int i, got = 0; FILE *f;
    GetModuleFileNameA(NULL, exe, MAX_PATH); GetTempPathA(MAX_PATH, tmp); strcat(tmp, "kxlaa.txt"); DeleteFileA(tmp);
    sprintf(cmd, "\"%s\" laachild %s %s", exe, mode, tmp);
    ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "laachild %s: CreateProcess %lu", mode, GetLastError()); return; }
    for (t = 0; t < 600 && !got; t++) {
        if ((f = fopen(tmp, "r"))) { got = fscanf(f, "%lx %lx %lx %lx", &b[0], &b[1], &b[2], &b[3]) == 4; fclose(f); }
        if (!got && WaitForSingleObject(pi.hProcess, 50) == WAIT_OBJECT_0) break;
    }
    if (!got && (f = fopen(tmp, "r"))) {   /* build 124: the child may write the file and end between our two checks */
        got = fscanf(f, "%lx %lx %lx %lx", &b[0], &b[1], &b[2], &b[3]) == 4; fclose(f);
    }
    if (got && !strcmp(mode, "wait")) CHECK(ltp(pi.hProcess, 3), "laachild wait: ended by kexnt's TerminateProcess");
    w = WaitForSingleObject(pi.hProcess, 30000);
    if (w != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 9);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    CHECK(got, "laachild %s: its 4 blocks above 2 GB (exit code %lu)", mode, code);
    if (!got) return;
    for (ms = 0; ms <= 12000; ms += 250) {           /* kexnt frees them after the process has ended */
        for (freed = 0, i = 0; i < 4; i++) if (laa_state(b[i]) == MEM_FREE) freed++;
        if (freed == 4) break;
        Sleep(250);
    }
    LOG("    child %s (exit code %lu): blocks %08lx.. freed %lu of 4 after %lu ms\n", mode, code, b[0], freed, ms);
    CHECK(freed == 4, "laachild %s: its blocks above 2 GB freed after it ended (%lu of 4)", mode, freed);
    if (!strcmp(mode, "closes")) CHECK(code == 0, "a program that closes all its handles keeps its memory above 2 GB (%lu; 20-23 = block gone, 19 = not released)", code);
}
/* build 217: second views (KEXALIAS.VXD) of a program that ends without unmapping them */
static int alias_child(const char *how, const char *out)
{
    typedef HANDLE (WINAPI *T_CFM)(HANDLE, LPSECURITY_ATTRIBUTES, DWORD, DWORD, DWORD, LPCSTR); typedef LPVOID (WINAPI *T_MV)(HANDLE, DWORD, DWORD, DWORD, SIZE_T);
    char dll[MAX_PATH], *bs; T_CFM cfm; T_MV mv; HANDLE s; BYTE *a, *b; FILE *f;
    GetModuleFileNameA(NULL, dll, MAX_PATH); if ((bs = strrchr(dll, '\\'))) { bs[1] = 0; strcat(dll, "kexnt.dll"); }
    if (!(kx = LoadLibraryA(dll)) || !(cfm = (T_CFM)(void *)GetProcAddress(kx, "CreateFileMappingA")) || !(mv = (T_MV)(void *)GetProcAddress(kx, "MapViewOfFile"))) return 1;
    s = cfm(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x20000, NULL);
    if (!s || !(a = (BYTE *)mv(s, FILE_MAP_WRITE, 0, 0, 0)) || !(b = (BYTE *)mv(s, FILE_MAP_WRITE, 0, 0, 0)) || !(f = fopen(out, "w"))) return 1;
    b[5] = 77; fprintf(f, "%lx %lx %d\n", (DWORD)(ULONG_PTR)a, (DWORD)(ULONG_PTR)b, a[5]); fclose(f);
    if (!strcmp(how, "wait")) Sleep(60000);
    if (!strcmp(how, "close")) {                      /* the driver's handle, hit by a stray close: refused, and the second view stays */
        typedef LONG (WINAPI *T_NTC)(HANDLE); typedef BOOL (WINAPI *T_CLH)(HANDLE); typedef BOOL (WINAPI *T_DUP)(HANDLE, HANDLE, HANDLE, LPHANDLE, DWORD, BOOL, DWORD);
        T_NTC ntc = (T_NTC)(void *)GetProcAddress(kx, "NtClose"); T_CLH clh = (T_CLH)(void *)GetProcAddress(kx, "CloseHandle"); T_DUP dup = (T_DUP)(void *)GetProcAddress(kx, "DuplicateHandle");
        DWORD h, ver, got, bad = 0; HANDLE d = NULL;
        for (h = 4; h < 0x1000; h += 4) { ver = 0; if (DeviceIoControl((HANDLE)(ULONG_PTR)h, 3, NULL, 0, &ver, 4, &got, NULL) && ver >= 6 && ver < 100) break; }
        if (h == 0x1000) ExitProcess(a == b ? 0 : 64);
        if (ntc((HANDLE)(ULONG_PTR)h) >= 0) bad |= 1;
        if (clh((HANDLE)(ULONG_PTR)h)) bad |= 2;
        if (dup(GetCurrentProcess(), (HANDLE)(ULONG_PTR)h, GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE)) { bad |= 4; CloseHandle(d); }
        Sleep(200); a[6] = 88; if (IsBadReadPtr(b, 0x20000) || b[6] != 88) bad |= 8;
        ExitProcess(bad);
    }
    ExitProcess(0);
}
static void test_alias_end(void)
{
    static const char *const how[3] = { "exit", "wait", "close" }; int k;
    LOG("[second views of an ended program]\n");
    for (k = 0; k < 3; k++) {
        char exe[MAX_PATH], cmd[MAX_PATH * 2], tmp[MAX_PATH]; STARTUPINFOA si; PROCESS_INFORMATION pi; DWORD a = 0, b = 0, ms, code = 99; int v = 0, t, x = 0; FILE *f; MEMORY_BASIC_INFORMATION m;
        GetModuleFileNameA(NULL, exe, MAX_PATH); GetTempPathA(MAX_PATH, tmp); strcat(tmp, "kxalias.txt"); DeleteFileA(tmp);
        sprintf(cmd, "\"%s\" aliaschild %s %s", exe, how[k], tmp); ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si);
        if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "aliaschild: CreateProcess %lu", GetLastError()); return; }
        for (t = 0; t < 100 && v < 3; t++) { DWORD w = WaitForSingleObject(pi.hProcess, 100); if ((f = fopen(tmp, "r"))) { v = fscanf(f, "%lx %lx %d", &a, &b, &x); fclose(f); if (v == 3) break; } if (w == WAIT_OBJECT_0) break; }
        if (k == 1) TerminateProcess(pi.hProcess, 0);
        WaitForSingleObject(pi.hProcess, 10000); GetExitCodeProcess(pi.hProcess, &code); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        CHECK(v == 3 && x == 77 && a && b, "child made a second view (%lx %lx, %d)", a, b, x);
        if (k == 2) CHECK(code == 0, "the driver's handle cannot be closed by mistake and the second view stays (%lx: 1 NtClose, 2 CloseHandle, 4 DUPLICATE_CLOSE_SOURCE took it, 8 view gone, 64 not found)", code);
        if (a == b) { LOG("    no KEXALIAS.VXD: one address for both\n"); continue; }
        for (ms = 0; ms < 5000; ms += 100) { if (VirtualQuery((LPCVOID)(ULONG_PTR)b, &m, sizeof(m)) == sizeof(m) && m.State == MEM_FREE) break; Sleep(100); }
        CHECK(ms < 5000, "second view at %lx is gone after its program %s", b, k == 1 ? "was killed" : "ended");
    }
}
/* build 217: Windows 98 gives the id of an ended process to the next one; the ended one's blocks must not wait for that one to end */
static void laa_id_reused(void)
{
    char exe[MAX_PATH], cmd[MAX_PATH * 2], tmp[MAX_PATH]; STARTUPINFOA si; PROCESS_INFORMATION pi; HANDLE h[6]; DWORD b[4] = {0, 0, 0, 0}, id, ms, freed = 0; int i, n = 0, same = 0; FILE *f;
    GetModuleFileNameA(NULL, exe, MAX_PATH); GetTempPathA(MAX_PATH, tmp); strcat(tmp, "kxlaa.txt"); DeleteFileA(tmp);
    sprintf(cmd, "\"%s\" laachild exit %s", exe, tmp); ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "laachild: CreateProcess %lu", GetLastError()); return; }
    WaitForSingleObject(pi.hProcess, 30000); id = pi.dwProcessId; CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    for (; n < 6 && !same; n++) {
        sprintf(cmd, "\"%s\" laaidle", exe);
        if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) break;
        h[n] = pi.hProcess; CloseHandle(pi.hThread); same = pi.dwProcessId == id;
    }
    if ((f = fopen(tmp, "r"))) { i = fscanf(f, "%lx %lx %lx %lx", &b[0], &b[1], &b[2], &b[3]); fclose(f); }
    for (ms = 0; ms <= 12000; ms += 250) { for (freed = 0, i = 0; i < 4; i++) if (b[i] && laa_state(b[i]) == MEM_FREE) freed++; if (freed == 4) break; Sleep(250); }
    LOG("    %s got the id of the ended child: %lu of 4 blocks freed after %lu ms\n", same ? "a running program" : "no program", freed, ms);
    CHECK(freed == 4, "blocks above 2 GB freed although another program has the id of their ended owner (%lu of 4)", freed);
    while (n) { TerminateProcess(h[--n], 0); CloseHandle(h[n]); }
}
/* build 217: the table has the layout of builds 123-215 (an older kexnt.dll may run beside this one), and its count is right */
static void laa_table_check(void)
{
    typedef struct { DWORD magic, version, count, bytes; struct { DWORD base, size, pid, state; } e[4096]; } T; DWORD r = laa_fill(), i, used = 0, mine = 0; HANDLE m, x; const T *t; T *c = (T *)malloc(sizeof(T));
    x = OpenMutexA(MUTEX_ALL_ACCESS, FALSE, "KXLAA_LOCK"); m = OpenFileMappingA(FILE_MAP_READ, FALSE, "KXLAA_TABLE"); t = m ? (const T *)MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0) : NULL;
    CHECK(r && x && t && c, "the table of blocks above 2 GB (%lx)", r);
    if (r && x && t && c) {
        WaitForSingleObject(x, 10000); memcpy(c, t, sizeof(T)); ReleaseMutex(x);
        for (i = 0; i < 4096; i++) if (c->e[i].state) { used++; if (c->e[i].base == r && c->e[i].size == 0x200000 && c->e[i].state == 1) mine++; }
        CHECK(c->magic == 0x4141414CUL && c->version == 1 && mine == 1 && c->count == used, "it has the layout of build 215 (version %lu, own entry %lu, count %lu, used %lu)", c->version, mine, c->count, used);
    }
    if (t) UnmapViewOfFile(t);
    if (m) CloseHandle(m);
    if (x) CloseHandle(x);
    if (r) lvf((LPVOID)(ULONG_PTR)r, 0, MEM_RELEASE);
    laa_unfill(); free(c);
}
static void test_bad_oldprot(void);
/* build 217: functions that look into another process, when it has ended or is just ending: an answer, no fault (mem_ext.c) */
static void test_ended_process(void)
{
    typedef SIZE_T (WINAPI *T_VQE)(HANDLE, LPCVOID, PMEMORY_BASIC_INFORMATION, SIZE_T); typedef BOOL (WINAPI *T_VPE)(HANDLE, LPVOID, SIZE_T, DWORD, PDWORD); typedef LPVOID (WINAPI *T_VAE)(HANDLE, LPVOID, SIZE_T, DWORD, DWORD);
    typedef LONG (WINAPI *T_NQV)(HANDLE, LPCVOID, int, PVOID, ULONG, ULONG *); typedef BOOL (WINAPI *T_RPM)(HANDLE, LPCVOID, LPVOID, SIZE_T, SIZE_T *);
    T_VQE vqe = (T_VQE)(void *)GetProcAddress(kx, "VirtualQueryEx"); T_VPE vpe = (T_VPE)(void *)GetProcAddress(kx, "VirtualProtectEx"); T_VAE vae = (T_VAE)(void *)GetProcAddress(kx, "VirtualAllocEx");
    T_NQV nqv = (T_NQV)(void *)GetProcAddress(kx, "NtQueryVirtualMemory"); T_RPM rpm = (T_RPM)(void *)GetProcAddress(kx, "ReadProcessMemory");
    char exe[MAX_PATH], cmd[MAX_PATH * 2]; STARTUPINFOA si; PROCESS_INFORMATION pi; MEMORY_BASIC_INFORMATION m; DWORD old, e, n = 0, good = 0, k; SIZE_T got; LONG st; ULONG rl;
    LOG("[a process that has ended]\n"); CHECK(vqe && vpe && vae && nqv && rpm, "exports"); if (!vqe || !vpe || !vae || !nqv || !rpm) return;
    GetModuleFileNameA(NULL, exe, MAX_PATH); sprintf(cmd, "\"%s\" laaidle", exe);
    for (k = 0; k < 20; k++) {
        sprintf(cmd, "\"%s\" laaidle %lu", exe, 300 + k * 7);
        ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si); if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "child (%lu)", GetLastError()); return; }
        Sleep(30 + k * 5); if (vqe(pi.hProcess, (LPCVOID)0x400000, &m, sizeof(m)) == sizeof(m) && m.State == MEM_COMMIT) good++;
        if (k & 1) { Sleep(100); TerminateProcess(pi.hProcess, 7); }
        e = GetTickCount(); while (vqe(pi.hProcess, (LPCVOID)0x400000, &m, sizeof(m)) && GetTickCount() - e < 20000) { n++; if (!strstr(GetCommandLineA(), "hard")) Sleep(5); }       /* until it has ended; "laa hard": without a pause (mem_ext.c target_enter) */
        CloseHandle(pi.hThread); if (k < 19) CloseHandle(pi.hProcess);
    }
    CHECK(good == 20, "VirtualQueryEx of a living process (%lu of 20)", good); LOG("    asked %lu times until 20 processes had ended\n", n);
    WaitForSingleObject(pi.hProcess, 10000); Sleep(100);
    SetLastError(0); got = vqe(pi.hProcess, (LPCVOID)0x400000, &m, sizeof(m)); e = GetLastError(); CHECK(!got && e == ERROR_ACCESS_DENIED, "VirtualQueryEx of an ended process (%lu, error %lu)", (DWORD)got, e);
    SetLastError(0); k = vpe(pi.hProcess, (LPVOID)0x400000, 0x1000, PAGE_READWRITE, &old); e = GetLastError(); CHECK(!k && e == ERROR_ACCESS_DENIED, "VirtualProtectEx of an ended process (%lu, error %lu)", k, e);
    SetLastError(0); k = (DWORD)(ULONG_PTR)vae(pi.hProcess, NULL, 0x10000, MEM_COMMIT, PAGE_READWRITE); e = GetLastError(); CHECK(!k && e == ERROR_ACCESS_DENIED, "VirtualAllocEx for an ended process (%lx, error %lu)", k, e);
    st = nqv(pi.hProcess, (LPCVOID)0x400000, 0, &m, sizeof(m), &rl); CHECK(st == (LONG)0xC000010AL, "NtQueryVirtualMemory of an ended process (%lx)", st);
    {   /* the text of that status, asked from the ntdll handle a modern program has (Chromium's crash handler): no fault */
        typedef DWORD (WINAPI *T_FM)(DWORD, LPCVOID, DWORD, DWORD, void *, DWORD, va_list *); typedef HMODULE (WINAPI *T_GMH)(LPCSTR);
        T_FM fa = (T_FM)(void *)GetProcAddress(kx, "FormatMessageA"), fw = (T_FM)(void *)GetProcAddress(kx, "FormatMessageW"); T_GMH gm = (T_GMH)(void *)GetProcAddress(kx, "GetModuleHandleA"); char t[512]; HMODULE nd = gm ? gm("ntdll.dll") : NULL;
        CHECK(fa && fw && nd, "FormatMessage, ntdll's handle"); if (fa && fw && nd) {
            t[0] = 0; k = fa(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nd, 5, 0, t, sizeof(t), NULL); CHECK(k > 5 && k < 200, "FormatMessageA with ntdll's handle %p (%lu)", nd, k);
            k = fw(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nd, 5, 0, t, sizeof(t) / 2, NULL); CHECK(k > 5 && k < 200, "FormatMessageW with ntdll's handle (%lu)", k);
            k = fa(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nd, 0xC000010AUL, 0, t, sizeof(t), NULL); LOG("    text of status c000010a: %lu characters\n", k); { typedef HRSRC (WINAPI *T_FR)(HMODULE, LPCSTR, LPCSTR); T_FR fr = (T_FR)(void *)GetProcAddress(kx, "FindResourceA"); CHECK(fr && !fr(nd, "none", (LPCSTR)6), "FindResourceA with ntdll's handle"); } } }
    CHECK(!rpm(pi.hProcess, (LPCVOID)0x400000, &m, 16, &got), "ReadProcessMemory of an ended process fails"); CloseHandle(pi.hProcess);
    CHECK(vqe(GetCurrentProcess(), exe, &m, sizeof(m)) == sizeof(m) && m.State == MEM_COMMIT, "VirtualQueryEx of this process");
}
/* build 217: the table of named objects' descriptors (token_ext.c) - full of entries of programs that were ended by force it must take new ones,
 * keep those of living objects, and go on refusing what a descriptor refuses. Only with KexNG\SandboxEnforce=1. */
typedef struct { BYTE rev, z; WORD ctl; const void *owner, *group, *sacl, *dacl; } ASDK;
typedef HANDLE (WINAPI *T_CEV)(LPSECURITY_ATTRIBUTES, BOOL, BOOL, LPCSTR); typedef HANDLE (WINAPI *T_OEV)(DWORD, BOOL, LPCSTR);
typedef HANDLE (WINAPI *T_CDW)(LPCWSTR, LPCWSTR, void *, DWORD, DWORD, LPSECURITY_ATTRIBUTES);
static T_CEV g_ocev; static T_OEV g_ooev;
static BOOL osd_funcs(void) { g_ocev = (T_CEV)(void *)GetProcAddress(kx, "CreateEventA"); g_ooev = (T_OEV)(void *)GetProcAddress(kx, "OpenEventA"); return g_ocev && g_ooev; }
/* osd_event: an event whose DACL grants Everyone exactly mask (low: its label is low integrity) */
static LPCWSTR osd_wide(const char *a, WCHAR *w) { int i = 0; do w[i] = (BYTE)a[i]; while (a[i++]); return w; }
static HANDLE osd_event(const char *name, DWORD mask, BOOL low)
{
    static const BYTE every[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 }, lowsid[12] = { 1, 1, 0, 0, 0, 0, 0, 16, 0, 0x10, 0, 0 };
    BYTE d[28], l[28]; ASDK sd; SECURITY_ATTRIBUTES sa; ZeroMemory(d, 28); ZeroMemory(l, 28); ZeroMemory(&sd, sizeof(sd));
    d[0] = 2; *(WORD *)(d + 2) = 28; *(WORD *)(d + 4) = 1; *(WORD *)(d + 10) = 20; *(DWORD *)(d + 12) = mask; memcpy(d + 16, every, 12);
    l[0] = 2; *(WORD *)(l + 2) = 28; *(WORD *)(l + 4) = 1; l[8] = 0x11; *(WORD *)(l + 10) = 20; *(DWORD *)(l + 12) = 1; memcpy(l + 16, lowsid, 12);
    sd.rev = 1; sd.ctl = (WORD)(4 | (low ? 0x10 : 0)); sd.dacl = d; sd.sacl = low ? l : NULL; sa.nLength = sizeof(sa); sa.lpSecurityDescriptor = &sd; sa.bInheritHandle = FALSE;
    return g_ocev(&sa, TRUE, FALSE, name);
}
static DWORD osd_mask(HANDLE h)            /* what the DACL of h grants, 0 = not the one osd_event made */
{
    typedef DWORD (WINAPI *T_GSI)(HANDLE, DWORD, DWORD, PSID *, PSID *, PACL *, PACL *, PSECURITY_DESCRIPTOR *); static T_GSI g; PACL a = NULL; PSECURITY_DESCRIPTOR sd = NULL; DWORD m = 0;
    if (!g) g = (T_GSI)(void *)GetProcAddress(kx, "GetSecurityInfo");
    if (h && g && !g(h, 6 /* SE_KERNEL_OBJECT */, DACL_SECURITY_INFORMATION, NULL, NULL, &a, NULL, &sd) && a && a->AceCount == 1) m = *(DWORD *)((BYTE *)a + 12);
    if (sd) LocalFree(sd);
    return m;
}
static int osd_child(const char *tag, int n, const char *ready)
{
    char dll[MAX_PATH], *bs, nm[64]; int i, ok = 0; HANDLE r;
    GetModuleFileNameA(NULL, dll, MAX_PATH); if ((bs = strrchr(dll, '\\'))) { bs[1] = 0; strcat(dll, "kexnt.dll"); }
    if (!(kx = LoadLibraryA(dll)) || !osd_funcs()) return 1;
    for (i = 0; i < n; i++) { sprintf(nm, "KXOSD_%s_%d", tag, i); if (osd_event(nm, 0x120000 | i, FALSE)) ok++; }
    {   T_CDW cd = (T_CDW)(void *)GetProcAddress(kx, "CreateDesktopW"); WCHAR w[64]; int m = !strcmp(tag, "live") ? 3 : 10;      /* desktops too: 43 in all, the table holds 32 */
        for (i = 0; i < m; i++) { sprintf(nm, "KXOSD_%s_%lx_%d", tag, m == 3 ? 0UL : GetTickCount(), i); if (!cd || !cd(osd_wide(nm, w), NULL, NULL, 0, GENERIC_ALL, NULL)) ok = -1; } }
    if (ok == n && (r = OpenEventA(EVENT_MODIFY_STATE, FALSE, ready)) != NULL) SetEvent(r);
    Sleep(120000); return 0;
}
static void test_osd_table(void)
{
    char exe[MAX_PATH], cmd[MAX_PATH * 2], nm[64]; STARTUPINFOA si; PROCESS_INFORMATION pi, live; HANDLE ready, h, lowev = NULL, tok = NULL, rt = NULL, it = NULL; HKEY k; DWORD v = 1 /* not set = on */, vl = sizeof(v), e = 0; int i, round, good = 0, mine = 0, started = 0; PSID il = NULL; BOOL ok;
    LOG("[descriptors of named objects, table full]\n");
    if (!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_READ, &k)) { RegQueryValueExA(k, "SandboxEnforce", NULL, NULL, (BYTE *)&v, &vl); RegCloseKey(k); }
    if (!v) { LOG("    SandboxEnforce=0: no descriptors are kept - skipped\n"); return; }
    CHECK(osd_funcs(), "CreateEventA, OpenEventA"); if (!g_ocev || !g_ooev) return;
    GetModuleFileNameA(NULL, exe, MAX_PATH); ready = CreateEventA(NULL, FALSE, FALSE, "KXOSD_READY"); ZeroMemory(&live, sizeof(live));
    for (round = 0; round < 5; round++) {                  /* the first child lives on; the others are ended by force: 480 entries, the tables hold 352 */
        ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si); sprintf(cmd, "\"%s\" osdchild %s %d KXOSD_READY", exe, round ? "dead" : "live", round ? 120 : 40);
        if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) break;
        if (WaitForSingleObject(ready, 30000) == WAIT_OBJECT_0) started++;
        CloseHandle(pi.hThread); if (!round) { live = pi; continue; }
        TerminateProcess(pi.hProcess, 0); WaitForSingleObject(pi.hProcess, 10000); CloseHandle(pi.hProcess);
    }
    CHECK(started == 5, "children with named events (%d of 5)", started);
    for (i = 0; i < 40; i++) { sprintf(nm, "KXOSD_new_%d", i); h = osd_event(nm, 0x130000 | i, FALSE); if (osd_mask(h) == (0x130000UL | i)) mine++; if (h) CloseHandle(h); }
    CHECK(mine == 40, "descriptors of new objects are kept (%d of 40)", mine);
    for (i = 0; i < 40; i++) { sprintf(nm, "KXOSD_live_%d", i); h = g_ooev(READ_CONTROL | SYNCHRONIZE, FALSE, nm); if (osd_mask(h) == (0x120000UL | i)) good++; if (h) CloseHandle(h); }
    CHECK(good == 40, "descriptors of a living program's objects are still there (%d of 40)", good);
    {   T_CDW cd = (T_CDW)(void *)GetProcAddress(kx, "CreateDesktopW"); BOOL (WINAPI *cl)(HANDLE); int there = 0; *(FARPROC *)&cl = GetProcAddress(kx, "CloseDesktop"); CHECK(cd && cl, "CreateDesktopW, CloseDesktop");
        if (cd && cl) {
            SetLastError(0); h = cd(L"KXOSD_newdesk", NULL, NULL, 0, GENERIC_ALL, NULL); e = GetLastError(); CHECK(h != NULL, "a new desktop after programs with 40 were ended by force (%lu)", e); if (h) cl(h);
            for (i = 0; i < 3; i++) { WCHAR w[64]; sprintf(nm, "KXOSD_live_0_%d", i); osd_wide(nm, w); SetLastError(0); h = cd(w, NULL, NULL, 0, GENERIC_ALL, NULL); if (h && GetLastError() == ERROR_ALREADY_EXISTS) there++; if (h) cl(h); }
            CHECK(there == 3, "a living program's desktops are still there (%d of 3)", there); } }
    /* and they are obeyed: a low-integrity restricted token */
    lowev = osd_event("KXOSD_low", EVENT_ALL_ACCESS, TRUE);
    ok = OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &tok) && DuplicateTokenEx(tok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &it) && ConvertStringSidToSidW(L"S-1-16-4096", &il);
    if (ok) { TOKEN_MANDATORY_LABEL lab; lab.Label.Attributes = SE_GROUP_INTEGRITY; lab.Label.Sid = il; ok = SetTokenInformation(it, TokenIntegrityLevel, &lab, sizeof(lab) + GetLengthSid(il)); }
    CHECK(ok && lowev, "a low-integrity token and an object for it (%lu)", GetLastError());
    if (ok && SetThreadToken(NULL, it)) {
        SetLastError(0); h = g_ooev(EVENT_MODIFY_STATE, FALSE, "KXOSD_live_3"); e = GetLastError(); CHECK(!h && e == ERROR_ACCESS_DENIED, "low integrity: another program's event refused (%p, %lu)", h, e); if (h) CloseHandle(h);
        SetLastError(0); h = g_ooev(EVENT_MODIFY_STATE, FALSE, "KXOSD_low"); e = GetLastError(); CHECK(h != NULL, "low integrity: the event labelled low opens (%lu)", e); if (h) CloseHandle(h);
        SetThreadToken(NULL, NULL);
    } else CHECK(0, "SetThreadToken (%lu)", GetLastError());
    if (il) LocalFree(il);
    if (it) CloseHandle(it);
    if (rt) CloseHandle(rt);
    if (tok) CloseHandle(tok);
    if (lowev) CloseHandle(lowev);
    if (live.hProcess) { TerminateProcess(live.hProcess, 0); CloseHandle(live.hProcess); }
    if (ready) CloseHandle(ready);
}
static volatile LONG g_laa_churn_bad, g_laa_churn_ok;
static DWORD WINAPI laa_churn(LPVOID p)
{
    int i; (void)p;
    for (i = 0; i < 300; i++) {
        DWORD r = (DWORD)(ULONG_PTR)lva(NULL, 0x400000, MEM_RESERVE, PAGE_NOACCESS), al, q;
        if (r < 0x80000000UL) { if (r) VirtualFree((LPVOID)(ULONG_PTR)r, 0, MEM_RELEASE); continue; }
        al = (r + 0x1FFFFF) & ~0x1FFFFFUL;
        if (!lvf((LPVOID)(ULONG_PTR)r, 0, MEM_RELEASE)) { InterlockedIncrement(&g_laa_churn_bad); continue; }
        q = (DWORD)(ULONG_PTR)lva((LPVOID)(ULONG_PTR)al, 0x200000, MEM_RESERVE, PAGE_NOACCESS);
        if (!q) continue;
        if (lvf((LPVOID)(ULONG_PTR)q, 0, MEM_RELEASE)) InterlockedIncrement(&g_laa_churn_ok); else InterlockedIncrement(&g_laa_churn_bad);
        if (!(i & 7)) Sleep(0);
    }
    return 0;
}
static HANDLE g_laa_th[2];
static void laa_churn_run(void)                     /* resume the suspended churn threads, wait for them */
{
    int k;
    for (k = 0; k < 2; k++) if (g_laa_th[k]) ResumeThread(g_laa_th[k]);
    for (k = 0; k < 2; k++) if (g_laa_th[k]) { WaitForSingleObject(g_laa_th[k], 120000); CloseHandle(g_laa_th[k]); g_laa_th[k] = NULL; }
}
static void test_laa(void)
{
    BYTE *b = (BYTE *)GetModuleHandleA(NULL); IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + *(LONG *)(b + 0x3C));
    DWORD lent, r, q, fr0, fr1, i, bad, old; MEMORY_BASIC_INFORMATION m;
    LOG("[above 2 GB (large address aware)]\n");
    CHECK(nt->FileHeader.Characteristics & IMAGE_FILE_LARGE_ADDRESS_AWARE, "kextest.exe is large address aware");
    if (!laa_resolve()) { CHECK(0, "kexnt memory exports"); return; }
    {   typedef VOID (WINAPI *T_PNM)(void); T_PNM pnm = (T_PNM)GetProcAddress(kx, "KexPatchNtModules"); if (pnm) pnm(); }
    fr0 = laa_shared_free();
    /* build 132: the churn threads (below) are created now, suspended: once 2 GB is full there is no room left
     * for their 2 MB stacks (measured: CreateThread error 8, largest free block 4032 KB -> the churn never ran) */
    {   int k; DWORD id; g_laa_churn_bad = g_laa_churn_ok = 0;
        for (k = 0; k < 2; k++) g_laa_th[k] = CreateThread(NULL, 0, laa_churn, NULL, CREATE_SUSPENDED, &id); }
    lent = laa_fill();
    LOG("    %d blocks of 2 MB below 2 GB, then %08lx; shared arena free %lu MB before\n", laa_npriv, lent, fr0 >> 20);
    CHECK(lent >= 0x80000000UL && !(lent & 0x1FFFFF), "2 GB full: a 2 MB reservation lands above 2 GB, 2 MB aligned (%08lx)", lent);
    if (lent) {
        BYTE *p = (BYTE *)(ULONG_PTR)lent;
        BOOL committed = lva(p + 0x10000, 0x10000, MEM_COMMIT, PAGE_READWRITE) == p + 0x10000;
        CHECK(committed, "commit 64 KB inside it (error %lu)", committed ? 0 : GetLastError());
        if (!committed) { laa_unfill(); laa_churn_run(); return; }   /* build 131: writing to it now would only crash kextest */
        memset(p + 0x10000, 0x5A, 0x10000); for (bad = 0, i = 0; i < 0x10000; i++) if (p[0x10000 + i] != 0x5A) bad++;
        CHECK(bad == 0, "write/read in it (%lu wrong)", bad);
        CHECK(lva(p + 0x10000, 0x10000, 0x00080000, PAGE_READWRITE) == p + 0x10000 && p[0x10000] == 0, "MEM_RESET in it gives the pages back (%02x)", p[0x10000]);
        CHECK(lvp(p + 0x10000, 0x1000, PAGE_READONLY, &old), "VirtualProtect in it (%lu)", GetLastError());
        CHECK(lvf(p + 0x10000, 0x10000, MEM_DECOMMIT), "decommit in it (%lu)", GetLastError());
        VirtualQuery(p, &m, sizeof(m));
        CHECK(m.State == MEM_RESERVE && m.AllocationBase == p, "VirtualQuery: reserved, its own allocation (state %lx)", m.State);
        {   /* the small holes below 2 GB first take 256 KB blocks; the first one that does not fit goes up */
            static DWORD small[2000]; int ns = 0;
            for (;;) { r = (DWORD)(ULONG_PTR)lva(NULL, 0x40000, MEM_RESERVE, PAGE_NOACCESS);
                       if (!r || r >= 0x80000000UL || ns == 2000) break; small[ns++] = r; }
            LOG("    %d blocks of 256 KB still fitted below 2 GB\n", ns);
            while (ns) VirtualFree((LPVOID)(ULONG_PTR)small[--ns], 0, MEM_RELEASE);
        }
        CHECK(r >= 0x80000000UL && !(r & 0x3FFFF), "256 KB reservation above 2 GB, 256 KB aligned (%08lx)", r);
        if (r >= 0x80000000UL) CHECK(lvf((LPVOID)(ULONG_PTR)r, 0, MEM_RELEASE), "release the 256 KB block");
        r = (DWORD)(ULONG_PTR)lva(NULL, 64u << 20, MEM_RESERVE, PAGE_NOACCESS);
        CHECK(r == 0, "64 MB in one piece is not placed above 2 GB (%08lx)", r);
        if (r) lvf((LPVOID)(ULONG_PTR)r, 0, MEM_RELEASE);
        /* allocator retry: release a 4 MB block, then ask for 2 MB at an aligned address inside it */
        r = (DWORD)(ULONG_PTR)lva(NULL, 0x400000, MEM_RESERVE, PAGE_NOACCESS);
        if (r >= 0x80000000UL) {
            DWORD al = (r + 0x1FFFFF) & ~0x1FFFFFUL;
            CHECK(lvf((LPVOID)(ULONG_PTR)r, 0, MEM_RELEASE) && laa_state(r) == MEM_FREE, "release 4 MB block");
            q = (DWORD)(ULONG_PTR)lva((LPVOID)(ULONG_PTR)al, 0x200000, MEM_RESERVE, PAGE_NOACCESS);
            CHECK(q == al, "reservation at an aligned address up there (%08lx asked, %08lx got)", al, q);
            if (q) CHECK(lvf((LPVOID)(ULONG_PTR)q, 0, MEM_RELEASE), "release it");
        } else CHECK(0, "4 MB block above 2 GB (%08lx)", r);
        CHECK(!lvf((LPVOID)0xBFF70000, 0, MEM_RELEASE), "a Windows block up there is not ours to release");
        {   /* build 128: two threads doing PartitionAlloc's "reserve 4 MB, release, reserve 2 MB aligned inside, release"
             * at once. Build 127 removed the wrong thread's entry when both got the same address -> release refused */
            CHECK(g_laa_th[0] && g_laa_th[1], "two churn threads created before 2 GB was filled");
            laa_churn_run();
            LOG("    2 threads x 300 reserve/release rounds above 2 GB: %ld ok, %ld releases refused\n", g_laa_churn_ok, g_laa_churn_bad);
            CHECK(g_laa_churn_bad == 0 && g_laa_churn_ok > 0, "no release refused when two threads reuse the same addresses (%ld refused)", g_laa_churn_bad);
        }
        CHECK(lvf(p, 0, MEM_RELEASE) && laa_state(lent) == MEM_FREE, "release the first block: free again");
    }
    laa_unfill();
    laa_churn_run();                                /* not run when the 2 GB fill failed: let them end */
    fr1 = laa_shared_free();
    LOG("    shared arena free %lu MB after\n", fr1 >> 20);
    CHECK(fr1 + 0x100000 >= fr0, "shared arena back to where it was (%lu -> %lu KB)", fr0 >> 10, fr1 >> 10);
    /* blocks of processes that end: exit, end themselves (as Chrome's tabs do), are ended, crash */
    fr0 = laa_shared_free();
    laa_child_run("exit");
    laa_child_run("selfterm");
    laa_child_run("wait");
    laa_child_run("crash");
    laa_id_reused(); laa_child_run("closes"); laa_table_check();
    fr1 = laa_shared_free();
    LOG("    shared arena free %lu MB before the children, %lu MB after\n", fr0 >> 20, fr1 >> 20);
    CHECK(fr1 + 0x100000 >= fr0, "no shared arena left behind by the children (%lu -> %lu KB)", fr0 >> 10, fr1 >> 10);
}

/* build 122: MEM_RESET / DiscardVirtualMemory give private pages back (decommit + commit: zero, still committed) */
/* build 124: installer functions (installer_ext.c) */
static void test_installer(void)
{
    typedef DWORD (WINAPI *T_QDDA)(LPCSTR, LPSTR, DWORD);
    typedef DWORD (WINAPI *T_QDDW)(LPCWSTR, LPWSTR, DWORD);
    typedef BOOL (WINAPI *T_NUMA)(PULONG);
    typedef UINT (WINAPI *T_WOW)(LPSTR, UINT);
    typedef ULONG (WINAPI *T_ST)(PVOID, LPCWSTR, PVOID);
    typedef ULONG (WINAPI *T_ETG)(PVOID *, ULONG, PULONG);
    typedef LONG (WINAPI *T_SD)(ULONG);
    typedef BOOLEAN (WINAPI *T_GCON)(int, LPWSTR, PULONG);
    typedef UINT (WINAPI *T_EPX)(LPCWSTR, LPCWSTR, DWORD, DWORD, WCHAR *, DWORD *, LPWSTR, LPDWORD);
    typedef struct { LPCWSTR data; int type; DWORD order; UINT status; } SEQ;
    typedef UINT (WINAPI *T_DPS)(LPCWSTR, LPCWSTR, DWORD, DWORD, SEQ *);
    T_QDDA qa = (T_QDDA)GetProcAddress(kx, "QueryDosDeviceA");
    T_QDDW qw = (T_QDDW)GetProcAddress(kx, "QueryDosDeviceW");
    T_NUMA numa = (T_NUMA)GetProcAddress(kx, "GetNumaHighestNodeNumber");
    T_WOW wow = (T_WOW)GetProcAddress(kx, "GetSystemWow64DirectoryA");
    T_ST st = (T_ST)GetProcAddress(kx, "StartTraceW");
    T_ETG etg = (T_ETG)GetProcAddress(kx, "EnumerateTraceGuids");
    T_SD sd = (T_SD)GetProcAddress(kx, "NtShutdownSystem");
    T_GCON gcon = (T_GCON)GetProcAddress(kx, "GetComputerObjectNameW");
    T_EPX epx = (T_EPX)GetProcAddress(kx, "MsiEnumProductsExW");
    T_DPS dps = (T_DPS)GetProcAddress(kx, "MsiDeterminePatchSequenceW");
    char b[512], c[8]; WCHAR w[128], code[39]; DWORD r, i; ULONG u = 99; SEQ seq[2]; BOOL has_c = FALSE;
    LOG("[installers]\n");
    CHECK(qa && qw && numa && wow && st && etg && sd && gcon && epx && dps, "installer functions exported by kexnt");
    if (!qa || !qw || !numa || !wow || !st || !etg || !sd || !gcon || !epx || !dps) return;
    r = qa("C:", b, sizeof(b));
    LOG("    QueryDosDevice(C:) = %lu \"%s\"\n", r, r ? b : "");
    CHECK(r == (DWORD)lstrlenA(b) + 2 && !strncmp(b, "\\Device\\HarddiskVolume", 22) && !b[r - 1],
          "QueryDosDeviceA(C:) -> \\Device\\HarddiskVolumeN, count includes both zeros");
    r = qa(NULL, b, sizeof(b));
    for (i = 0; r && i < r && b[i]; i += lstrlenA(b + i) + 1) if (!lstrcmpA(b + i, "C:")) has_c = TRUE;
    CHECK(r > 3 && has_c && !b[r - 1] && !b[r - 2], "QueryDosDeviceA(NULL) lists C: (%lu chars)", r);
    SetLastError(0); r = qa("QQ:", b, sizeof(b));
    CHECK(r == 0 && GetLastError() == ERROR_FILE_NOT_FOUND, "unknown device -> ERROR_FILE_NOT_FOUND (%lu)", GetLastError());
    SetLastError(0); r = qa("C:", c, sizeof(c));
    CHECK(r == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "small buffer -> ERROR_INSUFFICIENT_BUFFER (%lu)", GetLastError());
    r = qa("NUL", b, sizeof(b)); CHECK(r && !lstrcmpA(b, "\\Device\\Null"), "NUL -> \\Device\\Null");
    r = qa("COM2", b, sizeof(b)); CHECK(r && !lstrcmpA(b, "\\Device\\Serial1"), "COM2 -> \\Device\\Serial1");
    r = qw(L"c:", w, 128); CHECK(r > 2 && w[0] == L'\\' && w[r - 1] == 0, "QueryDosDeviceW(c:) (%lu)", r);
    CHECK(numa(&u) && u == 0, "GetNumaHighestNodeNumber -> node 0 (%lu)", u);
    SetLastError(0); r = wow(b, sizeof(b));
    CHECK(r == 0 && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "GetSystemWow64DirectoryA: 32-bit Windows (%lu)", GetLastError());
    { char props[256]; ULONGLONG h = 0; memset(props, 0, sizeof(props));
      CHECK(st(&h, L"kextest", props) == ERROR_ACCESS_DENIED, "StartTraceW -> ERROR_ACCESS_DENIED"); }
    u = 5; CHECK(etg(NULL, 0, &u) == ERROR_SUCCESS && u == 0, "EnumerateTraceGuids lists none");
    CHECK(sd(7) == (LONG)0xC000000DL, "NtShutdownSystem(7) refused without shutting down");
    u = 128; CHECK(!gcon(1, w, &u) && GetLastError() == ERROR_CANT_ACCESS_DOMAIN_INFO, "GetComputerObjectNameW: not in a domain");
    r = epx(NULL, L"S-1-5-21-1", 7, 0, code, NULL, NULL, NULL);
    CHECK(r == ERROR_NO_MORE_ITEMS, "MsiEnumProductsExW for a user SID: none (%u)", r);
    r = epx(NULL, NULL, 4, 0, code, NULL, NULL, NULL);
    LOG("    MsiEnumProductsExW machine #0: %u\n", r);
    CHECK(r == ERROR_SUCCESS || r == ERROR_NO_MORE_ITEMS, "MsiEnumProductsExW machine context answered (%u)", r);
    {   typedef DWORD (WINAPI *T_GPPS)(LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, DWORD, LPCWSTR);
        T_GPPS gp = (T_GPPS)GetProcAddress(kx, "GetPrivateProfileStringW");
        WCHAR v[32]; FILE *f = fopen("C:\\KEXTEST\\KXINI.INI", "w");
        if (f) { fprintf(f, "[S]\nK0=abc\nK1=\n"); fclose(f); }
        CHECK(gp != NULL, "GetPrivateProfileStringW exported by kexnt");
        if (gp) {
            r = gp(L"S", L"K0", L"\n", v, 32, L"C:\\KEXTEST\\KXINI.INI");
            CHECK(r == 3 && !lstrcmpW(v, L"abc"), "INI: existing key (%lu)", r);
            r = gp(L"S", L"K1", L"\n", v, 32, L"C:\\KEXTEST\\KXINI.INI");
            CHECK(r == 0 && v[0] == 0, "INI: empty key stays empty (%lu)", r);
            r = gp(L"S", L"K9", L"\n", v, 32, L"C:\\KEXTEST\\KXINI.INI");
            CHECK(r == 1 && v[0] == L'\n', "INI: missing key returns the default \\n as on NT - NSIS 3 (%lu, %04x)", r, v[0]);
            r = gp(L"S", L"K9", L"dflt  ", v, 32, L"C:\\KEXTEST\\KXINI.INI");
            CHECK(r == 4 && !lstrcmpW(v, L"dflt"), "INI: trailing spaces of the default removed (%lu)", r);
            r = gp(L"S", L"K0", L"\n", v, 2, L"C:\\KEXTEST\\KXINI.INI");
            CHECK(r == 1 && v[0] == L'a' && v[1] == 0, "INI: truncated to the buffer (%lu)", r);
            r = gp(L"S", L"K9", L"\n", v, 32, L"C:\\KEXTEST\\NOFILE.INI");
            CHECK(r == 1 && v[0] == L'\n', "INI: missing file returns the default (%lu)", r);
        }
        DeleteFileA("C:\\KEXTEST\\KXINI.INI");
    }
    {   /* build 125: "\\?\" long-path prefix on CreateFile (VLC/Qt read loop) */
        typedef HANDLE (WINAPI *T_CFW)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
        T_CFW cfw = (T_CFW)GetProcAddress(kx, "CreateFileW");
        FILE *f = fopen("C:\\KEXTEST\\KXLP.TXT", "w"); char rb[16]; DWORD g1 = 0, g2 = 9; HANDLE h;
        if (f) { fputs("abc", f); fclose(f); }
        h = cfw ? cfw(L"\\\\?\\C:\\KEXTEST\\KXLP.TXT", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL) : INVALID_HANDLE_VALUE;
        CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW with the \\\\?\\ prefix opens the file");
        if (h != INVALID_HANDLE_VALUE) {
            ReadFile(h, rb, sizeof(rb), &g1, NULL); ReadFile(h, rb, sizeof(rb), &g2, NULL);
            CHECK(GetFileType(h) == FILE_TYPE_DISK && GetFileSize(h, NULL) == 3 && g1 == 3 && g2 == 0,
                  "\\\\?\\ file: disk type, size 3, then end of file (type %lu, size %lu, reads %lu %lu)", GetFileType(h), GetFileSize(h, NULL), g1, g2);
            CloseHandle(h);
        }
        DeleteFileA("C:\\KEXTEST\\KXLP.TXT");
    }
    {   /* build 125: FormatMessageW inserts as on NT (VS 2010 setup "%1!I64u!") */
        typedef DWORD (WINAPI *T_FM)(DWORD, LPCVOID, DWORD, DWORD, LPWSTR, DWORD, va_list *);
        T_FM fm = (T_FM)GetProcAddress(kx, "FormatMessageW");
        DWORD_PTR av[4]; WCHAR *ob = NULL, sb[64]; DWORD fr;
        CHECK(fm != NULL, "FormatMessageW exported by kexnt");
        if (fm) {
            av[0] = 1234567890; av[1] = 2; av[2] = (DWORD_PTR)L"C:"; av[3] = 0;   /* %1!I64u! = 2*2^32+1234567890 */
            SetLastError(0);
            fr = fm(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_ARGUMENT_ARRAY,
                    L"%3 has %1!I64u! bytes%0", 0, 0, (LPWSTR)&ob, 0, (va_list *)av);
            CHECK(fr && ob && !lstrcmpW(ob, L"C: has 9824502482 bytes") && GetLastError() == 0,
                  "FormatMessageW %%1!I64u! (%lu, last error %lu)", fr, GetLastError());
            if (ob) LocalFree(ob);
            av[0] = 42; av[1] = 7;
            fr = fm(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_ARGUMENT_ARRAY, L"[%1!04u!|%2!-3x!|%%]", 0, 0, sb, 64, (va_list *)av);
            LOG("    FormatMessageW width/flags: %lu \"%ls\"\n", fr, fr ? sb : L"");
            CHECK(fr == 12 && !lstrcmpW(sb, L"[0042|7  |%]"), "FormatMessageW width/flags (%lu)", fr);   /* 12 characters */
            fr = fm(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_ARGUMENT_ARRAY, L"abcdef", 0, 0, sb, 3, (va_list *)av);
            CHECK(fr == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "FormatMessageW small buffer");
        }
    }
    {   /* build 125: what WiX Burn (VC++ 2013+ setups) needs */
        typedef DWORD (WINAPI *T_SEA)(ULONG, void *, void *, void **);
        typedef DWORD (WINAPI *T_SNSI)(LPWSTR, DWORD, DWORD, PVOID, PVOID, PVOID, PVOID);
        typedef BOOL (WINAPI *T_CAC)(ULONG_PTR *, LPCWSTR, LPCWSTR, DWORD, DWORD);
        typedef BOOL (WINAPI *T_CRC)(ULONG_PTR, DWORD);
        typedef UINT (WINAPI *T_SLX)(LPCWSTR, LPCWSTR, DWORD, DWORD, LPCWSTR, DWORD);
        T_SEA sea = (T_SEA)GetProcAddress(kx, "SetEntriesInAclW");
        T_SNSI snsi = (T_SNSI)GetProcAddress(kx, "SetNamedSecurityInfoW");
        T_CAC cac = (T_CAC)GetProcAddress(kx, "CryptAcquireContextW");
        T_SLX slx = (T_SLX)GetProcAddress(kx, "MsiSourceListAddSourceExW");
        T_CRC crc = (T_CRC)GetProcAddress(GetModuleHandleA("ADVAPI32.DLL"), "CryptReleaseContext");
        HMODULE msi = LoadLibraryA("MSI.DLL");
        CHECK(sea && snsi && cac && slx, "SetEntriesInAclW, SetNamedSecurityInfoW, CryptAcquireContextW, MsiSourceListAddSourceExW exported");
        if (sea && snsi) {
            static BYTE everyone[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
            struct { DWORD perm, mode, inherit; void *multi; DWORD mop, form, type; void *name; } ea[2];
            BYTE *acl = NULL; DWORD e;
            ZeroMemory(ea, sizeof(ea));
            ea[0].perm = 0x1F01FF; ea[0].mode = 2 /* SET_ACCESS */; ea[0].inherit = 3; ea[0].form = 0 /* TRUSTEE_IS_SID */; ea[0].name = everyone;
            ea[1].perm = 0x10000; ea[1].mode = 3 /* DENY_ACCESS */; ea[1].form = 0; ea[1].name = everyone;
            e = sea(2, ea, NULL, (void **)&acl);
            CHECK(e == 0 && acl && acl[0] == 2 && *(WORD *)(acl + 4) == 2 && acl[8] == 1 /* deny first */ && acl[8 + 1] == 0 &&
                  *(DWORD *)(acl + 8 + 4) == 0x10000 && acl[8 + 20] == 0 && acl[8 + 21] == 3 && *(WORD *)(acl + 2) == 8 + 2 * 20,
                  "SetEntriesInAclW builds an ACL (deny ACE first, %lu)", e);
            if (acl) LocalFree(acl);
            e = snsi(L"C:\\", 1 /* SE_FILE_OBJECT */, 4 /* DACL */, NULL, NULL, NULL, NULL);
            CHECK(e == 0, "SetNamedSecurityInfoW(C:\\) succeeds (%lu)", e);
            e = snsi(L"C:\\no such folder kx", 1, 4, NULL, NULL, NULL, NULL);
            CHECK(e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND, "SetNamedSecurityInfoW on a missing file fails (%lu)", e);
        }
        if (cac) {
            ULONG_PTR prov = 0; BOOL ok = cac(&prov, NULL, NULL, 1 /* PROV_RSA_FULL */, 0xF0000000UL | 0x40 /* VERIFYCONTEXT|SILENT */);
            CHECK(ok && prov, "CryptAcquireContextW(VERIFYCONTEXT|CRYPT_SILENT) works (%lu)", ok ? 0 : GetLastError());
            if (ok && crc) crc(prov, 0);
        }
        if (slx) {
            UINT u2 = slx(L"{00000000-0000-0000-0000-000000000000}", NULL, 4, 0x40000000UL | 1, L"C:\\", 0);
            CHECK(u2 == ERROR_UNKNOWN_PATCH, "MsiSourceListAddSourceExW(patch) -> ERROR_UNKNOWN_PATCH (%u)", u2);
            u2 = slx(L"{00000000-0000-0000-0000-000000000000}", NULL, 4, 1, L"C:\\", 0);
            CHECK(u2 == ERROR_UNKNOWN_PRODUCT || u2 == ERROR_BAD_CONFIGURATION, "MsiSourceListAddSourceExW(unknown product) -> %u", u2);
        }
        CHECK(msi == NULL || GetProcAddress(msi, "MsiSourceListAddSourceExW") != NULL, "GetProcAddress(msi.dll, MsiSourceListAddSourceExW) found");
        if (msi) FreeLibrary(msi);
    }
    {   /* build 126: UTF-16 INI files (NSIS 3 InstallOptions ioSpecial.ini) */
        typedef DWORD (WINAPI *T_GS)(LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, DWORD, LPCWSTR);
        typedef UINT (WINAPI *T_GI)(LPCWSTR, LPCWSTR, INT, LPCWSTR);
        typedef BOOL (WINAPI *T_WS)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
        T_GS gs = (T_GS)GetProcAddress(kx, "GetPrivateProfileStringW");
        T_GI gi = (T_GI)GetProcAddress(kx, "GetPrivateProfileIntW");
        T_WS ws = (T_WS)GetProcAddress(kx, "WritePrivateProfileStringW");
        char tp[MAX_PATH]; WCHAR wf[MAX_PATH], v[64]; HANDLE f; DWORD w2; BYTE head[2] = {0};
        static const WCHAR body[] = L"\xFEFF[Settings]\r\nNumFields=3\r\n[Field 1]\r\nType = bitmap \r\nLeft=\"0\"\r\n";
        CHECK(gs && gi && ws, "GetPrivateProfileIntW / WritePrivateProfileStringW exported by kexnt");
        GetTempPathA(MAX_PATH, tp); lstrcatA(tp, "kxuini.ini");
        MultiByteToWideChar(CP_ACP, 0, tp, -1, wf, MAX_PATH);
        f = CreateFileA(tp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) { WriteFile(f, body, sizeof(body) - sizeof(WCHAR), &w2, NULL); CloseHandle(f); }
        if (gs && gi && ws && f != INVALID_HANDLE_VALUE) {
            DWORD r = gs(L"field 1", L"TYPE", L"x", v, 64, wf);
            CHECK(r == 6 && !lstrcmpW(v, L"bitmap"), "UTF-16 INI: value read (%lu)", r);
            CHECK(gi(L"Settings", L"NumFields", 7, wf) == 3 && gi(L"Settings", L"Nope", 7, wf) == 7, "UTF-16 INI: GetPrivateProfileIntW");
            r = gs(L"Field 1", L"Left", L"x", v, 64, wf); CHECK(r == 1 && v[0] == L'0', "UTF-16 INI: quotes removed");
            CHECK(ws(L"Field 1", L"Text", L"C:\\a.bmp", wf) && ws(L"Field 2", L"Type", L"label", wf) && ws(L"Settings", L"NumFields", L"4", wf),
                  "UTF-16 INI: WritePrivateProfileStringW");
            r = gs(L"Field 1", L"Text", L"x", v, 64, wf);
            CHECK(r == 8 && !lstrcmpW(v, L"C:\\a.bmp") && gi(L"Settings", L"NumFields", 0, wf) == 4 &&
                  gs(L"Field 2", L"Type", L"", v, 64, wf) == 5, "UTF-16 INI: written values read back");
            r = gs(NULL, NULL, L"", v, 64, wf);
            CHECK(r == 25 && !lstrcmpW(v, L"Settings") && !lstrcmpW(v + 9, L"Field 1") && !lstrcmpW(v + 17, L"Field 2"), "UTF-16 INI: section list (%lu)", r);
            ws(L"Field 2", NULL, NULL, wf); ws(L"Field 1", L"Left", NULL, wf);
            CHECK(gs(L"Field 2", L"Type", L"d", v, 64, wf) == 1 && v[0] == L'd' && gs(L"Field 1", L"Left", L"d", v, 64, wf) == 1 && v[0] == L'd',
                  "UTF-16 INI: key and section deleted");
            f = CreateFileA(tp, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            if (f != INVALID_HANDLE_VALUE) { ReadFile(f, head, 2, &w2, NULL); CloseHandle(f); }
            CHECK(head[0] == 0xFF && head[1] == 0xFE, "UTF-16 INI: file still UTF-16");
        }
        DeleteFileA(tp);
    }
    {   /* build 126: activation contexts (Firefox 52 xul.dll), NTDLL present, RtlGetVersion */
        typedef HANDLE (WINAPI *T_CAC)(void *); typedef BOOL (WINAPI *T_AAC)(HANDLE, ULONG_PTR *);
        typedef BOOL (WINAPI *T_DAC)(DWORD, ULONG_PTR); typedef VOID (WINAPI *T_RAC)(HANDLE);
        typedef LONG (WINAPI *T_RGV)(OSVERSIONINFOW *);
        T_CAC cac = (T_CAC)GetProcAddress(kx, "CreateActCtxW"); T_AAC aac = (T_AAC)GetProcAddress(kx, "ActivateActCtx");
        T_DAC dac = (T_DAC)GetProcAddress(kx, "DeactivateActCtx"); T_RAC rac = (T_RAC)GetProcAddress(kx, "ReleaseActCtx");
        T_RGV rgv = (T_RGV)GetProcAddress(kx, "RtlGetVersion");
        CHECK(cac && aac && dac && rac && rgv, "CreateActCtxW / ActivateActCtx / DeactivateActCtx / ReleaseActCtx / RtlGetVersion exported");
        CHECK(GetModuleHandleA("ntdll") != NULL, "GetModuleHandle(ntdll) finds NTDLL in a modern process, as on NT");
        if (cac && aac && dac && rac) {
            DWORD ac[8] = { 32, 0, 0, 0, 0, 0, 0, 0 }; WCHAR mf[] = L"x.manifest"; HANDLE h; ULONG_PTR ck = 0;
            ac[2] = (DWORD)(ULONG_PTR)mf;
            h = cac(ac);
            CHECK(h && h != INVALID_HANDLE_VALUE && aac(h, &ck) && ck && dac(0, ck), "activation context created, activated, deactivated");
            if (h && h != INVALID_HANDLE_VALUE) rac(h);
        }
        if (rgv) {
            OSVERSIONINFOW v; OSVERSIONINFOA a; LONG st;
            ZeroMemory(&v, sizeof(v)); v.dwOSVersionInfoSize = sizeof(v); a.dwOSVersionInfoSize = sizeof(a);
            st = rgv(&v); GetVersionExA(&a);
            LOG("    RtlGetVersion %08lx: %lu.%lu.%lu, GetVersionExA %lu.%lu\n", st, v.dwMajorVersion, v.dwMinorVersion, v.dwBuildNumber, a.dwMajorVersion, a.dwMinorVersion);
            CHECK(st == 0 && v.dwMajorVersion == a.dwMajorVersion && v.dwMinorVersion == a.dwMinorVersion, "RtlGetVersion = what GetVersionEx reports to this program");
        }
    }
    seq[0].data = L"x.msp"; seq[0].type = 0; seq[0].order = 5; seq[0].status = 0; seq[1] = seq[0];
    r = dps(L"{00000000-0000-0000-0000-000000000000}", NULL, 4, 2, seq);
    CHECK(r == ERROR_SUCCESS && seq[0].order == (DWORD)-1 && seq[1].status == ERROR_PATCH_TARGET_NOT_FOUND,
          "MsiDeterminePatchSequenceW: patches do not apply");
}

static void test_discard(void)
{
    typedef DWORD (WINAPI *T_DVM)(PVOID, SIZE_T);
    typedef LPVOID (WINAPI *T_VA)(LPVOID, SIZE_T, DWORD, DWORD);
    T_DVM dvm = (T_DVM)GetProcAddress(kx, "DiscardVirtualMemory");
    T_VA va = (T_VA)GetProcAddress(kx, "VirtualAlloc");
    BYTE *p; DWORD i, r, bad = 0; MEMORY_BASIC_INFORMATION m; LPVOID q;
    LOG("[discarded memory]\n");
    CHECK(dvm && va, "DiscardVirtualMemory / VirtualAlloc exported by kexnt");
    if (!dvm || !va) return;
    p = (BYTE *)VirtualAlloc(NULL, 0x100000, MEM_COMMIT, PAGE_READWRITE);
    CHECK(p != NULL, "1 MB committed");
    if (!p) return;
    memset(p, 0x5A, 0x100000);
    r = dvm(p + 0x800, 0x100000 - 0x800);
    CHECK(r == ERROR_SUCCESS, "DiscardVirtualMemory result %lu", r);
    for (i = 0; i < 0x1000; i++) if (p[i] != 0x5A) bad++;
    CHECK(bad == 0, "partial first page kept its contents (%lu changed)", bad);
    VirtualQuery(p + 0x1000, &m, sizeof(m));
    CHECK(m.State == MEM_COMMIT && m.Protect == PAGE_READWRITE, "discarded pages still committed, read-write (state %lx, protect %lx)", m.State, m.Protect);
    LOG("    after discard: second page byte %02x (00 = given back)\n", p[0x1000]);
    CHECK(p[0x1000] == 0 && p[0xFFFFF] == 0, "discarded pages read zero (%02x %02x)", p[0x1000], p[0xFFFFF]);
    p[0x2000] = 7; CHECK(p[0x2000] == 7, "discarded page writable");
    memset(p, 0x33, 0x100000);
    q = va(p, 0x100000, 0x00080000 /* MEM_RESET */, PAGE_READWRITE);
    CHECK(q == p, "VirtualAlloc(MEM_RESET) returns the address (%p)", q);
    VirtualQuery(p + 0x8000, &m, sizeof(m));
    CHECK(m.State == MEM_COMMIT && p[0x8000] == 0, "MEM_RESET pages committed and zero (state %lx, byte %02x)", m.State, p[0x8000]);
    q = va(p, 0x100000, 0x01000000 /* MEM_RESET_UNDO */, PAGE_READWRITE);
    CHECK(q == NULL, "MEM_RESET_UNDO after a real reset reports the data is gone (%p)", q);
    VirtualFree(p, 0, MEM_RELEASE);
}

/* build 131: "kextest only ... mods ..." - this process's module list (hang bisection: what differs between VMs) */
static void test_mods(void)
{
    HANDLE sn = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, 0); MODULEENTRY32 me; int n = 0;
    LOG("[modules]\n");
    if (sn == INVALID_HANDLE_VALUE) { LOG("    snapshot failed %lu\n", GetLastError()); return; }
    me.dwSize = sizeof(me);
    if (Module32First(sn, &me)) do {
        WIN32_FILE_ATTRIBUTE_DATA fa; SYSTEMTIME st; memset(&st, 0, sizeof(st)); fa.nFileSizeLow = 0;
        if (GetFileAttributesExA(me.szExePath, GetFileExInfoStandard, &fa)) FileTimeToSystemTime(&fa.ftLastWriteTime, &st);
        LOG("    mod %08lx %8lu %10lu %04u-%02u-%02u %s\n", (unsigned long)(DWORD_PTR)me.modBaseAddr, me.modBaseSize,
            fa.nFileSizeLow, st.wYear, st.wMonth, st.wDay, me.szExePath);
        n++;
    } while (Module32Next(sn, &me));
    CloseHandle(sn);
    LOG("    %d modules\n", n);
}

/* build 131: "only ... hangdump" - ask kexnt's hang watcher (hang_ext.c) for KEXHANG_kextest.LOG: every thread, now */
static void test_hangdump(void)
{
    HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, "KexNG_ThreadDump");
    LOG("[thread dump] %s\n", ev ? "asked kexnt for KEXHANG_kextest.LOG" : "no listener");
    if (ev) { PulseEvent(ev); CloseHandle(ev); Sleep(4000); }
}

/* build 131 hang hunt: "kextest dwstep N" - Windows 10 DWrite.dll in steps (1 load, 2 +factory, 3 +font collection,
 * 4 +FreeLibrary after 3), then a normal exit: which step leaves the process unable to finish ExitProcess */
static int dw_step(int n)
{
    typedef HRESULT (WINAPI *T_DCF)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
    char path[MAX_PATH]; HMODULE h; T_DCF dcf; IDWriteFactory *f = NULL; IDWriteFontCollection *coll = NULL; HRESULT hr;
    g_log = fopen("kextest.log", "a");
    GetSystemDirectoryA(path, sizeof(path) - 16); lstrcatA(path, "\\DWRITE.DLL");
    h = LoadLibraryA(path);
    LOG("dwstep %d: LoadLibrary %p (error %lu)\n", n, (void *)h, h ? 0 : GetLastError());
    if (!h || n < 2) goto out;
    dcf = (T_DCF)(void *)GetProcAddress(h, "DWriteCreateFactory");
    hr = dcf ? dcf(DWRITE_FACTORY_TYPE_SHARED, &kIID_IDWriteFactory, (IUnknown **)&f) : E_FAIL;
    LOG("dwstep %d: factory %08lx\n", n, (unsigned long)hr);
    if (!f || n < 3) goto out;
    hr = IDWriteFactory_GetSystemFontCollection(f, &coll, FALSE);
    LOG("dwstep %d: font collection %08lx\n", n, (unsigned long)hr);
    if (coll) IDWriteFontCollection_Release(coll);
    IDWriteFactory_Release(f); f = NULL;
    if (n >= 4) { LOG("dwstep %d: FreeLibrary %d\n", n, FreeLibrary(h)); }
out:
    LOG("dwstep %d: exiting\n", n); fclose(g_log);
    return 0;
}

/* ---------------- build 131: the sandbox's restricted token (Firefox 115 content processes) ----------------
 * The same calls, in the same order, as Chromium's sandbox (Firefox esr115 security/sandbox/chromium:
 * restricted_token.cc GetRestrictedToken, acl.cc AddSidToDefaultDacl, restricted_token_utils.cc
 * SetTokenIntegrityLevel). Firefox's broker failed with SBOX_ERROR_CANNOT_CREATE_RESTRICTED_TOKEN (49). */
static void test_sbtoken(void)
{
    HANDLE tok = NULL, dup = NULL, rt = NULL, rt2 = NULL; DWORD len = 0, e; BOOL ok; int n0;
    BYTE ubuf[256]; TOKEN_DEFAULT_DACL *dd = NULL; PACL nd = NULL; PSID il = NULL, rsid = NULL;
    SID_AND_ATTRIBUTES deny[1], restr[1]; LUID_AND_ATTRIBUTES privs[1]; EXPLICIT_ACCESSW ea;
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY, world = SECURITY_WORLD_SID_AUTHORITY;
    LOG("[sandbox token]\n");
#define SB(what, expr) do { SetLastError(0); ok = (expr); e = GetLastError(); LOG("    %-52s %s (error %lu)\n", what, ok ? "ok" : "FAILED", ok ? 0 : e); } while (0)
    SB("OpenProcessToken(TOKEN_ALL_ACCESS)", OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &tok));
    CHECK(ok, "OpenProcessToken %lu", e);
    if (!ok) return;
    SB("DuplicateHandle(token, SAME_ACCESS)", DuplicateHandle(GetCurrentProcess(), tok, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS));
    CHECK(ok, "DuplicateHandle of the token %lu", e);
    if (!dup) dup = tok;
    SB("GetTokenInformation(TokenUser)", GetTokenInformation(dup, TokenUser, ubuf, sizeof(ubuf), &len));
    CHECK(ok, "GetTokenInformation(TokenUser) %lu", e);
    AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &deny[0].Sid);
    deny[0].Attributes = SE_GROUP_USE_FOR_DENY_ONLY;
    AllocateAndInitializeSid(&nt, 1, SECURITY_RESTRICTED_CODE_RID, 0, 0, 0, 0, 0, 0, 0, &rsid);
    restr[0].Sid = rsid; restr[0].Attributes = 0;
    memset(privs, 0, sizeof(privs));
    SB("LookupPrivilegeValueW(SeChangeNotifyPrivilege)", LookupPrivilegeValueW(NULL, L"SeChangeNotifyPrivilege", &privs[0].Luid));
    SB("CreateRestrictedToken(1 deny, 0 privs, 1 restricting)", CreateRestrictedToken(dup, 0, 1, deny, 0, NULL, 1, restr, &rt));
    CHECK(ok && rt, "CreateRestrictedToken %lu", e);
    SB("DuplicateTokenEx(TokenPrimary)", DuplicateTokenEx(dup, TOKEN_ALL_ACCESS, NULL, SecurityIdentification, TokenPrimary, &rt2));
    CHECK(ok && rt2, "DuplicateTokenEx %lu", e);
    if (!rt) rt = rt2;
    if (!rt) return;
    len = 0; GetTokenInformation(rt, TokenDefaultDacl, NULL, 0, &len); e = GetLastError();
    LOG("    %-52s length %lu (error %lu)\n", "GetTokenInformation(TokenDefaultDacl, size query)", len, e);
    CHECK(len >= sizeof(TOKEN_DEFAULT_DACL), "TokenDefaultDacl size query gives a length (%lu)", len);
    if (len >= sizeof(TOKEN_DEFAULT_DACL) && (dd = (TOKEN_DEFAULT_DACL *)malloc(len))) {
        SB("GetTokenInformation(TokenDefaultDacl)", GetTokenInformation(rt, TokenDefaultDacl, dd, len, &len));
        CHECK(ok, "GetTokenInformation(TokenDefaultDacl) %lu", e);
        CHECK(ok && dd->DefaultDacl && dd->DefaultDacl->AceCount >= 2 && dd->DefaultDacl->AclSize <= len - 4, "a token has a default DACL (%d entries)", ok && dd->DefaultDacl ? dd->DefaultDacl->AceCount : -1);   /* build 217: Office 2010 reads it unchecked */
        n0 = ok && dd->DefaultDacl ? dd->DefaultDacl->AceCount : 0;
        memset(&ea, 0, sizeof(ea));
        ea.grfAccessPermissions = GENERIC_ALL; ea.grfAccessMode = GRANT_ACCESS; ea.grfInheritance = NO_INHERITANCE;
        ea.Trustee.TrusteeForm = TRUSTEE_IS_SID; ea.Trustee.ptstrName = (LPWSTR)rsid;
        SetLastError(0); e = SetEntriesInAclW(1, &ea, ok ? dd->DefaultDacl : NULL, &nd); ok = e == ERROR_SUCCESS;
        LOG("    %-52s %s (result %lu)\n", "SetEntriesInAclW(+restricted SID)", ok ? "ok" : "FAILED", e);
        CHECK(ok && nd, "SetEntriesInAclW %lu", e);
        CHECK(nd && nd->AceCount == n0 + 1, "it keeps its entries when one is added (%d)", nd ? nd->AceCount : -1);
        if (nd) {
            TOKEN_DEFAULT_DACL nt2; nt2.DefaultDacl = nd;
            SB("SetTokenInformation(TokenDefaultDacl)", SetTokenInformation(rt, TokenDefaultDacl, &nt2, sizeof(nt2)));
            CHECK(ok, "SetTokenInformation(TokenDefaultDacl) %lu", e);
            LocalFree(nd);
        }
        free(dd);
    }
    if (rt2) {                                            /* build 217: an explicit NULL default DACL is read back as NULL (real tokens only) */
        TOKEN_DEFAULT_DACL z = { NULL }; BYTE rb[256]; HKEY k; DWORD v = 1 /* not set = on */, vl = sizeof v; ((TOKEN_DEFAULT_DACL *)rb)->DefaultDacl = (PACL)1;
        if (!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_READ, &k)) { RegQueryValueExA(k, "SandboxEnforce", NULL, NULL, (BYTE *)&v, &vl); RegCloseKey(k); }
        ok = SetTokenInformation(rt2, TokenDefaultDacl, &z, sizeof z) && GetTokenInformation(rt2, TokenDefaultDacl, rb, sizeof rb, &len);
        if (v) CHECK(ok && !((TOKEN_DEFAULT_DACL *)rb)->DefaultDacl, "a default DACL set to NULL is read back as NULL (%p)", (void *)((TOKEN_DEFAULT_DACL *)rb)->DefaultDacl);
    }
    SB("ConvertStringSidToSidW(S-1-16-4096 low integrity)", ConvertStringSidToSidW(L"S-1-16-4096", &il));
    CHECK(ok && il, "ConvertStringSidToSidW %lu", e);
    if (il) {
        BYTE lb[sizeof(TOKEN_MANDATORY_LABEL) + SECURITY_MAX_SID_SIZE]; TOKEN_MANDATORY_LABEL *lab = (TOKEN_MANDATORY_LABEL *)lb;
        lab->Label.Attributes = SE_GROUP_INTEGRITY; lab->Label.Sid = il;
        SB("SetTokenInformation(TokenIntegrityLevel)", SetTokenInformation(rt, TokenIntegrityLevel, lab, sizeof(TOKEN_MANDATORY_LABEL) + GetLengthSid(il)));
        CHECK(ok, "SetTokenInformation(TokenIntegrityLevel) %lu", e);
        LocalFree(il);
    }
    {   HANDLE h2 = NULL;
        SB("DuplicateHandle(new token, TOKEN_ALL_ACCESS)", DuplicateHandle(GetCurrentProcess(), rt, GetCurrentProcess(), &h2, TOKEN_ALL_ACCESS, FALSE, 0));
        CHECK(ok && h2, "DuplicateHandle of the restricted token %lu", e);
        if (h2) CloseHandle(h2);
    }
#undef SB
    FreeSid(deny[0].Sid); FreeSid(rsid);
    if (rt2 && rt2 != rt) CloseHandle(rt2);
    if (rt) CloseHandle(rt);
    if (dup != tok) CloseHandle(dup);
    CloseHandle(tok);
}

/* build 131: what a Windows 98 child started CREATE_SUSPENDED has in memory before it runs (Chromium sandbox:
 * GetProcessBaseAddress reads the child's PEB and EXE header, TransferVariable writes into its EXE) */
static void test_suspchild(void)
{
    STARTUPINFOA si; PROCESS_INFORMATION pi; char cmd[MAX_PATH + 16]; BYTE mz[2] = { 0, 0 }; DWORD got = 0, base, kxb;
    BYTE *me = (BYTE *)GetModuleHandleA(NULL); IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(me + *(LONG *)(me + 0x3C));
    LOG("[suspended child]\n");
    base = nt->OptionalHeader.ImageBase;
    GetModuleFileNameA(NULL, cmd, MAX_PATH); strcat(cmd, " sleeper");
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    {   typedef BOOL (WINAPI *T_CPA)(LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION);
        T_CPA cpa = (T_CPA)GetProcAddress(kx, "CreateProcessA");    /* through kexnt, as an NT 6+ program's call goes */
        if (!cpa || !cpa(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) { CHECK(0, "CreateProcess suspended %lu", GetLastError()); return; } }
    SetLastError(0);
    {   BOOL ok = ReadProcessMemory(pi.hProcess, (LPCVOID)(ULONG_PTR)base, mz, 2, &got);
        LOG("    child EXE header at %08lx before it ran: %s, read %lu, '%c%c' (error %lu)\n", base, ok ? "readable" : "NOT readable", got, mz[0] ? mz[0] : '.', mz[1] ? mz[1] : '.', ok ? 0 : GetLastError()); }
    kxb = 0x6A000000UL;                                  /* the system kexnt.dll (KnownDLLs) */
    {   BYTE k2[2] = { 0, 0 }; BOOL ok; SetLastError(0); ok = ReadProcessMemory(pi.hProcess, (LPCVOID)(ULONG_PTR)kxb, k2, 2, &got);
        LOG("    child kexnt.dll at %08lx before it ran: %s '%c%c' (error %lu)\n", kxb, ok ? "readable" : "NOT readable", k2[0] ? k2[0] : '.', k2[1] ? k2[1] : '.', ok ? 0 : GetLastError()); }
    {   typedef LONG (WINAPI *T_NQIP)(HANDLE, ULONG, PVOID, ULONG, PULONG); T_NQIP q = (T_NQIP)GetProcAddress(kx, "NtQueryInformationProcess");
        struct { LONG exit; PVOID peb; ULONG_PTR aff; LONG prio; ULONG_PTR pid, ppid; } b; LONG st = -1;
        memset(&b, 0, sizeof(b)); if (q) st = q(pi.hProcess, 0, &b, sizeof(b), NULL);
        LOG("    NtQueryInformationProcess(child, basic): status %08lx, PEB %p\n", (unsigned long)st, b.peb);
        if (b.peb) { BYTE pb[0x250]; BOOL ok = ReadProcessMemory(pi.hProcess, b.peb, pb, sizeof(pb), &got);
            LOG("    child PEB read: %s, ImageBaseAddress %08lx\n", ok ? "ok" : "FAILED", ok ? *(DWORD *)(pb + 8) : 0);
            CHECK(ok && *(DWORD *)(pb + 8) == base, "the child's PEB gives its EXE base"); }
        else CHECK(0, "a PEB address for the suspended child");
    }
    {   /* what Chromium's sandbox broker does next to the suspended child (interception.cc, win_utils.cc) */
        BYTE *rb, code[16]; DWORD old = 0, w = 0; BOOL ok; BYTE *gate = (BYTE *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtOpenKey");
        SetLastError(0); rb = (BYTE *)VirtualAllocEx(pi.hProcess, NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        LOG("    VirtualAllocEx(child) %p (error %lu)\n", (void *)rb, rb ? 0 : GetLastError());
        CHECK(rb != NULL, "VirtualAllocEx in the suspended child");
        if (rb) { memset(code, 0x90, sizeof(code)); ok = WriteProcessMemory(pi.hProcess, rb, code, sizeof(code), &w);
            LOG("    WriteProcessMemory(child, its new block) %s (error %lu)\n", ok ? "ok" : "FAILED", ok ? 0 : GetLastError()); CHECK(ok, "write into the child's new block"); }
        if (gate && ReadProcessMemory(pi.hProcess, gate, code, sizeof(code), &w)) {
            SetLastError(0); ok = VirtualProtectEx(pi.hProcess, gate, sizeof(code), PAGE_WRITECOPY, &old);
            LOG("    VirtualProtectEx(child NtOpenKey gate %p, WRITECOPY) %s old %08lx (error %lu)\n", (void *)gate, ok ? "ok" : "FAILED", old, ok ? 0 : GetLastError());
            CHECK(ok, "VirtualProtectEx on the child's code");
            {   /* does a write into the CHILD's code change OUR copy too (pages shared between processes)? */
                BYTE mod[16], mine = gate[15], back[16]; memcpy(mod, code, 16); mod[15] = (BYTE)(code[15] ^ 0x5A);
                SetLastError(0); ok = WriteProcessMemory(pi.hProcess, gate, mod, sizeof(mod), &w);
                LOG("    WriteProcessMemory(child code, 1 byte changed) %s (error %lu)\n", ok ? "ok" : "FAILED", ok ? 0 : GetLastError());
                CHECK(ok, "WriteProcessMemory into the child's code");
                ReadProcessMemory(pi.hProcess, gate, back, 16, &w);
                LOG("    child's copy now %02x (wrote %02x); OUR copy %02x (was %02x)\n", back[15], mod[15], gate[15], mine);
                CHECK(back[15] == mod[15], "the child's code changed");
                CHECK(gate[15] == mine, "our own code did NOT change (code pages are not shared between processes)");
                WriteProcessMemory(pi.hProcess, gate, code, sizeof(code), &w);
            }
            if (old) { ok = VirtualProtectEx(pi.hProcess, gate, sizeof(code), old, &old); CHECK(ok, "VirtualProtectEx restores (%lu)", ok ? 0 : GetLastError()); }
        } else CHECK(0, "the child's NtOpenKey gate readable");
    }
    ResumeThread(pi.hThread); Sleep(300);
    {   BYTE k3[2] = { 0, 0 }; BOOL ok = ReadProcessMemory(pi.hProcess, (LPCVOID)(ULONG_PTR)kxb, k3, 2, &got);
        LOG("    child kexnt.dll after 300 ms running: %s '%c%c'\n", ok ? "readable" : "NOT readable", k3[0] ? k3[0] : '.', k3[1] ? k3[1] : '.'); }
    TerminateProcess(pi.hProcess, 0); WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
}

/* build 131: NTDLL functions Chromium's sandbox patches in its children must start like an NT service stub
 * (service_resolver_32.cc: B8 id / BA x / FF D2 / C2 n) - kexnt's gates for them have that shape and still work */
static void test_svcshape(void)
{
    static const char *names[] = { "NtMapViewOfSection", "NtUnmapViewOfSection", "NtSetInformationThread",
        "NtOpenThreadToken", "NtOpenThreadTokenEx", "NtOpenThread", "NtOpenProcess", "NtOpenProcessToken",
        "NtOpenProcessTokenEx", "NtCreateFile", "NtOpenFile", "NtQueryAttributesFile", "NtQueryFullAttributesFile",
        "NtSetInformationFile", "NtCreateKey", "NtOpenKey", "NtOpenKeyEx", "NtCreateEvent", "NtOpenEvent",
        "NtCreateSection" };
    HMODULE nt = GetModuleHandleA("NTDLL.DLL"); int i, good = 0;
    LOG("[NT service stubs]\n");
    {   /* build 131: GetModuleHandle("ntdll.dll") in a modern program is kexnt's facade: its export table, read by hand as
         * Chromium's PEImage does, has kexnt's NTDLL functions; GetProcAddress / GetModuleFileName treat it as NTDLL */
        HMODULE f = GetModuleHandleW(L"ntdll.dll"); BYTE *b = (BYTE *)f; char fn[MAX_PATH] = "";
        FARPROC byhand = NULL, gpa = f ? GetProcAddress(f, "NtOpenKey") : NULL;
        if (b && *(WORD *)b == IMAGE_DOS_SIGNATURE) {
            IMAGE_NT_HEADERS32 *h = (IMAGE_NT_HEADERS32 *)(b + *(LONG *)(b + 0x3C));
            IMAGE_EXPORT_DIRECTORY *e = (IMAGE_EXPORT_DIRECTORY *)(b + h->OptionalHeader.DataDirectory[0].VirtualAddress);
            DWORD k;
            if (h->OptionalHeader.DataDirectory[0].VirtualAddress)
                for (k = 0; k < e->NumberOfNames; k++)
                    if (!strcmp((char *)(b + ((DWORD *)(b + e->AddressOfNames))[k]), "NtOpenKey")) {
                        byhand = (FARPROC)(b + ((DWORD *)(b + e->AddressOfFunctions))[((WORD *)(b + e->AddressOfNameOrdinals))[k]]); break; }
            LOG("    GetModuleHandle(ntdll.dll) %p: %lu exported names\n", (void *)f, h->OptionalHeader.DataDirectory[0].VirtualAddress ? e->NumberOfNames : 0);
        }
        CHECK(byhand && byhand == gpa, "NtOpenKey found by reading NTDLL's export table = GetProcAddress (%p, %p)", (void *)byhand, (void *)gpa);
        CHECK(f && GetProcAddress(f, "RtlNtStatusToDosError"), "GetProcAddress(GetModuleHandle(ntdll.dll), RtlNtStatusToDosError)");
        if (f) GetModuleFileNameA(f, fn, sizeof(fn));
        CHECK(strstr(fn, "NTDLL") || strstr(fn, "ntdll"), "GetModuleFileName(GetModuleHandle(ntdll.dll)) = %s", fn);
        if (__readfsdword(0x18) & 0x80000000UL) {   /* Windows 9x. The "NT or 9x" test of Microsoft's Layer for Unicode, as linked into programs: these two literals in a row */
            static const char q[25] = "ntdll.dll\0\0\0LdrUnloadDll"; HMODULE u = GetModuleHandleA(q);
            CHECK(u && u != f, "the Unicode layer's own query gets Windows 98's NTDLL (%p), not the one for modern programs (%p)", (void *)u, (void *)f);
        }
        nt = f ? f : nt;
        {   /* every NTDLL function Chromium's sandbox resolves by reading the export table (policy_broker.cc InitGlobalNt) */
            static const char *gnt[] = { "NtAllocateVirtualMemory", "NtClose", "NtDuplicateObject", "NtFreeVirtualMemory",
                "NtMapViewOfSection", "NtProtectVirtualMemory", "NtQueryInformationProcess", "NtQueryObject", "NtQuerySection",
                "NtQueryVirtualMemory", "NtUnmapViewOfSection", "NtSignalAndWaitForSingleObject", "NtWaitForSingleObject",
                "RtlAllocateHeap", "RtlAnsiStringToUnicodeString", "RtlCompareUnicodeString", "RtlCreateHeap",
                "RtlCreateUserThread", "RtlDestroyHeap", "RtlFreeHeap", "_strnicmp", "strlen", "wcslen", "memcpy" };
            int g, found = 0;
            for (g = 0; g < (int)(sizeof(gnt) / sizeof(gnt[0])) && b; g++) {
                IMAGE_NT_HEADERS32 *h2 = (IMAGE_NT_HEADERS32 *)(b + *(LONG *)(b + 0x3C));
                IMAGE_EXPORT_DIRECTORY *e2 = (IMAGE_EXPORT_DIRECTORY *)(b + h2->OptionalHeader.DataDirectory[0].VirtualAddress);
                DWORD k; int hit = 0;
                for (k = 0; k < e2->NumberOfNames && !hit; k++) hit = !strcmp((char *)(b + ((DWORD *)(b + e2->AddressOfNames))[k]), gnt[g]);
                if (!hit) LOG("    sandbox NTDLL import %s: not in the export table\n", gnt[g]);
                found += hit;
            }
            CHECK(found == (int)(sizeof(gnt) / sizeof(gnt[0])), "all %d NTDLL functions Chromium's sandbox imports are in the export table (%d)", (int)(sizeof(gnt) / sizeof(gnt[0])), found);
        }
    }
    if (!nt) { CHECK(0, "NTDLL.DLL loaded"); return; }
    for (i = 0; i < (int)(sizeof(names) / sizeof(names[0])); i++) {
        BYTE *f = NULL, *b = (BYTE *)nt;
        if (b && *(WORD *)b == IMAGE_DOS_SIGNATURE) {   /* by hand, as Chromium's PEImage::GetProcAddress */
            IMAGE_NT_HEADERS32 *h = (IMAGE_NT_HEADERS32 *)(b + *(LONG *)(b + 0x3C)); DWORD rva = h->OptionalHeader.DataDirectory[0].VirtualAddress, k;
            IMAGE_EXPORT_DIRECTORY *e = (IMAGE_EXPORT_DIRECTORY *)(b + rva);
            if (rva) for (k = 0; k < e->NumberOfNames; k++)
                if (!strcmp((char *)(b + ((DWORD *)(b + e->AddressOfNames))[k]), names[i])) {
                    f = b + ((DWORD *)(b + e->AddressOfFunctions))[((WORD *)(b + e->AddressOfNameOrdinals))[k]]; break; }
        }
        BOOL ok = f && f[0] == 0xB8 && f[5] == 0xBA && f[10] == 0xFF && f[11] == 0xD2 && f[12] == 0xC2;
        if (!ok) LOG("    %s: %s\n", names[i], f ? "not shaped like a service stub" : "not found");
        CHECK(ok, "%s starts like an NT service stub", names[i]);
        good += ok;
    }
    LOG("    %d of %d shaped like NT service stubs\n", good, (int)(sizeof(names) / sizeof(names[0])));
    {   typedef LONG (WINAPI *T_OPT)(HANDLE, ACCESS_MASK, PHANDLE); T_OPT opt = (T_OPT)GetProcAddress(nt, "NtOpenProcessToken");
        HANDLE t = NULL; LONG st = opt ? opt(GetCurrentProcess(), TOKEN_QUERY, &t) : -1;
        CHECK(st == 0 && t, "NtOpenProcessToken through its stub (status %08lx)", (unsigned long)st);
        if (t) CloseHandle(t); }
    {   typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } US;
        typedef struct { ULONG Length; HANDLE RootDirectory; US *ObjectName; ULONG Attributes; PVOID sd, sqos; } OA;
        typedef LONG (WINAPI *T_OK)(PHANDLE, ACCESS_MASK, OA *); T_OK ok = (T_OK)GetProcAddress(nt, "NtOpenKey");
        static WCHAR path[] = L"\\Registry\\Machine\\Software"; US u; OA oa; HANDLE k = NULL; LONG st = -1;
        u.Buffer = path; u.Length = (USHORT)(lstrlenW(path) * 2); u.MaximumLength = u.Length + 2;
        memset(&oa, 0, sizeof(oa)); oa.Length = sizeof(oa); oa.ObjectName = &u; oa.Attributes = 0x40;
        if (ok) st = ok(&k, KEY_READ, &oa);
        CHECK(st == 0 && k, "NtOpenKey(\\Registry\\Machine\\Software) through its stub (status %08lx)", (unsigned long)st);
        if (k) RegCloseKey((HKEY)k); }
}

/* build 131: NT file / object functions kexnt added for Chromium's sandbox (also used by NT programs directly) */
static void test_ntobj(void)
{
    typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } US;
    typedef struct { ULONG Length; HANDLE RootDirectory; US *ObjectName; ULONG Attributes; PVOID sd, sqos; } OA;
    typedef struct { LONG Status; ULONG_PTR Information; } IOSB;
    typedef LONG (WINAPI *T_NCF)(PHANDLE, ACCESS_MASK, OA *, IOSB *, PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
    typedef LONG (WINAPI *T_NQF)(OA *, PVOID);
    typedef LONG (WINAPI *T_NSI)(HANDLE, IOSB *, PVOID, ULONG, ULONG);
    typedef LONG (WINAPI *T_NCE)(PHANDLE, ACCESS_MASK, OA *, ULONG, BOOLEAN);
    typedef LONG (WINAPI *T_NOE)(PHANDLE, ACCESS_MASK, OA *);
    typedef LONG (WINAPI *T_NCS)(PHANDLE, ACCESS_MASK, OA *, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
    typedef LONG (WINAPI *T_NOP)(PHANDLE, ACCESS_MASK, OA *, PVOID);
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    T_NCF ncf = (T_NCF)GetProcAddress(nt, "NtCreateFile"); T_NQF nqf = (T_NQF)GetProcAddress(nt, "NtQueryFullAttributesFile");
    T_NSI nsi = (T_NSI)GetProcAddress(nt, "NtSetInformationFile"); T_NCE nce = (T_NCE)GetProcAddress(nt, "NtCreateEvent");
    T_NOE noe = (T_NOE)GetProcAddress(nt, "NtOpenEvent"); T_NCS ncs = (T_NCS)GetProcAddress(nt, "NtCreateSection");
    T_NOP nop = (T_NOP)GetProcAddress(nt, "NtOpenProcess"), nth = (T_NOP)GetProcAddress(nt, "NtOpenThread");
    WCHAR tmp[MAX_PATH], path[MAX_PATH + 8]; US u; OA oa; IOSB io; HANDLE h = NULL, h2 = NULL; LONG st; BYTE info[64];
    LOG("[NT files and objects]\n");
    if (!ncf || !nqf || !nsi || !nce || !noe || !ncs || !nop || !nth) { CHECK(0, "NT file/object functions exported"); return; }
    {   char a[MAX_PATH]; GetTempPathA(MAX_PATH, a); lstrcatA(a, "kxntobj.tmp"); DeleteFileA(a);
        MultiByteToWideChar(CP_ACP, 0, a, -1, tmp, MAX_PATH); }
    lstrcpyW(path, L"\\??\\"); lstrcatW(path, tmp);
    u.Buffer = path; u.Length = (USHORT)(lstrlenW(path) * 2); u.MaximumLength = u.Length + 2;
    memset(&oa, 0, sizeof(oa)); oa.Length = sizeof(oa); oa.ObjectName = &u; oa.Attributes = 0x40;
    st = ncf(&h, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &io, NULL, FILE_ATTRIBUTE_NORMAL, 0, 3 /* OPEN_IF */, 0x20 /* SYNC_NONALERT */, NULL, 0);
    CHECK(st == 0 && h && io.Information == 2, "NtCreateFile creates a file (status %08lx, info %lu)", (unsigned long)st, (unsigned long)io.Information);
    if (h) {
        LONGLONG eof = 12345; BYTE del = 1;
        st = nsi(h, &io, &eof, 8, 20 /* FileEndOfFileInformation */);
        CHECK(st == 0, "NtSetInformationFile(end of file) %08lx", (unsigned long)st);
        CloseHandle(h); h = NULL;
        st = nqf(&oa, info);
        CHECK(st == 0 && *(DWORD *)(info + 40) == 12345, "NtQueryFullAttributesFile size %lu (status %08lx)", st ? 0 : *(DWORD *)(info + 40), (unsigned long)st);
        st = ncf(&h, DELETE | SYNCHRONIZE, &oa, &io, NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, 3, 0x20, NULL, 0);
        CHECK(st == 0 && io.Information == 1, "NtCreateFile opens it again (status %08lx, info %lu)", (unsigned long)st, (unsigned long)io.Information);
        if (h) {
            st = nsi(h, &io, &del, 1, 13 /* FileDispositionInformation */);
            CHECK(st == 0, "NtSetInformationFile(delete on close) %08lx", (unsigned long)st);
            CloseHandle(h); h = NULL;
        }
        CHECK(nqf(&oa, info) != 0, "the file is gone after the delete-on-close handle closed");
    }
    {   static WCHAR en[] = L"\\BaseNamedObjects\\KxNtObjTest"; US eu; OA eo; LONG st2;
        eu.Buffer = en; eu.Length = (USHORT)(lstrlenW(en) * 2); eu.MaximumLength = eu.Length + 2;
        memset(&eo, 0, sizeof(eo)); eo.Length = sizeof(eo); eo.ObjectName = &eu;
        st = nce(&h, EVENT_ALL_ACCESS, &eo, 0, FALSE);
        st2 = h ? nce(&h2, EVENT_ALL_ACCESS, &eo, 0, FALSE) : -1;
        CHECK(st == 0 && h, "NtCreateEvent(\\BaseNamedObjects\\...) %08lx", (unsigned long)st);
        CHECK(st2 == 0x40000000L, "a second NtCreateEvent says OBJECT_NAME_EXISTS (%08lx)", (unsigned long)st2);
        if (h2) CloseHandle(h2), h2 = NULL;
        st = noe(&h2, EVENT_ALL_ACCESS, &eo);
        CHECK(st == 0 && h2, "NtOpenEvent finds it (%08lx)", (unsigned long)st);
        if (h && h2) { SetEvent(h2); CHECK(WaitForSingleObject(h, 0) == WAIT_OBJECT_0, "the opened event is the same object"); }
        if (h2) CloseHandle(h2), h2 = NULL;
        if (h) CloseHandle(h), h = NULL;
    }
    {   static WCHAR sn[] = L"\\BaseNamedObjects\\KxNtSecTest"; US su; OA so; LARGE_INTEGER mx; BYTE *v;
        su.Buffer = sn; su.Length = (USHORT)(lstrlenW(sn) * 2); su.MaximumLength = su.Length + 2;
        memset(&so, 0, sizeof(so)); so.Length = sizeof(so); so.ObjectName = &su; mx.QuadPart = 65536;
        st = ncs(&h, SECTION_ALL_ACCESS, &so, &mx, PAGE_READWRITE, SEC_COMMIT, NULL);
        CHECK(st == 0 && h, "NtCreateSection(named, 64 KB) %08lx", (unsigned long)st);
        if (h && (v = (BYTE *)MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 0))) { v[100] = 0x5A; CHECK(v[100] == 0x5A, "section view writable"); UnmapViewOfFile(v); }
        if (h) CloseHandle(h), h = NULL;
    }
    {   struct { HANDLE p, t; } cid; cid.p = (HANDLE)(ULONG_PTR)GetCurrentProcessId(); cid.t = NULL;
        memset(&oa, 0, sizeof(oa)); oa.Length = sizeof(oa);
        st = nop(&h, PROCESS_QUERY_INFORMATION, &oa, &cid);
        CHECK(st == 0 && h, "NtOpenProcess(own id) %08lx", (unsigned long)st);
        if (h) CloseHandle(h), h = NULL;
        cid.p = NULL; cid.t = (HANDLE)(ULONG_PTR)GetCurrentThreadId();
        st = nth(&h, THREAD_QUERY_INFORMATION, &oa, &cid);
        CHECK(st == 0 && h, "NtOpenThread(own id) %08lx", (unsigned long)st);
        if (h) CloseHandle(h), h = NULL;
    }
}

/* build 131: the mitigations a Chromium-sandbox child applies to itself when it lowers its token
 * (process_mitigations.cc ApplyProcessMitigationsToCurrentProcess; failure = exit 7011 SBOX_FATAL_MITIGATION) */
static void test_mitig(void)
{
    typedef BOOL (WINAPI *T_SDD)(DWORD); typedef BOOL (WINAPI *T_DEP)(DWORD);
    HMODULE k32 = GetModuleHandleA("kernel32.dll"); T_SDD sdd = (T_SDD)GetProcAddress(k32, "SetDefaultDllDirectories");
    T_DEP dep = (T_DEP)GetProcAddress(k32, "SetProcessDEPPolicy"); HANDLE tok = NULL; DWORD need = 0, e; BOOL ok;
    LOG("[sandbox mitigations]\n");
#define MG(what, expr) do { SetLastError(0); ok = (expr); e = GetLastError(); LOG("    %-56s %s (error %lu)\n", what, ok ? "ok" : "FAILED", ok ? 0 : e); } while (0)
    if (sdd) { MG("SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)", sdd(0x1000)); CHECK(ok || e == ERROR_ACCESS_DENIED, "SetDefaultDllDirectories %lu", e); }
    else LOG("    SetDefaultDllDirectories not exported (the sandbox skips it)\n");
    MG("HeapSetInformation(NULL, HeapEnableTerminationOnCorruption)", HeapSetInformation(NULL, HeapEnableTerminationOnCorruption, NULL, 0));
    CHECK(ok || e == ERROR_ACCESS_DENIED, "HeapSetInformation(terminate on corruption) %lu", e);
    MG("OpenProcessToken(READ_CONTROL | WRITE_OWNER)", OpenProcessToken(GetCurrentProcess(), READ_CONTROL | WRITE_OWNER, &tok));
    CHECK(ok, "OpenProcessToken(READ_CONTROL|WRITE_OWNER) %lu", e);
    if (tok) {
        BYTE *sd = NULL; PACL sacl = NULL; BOOL present = FALSE, def = FALSE;
        SetLastError(0); GetKernelObjectSecurity(tok, LABEL_SECURITY_INFORMATION, NULL, 0, &need); e = GetLastError();
        LOG("    %-56s length %lu (error %lu)\n", "GetKernelObjectSecurity(token, LABEL, size query)", need, e);
        CHECK(e == ERROR_INSUFFICIENT_BUFFER && need, "GetKernelObjectSecurity size query (%lu, %lu)", need, e);
        if (need && (sd = (BYTE *)malloc(need))) {
            MG("GetKernelObjectSecurity(token, LABEL)", GetKernelObjectSecurity(tok, LABEL_SECURITY_INFORMATION, sd, need, &need));
            CHECK(ok, "GetKernelObjectSecurity %lu", e);
            if (ok) { MG("GetSecurityDescriptorSacl", GetSecurityDescriptorSacl(sd, &present, &sacl, &def)); CHECK(ok, "GetSecurityDescriptorSacl %lu", e);
                      LOG("    SACL present %d, %u ACEs\n", present, sacl ? sacl->AceCount : 0);
                      MG("SetKernelObjectSecurity(token, LABEL)", SetKernelObjectSecurity(tok, LABEL_SECURITY_INFORMATION, sd)); CHECK(ok || e == ERROR_ACCESS_DENIED, "SetKernelObjectSecurity %lu", e); }
            free(sd);
        }
        CloseHandle(tok);
    }
    if (dep) { MG("SetProcessDEPPolicy(PROCESS_DEP_ENABLE | DISABLE_ATL_THUNK)", dep(3)); CHECK(ok || e == ERROR_ACCESS_DENIED, "SetProcessDEPPolicy %lu", e); }
    else { LOG("    SetProcessDEPPolicy not exported\n"); CHECK(0, "SetProcessDEPPolicy exported"); }
#undef MG
}

/* build 131: process ids as NT shows them (pid_ext.c) - every source agrees, all below 2^31 (Firefox reads its
 * parent's id back with strtol: Windows 98's 0xFFFxxxxx ids saturated to 0x7FFFFFFF) */
static void test_aes(void);
static void test_pids(void)
{
    typedef LONG (WINAPI *T_NQIP)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    DWORD me = GetCurrentProcessId(), v; char buf[32]; HANDLE s; PROCESSENTRY32 pe; MODULEENTRY32 mo; BOOL found = FALSE;
    LOG("[process ids as NT shows them]\n");
    LOG("    GetCurrentProcessId %08lx\n", me);
    CHECK(me && me < 0x80000000UL, "process id below 2^31 (%08lx)", me);
    sprintf(buf, "%lu", me); v = (DWORD)strtol(buf, NULL, 10);
    CHECK(v == me, "printf %%lu + strtol gives the id back (%08lx)", v);
    v = GetProcessId(GetCurrentProcess()); CHECK(v == me, "GetProcessId(GetCurrentProcess()) %08lx", v);
    {   typedef DWORD (WINAPI *T_GPT)(HANDLE); T_GPT g = (T_GPT)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), "GetProcessIdOfThread");
        v = g ? g(GetCurrentThread()) : 0; CHECK(v == me, "GetProcessIdOfThread(GetCurrentThread()) %08lx", v); }
    {   T_NQIP q = (T_NQIP)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
        struct { LONG exit; PVOID peb; ULONG_PTR aff; LONG prio; ULONG_PTR pid, ppid; } b; memset(&b, 0, sizeof(b));
        if (q) q(GetCurrentProcess(), 0, &b, sizeof(b), NULL);
        CHECK(b.pid == me, "NtQueryInformationProcess UniqueProcessId %08lx", (unsigned long)b.pid); }
    s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); pe.dwSize = sizeof(pe);
    if (s != INVALID_HANDLE_VALUE) { if (Process32First(s, &pe)) do if (pe.th32ProcessID == me) found = TRUE; while (Process32Next(s, &pe)); CloseHandle(s); }
    if (!found) { s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); pe.dwSize = sizeof(pe);
        if (s != INVALID_HANDLE_VALUE) { if (Process32First(s, &pe)) do LOG("      toolhelp process %08lx parent %08lx %s\n", pe.th32ProcessID, pe.th32ParentProcessID, pe.szExeFile); while (Process32Next(s, &pe)); CloseHandle(s); } }
    CHECK(found, "Toolhelp lists this process under the same id");
    s = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, me); mo.dwSize = sizeof(mo);
    CHECK(s != INVALID_HANDLE_VALUE && Module32First(s, &mo) && mo.th32ProcessID == me, "Toolhelp module snapshot of this id (%08lx)", s != INVALID_HANDLE_VALUE ? mo.th32ProcessID : 0);
    if (s != INVALID_HANDLE_VALUE) CloseHandle(s);
    {   HWND w = CreateWindowA("STATIC", "kxpid", 0, 0, 0, 1, 1, NULL, NULL, NULL, NULL); DWORD wp = 0;
        if (w) { GetWindowThreadProcessId(w, &wp); DestroyWindow(w); }
        CHECK(wp == me, "GetWindowThreadProcessId of our window %08lx", wp); }
    {   STARTUPINFOA si; PROCESS_INFORMATION pi; char cmd[MAX_PATH + 16]; HANDLE h;
        GetModuleFileNameA(NULL, cmd, MAX_PATH); strcat(cmd, " sleeper");
        memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
        if (CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
            CHECK(pi.dwProcessId < 0x80000000UL && pi.dwProcessId == GetProcessId(pi.hProcess), "child id from CreateProcess = GetProcessId(handle) (%08lx, %08lx)", pi.dwProcessId, GetProcessId(pi.hProcess));
            found = FALSE; s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); pe.dwSize = sizeof(pe);
            if (s != INVALID_HANDLE_VALUE) { if (Process32First(s, &pe)) do if (pe.th32ProcessID == pi.dwProcessId && pe.th32ParentProcessID == me) found = TRUE; while (Process32Next(s, &pe)); CloseHandle(s); }
            CHECK(found, "Toolhelp: the child under its id, with us as parent");
            h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pi.dwProcessId);
            CHECK(h != NULL, "OpenProcess(the child's id) %lu", h ? 0 : GetLastError());
            if (h) CloseHandle(h);
            TerminateProcess(pi.hProcess, 0); WaitForSingleObject(pi.hProcess, 5000);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        } else CHECK(0, "CreateProcess(sleeper) %lu", GetLastError());
    }
}
/* build 214: large ReadFile/WriteFile whose buffer and file position do not match modulo 4 go through a buffer of kexnt's
 * (pipe_ext.c disk_rw): same bytes, counts and file position as a plain call, also over 64 KB, at the end of the file and
 * with an OVERLAPPED position */
static void test_oddio(void)
{
    typedef BOOL (WINAPI *T_RW)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
    static const DWORD P[] = { 0, 1, 2, 3, 511, 0xDD7B }; HMODULE kx = GetModuleHandleA("KEXNT.DLL"); char path[MAX_PATH];
    T_RW rd = (T_RW)GetProcAddress(kx, "ReadFile"), wr = (T_RW)GetProcAddress(kx, "WriteFile"); BYTE *a, *b; DWORD i, k, n, bad = 0, badpos = 0, N = 200001; HANDLE h; OVERLAPPED ov;
    LOG("[mismatched file transfers]\n");
    a = (BYTE *)VirtualAlloc(NULL, 0x40000, MEM_COMMIT, PAGE_READWRITE); b = (BYTE *)VirtualAlloc(NULL, 0x40000, MEM_COMMIT, PAGE_READWRITE);
    if (!rd || !wr || !a || !b) { CHECK(0, "ReadFile/WriteFile exported by kexnt"); return; }
    for (i = 0; i < 0x40000; i++) a[i] = (BYTE)(i * 7 + (i >> 8) * 13 + (i >> 16));
    GetTempPathA(MAX_PATH - 14, path); lstrcatA(path, "KEXODD.TMP");
    h = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "temporary file %lu", GetLastError()); if (h == INVALID_HANDLE_VALUE) return;
    for (i = 0; i < 6; i++) for (k = 0; k < 4; k++) {
        SetFilePointer(h, 0, NULL, FILE_BEGIN); SetEndOfFile(h);
        if (P[i]) wr(h, a, P[i], &n, NULL);
        n = 0; if (!wr(h, a + k, N, &n, NULL) || n != N) bad++;
        if (SetFilePointer(h, 0, NULL, FILE_CURRENT) != P[i] + N) badpos++;
        FillMemory(b, 0x40000, 0xCC); SetFilePointer(h, (LONG)P[i], NULL, FILE_BEGIN);
        n = 0; if (!rd(h, b + 5 - k, 0x38000, &n, NULL) || n != N || memcmp(b + 5 - k, a + k, N) || b[5 - k + N] != 0xCC || b[4 - k] != 0xCC) bad++;   /* reads up to the end */
        if (SetFilePointer(h, 0, NULL, FILE_CURRENT) != P[i] + N) badpos++;
        n = 9; if (!rd(h, b + 1, 0x4000, &n, NULL) || n) bad++;                                                                    /* at the end: TRUE, 0 bytes */
        ZeroMemory(&ov, sizeof ov); ov.Offset = P[i] + 100001; n = 0; FillMemory(b, 0x40000, 0xCC);
        if (!rd(h, b + k, 0x10001, &n, &ov) || n != 0x10001 || memcmp(b + k, a + k + 100001, n)) bad++;
    }
    CHECK(!bad, "24 combinations of file position and buffer address: %lu wrong", bad);
    CHECK(!badpos, "file position after them: %lu wrong", badpos);
    CloseHandle(h); DeleteFileA(path); VirtualFree(a, 0, MEM_RELEASE); VirtualFree(b, 0, MEM_RELEASE);
}
/* build 215: tables that had a fixed size: more objects at once than they held (sharedel, dirhandle, authsha2, tpwork) */
static volatile LONG g_tpw;
static VOID CALLBACK many_cb(PVOID inst, PVOID ctx, PVOID wait, DWORD res) { (void)inst; (void)ctx; (void)wait; (void)res; InterlockedIncrement(&g_tpw); }
static void test_manyobj(void)
{
    typedef HANDLE (WINAPI *T_CFW)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE); typedef BOOL (WINAPI *T_CH)(HANDLE); typedef BOOL (WINAPI *T_MV)(LPCWSTR, LPCWSTR); typedef BOOL (WINAPI *T_DEL)(LPCWSTR);
    typedef BOOL (WINAPI *T_ACQ)(ULONG_PTR *, LPCSTR, LPCSTR, DWORD, DWORD); typedef BOOL (WINAPI *T_CCH)(ULONG_PTR, UINT, ULONG_PTR, DWORD, ULONG_PTR *); typedef BOOL (WINAPI *T_HD)(ULONG_PTR, const BYTE *, DWORD, DWORD); typedef BOOL (WINAPI *T_GHP)(ULONG_PTR, DWORD, BYTE *, DWORD *, DWORD); typedef BOOL (WINAPI *T_DH)(ULONG_PTR);
    typedef PVOID (WINAPI *T_CTW)(PVOID, PVOID, PVOID); typedef VOID (WINAPI *T_STW)(PVOID, HANDLE, FILETIME *); typedef VOID (WINAPI *T_XTW)(PVOID);
    HMODULE kx = GetModuleHandleA("KEXNT.DLL"); T_CFW cf = (T_CFW)GetProcAddress(kx, "CreateFileW"); T_CH ch = (T_CH)GetProcAddress(kx, "CloseHandle"); T_MV mv = (T_MV)GetProcAddress(kx, "MoveFileW"); T_DEL del = (T_DEL)GetProcAddress(kx, "DeleteFileW");
    static HANDLE h[200]; static ULONG_PTR hh[100]; static PVOID tw[150]; char dir[MAX_PATH], a[MAX_PATH]; WCHAR w[MAX_PATH], w2[MAX_PATH]; int i, open = 0, moved = 0, same = 0; DWORD n; ULONG_PTR p = 0;
    LOG("[many objects at once]\n");
    if (!cf || !ch || !mv || !del) { CHECK(0, "file functions exported by kexnt"); return; }
    GetTempPathA(MAX_PATH - 20, dir); lstrcatA(dir, "KXMANY"); CreateDirectoryA(dir, NULL);
    for (i = 0; i < 200; i++) { wsprintfA(a, "%s\\A%d.TMP", dir, i); MultiByteToWideChar(CP_ACP, 0, a, -1, w, MAX_PATH); h[i] = cf(w, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL); if (h[i] != INVALID_HANDLE_VALUE) { open++; WriteFile(h[i], &i, 4, &n, NULL); } }
    for (i = 0; i < 200; i++) { wsprintfA(a, "%s\\A%d.TMP", dir, i); MultiByteToWideChar(CP_ACP, 0, a, -1, w, MAX_PATH); wsprintfA(a, "%s\\B%d.TMP", dir, i); MultiByteToWideChar(CP_ACP, 0, a, -1, w2, MAX_PATH); if (mv(w, w2)) moved++; }
    for (i = 0; i < 200; i++) if (h[i] != INVALID_HANDLE_VALUE) ch(h[i]);
    for (i = 0; i < 200; i++) { HANDLE f; int v = -1; wsprintfA(a, "%s\\B%d.TMP", dir, i); f = CreateFileA(a, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL); if (f != INVALID_HANDLE_VALUE) { ReadFile(f, &v, 4, &n, NULL); CloseHandle(f); } if (v == i) same++; DeleteFileA(a); wsprintfA(a, "%s\\A%d.TMP", dir, i); DeleteFileA(a); }
    CHECK(open == 200 && moved == 200 && same == 200, "200 open files with FILE_SHARE_DELETE: %d open, %d renamed, %d with their contents", open, moved, same);
    MultiByteToWideChar(CP_ACP, 0, dir, -1, w, MAX_PATH);
    for (i = open = 0; i < 200; i++) { h[i] = cf(w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL); if (h[i] != INVALID_HANDLE_VALUE) open++; }
    for (i = 0; i < 200; i++) if (h[i] != INVALID_HANDLE_VALUE) ch(h[i]);
    CHECK(open == 200, "200 folder handles at once: %d", open); RemoveDirectoryA(dir);
    {   T_ACQ acq = (T_ACQ)GetProcAddress(kx, "CryptAcquireContextA"); T_CCH cc = (T_CCH)GetProcAddress(kx, "CryptCreateHash"); T_HD hd = (T_HD)GetProcAddress(kx, "CryptHashData"); T_GHP gp = (T_GHP)GetProcAddress(kx, "CryptGetHashParam"); T_DH dh = (T_DH)GetProcAddress(kx, "CryptDestroyHash"); int made = 0, right = 0; BYTE out[32];
        if (acq && cc && hd && gp && dh && acq(&p, NULL, NULL, 24, 0xF0000000)) {
            for (i = 0; i < 100; i++) { hh[i] = 0; if (cc(p, 0x800C /* CALG_SHA_256 */, 0, 0, &hh[i])) made++; }
            for (i = 0; i < 100; i++) if (hh[i]) { n = 32; if (hd(hh[i], (const BYTE *)"abc", 3, 0) && gp(hh[i], 2, out, &n, 0) && n == 32 && out[0] == 0xBA && out[1] == 0x78 && out[31] == 0xAD) right++; dh(hh[i]); }
        }
        CHECK(made == 100 && right == 100, "100 SHA-256 hashes at once: %d made, %d right", made, right); }
    {   T_CTW c = (T_CTW)GetProcAddress(kx, "CreateThreadpoolWait"); T_STW s = (T_STW)GetProcAddress(kx, "SetThreadpoolWait"); T_XTW x = (T_XTW)GetProcAddress(kx, "CloseThreadpoolWait"); int made = 0; DWORD t;
        if (c && s && x) { g_tpw = 0;
            for (i = 0; i < 150; i++) { h[i] = CreateEventA(NULL, FALSE, FALSE, NULL); if ((tw[i] = c((PVOID)many_cb, NULL, NULL)) != NULL) { made++; s(tw[i], h[i], NULL); } }
            Sleep(100); for (i = 0; i < 150; i++) SetEvent(h[i]);
            for (t = GetTickCount(); g_tpw < 150 && GetTickCount() - t < 5000; ) Sleep(20);
            CHECK(made == 150 && g_tpw == 150, "150 thread pool waits armed at once: %d made, %ld called back", made, g_tpw);
            for (i = 0; i < 150; i++) { if (tw[i]) { s(tw[i], NULL, NULL); x(tw[i]); } CloseHandle(h[i]); } } }
}
/* build 215: many image mappings at once (imgsec_ext.c): the 65th used to get Windows 98's flat view */
static void test_imgmany(void)
{
    typedef HANDLE (WINAPI *T_CFM)(HANDLE, LPSECURITY_ATTRIBUTES, DWORD, DWORD, DWORD, LPCSTR); typedef LPVOID (WINAPI *T_MVF)(HANDLE, DWORD, DWORD, DWORD, SIZE_T); typedef BOOL (WINAPI *T_UVF)(LPCVOID); typedef BOOL (WINAPI *T_CH)(HANDLE);
    typedef HANDLE (WINAPI *T_CF)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
    HMODULE kx = GetModuleHandleA("KEXNT.DLL"); T_CFM cfm = (T_CFM)GetProcAddress(kx, "CreateFileMappingA"); T_MVF mvf = (T_MVF)GetProcAddress(kx, "MapViewOfFile"); T_UVF uvf = (T_UVF)GetProcAddress(kx, "UnmapViewOfFile");
    T_CH ch = (T_CH)GetProcAddress(kx, "CloseHandle"); T_CF cf = (T_CF)GetProcAddress(kx, "CreateFileA"); static HANDLE f[150], m[150]; static BYTE *v[150][2]; char n[MAX_PATH]; int i, k, made = 0, img = 0, un = 0, cl = 0;
    LOG("[150 image mappings at once]\n");
    if (!cfm || !mvf || !uvf || !ch || !cf) { CHECK(0, "file mapping functions exported by kexnt"); return; }
    GetSystemDirectoryA(n, MAX_PATH - 14); lstrcatA(n, "\\VERSION.DLL");
    for (i = 0; i < 150; i++) {
        f[i] = cf(n, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL); m[i] = f[i] != INVALID_HANDLE_VALUE ? cfm(f[i], NULL, PAGE_READONLY | 0x01000000 /* SEC_IMAGE */, 0, 0, NULL) : NULL;
        if (m[i]) made++;
        for (k = 0; k < 2; k++) {
            v[i][k] = m[i] ? (BYTE *)mvf(m[i], FILE_MAP_READ, 0, 0, 0) : NULL;
            if (v[i][k]) {       /* image layout: the export directory's name sits at its RVA */
                IMAGE_NT_HEADERS32 *h = (IMAGE_NT_HEADERS32 *)(v[i][k] + ((IMAGE_DOS_HEADER *)v[i][k])->e_lfanew); IMAGE_EXPORT_DIRECTORY *e = (IMAGE_EXPORT_DIRECTORY *)(v[i][k] + h->OptionalHeader.DataDirectory[0].VirtualAddress);
                if (!IsBadReadPtr(e, sizeof *e) && !IsBadStringPtrA((char *)v[i][k] + e->Name, 16) && !lstrcmpiA((char *)v[i][k] + e->Name, "VERSION.dll")) img++;
            }
        }
    }
    for (i = 0; i < 150; i++) { for (k = 0; k < 2; k++) if (v[i][k] && uvf(v[i][k])) un++; if (m[i] && ch(m[i])) cl++; if (f[i] != INVALID_HANDLE_VALUE) ch(f[i]); }
    CHECK(made == 150, "mappings made: %d of 150", made); CHECK(img == 300, "views with the image layout: %d of 300", img); CHECK(un == 300 && cl == 150, "views unmapped %d, mappings closed %d", un, cl);
}
/* build 214: message waits (gdiguard_ext.c): one object behind two handles; a timer flag Windows 98 leaves on for good */
static LRESULT CALLBACK mw_proc(HWND w, UINT m, WPARAM a, LPARAM l) { return DefWindowProcA(w, m, a, l); }
static void test_queuewait(void)
{
    typedef DWORD (WINAPI *T_MW)(DWORD, const HANDLE *, BOOL, DWORD, DWORD); typedef DWORD (WINAPI *T_MX)(DWORD, const HANDLE *, DWORD, DWORD, DWORD);
    typedef DWORD (WINAPI *T_QS)(UINT); typedef BOOL (WINAPI *T_PM)(LPMSG, HWND, UINT, UINT, UINT); typedef BOOL (WINAPI *T_CT)(XFORM *, const XFORM *, const XFORM *);
    HMODULE kx = GetModuleHandleA("KEXNT.DLL"); T_MW mw = (T_MW)GetProcAddress(kx, "MsgWaitForMultipleObjects"); T_MX mx = (T_MX)GetProcAddress(kx, "MsgWaitForMultipleObjectsEx");
    T_QS qs = (T_QS)GetProcAddress(kx, "GetQueueStatus"); T_PM pm = (T_PM)GetProcAddress(kx, "PeekMessageA"); T_CT ct = (T_CT)GetProcAddress(kx, "CombineTransform");
    HANDLE a, b, h[3], P = GetCurrentProcess(); WNDCLASSA c; HWND w; MSG m; DWORD r, t, q; int i, got;
    LOG("[message waits]\n");
    CHECK(mw && mx && qs && pm && ct, "functions exported by kexnt"); if (!mw || !mx || !qs || !pm || !ct) return;
    while (pm(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m);
    a = CreateEventA(NULL, TRUE, FALSE, NULL); b = CreateEventA(NULL, TRUE, FALSE, NULL); h[0] = b; h[1] = a; DuplicateHandle(P, a, P, &h[2], 0, FALSE, DUPLICATE_SAME_ACCESS);
    r = mw(3, h, FALSE, 30, 0); CHECK(r == WAIT_TIMEOUT, "wait for b, a, a again: timeout (%lx)", r);
    SetEvent(a); r = mw(3, h, FALSE, 30, 0); CHECK(r == 1, "a set: first index of a (%lx)", r);
    r = mx(3, h, 30, 0, 0); CHECK(r == 1, "the same with ...Ex (%lx)", r); ResetEvent(a);
    PostThreadMessageA(GetCurrentThreadId(), WM_APP + 5, 0, 0); r = mw(3, h, FALSE, 500, 0xFF); CHECK(r == 3, "a message arrives: index 3 = the count (%lx)", r);
    while (pm(&m, NULL, 0, 0, PM_REMOVE)) ;
    ZeroMemory(&c, sizeof c); c.lpfnWndProc = mw_proc; c.hInstance = GetModuleHandleA(NULL); c.lpszClassName = "KEXMW"; RegisterClassA(&c);
    w = CreateWindowA("KEXMW", "", WS_POPUP, 0, 0, 5, 5, NULL, NULL, c.hInstance, NULL);
    SetTimer(w, 9, 50, NULL); Sleep(300); SetTimer(w, 9, 60000, NULL); KillTimer(w, 9);          /* set again after it expired, before its message was read */
    while (pm(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m);
    q = qs(0xFF); while (pm(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m); q = qs(0xFF);
    CHECK(!q, "queue status with nothing in the queue: 0 (%08lx)", q);
    t = GetTickCount(); r = mx(0, NULL, 300, 0xFF, 4 /* MWMO_INPUTAVAILABLE */); t = GetTickCount() - t; CHECK(r == WAIT_TIMEOUT && t >= 250, "wait for input: full 300 ms (result %lx after %lu ms)", r, t);
    SetTimer(w, 9, 60, NULL); t = GetTickCount();                                                 /* later timers still arrive, each way */
    r = mx(0, NULL, 2000, 0xFF, 4); CHECK(r == 0 && GetTickCount() - t < 1500, "a new timer ends the wait (%lx, %lu ms)", r, GetTickCount() - t);
    got = pm(&m, NULL, 0, 0, PM_REMOVE); CHECK(got && m.message == WM_TIMER, "its message is there (%d, %x)", got, m.message);
    for (i = got = 0, t = GetTickCount(); GetTickCount() - t < 1500 && got < 5; ) { if (qs(0xFF)) { if (pm(&m, NULL, 0, 0, PM_REMOVE)) { if (m.message == WM_TIMER) got++; } } else Sleep(5); }
    CHECK(got == 5, "five more, looking only when the status says so: %d", got);
    PostMessageA(w, WM_APP + 1, 0, 0); r = mx(0, NULL, 500, 0xFF, 4); CHECK(r == 0, "a posted message ends the wait (%lx)", r);
    r = mx(0, NULL, 500, 0xFF, 4); CHECK(r == 0, "and again while it is still in the queue (%lx)", r);
    {   BOOL (WINAPI *gm)(LPMSG, HWND, UINT, UINT) = (void *)GetProcAddress(kx, "GetMessageA");              /* GetMessage reads the "new" half: nothing may be dropped */
        KillTimer(w, 9); while (pm(&m, NULL, 0, 0, PM_REMOVE)) ; SetTimer(w, 9, 60, NULL); PostMessageA(w, WM_APP + 1, 0, 0); Sleep(200);
        got = gm && gm(&m, NULL, 0, 0) && m.message == WM_APP + 1; t = GetQueueStatus(0xFF); q = qs(0xFF); CHECK(got && HIWORD(q) == HIWORD(t), "after GetMessage took a posted message: the status Windows gives (%d, %08lx, %08lx)", got, q, t);
        r = mx(0, NULL, 500, 0xFF, 4); CHECK(r == 0, "and ends a wait (%lx)", r); }
    KillTimer(w, 9); while (pm(&m, NULL, 0, 0, PM_REMOVE)) ; PostMessageA(w, WM_APP + 1, 0, 0);
    r = mx(0, NULL, 500, 0xFF, 4); q = qs(0xFF); CHECK(r == 0 && (LOWORD(q) & QS_POSTMESSAGE), "the wait leaves the new bits to the program (%lx, %08lx)", r, q);
    KillTimer(w, 9); DestroyWindow(w); while (pm(&m, NULL, 0, 0, PM_REMOVE)) ;
    CloseHandle(a); CloseHandle(b); CloseHandle(h[2]);
    {   XFORM x = { 2, 0, 0, 3, 10, 20 }, y = { 0, 1, -1, 0, 5, 7 }, z; ZeroMemory(&z, sizeof z);  /* scale + move, then a quarter turn + move */
        CHECK(ct(&z, &x, &y) && z.eM11 == 0 && z.eM12 == 2 && z.eM21 == -3 && z.eM22 == 0 && z.eDx == -15 && z.eDy == 17, "CombineTransform (%d %d %d %d %d %d)", (int)z.eM11, (int)z.eM12, (int)z.eM21, (int)z.eM22, (int)z.eDx, (int)z.eDy);
        z = x; CHECK(ct(&z, &z, &y) && z.eDx == -15 && z.eM12 == 2, "the result may be one of the inputs"); }
    {   HDC s = GetDC(NULL); HBITMAP bm[8]; BYTE bits[32 * 4 * 32]; BITMAPINFO bi; int k, bad = 0;    /* CreateCompatibleBitmap: black, as on NT */
        for (k = 0; k < 8; k++) { HDC d = CreateCompatibleDC(s); HGDIOBJ o; bm[k] = CreateCompatibleBitmap(s, 32, 32); o = SelectObject(d, bm[k]); PatBlt(d, 0, 0, 32, 32, WHITENESS); SelectObject(d, o); DeleteDC(d); }
        for (k = 0; k < 8; k++) DeleteObject(bm[k]);
        for (k = 0; k < 8; k++) { int j; bm[k] = CreateCompatibleBitmap(s, 32, 32); ZeroMemory(&bi, sizeof bi); bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER); bi.bmiHeader.biWidth = 32; bi.bmiHeader.biHeight = 32; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 24;
            FillMemory(bits, sizeof bits, 0xCC); GetDIBits(s, bm[k], 0, 32, bits, &bi, DIB_RGB_COLORS); for (j = 0; j < 96 * 32; j++) if (bits[j]) { bad++; break; } }
        for (k = 0; k < 8; k++) DeleteObject(bm[k]);
        ReleaseDC(NULL, s); CHECK(!bad, "new compatible bitmaps are black: %d of 8 are not", bad); }
}
/* build 217: connect() on a blocking socket (sock_ext.c ends an attempt nobody answers after 21 s): results as before; a socket whose
 * connect timed out can be connected again; a socket closed by another thread during its connect does not touch the one that gets its
 * number next. The last two need an address that stays silent: 192.0.2.1 (reserved for documentation), else number 200 of the own network; else skipped. */
#include <winsock2.h>
static DWORD WINAPI bc_send(LPVOID p) { SOCKET (WINAPI *acc)(SOCKET, void *, int *) = (void *)GetProcAddress(GetModuleHandleA("WS2_32.DLL"), "accept"); int (WINAPI *snd)(SOCKET, const char *, int, int) = (void *)GetProcAddress(GetModuleHandleA("WS2_32.DLL"), "send");
    SOCKET c = acc((SOCKET)p, NULL, NULL); Sleep(300); snd(c, "x", 1, 0); return (DWORD)c; }
typedef struct { int (WINAPI *con)(SOCKET, const void *, int); SOCKET s; struct sockaddr_in a; int r, e; } BCJ;
static DWORD WINAPI bc_con(LPVOID p) { BCJ *j = p; j->r = j->con(j->s, &j->a, sizeof j->a); j->e = j->r ? (int)GetLastError() : 0; return 0; }
static int my_threads(void)
{
    HANDLE h = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0); THREADENTRY32 t; int n = 0; t.dwSize = sizeof t;
    if (Thread32First(h, &t)) do n += t.th32OwnerProcessID == GetCurrentProcessId(); while (Thread32Next(h, &t));
    CloseHandle(h); return n;
}
static void test_blkconnect(void)
{
    HMODULE kx = GetModuleHandleA("KEXNT.DLL"), w2 = LoadLibraryA("WS2_32.DLL"); BYTE wd[512]; int k, r, e, n; DWORD t, tid; char ch; u_long one = 1, zero = 0; struct sockaddr_in a, b;
    int (WINAPI *st)(WORD, void *) = (void *)GetProcAddress(w2, "WSAStartup"); int (WINAPI *gle)(void) = (void *)GetProcAddress(w2, "WSAGetLastError"); int (WINAPI *bnd)(SOCKET, const void *, int) = (void *)GetProcAddress(w2, "bind");
    int (WINAPI *lis)(SOCKET, int) = (void *)GetProcAddress(w2, "listen"); int (WINAPI *gsn)(SOCKET, void *, int *) = (void *)GetProcAddress(w2, "getsockname"); int (WINAPI *rcv)(SOCKET, char *, int, int) = (void *)GetProcAddress(w2, "recv");
    SOCKET (WINAPI *sk)(int, int, int) = (void *)GetProcAddress(kx, "socket"); int (WINAPI *con)(SOCKET, const void *, int) = (void *)GetProcAddress(kx, "connect"); int (WINAPI *ioc)(SOCKET, long, u_long *) = (void *)GetProcAddress(kx, "ioctlsocket");
    int (WINAPI *cls)(SOCKET) = (void *)GetProcAddress(kx, "closesocket"); int (WINAPI *evs)(SOCKET, HANDLE, long) = (void *)GetProcAddress(kx, "WSAEventSelect"); SOCKET l, s; HANDLE h, ev;
    LOG("[blocking connect]\n");
    CHECK(sk && con && ioc && cls && evs, "functions exported by kexnt"); if (!sk || !con || !ioc || !cls || !evs) return;
    if (st(0x202, wd)) { LOG("    no Winsock - skipped\n"); return; }
    l = sk(AF_INET, SOCK_STREAM, 0); ZeroMemory(&a, sizeof a); a.sin_family = AF_INET; ((BYTE *)&a.sin_addr)[0] = 127; ((BYTE *)&a.sin_addr)[3] = 1;
    bnd(l, &a, sizeof a); lis(l, 5); n = sizeof a; gsn(l, &a, &n);
    for (k = 0; k < 2; k++) {
        h = CreateThread(NULL, 0, bc_send, (LPVOID)l, 0, &tid); s = sk(AF_INET, SOCK_STREAM, 0); if (k) { ioc(s, FIONBIO, &one); ioc(s, FIONBIO, &zero); }
        r = con(s, &a, sizeof a); e = gle(); CHECK(!r, "connect to a listener%s: %d (error %d)", k ? ", socket switched to non-blocking and back" : "", r, r ? e : 0);
        t = GetTickCount(); r = rcv(s, &ch, 1, 0); e = gle(); CHECK(r == 1, "recv waits for the data (%d, error %d, %lu ms)", r, r < 0 ? e : 0, GetTickCount() - t);
        cls(s); WaitForSingleObject(h, 3000); GetExitCodeThread(h, &t); CloseHandle(h); cls((SOCKET)t);
    }
    cls(l); b = a;                                                       /* nobody listens there now */
    s = sk(AF_INET, SOCK_STREAM, 0); r = con(s, &b, sizeof b); e = gle(); CHECK(r && e == WSAECONNREFUSED, "nobody listens: refused (%d, error %d)", r, e); cls(s);
    s = sk(AF_INET, SOCK_STREAM, 0); ioc(s, FIONBIO, &one); r = con(s, &b, sizeof b); e = gle(); CHECK(r && e == WSAEWOULDBLOCK, "non-blocking socket: would block (%d, error %d)", r, e); cls(s);
    {   /* the thread that watches connects must not outlive them: a program that left with ExitThread stayed 21 s and got its exit code */
        struct hostent *(WINAPI *ghn)(const char *) = (void *)GetProcAddress(w2, "gethostbyname"); int (WINAPI *gnm)(char *, int) = (void *)GetProcAddress(w2, "gethostname"); char nm[128]; struct hostent *he = gnm(nm, sizeof nm) ? NULL : ghn(nm);
        if (!he || !he->h_addr_list[0] || *(BYTE *)he->h_addr_list[0] == 127) LOG("    no network address - thread test skipped\n");
        else {
            int c0, more = 0, bad = 0;
            l = sk(AF_INET, SOCK_STREAM, 0); ZeroMemory(&b, sizeof b); b.sin_family = AF_INET; bnd(l, &b, sizeof b); lis(l, 5); n = sizeof b; gsn(l, &b, &n); CopyMemory(&b.sin_addr, he->h_addr_list[0], 4);
            int again = 0;
        once_more:                                                     /* another thread of the process may start just now and stay: then count again from there */
            c0 = my_threads(); more = 0;
            for (k = 0; k < 20; k++) { s = sk(AF_INET, SOCK_STREAM, 0); if (k & 1) ioc(s, FIONBIO, &one); r = con(s, &b, sizeof b); e = gle(); if (r && !((k & 1) && e == WSAEWOULDBLOCK) && e != WSAECONNREFUSED) bad++; if (my_threads() > c0) more++; cls(s); }
            if (more && !again++) goto once_more;
            CHECK(!more && !bad, "no thread of ours is left when connect returns (%d of 20 with one, %d odd errors)", more, bad);
            cls(l); b = a;
        }
    }
    ev = CreateEventA(NULL, TRUE, FALSE, NULL); s = sk(AF_INET, SOCK_STREAM, 0); evs(s, ev, FD_CONNECT); r = con(s, &b, sizeof b); e = gle(); CHECK(r && e == WSAEWOULDBLOCK, "after WSAEventSelect: would block (%d, error %d)", r, e); cls(s); CloseHandle(ev);
    {   int (WINAPI *sso)(SOCKET, int, int, const void *, int) = (void *)GetProcAddress(w2, "setsockopt"), same = 0, bad = 0, skip = 1; BCJ j; char nm[128]; void *(WINAPI *ghn)(const char *) = (void *)GetProcAddress(w2, "gethostbyname"); int (WINAPI *gnm)(char *, int) = (void *)GetProcAddress(w2, "gethostname"); HKEY hk; BOOL own = FALSE;
        ZeroMemory(&j, sizeof j); j.con = con; j.a.sin_family = AF_INET; j.a.sin_port = 0x0900; ((BYTE *)&j.a.sin_addr)[0] = 192; ((BYTE *)&j.a.sin_addr)[2] = 2; ((BYTE *)&j.a.sin_addr)[3] = 1;
        for (k = 0; k < 2 && skip; k++) {
            if (k) { struct hostent *he = gnm(nm, sizeof nm) ? NULL : ghn(nm); if (!he || !he->h_addr_list[0]) break; CopyMemory(&j.a.sin_addr, he->h_addr_list[0], 4); if (((BYTE *)&j.a.sin_addr)[0] == 127) break; ((BYTE *)&j.a.sin_addr)[3] = 200; }
            j.s = sk(AF_INET, SOCK_STREAM, 0); h = CreateThread(NULL, 0, bc_con, &j, 0, &tid);
            skip = WaitForSingleObject(h, 2500) != WAIT_TIMEOUT; cls(j.s); WaitForSingleObject(h, 60000); CloseHandle(h);
            LOG("    %s: %s (%d)\n", k ? "number 200 of the own network" : "192.0.2.1", skip ? "answers" : "silent", j.e);
        }
        if (skip) LOG("    no silent address - two tests skipped\n");
        for (k = 0; k < 4 && !skip; k++) {
            j.s = sk(AF_INET, SOCK_STREAM, 0); h = CreateThread(NULL, 0, bc_con, &j, 0, &tid); Sleep(500);
            cls(j.s); s = sk(AF_INET, SOCK_DGRAM, 0); ioc(s, FIONBIO, &one); same += s == j.s; b = a; b.sin_port = 0; bnd(s, &b, sizeof b); n = 1000; sso(s, SOL_SOCKET, SO_RCVTIMEO, &n, sizeof n);
            WaitForSingleObject(h, 60000); CloseHandle(h); t = GetTickCount(); r = rcv(s, &ch, 1, 0); e = gle(); if (r != -1 || e != WSAEWOULDBLOCK || GetTickCount() - t > 500) bad++;
            cls(s);
        }
        if (!skip) {
            CHECK(!bad && j.r, "socket closed during its connect: the next socket stays non-blocking (%d of %d wrong, number reused %d times, connect error %d)", bad, k, same, j.e);
            if (!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "System\\CurrentControlSet\\Services\\VxD\\MSTCP", 0, KEY_READ, &hk)) { own = !RegQueryValueExA(hk, "MaxConnectRetries", NULL, NULL, NULL, NULL); RegCloseKey(hk); }
            l = sk(AF_INET, SOCK_STREAM, 0); b = a; b.sin_port = 0; bnd(l, &b, sizeof b); lis(l, 5); n = sizeof b; gsn(l, &b, &n);
            s = sk(AF_INET, SOCK_STREAM, 0); t = GetTickCount(); r = con(s, &j.a, sizeof j.a); e = gle(); t = GetTickCount() - t;
            if (r && e != WSAETIMEDOUT) LOG("    error %d after %lu ms - skipped\n", e, t);
            else {
                CHECK(r && (own || (t > 20000 && t < 25000)), "connect without an answer: timed out after 21 s (%d, %lu ms)", r, t);
                {   int (WINAPI *gso)(SOCKET, int, int, char *, int *) = (void *)GetProcAddress(kx, "getsockopt"); int so = -1; n = sizeof so; if (gso) { gso(s, SOL_SOCKET, SO_ERROR, (char *)&so, &n); CHECK(so == WSAETIMEDOUT || own, "SO_ERROR says the same (%d)", so); } }
                r = con(s, &b, sizeof b); e = gle(); CHECK(!r, "the same socket can be connected afterwards (%d, error %d)", r, r ? e : 0);
                if (!r) { h = CreateThread(NULL, 0, bc_send, (LPVOID)l, 0, &tid); r = rcv(s, &ch, 1, 0); e = gle(); CHECK(r == 1, "and carries data (%d, error %d)", r, r < 0 ? e : 0); WaitForSingleObject(h, 3000); GetExitCodeThread(h, &t); CloseHandle(h); cls((SOCKET)t); }
            }
            cls(s); cls(l);
        }
    }
}
/* build 214: AES keys on PROV_RSA_AES handles (aes_ext.c): FIPS 197 / HMAC-SHA1 values computed with OpenSSL, export size */
/* build 217: the printer calls Office 2010 makes (spool_ext.c); right with and without an installed printer */
typedef BOOL (WINAPI *T_PEW)(DWORD, LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
static DWORD WINAPI prn_thread(void *p)
{
    LONG *c = (LONG *)p; T_PEW ep = (T_PEW)GetProcAddress(GetModuleHandleA("KEXNT.DLL"), "EnumPrintersW"); BYTE *b = (BYTE *)HeapAlloc(GetProcessHeap(), 0, 65536); DWORD n, k; int i;
    for (i = 0; i < 100; i++) { n = k = 0; if (!ep(2, NULL, 2, b, 65536, &n, &k)) InterlockedIncrement(c); }
    HeapFree(GetProcessHeap(), 0, b);
    return 0;
}
static void test_printing(void)
{
    typedef BOOL (WINAPI *T_GD)(void *, LPDWORD); typedef BOOL (WINAPI *T_SD)(const void *); typedef BOOL (WINAPI *T_OP)(LPWSTR, LPHANDLE, LPVOID); typedef BOOL (WINAPI *T_CL)(HANDLE);
    typedef BOOL (WINAPI *T_GP)(HANDLE, DWORD, LPBYTE, DWORD, LPDWORD); typedef BOOL (WINAPI *T_DR)(HANDLE, LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD);
    typedef BOOL (WINAPI *T_EJ)(HANDLE, DWORD, DWORD, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD); typedef DWORD (WINAPI *T_DC)(LPCWSTR, LPCWSTR, WORD, LPWSTR, const DEVMODEW *);
    typedef LONG (WINAPI *T_DP)(HWND, HANDLE, LPWSTR, PDEVMODEW, PDEVMODEW, DWORD); typedef BOOL (WINAPI *T_IV)(PDEVMODEW, SIZE_T); typedef BOOL (WINAPI *T_PO)(LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
    typedef LONG (WINAPI *T_RO)(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY); typedef LONG (WINAPI *T_RQ)(HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
    HMODULE kx = GetModuleHandleA("KEXNT.DLL"); DWORD n, k, i, n2; WCHAR def[300], w[300]; char da[300]; HANDLE h = NULL, th[2]; LONG bad = 0, l; BYTE *b, *d; BOOL r; HKEY hk;
    T_PEW ep = (T_PEW)GetProcAddress(kx, "EnumPrintersW"); T_GD gw = (T_GD)GetProcAddress(kx, "GetDefaultPrinterW"), ga = (T_GD)GetProcAddress(kx, "GetDefaultPrinterA");
    T_SD sw = (T_SD)GetProcAddress(kx, "SetDefaultPrinterW"); T_OP op = (T_OP)GetProcAddress(kx, "OpenPrinterW"); T_CL cl = (T_CL)GetProcAddress(kx, "ClosePrinter");
    T_GP gp = (T_GP)GetProcAddress(kx, "GetPrinterW"); T_DR dr = (T_DR)GetProcAddress(kx, "GetPrinterDriverW"); T_EJ ej = (T_EJ)GetProcAddress(kx, "EnumJobsW");
    T_DC dc = (T_DC)GetProcAddress(kx, "DeviceCapabilitiesW"); T_DP dp = (T_DP)GetProcAddress(kx, "DocumentPropertiesW"); T_IV iv = (T_IV)GetProcAddress(kx, "IsValidDevmodeW");
    T_PO po = (T_PO)GetProcAddress(kx, "EnumPortsW"); T_RO ro = (T_RO)GetProcAddress(kx, "RegOpenKeyExW"); T_RQ rq = (T_RQ)GetProcAddress(kx, "RegQueryValueExW");
    LOG("[printer calls]\n");
    CHECK(gw && ga && sw && op && cl && gp && dr && ej && dc && dp && iv && po && ep && ro && rq, "printer functions exported by kexnt");
    if (!(gw && ga && sw && op && cl && gp && dr && ej && dc && dp && iv && po && ep && ro && rq)) return;
    b = (BYTE *)VirtualAlloc(NULL, 0x20000, MEM_COMMIT, PAGE_READWRITE); d = b + 0x10000;
    n = 0; r = po(NULL, 1, NULL, 0, &n, &k); CHECK(!r && GetLastError() == ERROR_INSUFFICIENT_BUFFER && n, "EnumPortsW size: %d err %lu need %lu", r, GetLastError(), n);
    r = po(NULL, 1, b, 0x10000, &n, &k); CHECK(r && k && lstrlenW(*(LPWSTR *)b) > 2, "EnumPortsW: %d err %lu, %lu ports", r, GetLastError(), k);
    CHECK(!iv(NULL, 0), "IsValidDevmodeW(NULL)");
    n = 0; SetLastError(0); r = gw(NULL, &n);
    if (!r && GetLastError() == ERROR_FILE_NOT_FOUND) { LOG("    no default printer\n"); VirtualFree(b, 0, MEM_RELEASE); return; }
    CHECK(!r && GetLastError() == ERROR_INSUFFICIENT_BUFFER && n > 1 && n < 300, "GetDefaultPrinterW size: %d err %lu need %lu", r, GetLastError(), n);
    if (n < 2 || n >= 300) return;
    k = n; def[0] = 0; r = gw(def, &k); CHECK(r && k == n && (DWORD)lstrlenW(def) + 1 == n, "GetDefaultPrinterW: %d err %lu, %lu of %lu", r, GetLastError(), k, n);
    k = 300; r = ga(da, &k); CHECK(r && k == n && (DWORD)lstrlenA(da) + 1 == k, "GetDefaultPrinterA: %d err %lu, %lu", r, GetLastError(), k);
    r = sw(def); CHECK(r, "SetDefaultPrinterW(the same): err %lu", GetLastError());
    MultiByteToWideChar(CP_ACP, 0, "KexNG no such printer", -1, w, 300); r = sw(w); CHECK(!r && GetLastError() == ERROR_INVALID_PRINTER_NAME, "SetDefaultPrinterW(unknown): %d err %lu", r, GetLastError());
    r = op(def, &h, NULL); CHECK(r && h, "OpenPrinterW: err %lu", GetLastError()); if (!r) { VirtualFree(b, 0, MEM_RELEASE); return; }
    for (i = 1; i <= 5; i++) {
        static const BYTE at[] = { 0, 8, 4, 0, 0, 0 };          /* where the printer's name is in PRINTER_INFO_n */
        if (i == 3) continue;                                    /* a security descriptor: not on Windows 98 */
        n = 0; r = gp(h, i, NULL, 0, &n); CHECK(!r && GetLastError() == ERROR_INSUFFICIENT_BUFFER && n >= 12, "GetPrinterW level %lu size: %d err %lu need %lu", i, r, GetLastError(), n);
        n2 = 0; r = gp(h, i, b, n, &n2); CHECK(r && !lstrcmpW(*(LPWSTR *)(b + at[i]), def), "GetPrinterW level %lu: %d err %lu", i, r, GetLastError());
        if (r && i == 2) { DEVMODEW *m = *(DEVMODEW **)(b + 28); CHECK(!m || (iv(m, m->dmSize + m->dmDriverExtra) && !iv(m, m->dmSize - 1)), "GetPrinterW level 2: its DEVMODEW"); }
    }
    n = 0; dr(h, NULL, 2, NULL, 0, &n); r = dr(h, NULL, 2, b, 0x10000, &n); CHECK(r && lstrlenW(((LPWSTR *)b)[1]) && lstrlenW(((LPWSTR *)b)[3]), "GetPrinterDriverW level 2: %d err %lu", r, GetLastError());
    n = k = 0; r = ej(h, 0, 99, 1, b, 0x10000, &n, &k); CHECK(r, "EnumJobsW: err %lu", GetLastError());
    l = dp(NULL, h, def, NULL, NULL, 0); CHECK(l >= (LONG)sizeof(DEVMODEW) && l < 0x8000, "DocumentPropertiesW size %ld", l);
    n = dc(def, NULL, DC_SIZE, NULL, NULL); CHECK(n >= 188 && n <= 220, "DC_SIZE %ld is a DEVMODEW's", (LONG)n);
    if (l > 0 && l < 0x8000) {
        DEVMODEW *a = (DEVMODEW *)b, *o = (DEVMODEW *)d; FillMemory(b + l, 64, 0xCC);
        l = dp(NULL, h, def, a, NULL, DM_OUT_BUFFER); CHECK(l == IDOK && a->dmSize >= 188 && iv(a, a->dmSize + a->dmDriverExtra), "DocumentPropertiesW out: %ld size %u", l, a->dmSize);
        n = dp(NULL, h, def, NULL, NULL, 0); for (i = 0; i < 64 && b[n + i] == 0xCC; i++) ; CHECK(i == 64, "DocumentPropertiesW stays in the size it named");
        for (i = 0; i < 31 && def[i] && a->dmDeviceName[i] == def[i]; i++) ; CHECK(!a->dmDeviceName[i] && (!def[i] || i == 31), "dmDeviceName is the printer's name (%lu)", i);   /* build 217 */
        if (a->dmFields & DM_ORIENTATION) {
            a->dmOrientation = DMORIENT_LANDSCAPE; a->dmFields = DM_ORIENTATION; l = dp(NULL, h, def, o, a, DM_IN_BUFFER | DM_OUT_BUFFER);
            CHECK(l == IDOK && o->dmOrientation == DMORIENT_LANDSCAPE, "DocumentPropertiesW landscape: %ld, %d", l, o->dmOrientation);
        }
    }
    cl(h);
    MultiByteToWideChar(CP_ACP, 0, "KexNG no such printer", -1, w, 300); h = NULL; n = GetTickCount(); r = op(w, &h, NULL); k = GetLastError();
    CHECK(!r && k == ERROR_INVALID_PRINTER_NAME && GetTickCount() - n < 1000, "OpenPrinterW(unknown): %d err %lu after %lu ms", r, k, GetTickCount() - n);
    {   /* build 217: PrintDlgEx gives its answer back */
        typedef HRESULT (WINAPI *T_PX)(PRINTDLGEXW *); T_PX px = (T_PX)GetProcAddress(kx, "PrintDlgExW"); PRINTDLGEXW x; HRESULT hr; DEVNAMES *dn; DEVMODEW *m;
        ZeroMemory(&x, sizeof x); x.lStructSize = sizeof x; x.hwndOwner = GetDesktopWindow(); x.Flags = PD_RETURNDEFAULT | PD_NOPAGENUMS | PD_RETURNDC; x.nStartPage = START_PAGE_GENERAL;
        hr = px ? px(&x) : E_NOTIMPL; dn = x.hDevNames ? GlobalLock(x.hDevNames) : NULL; m = x.hDevMode ? GlobalLock(x.hDevMode) : NULL;
        CHECK(hr == S_OK && x.dwResultAction == PD_RESULT_PRINT && x.hDC && dn && m && !lstrcmpW((WCHAR *)dn + dn->wDeviceOffset, def), "PrintDlgExW(default): %08lx action %lu dc %p", (unsigned long)hr, x.dwResultAction, (void *)x.hDC);
        for (i = 0; m && i < 31 && def[i] && m->dmDeviceName[i] == def[i]; i++) ;
        CHECK(m && !m->dmDeviceName[i] && (!def[i] || i == 31), "its DEVMODE names the printer");
        if (x.hDC) DeleteDC(x.hDC); if (dn) { GlobalUnlock(x.hDevNames); GlobalFree(x.hDevNames); } if (m) { GlobalUnlock(x.hDevMode); GlobalFree(x.hDevMode); }
        x.lStructSize = 4; hr = px ? px(&x) : S_OK; CHECK(hr == E_INVALIDARG, "PrintDlgExW(wrong size) %08lx", (unsigned long)hr);
    }
    {   /* build 217: NT's keys through the other functions, too */
        typedef LONG (WINAPI *T_RC)(HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, REGSAM, LPSECURITY_ATTRIBUTES, PHKEY, LPDWORD); T_RC rc = (T_RC)GetProcAddress(kx, "RegCreateKeyExW"); HKEY up; static const char base[] = "Software\\Microsoft\\Windows NT\\CurrentVersion";
        char p2[80]; lstrcpyA(p2, base); lstrcatA(p2, "\\Devices"); RegDeleteKeyA(HKEY_CURRENT_USER, p2);
        MultiByteToWideChar(CP_ACP, 0, base, -1, w, 300); l = ro(HKEY_CURRENT_USER, w, 0, KEY_READ, &up); CHECK(!l, "the key above: %ld", l);
        if (!l) { MultiByteToWideChar(CP_ACP, 0, "Devices", -1, w, 300); l = ro(up, w, 0, KEY_READ, &hk); n = 600; if (!l) { l = rq(hk, def, NULL, NULL, b, &n); RegCloseKey(hk); } CHECK(!l, "default printer through the key above: %ld", l); RegCloseKey(up); }
        l = !RegOpenKeyExA(HKEY_CURRENT_USER, p2, 0, KEY_ALL_ACCESS, &hk); if (l) { RegSetValueExA(hk, "KexNG foreign", 0, REG_SZ, (const BYTE *)"other,x:", 9); RegDeleteValueA(hk, da); RegCloseKey(hk); }
        MultiByteToWideChar(CP_ACP, 0, p2, -1, w, 300); l = rc ? rc(HKEY_CURRENT_USER, w, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) : 1;
        if (!l) { n = 600; l = rq(hk, def, NULL, NULL, b, &n); CHECK(!l, "default printer through RegCreateKeyExW: %ld", l);
            n = 600; l = RegQueryValueExA(hk, "KexNG foreign", NULL, NULL, b, &n); CHECK(!l, "a value of another program stays: %ld", l); RegDeleteValueA(hk, "KexNG foreign"); RegCloseKey(hk); }
    }
    MultiByteToWideChar(CP_ACP, 0, "Software\\Microsoft\\Windows NT\\CurrentVersion\\Devices", -1, w, 300);
    l = ro(HKEY_CURRENT_USER, w, 0, KEY_READ, &hk); CHECK(!l, "NT's key of printers: %ld", l);
    if (!l) { n = 600; l = rq(hk, def, NULL, NULL, b, &n); CHECK(!l && ((WCHAR *)b)[8] == ',', "default printer in NT's key: %ld", l); RegCloseKey(hk); }
    for (i = 0; i < 2; i++) th[i] = CreateThread(NULL, 0, prn_thread, &bad, 0, &k);
    k = WaitForMultipleObjects(2, th, TRUE, 60000); CHECK(k != WAIT_TIMEOUT && !bad, "two threads list the printers: %ld of 200 calls failed", bad);
    CloseHandle(th[0]); CloseHandle(th[1]);
    if (k != WAIT_TIMEOUT) VirtualFree(b, 0, MEM_RELEASE);
}

/* build 217: scroll bar controls of a program's own class, window origins beyond 16 bits, compound files by the Windows 2000 functions,
 * GDI32's questions about metafiles (Publisher 2010, Office 2007) */
static struct { int min, max, pos; UINT page, set; } g_sbt;
static LRESULT CALLBACK sbt_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    SCROLLINFO *s = (SCROLLINFO *)l;
    if (m == SBM_SETSCROLLINFO) { g_sbt.set++; if (s->fMask & SIF_RANGE) { g_sbt.min = s->nMin; g_sbt.max = s->nMax; } if (s->fMask & SIF_PAGE) g_sbt.page = s->nPage; if (s->fMask & SIF_POS) g_sbt.pos = s->nPos; return g_sbt.pos; }
    if (m == SBM_GETSCROLLINFO) { s->nMin = g_sbt.min; s->nMax = g_sbt.max; s->nPage = g_sbt.page; s->nPos = g_sbt.pos; return TRUE; }
    if (m == SBM_GETPOS) return g_sbt.pos;
    if (m == SBM_GETRANGE) { *(int *)w = g_sbt.min; *(int *)l = g_sbt.max; return 0; }
    return DefWindowProcA(h, m, w, l);
}
static void test_publisher(void)
{
    typedef int (WINAPI *T_SI)(HWND, int, SCROLLINFO *, BOOL); typedef BOOL (WINAPI *T_GI)(HWND, int, SCROLLINFO *); typedef int (WINAPI *T_SP)(HWND, int, int, BOOL); typedef int (WINAPI *T_GPO)(HWND, int);
    typedef BOOL (WINAPI *T_SR)(HWND, int, int, int, BOOL); typedef BOOL (WINAPI *T_GR)(HWND, int, int *, int *); typedef BOOL (WINAPI *T_IS)(HDC);
    typedef BOOL (WINAPI *T_SW)(HDC, int, int, POINT *); typedef BOOL (WINAPI *T_GW)(HDC, POINT *); typedef int (WINAPI *T_CB)(HDC, RECT *); typedef BOOL (WINAPI *T_LP)(HDC, POINT *, int); typedef int (WINAPI *T_IC)(HDC, int, int, int, int); typedef int (WINAPI *T_FR)(HDC, const RECT *, HBRUSH);
    typedef HRESULT (WINAPI *T_ST)(const WCHAR *, DWORD, DWORD, DWORD, void *, void *, const GUID *, void **);
    HMODULE kx = GetModuleHandleA("KEXNT.DLL"); int k, a, b, i; WNDCLASSA c; HWND h; SCROLLINFO s; HDC d; HBITMAP bm; POINT p; RECT r; HRESULT hr; void *o;
#define KF(t, v, n) t v = (t)GetProcAddress(kx, n)
    KF(T_SI, si, "SetScrollInfo"); KF(T_GI, gi, "GetScrollInfo"); KF(T_SP, sp, "SetScrollPos"); KF(T_GPO, gpo, "GetScrollPos"); KF(T_SR, sr, "SetScrollRange"); KF(T_GR, gr, "GetScrollRange");
    KF(T_IS, m1, "GdiIsMetaPrintDC"); KF(T_IS, m2, "GdiIsMetaFileDC"); KF(T_IS, m3, "GdiIsPlayMetafileDC"); KF(T_SW, sw, "SetWindowOrgEx"); KF(T_GW, gw, "GetWindowOrgEx"); KF(T_CB, cb, "GetClipBox"); KF(T_LP, dl, "DPtoLP");
    KF(T_IC, ic, "IntersectClipRect"); KF(T_FR, fr, "FillRect"); KF(T_ST, cr, "StgCreateStorageEx"); KF(T_ST, op, "StgOpenStorageEx");
#undef KF
    static const GUID istg = { 0x0000000B, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } }, ips = { 0x0000013A, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    LOG("[own scroll bars, big origins, StgCreateStorageEx]\n");
    CHECK(si && gi && sp && gpo && sr && gr && m1 && m2 && m3 && sw && gw && cb && dl && ic && fr && cr && op, "functions exported by kexnt");
    if (!(si && gi && sp && gpo && sr && gr && m1 && m2 && m3 && sw && gw && cb && dl && ic && fr && cr && op)) return;
    ZeroMemory(&c, sizeof c); c.lpfnWndProc = sbt_proc; c.hInstance = GetModuleHandleA(NULL); c.lpszClassName = "KexNGOwnScroll"; RegisterClassA(&c);
    for (k = 0; k < 2; k++) {
        h = CreateWindowA(k ? "SCROLLBAR" : "KexNGOwnScroll", "", WS_POPUP, 0, 0, 200, 16, NULL, NULL, c.hInstance, NULL);
        a = b = -1; sr(h, SB_CTL, 2128, 2932, FALSE); gr(h, SB_CTL, &a, &b); CHECK(a == 2128 && b == 2932, "%s scroll bar: range %d..%d", k ? "Windows'" : "own", a, b);
        ZeroMemory(&s, sizeof s); s.cbSize = sizeof s; s.fMask = SIF_PAGE; s.nPage = 50; si(h, SB_CTL, &s, FALSE); sp(h, SB_CTL, 2500, FALSE); a = gpo(h, SB_CTL); CHECK(a == 2500, "  position %d", a);
        s.fMask = SIF_ALL; i = gi(h, SB_CTL, &s); CHECK(i && s.nMin == 2128 && s.nMax == 2932 && s.nPage == 50 && s.nPos == 2500, "  GetScrollInfo %d: %d..%d page %u pos %d", i, s.nMin, s.nMax, s.nPage, s.nPos);
        DestroyWindow(h);
    }
    CHECK(g_sbt.set == 3, "the own control got %u SBM_SETSCROLLINFO", g_sbt.set); UnregisterClassA("KexNGOwnScroll", c.hInstance);
    d = CreateCompatibleDC(NULL); bm = CreateBitmap(200, 200, 1, 1, NULL); SelectObject(d, bm); PatBlt(d, 0, 0, 200, 200, WHITENESS);
    sw(d, 69900, 69150, NULL); gw(d, &p); CHECK(p.x == 69900 && p.y == 69150, "window origin %ld,%ld", p.x, p.y);
    cb(d, &r); CHECK(r.left == 69900 && r.top == 69150 && r.right == 70100 && r.bottom == 69350, "clip box %ld,%ld-%ld,%ld", r.left, r.top, r.right, r.bottom);
    p.x = 50; p.y = 60; dl(d, &p, 1); CHECK(p.x == 69950 && p.y == 69210, "DPtoLP %ld,%ld", p.x, p.y);
    SaveDC(d); sw(d, 5, 6, &p); CHECK(p.x == 69900 && p.y == 69150, "old origin %ld,%ld", p.x, p.y); gw(d, &p); CHECK(p.x == 5 && p.y == 6, "small origin %ld,%ld", p.x, p.y); RestoreDC(d, -1); gw(d, &p); CHECK(p.x == 69900 && p.y == 69150, "origin restored %ld,%ld", p.x, p.y);
    ic(d, 69910, 69160, 69930, 69180); cb(d, &r); CHECK(r.left == 69910 && r.top == 69160 && r.right == 69930 && r.bottom == 69180, "clip cut %ld,%ld-%ld,%ld", r.left, r.top, r.right, r.bottom);
    r.left = 69900; r.top = 69150; r.right = 70100; r.bottom = 69350; fr(d, &r, (HBRUSH)GetStockObject(BLACK_BRUSH)); SelectClipRgn(d, NULL); sw(d, 0, 0, NULL);
    CHECK(!GetPixel(d, 20, 20) && GetPixel(d, 5, 5) && GetPixel(d, 35, 20), "FillRect inside the cut only"); gw(d, &p); CHECK(!p.x && !p.y, "origin 0 again");
    CHECK(!m1(d) && !m2(d) && !m3(d), "GdiIs...: a memory DC"); DeleteDC(d); DeleteObject(bm);
    d = CreateEnhMetaFileA(NULL, NULL, NULL, NULL); CHECK(d && m2(d) && !m1(d), "GdiIsMetaFileDC(enhanced metafile)"); DeleteEnhMetaFile(CloseEnhMetaFile(d));
    d = CreateMetaFileA(NULL); CHECK(d && m2(d), "GdiIsMetaFileDC(metafile)"); DeleteMetaFile(CloseMetaFile(d));
    hr = cr(NULL, 0x04000012, 5, 0, NULL, NULL, &istg, &o); CHECK(hr == S_OK && o, "StgCreateStorageEx(scratch file) %08lx", (unsigned long)hr); if (o) (*(ULONG (WINAPI ***)(void *))o)[2](o);
    hr = cr(NULL, 0x04000012, 0, 0, NULL, NULL, &ips, &o); CHECK(hr == S_OK && o, "  as IPropertySetStorage %08lx", (unsigned long)hr); if (o) (*(ULONG (WINAPI ***)(void *))o)[2](o);
    o = NULL; hr = cr(NULL, 0x04000012, 3, 0, NULL, NULL, &istg, &o); CHECK(hr == (HRESULT)0x800300feL && !o, "  STGFMT_FILE %08lx", (unsigned long)hr);
    hr = op(L"C:\\KexNG no such file", 0x20, 4, 0, NULL, NULL, &istg, &o); CHECK(hr == (HRESULT)0x80030002L && !o, "StgOpenStorageEx(missing) %08lx", (unsigned long)hr);
}

/* build 217: what Office 2010's PDF export asks of GDI (gdiguard_ext.c, fontinfo_ext.c) */
static struct { int n, first, text, glyph, dx; POINT at; BOOL (WINAPI *lp)(HDC, POINT *, int); } g_pdf;
static int CALLBACK pdf_cb(HDC d, HANDLETABLE *t, const ENHMETARECORD *r, int n, LPARAM l)
{
    (void)t; (void)n;
    if (r->iType == EMR_EXTTEXTOUTW) { const EMREXTTEXTOUTW *e = (const EMREXTTEXTOUTW *)r; g_pdf.text = *(const WCHAR *)((const char *)r + e->emrtext.offString); g_pdf.glyph = (e->emrtext.fOptions & 0x10) != 0; g_pdf.dx = e->emrtext.offDx ? *(const INT *)((const char *)r + e->emrtext.offDx) : 0; }
    if (l && !g_pdf.n) { g_pdf.at.x = g_pdf.at.y = 1000; g_pdf.lp(d, &g_pdf.at, 1); }
    g_pdf.n++; return 1;
}
/* where text in an enhanced metafile really lands: the records' own mapping counted in */
typedef struct { double wox, woy, wex, wey, vox, voy, vex, vey, cx, cy; UINT mode, al; XFORM w; } EMST;
typedef struct { EMST s, st[8]; int top, n; double x[2], y[2]; } EMPOS;
static int CALLBACK empos_rec(HDC d, HANDLETABLE *t, const ENHMETARECORD *r, int n, LPARAM l)
{
    EMPOS *e = (EMPOS *)l; EMST *s = &e->s; const DWORD *q = r->dParm; const LONG *z = (const LONG *)r->dParm; (void)d; (void)t; (void)n;
    switch (r->iType) {
    case EMR_SETMAPMODE: s->mode = q[0]; if (s->mode == MM_TEXT) s->wex = s->wey = s->vex = s->vey = 1; break;
    case EMR_SETWINDOWORGEX: s->wox = z[0]; s->woy = z[1]; break; case EMR_SETVIEWPORTORGEX: s->vox = z[0]; s->voy = z[1]; break;
    case EMR_SETWINDOWEXTEX: if (s->mode != MM_TEXT) { s->wex = z[0]; s->wey = z[1]; } break; case EMR_SETVIEWPORTEXTEX: if (s->mode != MM_TEXT) { s->vex = z[0]; s->vey = z[1]; } break;
    case EMR_SETTEXTALIGN: s->al = q[0]; break; case EMR_MOVETOEX: s->cx = z[0]; s->cy = z[1]; break;
    case EMR_SETWORLDTRANSFORM: s->w = *(const XFORM *)q; break;
    case EMR_SAVEDC: if (e->top < 8) e->st[e->top++] = *s; break;
    case EMR_RESTOREDC: { int to = z[0] < 0 ? e->top + z[0] : z[0] - 1; if (to >= 0 && to < e->top) { *s = e->st[to]; e->top = to; } break; }
    case EMR_EXTTEXTOUTA: case EMR_EXTTEXTOUTW: {
        const EMREXTTEXTOUTW *x = (const EMREXTTEXTOUTW *)r; double lx = x->emrtext.ptlReference.x, ly = x->emrtext.ptlReference.y, px, py; UINT i;
        if (s->al & TA_UPDATECP) { lx = s->cx; ly = s->cy; if (x->emrtext.offDx) for (i = 0; i < x->emrtext.nChars; i++) s->cx += ((const INT *)((const char *)r + x->emrtext.offDx))[i]; }
        px = lx * s->w.eM11 + s->w.eDx; py = ly * s->w.eM22 + s->w.eDy;
        if (e->n < 2) { e->x[e->n] = (px - s->wox) * s->vex / s->wex + s->vox; e->y[e->n] = (py - s->woy) * s->vey / s->wey + s->voy; }
        e->n++; break; }
    }
    return 1;
}
static void test_emfxform(void)
{
    typedef HDC (WINAPI *T_CE)(HDC, LPCSTR, const RECT *, LPCSTR); typedef HENHMETAFILE (WINAPI *T_CL)(HDC); typedef BOOL (WINAPI *T_SW)(HDC, const XFORM *); typedef BOOL (WINAPI *T_GW)(HDC, XFORM *);
    typedef BOOL (WINAPI *T_MW)(HDC, const XFORM *, DWORD); typedef BOOL (WINAPI *T_TX)(HDC, int, int, UINT, const RECT *, LPCWSTR, UINT, const INT *); typedef int (WINAPI *T_SV)(HDC); typedef BOOL (WINAPI *T_RS)(HDC, int);
    HMODULE kx = GetModuleHandleA("KEXNT.DLL"); T_CE ce = (T_CE)GetProcAddress(kx, "CreateEnhMetaFileA"); T_CL cl = (T_CL)GetProcAddress(kx, "CloseEnhMetaFile"); T_SW sw = (T_SW)GetProcAddress(kx, "SetWorldTransform");
    T_GW gw = (T_GW)GetProcAddress(kx, "GetWorldTransform"); T_MW mw = (T_MW)GetProcAddress(kx, "ModifyWorldTransform"); T_TX tx = (T_TX)GetProcAddress(kx, "ExtTextOutW"); T_SV sv = (T_SV)GetProcAddress(kx, "SaveDC"); T_RS rs = (T_RS)GetProcAddress(kx, "RestoreDC");
    static const XFORM X[] = { { 1, 0, 0, 1, 0, 0 }, { 1, 0, 0, 1, 1000, 500 }, { 2, 0, 0, 2, 100, 50 }, { 0.27f, 0, 0, 0.27f, 100, 50 } };
    /* S/M n: Set / Modify (left) with X[n]; ( ): SaveDC, RestoreDC; I: MWT_IDENTITY; V: viewport origin 7, 9; C: text at the current position 30, 40, twice */
    static const struct { const char *how; double x, y; int w; } T[] = {
        { "S1", 1010, 520, 1 }, { "M1", 1010, 520, 1 }, { "S2", 120, 90, 2 }, { "M2", 120, 90, 2 }, { "S3", 102.7, 55.4, 3 }, { "M3", 102.7, 55.4, 3 }, { "M1M2", 1120, 590, -1 }, { "S1M2", 1120, 590, -1 },
        { "(S1)", 10, 20, 0 }, { "(M1)", 10, 20, 0 }, { "S1(S2)", 1010, 520, 1 }, { "S1(M2)", 1010, 520, 1 }, { "M1(M2)", 1010, 520, 1 }, { "M1(S2)", 1010, 520, 1 }, { "S1I", 10, 20, 0 }, { "M1I", 10, 20, 0 },
        { "VS1", 1017, 529, 1 }, { "VM1", 1017, 529, 1 }, { "S1C", 1030, 540, 1 }, { "M1C", 1030, 540, 1 }, { "M2C", 160, 130, 2 }, { "S2C", 160, 130, 2 }, { "M1(M2)C", 1030, 540, 1 }, { "S1(M2)C", 1030, 540, 1 } };
    char pn[200] = "", *c; const char *h; int i, k, cp; HDC p, q; HENHMETAFILE em; EMPOS e; XFORM g; INT dx[2] = { 60, 60 }; double d1, d2, d3, sc;
    GetProfileStringA("windows", "device", "", pn, sizeof pn); if ((c = strchr(pn, ',')) != NULL) *c = 0;
    if (!pn[0] || !(p = CreateDCA(NULL, pn, NULL, NULL))) { printf("  (no printer)\n"); return; }
    for (i = 0; i < (int)(sizeof T / sizeof T[0]); i++) {
        if (!(q = ce(p, NULL, NULL, NULL))) { CHECK(0, "metafile for the printer"); break; }
        SetGraphicsMode(q, GM_ADVANCED); cp = 0;
        for (h = T[i].how; *h; h++) switch (*h) {
            case 'S': sw(q, &X[*++h - '0']); break; case 'M': mw(q, &X[*++h - '0'], MWT_LEFTMULTIPLY); break; case 'I': mw(q, NULL, MWT_IDENTITY); break;
            case '(': sv(q); break; case ')': rs(q, -1); break; case 'V': SetViewportOrgEx(q, 7, 9, NULL); break; case 'C': cp = 1; break; }
        memset(&g, 0, sizeof g); gw(q, &g);
        if (cp) { MoveToEx(q, 30, 40, NULL); SetTextAlign(q, TA_UPDATECP); tx(q, 0, 0, 0, NULL, L"ab", 2, dx); tx(q, 0, 0, 0, NULL, L"cd", 2, dx); } else tx(q, 10, 20, 0, NULL, L"ab", 2, dx);
        em = cl(q); memset(&e, 0, sizeof e); e.s.wex = e.s.wey = e.s.vex = e.s.vey = 1; e.s.mode = MM_TEXT; e.s.w = X[0]; EnumEnhMetaFile(NULL, em, empos_rec, &e, NULL); DeleteEnhMetaFile(em);
        d1 = e.x[0] - T[i].x; d2 = e.y[0] - T[i].y; sc = T[i].w == 2 ? 2 : 1; d3 = cp ? e.x[1] - e.x[0] - 120 * sc : 0; k = T[i].w;
        CHECK(e.n == 1 + cp && d1 < 1.1 && d1 > -1.1 && d2 < 1.1 && d2 > -1.1 && d3 < 1.1 && d3 > -1.1, "%s: %d texts, at %ld,%ld (right: %ld,%ld), second one %ld further", T[i].how, e.n, (long)e.x[0], (long)e.y[0], (long)T[i].x, (long)T[i].y, (long)(e.x[1] - e.x[0]));
        if (k >= 0) CHECK(!memcmp(&g, &X[k], sizeof g), "%s: GetWorldTransform %ld/1000, %ld,%ld", T[i].how, (long)(g.eM11 * 1000), (long)g.eDx, (long)g.eDy);
    }
    DeleteDC(p);
}
/* build 217: a DC's own viewport origin and its transform are two things; a transform ends with its DC, also when Windows 98 gives the next DC the
 * same handle; any number of DCs may have one. Numbers from Wine (probes/wxorg.c). */
static BOOL (WINAPI *g_ws)(HDC, const XFORM *), (WINAPI *g_wg)(HDC, XFORM *), (WINAPI *g_wm)(HDC, const XFORM *, DWORD), (WINAPI *g_wd)(HDC), (WINAPI *g_vg)(HDC, POINT *), (WINAPI *g_vs)(HDC, int, int, POINT *), (WINAPI *g_vo)(HDC, int, int, POINT *);
static LONG g_wbad; static DWORD g_wend;
static void wo_set(HDC d, double s, int x, int y) { XFORM f = { 0 }; f.eM11 = f.eM22 = (FLOAT)s; f.eDx = (FLOAT)x; f.eDy = (FLOAT)y; g_ws(d, &f); }
static int wo_is(HDC d, int s, int x, int y, int ox, int oy)    /* transform, origin, and where 10, 10 lands */
{
    XFORM f; POINT o = { -99, -99 }, p = { 10, 10 }; memset(&f, 0, sizeof f); g_wg(d, &f); g_vg(d, &o); LPtoDP(d, &p, 1);
    if (f.eM11 == s && f.eM22 == s && f.eDx == x && f.eDy == y && o.x == ox && o.y == oy && p.x == 10 * s + x + ox && p.y == 10 * s + y + oy) return 1;
    LOG("    got x%ld/100 %ld,%ld origin %ld,%ld, 10,10 at %ld,%ld\n", (long)(f.eM11 * 100), (long)f.eDx, (long)f.eDy, o.x, o.y, p.x, p.y); return 0;
}
static DWORD WINAPI wo_thread(LPVOID p)
{
    int k = (int)(INT_PTR)p; XFORM x; POINT o;
    while ((LONG)(GetTickCount() - g_wend) < 0) {
        HDC d = CreateCompatibleDC(NULL); SetGraphicsMode(d, GM_ADVANCED); g_vs(d, k, 7, NULL); wo_set(d, 1, 20 + k, 10); memset(&x, 0, sizeof x); g_wg(d, &x); g_wm(d, NULL, MWT_IDENTITY); g_vg(d, &o); g_wd(d);
        if (x.eDx != 20 + k || x.eDy != 10 || o.x != k || o.y != 7) InterlockedIncrement(&g_wbad);
    }
    return 0;
}
static DWORD WINAPI wo_thread2(LPVOID p)     /* each thread: one DC, its own matrix, set and read back within SaveDC / RestoreDC */
{
    static const XFORM X[4] = { { 0.27f, 0, 0, 0.27f, 100, 50 }, { 0, 1, -1, 0, 7, 9 }, { 2, 0, 0, 2, 3, 4 }, { 1, 0, 0, 1, 11, 12 } }; const XFORM *f = &X[(INT_PTR)p & 3]; XFORM x; HMODULE kx = GetModuleHandleA("KEXNT.DLL");
    int (WINAPI *sv)(HDC) = (void *)GetProcAddress(kx, "SaveDC"); BOOL (WINAPI *rs)(HDC, int) = (void *)GetProcAddress(kx, "RestoreDC"); HDC d = CreateCompatibleDC(NULL); SetGraphicsMode(d, GM_ADVANCED);
    while ((LONG)(GetTickCount() - g_wend) < 0) { sv(d); g_ws(d, f); memset(&x, 0, sizeof x); g_wg(d, &x); if (memcmp(&x, f, sizeof x)) InterlockedIncrement(&g_wbad); rs(d, -1); }
    g_wd(d); return 0;
}
static void test_wxorigin(void)
{
    HMODULE kx = GetModuleHandleA("KEXNT.DLL"); HDC (WINAPI *gdc)(HWND) = (void *)GetProcAddress(kx, "GetDC"); int (WINAPI *rdc)(HWND, HDC) = (void *)GetProcAddress(kx, "ReleaseDC"); int (WINAPI *sv)(HDC) = (void *)GetProcAddress(kx, "SaveDC"); BOOL (WINAPI *rs)(HDC, int) = (void *)GetProcAddress(kx, "RestoreDC");
    HDC (WINAPI *ce)(HDC, LPCSTR, const RECT *, LPCSTR) = (void *)GetProcAddress(kx, "CreateEnhMetaFileA"); HENHMETAFILE (WINAPI *cl)(HDC) = (void *)GetProcAddress(kx, "CloseEnhMetaFile"); HDC d, *m; POINT o; int i, bad, same; HDC last; WNDCLASSA c; HWND w; HBRUSH br; XFORM id = { 1, 0, 0, 1, 0, 0 }; HANDLE h[8]; DWORD t;
    g_ws = (void *)GetProcAddress(kx, "SetWorldTransform"); g_wg = (void *)GetProcAddress(kx, "GetWorldTransform"); g_wm = (void *)GetProcAddress(kx, "ModifyWorldTransform"); g_wd = (void *)GetProcAddress(kx, "DeleteDC"); g_vg = (void *)GetProcAddress(kx, "GetViewportOrgEx"); g_vs = (void *)GetProcAddress(kx, "SetViewportOrgEx"); g_vo = (void *)GetProcAddress(kx, "OffsetViewportOrgEx");
    LOG("[world transform and viewport origin]\n"); CHECK(gdc && rdc && sv && rs && ce && cl && g_ws && g_wg && g_wm && g_wd && g_vg && g_vs && g_vo, "functions exported by kexnt"); if (!(gdc && rdc && sv && rs && ce && cl && g_ws && g_wg && g_wm && g_wd && g_vg && g_vs && g_vo)) return;
#define WO_NEW d = CreateCompatibleDC(NULL); SetGraphicsMode(d, GM_ADVANCED); g_vs(d, 10, 10, NULL)
    WO_NEW; wo_set(d, 1, 20, 10); g_vo(d, 3, 4, &o); CHECK(o.x == 10 && o.y == 10 && wo_is(d, 1, 20, 10, 13, 14), "offset 20,10, origin moved by 3,4"); g_wm(d, NULL, MWT_IDENTITY); CHECK(wo_is(d, 1, 0, 0, 13, 14), "  and identity"); g_wd(d);
    WO_NEW; wo_set(d, 2, 20, 10); g_vs(d, 5, 6, &o); CHECK(o.x == 10 && o.y == 10 && wo_is(d, 2, 20, 10, 5, 6), "scale 2, origin set to 5,6"); wo_set(d, 1, 1, 1); CHECK(wo_is(d, 1, 1, 1, 5, 6), "  then offset 1,1"); g_wd(d);
    WO_NEW; wo_set(d, 1, -10, -10); CHECK(wo_is(d, 1, -10, -10, 10, 10), "offset -10,-10: the sum is 0,0"); g_wm(d, NULL, MWT_IDENTITY); CHECK(wo_is(d, 1, 0, 0, 10, 10), "  and identity"); g_wd(d);
    WO_NEW; wo_set(d, 1, 20, 10); g_vs(d, -20, -10, NULL); CHECK(wo_is(d, 1, 20, 10, -20, -10), "origin -20,-10: the sum is 0,0"); g_wd(d);
    WO_NEW; wo_set(d, 1, 20, 10); g_vo(d, 3, 4, NULL); sv(d); wo_set(d, 2, 1, 1); rs(d, -1); CHECK(wo_is(d, 1, 20, 10, 13, 14), "moved, SaveDC, another transform, RestoreDC"); g_wm(d, NULL, MWT_IDENTITY); CHECK(wo_is(d, 1, 0, 0, 13, 14), "  and identity"); g_wd(d);
    WO_NEW; for (i = 0; i < 6; i++) { wo_set(d, 1, 20, 10); g_vo(d, 0, 5, NULL); g_vo(d, 0, -5, NULL); g_wm(d, NULL, MWT_IDENTITY); } CHECK(wo_is(d, 1, 0, 0, 10, 10), "scrolled painting, 6 rounds");
    for (i = 0; i < 6; i++) { wo_set(d, 1, 20, 10); g_vg(d, &o); g_vs(d, o.x, o.y + 1, NULL); g_wm(d, NULL, MWT_IDENTITY); } CHECK(wo_is(d, 1, 0, 0, 10, 16), "6 rounds of read, +1, set"); g_wd(d);
#undef WO_NEW
    for (i = same = bad = 0, last = NULL; i < 6; i++) { d = gdc(NULL); SetGraphicsMode(d, GM_ADVANCED); same += d == last; last = d; if (!wo_is(d, 1, 0, 0, 0, 0)) bad++; wo_set(d, i & 1 ? 3 : 1, 50, 40); rdc(NULL, d); } CHECK(!bad, "screen DC, taken again after a transform: %d of 6 wrong (same handle %d times)", bad, same);
    d = gdc(NULL); SetGraphicsMode(d, GM_ADVANCED); id.eDx = id.eDy = 5; g_wm(d, &id, MWT_LEFTMULTIPLY); CHECK(wo_is(d, 1, 5, 5, 0, 0) || (g_wg(d, &id) && id.eDx == 5 && id.eDy == 5 && id.eM11 == 1), "  multiplied: only the new offset"); g_wm(d, NULL, MWT_IDENTITY); rdc(NULL, d); id.eDx = id.eDy = 0;
    for (i = same = bad = 0; i < 4; i++) {   /* a paint DC with a transform, then its handle again from GetDC(NULL) */
        HDC (WINAPI *bp)(HWND, PAINTSTRUCT *) = (void *)GetProcAddress(kx, "BeginPaint"); BOOL (WINAPI *ep)(HWND, const PAINTSTRUCT *) = (void *)GetProcAddress(kx, "EndPaint"); PAINTSTRUCT ps; HDC s[8]; int k, n;
        w = CreateWindowA("static", "", WS_POPUP | WS_VISIBLE, 0, 0, 60, 60, NULL, NULL, NULL, NULL); InvalidateRect(w, NULL, FALSE); last = bp(w, &ps); SetGraphicsMode(last, GM_ADVANCED); wo_set(last, 2, 100, 50); if (!wo_is(last, 2, 100, 50, 0, 0)) bad++; ep(w, &ps);
        for (n = 0; n < 4; n++) { s[n] = gdc(NULL); if (s[n] == last) { same++; SetGraphicsMode(last, GM_ADVANCED); if (!wo_is(last, 1, 0, 0, 0, 0)) bad++; } } for (k = 0; k < n; k++) rdc(NULL, s[k]); DestroyWindow(w);
    } CHECK(!bad, "a paint DC's handle from GetDC(NULL): %d wrong (same handle %d times)", bad, same);
    memset(&c, 0, sizeof c); c.style = CS_OWNDC; c.lpfnWndProc = DefWindowProcA; c.hInstance = GetModuleHandleA(NULL); c.lpszClassName = "kxwxown"; RegisterClassA(&c);
    for (i = same = bad = 0, last = NULL; i < 6; i++) {
        w = CreateWindowA("kxwxown", "x", WS_POPUP, 0, 0, 50, 50, NULL, NULL, c.hInstance, NULL); d = gdc(w); same += d == last; last = d; SetGraphicsMode(d, GM_ADVANCED); if (!wo_is(d, 1, 0, 0, 0, 0)) bad++;
        wo_set(d, i & 1 ? 3 : 1, 50, 40); rdc(w, d); d = gdc(w); if (!wo_is(d, i & 1 ? 3 : 1, 50, 40, 0, 0)) bad++; DestroyWindow(w);
    }
    UnregisterClassA("kxwxown", c.hInstance); CHECK(!bad, "windows with a DC of their own, one after another: %d wrong (same handle %d times)", bad, same);
    for (i = same = bad = 0, last = NULL; i < 4; i++) { d = ce(NULL, NULL, NULL, NULL); same += d == last; last = d; SetGraphicsMode(d, GM_ADVANCED); if (!wo_is(d, 1, 0, 0, 0, 0)) bad++; wo_set(d, 1, 50, 40); DeleteEnhMetaFile(cl(d)); } CHECK(!bad, "metafiles one after another: %d of 4 wrong (same handle %d times)", bad, same);
    m = (HDC *)HeapAlloc(GetProcessHeap(), 0, 250 * sizeof(HDC)); for (i = 0; i < 250; i++) { m[i] = CreateCompatibleDC(NULL); SetGraphicsMode(m[i], GM_ADVANCED); wo_set(m[i], i % 3 ? 1 : 2, 20 + i, 10); }
    for (i = bad = 0; i < 250; i++) if (((DWORD (WINAPI *)(HGDIOBJ))GetProcAddress(kx, "GetObjectType"))(m[i]) != OBJ_MEMDC) bad++; CHECK(!bad, "GetObjectType for 250 DCs: %d wrong", bad);   /* KernelEx took DCs that GDI had moved to its upper heap for invalid */
    for (i = bad = 0; i < 250; i++) { XFORM x; memset(&x, 0, sizeof x); g_wg(m[i], &x); g_wm(m[i], NULL, MWT_IDENTITY); g_vg(m[i], &o); if (x.eDx != 20 + i || x.eM11 != (i % 3 ? 1 : 2) || o.x || o.y) bad++; g_wd(m[i]); } HeapFree(GetProcessHeap(), 0, m); CHECK(!bad, "250 DCs with a transform at once: %d wrong", bad);
    /* a CS_CLASSDC window's DC goes from window to window with its transform; a program's own 1:1 mapping under a scale is no new DC */
    memset(&c, 0, sizeof c); c.style = CS_CLASSDC; c.lpfnWndProc = DefWindowProcA; c.hInstance = GetModuleHandleA(NULL); c.lpszClassName = "kxwxcls"; RegisterClassA(&c);
    {   HWND wa[2]; for (i = 0; i < 2; i++) wa[i] = CreateWindowA("kxwxcls", "x", WS_POPUP, 0, 0, 50, 50, NULL, NULL, c.hInstance, NULL);
        for (i = bad = 0; i < 6; i++) { d = gdc(wa[i & 1]); SetGraphicsMode(d, GM_ADVANCED); wo_set(d, i < 3 ? 1 : 2, 50, 40); rdc(wa[i & 1], d); d = gdc(wa[!(i & 1)]); if (!wo_is(d, i < 3 ? 1 : 2, 50, 40, 0, 0)) bad++; g_wm(d, NULL, MWT_IDENTITY); if (!wo_is(d, 1, 0, 0, 0, 0)) bad++; rdc(wa[!(i & 1)], d); }
        CHECK(!bad, "one DC for a class: %d of 12 wrong", bad);
        d = gdc(wa[0]); wo_set(d, 1, 50, 40); rdc(wa[0], d); ((BOOL (WINAPI *)(HWND))GetProcAddress(kx, "DestroyWindow"))(wa[0]); d = gdc(wa[1]); CHECK(wo_is(d, 1, 50, 40, 0, 0), "  the window that set it is gone"); g_wm(d, NULL, MWT_IDENTITY); CHECK(wo_is(d, 1, 0, 0, 0, 0), "  and identity"); rdc(wa[1], d); DestroyWindow(wa[1]); }
    UnregisterClassA("kxwxcls", c.hInstance);
    for (i = 0; i < 3; i++) {
        d = CreateCompatibleDC(NULL); SetGraphicsMode(d, GM_ADVANCED); g_vs(d, 3, 4, NULL); SetMapMode(d, MM_ANISOTROPIC); wo_set(d, 2, 20, 10);
        if (!i) SetMapMode(d, MM_TEXT); else if (i == 1) { ((BOOL (WINAPI *)(HDC, int, int, SIZE *))GetProcAddress(kx, "SetWindowExtEx"))(d, 100, 100, NULL); ((BOOL (WINAPI *)(HDC, int, int, SIZE *))GetProcAddress(kx, "SetViewportExtEx"))(d, 100, 100, NULL); } else { int q = sv(d); SetMapMode(d, MM_TEXT); rs(d, q); }
        g_wm(d, NULL, MWT_IDENTITY); CHECK(wo_is(d, 1, 0, 0, 3, 4), "scale 2 with an offset, then %s, then identity", i ? i == 1 ? "equal extents" : "MM_TEXT within SaveDC" : "MM_TEXT"); g_wd(d);
    }
    br = CreateSolidBrush(1); CHECK(!g_ws((HDC)br, &id) && !g_wm((HDC)br, NULL, MWT_IDENTITY) && !g_wg((HDC)br, &id), "a brush is no DC"); DeleteObject(br);
    g_wbad = 0; g_wend = GetTickCount() + 4000; for (i = 0; i < 8; i++) h[i] = CreateThread(NULL, 0, wo_thread, (LPVOID)(INT_PTR)(i + 1), 0, &t); for (i = 0; i < 8; i++) { WaitForSingleObject(h[i], 30000); CloseHandle(h[i]); } CHECK(!g_wbad, "8 threads, 4 seconds: %ld wrong", g_wbad);
    g_wbad = 0; g_wend = GetTickCount() + 4000; for (i = 0; i < 8; i++) h[i] = CreateThread(NULL, 0, wo_thread2, (LPVOID)(INT_PTR)(i + 1), 0, &t); for (i = 0; i < 8; i++) { WaitForSingleObject(h[i], 30000); CloseHandle(h[i]); } CHECK(!g_wbad, "8 threads, 4 matrices, 4 seconds: %ld wrong", (long)g_wbad);
}
/* build 217: full name and style of raster fonts in a font enumeration (probes/enumraster.c) */
static int g_ern, g_erb;
static int CALLBACK er_w(const LOGFONTW *l, const TEXTMETRICW *t, DWORD ty, LPARAM p)
{
    const ENUMLOGFONTEXW *e = (const ENUMLOGFONTEXW *)l; (void)t; g_ern++;
    if (lstrcmpW(e->elfFullName, l->lfFaceName) && !(ty & TRUETYPE_FONTTYPE)) g_erb++;
    if (!(ty & TRUETYPE_FONTTYPE) && (e->elfStyle[0] || (p && lstrcmpW(e->elfScript, L"Western")))) g_erb++;
    if ((ty & TRUETYPE_FONTTYPE) && (lstrlenW(e->elfFullName) < 5 || !e->elfStyle[0])) g_erb++;
    return 1;
}
static int CALLBACK er_a(const LOGFONTA *l, const TEXTMETRICA *t, DWORD ty, LPARAM p)
{
    const ENUMLOGFONTEXA *e = (const ENUMLOGFONTEXA *)l; (void)t; (void)p; g_ern++;
    if (!(ty & TRUETYPE_FONTTYPE) && (lstrcmpA((const char *)e->elfFullName, l->lfFaceName) || e->elfStyle[0])) g_erb++;
    return 1;
}
static void test_enumraster(void)
{
    static const WCHAR *const N[] = { L"MS Sans Serif", L"System", L"Courier", L"Arial" }; static const char *const A[] = { "MS Sans Serif", "System", "Courier", "Arial" };
    HMODULE kx = GetModuleHandleA("KEXNT.DLL"); int (WINAPI *xw)(HDC, LOGFONTW *, FONTENUMPROCW, LPARAM, DWORD) = (void *)GetProcAddress(kx, "EnumFontFamiliesExW"), (WINAPI *fw)(HDC, LPCWSTR, FONTENUMPROCW, LPARAM) = (void *)GetProcAddress(kx, "EnumFontFamiliesW");
    int (WINAPI *xa)(HDC, LOGFONTA *, FONTENUMPROCA, LPARAM, DWORD) = (void *)GetProcAddress(kx, "EnumFontFamiliesExA"); HDC d = GetDC(NULL); int i;
    LOG("[font enumeration: raster fonts]\n"); CHECK(xw && fw && xa, "functions exported by kexnt"); if (!xw || !fw || !xa) return;
    for (i = 0; i < 4; i++) {
        LOGFONTW l; LOGFONTA a; memset(&l, 0, sizeof l); memset(&a, 0, sizeof a); lstrcpyW(l.lfFaceName, N[i]); lstrcpyA(a.lfFaceName, A[i]);
        g_ern = g_erb = 0; xw(d, &l, er_w, 1, 0); fw(d, N[i], er_w, 0); xa(d, &a, er_a, 0, 0); CHECK(g_ern >= 3 && !g_erb, "%s: %d entries, %d wrong", A[i], g_ern, g_erb);
    }
    ReleaseDC(NULL, d);
}
/* build 217: DrawText with a rectangle beyond 16 bits (.NET's TextRenderer passes 0x7FFFFFFF for "no limit"): USER cut it, and nothing was drawn */
static void test_drawtextbig(void)
{
    static const struct { const char *n; RECT r; UINT f; int drawn; RECT after; } T[] = {
        { "100 wide", { 5, 5, 105, 55 }, 0, 1, { 5, 5, 105, 55 } }, { "no limit", { 5, 5, 0x7FFFFFFF, 0x7FFFFFFF }, 0, 1, { 5, 5, 0x7FFFFFFF, 0x7FFFFFFF } }, { "40000 wide", { 5, 5, 40000, 55 }, 0, 1, { 5, 5, 40000, 55 } },
        { "no limit, centred vertically", { 5, 5, 0x7FFFFFFF, 55 }, DT_SINGLELINE | DT_VCENTER, 1, { 5, 5, 0x7FFFFFFF, 55 } }, { "no limit, at the right", { 5, 5, 0x7FFFFFFF, 55 }, DT_RIGHT, 0, { 5, 5, 0x7FFFFFFF, 55 } }, { "no limit, measured", { 5, 5, 0x7FFFFFFF, 0x7FFFFFFF }, DT_CALCRECT | DT_WORDBREAK, 0, { 5, 5, 0, 0 } } };
    HMODULE kx = GetModuleHandleA("KEXNT.DLL"); int (WINAPI *dw)(HDC, LPCWSTR, int, RECT *, UINT) = (void *)GetProcAddress(kx, "DrawTextW"), (WINAPI *da)(HDC, LPCSTR, int, RECT *, UINT) = (void *)GetProcAddress(kx, "DrawTextA"), (WINAPI *dx)(HDC, LPCWSTR, int, RECT *, UINT, void *) = (void *)GetProcAddress(kx, "DrawTextExW");
    BITMAPINFO bi; DWORD *b = NULL; HDC d = CreateCompatibleDC(NULL); HBITMAP h; int i, k, w, ink; RECT q, m = { 5, 5, 200, 55 };
    LOG("[DrawText without a limit]\n"); CHECK(dw && da && dx, "functions exported by kexnt"); if (!dw || !da || !dx) return;
    ZeroMemory(&bi, sizeof bi); bi.bmiHeader.biSize = 40; bi.bmiHeader.biWidth = 200; bi.bmiHeader.biHeight = -60; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32; h = CreateDIBSection(d, &bi, DIB_RGB_COLORS, (void **)&b, NULL, 0); SelectObject(d, h); SetTextColor(d, 0); DrawTextA(d, "Hello", 5, &m, DT_CALCRECT);
    for (w = 0; w < 3; w++) for (i = 0; i < (int)(sizeof T / sizeof T[0]); i++) {
        for (k = 0; k < 12000; k++) b[k] = 0xFFFFFF;
        q = T[i].r; k = w == 2 ? dx(d, L"Hello", 5, &q, T[i].f, NULL) : w ? dw(d, L"Hello", 5, &q, T[i].f) : da(d, "Hello", 5, &q, T[i].f);
        GdiFlush(); for (k = ink = 0; k < 12000; k++) ink += (b[k] & 0xFFFFFF) != 0xFFFFFF;
        CHECK(!ink == !T[i].drawn && !memcmp(&q, T[i].after.right ? &T[i].after : &m, sizeof q), "%s, %s: %d dots, rectangle %ld,%ld,%ld,%ld", w == 2 ? "ExW" : w ? "W" : "A", T[i].n, ink, q.left, q.top, q.right, q.bottom);
    }
    /* near an origin beyond 16 bits: modulo 65536, as Windows 98 has always drawn it; and the size of a text at any place */
    for (i = 0; i < 16; i++) {
        int big = i & 1 ? 39900 : -39900, x = i & 2 ? big : 0, y = i & 2 ? 0 : big; RECT z = { x + 5, y + 10, x + 105, y + 50 }; if (i & 8) { z.right = z.bottom = 0x7FFFFFFF; }
        SetViewportOrgEx(d, i & 4 ? -x : 0, i & 4 ? -y : 0, NULL); SetWindowOrgEx(d, i & 4 ? 0 : x, i & 4 ? 0 : y, NULL);
        for (k = 0; k < 12000; k++) b[k] = 0xFFFFFF;
        q = z; dw(d, L"Hello", 5, &q, i & 4 ? DT_WORDBREAK : DT_SINGLELINE); GdiFlush(); for (k = ink = 0; k < 12000; k++) if ((b[k] & 0xFFFFFF) != 0xFFFFFF && k % 200 < 60 && k / 200 >= 8 && k / 200 < 32) ink++;
        CHECK(ink > 20 && !memcmp(&q, &z, sizeof q), "%s origin %d,%d%s: %d dots", i & 4 ? "viewport" : "window", x, y, i & 8 ? ", no limit" : "", ink);
    }
    /* DT_TABSTOP: the tab width is in bits 8-15, and a width of 4 is the bit of DT_CALCRECT */
    SetViewportOrgEx(d, 0, 0, NULL);
    for (i = 0; i < 12; i++) {
        static const int Y[] = { 0, 20000, 40000 }; int y = Y[i % 3], tab = i < 6 ? 4 : 8; RECT z = { 5, y + 10, 105, y + 50 }; if (i / 3 & 1) z.right = z.bottom = 0x7FFFFFFF;
        SetWindowOrgEx(d, 0, y, NULL); for (k = 0; k < 12000; k++) b[k] = 0xFFFFFF;
        q = z; dw(d, L"a\tHello", 7, &q, DT_EXPANDTABS | DT_TABSTOP | tab << 8); GdiFlush(); for (k = ink = 0; k < 12000; k++) if ((b[k] & 0xFFFFFF) != 0xFFFFFF && k % 200 >= 5 && k / 200 >= 8 && k / 200 < 32) ink++;
        CHECK(ink > 20 && !memcmp(&q, &z, sizeof q), "tab width %d at y = %d%s: %d dots", tab, y, i / 3 & 1 ? ", no limit" : "", ink);
    }
    SetViewportOrgEx(d, 0, 0, NULL); SetWindowOrgEx(d, 0, 0, NULL);
    {   static const LONG P[] = { 30000, 32760, 40000, 65530, 1000000, -40000, -70000 }; RECT z = { 0, 0, 300, 300 }; dw(d, L"Hello", 5, &z, DT_CALCRECT);
        for (w = 0; w < 4; w++) for (i = 0; i < 7; i++) { int x = w & 1 ? P[i] : 5, y = w & 1 ? 5 : P[i]; q.left = x; q.top = y; q.right = x + 300; q.bottom = y + 300; dw(d, L"Hello", 5, &q, DT_CALCRECT | (w & 2 ? DT_WORDBREAK : 0));
            CHECK(q.left == x && q.top == y && q.right == x + z.right && q.bottom == y + z.bottom, "size at %d,%d%s: %ld,%ld,%ld,%ld (%ld x %ld)", x, y, w & 2 ? ", word break" : "", q.left, q.top, q.right, q.bottom, z.right, z.bottom); } }
    DeleteDC(d); DeleteObject(h);
}
/* build 217: characters that a raster font shows as its bar are missing (fontinfo_ext.c) */
static void test_rasterglyph(void)
{
    static const WCHAR S[] = { 0x201C, 0x2019, 0x2013, 0x2026, 0x2022, 0x2122, 'A', 0xE9 };   /* MS Sans Serif has an apostrophe */ static const char *const F[] = { "MS Sans Serif", "Arial" }; HMODULE kx = GetModuleHandleA("KEXNT.DLL"), u = LoadLibraryA("USP10.DLL");
    DWORD (WINAPI *gi)(HDC, LPCWSTR, int, LPWORD, DWORD) = (void *)GetProcAddress(kx, "GetGlyphIndicesW"); LONG (WINAPI *cm)(HDC, void **, const WCHAR *, int, DWORD, WORD *) = (void *)GetProcAddress(kx, "ScriptGetCMap"); HRESULT (WINAPI *fc)(void **) = (void *)GetProcAddress(u, "ScriptFreeCache"); HDC d = CreateCompatibleDC(NULL); int i, k, r;
    LOG("[characters missing in raster fonts]\n"); CHECK(gi && cm, "functions exported by kexnt"); if (!gi || !cm || !u || !fc) return;
    for (i = 0; i < 4; i++) {
        HFONT f = CreateFontA(-11, 0, 0, 0, i & 2 ? 700 : 400, 0, 0, 0, 0, 0, 0, 0, 0, F[i & 1]); HGDIOBJ o = SelectObject(d, f); void *sc = NULL; WORD g[8]; char m[9], c[9]; memset(g, 0, sizeof g); memset(m, 0, 9); memset(c, 0, 9);
        r = (int)gi(d, S, 8, g, 1); for (k = 0; k < 8; k++) { WORD x = 0; LONG h = cm(d, &sc, S + k, 1, 0, &x); m[k] = g[k] == 0xFFFF ? '-' : 'x'; c[k] = h == 1 ? '-' : h ? '?' : 'x'; }
        CHECK(r == 8 && !lstrcmpA(m, i & 1 ? "xxxxxxxx" : "-x----xx") && !lstrcmpA(c, m), "%s %d: GetGlyphIndicesW %s, ScriptGetCMap %s", F[i & 1], i & 2 ? 700 : 400, m, c);
        k = (int)gi(d, S, 8, g, 0); CHECK(k == 8 && g[0] != 0xFFFF, "  without the flag: a glyph"); fc(&sc); SelectObject(d, o); DeleteObject(f);
    }
    DeleteDC(d);
}
static int g_txn;
static int CALLBACK text_rec(HDC d, HANDLETABLE *t, const ENHMETARECORD *r, int n, LPARAM l)
{
    (void)d; (void)t; (void)n;
    if ((r->iType == EMR_EXTTEXTOUTW || r->iType == EMR_EXTTEXTOUTA) && g_txn++ < 3) ((POINT *)l)[g_txn - 1] = *(const POINT *)&((const EMREXTTEXTOUTW *)r)->emrtext.ptlReference;
    return 1;
}
/* build 217: a picture above 15 MB for a printer, in one call (big_print; probes/prnblt.c, prnband.c) */
static void test_bigprint(void)
{
    typedef int (WINAPI *T_SD)(HDC, int, int, int, int, int, int, int, int, const void *, const BITMAPINFO *, UINT, DWORD); typedef BOOL (WINAPI *T_SB)(HDC, int, int, int, int, HDC, int, int, int, int, DWORD);
    HMODULE kx = GetModuleHandleA("KEXNT.DLL"); T_SD sd = (T_SD)GetProcAddress(kx, "StretchDIBits"); T_SB sb = (T_SB)GetProcAddress(kx, "StretchBlt");
    char dev[200], *e, f[MAX_PATH], head[5] = { 0 }; int i, y, r, pg; HDC p, m; HBITMAP b; HGDIOBJ old; BYTE *bits = NULL; BITMAPINFO bi; DOCINFOA di; DWORD k, size;
    LOG("[large pictures to a printer]\n"); CHECK(sd && sb, "StretchDIBits, StretchBlt exported by kexnt"); if (!sd || !sb) return;
    GetProfileStringA("windows", "device", "", dev, sizeof(dev)); if ((e = strchr(dev, ',')) != NULL) *e = 0;
    if (!dev[0]) { LOG("  no default printer: skipped\n"); return; }
    ZeroMemory(&bi, sizeof(bi)); bi.bmiHeader.biSize = 40; bi.bmiHeader.biWidth = 3006; bi.bmiHeader.biHeight = 2256; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 24;
    m = CreateCompatibleDC(NULL); b = CreateDIBSection(m, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0); CHECK(b != NULL, "20 MB section"); if (!b) { DeleteDC(m); return; }
    for (y = 0; y < 2256; y++) memset(bits + 9018 * y, 40 + y % 200, 9018);
    old = SelectObject(m, b); GetTempPathA(sizeof(f) - 12, f); strcat(f, "KXBIG.PRN");
    for (i = 0; i < 3; i++) {   /* 2: with a raster operation, as PowerPoint prints the picture of a masked pair */
        HANDLE h; DeleteFileA(f); p = CreateDCA(NULL, dev, NULL, NULL); if (!p) { LOG("  no DC for %s\n", dev); break; }
        ZeroMemory(&di, sizeof(di)); di.cbSize = sizeof(di); di.lpszDocName = "kextest"; di.lpszOutput = f; r = StartDocA(p, &di); if (r <= 0) { LOG("  StartDoc %d: skipped\n", r); DeleteDC(p); break; }
        StartPage(p);
        if (!i) {   /* a LaserJet page is recorded by Windows 98 itself (OBJ_ENHMETADC): GdiIsMetaPrintDC TRUE, and FALSE for the program's own metafile */
            typedef BOOL (WINAPI *T_IS)(HDC); typedef HDC (WINAPI *T_CE)(HDC, LPCSTR, const RECT *, LPCSTR); typedef HENHMETAFILE (WINAPI *T_CL)(HDC);
            T_IS mp = (T_IS)GetProcAddress(kx, "GdiIsMetaPrintDC"), mf = (T_IS)GetProcAddress(kx, "GdiIsMetaFileDC"); T_CE ce = (T_CE)GetProcAddress(kx, "CreateEnhMetaFileA"); T_CL cl = (T_CL)GetProcAddress(kx, "CloseEnhMetaFile"); HDC q;
            CHECK(mp && mf && mp(p) == (GetObjectType(p) == OBJ_ENHMETADC) && !mf(p), "GdiIsMetaPrintDC in a page of type %lu", GetObjectType(p));
            if (mp && ce && cl && (q = ce(p, NULL, NULL, NULL)) != NULL) { CHECK(!mp(q) && mf(q), "own metafile for a printer"); DeleteEnhMetaFile(cl(q)); }
            {   /* text under a world transform, drawn at a point and at the current position (Excel's chart labels, PowerPoint's PDF) */
                typedef BOOL (WINAPI *T_WT)(HDC, const XFORM *, DWORD); typedef BOOL (WINAPI *T_TX)(HDC, int, int, UINT, const RECT *, LPCWSTR, UINT, const INT *);
                T_WT wt = (T_WT)GetProcAddress(kx, "ModifyWorldTransform"); T_TX tx = (T_TX)GetProcAddress(kx, "ExtTextOutW"); XFORM xf = { 1, 0, 0, 1, 1000, 500 }; INT dx[2] = { 60, 60 }; HENHMETAFILE em; POINT at[3];
                if (wt && tx && ce && cl && (q = ce(p, NULL, NULL, NULL)) != NULL) {
                    SetGraphicsMode(q, GM_ADVANCED); wt(q, &xf, MWT_LEFTMULTIPLY); tx(q, 10, 20, 0, NULL, L"ab", 2, dx); MoveToEx(q, 30, 40, NULL); SetTextAlign(q, TA_UPDATECP); tx(q, 0, 0, 0, NULL, L"cd", 2, dx); tx(q, 0, 0, 0, NULL, L"ef", 2, dx);
                    em = cl(q); memset(at, 0, sizeof(at)); g_txn = 0; EnumEnhMetaFile(NULL, em, text_rec, at, NULL); DeleteEnhMetaFile(em);
                    CHECK(g_txn == 3 && at[0].x == 1010 && at[0].y == 520 && at[1].x == 1030 && at[1].y == 540 && at[2].x == 1150 && at[2].y == 540, "transformed text in a printer metafile: %d records, %ld,%ld %ld,%ld %ld,%ld", g_txn, at[0].x, at[0].y, at[1].x, at[1].y, at[2].x, at[2].y);
                }
            }
        }
        r = i == 1 ? sb(p, 100, 100, 3006, 2256, m, 0, 0, 3006, 2256, SRCCOPY) : sd(p, 100, 100, 3006, 2256, 0, 0, 3006, 2256, bits, &bi, DIB_RGB_COLORS, i ? SRCAND : SRCCOPY);
        pg = EndPage(p); EndDoc(p); DeleteDC(p); CHECK(r == (i == 1 ? 1 : 2256) && pg > 0, "%s of 20 MB to %s: %d, EndPage %d", i == 1 ? "StretchBlt" : i ? "StretchDIBits (SRCAND)" : "StretchDIBits", dev, r, pg);
        h = CreateFileA(f, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL); size = 0; if (h != INVALID_HANDLE_VALUE) { size = GetFileSize(h, NULL); ReadFile(h, head, 4, &k, NULL); CloseHandle(h); }
        if (i < 2 && !strcmp(head, "%!PS")) CHECK(size > 30000000, "the PostScript holds the whole picture (%lu bytes)", size);
    }
    DeleteFileA(f); SelectObject(m, old); DeleteObject(b); DeleteDC(m);
}

/* build 217: repairs to printing and PDF export (big_print, wx_text, bo_*, EnumEnhMetaFile, g_bdk, fontsub, GDI+'s matrices) */
typedef struct { int n; WORD s[4]; long x, y; } PRREC;
static int CALLBACK prrep_rec(HDC d, HANDLETABLE *t, const ENHMETARECORD *r, int n, LPARAM l)
{
    PRREC *p = (PRREC *)l; (void)d; (void)t; (void)n;
    if (r->iType == EMR_EXTTEXTOUTW || r->iType == EMR_EXTTEXTOUTA) { const EMREXTTEXTOUTW *e = (const void *)r; if (!p->n++) { p->x = e->emrtext.ptlReference.x; p->y = e->emrtext.ptlReference.y; memcpy(p->s, (const char *)r + e->emrtext.offString, e->emrtext.nChars > 3 ? 8 : e->emrtext.nChars * 2); } }
    return 1;
}
static int CALLBACK prrep_play(HDC d, HANDLETABLE *t, const ENHMETARECORD *r, int n, LPARAM l) { (void)l; PlayEnhMetaFileRecord(d, t, r, n); return 1; }
static DWORD WINAPI prrep_click(void *v)
{
    HWND h; int i; for (i = 0; i < 60; i++) { Sleep(250); h = GetLastActivePopup((HWND)v); if (h != (HWND)v && IsWindowVisible(h) && GetDlgItem(h, 0x4F0)) { Sleep(300); PostMessageA(GetDlgItem(h, 0x4F0), BM_CLICK, 0, 0); Sleep(500); PostMessageA(h, WM_COMMAND, IDOK, 0); return 1; } }
    if ((h = GetLastActivePopup((HWND)v)) != (HWND)v) PostMessageA(h, WM_COMMAND, IDCANCEL, 0);
    return 0;
}
static DWORD prrep_spool(HDC (WINAPI *cr)(LPCSTR, LPCSTR, LPCSTR, const DEVMODEA *), BOOL (WINAPI *sb)(HDC, int, int, int, int, HDC, int, int, int, int, DWORD), const char *dev, HDC m, int sw, int sh, int coarse)
{
    char f[MAX_PATH]; DOCINFOA di; HDC p = cr(NULL, dev, NULL, NULL); DWORD k, size = 0; HANDLE h; int W, H, r; if (!p) return 0;
    GetTempPathA(sizeof(f) - 12, f); strcat(f, "KXREP.PRN"); DeleteFileA(f); ZeroMemory(&di, sizeof di); di.cbSize = sizeof di; di.lpszDocName = "kextest"; di.lpszOutput = f;
    W = GetDeviceCaps(p, HORZRES) / 8 * 8; H = GetDeviceCaps(p, VERTRES) / 11 * 11; if (StartDocA(p, &di) <= 0) { DeleteDC(p); return 0; } StartPage(p); SetTextColor(p, RGB(255, 0, 0)); SetBkColor(p, RGB(255, 255, 0));
    if (coarse) { SetMapMode(p, MM_ANISOTROPIC); SetWindowExtEx(p, 8, 11, NULL); SetViewportExtEx(p, W, H, NULL); r = sb(p, 1, 1, 6, 3, m, 0, 0, sw, sh, SRCCOPY); } else r = sb(p, W / 8, H / 11, W * 6 / 8, H * 3 / 11, m, 0, 0, sw, sh, SRCCOPY);
    EndPage(p); EndDoc(p); DeleteDC(p); for (k = 0; r && k < 40 && !size; k++) { h = CreateFileA(f, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL); if (h != INVALID_HANDLE_VALUE) { size = GetFileSize(h, NULL); CloseHandle(h); } if (!size) Sleep(250); }
    DeleteFileA(f); return size;
}
static BYTE *prrep_font(DWORD *n)   /* Windows' Arial, read from its folder */
{
    char p[MAX_PATH]; HANDLE h; BYTE *b; DWORD k; GetWindowsDirectoryA(p, 200); strcat(p, "\\FONTS\\ARIAL.TTF"); h = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL); if (h == INVALID_HANDLE_VALUE) return NULL;
    *n = GetFileSize(h, NULL); b = calloc(1, *n + 4096); if (b && !ReadFile(h, b, *n, &k, NULL)) { free(b); b = NULL; } CloseHandle(h); return b;
}
static BYTE *prrep_dir(BYTE *b, const char *tag) { int i, c = b[4] << 8 | b[5]; for (i = 0; i < c; i++) if (!memcmp(b + 12 + 16 * i, tag, 4)) return b + 12 + 16 * i; return NULL; }
#define BE32(p, v) ((p)[0] = (BYTE)((v) >> 24), (p)[1] = (BYTE)((v) >> 16), (p)[2] = (BYTE)((v) >> 8), (p)[3] = (BYTE)(v))
static void *prrep_al(size_t n) { return malloc(n); }
static void *prrep_re(void *p, size_t n) { return realloc(p, n); }
static void prrep_fr(void *p) { free(p); }
static void test_prnrepair(void)
{
    HMODULE k = GetModuleHandleA("KEXNT.DLL"), u; int i, j, n, r; HDC s, d, m, m2; HENHMETAFILE e; char dev[200] = "", *c; HWND w1; POINT p, q; RECT rc; HBITMAP b, old; BYTE *bits, *buf, *buf2; BITMAPINFO bi; DWORD t, sz1, sz2; PRREC pr;
    struct { BITMAPINFOHEADER h; DWORD m[3]; } bf;
    static const WCHAR gc[3] = { 0x394, 0x2212, 0x416 }; static const WORD gl[3] = { 36, 37, 38 }; INT dx[3] = { 60, 60, 60 };
#define KF(ret, v, name, args) ret (WINAPI *v) args = (void *)GetProcAddress(k, name)
    KF(HDC, ce, "CreateEnhMetaFileA", (HDC, LPCSTR, const RECT *, LPCSTR)); KF(HENHMETAFILE, cl, "CloseEnhMetaFile", (HDC)); KF(BOOL, wt, "ModifyWorldTransform", (HDC, const XFORM *, DWORD)); KF(BOOL, tx, "ExtTextOutW", (HDC, int, int, UINT, const RECT *, LPCWSTR, UINT, const INT *));
    KF(BOOL, so, "SetWindowOrgEx", (HDC, int, int, POINT *)); KF(BOOL, go, "GetWindowOrgEx", (HDC, POINT *)); KF(int, sv, "SaveDC", (HDC)); KF(BOOL, rs, "RestoreDC", (HDC, int)); KF(int, cb, "GetClipBox", (HDC, RECT *)); KF(HDC, gd, "GetDC", (HWND)); KF(int, rd, "ReleaseDC", (HWND, HDC));
    KF(BOOL, ee, "EnumEnhMetaFile", (HDC, HENHMETAFILE, ENHMFENUMPROC, LPVOID, const RECT *)); KF(HDC, cc, "CreateCompatibleDC", (HDC)); KF(HDC, cr, "CreateDCA", (LPCSTR, LPCSTR, LPCSTR, const DEVMODEA *)); KF(BOOL, sb, "StretchBlt", (HDC, int, int, int, int, HDC, int, int, int, int, DWORD));
    KF(HBITMAP, cd, "CreateDIBSection", (HDC, const BITMAPINFO *, UINT, void **, HANDLE, DWORD)); KF(BOOL, dob, "DeleteObject", (HGDIOBJ)); KF(int, gb, "GetDIBits", (HDC, HBITMAP, UINT, UINT, void *, BITMAPINFO *, UINT)); KF(BOOL, gri, "GdiRealizationInfo", (HDC, DWORD *));
    KF(HRESULT, px, "PrintDlgExW", (PRINTDLGEXW *)); KF(HDC, bp, "BeginPaint", (HWND, PAINTSTRUCT *)); KF(BOOL, ep, "EndPaint", (HWND, const PAINTSTRUCT *)); KF(BOOL, sw, "SetWorldTransform", (HDC, const XFORM *));
#undef KF
    LOG("[repairs to printing and PDF export]\n");
    CHECK(ce && cl && wt && tx && so && go && sv && rs && cb && gd && rd && ee && cc && cr && sb && cd && dob && gb && gri && px && bp && ep && sw, "functions exported by kexnt");
    if (!(ce && cl && wt && tx && so && go && sv && rs && cb && gd && rd && ee && cc && cr && sb && cd && dob && gb && gri && px && bp && ep && sw)) return;
    GetProfileStringA("windows", "device", "", dev, sizeof dev); if ((c = strchr(dev, ',')) != NULL) *c = 0;
    s = GetDC(NULL);
    /* text the code page does not have, and glyph numbers, with and without a transform; reference: screen and printer */
    for (i = 0; i < 12; i++) {
        XFORM x = { 0.27f, 0, 0, 0.27f, 100, 50 }, x90 = { 0, -1, 1, 0, 500, 500 }; HDC ref = i < 6 ? s : dev[0] ? cr(NULL, dev, NULL, NULL) : NULL; HFONT f; if (!ref) break;
        d = ce(ref, NULL, NULL, NULL); f = CreateFontA(-80, 0, 0, 0, 400, 0, 0, 0, ANSI_CHARSET, 0, 0, 0, 0, "Arial"); SelectObject(d, f); SetGraphicsMode(d, GM_ADVANCED); if (i % 3) wt(d, i % 3 == 1 ? &x : &x90, MWT_LEFTMULTIPLY);
        r = i / 3 & 1 ? tx(d, 10, 20, ETO_GLYPH_INDEX, NULL, (LPCWSTR)gl, 3, dx) : tx(d, 10, 20, 0, NULL, gc, 3, dx); e = cl(d); memset(&pr, 0, sizeof pr); EnumEnhMetaFile(NULL, e, prrep_rec, &pr, NULL); DeleteEnhMetaFile(e); DeleteObject(f); if (i >= 6) DeleteDC(ref);
        CHECK(r && pr.n == 1, "%s metafile, %s, transform %d: returned %d, %d texts", i < 6 ? "screen" : "printer", i / 3 & 1 ? "glyphs" : "wide text", i % 3, r, pr.n);
        if (i < 3) CHECK(!memcmp(pr.s, gc, 6), "Unicode text in a screen metafile, transform %d: %04x %04x %04x", i, pr.s[0], pr.s[1], pr.s[2]);
    }
    /* a window origin that is a multiple of 65536 goes away with RestoreDC and with the DC */
    d = cc(NULL); sv(d); so(d, 0, 65536, NULL); go(d, &p); n = p.y; rs(d, -1); go(d, &p); q.x = 50; q.y = 60; DPtoLP(d, &q, 1);
    CHECK(n == 65536 && p.x == 0 && p.y == 0 && q.x == 50 && q.y == 60, "origin 65536: %d, after RestoreDC %ld,%ld and 50,60 is %ld,%ld", n, p.x, p.y, q.x, q.y); DeleteDC(d);
    w1 = CreateWindowA("STATIC", "KexNG", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 20, 20, 300, 200, NULL, NULL, NULL, NULL);
    for (i = 0; i < 6; i++) {
        PAINTSTRUCT ps; if (i & 1) { InvalidateRect(w1, NULL, TRUE); d = bp(w1, &ps); } else d = gd(w1); so(d, 0, 65536, NULL); if (i & 1) ep(w1, &ps); else rd(w1, d);
        for (j = 0; j < 6; j++) { m = gd(w1); if (m == d) { go(m, &p); cb(m, &rc); CHECK(p.y == 0 && rc.top < 1000, "same DC again: origin %ld, clip %ld", p.y, rc.top); rd(w1, m); break; } rd(w1, m); }
    }
    /* a metafile frame past 16 bits, enumerated: black square on pixels 1 and 2 of 160 mm; Windows 98 leaves the last one out when it is scaled */
    { RECT f = { 0, 0, 16000, 16000 }, big = { 0, 0, 40000, 40000 }; HDC md = cc(s); HBITMAP cm = CreateCompatibleBitmap(s, 700, 700); int px0 = 160 * GetDeviceCaps(s, HORZRES) / GetDeviceCaps(s, HORZSIZE), a, z, in, out;
      d = ce(s, NULL, &f, NULL); SelectObject(d, GetStockObject(BLACK_BRUSH)); Rectangle(d, 1, 1, 3, 3); e = cl(d); old = SelectObject(md, cm); PatBlt(md, 0, 0, 700, 700, WHITENESS); ee(md, e, prrep_play, NULL, &big); a = 40000 / px0; z = 80000 / px0;
      in = GetPixel(md, (a + z) / 2, (a + z) / 2) == 0; out = z + 20 < 700 && GetPixel(md, z + 12, z + 12) != 0 && GetPixel(md, z - 12, z - 12) == 0 && GetPixel(md, a + 12, a + 12) == 0 && GetPixel(md, a - 12, a - 12) != 0;
      CHECK(in && out, "EnumEnhMetaFile to 40000: square %d..%d: %d %d", a, z, in, out); DeleteEnhMetaFile(e); SelectObject(md, old); DeleteObject(cm); DeleteDC(md); }
    /* text at the current position under a transform (Uniscribe draws font-fallback pieces so) */
    { XFORM x = { 2, 0, 0, 2, 100, 50 }; HFONT f = CreateFontA(-40, 0, 0, 0, 700, 0, 0, 0, ANSI_CHARSET, 0, 0, 0, 0, "Arial"); int x0 = 999, x1 = -1, y0 = 999, y1 = -1, X, Y; m = cc(s); b = CreateCompatibleBitmap(s, 600, 300); old = SelectObject(m, b); PatBlt(m, 0, 0, 600, 300, WHITENESS); SelectObject(m, f);
      SetGraphicsMode(m, GM_ADVANCED); sw(m, &x); MoveToEx(m, 30, 20, NULL); SetTextAlign(m, TA_UPDATECP); tx(m, 0, 0, 0, NULL, L"HH", 2, dx); GetCurrentPositionEx(m, &p); GdiFlush();
      { XFORM id = { 1, 0, 0, 1, 0, 0 }; sw(m, &id); } for (Y = 0; Y < 300; Y += 3) for (X = 0; X < 600; X += 3) if (!GetPixel(m, X, Y)) { if (X < x0) x0 = X; if (X > x1) x1 = X; if (Y < y0) y0 = Y; if (Y > y1) y1 = Y; }
      CHECK(p.x == 150 && p.y == 20 && x0 >= 158 && x0 < 180 && x1 > 280 && x1 < 400 && y0 >= 90 && y1 - y0 > 40, "TA_UPDATECP under a transform: ink %d,%d-%d,%d, position %ld,%ld", x0, y0, x1, y1, p.x, p.y); SelectObject(m, old); DeleteDC(m); DeleteObject(b); DeleteObject(f); }
    /* 27 MB DIB sections one after another, with small ones between: always there, empty at first, and read back in both directions */
    ZeroMemory(&bi, sizeof bi); bi.bmiHeader.biSize = 40; bi.bmiHeader.biWidth = 3000; bi.bmiHeader.biHeight = 2250; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32; m = cc(NULL); m2 = cc(NULL); buf = malloc(48000); buf2 = malloc(48000);
    for (i = r = n = 0; i < 10; i++) {
        HBITMAP sm[6]; void *v; bits = NULL; b = cd(m, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0); if (!b || !bits) break;
        for (t = 0, j = 0; j < 27000000; j += 4096) t |= *(DWORD *)(bits + j); if (t) n++;
        for (j = 0; j < 27000000; j += 4096) *(DWORD *)(bits + j) = j + 1; for (j = 0; j < 12000; j++) bits[12000 + j] = (BYTE)(j / 4); old = SelectObject(m, b);
        for (j = 0; j < 6; j++) { bi.bmiHeader.biWidth = 200 + 90 * j; bi.bmiHeader.biHeight = 200; sm[j] = cd(m, &bi, DIB_RGB_COLORS, &v, NULL, 0); } bi.bmiHeader.biWidth = 3000; bi.bmiHeader.biHeight = 2250;
        SelectObject(m, old); memset(&bf, 0, sizeof bf); bf.h = bi.bmiHeader; j = gb(m2, b, 0, 4, buf, (BITMAPINFO *)&bf, DIB_RGB_COLORS); bf.h.biHeight = -2250; bf.h.biCompression = BI_BITFIELDS; j += gb(m2, b, 0, 4, buf2, (BITMAPINFO *)&bf, DIB_RGB_COLORS);
        if (j == 8 && !memcmp(buf + 12000, bits + 12000, 12000) && !memcmp(buf2 + 24000, bits + 12000, 12000) && bf.m[0] == 0xFF0000 && bf.m[2] == 0xFF) r++;
        dob(b); for (j = 0; j < 6; j++) if (sm[j]) dob(sm[j]);
    }
    CHECK(i == 10 && !n && r == 10, "27 MB DIB sections: %d of 10 made, %d not empty, %d read back", i, n, r);
    b = cd(m, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0); if (b) { HBITMAP b2; BYTE *v2 = NULL; old = SelectObject(m, b); *(DWORD *)bits = 0x123456; dob(b); b2 = cd(m2, &bi, DIB_RGB_COLORS, (void **)&v2, NULL, 0); CHECK(b2 != b && v2 != bits, "a selected bitmap is not given out again"); if (b2) dob(b2); SelectObject(m, old); dob(b); }
    free(buf); free(buf2); DeleteDC(m); DeleteDC(m2);
    /* GDI+: the inverse of a turned matrix in Office's units */
    u = LoadLibraryA("gdiplus.dll");
    if (u) {
        struct { UINT32 v; void *cb; BOOL a, b; } gs = { 1, NULL, 0, 0 }; ULONG_PTR tk; int (WINAPI *st)(ULONG_PTR *, void *, void *) = (void *)GetProcAddress(u, "GdiplusStartup"); void (WINAPI *sh)(ULONG_PTR) = (void *)GetProcAddress(u, "GdiplusShutdown"); int (WINAPI *cm)(FLOAT, FLOAT, FLOAT, FLOAT, FLOAT, FLOAT, void **) = (void *)GetProcAddress(u, "GdipCreateMatrix2");
        int (WINAPI *in)(void *) = (void *)GetProcAddress(u, "GdipInvertMatrix"), (WINAPI *ge)(void *, FLOAT *) = (void *)GetProcAddress(u, "GdipGetMatrixElements"), (WINAPI *dm)(void *) = (void *)GetProcAddress(u, "GdipDeleteMatrix"); void *mx = NULL; FLOAT el[6] = { 0 };
        if (st && sh && cm && in && ge && dm && !st(&tk, &gs, NULL)) { cm(0.0005f, 0.0005f, -0.0005f, 0.0005f, 5, 7, &mx); r = in(mx); ge(mx, el); CHECK(!r && el[0] > 999 && el[0] < 1001 && el[1] < -999 && el[2] > 999, "GdipInvertMatrix: %d, %ld %ld %ld", r, (long)el[0], (long)el[1], (long)el[2]); dm(mx); cm(1, 1, 1, 1, 0, 0, &mx); r = in(mx); CHECK(r == 2, "singular matrix: %d", r); dm(mx); sh(tk); }
    }
    /* a font added under a name that another font stood in for: another number */
    buf = prrep_font(&t);
    if (buf) {
        BYTE *nd = prrep_dir(buf, "name"), *cd1 = prrep_dir(buf, "cmap"); DWORD at = nd ? nd[8] << 24 | nd[9] << 16 | nd[10] << 8 | nd[11] : 0, len = nd ? nd[12] << 24 | nd[13] << 16 | nd[14] << 8 | nd[15] : 0, x, wr, a[4] = { 0 }, z[4] = { 0 }; char f[MAX_PATH]; HANDLE h; HFONT ft, o; BYTE save[16];
        GetTempPathA(200, f); strcat(f, "KXFNT.TTF");
        if (at && at + len <= t) {
            BYTE *nb = malloc(t); memcpy(nb, buf, t); for (x = at; x + 10 <= at + len; x++) { if (!memcmp(nb + x, "Arial", 5)) memcpy(nb + x, "Kxrep", 5); if (!memcmp(nb + x, "\0A\0r\0i\0a\0l", 10)) memcpy(nb + x, "\0K\0x\0r\0e\0p", 10); }
            h = CreateFileA(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, nb, t, &wr, NULL); CloseHandle(h); free(nb);
            ft = CreateFontA(-30, 0, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0, "Kxrep"); o = SelectObject(s, ft); gri(s, a); SelectObject(s, o); DeleteObject(ft);
            if (AddFontResourceA(f)) { char face[64] = ""; ft = CreateFontA(-30, 0, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0, "Kxrep"); o = SelectObject(s, ft); GetTextFaceA(s, 64, face); gri(s, z); SelectObject(s, o); DeleteObject(ft); CHECK(a[1] && z[1] && a[1] != z[1], "GdiRealizationInfo before and after AddFontResource: %lu %lu (%s)", a[1], z[1], face); RemoveFontResourceA(f); } else LOG("  font not added: skipped\n");
            DeleteFileA(f);
        }
        /* CreateFontPackage: characters of a font with a cmap of format 0, 6 or 12; damaged outlines */
        u = LoadLibraryA("fontsub.dll");
        if (u && cd1) {
            typedef ULONG (__cdecl *T_FP)(const BYTE *, ULONG, BYTE **, ULONG *, ULONG *, USHORT, USHORT, USHORT, USHORT, USHORT, USHORT, const USHORT *, USHORT, void *(*)(size_t), void *(*)(void *, size_t), void (*)(void *), void *); T_FP fp = (T_FP)GetProcAddress(u, "CreateFontPackage"); static const USHORT keep[2] = { 65, 66 }; static const int F[3] = { 0, 6, 12 };
            for (i = 0; fp && i < 5; i++) {
                BYTE *cp = buf + ((t + 3) & ~3), *out = NULL; ULONG ol = 0, owr = 0, ln; ZeroMemory(cp, 600); cp[3] = 1; cp[5] = 3; cp[7] = i == 2 ? 10 : 1; cp[11] = 12; memcpy(save, cd1, 16);
                if (i == 0) { cp[14] = 1; cp[15] = 6; cp[12 + 6 + 65] = 36; cp[12 + 6 + 66] = 37; ln = 12 + 262; }
                else if (i == 1) { cp[13] = 6; cp[15] = 14; cp[19] = 65; cp[21] = 2; cp[23] = 36; cp[25] = 37; ln = 26; }
                else { cp[13] = 12; cp[19] = 28; cp[27] = 1; cp[31] = 65; cp[35] = 66; cp[39] = 36; ln = 40; }
                if (i < 3) { BE32(cd1 + 8, (DWORD)(cp - buf)); BE32(cd1 + 12, ln); } else { BYTE *lo = prrep_dir(buf, i == 3 ? "loca" : "post"); if (lo) { DWORD lat = lo[8] << 24 | lo[9] << 16 | lo[10] << 8 | lo[11]; if (i == 3) memset(buf + lat + 40, 0xFF, 400); else BE32(lo + 12, 0); } }
                r = fp(buf, (ULONG)(cp - buf) + 600, &out, &ol, &owr, 1, 0, 0, 0, 3, 1, keep, 2, prrep_al, prrep_re, prrep_fr, NULL);
                if (i < 3) CHECK(!r && out && owr > 500 && owr < t / 2, "CreateFontPackage, cmap format %d: %d, %lu bytes", F[i], r, owr); else CHECK(HeapValidate(GetProcessHeap(), 0, NULL), "CreateFontPackage, damaged font %d: %d, heap", i, r);
                if (!r && out) free(out); memcpy(cd1, save, 16);
            }
        }
        free(buf);
    }
    if (!dev[0]) { LOG("  no default printer: rest skipped\n"); DestroyWindow(w1); ReleaseDC(NULL, s); return; }
    /* a memory DC for the printer as a metafile's reference has the printer's resolution */
    { HDC pd = cr(NULL, dev, NULL, NULL); if (pd) { m = cc(pd); d = ce(m, NULL, NULL, NULL); i = GetDeviceCaps(pd, LOGPIXELSX); j = GetDeviceCaps(d, LOGPIXELSX); DeleteEnhMetaFile(cl(d)); CHECK(i == j, "metafile for the printer's memory DC: %d dpi, printer %d", j, i); DeleteDC(m); DeleteDC(pd); } }
    /* a large picture in coarse logical units is as complete as in pixels; a black and white one stays small */
    m = cc(NULL); bi.bmiHeader.biBitCount = 24; bi.bmiHeader.biWidth = 2400; bi.bmiHeader.biHeight = -2300; b = cd(m, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    if (b) { for (i = 0; i < 7200 * 2300; i++) bits[i] = (BYTE)(i * 7 + i / 7200 * 13); old = SelectObject(m, b); sz1 = prrep_spool(cr, sb, dev, m, 2400, 2300, 0); sz2 = prrep_spool(cr, sb, dev, m, 2400, 2300, 1); CHECK(sz1 && sz2 > sz1 / 10 * 9 && sz2 < sz1 / 10 * 11 + 2000, "coarse units: %lu bytes, in pixels %lu", sz2, sz1); SelectObject(m, old); dob(b); }
    b = CreateBitmap(2480, 3508, 1, 1, NULL); if (b) { old = SelectObject(m, b); PatBlt(m, 0, 0, 2480, 3508, WHITENESS); PatBlt(m, 300, 300, 900, 900, BLACKNESS); sz1 = prrep_spool(cr, sb, dev, m, 2480, 3508, 0); CHECK(sz1 && sz1 < 4000000, "2480x3508 black and white: %lu bytes", sz1); SelectObject(m, old); DeleteObject(b); } DeleteDC(m);
    { PRINTDLGEXW x; HANDLE th; DWORD id; HRESULT hr; ZeroMemory(&x, sizeof x); x.lStructSize = sizeof x; x.hwndOwner = w1; x.Flags = PD_CURRENTPAGE | PD_NOPAGENUMS; x.nStartPage = START_PAGE_GENERAL; x.nCopies = 1; th = CreateThread(NULL, 0, prrep_click, w1, 0, &id);
      hr = px(&x); CHECK(hr == S_OK && x.dwResultAction == PD_RESULT_PRINT && (x.Flags & PD_CURRENTPAGE), "PrintDlgEx, current page: %08lx action %lu flags %lx", (unsigned long)hr, x.dwResultAction, x.Flags); WaitForSingleObject(th, 20000); CloseHandle(th); if (x.hDevMode) GlobalFree(x.hDevMode); if (x.hDevNames) GlobalFree(x.hDevNames); }
    DestroyWindow(w1); ReleaseDC(NULL, s);
}
/* build 217: the store of large DIB sections inside a print job (gdiguard_ext.c g_bdk), widths of glyph text in a screen metafile */
static int CALLBACK bdjob_rec(HDC d, HANDLETABLE *t, const ENHMETARECORD *r, int n, LPARAM l)
{
    (void)d; (void)t; (void)n;
    if (r->iType == EMR_EXTTEXTOUTW || r->iType == EMR_EXTTEXTOUTA) { const EMREXTTEXTOUTW *e = (const void *)r; const INT *dx = (const INT *)((const char *)r + e->emrtext.offDx); *(int *)l = e->emrtext.offDx && e->emrtext.nChars == 3 ? dx[0] + dx[1] + dx[2] : -1; }
    return 1;
}
static int bdjob_ldt(void)            /* entries of Windows 98's descriptor table: 8192 at most, never fewer again */
{
    BYTE gd[6], *g; WORD s; __asm__ volatile("sgdt %0" : "=m"(gd)); __asm__ volatile("sldt %0" : "=r"(s)); g = (BYTE *)(ULONG_PTR)(*(DWORD *)(gd + 2) + (s & ~7));
    return (int)(((g[0] | g[1] << 8 | (g[6] & 15) << 16) + 1) / 8);
}
static void test_bdjob(void)
{
    HMODULE k = GetModuleHandleA("KEXNT.DLL"); HDC p, m, s = GetDC(NULL); char dev[200] = "", f[MAX_PATH], *c; DOCINFOA di; BITMAPINFO bi, q; HBITMAP b, b2, b3; DWORD *bits, *bits2, x[4]; DIBSECTION ds; HGDIOBJ o; int i, j, z, w, r1, r2, g, t;
    static const char *const face[] = { "Arial", "Times New Roman", "Courier New", "Tahoma", "Verdana" }; static const WORD gl[3] = { 36, 37, 38 };
#define KF(ret, v, name, args) ret (WINAPI *v) args = (void *)GetProcAddress(k, name)
    KF(HDC, cr, "CreateDCA", (LPCSTR, LPCSTR, LPCSTR, const DEVMODEA *)); KF(HBITMAP, cd, "CreateDIBSection", (HDC, const BITMAPINFO *, UINT, void **, HANDLE, DWORD)); KF(BOOL, dob, "DeleteObject", (HGDIOBJ)); KF(int, gb, "GetDIBits", (HDC, HBITMAP, UINT, UINT, void *, BITMAPINFO *, UINT));
    KF(int, go, "GetObjectA", (HGDIOBJ, int, void *)); KF(HGDIOBJ, so, "SelectObject", (HDC, HGDIOBJ)); KF(DWORD, ot, "GetObjectType", (HGDIOBJ)); KF(int, sd, "StartDocA", (HDC, const DOCINFOA *)); KF(int, ed, "EndDoc", (HDC));
    KF(HDC, ce, "CreateEnhMetaFileA", (HDC, LPCSTR, const RECT *, LPCSTR)); KF(HENHMETAFILE, cl, "CloseEnhMetaFile", (HDC)); KF(BOOL, tx, "ExtTextOutW", (HDC, int, int, UINT, const RECT *, LPCWSTR, UINT, const INT *)); KF(BOOL, ee, "EnumEnhMetaFile", (HDC, HENHMETAFILE, ENHMFENUMPROC, LPVOID, const RECT *));
#undef KF
    LOG("[large bitmaps, glyph widths in metafiles]\n");
    CHECK(cr && cd && dob && gb && go && so && ot && sd && ed && ce && cl && tx && ee, "functions exported by kexnt"); if (!(cr && cd && dob && gb && go && so && ot && sd && ed && ce && cl && tx && ee)) { ReleaseDC(NULL, s); return; }
    for (i = z = 0; i < 15; i++) {      /* odd sizes: not used before in this session, Windows 98 forgets the widths only then */
        HFONT h = CreateFontA(-(41 + 13 * (i / 5)), 0, 0, 0, 400, 0, 0, 0, ANSI_CHARSET, 0, 0, 0, 0, face[i % 5]); HENHMETAFILE e; w = 0;
        p = ce(s, NULL, NULL, NULL); so(p, h); r1 = tx(p, 10, 10, ETO_GLYPH_INDEX, NULL, (LPCWSTR)gl, 3, NULL); e = cl(p); ee(NULL, e, bdjob_rec, &w, NULL); DeleteEnhMetaFile(e); dob(h); if (!r1 || w < 40) { z++; LOG("    %s %d: returned %d, widths %d\n", face[i % 5], 41 + 13 * (i / 5), r1, w); }
    }
    CHECK(!z, "glyph text without widths in a screen metafile: %d of 15 wrong", z);
    {   /* a rectangle past 16 bits with a window origin: as with a viewport origin that moves the same way */
        RECT fr = { 0, 0, 16000, 16000 }, big = { 0, 0, 40000, 40000 }; HENHMETAFILE e; HBITMAP bm = CreateCompatibleBitmap(s, 400, 400); int at[2]; m = CreateCompatibleDC(s); o = SelectObject(m, bm);
        p = ce(s, NULL, &fr, NULL); SelectObject(p, GetStockObject(BLACK_BRUSH)); Rectangle(p, 1, 1, 3, 3); e = cl(p);
        for (i = 0; i < 2; i++) { PatBlt(m, 0, 0, 400, 400, WHITENESS); if (i) SetWindowOrgEx(m, -100, -50, NULL); else SetViewportOrgEx(m, 100, 50, NULL); ee(m, e, prrep_play, NULL, &big);
            { POINT a, v; GetWindowOrgEx(m, &a); GetViewportOrgEx(m, &v); CHECK(i ? a.x == -100 && a.y == -50 && !v.x && !v.y : v.x == 100 && v.y == 50 && !a.x && !a.y, "origins afterwards: %ld,%ld %ld,%ld", a.x, a.y, v.x, v.y); }
            SetWindowOrgEx(m, 0, 0, NULL); SetViewportOrgEx(m, 0, 0, NULL); at[i] = -1; for (j = 0; j < 160000 && at[i] < 0; j++) if (!GetPixel(m, j % 400, j / 400)) at[i] = j; }
        CHECK(at[0] >= 0 && at[0] == at[1], "EnumEnhMetaFile past 16 bits: first ink %d,%d with a viewport origin, %d,%d with a window origin", at[0] % 400, at[0] / 400, at[1] % 400, at[1] / 400); SelectObject(m, o); DeleteObject(bm); DeleteDC(m); DeleteEnhMetaFile(e);
    }
    {   /* SetDIBits and GetDIBits of parts of a large section, as Windows does it for a small one */
        int H, z, neg, hn, diff = 0, bad = 0; BYTE *in = malloc(8192 * 8), *o1 = malloc(8192 * 8), *o2 = malloc(8192 * 8); void *v; HDC md = CreateCompatibleDC(NULL); for (i = 0; i < 8192 * 8; i++) in[i] = (BYTE)(i * 31 + i / 8192);
        for (z = 0; z < 4; z++) for (neg = 0; neg < 2; neg++) for (hn = 0; hn < 2; hn++) for (j = 0; j < 3; j++) {   /* z: section and buffer of 32 or 24 bits */
            HBITMAP hb[2]; int ret[2][2], q2; H = 1400;
            for (q2 = 0; q2 < 2; q2++) { ZeroMemory(&q, sizeof q); q.bmiHeader.biSize = 40; q.bmiHeader.biPlanes = 1; q.bmiHeader.biBitCount = z & 1 ? 24 : 32; q.bmiHeader.biWidth = 2048; q.bmiHeader.biHeight = neg ? -H : H;
                hb[q2] = (q2 ? CreateDIBSection : cd)(NULL, &q, 0, &v, NULL, 0); q.bmiHeader.biHeight = hn ? -H : H; q.bmiHeader.biBitCount = z & 2 ? 24 : 32; i = j == 0 ? 5 : j == 1 ? H - 2 : 0;
                { int (WINAPI *sdb)(HDC, HBITMAP, UINT, UINT, const void *, const BITMAPINFO *, UINT) = (void *)GetProcAddress(k, "SetDIBits"); ret[q2][0] = (q2 ? SetDIBits : sdb)(md, hb[q2], i, 6, in, &q, 0); }
                memset(q2 ? o2 : o1, 9, 8192 * 8); ret[q2][1] = (q2 ? GetDIBits : gb)(md, hb[q2], i > 1 ? i - 2 : 0, 8, q2 ? o2 : o1, &q, 0); (q2 ? DeleteObject : dob)(hb[q2]); }
            if (memcmp(ret[0], ret[1], sizeof ret[0])) bad++; if (memcmp(o1, o2, 8192 * 8)) { if (!diff++) { for (i = 0; i < 8192 * 8 && o1[i] == o2[i]; i++) ; LOG("    section %d, buffer %d bits: byte %d is %02x, Windows' %02x\n", z & 1 ? 24 : 32, z & 2 ? 24 : 32, i, o1[i], o2[i]); } }
        }
        CHECK(!bad && !diff, "parts of a large section: %d answers, %d contents other than Windows'", bad, diff); free(in); free(o1); free(o2); DeleteDC(md);
    }
    {   /* a deleted large bitmap leaves its row of descriptors whole: small objects made after it do not break it, the table hardly grows */
        static HBITMAP sm[400]; int k = 0, made = 0, first, last; void *v; ZeroMemory(&q, sizeof q); q.bmiHeader.biSize = 40; q.bmiHeader.biPlanes = 1; q.bmiHeader.biBitCount = 32;
        for (i = first = 0; i < 20; i++) {
            q.bmiHeader.biWidth = 3000; q.bmiHeader.biHeight = 2250; b = cd(NULL, &q, 0, &v, NULL, 0); if (b) { made++; dob(b); } if (i == 1) first = bdjob_ldt();
            q.bmiHeader.biWidth = q.bmiHeader.biHeight = 4; for (j = 0; j < 10; j++) if ((b = cd(NULL, &q, 0, &v, NULL, 0)) != NULL) sm[k++] = b;
        }
        last = bdjob_ldt(); while (k) dob(sm[--k]);
        CHECK(made == 20 && last - first <= 1536, "20 bitmaps of 27 MB with small ones between: %d made, descriptor table %d -> %d", made, first, last);
    }
    GetProfileStringA("windows", "device", "", dev, sizeof dev); if ((c = strchr(dev, ',')) != NULL) *c = 0;
    if (!dev[0] || !(p = cr(NULL, dev, NULL, NULL))) { LOG("  no default printer: rest skipped\n"); ReleaseDC(NULL, s); return; }
    ZeroMemory(&bi, sizeof bi); bi.bmiHeader.biSize = 40; bi.bmiHeader.biWidth = 2048; bi.bmiHeader.biHeight = 1100; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32; m = CreateCompatibleDC(NULL);
    GetTempPathA(sizeof(f) - 12, f); strcat(f, "KXJOB.PRN"); ZeroMemory(&di, sizeof di); di.cbSize = sizeof di; di.lpszDocName = "kextest"; di.lpszOutput = f;
    for (t = 0; t < 2; t++) {            /* 0: no job, 1: in a job */
        if (t && sd(p, &di) <= 0) { LOG("  no print job: skipped\n"); break; }
        b = cd(NULL, &bi, 0, (void **)&bits, NULL, 0); if (!b) { CHECK(0, "9 MB section"); break; } bits[0] = 1; r1 = dob(b); g = go(b, sizeof ds, &ds); i = ot(b); o = so(m, b); if (o) so(m, o); r2 = dob(b);
        CHECK(r1 && !r2 && !g && !i && !o, "%s: deleted %d, again %d, GetObject %d, type %d, SelectObject %p", t ? "print job" : "no job", r1, r2, g, i, (void *)o);
        b2 = cd(NULL, &bi, 0, (void **)&bits2, NULL, 0); g = b2 && go(b2, sizeof ds, &ds) == sizeof ds && ds.dsBm.bmBits == bits2 && !IsBadWritePtr(bits2, 2048 * 1100 * 4) && !bits2[0]; if (g) bits2[0] = 5; b3 = cd(NULL, &bi, 0, (void **)&bits, NULL, 0);
        CHECK(g && b3 && b3 != b2 && bits != bits2, "%s: next section %p, good %d; another one %p", t ? "print job" : "no job", (void *)b2, g, (void *)b3); if (b3) dob(b3);
        if (b2) {                        /* deleted by Windows itself (as EmptyClipboard does), the number used again */
            HGDIOBJ sp[200]; HBITMAP n = NULL; DeleteObject(b2);
            for (i = 0; i < 200; i++) { n = CreateCompatibleBitmap(s, 2048, 1100); if (n == b2) break; if (n) DeleteObject(n); n = NULL; sp[i] = CreateSolidBrush(i); if (sp[i] == (HGDIOBJ)b2) { DeleteObject(sp[i]); sp[i] = NULL; } }
            while (i-- > 0) if (sp[i]) DeleteObject(sp[i]);
            if (n) { o = SelectObject(m, n); PatBlt(m, 0, 0, 2048, 1100, WHITENESS); SelectObject(m, o); q = bi; x[0] = 0; i = gb(m, n, 0, 1, bits = calloc(1, 8192), &q, 0); CHECK(i == 1 && (bits[0] & 0xFFFFFF) == 0xFFFFFF, "%s: GetDIBits of a bitmap under a used number: %d, %08lx", t ? "print job" : "no job", i, bits[0]); free(bits); DeleteObject(n); }
            else LOG("    number not used again\n");
        }
    }
    if (t == 2) { b = cd(NULL, &bi, 0, (void **)&bits, NULL, 0); if (b) dob(b); ed(p); CHECK(!b || !GetObjectType(b), "a bitmap deleted in a print job is gone"); }
    DeleteDC(p); DeleteDC(m); DeleteFileA(f); ReleaseDC(NULL, s);
}
/* build 217: integer atoms through the W functions (Access 2010 opens a database with one); text messages leave the last error alone */
static void test_intatom(void)
{
    HMODULE k = GetModuleHandleA("KEXNT.DLL"); static const char *const n[4] = { "AddAtomW", "FindAtomW", "GlobalAddAtomW", "GlobalFindAtomW" }; int i; HWND w; WCHAR t[8];
    LRESULT (WINAPI *cw)(WNDPROC, HWND, UINT, WPARAM, LPARAM) = (void *)GetProcAddress(k, "CallWindowProcW"); WNDPROC f; DWORD e;
    LOG("[integer atoms, last error of text messages]\n");
    for (i = 0; i < 4; i++) {
        ATOM (WINAPI *a)(LPCWSTR) = (void *)GetProcAddress(k, n[i]); ATOM r = a ? a((LPCWSTR)(ULONG_PTR)0x422) : 0, r2 = a ? a(L"kextest atom") : 0; static ATOM last;
        CHECK(a && r == 0x422, "%s(MAKEINTATOM(0x422)) = %x", n[i], r); CHECK(r2 && (!(i & 1) || r2 == last), "%s(text) = %x", n[i], r2); last = r2; if (i == 3) GlobalDeleteAtom(r2);
    }
    if (!cw) return;
    w = CreateWindowExA(0, "EDIT", "abc", WS_POPUP, 0, 0, 50, 20, NULL, NULL, NULL, NULL); f = (WNDPROC)(ULONG_PTR)GetWindowLongW(w, GWL_WNDPROC);
    SetLastError(4711); i = (int)cw(f, w, WM_GETTEXTLENGTH, 0, 0); e = GetLastError(); CHECK(i == 3 && e == 4711, "CallWindowProcW(WM_GETTEXTLENGTH) = %d, last error %lu", i, e);
    SetLastError(4711); i = (int)cw(f, w, WM_GETTEXT, 8, (LPARAM)t); e = GetLastError(); CHECK(e == 4711, "CallWindowProcW(WM_GETTEXT) = %d, last error %lu", i, e); DestroyWindow(w);
}
/* build 217: comments of more than 64 KB in an enhanced metafile (Office's PDF pictures), and a large picture in one */
typedef struct { int recs, n; DWORD len[8], bad, dib; } CMTREC;
static int CALLBACK bigcmt_rec(HDC d, HANDLETABLE *t, const ENHMETARECORD *r, int n, LPARAM l)
{
    CMTREC *c = (CMTREC *)l; DWORD i; (void)d; (void)t; (void)n; c->recs++;
    if (r->iType == EMR_GDICOMMENT && c->n < 8) { const EMRGDICOMMENT *g = (const EMRGDICOMMENT *)r; for (i = 0; i < g->cbData; i += 997) if (g->Data[i] != (BYTE)(i * 7 + g->cbData)) c->bad++; c->len[c->n++] = g->cbData; }
    if (r->iType == EMR_STRETCHDIBITS) c->dib = r->nSize;
    return 1;
}
static void test_bigcmt(void)
{
    HMODULE k = GetModuleHandleA("KEXNT.DLL"); static const DWORD len[4] = { 100, 65530, 116700, 1000001 }; int i, j; char f[MAX_PATH], dev[200] = "", *c; BYTE *b = malloc(1000010), *q; HDC d, ref; HENHMETAFILE e; CMTREC m; ENHMETAHEADER h; BITMAPINFO bi; DWORD z, g;
#define KF(ret, v, name, args) ret (WINAPI *v) args = (void *)GetProcAddress(k, name)
    KF(HDC, ce, "CreateEnhMetaFileA", (HDC, LPCSTR, const RECT *, LPCSTR)); KF(HENHMETAFILE, cl, "CloseEnhMetaFile", (HDC)); KF(BOOL, gc, "GdiComment", (HDC, UINT, const BYTE *)); KF(BOOL, ee, "EnumEnhMetaFile", (HDC, HENHMETAFILE, ENHMFENUMPROC, LPVOID, const RECT *));
#undef KF
    LOG("[large comments in metafiles]\n"); CHECK(ce && cl && gc && ee && b, "functions exported by kexnt"); if (!(ce && cl && gc && ee && b)) return;
    GetTempPathA(sizeof(f) - 12, f); strcat(f, "KXCMT.EMF"); GetProfileStringA("windows", "device", "", dev, sizeof dev); if ((c = strchr(dev, ',')) != NULL) *c = 0;
    for (i = 0; i < 3; i++) {            /* in memory, in a file, for the printer */
        ref = i == 2 && dev[0] ? CreateDCA(NULL, dev, NULL, NULL) : NULL; if (i == 2 && !ref) { LOG("  no default printer: rest skipped\n"); break; }
        d = ce(ref, i == 1 ? f : NULL, NULL, NULL); for (j = 0; j < 4; j++) { for (z = 0; z < len[j]; z++) b[z] = (BYTE)(z * 7 + len[j]); CHECK(gc(d, len[j], b), "GdiComment(%lu)", len[j]); Rectangle(d, j, j, j + 5, j + 5); }
        e = cl(d); memset(&m, 0, sizeof m); ee(NULL, e, bigcmt_rec, &m, NULL); memset(&h, 0, sizeof h); GetEnhMetaFileHeader(e, sizeof h, &h); g = GetEnhMetaFileBits(e, 0, NULL);
        CHECK(m.n == 4 && !m.bad && !memcmp(m.len, len, sizeof len) && m.recs == (int)h.nRecords && h.nBytes == g, "%s: %d comments of %lu %lu %lu %lu, %lu wrong; %d records (header %lu), %lu bytes (header %lu)", i == 1 ? "file" : i ? "printer" : "memory", m.n, m.len[0], m.len[1], m.len[2], m.len[3], m.bad, m.recs, h.nRecords, g, h.nBytes);
        DeleteEnhMetaFile(e); if (i == 1) { e = GetEnhMetaFileA(f); memset(&m, 0, sizeof m); if (e) EnumEnhMetaFile(NULL, e, bigcmt_rec, &m, NULL); CHECK(e && m.n == 4 && !m.bad && m.len[3] == len[3], "read again from the file: %d comments, %lu wrong", m.n, m.bad); DeleteEnhMetaFile(e); DeleteFileA(f); }
        if (ref) DeleteDC(ref);
    }
    {   /* 26 MB, a photograph of 12 megapixels: past the 16 MB Windows 98 takes in memory */
        BOOL (WINAPI *de)(HENHMETAFILE) = (void *)GetProcAddress(k, "DeleteEnhMetaFile"); BOOL r; WIN32_FIND_DATAA fd; char t[MAX_PATH]; HANDLE fh; int left = 0; q = malloc(26000010); for (z = 0; q && z < 26000000; z++) q[z] = (BYTE)(z * 7 + 26000000);
        d = ce(NULL, NULL, NULL, NULL); r = q && de ? gc(d, 26000000, q) : 0; Rectangle(d, 1, 1, 5, 5); e = cl(d); memset(&m, 0, sizeof m); ee(NULL, e, bigcmt_rec, &m, NULL); g = GetEnhMetaFileBits(e, 0, NULL);
        CHECK(r && m.n == 1 && m.len[0] == 26000000 && !m.bad && g > 26000000, "comment of 26 MB: %d, %d found, %lu bytes, %lu wrong, metafile %lu", r, m.n, m.len[0], m.bad, g); r = de(e); free(q);
        GetTempPathA(sizeof t - 12, t); strcat(t, "KXE*.TMP"); fh = FindFirstFileA(t, &fd); if (fh != INVALID_HANDLE_VALUE) { left = 1; FindClose(fh); } CHECK(r && !left, "deleted: %d, temporary file left: %d", r, left);
    }
    ZeroMemory(&bi, sizeof bi); bi.bmiHeader.biSize = 40; bi.bmiHeader.biWidth = 500; bi.bmiHeader.biHeight = 400; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 24; q = calloc(1, 600000);
    d = ce(NULL, NULL, NULL, NULL); StretchDIBits(d, 0, 0, 50, 40, 0, 0, 500, 400, q, &bi, DIB_RGB_COLORS, SRCCOPY); e = cl(d); memset(&m, 0, sizeof m); ee(NULL, e, bigcmt_rec, &m, NULL); CHECK(m.dib > 600000, "a picture of 600000 bytes in a metafile: record of %lu", m.dib); DeleteEnhMetaFile(e);
    free(q); free(b);
}
/* build 217: glyph numbers past the font in a metafile (GDI.EXE faults by itself), and a metafile as a picture with attributes in GDI+'s own one */
static int CALLBACK glyphmf_rec(HDC d, HANDLETABLE *t, const ENHMETARECORD *r, int n, LPARAM l)
{
    (void)d; (void)t; (void)n;
    if (r->iType == EMR_EXTTEXTOUTW) { const EMREXTTEXTOUTW *e = (const void *)r; const WORD *g = (const WORD *)((const char *)r + e->emrtext.offString); if (e->emrtext.nChars == 2) *(DWORD *)l = g[0] | (DWORD)g[1] << 16; }
    if (r->iType == EMR_GDICOMMENT && l) { const EMRGDICOMMENT *c = (const void *)r; if (c->cbData > 16 && !memcmp(c->Data, "EMF+", 4)) { DWORD k = 4; while (k + 12 <= c->cbData) { const WORD *w = (const WORD *)(c->Data + k); DWORD z = *(const DWORD *)(w + 2); if (w[0] == 0x4008 && (w[1] >> 8 & 0x7F) == 5 && *(const DWORD *)(c->Data + k + 16) == 2) ((DWORD *)l)[1]++; if (w[0] == 0x401B) { ((DWORD *)l)[2]++; memcpy((DWORD *)l + 3, c->Data + k + 20, 16); } if (z < 12) break; k += z; } } }
    return 1;
}
static void test_glyphmf(void)
{
    HMODULE k = GetModuleHandleA("KEXNT.DLL"), u; static const char *const face[] = { "System", "MS Sans Serif", "Arial", "Arial" }; static const WORD hi[] = { 0x1000, 0x316E, 0xFFFF }; int i, j; char dev[200] = "", *c; HDC d, ref; HENHMETAFILE e; DWORD g[8]; INT dx[2] = { 14, 14 };
#define KF(ret, v, name, args) ret (WINAPI *v) args = (void *)GetProcAddress(k, name)
    KF(HDC, ce, "CreateEnhMetaFileA", (HDC, LPCSTR, const RECT *, LPCSTR)); KF(HENHMETAFILE, cl, "CloseEnhMetaFile", (HDC)); KF(BOOL, tx, "ExtTextOutW", (HDC, int, int, UINT, const RECT *, LPCWSTR, UINT, const INT *));
#undef KF
    LOG("[metafiles: glyphs past the font, metafiles as pictures]\n"); CHECK(ce && cl && tx, "functions exported by kexnt"); if (!(ce && cl && tx)) return;
    GetProfileStringA("windows", "device", "", dev, sizeof dev); if ((c = strchr(dev, ',')) != NULL) *c = 0;
    for (i = 0; i < 4; i++) for (j = 0; j < 6; j++) {   /* 3: for the printer */
        WORD w[2] = { 36, hi[j % 3] }; HFONT f; if (i == 3 && !dev[0]) break; ref = i == 3 ? CreateDCA(NULL, dev, NULL, NULL) : NULL; d = ce(ref, NULL, NULL, NULL); f = CreateFontA(i == 1 ? 0 : -20, 0, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0, face[i]); SelectObject(d, i ? (HGDIOBJ)f : GetStockObject(SYSTEM_FONT));
        tx(d, 0, 0, ETO_GLYPH_INDEX, NULL, (LPCWSTR)w, 2, j < 3 ? dx : NULL); e = cl(d); memset(g, 0, sizeof g); EnumEnhMetaFile(NULL, e, glyphmf_rec, g, NULL); DeleteEnhMetaFile(e); DeleteObject(f); if (ref) DeleteDC(ref);
        CHECK((g[0] & 0xFFFF) == 36 && (g[0] >> 16) != hi[j % 3] && (g[0] >> 16) < 256, "%s%s: glyph %04x recorded as %04lx %04lx", face[i], i == 3 ? " (printer)" : "", hi[j % 3], g[0] & 0xFFFF, g[0] >> 16);
    }
    u = LoadLibraryA("gdiplus.dll"); if (!u) return;
    {
        struct { UINT32 v; void *cb; BOOL a, b; } gs = { 1, NULL, 0, 0 }; ULONG_PTR tk; void *mf = NULL, *pic = NULL, *gr = NULL, *at = NULL; HDC s = GetDC(NULL), wd; HMETAFILE wm; HENHMETAFILE out = NULL; int r[6], n; struct { float x, y, w, h; } b; int un; BYTE hdr[22]; WORD *hw = (WORD *)hdr;
#define GF(name, args) int (WINAPI *name) args = (void *)GetProcAddress(u, #name)
        GF(GdiplusStartup, (ULONG_PTR *, void *, void *)); GF(GdipCreateMetafileFromEmf, (HENHMETAFILE, BOOL, void **)); GF(GdipCreateMetafileFromWmf, (HMETAFILE, BOOL, const void *, void **)); GF(GdipRecordMetafile, (HDC, int, const void *, int, LPCWSTR, void **)); GF(GdipGetImageGraphicsContext, (void *, void **)); GF(GdipCreateImageAttributes, (void **)); GF(GdipSetImageAttributesWrapMode, (void *, int, DWORD, BOOL));
        GF(GdipDrawImageRectRect, (void *, void *, float, float, float, float, float, float, float, float, int, void *, void *, void *)); GF(GdipDeleteGraphics, (void *)); GF(GdipDisposeImage, (void *)); GF(GdipGetHemfFromMetafile, (void *, HENHMETAFILE *)); GF(GdipGetImageBounds, (void *, void *, int *)); GF(GdipDisposeImageAttributes, (void *)); void (WINAPI *GdiplusShutdown)(ULONG_PTR) = (void *)GetProcAddress(u, "GdiplusShutdown");
#undef GF
        if (!GdiplusStartup || !GdipRecordMetafile || !GdipDrawImageRectRect || !GdiplusShutdown || GdiplusStartup(&tk, &gs, NULL)) { ReleaseDC(NULL, s); return; }
        for (i = 0; i < 2; i++) {        /* an EMF, a placeable WMF of 400 x 300 at 96 to the inch */
            if (!i) { RECT fr = { 0, 0, 10583, 7937 }; d = CreateEnhMetaFileA(NULL, NULL, &fr, NULL); Rectangle(d, 10, 10, 200, 100); r[0] = GdipCreateMetafileFromEmf(CloseEnhMetaFile(d), TRUE, &pic); }
            else { memset(hdr, 0, sizeof hdr); hw[0] = 0xCDD7; hw[1] = 0x9AC6; hw[5] = 400; hw[6] = 300; hw[7] = 96; for (n = 0; n < 10; n++) hw[10] ^= hw[n]; wd = CreateMetaFileA(NULL); SetMapMode(wd, MM_ANISOTROPIC); SetWindowExtEx(wd, 400, 300, NULL); Rectangle(wd, 10, 10, 200, 100); wm = CloseMetaFile(wd); r[0] = GdipCreateMetafileFromWmf(wm, TRUE, hdr, &pic); }
            r[1] = GdipGetImageBounds(pic, &b, &un); r[2] = GdipRecordMetafile(s, 4, NULL, 2, NULL, &mf); GdipGetImageGraphicsContext(mf, &gr); GdipCreateImageAttributes(&at); GdipSetImageAttributesWrapMode(at, 3, 0, FALSE);
            r[3] = GdipDrawImageRectRect(gr, pic, 0, 0, 360, 270, b.x, b.y, b.w, b.h, 2, at, NULL, NULL); GdipDeleteGraphics(gr); out = NULL; r[4] = GdipGetHemfFromMetafile(mf, &out); memset(g, 0, sizeof g); if (out) { ENHMETAHEADER eh; float *q = (float *)(g + 3); int full; float out_w = 10583 / 2540.0f * GetDeviceCaps(s, HORZRES) * 25.4f / GetDeviceCaps(s, HORZSIZE); EnumEnhMetaFile(NULL, out, glyphmf_rec, g, NULL); DeleteEnhMetaFile(out);
                memset(&eh, 0, sizeof eh); full = q[2] > 0 && out_w > 0 && q[2] > out_w * 0.98f && q[2] < out_w * 1.02f && q[0] > -2 && q[0] < 2;
                CHECK(!r[0] && !r[1] && !r[2] && !r[3] && !r[4] && g[1] == 1 && g[2] == 1 && full, "%s with attributes: %d %d %d %d %d, %lu metafiles, %lu drawn, part %ld x %ld of the picture's %ld x %ld", i ? "WMF" : "EMF", r[0], r[1], r[2], r[3], r[4], g[1], g[2], (long)q[2], (long)q[3], (long)b.w, (long)b.h); }
            else CHECK(0, "no metafile: %d %d %d %d %d", r[0], r[1], r[2], r[3], r[4]);
            GdipDisposeImageAttributes(at); GdipDisposeImage(pic); GdipDisposeImage(mf);
        }
        {   /* a metafile with a record of a length that is none (what ended Office's PDF export): refused, and what is drawn afterwards arrives */
            RECT fr = { 0, 0, 10583, 7937 }; BYTE *bits; UINT z; HENHMETAFILE e2; int q[4];
            d = CreateEnhMetaFileA(NULL, NULL, &fr, NULL); Rectangle(d, 10, 10, 200, 100); Rectangle(d, 20, 20, 90, 90); e = CloseEnhMetaFile(d); z = GetEnhMetaFileBits(e, 0, NULL); bits = malloc(z + 4); GetEnhMetaFileBits(e, z, bits); DeleteEnhMetaFile(e);
            { ENHMETARECORD *rec = (void *)(bits + ((ENHMETAHEADER *)bits)->nSize); rec->nSize = 0x7FFFFFF0; }
            e2 = SetEnhMetaFileBits(z, bits); free(bits); pic = NULL; mf = gr = at = NULL; q[0] = e2 ? GdipCreateMetafileFromEmf(e2, TRUE, &pic) : -1;
            if (q[0] || !pic) LOG("  damaged metafile not even loaded (%d): nothing to test\n", q[0]);
            else {
                GdipRecordMetafile(s, 4, NULL, 2, NULL, &mf); GdipGetImageGraphicsContext(mf, &gr); GdipCreateImageAttributes(&at); GdipSetImageAttributesWrapMode(at, 3, 0, FALSE);
                q[1] = GdipDrawImageRectRect(gr, pic, 0, 0, 360, 270, 0, 0, 400, 300, 2, at, NULL, NULL); GdipDeleteGraphics(gr); out = NULL; q[2] = GdipGetHemfFromMetafile(mf, &out); memset(g, 0, sizeof g); if (out) { EnumEnhMetaFile(NULL, out, glyphmf_rec, g, NULL); DeleteEnhMetaFile(out); }
                CHECK(q[1] && !q[2] && out && !g[1] && !g[2], "damaged metafile: drawn %d, recorded %d, %lu metafiles, %lu drawn", q[1], q[2], g[1], g[2]); GdipDisposeImageAttributes(at); GdipDisposeImage(pic); GdipDisposeImage(mf);
            }
        }
        GdiplusShutdown(tk); ReleaseDC(NULL, s);
    }
}
static void test_pdfpages(void)
{
    typedef BOOL (WINAPI *T_RI)(HDC, DWORD *); typedef DWORD (WINAPI *T_UR)(HDC, LPGLYPHSET); typedef UINT (WINAPI *T_OT)(HDC, UINT, LPOUTLINETEXTMETRICA); typedef BOOL (WINAPI *T_LP)(HDC, POINT *, int);
    typedef BOOL (WINAPI *T_EE)(HDC, HENHMETAFILE, ENHMFENUMPROC, LPVOID, const RECT *); typedef HDC (WINAPI *T_CE)(HDC, LPCSTR, const RECT *, LPCSTR); typedef HENHMETAFILE (WINAPI *T_CL)(HDC); typedef BOOL (WINAPI *T_XT)(HDC, int, int, UINT, const RECT *, LPCWSTR, UINT, const INT *);
    HMODULE kx = GetModuleHandleA("KEXNT.DLL"); HDC d, m; HFONT f1, f2; DWORD i1[8] = { 0 }, i2[8] = { 0 }, i3[8] = { 0 }, n, i; GLYPHSET *g; OUTLINETEXTMETRICA *o; POINT p[2] = { { -4194304, -4194304 }, { 4194304, 40000 } }; HENHMETAFILE e; ENHMETAHEADER eh; RECT q = { 0, 0, 25495, 32995 }, fr = { 0, 0, 21000, 29700 }; int a = 0, z = 0, ex, ey; BOOL ok; char dev[128] = "", *c; WCHAR w = 0x436, gi = 36;
#define KF(t, v, n) t v = (t)GetProcAddress(kx, n)
    KF(T_RI, ri, "GdiRealizationInfo"); KF(T_UR, ur, "GetFontUnicodeRanges"); KF(T_OT, ot, "GetOutlineTextMetricsA"); KF(T_LP, lp, "LPtoDP"); KF(T_LP, dl, "DPtoLP"); KF(T_EE, ee, "EnumEnhMetaFile"); KF(T_CE, ce, "CreateEnhMetaFileA"); KF(T_CL, cl, "CloseEnhMetaFile"); KF(T_XT, xt, "ExtTextOutW");
#undef KF
    LOG("[GDI for PDF pages]\n");
    CHECK(ri && ur && ot && lp && dl && ee && ce && cl && xt, "functions exported by kexnt"); if (!(ri && ur && ot && lp && dl && ee && ce && cl && xt)) return;
    m = CreateCompatibleDC(NULL); f1 = CreateFontA(-40, 0, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, "Arial"); f2 = CreateFontA(-60, 0, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, "Times New Roman"); SelectObject(m, f1);
    ok = ri(m, i1); SelectObject(m, f2); ri(m, i2); SelectObject(m, f1); ri(m, i3); CHECK(ok && i1[0] == 3 && i1[1] && i1[1] == i3[1] && i1[1] != i2[1], "GdiRealizationInfo %d kind %lu, ids %lu %lu %lu", ok, i1[0], i1[1], i2[1], i3[1]);
    n = ur(m, NULL); g = (GLYPHSET *)HeapAlloc(GetProcessHeap(), 0, n + 16); memset(g, 0xCC, n + 16); i = ur(m, g);
    for (ex = 0; n && (DWORD)ex < g->cRanges; ex++) { if ('A' >= g->ranges[ex].wcLow && 'A' < g->ranges[ex].wcLow + g->ranges[ex].cGlyphs) a = 1; z += g->ranges[ex].cGlyphs; }
    CHECK(n && i == n && g->cbThis == n && a && (DWORD)z == g->cGlyphsSupported && ((BYTE *)g)[n] == 0xCC, "GetFontUnicodeRanges %lu bytes, %lu ranges, %lu characters", n, g->cRanges, g->cGlyphsSupported); HeapFree(GetProcessHeap(), 0, g);
    o = (OUTLINETEXTMETRICA *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 4096); n = ot(m, sizeof *o, o); CHECK(n && !o->otmpFamilyName && !o->otmpFaceName && !o->otmpStyleName && !o->otmpFullName, "GetOutlineTextMetricsA without room for names: %lu, %p", n, (void *)o->otmpFamilyName);
    n = ot(m, 4096, o); CHECK(n && o->otmpFamilyName && !lstrcmpA((char *)o + (ULONG_PTR)o->otmpFamilyName, "Arial"), "  with room"); HeapFree(GetProcessHeap(), 0, o);
    SetMapMode(m, MM_ANISOTROPIC); SetWindowExtEx(m, 1000, 1000, NULL); SetViewportExtEx(m, 2000, 1000, NULL); lp(m, p, 2); CHECK(p[0].x == -8388608 && p[0].y == -4194304 && p[1].x == 8388608 && p[1].y == 40000, "LPtoDP beyond 16 bits %ld,%ld %ld,%ld", p[0].x, p[0].y, p[1].x, p[1].y);
    dl(m, p, 2); CHECK(p[0].x == -4194304 && p[1].x == 4194304 && p[1].y == 40000, "DPtoLP back %ld %ld,%ld", p[0].x, p[1].x, p[1].y); SetMapMode(m, MM_TEXT);
    g_pdf.lp = lp; d = ce(NULL, NULL, &fr, NULL); SelectObject(d, f1); xt(d, 100, 100, 0, NULL, L"A", 1, NULL); e = cl(d); GetEnhMetaFileHeader(e, sizeof eh, &eh);
    ex = MulDiv(MulDiv(1000, eh.szlMillimeters.cx * 100, eh.szlDevice.cx), 25495, 21000); ey = MulDiv(MulDiv(1000, eh.szlMillimeters.cy * 100, eh.szlDevice.cy), 32995, 29700);
    g_pdf.n = 0; ok = ee(m, e, (ENHMFENUMPROC)pdf_cb, (LPVOID)1, &q); CHECK(ok && g_pdf.n > 2 && abs(g_pdf.at.x - ex) <= ex / 100 && abs(g_pdf.at.y - ey) <= ey / 100, "EnumEnhMetaFile into 25495 x 32995: %d, %d records, 1000 -> %ld,%ld (%d,%d)", ok, g_pdf.n, g_pdf.at.x, g_pdf.at.y, ex, ey);
    p[0].x = p[0].y = 500; lp(m, p, 1); CHECK(p[0].x == 500, "  and the DC is as before: %ld", p[0].x); DeleteEnhMetaFile(e);
    GetProfileStringA("windows", "device", "", dev, sizeof dev); if ((c = strchr(dev, ','))) *c = 0;
    if (dev[0] && (d = CreateDCA(NULL, dev, NULL, NULL))) {
        for (i = 0; i < 3; i++) {
            HDC r = ce(d, NULL, NULL, NULL); SelectObject(r, f1); ok = i == 2 ? xt(r, 200, 200, 0x14, &fr, &gi, 1, NULL) : xt(r, 200, 200, 0, NULL, i ? &w : L"A", 1, NULL); e = cl(r);
            g_pdf.n = g_pdf.text = 0; ee(NULL, e, (ENHMFENUMPROC)pdf_cb, NULL, NULL); DeleteEnhMetaFile(e);
            CHECK(ok && (i == 0 ? g_pdf.text == 'A' && !g_pdf.glyph : g_pdf.text && g_pdf.dx > 0), "%s into a metafile made for the printer: %d, record %04x glyph %d width %d", i == 2 ? "a glyph" : i ? "Cyrillic text" : "wide text", ok, g_pdf.text, g_pdf.glyph, g_pdf.dx);
        }
        DeleteDC(d);
    } else LOG("  no printer: metafiles for a printer not tested\n");
    DeleteDC(m); DeleteObject(f1); DeleteObject(f2);
}
/* build 217: an NT 5 type with an array of pointers to arrays (ndr5_ext.c), as Office 2010's chart data source interfaces have:
 * struct { ULONG rows, cols; [size_is(rows, cols)] double **v; } written and read back through NdrMesTypeEncode2/Decode2 */
typedef struct PFRAME { struct PFRAME *prev; void *handler; jmp_buf jb; DWORD code; } PFRAME;
static EXCEPTION_DISPOSITION __cdecl pa_seh(EXCEPTION_RECORD *er, void *frame, CONTEXT *c, void *dc)
{
    PFRAME *f = (PFRAME *)frame; (void)c; (void)dc;
    if (er->ExceptionFlags & 6) return ExceptionContinueSearch;      /* unwinding */
    f->code = er->ExceptionCode;
    longjmp(f->jb, 1);
}
static DWORD pa_call(void (WINAPI *f)(HANDLE, const DWORD *, const void *, const BYTE *, void *), HANDLE h, const DWORD *pick, const void *stub, const BYTE *ty, void *obj)
{
    PFRAME fr; fr.handler = (void *)pa_seh; fr.code = 0;             /* an RPC failure is an exception */
    __asm__ volatile("movl %%fs:0, %0" : "=r"(fr.prev)); __asm__ volatile("movl %0, %%fs:0" :: "r"(&fr) : "memory");
    if (!setjmp(fr.jb)) f(h, pick, stub, ty, obj);
    __asm__ volatile("movl %0, %%fs:0" :: "r"(fr.prev) : "memory");
    return fr.code;
}
/* build 217: VirtualProtectEx of another process with a bad pointer for the old protection: the exception must not leave KERNEL32's lock
 * held (all of Windows waited for this thread then); FormatMessage of a module with too small a buffer says so, also with FROM_SYSTEM */
static volatile DWORD g_bp_code;
static void WINAPI bp_call(HANDLE h, const DWORD *vpe, const void *stub, const BYTE *ty, void *obj)
{ (void)stub; (void)ty; (void)obj; ((BOOL (WINAPI *)(HANDLE, LPVOID, SIZE_T, DWORD, PDWORD))(ULONG_PTR)vpe)(h, (LPVOID)0x401000, 0x1000, PAGE_EXECUTE_READWRITE, (PDWORD)(ULONG_PTR)0x7FFE0000); }
static HANDLE g_bp_child;
static DWORD WINAPI bp_thread(LPVOID vpe) { g_bp_code = pa_call(bp_call, g_bp_child, (const DWORD *)vpe, NULL, NULL, NULL); if (!g_bp_code) g_bp_code = 1; Sleep(2500); return 0; }
static void test_bad_oldprot(void)
{
    typedef SIZE_T (WINAPI *T_VQE)(HANDLE, LPCVOID, PMEMORY_BASIC_INFORMATION, SIZE_T); typedef BOOL (WINAPI *T_VPE)(HANDLE, LPVOID, SIZE_T, DWORD, PDWORD); typedef DWORD (WINAPI *T_FM)(DWORD, LPCVOID, DWORD, DWORD, void *, DWORD, va_list *);
    T_VQE vqe = (T_VQE)(void *)GetProcAddress(kx, "VirtualQueryEx"); T_VPE vpe = (T_VPE)(void *)GetProcAddress(kx, "VirtualProtectEx"); T_FM fm[2]; int i;
    char exe[MAX_PATH], cmd[MAX_PATH * 2]; STARTUPINFOA si; PROCESS_INFORMATION pi; MEMORY_BASIC_INFORMATION m; DWORD id, t, old = 0xCCCCCCCC; HANDLE th; HMODULE wi; WCHAR b[512];
    LOG("[bad pointers and small buffers]\n"); fm[0] = (T_FM)(void *)GetProcAddress(kx, "FormatMessageA"); fm[1] = (T_FM)(void *)GetProcAddress(kx, "FormatMessageW");
    CHECK(vqe && vpe && fm[0] && fm[1], "exports"); if (!vqe || !vpe || !fm[0] || !fm[1]) return;
    GetModuleFileNameA(NULL, exe, MAX_PATH); sprintf(cmd, "\"%s\" laaidle 9000", exe); ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "child (%lu)", GetLastError()); return; }
    Sleep(500); CHECK(vpe(pi.hProcess, (LPVOID)0x401000, 0x1000, PAGE_EXECUTE_READWRITE, &old) && old && old != 0xCCCCCCCC, "VirtualProtectEx of a living process, old protection %lx", old);
    g_bp_child = pi.hProcess; g_bp_code = 0; th = CreateThread(NULL, 0, bp_thread, (LPVOID)(ULONG_PTR)vpe, 0, &id);
    for (i = 0; i < 100 && !g_bp_code; i++) Sleep(20);
    CHECK(g_bp_code == EXCEPTION_ACCESS_VIOLATION, "a bad pointer for the old protection: %lx", g_bp_code);
    t = GetTickCount(); i = vqe(pi.hProcess, (LPCVOID)0x400000, &m, sizeof(m)) == sizeof(m); t = GetTickCount() - t; CHECK(i && t < 1000, "  and other threads go on (%lu ms)", t);
    if (th) { WaitForSingleObject(th, 10000); CloseHandle(th); }
    TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    if ((wi = LoadLibraryA("WININET.DLL"))) {
        for (i = 0; i < 2; i++) { DWORD n, e, big; SetLastError(0); n = fm[i](FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, wi, 12007, 0, b, 8, NULL); e = GetLastError();
            big = fm[i](FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, wi, 12007, 0, b, 512, NULL);
            CHECK(!big || (!n && e == ERROR_INSUFFICIENT_BUFFER), "FormatMessage%c, 8 characters of room for %lu: %lu, error %lu", i ? 'W' : 'A', big, n, e); }
        FreeLibrary(wi);
    }
}
static void *WINAPI pa_alloc(SIZE_T n) { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n); }
static void WINAPI pa_free(void *p) { HeapFree(GetProcessHeap(), 0, p); }
static void test_ndrptrs(void)
{
    typedef struct { DWORD rows, cols; double **v; } T;
    typedef LONG (WINAPI *T_ME)(char *, ULONG, ULONG *, HANDLE *); typedef LONG (WINAPI *T_MD)(char *, ULONG, HANDLE *); typedef LONG (WINAPI *T_MF)(HANDLE);
    typedef void (WINAPI *T_X)(HANDLE, const DWORD *, const void *, const BYTE *, void *);
    static const BYTE ty[] = { 0, 0,
        /* 2 */  0x21, 7, 0, 0, 0x19, 0, 4, 0, 1, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 0x0c, 0x5b,
        /* 20 */ 0x21, 3, 0, 0, 0x19, 0, 0, 0, 1, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 0x12, 0, 0xdc, 0xff, 0x5c, 0x5b,
        /* 42 */ 0x16, 3, 12, 0, 0x4b, 0x5c, 0x46, 0x5c, 8, 0, 8, 0, 0x12, 0, 0xdc, 0xff, 0x5b, 8, 8, 8, 0x5c, 0x5b, 0, 0, 0, 0 };
    static const DWORD pick[6] = { 0x33205054, 3, 0, 0, 0, 0 };   /* MIDL_TYPE_PICKLING_INFO: signature, flags (2 = new correlation form) */
    static const BYTE uuid[16] = { 0x53, 0x1f, 0x3c, 0x6b, 0x1e, 0x9a, 0x8b, 0x4d, 0x8f, 0x2a, 0x3c, 0x5d, 0x7e, 0x9f, 0x1a, 0x2c };
    static DWORD iface[17], stub[20]; HMODULE kx = GetModuleHandleA("KEXNT.DLL"), rp = LoadLibraryA("RPCRT4.DLL");
    T_ME me = (T_ME)GetProcAddress(rp, "MesEncodeFixedBufferHandleCreate"); T_MD md = (T_MD)GetProcAddress(rp, "MesDecodeBufferHandleCreate"); T_MF mf = (T_MF)GetProcAddress(rp, "MesHandleFree");
    T_X en = (T_X)GetProcAddress(kx, "NdrMesTypeEncode2"), de = (T_X)GetProcAddress(kx, "NdrMesTypeDecode2");
    static double val[4][3]; double *row[4]; static double space[256]; char *buf = (char *)space; T t, u; HANDLE h = NULL; ULONG used = 0; LONG st; DWORD i, j, k, bad = 0, *w = (DWORD *)space;
    LOG("[NDR arrays of pointers]\n");
    CHECK(me && md && mf && en && de, "pickling functions"); if (!(me && md && mf && en && de)) return;
    iface[0] = sizeof iface; memcpy(iface + 1, uuid, 16); iface[5] = 1;                       /* RPC_CLIENT_INTERFACE; transfer syntax NDR 2.0 */
    { static const BYTE ndr[20] = { 4, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 8, 0, 0x2b, 0x10, 0x48, 0x60, 2, 0, 0, 0 }; memcpy(iface + 6, ndr, 20); }
    stub[0] = (DWORD)(DWORD_PTR)iface; stub[1] = (DWORD)(DWORD_PTR)pa_alloc; stub[2] = (DWORD)(DWORD_PTR)pa_free; stub[8] = (DWORD)(DWORD_PTR)ty; stub[9] = 1; stub[10] = 0x50002; stub[12] = 0x6000169; stub[15] = 1;
    for (i = 0; i < 4; i++) { row[i] = val[i]; for (j = 0; j < 3; j++) val[i][j] = i * 10 + j + 0.5; }
    row[2] = NULL; t.rows = 4; t.cols = 3; t.v = row;
    st = me(buf, sizeof space, &used, &h); CHECK(!st, "encoding handle %ld", st); if (st) return;
    k = pa_call(en, h, pick, stub, ty + 42, &t); mf(h); CHECK(!k, "encoding raised %lu", k); if (k) return;
    CHECK(used >= 40 + 3 * 32 && used <= 40 + 3 * 32 + 24, "encoded size %lu", used);
    for (i = 0; i + 8 < used / 4; i++) if (w[i] == 4 && w[i + 1] == 3 && w[i + 2] && w[i + 3] == 4) break;   /* rows, cols, id of v, count */
    CHECK(i + 8 < used / 4 && w[i + 4] && w[i + 5] && !w[i + 6] && w[i + 7] && w[i + 8] == 3, "encoded form: count, four ids, the first row's count");
    st = md(buf, used, &h); CHECK(!st, "decoding handle %ld", st); if (st) return;
    ZeroMemory(&u, sizeof u);
    k = pa_call(de, h, pick, stub, ty + 42, &u); mf(h); CHECK(!k, "decoding raised %lu", k); if (k) return;
    CHECK(u.rows == 4 && u.cols == 3 && u.v && u.v != row, "decoded %lu x %lu %p", u.rows, u.cols, (void *)u.v);
    if (u.rows == 4 && u.v) {
        for (i = 0; i < 4; i++) { if (i == 2) { if (u.v[i]) bad++; continue; } if (!u.v[i] || u.v[i] == row[i]) { bad++; continue; } for (j = 0; j < 3; j++) if (u.v[i][j] != val[i][j]) bad++; }
        CHECK(!bad, "decoded rows: %lu wrong", bad);
    }
    {   /* build 217: into an array that is already there and holds NULL pointers */
        double *nr[4] = { NULL, NULL, NULL, NULL }; bad = 0; st = md(buf, used, &h); if (st) return;
        ZeroMemory(&u, sizeof u); u.rows = 4; u.cols = 3; u.v = nr; k = pa_call(de, h, pick, stub, ty + 42, &u); mf(h);
        for (i = 0; !k && i < 4; i++) { if (i == 2) { if (u.v[i]) bad++; continue; } if (!u.v[i]) { bad++; continue; } for (j = 0; j < 3; j++) if (u.v[i][j] != val[i][j]) bad++; }
        CHECK(!k && !bad, "decoding into existing NULL rows raised %lu, %lu wrong", k, bad);
        for (i = 0; i + 8 < used / 4; i++) if (w[i] == 4 && w[i + 1] == 3 && w[i + 2] && w[i + 3] == 4) break;
        if (i + 8 < used / 4) { w[i + 3] = 0x7fffffff; w[i] = 0x7fffffff; st = md(buf, used, &h); if (!st) { ZeroMemory(&u, sizeof u); k = pa_call(de, h, pick, stub, ty + 42, &u); mf(h); CHECK(k && k != 0xc0000005UL, "a count beyond the data raised %lu", k); } }
    }
}

static void test_aes(void)
{
    typedef BOOL (WINAPI *T_ACQ)(ULONG_PTR *, LPCSTR, LPCSTR, DWORD, DWORD); typedef BOOL (WINAPI *T_REL)(ULONG_PTR, DWORD);
    typedef BOOL (WINAPI *T_IMP)(ULONG_PTR, const BYTE *, DWORD, ULONG_PTR, DWORD, ULONG_PTR *); typedef BOOL (WINAPI *T_SKP)(ULONG_PTR, DWORD, const BYTE *, DWORD);
    typedef BOOL (WINAPI *T_ENC)(ULONG_PTR, ULONG_PTR, BOOL, DWORD, BYTE *, DWORD *, DWORD); typedef BOOL (WINAPI *T_DEC)(ULONG_PTR, ULONG_PTR, BOOL, DWORD, BYTE *, DWORD *);
    typedef BOOL (WINAPI *T_GEN)(ULONG_PTR, UINT, DWORD, ULONG_PTR *); typedef BOOL (WINAPI *T_DK)(ULONG_PTR); typedef BOOL (WINAPI *T_EXP)(ULONG_PTR, ULONG_PTR, DWORD, DWORD, BYTE *, DWORD *);
    typedef BOOL (WINAPI *T_CH)(ULONG_PTR, UINT, ULONG_PTR, DWORD, ULONG_PTR *); typedef BOOL (WINAPI *T_HD)(ULONG_PTR, const BYTE *, DWORD, DWORD); typedef BOOL (WINAPI *T_GHP)(ULONG_PTR, DWORD, BYTE *, DWORD *, DWORD);
    static const BYTE E1[16] = { 0x8e,0xa2,0xb7,0xca,0x51,0x67,0x45,0xbf,0xea,0xfc,0x49,0x90,0x4b,0x49,0x60,0x89 };
    static const BYTE H1[20] = { 0xfd,0xe2,0x5b,0xea,0x45,0xb9,0x07,0x44,0x71,0x50,0x78,0xc1,0x76,0xca,0xef,0x99,0x42,0xf7,0x74,0x98 };
    HMODULE kx = GetModuleHandleA("KEXNT.DLL"); ULONG_PTR p = 0, k = 0, g = 0, h = 0, q = 0; BYTE b[96]; DWORD n, m, i, info[5]; BOOL r;
    T_ACQ acq = (T_ACQ)GetProcAddress(kx, "CryptAcquireContextA"); T_REL rel = (T_REL)GetProcAddress(kx, "CryptReleaseContext");
    T_IMP imp = (T_IMP)GetProcAddress(kx, "CryptImportKey"); T_SKP skp = (T_SKP)GetProcAddress(kx, "CryptSetKeyParam");
    T_ENC enc = (T_ENC)GetProcAddress(kx, "CryptEncrypt"); T_DEC dec = (T_DEC)GetProcAddress(kx, "CryptDecrypt");
    T_GEN gen = (T_GEN)GetProcAddress(kx, "CryptGenKey"); T_DK dk = (T_DK)GetProcAddress(kx, "CryptDestroyKey"); T_EXP ex = (T_EXP)GetProcAddress(kx, "CryptExportKey");
    T_CH ch = (T_CH)GetProcAddress(kx, "CryptCreateHash"); T_HD hd = (T_HD)GetProcAddress(kx, "CryptHashData"); T_GHP ghp = (T_GHP)GetProcAddress(kx, "CryptGetHashParam");
    T_SKP shp = (T_SKP)GetProcAddress(kx, "CryptSetHashParam"); T_DK dh = (T_DK)GetProcAddress(kx, "CryptDestroyHash");
    LOG("[aes]\n");
    CHECK(acq && rel && imp && skp && enc && dec && gen && dk && ex && ch && hd && ghp && shp && dh, "CryptoAPI functions exported by kexnt");
    if (!(acq && rel && imp && skp && enc && dec && gen && dk && ex && ch && hd && ghp && shp && dh)) return;
    r = acq(&p, NULL, NULL, 24, 0xF0000000UL);
    CHECK(r, "PROV_RSA_AES opens (%08lx)", r ? 0 : GetLastError()); if (!r) return;
    memset(b, 0, sizeof b); b[0] = 8; b[1] = 2; *(DWORD *)(b + 4) = 0x6610; *(DWORD *)(b + 8) = 32; for (i = 0; i < 32; i++) b[12 + i] = (BYTE)i;
    r = imp(p, b, 44, 0, 1, &k); CHECK(r, "import an AES-256 key (%08lx)", r ? 0 : GetLastError());
    if (r) {
        m = 2; skp(k, 4, (BYTE *)&m, 0); for (i = 0; i < 16; i++) b[i] = (BYTE)(i * 17);
        n = 16; r = enc(k, 0, FALSE, 0, b, &n, sizeof b); CHECK(r && !memcmp(b, E1, 16), "AES-256 ECB = the FIPS 197 example");
        r = dec(k, 0, FALSE, 0, b, &n); for (i = 0; i < 16 && b[i] == (BYTE)(i * 17); i++) ; CHECK(r && i == 16, "and back");
        m = 1; skp(k, 4, (BYTE *)&m, 0); memset(b, 5, sizeof b); n = 33; r = enc(k, 0, TRUE, 0, b, &n, sizeof b); m = n;
        r = r && dec(k, 0, TRUE, 0, b, &n); for (i = 0; i < 33 && b[i] == 5; i++) ; CHECK(r && m == 48 && n == 33 && i == 33, "CBC with padding: 33 -> %lu -> %lu bytes", m, n);
        memset(info, 0, sizeof info); info[0] = 0x8004; n = sizeof b;
        r = ch(p, 0x8009, k, 0, &h) && shp(h, 5, (BYTE *)info, 0) && hd(h, (const BYTE *)"abc", 3, 0) && ghp(h, 2, b, &n, 0);
        CHECK(r && n == 20 && !memcmp(b, H1, 20), "HMAC-SHA1 keyed with it"); if (h) dh(h);
        dk(k);
    }
    r = gen(p, 0x6610, 1, &g); n = 0; if (r) { ex(g, 0, 8, 0, NULL, &n); dk(g); } CHECK(r && n == 44, "generated key exports %lu bytes", n);
    rel(p, 0);
    r = acq(&q, NULL, NULL, 1, 0xF0000000UL); if (r) { SetLastError(0); r = gen(q, 0x6610, 1, &g); CHECK(!r && GetLastError() == 0x80090008UL, "a type 1 provider still has no AES (%08lx)", GetLastError()); rel(q, 0); }
}

/* build 217: what Outlook 2010 and OneNote 2010 met (probes cowait, latefree, rsvview, rgnshift, sspiw, ndrasync) */
static int g_olt; static LRESULT CALLBACK ol_wp(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_TIMER) g_olt++;
    if (m == WM_NCCALCSIZE && g_olt < 0) { RECT *r = (RECT *)l; LONG top = r->top; LRESULT x = DefWindowProcA(h, m, w, l); r->top = top; return x; }   /* client area without the caption */
    return DefWindowProcA(h, m, w, l);
}
/* a COM object of the waiting thread, called from another apartment */
static DWORD g_ol_sta; static int g_ol_calls; static HANDLE g_ol_ev; static void *g_ol_stm; static HRESULT (WINAPI *g_ol_get)(void *, const GUID *, void **);
static const GUID g_iid_cf = { 1, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } }, g_iid_unk = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static HRESULT WINAPI olo_qi(void *t, const GUID *r, void **o) { if (!memcmp(r, &g_iid_cf, 16) || !memcmp(r, &g_iid_unk, 16)) { *o = t; return 0; } *o = NULL; return (HRESULT)0x80004002; }
static ULONG WINAPI olo_ref(void *t) { (void)t; return 2; }
static HRESULT WINAPI olo_ci(void *t, void *u, const GUID *r, void **o) { (void)t; (void)u; (void)r; if (GetCurrentThreadId() == g_ol_sta) g_ol_calls++; *o = NULL; return (HRESULT)0x80040111; }
static HRESULT WINAPI olo_ls(void *t, BOOL b) { (void)t; (void)b; return 0; }
static void *g_olo_vt[] = { olo_qi, olo_ref, olo_ref, olo_ci, olo_ls }, *g_olo = g_olo_vt;
static DWORD WINAPI ol_caller(LPVOID x)
{
    HMODULE ole = GetModuleHandleA("OLE32.DLL"); HRESULT (WINAPI *ci)(void *, DWORD) = (void *)GetProcAddress(ole, "CoInitializeEx"); void (WINAPI *cu)(void) = (void *)GetProcAddress(ole, "CoUninitialize"); void ***c = NULL, *o = NULL; (void)x;
    ci(NULL, 0); g_ol_get(g_ol_stm, &g_iid_cf, (void **)&c);
    if (c) { ((HRESULT (WINAPI *)(void *, void *, const GUID *, void **))(*c)[3])(c, NULL, &g_iid_unk, &o); ((ULONG (WINAPI *)(void *))(*c)[2])(c); }
    SetEvent(g_ol_ev); cu(); return 0;
}
/* asynchronous RPC against a server in this process: LONG Ping([in] handle_t h, [in] LONG ms, [in] LONG x) = x + 1 after ms milliseconds, format strings by hand */
typedef struct { void *Handle; ULONG Rep; void *Buffer; UINT Len, Proc; void *Syntax, *If, *Mgr, *Epv, *Res; ULONG Flags; } OLMSG;
static LONG (WINAPI *g_ol_getb)(OLMSG *), (WINAPI *g_ol_inq)(void *, GUID *);
static void WINAPI ol_dispatch(OLMSG *m) { LONG a[2]; memcpy(a, m->Buffer, 8); if (a[0] == -2) { GUID u = { 0 }; if (g_ol_inq) g_ol_inq(m->Handle, &u); a[1] = (LONG)u.Data1 - 1; } else if (a[0]) Sleep(a[0]); m->Len = 4; if (!g_ol_getb(m)) *(LONG *)m->Buffer = a[1] + 1; }
static void *__stdcall ol_ma(size_t n) { return HeapAlloc(GetProcessHeap(), 0, n); }
static void __stdcall ol_mf(void *p) { HeapFree(GetProcessHeap(), 0, p); }
/* a cdecl function that is only in kexnt's api table (kexnt_cdecl.txt), behind its gate (cmp [gate],2 / je real) */
static void *api_entry(const char *lib, const char *name)
{
    typedef struct { const char *lib; const struct { const char *name; BYTE *addr; } *named; int n; const void *ord; int nord; } TAB; const TAB *t; int i; BYTE *a; const TAB *(*get)(void) = (void *)GetProcAddress(kx, "get_api_table");
    for (t = get ? get() : NULL; t && t->lib; t++) if (!lstrcmpiA(t->lib, lib)) for (i = 0; i < t->n; i++) if (!strcmp(t->named[i].name, name)) {
        a = t->named[i].addr; return a[0] == 0x83 && a[1] == 0x3D && a[6] == 2 && a[7] == 0x0F && a[8] == 0x84 ? a + 13 + *(LONG *)(a + 9) : a; }
    return NULL;
}
static int g_ol_apcs; static void __stdcall ol_apc(void *as, void *ctx, int event) { (void)as; (void)ctx; if (!event) g_ol_apcs++; }
#define OL_IFID { 0x5d2c7f11, 0x43a8, 0x4c1e, { 0x9b, 0x60, 0x2f, 0x7e, 0x11, 0x5a, 0x3c, 0x02 } }, 1, 0
#define OL_NDR { 0x8a885d04, 0x1ceb, 0x11c9, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 } }, 2, 0
    typedef struct { ULONG len; GUID id; USHORT ma, mi; GUID ndr; USHORT nma, nmi; void *disp; ULONG nep; void *ep, *epv; const void *interp; ULONG flags; } OLIF;
    static void (WINAPI *g_ol_dtab[2])(OLMSG *) = { ol_dispatch, NULL }; static struct { UINT n; void *t; LONG res; } g_ol_disp = { 1, g_ol_dtab, 0 };
    static OLIF g_ol_sif = { sizeof(OLIF), OL_IFID, OL_NDR, &g_ol_disp, 0, NULL, NULL, NULL, 0 }, g_ol_cif = { sizeof(OLIF), OL_IFID, OL_NDR, NULL, 0, NULL, NULL, NULL, 0 };
    static const BYTE g_ol_types[4] = { 0, 0, 0x5b, 0 }, g_ol_proc[] = { 0, 0, 0, 0, 20, 0, 0x32, 0, 4, 0, 16, 0, 8, 0, 0x84, 3, 0x48, 0, 8, 0, 8, 0, 0x48, 0, 12, 0, 8, 0, 0x70, 0, 16, 0, 8, 0, 0, 0 };
    static struct { void *rif, *alloc, *free, *hinfo; const void *g1, *g2, *g3, *g4, *types; int chk; ULONG ver; void *mf; int midl; const void *cs, *um, *notify; ULONG_PTR fl; const void *r[3]; } g_ol_sd = { &g_ol_cif, ol_ma, ol_mf, NULL, NULL, NULL, NULL, NULL, g_ol_types, 1, 0x10001, NULL, 0x50100a4, NULL, NULL, NULL, 1, { NULL, NULL, NULL } };
/* a server that binds a connection and never answers a request; how long it stayed open after the request (0: was still open after 1.5 s) */
static volatile LONG g_ol_open = -1; static HANDLE g_ol_req; static unsigned g_ol_ls;
static DWORD WINAPI ol_mute(LPVOID p)
{
    static const BYTE ack[60] = { 5, 0, 12, 3, 0x10, 0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 0, 0xD0, 0x16, 0xD0, 0x16, 0x34, 0x12, 0, 0, 4, 0, '1', '3', '5', 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 4, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 8, 0, 0x2b, 0x10, 0x48, 0x60, 2, 0, 0, 0 };
    HMODULE ws = GetModuleHandleA("WS2_32.DLL"); unsigned (WINAPI *acc)(unsigned, void *, int *) = (void *)GetProcAddress(ws, "accept"); int (WINAPI *rcv)(unsigned, char *, int, int) = (void *)GetProcAddress(ws, "recv"), (WINAPI *snd)(unsigned, const char *, int, int) = (void *)GetProcAddress(ws, "send"),
        (WINAPI *cls)(unsigned) = (void *)GetProcAddress(ws, "closesocket"), (WINAPI *sel)(int, void *, void *, void *, void *) = (void *)GetProcAddress(ws, "select"); char b[512]; BYTE a[60]; int n; struct { UINT n; unsigned s[64]; } f; LONG tv[2] = { 1, 500000 }; unsigned c = acc(g_ol_ls, NULL, NULL); (void)p;
    n = rcv(c, b, sizeof b, 0); memcpy(a, ack, 60); if (n >= 16) memcpy(a + 12, b + 12, 4); snd(c, (char *)a, 60, 0); n = rcv(c, b, sizeof b, 0); SetEvent(g_ol_req);
    f.n = 1; f.s[0] = c; n = sel(0, &f, NULL, NULL, tv); InterlockedExchange(&g_ol_open, !n); cls(c); return 0;
}
/* a call that raises an exception returns its code */
static jmp_buf g_ol_jb; static DWORD g_ol_exc;
static EXCEPTION_DISPOSITION __cdecl ol_seh(PEXCEPTION_RECORD r, void *frame, PCONTEXT c, void *dc) { (void)frame; (void)dc; if (r->ExceptionFlags & 6) return ExceptionContinueSearch; g_ol_exc = r->ExceptionCode; c->Eip = (DWORD)(ULONG_PTR)longjmp; c->Esp -= 64; c->Esp &= ~15; ((DWORD *)(ULONG_PTR)c->Esp)[1] = (DWORD)(ULONG_PTR)g_ol_jb; ((DWORD *)(ULONG_PTR)c->Esp)[2] = 1; return ExceptionContinueExecution; }
static DWORD ol_guarded(void *(__cdecl *call)(void *, const void *, void *), void *sd, const void *proc, void *a)
{
    seh_reg f; volatile DWORD old; DWORD t; f.handler = (void *)ol_seh; g_ol_exc = 0;
    __asm__ __volatile__("movl %%fs:0, %0" : "=r"(t)); old = t; f.prev = (void *)(ULONG_PTR)t; __asm__ __volatile__("movl %0, %%fs:0" :: "r"(&f) : "memory");
    if (!setjmp(g_ol_jb)) call(sd, proc, a);
    t = old; __asm__ __volatile__("movl %0, %%fs:0" :: "r"(t) : "memory"); return g_ol_exc;
}
/* "kextest exitrpc N" with the installed kexnt: the program's only thread leaves while a call with a callback is on its way (server: the parent) */
static volatile LONG g_ol_cb; static int g_ol_way; static LONG (WINAPI *g_ol_can)(void *, int); static DWORD g_ol_st2[32]; static void __stdcall ol_cb2(void *as, void *ctx, int event) { (void)as; (void)ctx; (void)event; }
static void __stdcall ol_cb(void *as, void *ctx, int event) { (void)as; (void)ctx; (void)event; if (g_ol_way == 3) { g_ol_can(g_ol_st2, TRUE); Sleep(1500); ExitProcess(8); } if (g_ol_way == 2) Sleep(6500); InterlockedIncrement(&g_ol_cb); if (g_ol_way == 1) ExitThread(5); if (g_ol_way == 2) ExitProcess(6); }
static int exit_rpc(int way)
{
    void *(__cdecl *call)(void *, const void *, void *); LONG (WINAPI *ini)(void *, UINT), (WINAPI *bind)(const char *, void **) = (void *)GetProcAddress(LoadLibraryA("RPCRT4.DLL"), "RpcBindingFromStringBindingA"); struct { void *a, *h; LONG ms, x, ret; } a; static DWORD st[32]; void *h = NULL;
    kx = GetModuleHandleA("KEXNT.DLL"); if (!kx || !(call = api_entry("RPCRT4.DLL", "NdrAsyncClientCall")) || !(ini = (void *)GetProcAddress(kx, "RpcAsyncInitializeHandle"))) return 77;
    g_ol_way = way; bind("ncalrpc:[kextestra]", &h); ini(st, 0x70); st[8] = 5; st[9] = (DWORD)(ULONG_PTR)ol_cb; a.h = h; a.x = 1; a.ret = 0;
    if (way == 3) { g_ol_can = (void *)GetProcAddress(kx, "RpcAsyncCancelCall"); ini(g_ol_st2, 0x70); g_ol_st2[8] = 5; g_ol_st2[9] = (DWORD)(ULONG_PTR)ol_cb2; a.a = g_ol_st2; a.ms = 6000; call(&g_ol_sd, g_ol_proc, &a); }
    a.a = st; a.ms = way ? 500 : 0; call(&g_ol_sd, g_ol_proc, &a); ExitThread(3); return 98;
}
static DWORD ol_child(const char *args, DWORD ms, DWORD *code)
{
    char me[MAX_PATH], cmd[MAX_PATH + 40]; STARTUPINFOA si; PROCESS_INFORMATION pi; DWORD wt; memset(&si, 0, sizeof si); si.cb = sizeof si; GetModuleFileNameA(NULL, me, MAX_PATH); wsprintfA(cmd, "\"%s\" %s", me, args); *code = 0xBAD;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return GetLastError();
    wt = WaitForSingleObject(pi.hProcess, ms); GetExitCodeProcess(pi.hProcess, code); if (wt) TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); return wt;
}
static void test_rpcasync(void)
{
    HMODULE rt = LoadLibraryA("RPCRT4.DLL"); LONG (WINAPI *ep)(const char *, UINT, const char *, void *) = (void *)GetProcAddress(rt, "RpcServerUseProtseqEpA"), (WINAPI *reg)(void *, void *, void *) = (void *)GetProcAddress(rt, "RpcServerRegisterIf"),
        (WINAPI *lis)(UINT, UINT, UINT) = (void *)GetProcAddress(rt, "RpcServerListen"), (WINAPI *bind)(const char *, void **) = (void *)GetProcAddress(rt, "RpcBindingFromStringBindingA"), (WINAPI *unb)(void **) = (void *)GetProcAddress(rt, "RpcBindingFree"),
        (WINAPI *stopl)(void *) = (void *)GetProcAddress(rt, "RpcMgmtStopServerListening"), (WINAPI *unreg)(void *, void *, UINT) = (void *)GetProcAddress(rt, "RpcServerUnregisterIf");
    LONG (WINAPI *ini)(void *, UINT) = (void *)GetProcAddress(kx, "RpcAsyncInitializeHandle"), (WINAPI *sta)(void *) = (void *)GetProcAddress(kx, "RpcAsyncGetCallStatus"), (WINAPI *can)(void *, int) = (void *)GetProcAddress(kx, "RpcAsyncCancelCall"), (WINAPI *cpl)(void *, void *) = (void *)GetProcAddress(kx, "RpcAsyncCompleteCall");
    void *(__cdecl *call)(void *, const void *, void *) = api_entry("RPCRT4.DLL", "NdrAsyncClientCall"); struct { void *a, *h; LONG ms, x, ret; } a; void *h = NULL; DWORD st[32], *s; HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL); LONG r, r1, r2, v; int i, n;
    g_ol_getb = (void *)GetProcAddress(rt, "I_RpcGetBuffer"); g_ol_inq = (void *)GetProcAddress(rt, "RpcBindingInqObject");
    CHECK(ep && reg && lis && bind && unb && stopl && unreg && ini && sta && can && cpl && call && g_ol_getb, "asynchronous RPC: functions"); if (!call || !cpl || !ini || !sta || !can || !ep || !reg || !lis || !bind || !g_ol_getb) return;
    r = ep("ncalrpc", 10, "kextestra", NULL); r1 = reg(&g_ol_sif, NULL, NULL); r2 = lis(1, 100, TRUE); bind("ncalrpc:[kextestra]", &h);
    CHECK(!r && !r1 && (!r2 || r2 == 1713) && h, "a server in this process (%ld %ld %ld)", r, r1, r2); if (r || r1 || !h) return;
#define OL_START(state, t, val) do { ini(state, 0x70); (state)[8] = 1; (state)[9] = (DWORD)(ULONG_PTR)ev; ResetEvent(ev); a.a = state; a.h = h; a.ms = t; a.x = val; a.ret = 0; v = -1; call(&g_ol_sd, g_ol_proc, &a); } while (0)
    OL_START(st, 200, 41); r = cpl(st, &v); r1 = WaitForSingleObject(ev, 5000); r2 = cpl(st, &v); CHECK(r == 997 && !r1 && !r2 && v == 42, "asynchronous call: pending %ld, event %ld, complete %ld, value %ld", r, r1, r2, v);
    OL_START(st, 400, 41); Sleep(50); can(st, TRUE); r = sta(st); Sleep(800); r1 = sta(st); r2 = cpl(st, &v); CHECK(r == 1818 && r1 == 1818 && r2 == 1818 && v == -1, "cancelled: status %ld, after the late reply %ld, complete %ld, value %ld", r, r1, r2, v);
    s = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); OL_START(s, 400, 41); Sleep(50); can(s, TRUE); r = cpl(s, &v); VirtualFree(s, 4096, MEM_DECOMMIT); Sleep(800); CHECK(r == 1818, "cancelled, its state freed before the late reply (%ld)", r); VirtualFree(s, 0, MEM_RELEASE);
    for (i = n = 0; i < 100; i++) { OL_START(st, i % 3, i); if (i % 5) Sleep(i % 5 - 1); can(st, TRUE); r1 = WaitForSingleObject(ev, 5000); r = cpl(st, &v); if (r1 || !((!r && v == i + 1) || (r == 1818 && v == -1))) n++; } CHECK(!n, "100 cancels against replies (%d wrong)", n);
    ini(st, 0x70); st[8] = 2; st[9] = (DWORD)(ULONG_PTR)ol_apc; st[10] = 0; a.a = st; a.ms = 300; a.x = 1; call(&g_ol_sd, g_ol_proc, &a); CHECK(!st[10], "APC notification: the program's thread field stays as it was (%lx)", st[10]); can(st, TRUE); g_ol_apcs = 0; SleepEx(100, TRUE); cpl(st, &v); Sleep(500); SleepEx(0, TRUE); CHECK(g_ol_apcs == 1, "the APC runs once in an alertable wait (%d)", g_ol_apcs);
    {   void *h0 = h, *h2 = NULL; DWORD t, t1; bind("ncalrpc:[kextestlate]", &h2); h = h2; t = GetTickCount(); OL_START(st, 0, 1); t1 = GetTickCount() - t; WaitForSingleObject(ev, 20000); r1 = cpl(st, &v); t = GetTickCount() - t;
        CHECK(r1 == 1722 && t1 < 500, "no local server: 1722 (%ld after %lu ms), the caller goes on at once (%lu ms)", r1, t, t1);
        r = ep("ncalrpc", 10, "kextestlate", NULL); t = GetTickCount(); OL_START(st, 0, 1); WaitForSingleObject(ev, 20000); r1 = cpl(st, &v); t = GetTickCount() - t;
        CHECK(!r && !r1 && v == 2 && t < 1400, "the server has been started meanwhile: the next call works at once (%ld, %ld, value %ld after %lu ms)", r, r1, v, t); h = h0; unb(&h2); }
    {   LONG (WINAPI *so)(void *, GUID *) = (void *)GetProcAddress(rt, "RpcBindingSetObject"), (WINAPI *rs)(void *) = (void *)GetProcAddress(kx, "RpcBindingReset"), (WINAPI *ct)(void *, UINT) = (void *)GetProcAddress(kx, "RpcMgmtSetComTimeout"), (WINAPI *bf)(void **) = (void *)GetProcAddress(kx, "RpcBindingFree"), (WINAPI *au)(void *, const char *, ULONG, ULONG, void *, ULONG) = (void *)GetProcAddress(kx, "RpcBindingSetAuthInfoA");
        void *h0 = h, *h2 = NULL; GUID u = { 0x12345678, 1, 2, { 3 } }; static DWORD pk[40][32]; DWORD t, code, wt; HANDLE pe[40];
        if (!ct) ct = (void *)GetProcAddress(rt, "RpcMgmtSetComTimeout"); CHECK(so && bf && au && rs && ct, "binding functions"); if (!so || !bf || !au || !rs || !ct) goto out;
        bind("ncalrpc:[kextestra]", &h2); h = h2; r = so(h, &u); OL_START(st, -2, 0); WaitForSingleObject(ev, 5000); r1 = cpl(st, &v); CHECK(!r && !r1 && v == 0x12345678, "the server sees the binding's object UUID (%ld, %ld, %lx)", r, r1, v);
        OL_START(st, 300, 41); r = bf(&h2); r1 = WaitForSingleObject(ev, 5000); r2 = cpl(st, &v); CHECK(!r && !h2 && !r1 && !r2 && v == 42, "binding freed right after the call: %ld, handle %p, complete %ld, value %ld", r, h2, r2, v);
        h = h0; for (i = 0; i < 40; i++) { pe[i] = CreateEventA(NULL, TRUE, FALSE, NULL); ini(pk[i], 0x70); pk[i][8] = 1; pk[i][9] = (DWORD)(ULONG_PTR)pe[i]; a.a = pk[i]; a.h = h; a.ms = 4000; a.x = i; call(&g_ol_sd, g_ol_proc, &a); }
        t = GetTickCount(); OL_START(st, 0, 41); r1 = WaitForSingleObject(ev, 20000); t = GetTickCount() - t; r2 = cpl(st, &v); CHECK(!r1 && !r2 && v == 42 && t < 3000, "40 calls are held by the server, the next one is answered (%ld, %ld, after %lu ms)", r1, r2, t);
        for (i = n = 0; i < 40; i++) { WaitForSingleObject(pe[i], 20000); v = -1; if (cpl(pk[i], &v) || v != i + 1) n++; CloseHandle(pe[i]); } CHECK(!n, "all 40 are answered (%d not)", n);
        {   static const char *w[4] = { "exitrpc 0", "exitrpc 1", "exitrpc 2", "exitrpc 3" }; static const DWORD want[4] = { 3, 5, 6, 8 };
            for (i = 0; i < 12; i++) { wt = ol_child(w[i % 4], 20000, &code); CHECK(!wt && (code == want[i % 4] || code == 77), "%s: the process lives until the callback is done (wait %lu, code %lu)", w[i % 4], wt, code); if (code == 77) { LOG("  (kextest exitrpc: the installed kexnt is not in the process, not tested)\n"); break; } } }
        {   HMODULE ws = LoadLibraryA("WS2_32.DLL"); BYTE wd[512], sa[16] = { 2, 0, 0, 0, 127, 0, 0, 1 }; int len = 16; char sb[64]; HANDLE th; DWORD id; int (WINAPI *su)(WORD, void *) = (void *)GetProcAddress(ws, "WSAStartup"), (WINAPI *bd)(unsigned, void *, int) = (void *)GetProcAddress(ws, "bind"), (WINAPI *ln)(unsigned, int) = (void *)GetProcAddress(ws, "listen"), (WINAPI *gn)(unsigned, void *, int *) = (void *)GetProcAddress(ws, "getsockname"), (WINAPI *cls)(unsigned) = (void *)GetProcAddress(ws, "closesocket"); unsigned (WINAPI *sk)(int, int, int) = (void *)GetProcAddress(ws, "socket");
            su(0x101, wd); g_ol_ls = sk(2, 1, 0); bd(g_ol_ls, sa, 16); ln(g_ol_ls, 5); gn(g_ol_ls, sa, &len); g_ol_req = CreateEventA(NULL, TRUE, FALSE, NULL); g_ol_open = -1; wsprintfA(sb, "ncacn_ip_tcp:127.0.0.1[%d]", sa[2] * 256 + sa[3]);
            h2 = NULL; bind(sb, &h2); h = h2; th = CreateThread(NULL, 0, ol_mute, NULL, 0, &id); OL_START(st, 0, 1); wt = WaitForSingleObject(g_ol_req, 10000);
            t = GetTickCount(); r = ct(h, 6); r1 = au(h, "kextest", 1, 0, NULL, 0); r2 = rs(h); t = GetTickCount() - t; CHECK(!wt && !r && !r1 && !r2 && t < 500, "while the server holds a call: time-out %ld, authentication %ld, RpcBindingReset %ld, all at once (%lu ms)", r, r1, r2, t);
            can(st, TRUE); r = cpl(st, &v); WaitForSingleObject(th, 5000);
            CHECK(!wt && r == 1818 && g_ol_open == 0, "a cancelled call that was sent gives its connection back (wait %lu, %ld, open %ld)", wt, r, g_ol_open); CloseHandle(th); CloseHandle(g_ol_req); cls(g_ol_ls); bf(&h2); }
        {   struct { char *u; ULONG ul; char *d; ULONG dl; char *p; ULONG pl, fl; } *id = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); char *c = (char *)(id + 1); lstrcpyA(c, "kextest"); id->u = id->d = id->p = c; id->ul = id->dl = id->pl = 7; id->fl = 1;
            h2 = NULL; bind("ncacn_ip_tcp:127.0.0.1[9]", &h2); h = h2; r = au(h, "kextest", 2, 10, id, 0); VirtualFree(id, 0, MEM_RELEASE); ini(st, 0x70); st[8] = 1; st[9] = (DWORD)(ULONG_PTR)ev; ResetEvent(ev); a.a = st; a.h = h; a.ms = 0; a.x = 1;
            code = ol_guarded(call, &g_ol_sd, g_ol_proc, &a); if (!code) { can(st, TRUE); WaitForSingleObject(ev, 5000); cpl(st, &v); } CHECK(!r && !code, "authentication identity freed after RpcBindingSetAuthInfo: no exception (%ld, %08lx)", r, code); bf(&h2); }
        out: h = h0; }
    unb(&h); stopl(NULL); unreg(&g_ol_sif, NULL, TRUE); CloseHandle(ev);
}
/* "kextest exitthr": the last thread of a large-address-aware program ends with ExitThread. The reservation starts the installed kexnt's own thread, when it
 * serves this program (its VirtualAlloc). No second kexnt.dll here: each copy knows only its own threads. */
static DWORD WINAPI ol_last(void *p) { (void)p; Sleep(300); ExitThread(7); return 0; }
static int exit_thr(void)
{
    DWORD id;
    if (!VirtualAlloc(NULL, 0x200000, MEM_RESERVE, PAGE_READWRITE)) return 99;
    CreateThread(NULL, 0, ol_last, NULL, 0, &id); Sleep(50); ExitThread(3); return 98;
}
static DWORD WINAPI ol_mta64(void *p)
{
    HMODULE ole = LoadLibraryA("OLE32.DLL"); HRESULT (WINAPI *ci)(void *, DWORD) = (void *)GetProcAddress(ole, "CoInitializeEx"); void (WINAPI *cu)(void) = (void *)GetProcAddress(ole, "CoUninitialize");
    HRESULT (WINAPI *cw)(DWORD, DWORD, ULONG, HANDLE *, DWORD *) = (void *)GetProcAddress(kx, "CoWaitForMultipleHandles"); HANDLE h[64]; int i; DWORD *o = p;
    if (!ci || !cu || !cw) return 1;
    ci(NULL, 0 /* COINIT_MULTITHREADED */); for (i = 0; i < 64; i++) h[i] = CreateEventA(NULL, TRUE, i == 63, NULL);
    o[1] = 99; o[0] = (DWORD)cw(0, 500, 64, h, &o[1]); for (i = 0; i < 64; i++) CloseHandle(h[i]); cu(); return 0;
}
/* "kextest richtext DLL" in a copy of this program made for Windows NT 5: the installed kexnt and the text of a RichEdit20W; exit code: a bit per wrong answer, 77: no kexnt */
static WNDPROC g_rt_old; static int g_rt_n[3];
static LRESULT CALLBACK rt_sub(HWND w, UINT m, WPARAM wp, LPARAM lp) { if (m == WM_SETTEXT) g_rt_n[0]++; if (m == EM_REPLACESEL) g_rt_n[1]++; if (m == WM_GETTEXT) { g_rt_n[2]++; lstrcpynA((char *)lp, "hook", (int)wp); return 4; } return CallWindowProcA(g_rt_old, w, m, wp, lp); }
static LRESULT (WINAPI *g_rt_cww)(WNDPROC, HWND, UINT, WPARAM, LPARAM); static WCHAR g_rt_got[16];
static LRESULT CALLBACK rt_passw(HWND w, UINT m, WPARAM wp, LPARAM lp) { if ((m == WM_SETTEXT || m == EM_REPLACESEL) && lp) { g_rt_n[0]++; memcpy(g_rt_got, (void *)lp, 8); } if (m == WM_GETTEXT) g_rt_n[2]++; return g_rt_cww(g_rt_old, w, m, wp, lp); }
static LRESULT CALLBACK rt_passa(HWND w, UINT m, WPARAM wp, LPARAM lp) { if ((m == WM_SETTEXT || m == EM_REPLACESEL) && lp) g_rt_n[0]++; if (m == WM_GETTEXT) g_rt_n[2]++; return CallWindowProcA(g_rt_old, w, m, wp, lp); }
/* what the control holds and what GetWindowTextW gives (not lstrcmpW: KernelEx's compares by way of ANSI) */
static int rich_is(HWND w, int (WINAPI *gtw)(HWND, LPWSTR, int), const WCHAR *t)
{
    struct { DWORD cb, fl; UINT cp; void *a, *b; } g = { 60, 0, 1200, NULL, NULL }; WCHAR b[64]; int n = 0, i, k; while (t[n]) n++;
    for (k = 0; k < 2; k++) { memset(b, 0, sizeof b); if (k) { if (gtw(w, b, 30) != n) return 0; } else SendMessageA(w, WM_USER + 94 /* EM_GETTEXTEX */, (WPARAM)&g, (LPARAM)b); for (i = 0; i <= n; i++) if (b[i] != t[i]) return 0; }
    return 1;
}
static int rich_len(HWND w) { DWORD g[2] = { 0, 1200 }; return (int)SendMessageA(w, WM_USER + 95 /* EM_GETTEXTLENGTHEX */, (WPARAM)g, 0); }
static int rich_child(char *dll)
{
    HMODULE u = GetModuleHandleA("USER32.DLL"), m; LRESULT (WINAPI *sw)(HWND, UINT, WPARAM, LPARAM) = (void *)GetProcAddress(u, "SendMessageW"); BOOL (WINAPI *stw)(HWND, LPCWSTR) = (void *)GetProcAddress(u, "SetWindowTextW"); int (WINAPI *gtw)(HWND, LPWSTR, int) = (void *)GetProcAddress(u, "GetWindowTextW");
    HWND w; char b[64]; static WCHAR wb[4096]; int bad = 0, i, k = 0; DWORD st[2] = { 0, 1200 }, got; if (*dll == '"') { dll++; dll[lstrlenA(dll) - 1] = 0; }
    if (!GetModuleHandleA("KEXNT.DLL")) return 77; m = LoadLibraryA(dll); if (!m) return 78; w = CreateWindowExA(0, "RichEdit20W", "", WS_OVERLAPPEDWINDOW | ES_MULTILINE, 0, 0, 200, 100, NULL, NULL, GetModuleHandleA(NULL), NULL); if (!w) return 79;
#define RT(ok) do { if (!(ok)) bad |= 1 << k; k++; } while (0)
    got = (DWORD)SendMessageA(w, WM_USER + 97 /* EM_SETTEXTEX */, (WPARAM)st, (LPARAM)L"abcdef");   /* 0: Rich Edit 2.0 */
    if (got) { SetWindowTextA(w, "server"); memset(b, 0, 64); i = GetWindowTextA(w, b, 64); RT(i == 6 && !strcmp(b, "server")); stw(w, L"mailbox"); memset(wb, 0, 64); i = gtw(w, wb, 64); RT(i == 7 && !lstrcmpW(wb, L"mailbox"));
        i = (int)sw(w, WM_GETTEXT, (WPARAM)-1, (LPARAM)wb); RT(i == 7); i = gtw(w, wb, -1); RT(i == 7 || !i); i = (int)SendMessageA(w, WM_GETTEXT, (WPARAM)-1, (LPARAM)wb); RT(i == 7); memset(b, 'x', 64); i = GetWindowTextA(w, b, 4); RT(i == 3 && !strcmp(b, "mai") && b[4] == 'x');
        SetWindowTextA(w, "{\\rtf1\\ansi {\\b bold} text}"); i = rich_len(w); SetWindowTextA(w, "x"); RT(i < 27 || strstr(dll, "OFFICE14")); } else k = 7;
    for (i = 0; i < 5; i++) { static WCHAR ab[] = L"abcdef"; WCHAR *p = ab; for (sw(w, WM_SETTEXT, 0, 0); *p; p++) SendMessageA(w, WM_CHAR, *p, 0); if (rich_len(w) != 6) { RT(0); break; }
        if (i == 0) SetWindowTextA(w, ""); if (i == 1) stw(w, L""); if (i == 2) sw(w, WM_SETTEXT, 0, 0); if (i > 2) SendMessageA(w, EM_SETSEL, 1, 3); if (i == 3) SendMessageA(w, EM_REPLACESEL, TRUE, (LPARAM)""); if (i == 4) sw(w, EM_REPLACESEL, TRUE, (LPARAM)L""); RT(rich_len(w) == (i > 2 ? 4 : 0)); }
    if (got) {  /* bits 15-18: characters whose low byte is 0; 19-21, 22: the program's procedures in front hand the text on */
        static const WCHAR *T[4] = { L"\x4e00\x4e8c", L"\x3000in", L"\x0100" L"da", L"\x017b" L"\\rtf" }; LONG (WINAPI *slw)(HWND, int, LONG) = (void *)GetProcAddress(u, "SetWindowLongW"); g_rt_cww = (void *)GetProcAddress(u, "CallWindowProcW");
        for (i = 0; i < 4; i++) { k = 15 + i; SetWindowTextA(w, "x"); stw(w, T[i]); RT(rich_is(w, gtw, T[i])); }
        g_rt_old = (WNDPROC)(ULONG_PTR)slw(w, GWL_WNDPROC, (LONG)(ULONG_PTR)rt_passw); k = 19; memset(g_rt_n, 0, sizeof g_rt_n); SetWindowTextA(w, "server"); RT(rich_is(w, gtw, L"server")); stw(w, T[0]); RT(rich_is(w, gtw, T[0]) && g_rt_got[0] == 0x4e00);
        SendMessageA(w, EM_SETSEL, 0, -1); sw(w, EM_REPLACESEL, 0, (LPARAM)L"mail"); RT(rich_is(w, gtw, L"mail") && g_rt_n[0] == 3 && g_rt_n[2] >= 3); slw(w, GWL_WNDPROC, (LONG)(ULONG_PTR)g_rt_old);
        g_rt_old = (WNDPROC)(ULONG_PTR)SetWindowLongA(w, GWL_WNDPROC, (LONG)(ULONG_PTR)rt_passa); k = 22; memset(g_rt_n, 0, sizeof g_rt_n); stw(w, L"server"); i = rich_is(w, gtw, L"server"); SetWindowTextA(w, "mailbox"); i &= rich_is(w, gtw, L"mailbox"); memset(b, 0, 64); i &= GetWindowTextA(w, b, 64) == 7 && !strcmp(b, "mailbox"); RT(i && g_rt_n[0] == 2 && g_rt_n[2] >= 3); SetWindowLongA(w, GWL_WNDPROC, (LONG)(ULONG_PTR)g_rt_old); memset(g_rt_n, 0, sizeof g_rt_n); }
    k = 12; g_rt_old = (WNDPROC)(ULONG_PTR)SetWindowLongA(w, GWL_WNDPROC, (LONG)(ULONG_PTR)rt_sub); SetWindowTextA(w, "one"); stw(w, L"two"); SendMessageA(w, EM_REPLACESEL, 0, (LPARAM)"x"); sw(w, EM_REPLACESEL, 0, (LPARAM)L"y"); memset(b, 0, 64); GetWindowTextA(w, b, 64); RT(!strcmp(b, "hook")); memset(wb, 0, 64); gtw(w, wb, 32); RT(!lstrcmpW(wb, L"hook")); RT(g_rt_n[0] == 2 && g_rt_n[1] == 2 && g_rt_n[2] == 2);
    return bad;
}
static void test_richtext(void)
{
    static const char *d[3] = { "RICHED20.DLL", "C:\\Program Files\\Common Files\\Microsoft Shared\\OFFICE14\\RICHED20.DLL", "C:\\RICHED5.DLL" /* Windows 98 SE's own, 5.0.152, when somebody has put it there */ }; char me[MAX_PATH], t[MAX_PATH], c[900]; HANDLE f; DWORD lf = 0, n; WORD v = 5; int i; STARTUPINFOA si; PROCESS_INFORMATION pi; DWORD code, wt;
    GetModuleFileNameA(NULL, me, MAX_PATH); lstrcpyA(t, me); lstrcpyA(strrchr(t, '\\') + 1, "KXTRICH.EXE"); if (!CopyFileA(me, t, FALSE)) { LOG("  (no copy of the program, not tested)\n"); return; }
    f = CreateFileA(t, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); SetFilePointer(f, 0x3c, NULL, FILE_BEGIN); ReadFile(f, &lf, 4, &n, NULL); SetFilePointer(f, lf + 0x48, NULL, FILE_BEGIN); WriteFile(f, &v, 2, &n, NULL); CloseHandle(f);
    for (i = 0; i < 3; i++) { if (i && GetFileAttributesA(d[i]) == 0xFFFFFFFF) continue; memset(&si, 0, sizeof si); si.cb = sizeof si; wsprintfA(c, "\"%s\" richtext \"%s\"", t, d[i]); code = 0xBAD; wt = 1; if (CreateProcessA(NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { wt = WaitForSingleObject(pi.hProcess, 20000); GetExitCodeProcess(pi.hProcess, &code); if (wt) TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
        CHECK(!wt && (!code || code == 77), "text of a Unicode rich edit control, %s: wrong answers %lx", d[i], code); if (code == 77) LOG("  (the installed kexnt is not in the process, not tested)\n"); }
    DeleteFileA(t);
}
static void test_office2010net(void)
{
    typedef void (WINAPI *T_CTF)(void *); typedef void *(WINAPI *T_CTA)(SIZE_T); typedef HRESULT (WINAPI *T_CW)(DWORD, DWORD, ULONG, HANDLE *, DWORD *); typedef HRESULT (WINAPI *T_CI)(void *, DWORD); typedef void (WINAPI *T_CU)(void);
    typedef LPVOID (WINAPI *T_MV)(HANDLE, DWORD, DWORD, DWORD, SIZE_T); typedef HANDLE (WINAPI *T_CFM)(HANDLE, void *, DWORD, DWORD, DWORD, LPCSTR); typedef BOOL (WINAPI *T_UV)(LPCVOID);
    typedef BOOL (WINAPI *T_SWP)(HWND, HWND, int, int, int, int, UINT); typedef int (WINAPI *T_SWR)(HWND, HRGN, BOOL); typedef LONG (WINAPI *T_RI)(void *, UINT); typedef LONG (WINAPI *T_RS)(void *);
    typedef DWORD (WINAPI *T_BIE)(void *, DWORD *); typedef void *(WINAPI *T_ISI)(void); typedef LONG (WINAPI *T_QSP)(const WCHAR *, void **);
    HMODULE ole = LoadLibraryA("OLE32.DLL"); T_CTA cta = (T_CTA)GetProcAddress(ole, "CoTaskMemAlloc"); T_CI ci = (T_CI)GetProcAddress(ole, "CoInitializeEx"); T_CU cu = (T_CU)GetProcAddress(ole, "CoUninitialize");
    T_CTF ctf = (T_CTF)GetProcAddress(kx, "CoTaskMemFree"); T_CW cw = (T_CW)GetProcAddress(kx, "CoWaitForMultipleHandles"); int i, n; LONG *b[32]; DWORD ix = 99, t; HANDLE ev[2]; HWND w; WNDCLASSA c; HRESULT hr; MSG m;
    LOG("[Office 2010: waits, freed blocks, views, regions]\n");
    CHECK(ctf && cw && cta, "exports"); if (!ctf || !cw || !cta) return;
    {   static LONG *l[1000]; char path[MAX_PATH], *bs; HMODULE d; int moved = 0, chg = 0, dup = 0, j, k; void (WINAPI **pf)(void *); LONG **pb; int **pm;
        for (i = 0; i < 20; i++) { b[0] = cta(24); b[1] = cta(24); ctf(b[0]); ctf(b[0]); ctf(b[1]); }      /* a second free right after the first does nothing */
        for (i = 0; i < 1000; i++) { l[i] = cta(24); for (j = 0; j < 6; j++) l[i][j] = 0x5A000000 + i; ctf(cta(24)); ctf(cta(24)); }
        for (i = 0; i < 1000; i++) { for (j = 0; j < 6; j++) if (l[i][j] != 0x5A000000 + i) { chg++; break; } for (k = i + 1; k < 1000; k++) if (l[i] == l[k]) dup++; }
        CHECK(!chg && !dup, "task blocks freed twice: live blocks changed %d, handed out twice %d", chg, dup);
        GetModuleFileNameA(NULL, path, MAX_PATH); bs = strrchr(path, '\\'); lstrcpyA(bs ? bs + 1 : path, "kexnotls.dll"); d = LoadLibraryA(path);
        pf = d ? (void *)GetProcAddress(d, "kexnotls_free") : NULL; pb = d ? (void *)GetProcAddress(d, "kexnotls_blk") : NULL; pm = d ? (void *)GetProcAddress(d, "kexnotls_moved") : NULL; CHECK(pf && pb && pm, "kexnotls.dll");
        if (pf && pb && pm) {
            for (i = 0; i < 64; i++) { pb[i] = cta(24); for (j = 0; j < 6; j++) pb[i][j] = 0; } *pm = &moved; *pf = ctf; FreeLibrary(d);
            CHECK(!moved, "24-byte task blocks freed while a DLL is unloaded keep their second dword (%d of 32 changed)", moved);
            for (i = n = 0; i < 1000; i++) { ctf(cta(24)); for (j = 0; j < 6; j++) if (l[i][j] != 0x5A000000 + i) { n++; break; } } CHECK(!n, "nothing else changed after it (%d)", n);
        }
        if (!chg && !dup) for (i = 0; i < 1000; i++) ctf(l[i]);
        ctf(NULL); }
    memset(&c, 0, sizeof c); c.lpfnWndProc = ol_wp; c.lpszClassName = "kextest_ol"; c.hInstance = GetModuleHandleA(NULL); RegisterClassA(&c);
    w = CreateWindowA("kextest_ol", "ol", WS_OVERLAPPEDWINDOW, 100, 100, 300, 200, NULL, NULL, c.hInstance, NULL);
    hr = ci(NULL, 2 /* COINIT_APARTMENTTHREADED */); g_olt = 0; SetTimer(w, 1, 50, NULL); ev[0] = CreateEventA(NULL, TRUE, FALSE, NULL); ev[1] = CreateEventA(NULL, TRUE, TRUE, NULL);
    t = GetTickCount(); i = (int)cw(0, 300, 1, ev, &ix); t = GetTickCount() - t;
    CHECK(i == (int)0x80010115 && t >= 250 && t < 2000, "CoWaitForMultipleHandles times out (%08x after %lu ms)", i, t);
    CHECK(!g_olt, "no timer runs inside it (%d)", g_olt);
    while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m);
    CHECK(g_olt, "the timer runs in the program's own loop"); KillTimer(w, 1);
    i = (int)cw(0, 300, 2, ev, &ix); CHECK(!i && ix == 1, "the signalled one of two (%08x, %lu)", i, ix);
    i = (int)cw(1, 100, 2, ev, &ix); CHECK(i == (int)0x80010115, "COWAIT_WAITALL waits for both (%08x)", i);
    SetEvent(ev[0]); i = (int)cw(1, 100, 2, ev, &ix); CHECK(!i, "COWAIT_WAITALL, both signalled (%08x)", i);
    {   HRESULT (WINAPI *mar)(const GUID *, void *, void **) = (void *)GetProcAddress(ole, "CoMarshalInterThreadInterfaceInStream"); HANDLE th; DWORD id; int seen = 0;
        g_ol_get = (void *)GetProcAddress(ole, "CoGetInterfaceAndReleaseStream"); g_ol_sta = GetCurrentThreadId(); g_ol_ev = ev[0]; ResetEvent(ev[0]);
        if (mar && g_ol_get && !mar(&g_iid_cf, &g_olo, &g_ol_stm)) {
            PostQuitMessage(7); th = CreateThread(NULL, 0, ol_caller, NULL, 0, &id); t = GetTickCount(); i = (int)cw(0, 4000, 1, ev, &ix); t = GetTickCount() - t; WaitForSingleObject(th, 5000); CloseHandle(th);
            while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) if (m.message == WM_QUIT) seen += (int)m.wParam; else DispatchMessageA(&m);
            CHECK(!i && g_ol_calls == 1 && seen == 7, "a COM call is served while WM_QUIT waits (%08x after %lu ms, calls %d), WM_QUIT comes afterwards (%d)", i, t, g_ol_calls, seen);
        } else CHECK(0, "marshalling an interface"); }
    CloseHandle(ev[0]); CloseHandle(ev[1]); if (hr >= 0) cu();
    {   T_SWP swp = (T_SWP)GetProcAddress(kx, "SetWindowPos"); T_SWR swr = (T_SWR)GetProcAddress(kx, "SetWindowRgn"); HRGN r = CreateRectRgn(0, 0, 0, 0); RECT q = {0, 0, 0, 0};
        CHECK(swp && swr, "SetWindowPos, SetWindowRgn exported");
        if (swp && swr) {
            swr(w, CreateRectRgn(4, 4, 200, 150), FALSE); g_olt = -1; swp(w, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
            GetWindowRgn(w, r); GetRgnBox(r, &q); CHECK(q.left == 4 && q.top == 4 && q.right == 200 && q.bottom == 150, "the window region stays when the client area moves (%ld,%ld-%ld,%ld)", q.left, q.top, q.right, q.bottom);
        }
        DeleteObject(r); DestroyWindow(w); UnregisterClassA("kextest_ol", c.hInstance); }
    {   T_CFM cfm = (T_CFM)GetProcAddress(kx, "CreateFileMappingA"); T_MV mv = (T_MV)GetProcAddress(kx, "MapViewOfFile"); T_UV uv = (T_UV)GetProcAddress(kx, "UnmapViewOfFile"); void *v[16]; HANDLE h[16]; int bad = 0;
        CHECK(cfm && mv && uv, "file mapping functions exported");
        if (cfm && mv && uv) {
            for (i = 0; i < 16; i++) {
                h[i] = cfm(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | (i & 1 ? SEC_RESERVE : 0), 0, i & 1 ? 0x3000 : 0x1000, NULL); v[i] = mv(h[i], FILE_MAP_WRITE, 0, 0, 0);
                if (!v[i]) bad++; else if (!(i & 1)) *(volatile char *)v[i] = 1;   /* committing the reserved ones: probes/rsvview.c (only a modern program's VirtualAlloc does it) */
            }
            CHECK(!bad, "views of SEC_RESERVE sections next to others (%d of 16 failed)", bad);
            for (i = 0; i < 16; i++) { if (v[i]) uv(v[i]); CloseHandle(h[i]); }
        } }
    {   T_BIE bie = (T_BIE)GetProcAddress(kx, "GetBestInterfaceEx"); BYTE sa[16] = { 23 }; CHECK(bie && bie(NULL, &ix) == ERROR_INVALID_PARAMETER && bie(sa, &ix) == ERROR_NOT_SUPPORTED, "GetBestInterfaceEx: NULL and IPv6 answers"); }
    {   T_RI ri = (T_RI)GetProcAddress(kx, "RpcAsyncInitializeHandle"); T_RS rs = (T_RS)GetProcAddress(kx, "RpcAsyncGetCallStatus"); DWORD as[32]; memset(as, 0, sizeof as);
        CHECK(ri && rs && ri(as, 0x70) == 0 && ri(as, 4) != 0, "RpcAsyncInitializeHandle: right and wrong size"); }
    test_rpcasync(); test_richtext();
    {   DWORD o[2] = { 1, 1 }, id; HANDLE th = CreateThread(NULL, 0, ol_mta64, o, 0, &id); WaitForSingleObject(th, 10000); CloseHandle(th); CHECK(!o[0] && o[1] == 63, "CoWaitForMultipleHandles with 64 handles in the MTA (%08lx, %lu)", o[0], o[1]); }
    {   char me[MAX_PATH], cmd[MAX_PATH + 20]; STARTUPINFOA si; PROCESS_INFORMATION pi; DWORD t = GetTickCount(), code = 0, wt; memset(&si, 0, sizeof si); si.cb = sizeof si; GetModuleFileNameA(NULL, me, MAX_PATH); wsprintfA(cmd, "\"%s\" exitthr", me);
        if (CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
            wt = WaitForSingleObject(pi.hProcess, 10000); GetExitCodeProcess(pi.hProcess, &code); t = GetTickCount() - t; if (wt) TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
            CHECK(!wt && code == 7, "a program whose last thread leaves with ExitThread(7) ends with that code (wait %lu, code %lu, %lu ms)", wt, code, t);
        } else CHECK(0, "CreateProcess(exitthr) %lu", GetLastError()); }
    {   T_ISI isi = (T_ISI)GetProcAddress(kx, "InitSecurityInterfaceW"); DWORD *tab = isi ? (DWORD *)isi() : NULL; T_QSP qsp = tab ? (T_QSP)(ULONG_PTR)tab[17] : NULL; void *info = NULL; LONG e;
        isi = (T_ISI)GetProcAddress(kx, "InitSecurityInterfaceA"); info = NULL; { DWORD *ta = isi ? (DWORD *)isi() : NULL; CHECK(ta && ta[0] == 1, "InitSecurityInterfaceA: table version 1, the only one Windows 98's RPCRT4 takes (%lu)", ta ? ta[0] : 0); } e = qsp ? qsp(L"NTLM", &info) : -1; CHECK(!e && info && ((WCHAR **)info)[3][0] == L'N' && ((WCHAR **)info)[3][3] == L'M', "NTLM known by its Unicode name (%08lx)", e); }
}

/* build 217: Windows 98's OLE32 answers both functions with STG_E_UNIMPLEMENTEDFUNCTION (stgex_ext.c; Office's check of 97-2003 files) */
/* Build 217: gdiplus.dll's readers for damaged pictures and four-ink JPEGs, and GDI32's kerning (PowerPoint and Publisher 2010).
 * Only with KernelEx-NG's own gdiplus.dll: Microsoft's hangs at the WMF. */
static void test_gdipic(void)
{
    typedef int (WINAPI *T_G)(); typedef DWORD (WINAPI *T_KP)(HDC, DWORD, void *); typedef DWORD (WINAPI *T_GP)(HDC, const char *, int, int, GCP_RESULTSA *, DWORD);
    static const BYTE jpg[] = {   /* 8x8 points of one color, behind the table of 64 eights */
        255,192,0,20,8,0,8,0,8,4,1,17,0,2,17,0,3,17,0,4,17,0,255,196,0,21,0,0,2,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,7,8,255,196,0,20,16,1,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,255,218,0,14,4,1,0,2,0,3,0,4,0,0,63,0,95,195,97,32,127,127,255,217
 };
    T_KP kpa = (T_KP)(void *)GetProcAddress(kx, "GetKerningPairsA"), kpw = (T_KP)(void *)GetProcAddress(kx, "GetKerningPairsW"); T_GP gcp = (T_GP)(void *)GetProcAddress(kx, "GetCharacterPlacementA");
    static const char *const face[3] = { "Arial", "Constantia", "Cambria" }; char a[MAX_PATH], got[64]; WCHAR w[MAX_PATH]; BYTE b[512], *f; DWORD n, i, tok = 0, px; HDC dc; HFONT h, old; SIZE s, s2; HANDLE fh; HMODULE g = NULL;
    T_G start, load, draw, scan, gfx, pixel, disp, delg, gw; UINT k; BOOL ours = FALSE;
    LOG("[gdiplus.dll: damaged pictures, CMYK; kerning]\n");
    CHECK(kpa && kpw && gcp, "exports"); if (!kpa || !kpw || !gcp) return;
    dc = CreateCompatibleDC(NULL);
    for (k = 0; k < 3; k++) {
        int dx[8], sum; GCP_RESULTSA r; DWORD pairs, r1, r2;
        h = CreateFontA(-40, 0, 0, 0, 400, k == 2, 0, 0, 0, 0, 0, 0, 0, face[k]); old = (HFONT)SelectObject(dc, h); GetTextFaceA(dc, sizeof(got), got);
        if (lstrcmpiA(got, face[k])) LOG("    no font %s\n", face[k]);
        else {
            s.cx = s2.cx = 0; GetTextExtentPoint32A(dc, "A", 1, &s);
            pairs = kpa(dc, 0, NULL); r1 = kpa(dc, 5, NULL); r2 = kpw(dc, 5, NULL);
            CHECK(pairs && r1 == pairs && r2, "%s: GetKerningPairs with a number but no place counts (%lu, %lu, %lu)", got, pairs, r1, r2);
            memset(&r, 0, sizeof(r)); r.lStructSize = sizeof(r); r.lpDx = dx; r.nGlyphs = 8; n = gcp(dc, "AVo", 3, 0, &r, GCP_USEKERNING); sum = n ? dx[0] + dx[1] + dx[2] : 0;
            CHECK(n && r.nGlyphs == 3 && LOWORD(n) == sum && dx[0] > 0 && dx[0] < s.cx, "%s: GetCharacterPlacement with kerning (%08lx, %d: %d %d %d, A alone %ld)", got, n, r.nGlyphs, dx[0], dx[1], dx[2], s.cx);
            GetTextExtentPoint32A(dc, "A", 1, &s2); CHECK(s.cx && s.cx == s2.cx, "%s: the font still works (%ld, %ld)", got, s.cx, s2.cx);
        }
        SelectObject(dc, old); DeleteObject(h);
    }
    DeleteDC(dc);
    GetSystemDirectoryA(a, MAX_PATH - 20); lstrcatA(a, "\\GDIPLUS.DLL");
    if ((fh = CreateFileA(a, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL)) != INVALID_HANDLE_VALUE) {
        static const char mark[] = "KernelEx-NG gdiplus"; DWORD size = GetFileSize(fh, NULL);
        if (size < 0x1000000 && (f = (BYTE *)HeapAlloc(GetProcessHeap(), 0, size))) {
            if (ReadFile(fh, f, size, &n, NULL)) for (i = 0; !ours && i + sizeof(mark) <= n; i++) ours = f[i] == 'K' && !memcmp(f + i, mark, sizeof(mark) - 2);
            HeapFree(GetProcessHeap(), 0, f);
        }
        CloseHandle(fh);
    }
    /* with .NET 2.0 installed the loader hands out Microsoft's from its folder even for this path (loader_ext.c, gdiplus_pick) */
    if (ours && (g = LoadLibraryA(a))) { char m[MAX_PATH]; m[0] = 0; GetModuleFileNameA(g, m, MAX_PATH); if (lstrcmpiA(m, a)) { FreeLibrary(g); lstrcpyA(a, m[0] ? m : "gdiplus.dll"); ours = FALSE; } }
    if (!ours || !g) { LOG("    skipped: %s is not KernelEx-NG's\n", a); return; }
    start = (T_G)(void *)GetProcAddress(g, "GdiplusStartup"); load = (T_G)(void *)GetProcAddress(g, "GdipLoadImageFromFile"); draw = (T_G)(void *)GetProcAddress(g, "GdipDrawImageRectI");
    scan = (T_G)(void *)GetProcAddress(g, "GdipCreateBitmapFromScan0"); gfx = (T_G)(void *)GetProcAddress(g, "GdipGetImageGraphicsContext"); pixel = (T_G)(void *)GetProcAddress(g, "GdipBitmapGetPixel");
    disp = (T_G)(void *)GetProcAddress(g, "GdipDisposeImage"); delg = (T_G)(void *)GetProcAddress(g, "GdipDeleteGraphics"); gw = (T_G)(void *)GetProcAddress(g, "GdipGetImageWidth");
    { DWORD in[4] = { 1, 0, 0, 0 }; i = start(&tok, in, NULL); } CHECK(!i, "GdiplusStartup (%lu)", i); if (i) return;
    GetTempPathA(MAX_PATH - 20, a); lstrcatA(a, "KXPIC.TMP"); MultiByteToWideChar(0, 0, a, -1, w, MAX_PATH);
    for (k = 0; k < 8; k++) {
        void *im = NULL, *bm = NULL, *gr = NULL; int st, dr = -1; DWORD want = 0, len = 0, at = 0; UINT wide = 0;
        memset(b, 0, sizeof(b));
        if (k < 2) {                                                             /* BMP, 2x2 points: a padding byte is missing; the last point, too */
            static const BYTE bmp[] = { 'B','M',70,0,0,0,0,0,0,0,54,0,0,0,40,0,0,0,2,0,0,0,2,0,0,0,1,0,24 };
            memcpy(b, bmp, sizeof(bmp)); for (i = 54; i < 70; i++) b[i] = (BYTE)i; len = k ? 66 : 69;
        } else if (k == 2) {                                                     /* CMYK */
            b[0] = 0xFF; b[1] = 0xD8; b[2] = 0xFF; b[3] = 0xDB; b[5] = 67; memset(b + 7, 8, 64); memcpy(b + 71, jpg, sizeof(jpg)); len = 71 + sizeof(jpg);
        } else if (k < 5) {                                                      /* EMF: a second record of size 1; of an unknown kind */
            HDC md = CreateEnhMetaFileA(NULL, NULL, NULL, NULL); HBRUSH br = CreateSolidBrush(0x0000FF); RECT rc = { 0, 0, 100, 100 }; HENHMETAFILE em;
            SetBkMode(md, TRANSPARENT); FillRect(md, &rc, br); em = CloseEnhMetaFile(md); DeleteObject(br); len = GetEnhMetaFileBits(em, sizeof(b), b); DeleteEnhMetaFile(em);
            at = *(DWORD *)(b + 4); if (at < sizeof(b) - 8) { if (k == 3) *(DWORD *)(b + at + 4) = 1; else *(DWORD *)(b + at) = 0x4006; }
        } else {                                                                 /* WMF: a record of size 0; the same without the fault; a function that does not exist */
            static const BYTE wmf[] = { 0xD7,0xCD,0xC6,0x9A,0,0,0,0,0,0,100,0,100,0,96,0,0,0,0,0,0,0, 1,0,9,0,0,3,24,0,0,0,0,0,7,0,0,0,0,0,
                5,0,0,0,0x0B,2,0,0,0,0, 7,0,0,0,0x1B,4,50,0,50,0,0,0,0,0, 3,0,0,0,0,0 };
            WORD sum = 0; memcpy(b, wmf, sizeof(wmf)); for (i = 0; i < 20; i += 2) sum ^= *(WORD *)(b + i); *(WORD *)(b + 20) = sum; if (k == 5) b[50] = 0; if (k == 7) b[44] = b[45] = 0xFF; len = sizeof(wmf);
        }
        fh = CreateFileA(a, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(fh, b, len, &n, NULL); CloseHandle(fh);
        st = load(w, &im); if (!st) gw(im, &wide); px = 0;
        if (k < 3) {
            if (!st) pixel(im, 1, 0, &px); want = k == 0 ? 0xFF434241 : k == 1 ? 0xFF000000 : 0xFF003A79;
            CHECK(!st && px == want, "%s (%d, %08lx, %08lx expected)", k == 0 ? "BMP without its last padding byte" : k == 1 ? "BMP without its last point: that one is black" : "CMYK JPEG", st, px, want);
        } else if (!st) {
            scan(20, 20, 0, 0x26200A, NULL, &bm); gfx(bm, &gr); dr = draw(gr, im, 0, 0, 20, 20); if (gr) delg(gr); if (bm) disp(bm);
            CHECK(k == 3 ? dr == 1 : !dr, "%s metafile, %s: drawn (%d)", k < 5 ? "enhanced" : "Windows", k == 3 ? "a record of size 1" : k == 4 ? "an unknown record" : k == 5 ? "a record of size 0" : k == 6 ? "in order" : "function FFFF", dr);
        } else CHECK(0, "metafile %u loads (%d)", k, st);
        if (im) disp(im);
    }
    for (k = 0; k < 2; k++) {   /* WMF as Windows records it: 16x16 points in two bands of 8 rows, red below and blue above; the last bytes missing */
        static const BYTE place[22] = { 0xD7,0xCD,0xC6,0x9A,0,0,0,0,0,0,16,0,16,0,96,0,0,0,0,0 }; static BYTE big[4000]; struct { BITMAPINFOHEADER h; } bi; static BYTE pt[16 * 48];
        HDC md = CreateMetaFileA(NULL); HMETAFILE mf; void *im = NULL, *bm = NULL, *gr = NULL; int st, dr = -1; DWORD up = 0, down = 0; WORD sum = 0; UINT y;
        memset(&bi, 0, sizeof(bi)); bi.h.biSize = 40; bi.h.biWidth = bi.h.biHeight = 16; bi.h.biPlanes = 1; bi.h.biBitCount = 24;
        for (i = 0; i < sizeof(pt); i++) pt[i] = (i < 8 * 48 ? i % 3 == 2 : i % 3 == 0) ? 0xFF : 0;
        SetMapMode(md, MM_ANISOTROPIC); SetWindowOrgEx(md, 0, 0, NULL); SetWindowExtEx(md, 16, 16, NULL);
        if (k) StretchDIBits(md, 0, 0, 16, 16, 0, 0, 16, 16, pt, (BITMAPINFO *)&bi, DIB_RGB_COLORS, SRCCOPY);
        else for (y = 0; y < 16; y += 8) SetDIBitsToDevice(md, 0, 0, 16, 16, 0, 0, y, 8, pt + y * 48, (BITMAPINFO *)&bi, DIB_RGB_COLORS);
        mf = CloseMetaFile(md); memcpy(big, place, 22); for (i = 0; i < 20; i += 2) sum ^= *(WORD *)(big + i); *(WORD *)(big + 20) = sum;
        n = GetMetaFileBitsEx(mf, sizeof(big) - 22, big + 22); DeleteMetaFile(mf);
        if (k && n > 18) {                                                       /* the picture's record gets two bytes less */
            for (i = 18; i + 6 < n && *(WORD *)(big + 22 + i + 4) != 0xF43; i += *(DWORD *)(big + 22 + i) * 2) if (*(DWORD *)(big + 22 + i) < 3) break;
            if (i + 6 < n && *(WORD *)(big + 22 + i + 4) == 0xF43) { DWORD z = *(DWORD *)(big + 22 + i) * 2; memmove(big + 22 + i + z - 2, big + 22 + i + z, n - i - z); --*(DWORD *)(big + 22 + i); --*(DWORD *)(big + 28); n -= 2; }
        }
        fh = CreateFileA(a, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(fh, big, n + 22, &i, NULL); CloseHandle(fh);
        st = load(w, &im);
        if (!st) { scan(20, 20, 0, 0x26200A, NULL, &bm); gfx(bm, &gr); dr = draw(gr, im, 0, 0, 20, 20); if (gr) delg(gr); pixel(bm, 10, 5, &up); pixel(bm, 10, 14, &down); if (bm) disp(bm); disp(im); }
        CHECK(!st && !dr && up == 0xFF0000FF && down == 0xFFFF0000, "Windows metafile, %s: blue above red (%d %d %08lx %08lx)", k ? "a picture two bytes short" : "a picture recorded in bands", st, dr, up, down);
    }
    {   /* a bitmap in plain memory (from 8 MB on): GdipGetDC gives the picture, not a filler colour, and takes back what is drawn; nothing of it is left */
        T_G gd = (T_G)(void *)GetProcAddress(g, "GdipGetDC"), rd = (T_G)(void *)GetProcAddress(g, "GdipReleaseDC"), sp = (T_G)(void *)GetProcAddress(g, "GdipBitmapSetPixel"); void *bm = NULL, *gr = NULL; HDC d; COLORREF seen = 0; DWORD c1 = 0, c2 = 0, bad = 0;
        if (gd && rd && sp && !scan(2200, 1100, 0, 0x22009, NULL, &bm) && !gfx(bm, &gr)) {
            sp(bm, 2100, 1090, 0xFF1040C0);
            for (i = 0; i < 40; i++) { d = NULL; if (gd(gr, &d) || !d) { bad++; continue; } if (GetPixel(d, 2100, 1090) != RGB(0x10, 0x40, 0xC0)) bad++; seen = GetPixel(d, 2100, 1090); SetPixel(d, 7 + i, 9, RGB(1, 2, 3)); if (rd(gr, d)) bad++; }
            pixel(bm, 7, 9, &c1); pixel(bm, 46, 9, &c2); delg(gr); disp(bm);
            CHECK(!bad && (c1 & 0xFFFFFF) == 0x010203 && (c2 & 0xFFFFFF) == 0x010203, "GdipGetDC of a bitmap of 2200 x 1100, 40 times (%lu wrong, %06lx, %08lx %08lx)", bad, seen, c1, c2);
        } else CHECK(0, "a bitmap of 2200 x 1100");
    }
    CHECK(HeapValidate(GetProcessHeap(), 0, NULL), "the heap is in order");
    DeleteFileA(a);
}

static void test_stgex(void)
{
    typedef HRESULT (WINAPI *T_X)(const WCHAR *, DWORD, DWORD, DWORD, void *, void *, const GUID *, void **);
    typedef HRESULT (WINAPI *T_CS)(void *, const WCHAR *, DWORD, DWORD, DWORD, void **); typedef HRESULT (WINAPI *T_OS)(void *, const WCHAR *, void *, DWORD, DWORD, void **);
    typedef HRESULT (WINAPI *T_RW)(void *, void *, ULONG, ULONG *); typedef ULONG (WINAPI *T_R)(void *); typedef HRESULT (WINAPI *T_CM)(void *, DWORD);
    static const GUID istg = { 0x0B, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } }, ipss = { 0x13A, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    struct { USHORT v, r; ULONG sec; const WCHAR *t; } op = { 1, 0, 0, NULL };
    T_X op_ = (T_X)GetProcAddress(kx, "StgOpenStorageEx"), mk = (T_X)GetProcAddress(kx, "StgCreateStorageEx"); char a[MAX_PATH], b[16]; WCHAR w[MAX_PATH], x[MAX_PATH]; void *s = NULL, *t = NULL; ULONG n; HRESULT r, r1; HANDLE h; HMODULE ole = LoadLibraryA("OLE32.DLL");
#define VT(o, i, T) ((T)(*(void ***)(o))[i])
    LOG("[StgOpenStorageEx, StgCreateStorageEx]\n"); CHECK(op_ && mk && ole, "exports"); if (!op_ || !mk) return;
    GetTempPathA(MAX_PATH - 20, a); lstrcatA(a, "KXSTG.DOC"); MultiByteToWideChar(0, 0, a, -1, w, MAX_PATH); lstrcatA(a, "X"); MultiByteToWideChar(0, 0, a, -1, x, MAX_PATH);
    r = mk(w, 0x1012 /* CREATE | READWRITE | EXCLUSIVE */, 5, 0, &op, NULL, &istg, &s); CHECK(!r && s, "a new compound file (%08lx)", r); if (r || !s) return;
    r = VT(s, 3, T_CS)(s, L"Data", 0x1012, 0, 0, &t); if (!r) { VT(t, 4, T_RW)(t, "0123456789", 10, &n); VT(t, 2, T_R)(t); } VT(s, 9, T_CM)(s, 0); VT(s, 2, T_R)(s); s = t = NULL;
    r1 = op_(w, 0x40000 /* PRIORITY */, 5, 0, &op, NULL, &istg, &s); CHECK(!r && !r1 && s && op.sec == 512, "opened as Office's file check does: priority mode, options (%08lx, stream made %08lx, sector %lu)", r1, r, op.sec);
    if (s) { memset(b, 0, sizeof b); r = VT(s, 4, T_OS)(s, L"Data", NULL, 0x10, 0, &t); if (!r) { VT(t, 3, T_RW)(t, b, 15, &n); VT(t, 2, T_R)(t); } VT(s, 2, T_R)(s); CHECK(!r && n == 10 && !memcmp(b, "0123456789", 11), "its stream reads back (%08lx, %lu bytes)", r, n); } s = NULL;
    r = op_(w, 0x20, 4 /* ANY */, 0, NULL, NULL, &ipss, &s); CHECK(!r && s, "STGFMT_ANY, IPropertySetStorage (%08lx)", r); if (s) VT(s, 2, T_R)(s); s = NULL;
    r = op_(w, 0x20, 3 /* FILE */, 0, NULL, NULL, &ipss, &s); CHECK(r < 0 && !s, "STGFMT_FILE needs NTFS (%08lx)", r);
    h = CreateFileA(a, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, "not a compound file", 19, &n, NULL); CloseHandle(h);
    s = NULL; r = op_(x, 0x40000, 5, 0, NULL, NULL, &istg, &s); CHECK(r == (HRESULT)0x80030050L && !s, "a file that is none is refused (%08lx)", r);
    r = op_(L"C:\\KXNONE\\X.DOC", 0x20, 5, 0, NULL, NULL, &istg, &s); CHECK(r == (HRESULT)0x80030003L || r == (HRESULT)0x80030002L, "a missing one is reported missing (%08lx)", r);
    s = NULL; r = mk(NULL, 0x04011012 /* DELETEONRELEASE | TRANSACTED | CREATE | READWRITE | EXCLUSIVE */, 5, 0, NULL, NULL, &istg, &s); CHECK(!r && s, "a scratch file without a name (%08lx)", r);
    if (s) { r = VT(s, 3, T_CS)(s, L"Data", 0x1012, 0, 0, &t); CHECK(!r, "it takes a stream (%08lx)", r); if (!r) VT(t, 2, T_R)(t); VT(s, 2, T_R)(s); }
    op.sec = 4096; s = NULL; r = mk(NULL, 0x04001012, 5, 0, &op, NULL, &istg, &s); CHECK(!r && s, "the same asked for with 4096-byte sectors (%08lx)", r); if (s) VT(s, 2, T_R)(s);
    s = NULL; r = mk(w, 0x1012, 5, 0, &op, NULL, &istg, &s); if (s) VT(s, 2, T_R)(s); s = NULL; r1 = op_(w, 0x20, 5, 0, NULL, NULL, &istg, &s); if (s) VT(s, 2, T_R)(s); CHECK(!r && !r1, "a named one with 4096-byte sectors, opened again (%08lx, %08lx)", r, r1);
    /* STGM_SIMPLE must be refused: PowerPoint 2010 then makes a normal file; with a simple one it could not save .ppt */
    s = NULL; r = mk(w, 0x08001012 /* SIMPLE | CREATE | READWRITE | EXCLUSIVE */, 5, 0, NULL, NULL, &istg, &s); CHECK(r == (HRESULT)0x800300FFL && !s, "simple mode is refused (%08lx)", r);
    s = NULL; r = op_(w, 0x20, 5, 0, NULL, NULL, &istg, &s); if (s) VT(s, 2, T_R)(s); CHECK(!r, "and the file that was there is still a compound file (%08lx)", r);
    DeleteFileA(a); a[lstrlenA(a) - 1] = 0; DeleteFileA(a);
#undef VT
}

/* build 217: userenv.dll's CreateEnvironmentBlock only returned FALSE (Office 2010's Protected View starts its process with such a block) */
static void test_envblock(void)
{
    typedef BOOL (WINAPI *T_C)(LPVOID *, HANDLE, BOOL); typedef BOOL (WINAPI *T_D)(LPVOID);
    HMODULE u; char d[MAX_PATH], a[2048]; WCHAR *e = NULL, *p; const WCHAR *last = NULL; T_C mk; T_D rm; int n = 0, own = 0, root = 0, sorted = 1; BOOL r;
    LOG("[CreateEnvironmentBlock]\n");
    GetWindowsDirectoryA(d, sizeof d - 24); lstrcatA(d, "\\KERNELEX\\USERENV.DLL");
    u = LoadLibraryA(d); CHECK(u != NULL, "KernelEx's userenv.dll"); if (!u) return;
    mk = (T_C)GetProcAddress(u, "CreateEnvironmentBlock"); rm = (T_D)GetProcAddress(u, "DestroyEnvironmentBlock");
    SetEnvironmentVariableA("KXENVTEST", "a value");
    r = mk((void **)&e, NULL, TRUE); CHECK(r && e, "a block is made (err %lu)", GetLastError()); if (!r || !e) return;
    for (p = e; *p; p += lstrlenW(p) + 1, n++) {
        WideCharToMultiByte(CP_ACP, 0, p, -1, a, sizeof a, NULL, NULL); if (!lstrcmpA(a, "KXENVTEST=a value")) own++; if (!strnicmp(a, "SystemRoot=", 11)) root++;
        if (last && (last[0] & 0x5F) > (p[0] & 0x5F) && last[0] >= 'A' && p[0] >= 'A') sorted = 0;
        last = p; }
    CHECK(own == 1 && root == 1 && sorted, "%d variables: ours %d times, SystemRoot %d times, sorted %d", n, own, root, sorted);
    CHECK(rm(e), "and freed"); SetEnvironmentVariableA("KXENVTEST", NULL); FreeLibrary(u);
}

/* build 217: a style set on another process' window (xwnd_ext.c). The owner is a second kextest: "kx" passes unknown messages on to kexnt's
 * DefWindowProc, "drop" does not, "native" is a copy of KEXTEST.EXE that the gate takes for a Windows 98 program. */
#define XU_COUNT (WM_USER + 5)   /* style messages seen */
#define XU_BUSY  (WM_USER + 6)   /* wParam ms without serving messages */
#define XU_RELAY (WM_USER + 7)   /* wParam: our request is first told to this window (XU_NEST), then passed on */
#define XU_NEST  (WM_USER + 8)   /* sets lParam's style to g_xstyle2 */
#define XU_PEER  (WM_USER + 9)   /* sets wParam's style lParam times */
#define XU_REG   (WM_USER + 10)  /* registered messages seen */
#define XU_RES   (WM_USER + 11)  /* result of XU_PEER: 0 = still at it, else 1 + failures | longest call (ms) << 16 */
static int kx_xparent;
static LRESULT (WINAPI *g_xdef)(HWND, UINT, WPARAM, LPARAM); static LONG (WINAPI *g_xswl)(HWND, int, LONG);
static int g_xst, g_xdrop, g_xreg, g_xnest; static HWND g_xrelay; static LONG g_xstyle2, g_xnestold, g_xres;
static LRESULT CALLBACK xwnd_proc(HWND w, UINT m, WPARAM a, LPARAM b)
{
    if (m == WM_STYLECHANGING || m == WM_STYLECHANGED) g_xst++;
    if (m >= 0xC000) g_xreg++;
    if (m == XU_COUNT) return g_xst;
    if (m == XU_REG) return g_xreg;
    if (m == XU_BUSY) { Sleep((DWORD)a); return 1; }
    if (m == XU_RELAY) { g_xrelay = (HWND)a; return 1; }
    if (m == XU_RES) return g_xres;
    if (m == XU_NEST) { g_xnest++; g_xnestold = g_xswl((HWND)b, GWL_STYLE, g_xstyle2); return 1; }
    if (m == XU_PEER) {
        LONG st = GetWindowLongA((HWND)a, GWL_STYLE), v; DWORD t, mx = 0; int i, bad = 0;
        for (i = 0; i < (int)b; i++) { v = st ^ (i & 1 ? 0 : WS_THICKFRAME); t = GetTickCount(); g_xswl((HWND)a, GWL_STYLE, v); t = GetTickCount() - t; if (t > mx) mx = t; if (GetWindowLongA((HWND)a, GWL_STYLE) != v) bad++; }
        g_xres = (1 + bad) | (LONG)(mx << 16); return 1; }
    if (g_xdrop && m >= 0xC000) return 0;
    if (g_xrelay && m >= 0xC000) { HWND r = g_xrelay; g_xrelay = NULL; SendMessageA(r, XU_NEST, 0, (LPARAM)FindWindowA("KXTESTX3", NULL)); }
    if (m == WM_DESTROY && !kx_xparent) PostQuitMessage(0);
    return g_xdef(w, m, a, b);
}
static DWORD WINAPI xwnd_flood(void *w) { return (DWORD)g_xswl((HWND)w, GWL_EXSTYLE, 0); }
/* xwndchild CLASS how | xwndchild setflood HWND (64 calls at once, then waits to be ended) | xwndchild set HWND (exit code: 100 + error if refused, 1 = changed, 2 = neither); setc and "core": with the installed kexnt */
static int xwnd_child(const char *cls, const char *how)
{
    WNDCLASSA c; MSG m; char p[MAX_PATH], *s;
    g_xdef = DefWindowProcA; g_xswl = SetWindowLongA; g_xdrop = how[0] == 'd';
    if (how[0] != 'd' && how[0] != 'n' && how[0] != 'c' && strcmp(cls, "setc")) {   /* low integrity: the installed kexnt - in the copy kextest loads, Windows' functions are kexnt's too and the sandbox refuses it the tables */
         GetModuleFileNameA(NULL, p, MAX_PATH - 12); if ((s = strrchr(p, '\\'))) strcpy(s + 1, "kexnt.dll");
        if (!(kx = LoadLibraryA(p)) || !(g_xdef = (void *)GetProcAddress(kx, "DefWindowProcA")) || !(g_xswl = (void *)GetProcAddress(kx, "SetWindowLongA"))) return 90; }
    if (!strncmp(cls, "set", 3)) {
        HWND w = (HWND)(ULONG_PTR)strtoul(how, NULL, 16); LONG st = GetWindowLongA(w, GWL_STYLE), r; DWORD e;
        if (!strcmp(cls, "setflood")) { int i; for (i = 0; i < 64; i++) CloseHandle(CreateThread(NULL, 0, xwnd_flood, w, 0, &e)); Sleep(20000); return 0; }
        SetLastError(0); r = g_xswl(w, GWL_STYLE, st ^ WS_THICKFRAME); e = GetLastError();
        return GetWindowLongA(w, GWL_STYLE) != st ? 1 : !r && e ? 100 + (int)e : 2;
    }
    memset(&c, 0, sizeof c); c.lpfnWndProc = xwnd_proc; c.hInstance = GetModuleHandleA(NULL); c.lpszClassName = cls; c.cbWndExtra = 8; RegisterClassA(&c);
    if (!CreateWindowExA(0, cls, "x", WS_OVERLAPPED | WS_CLIPSIBLINGS | WS_CLIPCHILDREN, 0, 0, 50, 50, NULL, NULL, c.hInstance, NULL)) return 91;
    while (GetMessageA(&m, NULL, 0, 0) > 0) DispatchMessageA(&m);
    return 0;
}
static HWND xwnd_start(const char *exe, const char *cls, const char *how, HANDLE tok, PROCESS_INFORMATION *pi)
{
    char cl[MAX_PATH + 64]; STARTUPINFOA si; HWND w = NULL; int i; BOOL ok;
    memset(pi, 0, sizeof *pi); memset(&si, 0, sizeof si); si.cb = sizeof si; sprintf(cl, "\"%s\" xwndchild %s %s", exe, cls, how);
    ok = tok ? CreateProcessAsUserA(tok, NULL, cl, NULL, NULL, FALSE, 0, NULL, NULL, &si, pi) : CreateProcessA(NULL, cl, NULL, NULL, FALSE, 0, NULL, NULL, &si, pi);
    if (!ok) { LOG("    %s does not start (%lu)\n", cl, GetLastError()); return NULL; }
    if (strncmp(cls, "set", 3)) for (i = 0; i < 100 && !w; i++) { Sleep(100); w = FindWindowA(cls, NULL); }
    return w;
}
static void xwnd_pump(DWORD ms) { MSG m; DWORD t = GetTickCount(); do { while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m); Sleep(10); } while (GetTickCount() - t < ms); }
static int xwnd_end(HWND w, PROCESS_INFORMATION *pi)
{
    DWORD ex = 99, t = GetTickCount();
    if (w) PostMessageA(w, WM_CLOSE, 0, 0);
    if (!pi->hProcess) return 98;
    while (WaitForSingleObject(pi->hProcess, 0) && GetTickCount() - t < 15000) xwnd_pump(50);
    if (WaitForSingleObject(pi->hProcess, 0)) TerminateProcess(pi->hProcess, 97);
    GetExitCodeProcess(pi->hProcess, &ex); CloseHandle(pi->hThread); CloseHandle(pi->hProcess); return (int)ex;
}
/* a copy of ourselves without the export that makes the gate count KEXTEST as a modern program */
static BOOL xwnd_native(const char *me, char *out)
{
    static const char mark[] = "KexNG_ModernProcess"; HANDLE h; DWORD n, k, i; char *b; BOOL found = FALSE;
    GetTempPathA(MAX_PATH - 20, out); lstrcatA(out, "KXNATIVE.EXE");
    h = CreateFileA(me, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL); if (h == INVALID_HANDLE_VALUE) return FALSE;
    n = GetFileSize(h, NULL); b = (char *)malloc(n); if (!b || !ReadFile(h, b, n, &k, NULL) || k != n) { CloseHandle(h); free(b); return FALSE; } CloseHandle(h);
    for (i = 0; i + sizeof mark < n; i++) if (b[i] == 'K' && !memcmp(b + i, mark, sizeof mark)) { b[i + 6] = 'X'; found = TRUE; }
    h = CreateFileA(out, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); found = found && h != INVALID_HANDLE_VALUE && WriteFile(h, b, n, &k, NULL) && k == n;
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h); free(b); return found;
}
/* build 217: SHELL32 ordinal 165 takes a Unicode path on NT */
static void test_shcrdir(void)
{
    typedef int (WINAPI *T_CD)(HWND, const void *); T_CD f = (T_CD)GetProcAddress(kx, "SHCreateDirectory"); char t[MAX_PATH], a[MAX_PATH]; WCHAR w[MAX_PATH]; int r, r2; DWORD at;
    LOG("[SHCreateDirectory]\n"); CHECK(f != NULL, "export"); if (!f) return;
    GetTempPathA(200, t); sprintf(a, "%sKXSHC%lx\\one\\two", t, GetTickCount()); MultiByteToWideChar(CP_ACP, 0, a, -1, w, MAX_PATH);
    r = f(NULL, w); at = GetFileAttributesA(a); r2 = f(NULL, w);
    CHECK(r == 0 && at != INVALID_FILE_ATTRIBUTES && (at & FILE_ATTRIBUTE_DIRECTORY), "Unicode path makes the folders (%d, %08lx)", r, at);
    CHECK(r2 == ERROR_ALREADY_EXISTS, "a second time: ERROR_ALREADY_EXISTS (%d)", r2);
    strcat(a, "a"); r = f(NULL, a); CHECK(r == 0 && GetFileAttributesA(a) != INVALID_FILE_ATTRIBUTES, "ANSI path as before (%d)", r); RemoveDirectoryA(a);
    {   char old[MAX_PATH], *pg; DWORD op; GetCurrentDirectoryA(MAX_PATH, old); SetCurrentDirectoryA(t);
        r = f(NULL, "q\0zzzzzzzz\0\0"); at = GetFileAttributesA("q"); CHECK(r == 0 && at != INVALID_FILE_ATTRIBUTES, "a one-letter ANSI name stays ANSI (%d)", r); RemoveDirectoryA("q");
        pg = VirtualAlloc(NULL, 8192, MEM_COMMIT, PAGE_READWRITE); VirtualProtect(pg + 4096, 4096, PAGE_NOACCESS, &op); lstrcpyA(pg + 4094, "q");
        r = f(NULL, pg + 4094); at = GetFileAttributesA("q"); CHECK(r == 0 && at != INVALID_FILE_ATTRIBUTES, "and at the end of a page (%d)", r); RemoveDirectoryA("q"); VirtualFree(pg, 0, MEM_RELEASE);
        SetCurrentDirectoryA(old); }
    a[strlen(a) - 1] = 0; RemoveDirectoryA(a); *strrchr(a, '\\') = 0; RemoveDirectoryA(a); *strrchr(a, '\\') = 0; RemoveDirectoryA(a);
}
static void test_xwnd(void)
{
    typedef LONG (WINAPI *T_S)(HWND, int, LONG); T_S swa = (T_S)GetProcAddress(kx, "SetWindowLongA"), sww = (T_S)GetProcAddress(kx, "SetWindowLongW");
    char me[MAX_PATH], cl[MAX_PATH + 32]; PROCESS_INFORMATION p2, p3, p4, p5; WNDCLASSA wc; HWND w, w3, w4, mine; LONG st, r, r2; DWORD t; int i;
    LOG("[another process' window]\n"); CHECK(swa && sww, "exports"); if (!swa || !sww) return;
    GetModuleFileNameA(NULL, me, MAX_PATH);
    {   /* SetParent(w, HWND_MESSAGE) of a message-only window does not activate it */
        typedef HWND (WINAPI *T_CW)(DWORD, LPCSTR, LPCSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID); typedef HWND (WINAPI *T_SP)(HWND, HWND);
        T_CW cw = (T_CW)GetProcAddress(kx, "CreateWindowExA"); T_SP sp = (T_SP)GetProcAddress(kx, "SetParent"); HWND a, b, c, p1, p2, ac;
        a = CreateWindowExA(0, "STATIC", "a", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 80, 60, NULL, NULL, NULL, NULL);
        b = cw(0, "STATIC", "b", WS_CHILD | WS_VISIBLE, 0, 0, 10, 10, (HWND)-3, NULL, GetModuleHandleA(NULL), NULL);
        c = cw(0, "STATIC", "c", WS_CHILD | WS_VISIBLE, 0, 0, 10, 10, a, NULL, GetModuleHandleA(NULL), NULL);
        SetActiveWindow(a); p1 = sp(b, (HWND)-3); ac = GetActiveWindow(); p2 = sp(c, (HWND)-3);
        CHECK(a && b && p1 && ac == a, "SetParent(message-only window, HWND_MESSAGE) keeps the active window (%p, active %p of %p)", p1, ac, a);
        CHECK(c && p2 == a && !IsWindowVisible(c) && GetActiveWindow() == a, "SetParent(child, HWND_MESSAGE) hides it (%p)", p2);
        DestroyWindow(b); DestroyWindow(c); DestroyWindow(a);
    }
    g_xdef = (void *)GetProcAddress(kx, "DefWindowProcA"); g_xswl = swa;
    /* one owner: the style, and nothing else */
    w = xwnd_start(me, "KXTESTX2", "kx", NULL, &p2); CHECK(w != NULL, "the owner's window"); if (!w) return;
    st = GetWindowLongA(w, GWL_STYLE);
    r = sww(w, GWL_STYLE, (st & ~WS_OVERLAPPEDWINDOW) | WS_CHILD); r2 = GetWindowLongA(w, GWL_STYLE);
    CHECK(r == st && r2 == (LONG)((st & ~WS_OVERLAPPEDWINDOW) | WS_CHILD), "GWL_STYLE changed: old %08lx (was %08lx), now %08lx", r, st, r2);
    CHECK(SendMessageA(w, XU_COUNT, 0, 0) == 2, "the owner got WM_STYLECHANGING and WM_STYLECHANGED");
    swa(w, GWL_STYLE, st); r = swa(w, GWL_EXSTYLE, WS_EX_TOOLWINDOW); r2 = GetWindowLongA(w, GWL_EXSTYLE); CHECK(r2 & WS_EX_TOOLWINDOW, "GWL_EXSTYLE (%08lx, now %08lx)", r, r2);
    i = (int)SendMessageA(w, XU_REG, 0, 0);
    r = swa(w, GWL_USERDATA, 0x12345678); r2 = swa(w, 4, 0x23456789); CHECK(!r && !r2 && !GetWindowLongA(w, GWL_USERDATA) && !GetWindowLongA(w, 4), "user data and extra bytes: Windows 98's answer (%08lx, %08lx)", r, r2);
    r = swa(w, GWL_WNDPROC, 0x401000); r2 = swa(w, GWL_ID, 5); CHECK(!r && !r2 && SendMessageA(w, XU_REG, 0, 0) == i, "window procedure and id too; the owner is not asked");
    /* nested: the owner, asked, first sends us a message in which we set a third window's style */
    memset(&wc, 0, sizeof wc); wc.lpfnWndProc = xwnd_proc; wc.hInstance = GetModuleHandleA(NULL); wc.lpszClassName = "KXTESTX1"; RegisterClassA(&wc); kx_xparent = 1;
    mine = CreateWindowExA(0, "KXTESTX1", "x", WS_OVERLAPPED, 0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);
    w3 = xwnd_start(me, "KXTESTX3", "kx", NULL, &p3); CHECK(mine && w3, "two more windows");
    if (mine && w3) {
        LONG st3 = GetWindowLongA(w3, GWL_STYLE); int bad = 0, n = 0;
        g_xstyle2 = st3 ^ WS_THICKFRAME;
        for (i = 0; i < 8; i++) { g_xnest = 0; g_xnestold = 0; SendMessageA(w, XU_RELAY, (WPARAM)mine, 0); swa(w3, GWL_STYLE, st3); swa(w, GWL_STYLE, st);
            /* the relay served the call just made: arm it again for the one that counts */
            g_xnest = 0; swa(w3, GWL_STYLE, st3); SendMessageA(w, XU_RELAY, (WPARAM)mine, 0);
            r = swa(w, GWL_STYLE, st ^ WS_DLGFRAME); n += g_xnest;
            if (r != st || GetWindowLongA(w, GWL_STYLE) != (LONG)(st ^ WS_DLGFRAME) || g_xnestold != st3 || GetWindowLongA(w3, GWL_STYLE) != g_xstyle2) bad++; }
        CHECK(n == 8 && !bad, "a call inside a call: each window gets its own style and each caller its own old value (%d inner calls, %d of 8 wrong)", n, bad);
        /* mutual: two processes set each other's window at the same time */
        PostMessageA(w, XU_PEER, (WPARAM)w3, 200); PostMessageA(w3, XU_PEER, (WPARAM)w, 200); t = GetTickCount();
        for (r = r2 = 0; (!r || !r2) && GetTickCount() - t < 60000; ) { xwnd_pump(50); r = (LONG)SendMessageA(w, XU_RES, 0, 0); r2 = (LONG)SendMessageA(w3, XU_RES, 0, 0); }
        CHECK((r & 0xFFFF) == 1 && (r2 & 0xFFFF) == 1, "two processes setting each other's window, 200 calls each: %lu ms, failed %ld and %ld, longest %ld and %ld ms", GetTickCount() - t, (r & 0xFFFF) - 1, (r2 & 0xFFFF) - 1, r >> 16, r2 >> 16);
        /* an owner that serves no messages: bounded, and what comes too late changes nothing */
        st = GetWindowLongA(w, GWL_STYLE); st3 = GetWindowLongA(w3, GWL_STYLE);
        PostMessageA(w, XU_BUSY, 5000, 0); Sleep(200); t = GetTickCount(); r = swa(w, GWL_STYLE, st ^ WS_THICKFRAME); t = GetTickCount() - t;
        CHECK(!r && t < 4000, "an owner that hangs: Windows 98's answer after %lu ms (%08lx)", t, r);
        t = GetTickCount(); r = swa(w3, GWL_STYLE, st3 ^ WS_THICKFRAME); t = GetTickCount() - t;
        CHECK(r == st3 && GetWindowLongA(w3, GWL_STYLE) == (LONG)(st3 ^ WS_THICKFRAME) && t < 500, "meanwhile another window is not held up (%lu ms)", t);
        SendMessageA(w, XU_COUNT, 0, 0); xwnd_pump(300);
        CHECK(GetWindowLongA(w, GWL_STYLE) == st && GetWindowLongA(w3, GWL_STYLE) == (LONG)(st3 ^ WS_THICKFRAME), "the late owner changes nothing");
        for (i = r2 = 0; i < 200; i++) { LONG v = st ^ (i & 1 ? 0 : WS_THICKFRAME); swa(w, GWL_STYLE, v); if (GetWindowLongA(w, GWL_STYLE) != v) r2++; }
        CHECK(!r2, "200 more calls, more than the table has slots (%ld wrong)", r2);
    }
    if (w && w3) {   /* 64 callers wait for a busy owner: the table is full; ended, their slots serve again */
        LONG st3 = GetWindowLongA(w3, GWL_STYLE); char h[16]; DWORD t2;
        PostMessageA(w, XU_BUSY, 4000, 0); Sleep(100); sprintf(h, "%lx", (unsigned long)(ULONG_PTR)w); xwnd_start(me, "setflood", h, NULL, &p4); Sleep(1500);
        t = GetTickCount(); r = swa(w3, GWL_STYLE, st3 ^ WS_THICKFRAME); t = GetTickCount() - t; r2 = GetWindowLongA(w3, GWL_STYLE);
        CHECK(!r && r2 == st3 && t < 1000, "every slot taken: Windows 98's answer (%08lx, %lu ms)", r, t);
        TerminateProcess(p4.hProcess, 0); WaitForSingleObject(p4.hProcess, 3000); CloseHandle(p4.hThread); CloseHandle(p4.hProcess);
        t2 = GetTickCount(); r = swa(w3, GWL_STYLE, st3 ^ WS_THICKFRAME); t2 = GetTickCount() - t2;
        CHECK(r == st3 && GetWindowLongA(w3, GWL_STYLE) == (LONG)(st3 ^ WS_THICKFRAME), "their process ended: the slots are taken back (%08lx, %lu ms)", r, t2);
        SendMessageA(w, XU_COUNT, 0, 0);
    }
    /* owners that are not to be asked, or do not answer */
    w4 = xwnd_start(me, "KXTESTX4", "drop", NULL, &p4); st = GetWindowLongA(w4, GWL_STYLE); r = swa(w4, GWL_STYLE, st ^ WS_THICKFRAME);
    CHECK(w4 && !r && GetWindowLongA(w4, GWL_STYLE) == st, "an owner that drops unknown messages: Windows 98's answer (%08lx)", r); xwnd_end(w4, &p4);
    if (xwnd_native(me, cl)) {
        w4 = xwnd_start(cl, "KXTESTX5", "native", NULL, &p4); st = GetWindowLongA(w4, GWL_STYLE); i = (int)SendMessageA(w4, XU_REG, 0, 0); r = swa(w4, GWL_STYLE, st ^ WS_THICKFRAME);
        CHECK(w4 && !r && GetWindowLongA(w4, GWL_STYLE) == st, "a Windows 98 program's window: Windows 98's answer (%08lx)", r);
        CHECK(w4 && SendMessageA(w4, XU_REG, 0, 0) == i, "and it is not sent anything"); xwnd_end(w4, &p4); DeleteFileA(cl);
    } else CHECK(0, "a copy without the KexNG_ModernProcess export");
    /* integrity: a low process may not, a medium one may change a low one's (Protected View) */
    {   HANDLE tk = NULL, low = NULL; PSID sid = NULL; TOKEN_MANDATORY_LABEL l; BYTE b[64]; DWORD len = 0; char h[16]; int ex; BOOL real = FALSE;
        OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &tk); DuplicateTokenEx(tk, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &low); ConvertStringSidToSidA("S-1-16-4096", &sid);
        l.Label.Sid = sid; l.Label.Attributes = SE_GROUP_INTEGRITY; SetTokenInformation(low, TokenIntegrityLevel, &l, sizeof l + GetLengthSid(sid));
        if (GetTokenInformation(low, TokenIntegrityLevel, b, sizeof b, &len)) real = *GetSidSubAuthority(((TOKEN_MANDATORY_LABEL *)b)->Label.Sid, 0) == 0x1000;
        sprintf(h, "%lx", (unsigned long)(ULONG_PTR)w); xwnd_start(me, "set", h, NULL, &p4); ex = xwnd_end(NULL, &p4); CHECK(ex == 1, "a process like ours changes the style (%d)", ex);
        xwnd_start(me, "setc", h, low, &p4); ex = xwnd_end(NULL, &p4);
        if (real) CHECK(ex == 100 + ERROR_ACCESS_DENIED, "a process of low integrity: ERROR_ACCESS_DENIED (%d)", ex); else LOG("    SandboxEnforce=0, no integrity levels: %d\n", ex);
        w4 = xwnd_start(me, "KXTESTX6", "core", low, &p4); st = GetWindowLongA(w4, GWL_STYLE); r = SetWindowLongA(w4, GWL_STYLE, st ^ WS_THICKFRAME);
        CHECK(w4 && r == st && GetWindowLongA(w4, GWL_STYLE) == (LONG)(st ^ WS_THICKFRAME), "the window of a low process is changed by ours (%08lx of %08lx)", r, st);
        if (w4) { sprintf(h, "%lx", (unsigned long)(ULONG_PTR)w4); xwnd_start(me, "setc", h, low, &p5); ex = xwnd_end(NULL, &p5); CHECK(ex == 1, "and by another low one (%d)", ex); }
        xwnd_end(w4, &p4); LocalFree(sid); CloseHandle(low); CloseHandle(tk);
    }
    if (mine) DestroyWindow(mine); xwnd_end(w3, &p3); xwnd_end(w, &p2); kx_xparent = 0;
}

/* build 217: KEXOLEDB.DLL (oledb/kexoledb.c), the proxies of the OLE DB 2.5 row interfaces Windows 98's MDAC lacks: a made-up row
 * object lives in a second apartment, this thread reads and changes its columns through the marshalled interface */
#include <oledb.h>
#include <oledberr.h>
static const GUID g_iid_row = { 0x0C733AB4, 0x2A1C, 0x11CE, { 0xAD, 0xE5, 0, 0xAA, 0, 0x44, 0x77, 0x3D } }, g_iid_rowchg = { 0x0C733AB5, 0x2A1C, 0x11CE, { 0xAD, 0xE5, 0, 0xAA, 0, 0x44, 0x77, 0x3D } };
static LONG g_ow_i4 = 1234; static WCHAR g_ow_w[32] = L"old"; static int g_ow_calls; static DWORD g_ow_tid; static IStream *g_ow_stm; static HANDLE g_ow_ev;
static HRESULT WINAPI ow_qi(IRowChange *t, REFIID r, void **o)
{
    extern const void *const g_ow_objs[2];
    if (!memcmp(r, &g_iid_rowchg, 16)) *o = (void *)&g_ow_objs[1]; else if (!memcmp(r, &IID_IUnknown, 16) || !memcmp(r, &g_iid_row, 16)) *o = (void *)&g_ow_objs[0]; else { *o = NULL; return E_NOINTERFACE; }
    return S_OK;
}
static ULONG WINAPI ow_ref(IRowChange *t) { return 2; }
/* an object that says it is a rowset: a rowset that exists already cannot travel */
static HRESULT WINAPI owr_qi(void *t, REFIID r, void **o) { static const GUID rs = { 0x0C733A7C, 0x2A1C, 0x11CE, { 0xAD, 0xE5, 0, 0xAA, 0, 0x44, 0x77, 0x3D } }; if (!memcmp(r, &IID_IUnknown, 16) || !memcmp(r, &rs, 16)) { *o = t; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI owr_ref(void *t) { return 2; }
static const void *const g_owr_v[] = { owr_qi, owr_ref, owr_ref, NULL, NULL, NULL, NULL, NULL }; static const void *const g_ow_rs = g_owr_v;
static DWORD g_ow_max, g_ow_len; static BYTE g_ow_sum;
static HRESULT WINAPI ow_getcols(IRow *t, DBORDINAL n, DBCOLUMNACCESS *c)
{
    ULONG i; int ok = 0; g_ow_calls++; g_ow_tid = GetCurrentThreadId();
    for (i = 0; i < n; i++, c++) {
        c->dwStatus = DBSTATUS_S_OK;
        if (c->columnid.eKind == DBKIND_PROPID && c->columnid.uName.ulPropid == 7 && c->wType == DBTYPE_I4) { *(LONG *)c->pData = g_ow_i4; c->cbDataLen = 4; }
        else if (c->columnid.eKind == DBKIND_NAME && c->columnid.uName.pwszName && !lstrcmpW(c->columnid.uName.pwszName, L"Title") && c->wType == DBTYPE_WSTR) {
            ULONG k = lstrlenW(g_ow_w) * 2; c->cbDataLen = k; if (k + 2 > c->cbMaxLen) { k = (c->cbMaxLen & ~1u) - 2; c->dwStatus = DBSTATUS_S_TRUNCATED; } memcpy(c->pData, g_ow_w, k); ((WCHAR *)c->pData)[k / 2] = 0; }
        else if (c->columnid.eKind == DBKIND_NAME && c->wType == DBTYPE_BSTR) { *(BSTR *)c->pData = ((BSTR (WINAPI *)(const WCHAR *))GetProcAddress(LoadLibraryA("OLEAUT32.DLL"), "SysAllocString"))(L"a basic string"); c->cbDataLen = 4; }
        else if (c->columnid.eKind == DBKIND_PROPID && c->columnid.uName.ulPropid == 8 && c->wType == DBTYPE_IUNKNOWN) {   /* a long column: a stream */
            IStream *st = NULL; ULONG k; LARGE_INTEGER z; z.QuadPart = 0; CreateStreamOnHGlobal(NULL, TRUE, &st); if (st) { st->lpVtbl->Write(st, "hello", 5, &k); st->lpVtbl->Seek(st, z, STREAM_SEEK_SET, NULL); } *(IStream **)c->pData = st; c->cbDataLen = 4; }
        else if (c->columnid.eKind == DBKIND_PROPID && c->columnid.uName.ulPropid == 9 && c->wType == DBTYPE_IUNKNOWN) { *(const void **)c->pData = &g_ow_rs; c->cbDataLen = 4; }
        else if (c->columnid.eKind == DBKIND_PROPID && c->columnid.uName.ulPropid == 10 && c->wType == DBTYPE_BYTES) { g_ow_max = c->cbMaxLen; memcpy(c->pData, "0123456789", 10); c->cbDataLen = 10; }
        else { c->dwStatus = DBSTATUS_E_DOESNOTEXIST; continue; }
        ok++;
    }
    return ok == (int)n ? S_OK : ok ? DB_S_ERRORSOCCURRED : DB_E_ERRORSOCCURRED;
}
static HRESULT WINAPI ow_src(IRow *t, REFIID r, IUnknown **o, HROW *h) { if (o) *o = NULL; if (h) *h = 0; return DB_E_NOSOURCEOBJECT; }
static HRESULT WINAPI ow_open(IRow *t, IUnknown *u, DBID *id, REFGUID g, DWORD f, REFIID r, IUnknown **o) { *o = NULL; return DB_E_NOTFOUND; }
static HRESULT WINAPI ow_setcols(IRowChange *t, DBORDINAL n, DBCOLUMNACCESS *c)
{
    ULONG i; g_ow_calls++;
    for (i = 0; i < n; i++, c++) { c->dwStatus = DBSTATUS_S_OK; if (c->wType == DBTYPE_I4) g_ow_i4 = *(LONG *)c->pData; else if (c->wType == DBTYPE_WSTR) { ULONG k = c->cbDataLen / 2; if (k > 31) k = 31; memcpy(g_ow_w, c->pData, k * 2); g_ow_w[k] = 0; g_ow_len = c->cbDataLen; g_ow_max = c->cbMaxLen; }
        else if (c->wType == DBTYPE_BYTES) { ULONG k; g_ow_len = c->cbDataLen; g_ow_max = c->cbMaxLen; for (g_ow_sum = 0, k = 0; k < c->cbDataLen; k++) g_ow_sum += ((BYTE *)c->pData)[k]; }
        else c->dwStatus = DBSTATUS_E_UNAVAILABLE; }
    return S_OK;
}
static const IRowVtbl g_ow_v = { (void *)ow_qi, (void *)ow_ref, (void *)ow_ref, ow_getcols, ow_src, ow_open };
static const IRowChangeVtbl g_owc_v = { ow_qi, ow_ref, ow_ref, ow_setcols };
const void *const g_ow_objs[2] = { &g_ow_v, &g_owc_v };
static DWORD WINAPI ow_server(LPVOID p)
{
    MSG m; HRESULT hr = CoInitialize(NULL);
    PeekMessageA(&m, NULL, 0, 0, PM_NOREMOVE);
    if (FAILED(CoMarshalInterThreadInterfaceInStream(&g_iid_row, (IUnknown *)&g_ow_objs[0], &g_ow_stm))) g_ow_stm = NULL;
    SetEvent(g_ow_ev);
    while (GetMessageA(&m, NULL, 0, 0) > 0) DispatchMessageA(&m);
    if (SUCCEEDED(hr)) CoUninitialize();
    return 0;
}
/* build 217: a word sink and text sources for the word breaker test */
typedef struct WBTS { HRESULT (WINAPI *fill)(struct WBTS *); const WCHAR *b; ULONG end, cur; } WBTS;      /* TEXT_SOURCE */
typedef struct { void *unk[3]; HRESULT (WINAPI *Init)(void *, BOOL, ULONG, BOOL *); HRESULT (WINAPI *BreakText)(void *, WBTS *, void *, void *); } WBRKVT;
static const GUID g_iid_wbrk = {0xD53552C8,0x77E3,0x101A,{0xB5,0x52,0x08,0x00,0x2B,0x33,0xB0,0xE6}};
static char g_wbout[300]; static WCHAR g_wbbuf[32]; static int g_wbpart;
static HRESULT WINAPI wbs_qi(void *t, REFIID i, void **p) { *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI wbs_ref(void *t) { return 1; }
static HRESULT WINAPI wbs_put(void *t, ULONG n, const WCHAR *w, ULONG sl, ULONG sp)
{
    char *o = g_wbout + strlen(g_wbout); ULONG i;
    if (n != sl || strlen(g_wbout) + n + 12 > sizeof g_wbout) return E_FAIL;
    o += sprintf(o, "%lu:", sp); for (i = 0; i < n; i++) *o++ = w[i] < 128 ? (char)w[i] : '?';
    *o++ = '|'; *o = 0; return S_OK;
}
static HRESULT WINAPI wbs_none(void *t) { return S_OK; }
static HRESULT WINAPI wbs_brk(void *t, int k) { return S_OK; }
static const struct { void *f[8]; } g_wbsinkvt = { { wbs_qi, wbs_ref, wbs_ref, wbs_put, wbs_put, wbs_none, wbs_none, wbs_brk } };
typedef struct { const void *vt; } WBSINK;
static HRESULT WINAPI wb_nofill(WBTS *s) { return 0x80041780; }   /* WBREAK_E_END_OF_TEXT */
static HRESULT WINAPI wb_refill(WBTS *s)                         /* keeps the unread rest, adds the second half of the text */
{
    ULONG n = s->end - s->cur;
    if (g_wbpart++) return 0x80041780;
    memmove(g_wbbuf, g_wbbuf + s->cur, n * 2); lstrcpyW(g_wbbuf + n, L"o three"); s->cur = 0; s->end = n + 7;
    return S_OK;
}
static HRESULT WINAPI wb_full(WBTS *s)      /* a buffer of 8 characters: nothing can be added while all of it is unread */
{
    if (s->end - s->cur == 8) return S_OK;
    if (g_wbpart++) return 0x80041780;
    lstrcpyW(g_wbbuf, L"ij k"); s->cur = 0; s->end = 4; return S_OK;
}
static HRESULT WINAPI wb_empty(WBTS *s) { return S_OK; }
/* build 218: a file mapped in pieces, each piece a mapping object of its own from the same file handle (the journal of Outlook's mail file) */
static void test_asyncpos(void)
{
    typedef HANDLE (WINAPI *T_CF)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE); typedef BOOL (WINAPI *T_WF)(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
    typedef BOOL (WINAPI *T_RF)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED); typedef BOOL (WINAPI *T_DH)(HANDLE, HANDLE, HANDLE, LPHANDLE, DWORD, BOOL, DWORD); typedef BOOL (WINAPI *T_CH)(HANDLE);
    typedef DWORD (WINAPI *T_SP)(HANDLE, LONG, PLONG, DWORD); typedef BOOL (WINAPI *T_SE)(HANDLE);
    HMODULE kx = GetModuleHandleA("kexnt.dll"); T_CF cf = (T_CF)(void *)GetProcAddress(kx, "CreateFileA"); T_WF wf = (T_WF)(void *)GetProcAddress(kx, "WriteFile");
    T_RF rf = (T_RF)(void *)GetProcAddress(kx, "ReadFile"); T_DH dh = (T_DH)(void *)GetProcAddress(kx, "DuplicateHandle"); T_CH ch = (T_CH)(void *)GetProcAddress(kx, "CloseHandle");
    T_SP sp = (T_SP)(void *)GetProcAddress(kx, "SetFilePointer"); T_SE se = (T_SE)(void *)GetProcAddress(kx, "SetEndOfFile");
    char d[MAX_PATH], n[MAX_PATH], b[512]; HANDLE f, c = NULL; OVERLAPPED o; DWORD g = 0, fl; int k;
    LOG("[file position and overlapped I/O]\n");
    if (!cf || !wf || !rf || !dh || !ch || !sp || !se) { CHECK(0, "exports missing"); return; }
    GetTempPathA(sizeof(d), d); GetTempFileNameA(d, "ap", 0, n); memset(b, 7, sizeof(b));
    for (k = 0; k < 2; k++) {                                 /* 0: overlapped - the position stays; 1: ordinary - it follows the transfer */
        fl = k ? 0 : FILE_FLAG_OVERLAPPED; f = cf(n, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, fl, NULL);
        CHECK(f != INVALID_HANDLE_VALUE, "create %d", k); if (f == INVALID_HANDLE_VALUE) continue;
        CHECK(dh(GetCurrentProcess(), f, GetCurrentProcess(), &c, 0, FALSE, DUPLICATE_SAME_ACCESS), "duplicate %d", k);
        sp(f, 0x4000, NULL, FILE_BEGIN); memset(&o, 0, sizeof(o)); o.Offset = 0x1000; o.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(wf(c, b, sizeof(b), &g, &o) || GetLastError() == ERROR_IO_PENDING, "write %d", k);
        CHECK(sp(f, 0, NULL, FILE_CURRENT) == (k ? 0x1200u : 0x4000u), "position after a write through a copy %d: %lx", k, sp(f, 0, NULL, FILE_CURRENT));
        if (!k) { CHECK(se(f) && GetFileSize(f, NULL) == 0x4000, "SetEndOfFile at the position set before: %lx", GetFileSize(f, NULL)); o.Offset = 0x1000; b[0] = 0;
            CHECK((rf(c, b, sizeof(b), &g, &o) || GetLastError() == ERROR_IO_PENDING) && b[0] == 7 && sp(f, 0, NULL, FILE_CURRENT) == 0x4000, "read back: %d at %lx", b[0], sp(f, 0, NULL, FILE_CURRENT)); }
        CloseHandle(o.hEvent); ch(c); ch(f);
    }
    DeleteFileA(n);
}
/* OneNote 2007: the Strong provider's name with Windows 98's Base provider only, and the clip region OGL.DLL reads */
static void test_strongcsp(void)
{
    typedef BOOL (WINAPI *T_AC)(ULONG_PTR *, LPCSTR, LPCSTR, DWORD, DWORD); typedef BOOL (WINAPI *T_CH)(ULONG_PTR, UINT, ULONG_PTR, DWORD, ULONG_PTR *); typedef BOOL (WINAPI *T_HD)(ULONG_PTR, const BYTE *, DWORD, DWORD);
    typedef BOOL (WINAPI *T_GP)(ULONG_PTR, DWORD, BYTE *, DWORD *, DWORD); typedef BOOL (WINAPI *T_DK)(ULONG_PTR, UINT, ULONG_PTR, DWORD, ULONG_PTR *); typedef BOOL (WINAPI *T_X)(ULONG_PTR); typedef BOOL (WINAPI *T_RC)(ULONG_PTR, DWORD);
    static const BYTE sha[20] = { 0xA9,0x99,0x3E,0x36,0x47,0x06,0x81,0x6A,0xBA,0x3E,0x25,0x71,0x78,0x50,0xC2,0x6C,0x9C,0xD0,0xD8,0x9D };
    HMODULE kx = GetModuleHandleA("kexnt.dll"); T_AC ac = (T_AC)(void *)GetProcAddress(kx, "CryptAcquireContextA"); T_CH ch = (T_CH)(void *)GetProcAddress(kx, "CryptCreateHash");
    T_HD hd = (T_HD)(void *)GetProcAddress(kx, "CryptHashData"); T_GP gp = (T_GP)(void *)GetProcAddress(kx, "CryptGetHashParam"), kp = (T_GP)(void *)GetProcAddress(kx, "CryptGetKeyParam");
    T_DK dk = (T_DK)(void *)GetProcAddress(kx, "CryptDeriveKey"); T_X xk = (T_X)(void *)GetProcAddress(kx, "CryptDestroyKey"), xh = (T_X)(void *)GetProcAddress(kx, "CryptDestroyHash");
    T_RC rc = (T_RC)(void *)GetProcAddress(kx, "CryptReleaseContext"); ULONG_PTR p = 0, h = 0, k = 0; BYTE v[20]; DWORD n = 20, bits = 0; BOOL r;
    LOG("[Strong Cryptographic Provider]\n");
    if (!ac || !ch || !hd || !gp || !kp || !dk || !xk || !xh || !rc) { CHECK(0, "exports missing"); return; }
    r = ac(&p, NULL, "Microsoft Strong Cryptographic Provider", 1, 0xF0000000UL); CHECK(r, "the provider opens: %lx", GetLastError()); if (!r) return;
    CHECK(ch(p, 0x8004, 0, 0, &h) && hd(h, (const BYTE *)"abc", 3, 0) && gp(h, 2, v, &n, 0) && n == 20 && !memcmp(v, sha, 20), "SHA-1 of abc");
    r = dk(p, 0x6801, h, 0, &k); n = 4;       /* RC4, no length given: 128 bits, or refused; never 40 bits */
    if (r) { CHECK(kp(k, 9, (BYTE *)&bits, &n, 0) && bits == 128, "RC4 key has %lu bits", bits); xk(k); }
    else CHECK(GetLastError() != 0, "RC4 refused without an error");
    xh(h); h = 0; ch(p, 0x8004, 0, 0, &h); hd(h, (const BYTE *)"abc", 3, 0);
    r = dk(p, 0x6603, h, 1, &k); if (r) xk(k); else CHECK(GetLastError() == 0x80090008UL, "3DES refused with %lx", GetLastError());
    xh(h); rc(p, 0);
}
/* Outlook 2007 destroys an icon twice when it closes: Windows 98 then frees whatever has the number by now */
static void test_deadicon(void)
{
    typedef BOOL (WINAPI *T_D)(HICON); T_D di = (T_D)(void *)GetProcAddress(GetModuleHandleA("kexnt.dll"), "DestroyIcon"); static BYTE a[128], x[128]; HICON h[40], n[40]; ICONINFO ii; int i, k, no = 0, first = 0, again = 0, alive = 0;
    LOG("[an icon destroyed twice]\n");
    if (!di) { CHECK(0, "export missing"); return; }
    for (i = 0; i < 40; i++) h[i] = CreateIcon(NULL, 32, 32, 1, 1, a, x);
    for (i = 0; i < 40; i++) first += di(h[i]) != 0;
    for (i = 0; i < 40; i++) { SetLastError(0); no += !di(h[i]) && GetLastError() == ERROR_INVALID_CURSOR_HANDLE; }
    CHECK(first == 40 && no == 40, "first call %d of 40, second call refused %d of 40", first, no);
    for (i = 0; i < 40; i++) n[i] = CreateIcon(NULL, 32, 32, 1, 1, a, x);      /* new icons, most with the old numbers */
    for (i = 0; i < 40; i++) { for (k = 0; k < 40 && n[i] != h[k]; k++) ; again += k < 40; if (GetIconInfo(n[i], &ii)) { alive++; DeleteObject(ii.hbmMask); if (ii.hbmColor) DeleteObject(ii.hbmColor); } }
    for (i = first = 0; i < 40; i++) first += di(n[i]) != 0;
    CHECK(alive == 40 && first == 40, "new icons (%d with a number used before): %d good, %d destroyed", again, alive, first);
}
static void test_randomrgn(void)
{
    typedef int (WINAPI *T_G)(HDC, HRGN, int); T_G g = (T_G)(void *)GetProcAddress(GetModuleHandleA("kexnt.dll"), "GetRandomRgn"); HRGN h = CreateRectRgn(0, 0, 1, 1); RECT b; int r;
    HWND w = CreateWindowExA(0, "STATIC", "", WS_POPUP | WS_VISIBLE, 60, 100, 100, 100, NULL, NULL, NULL, NULL); HDC dc = GetDC(w);
    LOG("[GetRandomRgn]\n");
    if (!g) { CHECK(0, "export missing"); return; }
    IntersectClipRect(dc, 10, 20, 50, 60);
    r = g(dc, h, 1); GetRgnBox(h, &b); CHECK(r == 1 && b.left == 10 && b.top == 20 && b.right == 50, "clip region: relative to the window (%d: %ld,%ld)", r, b.left, b.top);
    r = g(dc, h, 3); GetRgnBox(h, &b); CHECK(r == 1 && b.left == 10 && b.top == 20 && b.right == 50, "both: relative to the window (%d: %ld,%ld)", r, b.left, b.top);
    r = g(dc, h, 4); GetRgnBox(h, &b); CHECK(r == 1 && b.left >= 60 && b.top >= 100 && b.right <= 160, "system region: on the screen (%d: %ld,%ld)", r, b.left, b.top);
    ReleaseDC(w, dc); DestroyWindow(w); DeleteObject(h);
}
/* .NET Framework 4.8's setup looks these up by name; one missing from a DLL that is there ends it with exit code 3 */
static void test_net48names(void)
{
    static const char *const nm[] = { "wevtapi.dll", "EvtClose", "EvtGetChannelConfigProperty", "EvtNext", "EvtOpenChannelConfig", "EvtRender", "EvtSaveChannelConfig",
        "EvtSetChannelConfigProperty", "EvtSubscribe", NULL, "rstrtmgr.dll", "RmAddFilter", "RmEndSession", "RmGetList", "RmRegisterResources", "RmRestart", "RmShutdown", "RmStartSession", NULL, NULL };
    int i = 0; HMODULE m;
    LOG("[names .NET 4.8's setup needs]\n");
    {   /* after build 220: Among Us (GameAssembly.dll) and Half-Life 2 (libxml2-2.dll) import these */
        typedef __int64 (__cdecl *T_SI)(const char *, char **, int); typedef BOOL (WINAPI *T_DV)(LPCWSTR); char *e = NULL;
        T_SI si = (T_SI)(void *)GetProcAddress(LoadLibraryA("msvcrt.dll"), "_strtoi64"); T_DV dv = (T_DV)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "DeleteVolumeMountPointW");
        CHECK(si && si(" -12345678901x", &e, 10) == -12345678901LL && e && *e == 'x' && si("0x7fffffffffffffff", NULL, 0) == 0x7FFFFFFFFFFFFFFFLL
              && si("9223372036854775808", NULL, 10) == 0x7FFFFFFFFFFFFFFFLL && si("-99999999999999999999", NULL, 10) == (__int64)0x8000000000000000ULL
              && si("zz", &e, 10) == 0 && *e == 'z', "_strtoi64 %08x", (DWORD)(ULONG_PTR)si);
        CHECK(dv && !dv(L"C:\\WINDOWS\\"), "DeleteVolumeMountPointW %08x", (DWORD)(ULONG_PTR)dv); }
    {   typedef BOOL (WINAPI *T_IW)(HWND); T_IW iw = (T_IW)(void *)GetProcAddress(GetModuleHandleA("kexnt.dll"), "IsWindow");   /* 98: an address */
        CHECK(iw && iw(GetDesktopWindow()) == TRUE && !iw(NULL) && !iw((HWND)0x7777), "IsWindow: %08x", iw ? iw(GetDesktopWindow()) : 0); }
    while (nm[i]) {
        m = LoadLibraryA(nm[i]); CHECK(m != NULL, "%s does not load", nm[i]);
        for (i++; nm[i]; i++) if (m) CHECK(GetProcAddress(m, nm[i]) != NULL, "%s missing", nm[i]);
        if (m) FreeLibrary(m); i++;
    }
    {   /* WPF of 4.8: LOAD_LIBRARY_SEARCH_SYSTEM32 for a system DLL that lies in KernelEx's folder */
        typedef HMODULE (WINAPI *T_LX)(LPCSTR, HANDLE, DWORD); T_LX lx = (T_LX)(void *)GetProcAddress(GetModuleHandleA("kexnt.dll"), "LoadLibraryExA");
        char w[MAX_PATH + 40]; int n = (int)GetWindowsDirectoryA(w, MAX_PATH);
        lstrcpyA(w + n, "\\system32\\uxtheme.dll");
        CHECK(lx != NULL, "LoadLibraryExA not exported");
        if (lx) { m = lx(w, NULL, 0); CHECK(m != NULL, "%s: error %lu", w, GetLastError()); if (m) FreeLibrary(m);
                  m = lx("uxtheme.dll", NULL, 0x800); CHECK(m != NULL, "uxtheme.dll from the system folder only: error %lu", GetLastError()); if (m) FreeLibrary(m);
                  m = lx("nosuch99.dll", NULL, 0x800); CHECK(m == NULL, "a DLL that does not exist was loaded"); }
    }
}
/* "\\?\C:\..." as the program to start (Steam and its SteamService.exe) */
static void test_longpathstart(void)
{
    typedef BOOL (WINAPI *T_PA)(LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION);
    typedef BOOL (WINAPI *T_PW)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
    HMODULE kx = GetModuleHandleA("kexnt.dll"); T_PA pa = (T_PA)(void *)GetProcAddress(kx, "CreateProcessA"); T_PW pw = (T_PW)(void *)GetProcAddress(kx, "CreateProcessW");
    char m[MAX_PATH + 40], c[MAX_PATH + 40]; WCHAR w[MAX_PATH + 40], d[MAX_PATH + 40]; STARTUPINFOA sa; STARTUPINFOW sw; PROCESS_INFORMATION pi; int k; BOOL r;
    LOG("[program names with a long path prefix]\n");
    if (!pa || !pw) { CHECK(0, "exports missing"); return; }
    lstrcpyA(m, "\\\\?\\"); GetModuleFileNameA(NULL, m + 4, MAX_PATH);
    if (m[5] != ':') return;
    for (k = 0; k < 6; k++) {
        memset(&sa, 0, sizeof sa); sa.cb = sizeof sa; memset(&sw, 0, sizeof sw); sw.cb = sizeof sw; memset(&pi, 0, sizeof pi);
        wsprintfA(c, k % 3 == 1 ? "%s sleeper" : "\"%s\" sleeper", m); MultiByteToWideChar(CP_ACP, 0, c, -1, w, MAX_PATH + 40); MultiByteToWideChar(CP_ACP, 0, m, -1, d, MAX_PATH + 40);
        if (k % 3 == 1 && strchr(m, ' ')) continue;
        if (k < 3) r = pa(k == 2 ? m : NULL, c, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &sa, &pi);
        else r = pw(k == 5 ? d : NULL, w, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &sw, &pi);
        CHECK(r, "start %d: error %lu", k, GetLastError());
        CHECK(c[1 - (k % 3 == 1)] == '\\', "the caller's command line was changed");
        if (r) { TerminateProcess(pi.hProcess, 0); WaitForSingleObject(pi.hProcess, 5000); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
    }
    {   /* a .cmd file as program: KEXCMD.EXE runs it, the exit code is the file's */
        char f[MAX_PATH], q[MAX_PATH + 40]; static const char t[] = "@ECHO OFF\r\nIF NOT \"%~1\" == \"a b\" EXIT /B 5\r\nset K=x\r\nIF %K%==x exit /b 37\r\n"; HANDLE h; DWORD n, x = 0;
        GetTempPathA(MAX_PATH - 16, f); lstrcatA(f, "kx cmd.cmd");
        h = CreateFileA(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); if (h != INVALID_HANDLE_VALUE) { WriteFile(h, t, sizeof t - 1, &n, NULL); CloseHandle(h); }
        for (k = 0; k < 2; k++) {
            memset(&sa, 0, sizeof sa); sa.cb = sizeof sa; memset(&sw, 0, sizeof sw); sw.cb = sizeof sw; memset(&pi, 0, sizeof pi); x = 0;
            wsprintfA(q, "\"%s\" \"a b\"", f); MultiByteToWideChar(CP_ACP, 0, q, -1, w, MAX_PATH + 40);
            r = k ? pw(NULL, w, NULL, NULL, FALSE, 0, NULL, NULL, &sw, &pi) : pa(NULL, q, NULL, NULL, FALSE, 0, NULL, NULL, &sa, &pi);
            CHECK(r, "start of a .cmd file %d: error %lu", k, GetLastError());
            if (r) { WaitForSingleObject(pi.hProcess, 15000); GetExitCodeProcess(pi.hProcess, &x); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CHECK(x == 37, "its exit code: %lu", x); }
        }
        DeleteFileA(f);
    }
}
typedef struct { HWND w; UINT wFunc; LPCSTR pFrom, pTo; WORD fFlags; BOOL ab; LPVOID m; LPCSTR ti; } __attribute__((packed)) KX_FILEOP;   /* shellapi.h SHFILEOPSTRUCTA */
static void test_dblsep(void)
{
    typedef DWORD (WINAPI *T_FP)(LPCWSTR, DWORD, LPWSTR, LPWSTR *); typedef DWORD (WINAPI *T_FA)(LPCSTR, DWORD, LPSTR, LPSTR *); typedef HANDLE (WINAPI *T_FF)(LPCWSTR, LPWIN32_FIND_DATAW);
    typedef BOOL (WINAPI *T_CD)(LPCWSTR, LPSECURITY_ATTRIBUTES); typedef BOOL (WINAPI *T_1)(LPCWSTR); typedef BOOL (WINAPI *T_SP)(HWND, LPWSTR, int, BOOL); typedef int (WINAPI *T_SO)(KX_FILEOP *); typedef LONG (WINAPI *T_IA)(HANDLE);
    HMODULE kx = GetModuleHandleA("kexnt.dll"); T_FP fp = (T_FP)(void *)GetProcAddress(kx, "GetFullPathNameW"); T_FA fa = (T_FA)(void *)GetProcAddress(kx, "GetFullPathNameA"); T_FF ff = (T_FF)(void *)GetProcAddress(kx, "FindFirstFileW");
    T_CD cd = (T_CD)(void *)GetProcAddress(kx, "CreateDirectoryW"); T_1 rd = (T_1)(void *)GetProcAddress(kx, "RemoveDirectoryW"); T_SP sp = (T_SP)(void *)GetProcAddress(kx, "SHGetSpecialFolderPathW");
    T_SO so = (T_SO)(void *)GetProcAddress(kx, "SHFileOperationA"); T_IA ia = (T_IA)(void *)GetProcAddress(kx, "NtImpersonateAnonymousToken");
    WCHAR w[MAX_PATH], *part = NULL; char a[MAX_PATH], t[MAX_PATH + 8] = { 0 }, f[MAX_PATH + 8] = { 0 }; WIN32_FIND_DATAW d; HANDLE h; KX_FILEOP o; int r;
    LOG("[doubled separators, folder copies, Firefox 162 and Supermium setups]\n");
    if (!fp || !fa || !ff || !cd || !rd || !sp || !so || !ia) { CHECK(0, "exports missing"); return; }
    CHECK(fp(L"C:\\\\Program Files\\\\x.exe", MAX_PATH, w, &part) == 22 && !lstrcmpW(w, L"C:\\Program Files\\x.exe") && part == w + 17, "GetFullPathNameW: %ls", w);
    CHECK(fa("C:\\\\a//b", MAX_PATH, a, NULL) && !lstrcmpA(a, "C:\\a\\b"), "GetFullPathNameA: %s", a);
    fa("\\\\server\\share\\\\x", MAX_PATH, a, NULL); CHECK(!lstrcmpA(a, "\\\\server\\share\\x"), "server path: %s", a);
    GetWindowsDirectoryA(a, MAX_PATH); wsprintfA(t, "%c:\\\\%s", a[0], a + 3); MultiByteToWideChar(CP_ACP, 0, t, -1, w, MAX_PATH);
    h = ff(w, &d); CHECK(h != INVALID_HANDLE_VALUE, "FindFirstFileW(%s): error %lu", t, GetLastError()); if (h != INVALID_HANDLE_VALUE) FindClose(h);
    CHECK(sp(NULL, w, 0x1C, FALSE) && w[0], "SHGetSpecialFolderPathW(CSIDL_LOCAL_APPDATA)");
    CHECK(ia(GetCurrentThread()) < 0, "NtImpersonateAnonymousToken");
    GetTempPathA(MAX_PATH - 40, a); memset(t, 0, sizeof t); lstrcpyA(t, a); lstrcatA(t, "kxso1"); CreateDirectoryA(t, NULL);
    lstrcpyA(f, t); lstrcatA(f, "\\x y.txt"); h = CreateFileA(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    MultiByteToWideChar(CP_ACP, 0, t, -1, w, MAX_PATH - 2); lstrcatW(w, L"\\\\"); SetLastError(0); CHECK(!cd(w, NULL) && GetLastError() == ERROR_ALREADY_EXISTS, "CreateDirectoryW of an existing \"folder\\\\\": error %lu", GetLastError());
    memset(f, 0, sizeof f); lstrcpyA(f, t); lstrcatA(f, "\\*"); lstrcatA(t, "\\new"); memset(&o, 0, sizeof o); o.wFunc = 2 /* FO_COPY */; o.pFrom = f; o.pTo = t; o.fFlags = 0x614;
    lstrcpyA(t, a); lstrcatA(t, "kxso2\\new"); t[lstrlenA(t) + 1] = 0; r = so(&o); lstrcatA(t, "\\x y.txt"); CHECK(!r && GetFileAttributesA(t) != 0xFFFFFFFF, "copy of folder\\* to a new folder: %d", r);
    DeleteFileA(t); lstrcpyA(t, a); lstrcatA(t, "kxso2\\new"); RemoveDirectoryA(t); lstrcpyA(t, a); lstrcatA(t, "kxso2"); RemoveDirectoryA(t);
    lstrcpyA(t, a); lstrcatA(t, "kxso1\\x y.txt"); DeleteFileA(t); CHECK(rd(w), "RemoveDirectoryW(\"folder\\\\\"): error %lu", GetLastError());
}
static void test_growmap(void)
{
    char d[MAX_PATH], n[MAX_PATH], b[4] = { 0 }; HANDLE f, m[3] = { 0 }; BYTE *v[3] = { 0 }; DWORD g; int i, ok = 0; BOOL r;
    typedef HANDLE (WINAPI *T_CF)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE); typedef HANDLE (WINAPI *T_CM)(HANDLE, LPSECURITY_ATTRIBUTES, DWORD, DWORD, DWORD, LPCSTR);
    typedef BOOL (WINAPI *T_CH)(HANDLE); typedef void *(WINAPI *T_MV)(HANDLE, DWORD, DWORD, DWORD, SIZE_T); typedef BOOL (WINAPI *T_UV)(LPCVOID);
    HMODULE kx = GetModuleHandleA("kexnt.dll"); T_CF cf = (T_CF)(void *)GetProcAddress(kx, "CreateFileA"); T_CM cm = (T_CM)(void *)GetProcAddress(kx, "CreateFileMappingA");
    T_CH ch = (T_CH)(void *)GetProcAddress(kx, "CloseHandle"); T_MV mv = (T_MV)(void *)GetProcAddress(kx, "MapViewOfFile"); T_UV uv = (T_UV)(void *)GetProcAddress(kx, "UnmapViewOfFile");
    LOG("[file mapped in pieces]\n");
    if (!cf || !cm || !ch) { CHECK(0, "exports missing"); return; }
    if (!mv) mv = (T_MV)(void *)MapViewOfFile;
    if (!uv) uv = (T_UV)(void *)UnmapViewOfFile;
    GetTempPathA(sizeof(d), d); GetTempFileNameA(d, "gm", 0, n);
    f = cf(n, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "create"); if (f == INVALID_HANDLE_VALUE) return;
    for (i = 0; i < 3; i++) {
        SetFilePointer(f, (i + 1) << 16, NULL, FILE_BEGIN); SetEndOfFile(f);
        m[i] = cm(f, NULL, PAGE_READWRITE, 0, (DWORD)(i + 1) << 16, NULL);
        if (m[i] && (v[i] = (BYTE *)mv(m[i], FILE_MAP_WRITE, 0, (DWORD)i << 16, 0x10000)) != NULL) { v[i][9] = (BYTE)(60 + i); ok++; }
        if (m[i]) ch(m[i]);
    }
    CHECK(ok == 3, "views of three pieces: %d", ok);
    for (i = 0; i < 3; i++) if (v[i]) { FlushViewOfFile(v[i], 0); uv(v[i]); }
    CHECK(GetFileType(f) == FILE_TYPE_DISK, "the file handle is lost after the views are gone");
    for (i = ok = 0; i < 3; i++) { SetFilePointer(f, ((LONG)i << 16) + 9, NULL, FILE_BEGIN); if (ReadFile(f, b, 1, &g, NULL) && g == 1 && b[0] == 60 + i) ok++; }
    CHECK(ok == 3, "contents written through the views: %d of 3", ok);
    ch(f); r = DeleteFileA(n); CHECK(r, "the file cannot be deleted");
}

static void test_office2010misc(void)
{
    /* a DC's origin is no transform (Outlook's contact cards) */
    {   typedef BOOL (WINAPI *T_G)(HDC, XFORM *); typedef BOOL (WINAPI *T_S)(HDC, const XFORM *); typedef BOOL (WINAPI *T_M)(HDC, const XFORM *, DWORD); typedef int (WINAPI *T_SD)(HDC); typedef BOOL (WINAPI *T_RD)(HDC, int);
        T_G g = (T_G)GetProcAddress(kx, "GetWorldTransform"); T_S st = (T_S)GetProcAddress(kx, "SetWorldTransform"); T_M mw = (T_M)GetProcAddress(kx, "ModifyWorldTransform"); T_SD sd = (T_SD)GetProcAddress(kx, "SaveDC"); T_RD rd = (T_RD)GetProcAddress(kx, "RestoreDC");
        HDC d = CreateCompatibleDC(NULL); HBITMAP bm = CreateBitmap(40, 40, 1, 1, NULL), ob = SelectObject(d, bm); XFORM x, one = { 1, 0, 0, 1, 0, 0 }, mv = { 1, 0, 0, 1, 5, 6 }, two = { 2, 0, 0, 2, 3, 4 }; POINT p, q; int sv;
        SetViewportOrgEx(d, -8, -10, NULL);
        #define XF_IS(a, b, c, e) ((int)x.eM11 == (a) && (int)x.eM22 == (b) && (int)x.eDx == (c) && (int)x.eDy == (e))
        #define ORG_IS(a, b) (GetViewportOrgEx(d, &p) && p.x == (a) && p.y == (b))
        memset(&x, 0, sizeof x); CHECK(g(d, &x) && XF_IS(1, 1, 0, 0), "GetWorldTransform: a DC with an origin has no transform (%d %d)", (int)x.eDx, (int)x.eDy);
        CHECK(st(d, &one) && ORG_IS(-8, -10), "SetWorldTransform(identity) leaves the origin (%ld,%ld)", p.x, p.y);
        CHECK(mw(d, NULL, MWT_IDENTITY) && ORG_IS(-8, -10), "ModifyWorldTransform(identity) too (%ld,%ld)", p.x, p.y);
        q.x = q.y = 0; CHECK(st(d, &mv) && LPtoDP(d, &q, 1) && q.x == -3 && q.y == -4 && g(d, &x) && XF_IS(1, 1, 5, 6), "an offset adds to the origin (%ld,%ld)", q.x, q.y);
        q.x = q.y = 1; CHECK(st(d, &two) && LPtoDP(d, &q, 1) && q.x == -3 && q.y == -4 && g(d, &x) && XF_IS(2, 2, 3, 4), "the next transform replaces it (%ld,%ld)", q.x, q.y);
        q.x = q.y = 1; CHECK(st(d, &one) && ORG_IS(-8, -10) && LPtoDP(d, &q, 1) && q.x == -7 && q.y == -9, "identity gives the origin back (%ld,%ld)", p.x, p.y);
        sv = sd(d); st(d, &two); rd(d, sv); CHECK(g(d, &x) && XF_IS(1, 1, 0, 0) && ORG_IS(-8, -10), "RestoreDC ends the transform");
        st(d, &mv); sv = sd(d); st(d, &two); rd(d, sv); CHECK(g(d, &x) && XF_IS(1, 1, 5, 6) && st(d, &one) && ORG_IS(-8, -10), "RestoreDC brings the outer one back (%ld,%ld)", p.x, p.y);
        CHECK(!g((HDC)0x7FF0, &x) && !g(d, NULL), "GetWorldTransform: no DC, no buffer");
        SelectObject(d, ob); DeleteObject(bm); DeleteDC(d); }
    /* the number of a string: its low 16 bits (Outlook's security question) */
    {   typedef int (WINAPI *T_LSW)(HINSTANCE, UINT, LPWSTR, int); T_LSW ls = (T_LSW)GetProcAddress(kx, "LoadStringW"); HMODULE sh = LoadLibraryA("SHELL32.DLL"); WCHAR a[64], b[64]; UINT i; int n = 0, k;
        for (i = 1; ls && sh && i < 20000 && n < 5; i++) n = ls(sh, i, a, 64);
        i--; b[0] = 0; k = n ? ls(sh, i | 0x10000, b, 64) : 0; CHECK(n >= 5 && k == n && !lstrcmpW(a, b), "LoadStringW: string %x and %x are the same (%d, %d)", i, i | 0x10000, n, k); }
    /* metafiles in files with long names (Windows 98: 8.3 names only) */
    {   typedef HMETAFILE (WINAPI *T_GMA)(LPCSTR); typedef HMETAFILE (WINAPI *T_GMW)(LPCWSTR); typedef HMETAFILE (WINAPI *T_CMA)(HMETAFILE, LPCSTR);
        T_GMA ga = (T_GMA)GetProcAddress(kx, "GetMetaFileA"); T_GMW gw = (T_GMW)GetProcAddress(kx, "GetMetaFileW"); T_CMA ca = (T_CMA)GetProcAddress(kx, "CopyMetaFileA");
        const char *dir = "C:\\Kextest long name", *fn = "C:\\Kextest long name\\a long name.wmf"; HDC dc = CreateMetaFileA(NULL); HMETAFILE m, m2; UINT n; HANDLE h; DWORD w;
        Rectangle(dc, 1, 1, 50, 40); m = CloseMetaFile(dc); n = GetMetaFileBitsEx(m, 0, NULL); CreateDirectoryA(dir, NULL);
        CHECK(ga && gw && ca && n, "metafile functions in kexnt");
        if (ga && gw && ca && n) {
            m2 = ca(m, fn); CHECK(m2 && GetMetaFileBitsEx(m2, 0, NULL) == n && GetFileAttributesA(fn) != 0xFFFFFFFF, "CopyMetaFile to a long name (%p, error %lu)", m2, GetLastError()); if (m2) DeleteMetaFile(m2);
            m2 = ca(m, NULL); CHECK(m2 && m2 != m && GetMetaFileBitsEx(m2, 0, NULL) == n, "CopyMetaFile in memory"); if (m2) DeleteMetaFile(m2);
            h = CreateFileA(fn, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            m2 = ga(fn); CHECK(m2 && GetMetaFileBitsEx(m2, 0, NULL) == n, "GetMetaFileA: long name, the file open (%p, error %lu)", m2, GetLastError()); if (m2) DeleteMetaFile(m2);
            m2 = gw(L"C:\\Kextest long name\\a long name.wmf"); CHECK(m2 != NULL, "GetMetaFileW: long name (error %lu)", GetLastError()); if (m2) DeleteMetaFile(m2);
            {   typedef HMETAFILE (WINAPI *T_CMW)(HMETAFILE, LPCWSTR); T_CMW cw = (T_CMW)GetProcAddress(kx, "CopyMetaFileW"); HMETAFILE dead; HDC d2 = CreateMetaFileA(NULL); int i;
                const char *kn = "C:\\Kextest long name\\keep me.wmf"; dead = CloseMetaFile(d2); DeleteMetaFile(dead); m2 = ca(m, kn); if (m2) DeleteMetaFile(m2);
                for (i = 0; i < 4; i++) {
                    HANDLE k; DWORD z; m2 = i & 1 ? cw(i & 2 ? dead : NULL, L"C:\\Kextest long name\\keep me.wmf") : ca(i & 2 ? dead : NULL, kn);
                    k = CreateFileA(kn, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL); z = GetFileSize(k, NULL); if (k != INVALID_HANDLE_VALUE) CloseHandle(k);
                    CHECK(!m2 && z == n, "CopyMetaFile%c of no metafile leaves the file alone (%p, %lu bytes of %u)", i & 1 ? 'W' : 'A', m2, z, n);
                }
                CHECK(!ca(NULL, "C:\\Kextest long name\\new.wmf") && GetFileAttributesA("C:\\Kextest long name\\new.wmf") == 0xFFFFFFFF, "CopyMetaFile of no metafile makes no file");
                {   HANDLE k = CreateFileA(kn, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); DWORD z; SetFilePointer(k, n + 5000, NULL, FILE_BEGIN); SetEndOfFile(k); CloseHandle(k);
                    m2 = ca(m, kn); if (m2) DeleteMetaFile(m2); k = CreateFileA(kn, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL); z = GetFileSize(k, NULL); CloseHandle(k); CHECK(m2 && z == n, "CopyMetaFile over a longer file (%lu of %u)", z, n); }
                DeleteFileA(kn);
            }
            if (h != INVALID_HANDLE_VALUE) { SetFilePointer(h, 0, NULL, FILE_BEGIN); WriteFile(h, "junk", 4, &w, NULL); CloseHandle(h); }
            m2 = ga(fn); CHECK(!m2 && GetLastError() == ERROR_INVALID_DATA, "GetMetaFileA: no metafile (%p, error %lu)", m2, GetLastError());
            DeleteFileA(fn); m2 = ga(fn); CHECK(!m2 && GetLastError() == ERROR_FILE_NOT_FOUND, "GetMetaFileA: no file (%p, error %lu)", m2, GetLastError());
        }
        DeleteMetaFile(m); RemoveDirectoryA(dir);
    }
    /* a list of files with Unicode names (DROPFILES.fWide), as Clip Organizer 2010 copies clips; and an ANSI one as before */
    {   typedef UINT (WINAPI *T_DA)(HGLOBAL, UINT, LPSTR, UINT); typedef UINT (WINAPI *T_DW)(HGLOBAL, UINT, LPWSTR, UINT);
        T_DA da = (T_DA)GetProcAddress(kx, "DragQueryFileA"); T_DW dw = (T_DW)GetProcAddress(kx, "DragQueryFileW"); static const WCHAR ls[] = L"C:\\one.jpg\0C:\\two long.png\0"; static const char la[] = "C:\\one.jpg\0C:\\two long.png\0";
        int wd; CHECK(da && dw, "DragQueryFile in kexnt");
        for (wd = 1; da && dw && wd >= 0; wd--) {
            HGLOBAL g = GlobalAlloc(GHND | GMEM_SHARE, 20 + sizeof ls); DWORD *p = GlobalLock(g); char a[40] = ""; WCHAR w[40] = {0}; UINT n, n1, n2;
            p[0] = 20; p[4] = (DWORD)wd; memcpy(p + 5, wd ? (const void *)ls : (const void *)la, wd ? sizeof ls : sizeof la); GlobalUnlock(g);
            CHECK(da(g, 0xFFFFFFFF, NULL, 0) == 2 && dw(g, 0xFFFFFFFF, NULL, 0) == 2, "DragQueryFile: two files (%s list)", wd ? "Unicode" : "ANSI");
            n = da(g, 0, a, sizeof a); n1 = dw(g, 1, w, 40); CHECK(n == 10 && !lstrcmpA(a, "C:\\one.jpg") && n1 == 15 && !lstrcmpW(w, L"C:\\two long.png"), "DragQueryFile: the names (%u \"%s\", %u)", n, a, n1);
            n = da(g, 1, NULL, 0); n1 = dw(g, 1, NULL, 0); n2 = dw(g, 0, w, 4); CHECK(n == 15 && n1 == 15 && n2 == 3 && !lstrcmpW(w, L"C:\\"), "DragQueryFile: length, short buffer (%u, %u, %u)", n, n1, n2);
            CHECK(!da(g, 2, a, sizeof a) && !dw(g, 2, w, 40), "DragQueryFile: no third file"); GlobalFree(g);
        }
    }
    /* the neutral word breaker (KEXWBRK.DLL), found through the registry as Outlook 2010 finds it */
    {   HKEY k; char cl[64] = ""; WCHAR wcl[64]; DWORD sz = sizeof cl, loc = 1, l4 = 4; CLSID c; IUnknown *u = NULL; HRESULT hr = CoInitialize(NULL), e;
        if (!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\ContentIndex\\Language\\Neutral", 0, KEY_READ, &k)) {
            RegQueryValueExA(k, "WBreakerClass", NULL, NULL, (BYTE *)cl, &sz); RegQueryValueExA(k, "Locale", NULL, NULL, (BYTE *)&loc, &l4); RegCloseKey(k); }
        CHECK(cl[0] && !loc, "neutral word breaker registered (\"%s\")", cl);
        MultiByteToWideChar(CP_ACP, 0, cl, -1, wcl, 64);
        e = CLSIDFromString(wcl, &c); if (!e) e = CoCreateInstance(&c, NULL, CLSCTX_INPROC_SERVER, &g_iid_wbrk, (void **)&u); CHECK(!e && u, "IWordBreaker (%08lx)", e);
        if (u) {
            const WBRKVT *v = *(const WBRKVT **)u; BOOL lic = TRUE; WBSINK sink = { &g_wbsinkvt }; WBTS ts;
            CHECK(!v->Init(u, TRUE, 100, &lic) && !lic, "IWordBreaker::Init");
            g_wbout[0] = 0; ts.fill = wb_nofill; ts.b = L"Apple-pie, don't 'quote' x_1 \x00FC\x0062\x0065r \x65E5\x672C!"; ts.end = lstrlenW(ts.b); ts.cur = 0;
            e = v->BreakText(u, &ts, &sink, NULL); CHECK(!e && !strcmp(g_wbout, "0:Apple|6:pie|11:don't|18:quote|25:x_1|29:?ber|34:?|35:?|"), "the words (%08lx, \"%s\")", e, g_wbout);
            g_wbout[0] = 0; ts.fill = wb_nofill; ts.b = L"\x0939\x093F\x0928\x094D\x0926\x0940 \x05E9\x05C1\x05B8\x05DC \x0643\x064E\x062A\x064E \x0E17\x0E35\x0E48 \x0645\x06CC\x200C\x062E \x043F\x0440, \x20AC\x201E\x00AB\x03B1\x00BB"; ts.end = lstrlenW(ts.b); ts.cur = 0;
            e = v->BreakText(u, &ts, &sink, NULL); CHECK(!e && !strcmp(g_wbout, "0:??????|7:????|12:????|17:???|21:????|26:??|33:?|"), "words with vowel signs, points, a joiner (%08lx, \"%s\")", e, g_wbout);
            g_wbout[0] = 0; g_wbpart = 0; ts.fill = wb_refill; ts.b = g_wbbuf; lstrcpyW(g_wbbuf, L"one tw"); ts.end = 6; ts.cur = 0;
            e = v->BreakText(u, &ts, &sink, NULL); CHECK(!e && !strcmp(g_wbout, "0:one|0:two|4:three|"), "a word over the end of the buffer (%08lx, \"%s\")", e, g_wbout);
            g_wbout[0] = 0; g_wbpart = 0; ts.fill = wb_full; ts.b = g_wbbuf; lstrcpyW(g_wbbuf, L"abcdefgh"); ts.end = 8; ts.cur = 0;
            e = v->BreakText(u, &ts, &sink, NULL); CHECK(!e && !strcmp(g_wbout, "0:abcdefgh|0:ij|3:k|"), "a word as long as the buffer (%08lx, \"%s\")", e, g_wbout);
            g_wbout[0] = 0; ts.fill = wb_empty; ts.b = L"end"; ts.end = 3; ts.cur = 0;
            e = v->BreakText(u, &ts, &sink, NULL); CHECK(!e && !strcmp(g_wbout, "0:end|"), "a source that never says 'end' (%08lx, \"%s\")", e, g_wbout);
            u->lpVtbl->Release(u);
        }
        if (SUCCEEDED(hr)) CoUninitialize();
    }
    /* Word 2010, a clip inserted: RegQueryValueW with no buffer and an unset size - the size is output only there */
    {   typedef LONG (WINAPI *T_RQ)(HKEY, LPCWSTR, LPWSTR, PLONG); T_RQ rq = (T_RQ)GetProcAddress(kx, "RegQueryValueW"); HKEY k, k2; LONG e, cb; WCHAR w[32];
        CHECK(rq != NULL, "RegQueryValueW in kexnt");
        if (rq && !RegCreateKeyA(HKEY_CURRENT_USER, "Software\\KexTestRQ", &k)) {
            RegSetValueA(k, "Sub", REG_SZ, "hello", 5); if (!RegCreateKeyA(k, "Empty", &k2)) RegCloseKey(k2);
            cb = (LONG)(ULONG_PTR)&cb; e = rq(k, L"Sub", NULL, &cb); CHECK(!e && cb == 12, "RegQueryValueW: size only, the size unset before (%ld, %ld)", e, cb);
            cb = sizeof w; w[0] = 0; e = rq(k, L"Sub", w, &cb); CHECK(!e && cb == 12 && !lstrcmpW(w, L"hello"), "RegQueryValueW: text (%ld, %ld)", e, cb);
            cb = 4; e = rq(k, L"Sub", w, &cb); CHECK(e == ERROR_MORE_DATA && cb == 12, "RegQueryValueW: buffer too small (%ld, %ld)", e, cb);
            cb = sizeof w; w[0] = 1; e = rq(k, L"Empty", w, &cb); CHECK(!e && cb == 2 && !w[0], "RegQueryValueW: no default value = empty text (%ld, %ld)", e, cb);
            cb = 0x7FFFFFFF; e = rq(k, L"None", NULL, &cb); CHECK(e == ERROR_FILE_NOT_FOUND, "RegQueryValueW: no such subkey (%ld)", e);
            if (!RegCreateKeyA(k, "Bin", &k2)) { RegSetValueExA(k2, NULL, 0, REG_BINARY, (const BYTE *)"A\0B\0C", 6); RegCloseKey(k2); }
            cb = sizeof w; e = rq(k, L"Bin", w, &cb); CHECK(e == ERROR_INVALID_DATA, "RegQueryValueW: a default value that is no text (%ld)", e); RegDeleteKeyA(k, "Bin");
            CHECK(rq(k, L"Sub", NULL, NULL) == ERROR_SUCCESS, "RegQueryValueW: does the key exist");
            RegDeleteKeyA(k, "Sub"); RegDeleteKeyA(k, "Empty"); RegCloseKey(k); RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\KexTestRQ");
        }
    }
    typedef HRESULT (WINAPI *T_SFP)(HWND, int, HANDLE, DWORD, LPWSTR); typedef LPVOID (WINAPI *T_MV)(HANDLE, DWORD, DWORD, DWORD, SIZE_T); typedef HANDLE (WINAPI *T_CFM)(HANDLE, void *, DWORD, DWORD, DWORD, LPCSTR);
    typedef BOOL (WINAPI *T_UV)(LPCVOID); typedef LPVOID (WINAPI *T_VA)(LPVOID, SIZE_T, DWORD, DWORD); int i, ok = 0;
    LOG("[Office 2010: Clip Organizer]\n");
    {   /* a system DLL the program itself loads and frees around each call: the address kexnt keeps must stay good */
        T_SFP f = (T_SFP)GetProcAddress(kx, "SHGetFolderPathW"); WCHAR b[MAX_PATH]; CHECK(f != NULL, "SHGetFolderPathW exported");
        for (i = 0; f && i < 4; i++) { HMODULE h = LoadLibraryA("SHFOLDER.DLL"); b[0] = 0; if (SUCCEEDED(f(NULL, 0x1A, NULL, 0, b)) && b[1] == ':') ok++; if (h) FreeLibrary(h); }
        CHECK(ok == 4, "SHGetFolderPathW after SHFOLDER.DLL was freed by the program (%d of 4)", ok); }
    {   /* a reserved section whose first pages are committed already (the other side of MDAC's shared memory did it).
         * All calls into the system copy of kexnt.dll: it answers for VirtualAlloc and has to know the view */
        char sp[MAX_PATH]; HMODULE m = GetWindowsDirectoryA(sp, MAX_PATH - 24) ? GetModuleHandleA(lstrcatA(sp, "\\KERNELEX\\KEXNT.DLL")) : NULL; if (!m) m = kx;
        T_CFM cfm = (T_CFM)GetProcAddress(m, "CreateFileMappingA"); T_MV mv = (T_MV)GetProcAddress(m, "MapViewOfFile"); T_UV uv = (T_UV)GetProcAddress(m, "UnmapViewOfFile"); T_VA va = (T_VA)GetProcAddress(m, "VirtualAlloc");
        HANDLE h = cfm ? cfm(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 0x201000, NULL) : NULL; BYTE *v, *q;
        v = h ? mv(h, FILE_MAP_ALL_ACCESS, 0, 0, 0) : NULL; CHECK(v && va(v, 0x2000, MEM_COMMIT, PAGE_READWRITE), "commit the start of a reserved section"); if (v) uv(v);
        v = h ? mv(h, FILE_MAP_ALL_ACCESS, 0, 0, 0) : NULL; q = v ? va(v + 0x2000, 0x5000, MEM_COMMIT, PAGE_READWRITE) : NULL;
        CHECK(q == v + 0x2000 && v, "mapped again: commit behind the committed pages (%p, error %lu)", q, GetLastError()); if (q) q[0x4FFF] = 1;
        q = v ? va(v + 0x1FF000, 0x2000, MEM_COMMIT, PAGE_READWRITE) : NULL; CHECK(q != NULL, "commit at its end"); if (v) uv(v); if (h) CloseHandle(h);
        {   /* the view from an offset to the end (size 0): Windows 98 gives the section's start as its AllocationBase */
            typedef BOOL (WINAPI *T_VP)(LPVOID, SIZE_T, DWORD, DWORD *); T_VP vp = (T_VP)GetProcAddress(m, "VirtualProtect"); DWORD old = 0; MEMORY_BASIC_INFORMATION mi;
            h = cfm ? cfm(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 0x100000, NULL) : NULL; v = h ? mv(h, FILE_MAP_WRITE, 0, 0x10000, 0) : NULL;
            for (i = 0; i < 3; i++) { DWORD at = i == 0 ? 0 : i == 1 ? 0x20000 : 0xEF000; q = v ? va(v + at, 0x1000, MEM_COMMIT, PAGE_READWRITE) : NULL; CHECK(q == v + at && v, "view from an offset to the end: commit at +%lx (%p, error %lu)", at, q, GetLastError()); if (q) *q = 1; }
            if (v) uv(v); if (h) CloseHandle(h);
            h = cfm ? cfm(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x40000, NULL) : NULL; v = h ? mv(h, FILE_MAP_WRITE, 0, 0x10000, 0) : NULL; if (v) *v = 1;
            CHECK(v && vp && vp(v, 0x1000, PAGE_READONLY, &old) && VirtualQuery(v, &mi, sizeof mi) && mi.Protect == PAGE_READWRITE, "the same, VirtualProtect: acknowledged, not passed to Windows (%lx)", v ? mi.Protect : 0); if (v) uv(v); if (h) CloseHandle(h); } }
    {   DWORD id; HANDLE th; HRESULT hr = CoInitialize(NULL); IRow *r = NULL; IRowChange *rc = NULL; HRESULT e;
        g_ow_ev = CreateEventA(NULL, FALSE, FALSE, NULL); th = CreateThread(NULL, 0, ow_server, NULL, 0, &id); WaitForSingleObject(g_ow_ev, 5000);
        CHECK(g_ow_stm != NULL, "IRow marshals (KEXOLEDB.DLL registered)");
        e = g_ow_stm ? CoGetInterfaceAndReleaseStream(g_ow_stm, &g_iid_row, (void **)&r) : E_FAIL; CHECK(!e && r && (void *)r != (void *)&g_ow_objs[0], "a proxy for it (%08lx)", e);
        if (r) {
            LONG v = 0; WCHAR w[32] = {0}, w2[4]; BSTR bs = NULL; DBCOLUMNACCESS c[5]; memset(c, 0, sizeof c);
            c[0].pData = &v; c[0].columnid.eKind = DBKIND_PROPID; c[0].columnid.uName.ulPropid = 7; c[0].wType = DBTYPE_I4; c[0].cbMaxLen = 4;
            c[1].pData = w; c[1].columnid.eKind = DBKIND_NAME; c[1].columnid.uName.pwszName = L"Title"; c[1].wType = DBTYPE_WSTR; c[1].cbMaxLen = sizeof w;
            c[2] = c[1]; c[2].pData = &bs; c[2].wType = DBTYPE_BSTR; c[2].cbMaxLen = 4; c[3] = c[0]; c[3].columnid.uName.ulPropid = 99;
            e = r->lpVtbl->GetColumns(r, 3, c); CHECK(!e && v == 1234 && !lstrcmpW(w, L"old") && c[1].cbDataLen == 6 && g_ow_calls == 1 && g_ow_tid == id, "GetColumns: number and text (%08lx, %ld, length %lu, thread %lx)", e, v, (DWORD)c[1].cbDataLen, g_ow_tid);
            {   DBCOLUMNACCESS d[3]; ISequentialStream *ss = NULL; IUnknown *ur = (IUnknown *)-1; char hb[8] = ""; ULONG got = 0; LONG v2 = 0; BSTR b2 = NULL; static BYTE big[64]; CLSID pc; static const GUID sch = { 0x0C733AAE, 0x2A1C, 0x11CE, { 0xAD, 0xE5, 0, 0xAA, 0, 0x44, 0x77, 0x3D } };
                memset(d, 0, sizeof d); d[0].pData = &ss; d[0].columnid.eKind = DBKIND_PROPID; d[0].columnid.uName.ulPropid = 8; d[0].wType = DBTYPE_IUNKNOWN; d[0].cbMaxLen = 4;
                e = r->lpVtbl->GetColumns(r, 1, d); if (!e && ss) { e = ss->lpVtbl->Read(ss, hb, 5, &got); ss->lpVtbl->Release(ss); } CHECK(!e && ss && got == 5 && !lstrcmpA(hb, "hello"), "GetColumns: a stream, read without asking for its interface (%08lx, %lu \"%s\")", e, got, hb);
                d[1] = d[0]; d[1].pData = &ur; d[1].columnid.uName.ulPropid = 9; d[0] = c[2]; d[0].pData = &b2; d[2] = c[0]; d[2].pData = &v2;
                e = r->lpVtbl->GetColumns(r, 3, d); CHECK(e == DB_S_ERRORSOCCURRED && !d[0].dwStatus && b2 && d[1].dwStatus == DBSTATUS_E_CANTCONVERTVALUE && !ur && !d[2].dwStatus && v2 == 1234, "GetColumns: one object cannot travel, the others arrive (%08lx, %lu %lu %lu, %ld)", e, d[0].dwStatus, d[1].dwStatus, d[2].dwStatus, v2);
                if (b2) ((void (WINAPI *)(BSTR))GetProcAddress(GetModuleHandleA("OLEAUT32.DLL"), "SysFreeString"))(b2);
                memset(&d[0], 0, sizeof d[0]); d[0].pData = big; d[0].columnid.eKind = DBKIND_PROPID; d[0].columnid.uName.ulPropid = 10; d[0].wType = DBTYPE_BYTES; d[0].cbMaxLen = 0x7FFFFFFF;
                e = r->lpVtbl->GetColumns(r, 1, d); CHECK(!e && !memcmp(big, "0123456789", 10) && g_ow_max <= 0x1000000, "GetColumns: 'any size' tells the provider the real room (%08lx, %lx)", e, g_ow_max);
                e = CoGetPSClsid(&sch, &pc); CHECK(!e, "IRowSchemaChange has a proxy (%08lx)", e); }
            CHECK(bs && !lstrcmpW(bs, L"a basic string"), "GetColumns: BSTR"); if (bs) ((void (WINAPI *)(BSTR))GetProcAddress(GetModuleHandleA("OLEAUT32.DLL"), "SysFreeString"))(bs);
            e = r->lpVtbl->GetColumns(r, 1, c + 3); CHECK(e == DB_E_ERRORSOCCURRED && c[3].dwStatus == DBSTATUS_E_DOESNOTEXIST, "a column that does not exist (%08lx, status %lu)", e, c[3].dwStatus);
            e = r->lpVtbl->QueryInterface(r, &g_iid_rowchg, (void **)&rc); CHECK(!e && rc, "IRowChange (%08lx)", e);
            if (rc) {   /* input values: cbDataLen counts, cbMaxLen may be anything */
                static BYTE by[4096]; DBCOLUMNACCESS d; ULONG k; BYTE sum = 0; memset(&d, 0, sizeof d); d.columnid.eKind = DBKIND_NAME; d.columnid.uName.pwszName = L"Title"; d.wType = DBTYPE_WSTR; d.pData = (void *)L"hello"; d.cbDataLen = 10;
                for (k = 0; k < 2; k++) { d.cbMaxLen = k ? 0 : 10; g_ow_w[0] = 0; e = rc->lpVtbl->SetColumns(rc, 1, &d); CHECK(!e && !d.dwStatus && !lstrcmpW(g_ow_w, L"hello") && g_ow_len == 10 && g_ow_max >= 10, "SetColumns: text, cbMaxLen %lu (%08lx, length %lu, room %lu)", (DWORD)d.cbMaxLen, e, g_ow_len, g_ow_max); }
                for (k = 0; k < sizeof by; k++) sum += by[k] = (BYTE)(k * 7 + 1);
                d.wType = DBTYPE_BYTES; d.pData = by; d.cbDataLen = sizeof by; d.cbMaxLen = 0; e = rc->lpVtbl->SetColumns(rc, 1, &d); CHECK(!e && g_ow_len == sizeof by && g_ow_max >= sizeof by && g_ow_sum == sum, "SetColumns: 4096 bytes, cbMaxLen 0 (%08lx, %lu)", e, g_ow_len); }
            if (rc) { v = -5; lstrcpyW(w, L"a new title"); c[0].cbDataLen = 4; c[1].cbDataLen = lstrlenW(w) * 2; e = rc->lpVtbl->SetColumns(rc, 2, c); CHECK(!e && g_ow_i4 == -5 && !lstrcmpW(g_ow_w, L"a new title"), "SetColumns (%08lx, %ld)", e, g_ow_i4); rc->lpVtbl->Release(rc); }
            w2[0] = 0; c[1].pData = w2; c[1].cbMaxLen = sizeof w2; e = r->lpVtbl->GetColumns(r, 1, c + 1); CHECK(!e && c[1].dwStatus == DBSTATUS_S_TRUNCATED && !lstrcmpW(w2, L"a n") && c[1].cbDataLen == 22, "a short buffer (%08lx, status %lu, length %lu)", e, c[1].dwStatus, (DWORD)c[1].cbDataLen);
            { IUnknown *u = (IUnknown *)1; HROW hr2; e = r->lpVtbl->GetSourceRowset(r, &IID_IUnknown, &u, &hr2); CHECK(e == DB_E_NOSOURCEOBJECT && !u, "GetSourceRowset passes the error on (%08lx)", e); }
            r->lpVtbl->Release(r);
        }
        PostThreadMessageA(id, WM_QUIT, 0, 0); WaitForSingleObject(th, 5000); CloseHandle(th); CloseHandle(g_ow_ev); if (SUCCEEDED(hr)) CoUninitialize(); }
}

/* build 131: "kextest only NAME... [nopause]" runs the named tests in that order (hang bisection) */
static const struct { const char *n; void (*f)(void); } g_only[] = {
    { "srw", test_srw },
    { "office2010net", test_office2010net }, { "stgex", test_stgex }, { "gdipic", test_gdipic }, { "envblock", test_envblock }, { "xwnd", test_xwnd }, { "shcrdir", test_shcrdir },
    { "office2010misc", test_office2010misc },
    { "cv", test_cv },
    { "wait_on_address", test_wait_on_address },
    { "init_once", test_init_once },
    { "fls", test_fls },
    { "sysinfo", test_sysinfo },
    { "locale", test_locale },
    { "veh", test_veh },
    { "versions", test_versions },
    { "chromium", test_chromium },
    { "ntreg", test_ntreg },
    { "svcshape", test_svcshape },
    { "ntobj", test_ntobj },
    { "mitig", test_mitig },
    { "pids", test_pids }, { "aes", test_aes }, { "oddio", test_oddio }, { "emfxform", test_emfxform }, { "wxorigin", test_wxorigin }, { "drawtextbig", test_drawtextbig }, { "enumraster", test_enumraster }, { "rasterglyph", test_rasterglyph }, { "printing", test_printing }, { "ndrptrs", test_ndrptrs }, { "publisher", test_publisher }, { "pdfpages", test_pdfpages }, { "bigprint", test_bigprint }, { "prnrepair", test_prnrepair }, { "bdjob", test_bdjob }, { "bigcmt", test_bigcmt }, { "glyphmf", test_glyphmf }, { "intatom", test_intatom }, { "queuewait", test_queuewait }, { "blkconnect", test_blkconnect }, { "imgmany", test_imgmany }, { "manyobj", test_manyobj }, { "variant64", test_variant64 },
    { "shm", test_shm },
    { "stubs", test_stubs },
    { "spawn", test_spawn },
    { "pipes", test_pipes },
    { "lockfile", test_lockfile },
    { "dirhandle", test_dirhandle },
    { "iocp", test_iocp },
    { "waits", test_waits },
    { "layered", test_layered },
    { "layeredx", test_layered_xthread },
    { "assocreg", test_assocreg },
    { "spi", test_spi },
    { "fontmem", test_fontmem },
    { "gdiguard", test_gdiguard },
    { "dns", test_dns },
    { "tls_dll", test_tls_dll },
    { "tls_ole", test_tls_ole },
    { "dwrite", test_dwrite },
    { "coreaudio", test_coreaudio },
    { "capture", test_capture },
    { "adapters", test_adapters },
    { "ntldr", test_ntldr },
    { "vq_image", test_vq_image },
    { "tpwork", test_tpwork },
    { "opengl", test_opengl },
    { "draw_speed", test_draw_speed },
    { "glass", test_glass },
    { "gl_keepback", test_gl_keepback },
    { "clipboard", test_clipboard },
    { "handle_path", test_handle_path },
    { "positional_io", test_positional_io },
    { "zero_grow", test_zero_grow },
    { "datafile_res", test_datafile_res },
    { "ro_share", test_ro_share },
    { "gate", test_gate },
    { "simd_state", test_simd_state },
    { "cpu_avx", test_cpu_avx },
    { "alias_dirty", test_alias_dirty },
    { "dead_dup", test_dead_dup },
    { "pipe_stream", test_pipe_stream },
    { "jobs", test_jobs },
    { "file_dialog", test_file_dialog },
    { "file_dialog2", test_file_dialog2 },
    { "memory_status", test_memory_status },
    { "msgwait", test_msgwait },
    { "discard", test_discard },
    { "laa", test_laa },
    { "installer", test_installer },
    { "mods", test_mods },
    { "sbtoken", test_sbtoken },
    { "suspchild", test_suspchild },
    { "hangdump", test_hangdump },
};

int main(int argc, char **argv)
{
    OSVERSIONINFOA vi;
    int i;
    if (argc > 1 && !strcmp(argv[1], "tlschild")) return tls_child();
    if (argc > 2 && !strcmp(argv[1], "dwstep")) return dw_step(atoi(argv[2]));
    if (argc > 2 && !strcmp(argv[1], "loadlib")) {   /* build 131 hang hunt: LoadLibrary each named DLL, then exit */
        int j; g_log = fopen("kextest.log", "a");
        for (j = 2; j < argc; j++) { HMODULE h = LoadLibraryA(argv[j]); LOG("loadlib %s: %p (error %lu)\n", argv[j], (void *)h, h ? 0 : GetLastError()); }
        LOG("loadlib: exiting\n"); fclose(g_log); return 0;
    }
    if (argc > 3 && !strcmp(argv[1], "xwndchild")) return xwnd_child(argv[2], argv[3]);
    if (argc > 1 && !strcmp(argv[1], "exitthr")) return exit_thr();
    if (argc > 2 && !strcmp(argv[1], "exitrpc")) return exit_rpc(atoi(argv[2]));
    if (argc > 2 && !strcmp(argv[1], "richtext")) return rich_child(argv[2]);
    if (argc > 1 && !strcmp(argv[1], "sleeper")) { Sleep(60000); return 0; }
    if (argc > 1 && (!strcmp(argv[1], "dwrite") || !strcmp(argv[1], "dwritekx"))) {   /* [DirectWrite] alone */
        g_log = fopen("kextest_dwrite.log", "w");
        if (!strcmp(argv[1], "dwritekx")) {               /* with kextest's own kexnt.dll copy loaded first */
            char dllpath[MAX_PATH], *bs;
            GetModuleFileNameA(NULL, dllpath, MAX_PATH);
            if ((bs = strrchr(dllpath, '\\'))) { bs[1] = 0; strcat(dllpath, "kexnt.dll"); }
            kx = LoadLibraryA(dllpath);
            LOG("kexnt copy %p\n", (void *)kx);
        }
        test_dwrite();
        LOG("\n%d passed, %d failed\n", g_pass, g_fail);
        return g_fail;
    }
    if (argc > 2 && !strcmp(argv[1], "offtry")) return off_try(argv[2]);
    if (argc > 1 && !strcmp(argv[1], "fileoffs")) {     /* writes ~300 MB files to %TEMP% */
        for (i = 2; i < argc; i++) if (!strcmp(argv[i], "nopause")) g_nopause = 1;
        g_log = fopen("kextest.log", "a");
        file_offs();
        return finish(0);
    }
    if (argc > 3 && !strcmp(argv[1], "realtry")) return real_try(argv[2], (DWORD)strtoul(argv[3], NULL, 10));
    if (argc > 1 && !strcmp(argv[1], "rsrcbisect")) {    /* copies the DLL (~275 MB) to %TEMP% */
        const char *src = "C:\\WINDOWS\\Desktop\\chrome-win\\chrome.dll";
        for (i = 2; i < argc; i++) { if (!strcmp(argv[i], "nopause")) g_nopause = 1; else src = argv[i]; }
        g_log = fopen("kextest.log", "a");
        rsrc_bisect(src);
        return finish(0);
    }
    if (argc > 1 && !strcmp(argv[1], "rsrcimage")) {
        for (i = 2; i < argc; i++) if (!strcmp(argv[i], "nopause")) g_nopause = 1;
        g_log = fopen("kextest.log", "a");
        rsrc_image();
        return finish(0);
    }
    if (argc > 1 && !strcmp(argv[1], "realimage")) {    /* separate: copies the DLL (~275 MB) to %TEMP% */
        const char *src = "C:\\WINDOWS\\Desktop\\chrome-win\\chrome.dll";
        for (i = 2; i < argc; i++) { if (!strcmp(argv[i], "nopause")) g_nopause = 1; else src = argv[i]; }
        g_log = fopen("kextest.log", "a");
        real_image(src);
        return finish(0);
    }
    if (argc > 1 && !strcmp(argv[1], "bigimage")) {     /* separate: writes up to ~280 MB to %TEMP% */
        for (i = 2; i < argc; i++) if (!strcmp(argv[i], "nopause")) g_nopause = 1;
        g_log = fopen("kextest.log", "a");
        big_image();
        return finish(0);
    }
    if (argc > 2 && !strcmp(argv[1], "inhchild")) return inh_child(argv[2], argc > 3 ? argv[3] : NULL, argc > 4 ? argv[4] : NULL);
    if (argc > 1 && !strcmp(argv[1], "jobowner")) {       /* helper of the [job objects] test */
        char dllpath[MAX_PATH], *bs;
        GetModuleFileNameA(NULL, dllpath, MAX_PATH);
        if ((bs = strrchr(dllpath, '\\'))) { bs[1] = 0; strcat(dllpath, "kexnt.dll"); }
        if (!(kx = LoadLibraryA(dllpath))) return 1;
        return job_owner_child();
    }
    if (argc > 3 && !strcmp(argv[1], "laachild")) return laa_child(argv[2], argv[3]);   /* [above 2 GB] */
    if (argc > 3 && !strcmp(argv[1], "aliaschild")) return alias_child(argv[2], argv[3]);
    if (argc > 4 && !strcmp(argv[1], "osdchild")) return osd_child(argv[2], atoi(argv[3]), argv[4]);
    if (argc > 1 && !strcmp(argv[1], "laaidle")) { Sleep(argc > 2 ? atoi(argv[2]) : 20000); return 0; }
    if (argc > 1 && !strcmp(argv[1], "pipechild")) {      /* child half of the [named pipes] test */
        char dllpath[MAX_PATH], *bs;
        GetModuleFileNameA(NULL, dllpath, MAX_PATH);
        if ((bs = strrchr(dllpath, '\\'))) { bs[1] = 0; strcat(dllpath, "kexnt.dll"); }
        if (!(kx = LoadLibraryA(dllpath))) return 1;
        return pipe_child();
    }
    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "stress")) g_scale = 10;
        else if (!strcmp(argv[i], "nopause")) g_nopause = 1;
    }
    g_log = fopen("kextest.log", "a");     /* append: normal + stress runs in one file */
    CreateDirectoryA("C:\\KEXTEST", NULL);   /* build 207: the file tests write there; the install puts the tests elsewhere */
    vi.dwOSVersionInfoSize = sizeof(vi); GetVersionExA(&vi);
    LOG("kextest build %d\n", KEXNG_BUILD);
    LOG("kextest: host reports %lu.%lu.%lu platform %lu, scale %d\n", vi.dwMajorVersion, vi.dwMinorVersion,
        vi.dwBuildNumber & 0xFFFF, vi.dwPlatformId, g_scale);
    /* Load kexnt.dll from the same directory as this exe, so we test OUR copy
     * even when KernelEx has an older version loaded via KnownDLLs. */
    {
        char dllpath[MAX_PATH], *bs;
        GetModuleFileNameA(NULL, dllpath, MAX_PATH);
        if ((bs = strrchr(dllpath, '\\'))) { bs[1] = 0; strcat(dllpath, "kexnt.dll"); }
        else strcpy(dllpath, "kexnt.dll");
        kx = LoadLibraryA(dllpath);
        if (!kx) { LOG("cannot load %s (error %lu)\n", dllpath, GetLastError()); return finish(100); }
    }
    {
        char loaded[MAX_PATH];
        GetModuleFileNameA(kx, loaded, MAX_PATH);
        LOG("kexnt.dll loaded from %s (HMODULE %08lx)\n", loaded, (unsigned long)(DWORD_PTR)kx);
    }
    if (resolve()) { LOG("kexnt.dll is missing exports\n"); return finish(101); }
    if (argc > 1 && !strcmp(argv[1], "only")) {         /* build 131: chosen tests in the given order */
        int j, k;
        for (j = 2; j < argc; j++) {
            if (!strcmp(argv[j], "nopause")) continue;
            for (k = 0; k < (int)(sizeof(g_only) / sizeof(g_only[0])); k++) if (!strcmp(argv[j], g_only[k].n)) break;
            if (k == (int)(sizeof(g_only) / sizeof(g_only[0]))) { LOG("only: unknown test %s\n", argv[j]); continue; }
            LOG("only: %s\n", argv[j]); fflush(g_log);
            g_only[k].f();
        }
        LOG("\n%d passed, %d failed\n", g_pass, g_fail);
        return finish(g_fail);
    }
    if (argc > 1 && !strcmp(argv[1], "laa")) {          /* build 131: [above 2 GB] alone */
        test_laa(); test_alias_end(); test_ended_process(); test_bad_oldprot(); test_osd_table();
        LOG("\n%d passed, %d failed\n", g_pass, g_fail);
        return finish(g_fail);
    }
    if (argc > 1 && !strcmp(argv[1], "audio")) {        /* build 128: [Core Audio], microphone/loopback, adapters alone */
        test_coreaudio(); test_capture(); test_adapters();
        LOG("\n%d passed, %d failed\n", g_pass, g_fail);
        return finish(g_fail);
    }
    test_srw();
    test_cv();
    test_wait_on_address();
    test_init_once();
    test_fls();
    test_sysinfo();
    test_locale();
    test_veh();
    test_versions();
    test_chromium();
    test_ntreg();
    test_svcshape();
    test_ntobj();
    test_pids(); test_aes(); test_oddio(); test_printing(); test_ndrptrs(); test_publisher(); test_pdfpages(); test_bigprint(); test_prnrepair(); test_bdjob(); test_bigcmt(); test_glyphmf(); test_intatom(); test_emfxform(); test_wxorigin(); test_drawtextbig(); test_enumraster(); test_rasterglyph(); test_queuewait(); test_blkconnect();
    test_office2010net(); test_office2010misc(); test_stgex(); test_gdipic(); test_envblock(); test_xwnd(); test_shcrdir(); test_imgmany(); test_manyobj(); test_variant64();
    test_shm();
    test_stubs();
    test_spawn();
    test_pipes();
    test_lockfile();
    test_dirhandle();
    test_iocp();
    test_waits();
    test_layered();
    test_layered_xthread();
    test_assocreg();
    test_spi();
    test_fontmem();
    test_gdiguard();
    test_dns();
    test_tls_dll();
    test_tls_ole();
    test_heap_clear();
    test_dwrite();
    test_coreaudio();
    test_capture();
    test_adapters();
    test_ntldr();
    test_vq_image();
    test_tpwork();
    test_opengl();
    test_draw_speed();
    test_glass();
    test_gl_keepback();
    test_clipboard();
    test_handle_path();
    test_positional_io();
    test_zero_grow();
    test_datafile_res();
    test_ro_share();
    test_gate();
    test_simd_state();
    test_cpu_avx();
    test_alias_dirty();
    test_dead_dup();
    test_pipe_stream();
    test_jobs();
    test_file_dialog();
    test_file_dialog2();
    test_memory_status();
    test_msgwait();
    test_discard();
    test_laa();
    test_alias_end();
    test_ended_process(); test_bad_oldprot(); test_osd_table();
    test_installer();
    test_net48names(); test_longpathstart(); test_dblsep(); test_growmap(); test_asyncpos(); test_strongcsp(); test_randomrgn(); test_deadicon();
    LOG("\n%d passed, %d failed\n", g_pass, g_fail);
    return finish(g_fail);
}
