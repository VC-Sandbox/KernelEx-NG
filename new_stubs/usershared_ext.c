/*
 * usershared_ext.c - KUSER_SHARED_DATA, the page at 7FFE0000h (after build 226).
 *
 * On NT every process sees one read-only page of the kernel there: the time, the tick count, the version, the processor's
 * features. Go's runtime reads the time from it (nanotime, time.now) without calling Windows. Windows 98 has nothing there,
 * the first read faulted. The page is made at that first fault, and from then on a thread of kexnt's keeps the times in it
 * current (about every 10 ms; NT: 1 to 15.6 ms). Programs that never read it have neither the page nor the thread.
 * probes/usershd.c.
 */
#include "kexnt_common.h"
FARPROC kex_prev_impl(const char *dll, const char *name);   /* gdiguard_ext.c */
#define USD ((BYTE *)0x7FFE0000)
VOID WINAPI kex_GetSystemTimeAsFileTime(LPFILETIME f);     /* time_ext.c */
ULONGLONG KEXAPI kex_GetTickCount64(void);
HANDLE kex_service_thread(SIZE_T stack, LPTHREAD_START_ROUTINE fn, LPVOID arg, DWORD flags, LPDWORD tid);
BOOL kex_profile_nt_version(PDWORD major, PDWORD minor, PDWORD build);
void kex_trace(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);

static volatile LONG g_state;            /* 0 not there, 1 being made, 2 there, 3 not possible */

/* KSYSTEM_TIME: low, high, high again. A reader takes high, low, high again until both highs agree: written the other way round */
static void put(DWORD at, ULONGLONG v)
{
    volatile DWORD *p = (volatile DWORD *)(USD + at);
    p[2] = (DWORD)(v >> 32); p[0] = (DWORD)v; p[1] = (DWORD)(v >> 32);
}
static void times(void)
{
    ULONGLONG ms = kex_GetTickCount64(); FILETIME f;
    kex_GetSystemTimeAsFileTime(&f);
    put(0x08, ms * 10000);                                               /* InterruptTime */
    put(0x14, ((ULONGLONG)f.dwHighDateTime << 32) | f.dwLowDateTime);    /* SystemTime */
    *(volatile DWORD *)USD = (DWORD)ms; put(0x320, ms);                  /* TickCount; the multiplier below makes it milliseconds */
}
static DWORD WINAPI keeper(LPVOID p) { (void)p; SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL); for (;;) { times(); Sleep(10); } return 0; }

/* veh_ext.c, before the program's handlers: a read in the page? 1 = it is there now, read again */
int kex_usershared_fault(PEXCEPTION_RECORD rec)
{
    DWORD maj = 10, min = 0, build = 19044, tid, i; TIME_ZONE_INFORMATION tz; char a[MAX_PATH]; HANDLE t; MEMORYSTATUS ms;
    if (rec->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || rec->NumberParameters < 2 || rec->ExceptionInformation[0] ||
        (rec->ExceptionInformation[1] & ~0xFFFUL) != (DWORD)(ULONG_PTR)USD) return 0;
    if ((i = (DWORD)InterlockedCompareExchange(&g_state, 1, 0)) != 0) {
        while (g_state == 1) Sleep(1);
        return i != 2 && g_state == 2;                /* there before the read: it is another kind of fault */
    }
    if (VirtualAlloc(USD, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) != (LPVOID)USD) { g_state = 3; kex_trace("7FFE0000h: no page to be had there", GetLastError(), 0, 0, 0); return 0; }
    *(DWORD *)(USD + 0x04) = 0x01000000;                                 /* TickCountMultiplier: 1 tick = 1 ms */
    switch (GetTimeZoneInformation(&tz)) { case TIME_ZONE_ID_DAYLIGHT: tz.Bias += tz.DaylightBias; break; case TIME_ZONE_ID_STANDARD: tz.Bias += tz.StandardBias; break; }
    put(0x20, (ULONGLONG)((LONGLONG)tz.Bias * 600000000LL));
    if (GetWindowsDirectoryA(a, sizeof(a))) MultiByteToWideChar(CP_ACP, 0, a, -1, (WCHAR *)(USD + 0x30), 260);     /* NtSystemRoot */
    kex_profile_nt_version(&maj, &min, &build);
    *(DWORD *)(USD + 0x260) = build; *(DWORD *)(USD + 0x264) = 1; USD[0x268] = 1;           /* NtProductType: workstation */
    *(DWORD *)(USD + 0x26C) = maj; *(DWORD *)(USD + 0x270) = min;
    {   typedef BOOL (WINAPI *T)(DWORD); T has = (T)(void *)kex_prev_impl("KERNEL32.DLL", "IsProcessorFeaturePresent");      /* KernelEx's */
        for (i = 0; has && i < 64; i++) USD[0x274 + i] = has(i) ? 1 : 0; }
    ms.dwLength = sizeof(ms); GlobalMemoryStatus(&ms); *(DWORD *)(USD + 0x2E8) = ms.dwTotalPhys >> 12;
    times();
    t = kex_service_thread(0x4000, keeper, NULL, 0, &tid); if (t) CloseHandle(t);
    g_state = 2; kex_trace("7FFE0000h: the program reads NT's shared page, it has one now (thread)", tid, t != NULL, 0, 0);
    return 1;
}
