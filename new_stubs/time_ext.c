/*
 * time_ext.c - build 216: the time of day without KERNEL32's lock (GetLocalTime, GetSystemTime, GetSystemTimeAsFileTime).
 *
 * Windows 98's GetLocalTime, and with it the other two, takes KERNEL32's global lock and calls DOS twice (INT 21h 2Ah and 2Ch). DOS
 * runs under the VMM's critical section. At shutdown CONFIGMG owns that section while it waits for KERNEL32's lock: a program that
 * asks for the time at that moment and the shutdown wait for each other for ever, Windows hangs at a black screen (memory dump
 * 2026-12-23; probes/timehang.c). Browsers ask for the time all the time.
 *
 * Here: base + GetTickCount, no lock, no DOS call. Once a second the next caller compares it with DOS's clock, through VWIN32's
 * documented DeviceIoControl (VWIN32_DIOC_DOS_IOCTL = INT 21h) and so without KERNEL32's lock: if DOS cannot answer, one thread waits
 * and nobody waits for it. DOS's clock goes in steps of some 55 ms and is never ahead of the true time, so the base is only moved
 * forward; more than a second back means that somebody set the clock.
 * Only for programs that run under kexnt; Windows 98 programs keep Windows' own functions.
 */
#define KEX_TIME_EXT                                      /* kexnt_common.h: the real functions here */
#include "kexnt_common.h"

typedef struct { DWORD ebx, edx, ecx, eax, edi, esi, flags; } DREGS;
typedef struct { ULONGLONG loc, utc; DWORD tick; } TBASE;
static TBASE g_b[2]; static volatile LONG g_seq;          /* 0: none yet; the newest is g_b[g_seq & 1] */
static volatile LONG g_busy; static HANDLE g_vw; static volatile LONG g_mode;   /* 0 not looked, 1 VWIN32, 2 Windows' own function */

static ULONGLONG u64(const FILETIME *f) { return ((ULONGLONG)f->dwHighDateTime << 32) | f->dwLowDateTime; }
static void ft(ULONGLONG v, FILETIME *f) { f->dwLowDateTime = (DWORD)v; f->dwHighDateTime = (DWORD)(v >> 32); }

static BOOL int21(DWORD ah, DREGS *r)
{
    DWORD n; ZeroMemory(r, sizeof(*r)); r->eax = ah << 8; r->flags = 0;
    return DeviceIoControl(g_vw, 1, r, sizeof(*r), r, sizeof(*r), &n, NULL);
}
static DWORD g_own_tick;
static BOOL dos_now(SYSTEMTIME *s, BOOL force)
{
    DREGS a, t, b; int i;
    if (!g_mode) {
        HANDLE h = kex_is_win9x() ? CreateFileA("\\\\.\\vwin32", 0, 0, NULL, 0, FILE_FLAG_DELETE_ON_CLOSE, NULL) : INVALID_HANDLE_VALUE;
        if (h == INVALID_HANDLE_VALUE) InterlockedCompareExchange((LONG *)&g_mode, 2, 0);
        else { g_vw = h; InterlockedExchange((LONG *)&g_mode, 1); }
    }
    if (g_mode == 1)
        for (i = 0; i < 3; i++) {
            if (!int21(0x2A, &a) || !int21(0x2C, &t) || !int21(0x2A, &b)) break;
            if ((WORD)a.edx != (WORD)b.edx) continue;     /* midnight in between */
            s->wYear = (WORD)a.ecx; s->wMonth = (WORD)((a.edx >> 8) & 255); s->wDay = (WORD)(a.edx & 255); s->wDayOfWeek = (WORD)(a.eax & 255);
            s->wHour = (WORD)((t.ecx >> 8) & 255); s->wMinute = (WORD)(t.ecx & 255); s->wSecond = (WORD)((t.edx >> 8) & 255);
            s->wMilliseconds = (WORD)((t.edx & 255) * 10);
            if (s->wYear >= 1980 && s->wYear < 2100 && s->wMonth - 1u < 12 && s->wDay - 1u < 31 && s->wHour < 24 && s->wMinute < 60 && s->wSecond < 60 && s->wMilliseconds < 1000) return TRUE;
            break;
        }
    /* a sandboxed process: KXSBX.VXD refuses it VWIN32's device. Windows' own function then, but once a minute at most */
    if (g_seq && !force && GetTickCount() - g_own_tick < 60000) return FALSE;
    g_own_tick = GetTickCount();
    GetLocalTime(s);
    return TRUE;
}

static void refresh(BOOL force)                           /* by one thread at a time */
{
    SYSTEMTIME s; FILETIME l, u; ULONGLONG c, pred; DWORD t; LONG q = g_seq; TBASE *n = &g_b[(q + 1) & 1], *o = &g_b[q & 1];
    BOOL got = dos_now(&s, force) && SystemTimeToFileTime(&s, &l);
    t = GetTickCount();
    if (!got) {                                           /* go on from the old base */
        if (!q) return;
        *n = *o; n->loc += (ULONGLONG)(DWORD)(t - o->tick) * 10000; n->utc += (ULONGLONG)(DWORD)(t - o->tick) * 10000; n->tick = t;
        InterlockedIncrement((LONG *)&g_seq); return;
    }
    c = u64(&l);
    if (q && !force) {
        pred = o->loc + (ULONGLONG)(DWORD)(t - o->tick) * 10000;
        if (pred > c && pred - c <= 10000000ULL) { c = pred; ft(c, &l); }
    }
    n->loc = c; n->tick = t; n->utc = LocalFileTimeToFileTime(&l, &u) ? u64(&u) : c;
    InterlockedIncrement((LONG *)&g_seq);
}
static void now(ULONGLONG *loc, ULONGLONG *utc)
{
    TBASE b; LONG q; DWORD t, le = 0;
    for (;;) {
        q = g_seq; b = g_b[q & 1]; t = GetTickCount();
        if (q != g_seq) continue;                         /* a new base meanwhile */
        if (q && (DWORD)(t - b.tick) < 1000) break;
        if (InterlockedCompareExchange((LONG *)&g_busy, 1, 0) == 0) {
            le = GetLastError(); refresh(FALSE); InterlockedExchange((LONG *)&g_busy, 0); SetLastError(le);
            if (g_seq != q) continue;
            if (q) break;
        }
        if (q) break;                                     /* another thread is at it: the old base is good enough */
        Sleep(0);
    }
    t -= b.tick; *loc = b.loc + (ULONGLONG)t * 10000; *utc = b.utc + (ULONGLONG)t * 10000;
}

VOID KEXAPI kex_GetSystemTimeAsFileTime(LPFILETIME f) { ULONGLONG l, u; now(&l, &u); ft(u, f); }
VOID KEXAPI kex_GetSystemTime(LPSYSTEMTIME s) { ULONGLONG l, u; FILETIME f; now(&l, &u); ft(u, &f); FileTimeToSystemTime(&f, s); }
VOID KEXAPI kex_GetLocalTime(LPSYSTEMTIME s) { ULONGLONG l, u; FILETIME f; now(&l, &u); ft(l, &f); FileTimeToSystemTime(&f, s); }
static BOOL was_set(BOOL r)
{
    DWORD le = GetLastError();
    if (r) { while (InterlockedCompareExchange((LONG *)&g_busy, 1, 0)) Sleep(1); refresh(TRUE); InterlockedExchange((LONG *)&g_busy, 0); }
    SetLastError(le); return r;
}
BOOL KEXAPI kex_SetLocalTime(const SYSTEMTIME *s) { return was_set(SetLocalTime(s)); }
BOOL KEXAPI kex_SetSystemTime(const SYSTEMTIME *s) { return was_set(SetSystemTime(s)); }
