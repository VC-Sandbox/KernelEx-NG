/*
 * mitig_ext.c - M5 / S6: process mitigation policies that kexnt really enforces (KexNG\SandboxEnforce=1).
 *
 * SetProcessMitigationPolicy used to refuse everything with ERROR_NOT_SUPPORTED - the truth on Windows 98, but
 * Chromium's browser CHECKs some of these calls (sandbox/win/src/process_mitigations.cc:88) once its sandbox is on.
 * A policy is accepted here only when kexnt enforces it; everything else keeps the honest refusal, and
 * GetProcessMitigationPolicy reports exactly what is in force.
 *   ProcessStrictHandleCheckPolicy (3): using an invalid handle raises STATUS_INVALID_HANDLE (0xC0000008), as NT does
 *     with RaiseExceptionOnInvalidHandleReference. Enforced where programs pass handles through kexnt: CloseHandle and
 *     DuplicateHandle (source handle in this process). HandleExceptionsPermanentlyEnabled cannot be undone.
 * Not enforced (refused): DEP (no NX bit on Windows 98 paging), CFG, CET shadow stacks and the rest until their phase
 * of M5 implements them.
 * With SandboxEnforce=0 the previous answers stay (every policy refused, every policy reported off).
 */
#include "kexnt_common.h"

int kex_tok_on(void);
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);

static volatile LONG g_strict;            /* bit 0 raise on invalid handle, bit 1 permanent */

static void note(const char *what, DWORD a, DWORD b, DWORD c)
{
    static LONG n;
    if (InterlockedIncrement(&n) <= 30) kex_crashnote(what, a, b, c, 0);
}

/* sysinfo_ext.c: SetProcessMitigationPolicy with the switch on */
BOOL kex_mitig_set(int policy, PVOID buf, SIZE_T len)
{
    if (!buf || IsBadReadPtr(buf, len)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    switch (policy) {
    case 3: {                             /* ProcessStrictHandleCheckPolicy */
        DWORD f;
        if (len != sizeof(DWORD)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
        f = *(DWORD *)buf;
        if (f & ~3UL) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
        if ((g_strict & 2) && !(f & 1)) { SetLastError(ERROR_ACCESS_DENIED); return FALSE; }   /* permanent: cannot be turned off */
        InterlockedExchange(&g_strict, (LONG)(f | (g_strict & 2)));
        note("--- mitigation applied: strict handle checks (flags, -, -)", f, 0, 0);
        return TRUE;
    }
    }
    note("--- mitigation refused: not enforced on Windows 98 (policy, length, first DWORD)", (DWORD)policy, (DWORD)len, len >= 4 ? *(DWORD *)buf : 0);
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}
BOOL kex_mitig_get(int policy, PVOID buf, SIZE_T len)
{
    if (!buf || !len) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    memset(buf, 0, len);
    if (policy == 3 && len >= sizeof(DWORD)) *(DWORD *)buf = (DWORD)g_strict;
    return TRUE;
}

/* sec_ext.c / shm_ext.c: an invalid handle was used. Raises when the process asked for strict handle checks. */
void kex_mitig_invalid_handle(HANDLE h)
{
    if (!(g_strict & 1)) return;
    note("--- strict handle checks: invalid handle used, raising STATUS_INVALID_HANDLE (handle, -, -)", (DWORD)(ULONG_PTR)h, 0, 0);
    RaiseException(0xC0000008UL, 0, 0, NULL);
}
int kex_mitig_strict(void) { return (g_strict & 1) != 0; }
