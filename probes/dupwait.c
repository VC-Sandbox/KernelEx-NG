/* dupwait.c - probe: waiting for one object through two different handles (and the same handle twice). NT allows both when
 * not waiting for all. Run it as it is (plain Windows) and under a name with a KernelEx NT mode. DUPWAIT.EXE > out.txt */
#include <windows.h>
#include <stdio.h>
#ifndef MWMO_ALERTABLE
#define MWMO_ALERTABLE 2
#endif
typedef DWORD (WINAPI *EX)(DWORD, const HANDLE *, DWORD, DWORD, DWORD);
static void t(const char *n, HANDLE *h, int c)
{
    EX ex = (EX)(void *)GetProcAddress(GetModuleHandleA("USER32"), "MsgWaitForMultipleObjectsEx"); DWORD r[8], e[8]; int i;
    SetLastError(0); r[0] = WaitForMultipleObjects(c, h, FALSE, 50); e[0] = GetLastError();
    SetLastError(0); r[1] = WaitForMultipleObjectsEx(c, h, FALSE, 50, TRUE); e[1] = GetLastError();
    SetLastError(0); r[2] = MsgWaitForMultipleObjects(c, h, FALSE, 50, QS_ALLINPUT & 0xFF); e[2] = GetLastError();
    SetLastError(0); r[3] = ex ? ex(c, h, 50, QS_ALLINPUT & 0xFF, 0) : 0; e[3] = GetLastError();
    SetLastError(0); r[4] = WaitForMultipleObjects(c, h, TRUE, 50); e[4] = GetLastError();
    printf("%-34s", n); for (i = 0; i < 5; i++) printf(" %s=%lx/%lu", i == 0 ? "WFMO" : i == 1 ? "Ex" : i == 2 ? "MsgWait" : i == 3 ? "MsgWaitEx" : "all", r[i], e[i]); printf("\n");
}
int main(void)
{
    HANDLE a = CreateEventA(NULL, TRUE, FALSE, NULL), b = CreateEventA(NULL, TRUE, FALSE, NULL), a2, h[4], P = GetCurrentProcess(); MSG m;
    DuplicateHandle(P, a, P, &a2, 0, FALSE, DUPLICATE_SAME_ACCESS); PeekMessageA(&m, NULL, 0, 0, PM_NOREMOVE);
    h[0] = a; h[1] = b; t("two events", h, 2); h[1] = a2; t("one event, two handles", h, 2); h[1] = a; t("one handle twice", h, 2);
    h[0] = b; h[1] = a; h[2] = a2; t("b, a, a again", h, 3); SetEvent(a); t("b, a, a again (a set)", h, 3); ResetEvent(a); SetEvent(b); t("b, a, a again (b set)", h, 3);
    return 0;
}
