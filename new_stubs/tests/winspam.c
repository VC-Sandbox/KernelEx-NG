/*
 * winspam.c - WINSPAM.EXE: Zen 2 crash hunt. Loops what a window-list tool does: EnumWindows over all visible top-level
 * windows and their child windows, GetClassName + GetWindowText (= cross-process SendMessage WM_GETTEXT to every
 * other GUI thread, which wakes it from its message wait), GetWindowRect, GetWindowThreadProcessId.
 *   WINSPAM secs [threads] [pause_ms] [all|tray|null]   tray: only GetWindowText(Shell_TrayWnd); null: only
 *                                       SendMessageTimeout(Shell_TrayWnd, WM_NULL); enumchk: EnumWindows with a callback
 *                                       that calls nothing (lParam + ESP checks, int3 on mismatch); enumnest: the callback
 *                                       makes one nested thunked call (GetClassNameA), ESP-checked; probe: boundary checks
 *                                       recorded in a shared view (see wsprobe); cls|txt|rect|pid|kids: the callback calls
 *                                       only that one function per window. Log C:\WINSPAM.LOG
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_stop, g_rounds, g_calls;
static DWORD g_pause; static int g_mode; static HWND g_tray;   /* 0 all windows, 1 tray GetWindowText, 2 tray WM_NULL, 3 enumchk */

static BOOL CALLBACK child(HWND h, LPARAM l)
{
    char cls[64], txt[256]; RECT r;
    if (!IsWindowVisible(h)) return TRUE;
    GetClassNameA(h, cls, 64); txt[0] = 0; GetWindowTextA(h, txt, 256); GetWindowRect(h, &r);
    InterlockedIncrement(&g_calls);
    return TRUE;
}
static BOOL CALLBACK top(HWND h, LPARAM l)
{
    char cls[64], txt[256]; RECT r; DWORD pid;
    if (!IsWindowVisible(h)) return TRUE;
    GetClassNameA(h, cls, 64); txt[0] = 0; GetWindowTextA(h, txt, 256); GetWindowRect(h, &r);
    GetWindowThreadProcessId(h, &pid);
    InterlockedIncrement(&g_calls);
    EnumChildWindows(h, child, 0);
    return TRUE;
}

/* mode 3 (enumchk): EnumWindows/EnumChildWindows with a callback that calls NOTHING: it only checks its lParam (magic)
 * and returns TRUE (stdcall ret 8). Every EnumWindows call is wrapped in an ESP check. int3 on any mismatch. */
#define EMAGIC 0x5EA5EA5Eu
void *g_pEnumWindows, *g_pEnumChild;
BOOL CALLBACK cbnull(HWND h, LPARAM l);
__asm__(".text\n.globl _cbnull@8\n_cbnull@8:\n"
        "  cmpl $0x5EA5EA5E, 8(%esp)\n  je 1f\n  int3\n"
        "1: pushl $0x5EA5EA5E\n  pushl $_cbnull@8\n  pushl 12(%esp)\n  movl %esp, %eax\n"   /* EnumChildWindows(h, cbnull, magic) */
        "  .byte 0x90\n  popl %eax\n  popl %eax\n  popl %eax\n"
        "  movl $1, %eax\n  ret $8\n");
void enumchk(void);
__asm__(".text\n.globl _enumchk\n_enumchk:\n"
        "  pushl %esi\n  movl %esp, %esi\n"
        "  pushl $0x5EA5EA5E\n  pushl $_cbnull@8\n  call *_g_pEnumWindows\n"
        "  cmpl %esp, %esi\n  je 1f\n  int3\n"
        "1: popl %esi\n  ret\n");

/* mode 4 (enumnest): the callback makes ONE nested thunked call, GetClassNameA(h, buf, 64), ESP-checked; EnumWindows is
 * ESP-checked too. Nesting: 32-bit -> 16-bit USER (EnumWindows) -> 32-bit callback -> 16-bit USER (GetClassName). */
void *g_pGetClassName; char g_cbuf[64];
BOOL CALLBACK cbnest(HWND h, LPARAM l);
__asm__(".text\n.globl _cbnest@8\n_cbnest@8:\n"
        "  cmpl $0x5EA5EA5E, 8(%esp)\n  je 1f\n  int3\n"
        "1: pushl %esi\n  movl %esp, %esi\n"
        "  pushl $64\n  pushl $_g_cbuf\n  pushl 12(%esi)\n  call *_g_pGetClassName\n"
        "  cmpl %esp, %esi\n  je 2f\n  int3\n"
        "2: popl %esi\n  movl $1, %eax\n  ret $8\n");
void enumnest(void);
__asm__(".text\n.globl _enumnest\n_enumnest:\n"
        "  pushl %esi\n  movl %esp, %esi\n"
        "  pushl $0x5EA5EA5E\n  pushl $_cbnest@8\n  call *_g_pEnumWindows\n"
        "  cmpl %esp, %esi\n  je 1f\n  int3\n"
        "1: popl %esi\n  ret\n");

/* mode 5 (probe): instrumented 32 -> 16 -> 32 -> 16 chains with ESP checks at every boundary; records go to a named
 * shared view "WSPROBE_V1" (global linear address on Windows 98, written to C:\WINSPAM.VA) so they survive a blue
 * screen and can be dumped from outside. Points:
 *   1 after EnumWindows returns (outer round trip)       - ESP corrected after recording
 *   2 callback entry ESP differs from the round's first callback entry (same 16-bit frame each time)
 *   3 callback lParam != magic
 *   4 after the nested GetClassNameA                     - corrected
 *   5 after the nested GetWindowTextA                    - corrected
 * Record: {point, value (ESP delta or bad lParam), ESP, round}. Header: magic 'WSP1', count, rounds, callbacks. */
DWORD *g_view; DWORD g_cbesp; void *g_pGetWindowText;
void wsrec(void);   /* eax = point, edx = value; preserves all registers */
__asm__(".text\n.globl _wsrec\n_wsrec:\n"
        "  pushl %ecx\n  pushl %ebx\n  movl _g_view, %ebx\n  testl %ebx, %ebx\n  jz 1f\n"
        "  movl $1, %ecx\n  lock xaddl %ecx, 4(%ebx)\n  cmpl $4000, %ecx\n  jae 1f\n"
        "  shll $4, %ecx\n  leal 64(%ebx,%ecx), %ecx\n  movl %eax, (%ecx)\n  movl %edx, 4(%ecx)\n"
        "  leal 12(%esp), %eax\n  movl %eax, 8(%ecx)\n  movl 8(%ebx), %eax\n  movl %eax, 12(%ecx)\n  movl (%ecx), %eax\n"
        "1: popl %ebx\n  popl %ecx\n  ret\n");
BOOL CALLBACK cbprobe(HWND h, LPARAM l);
__asm__(".text\n.globl _cbprobe@8\n_cbprobe@8:\n"
        "  movl _g_view, %eax\n  incl 12(%eax)\n"
        "  movl _g_cbesp, %eax\n  testl %eax, %eax\n  jnz 1f\n  movl %esp, _g_cbesp\n  jmp 2f\n"
        "1: cmpl %esp, %eax\n  je 2f\n  movl %esp, %edx\n  subl %eax, %edx\n  movl $2, %eax\n  call _wsrec\n"
        "2: cmpl $0x5EA5EA5E, 8(%esp)\n  je 3f\n  movl 8(%esp), %edx\n  movl $3, %eax\n  call _wsrec\n"
        "3: pushl %esi\n  movl %esp, %esi\n"
        "  pushl $64\n  pushl $_g_cbuf\n  pushl 8(%esi)\n  call *_g_pGetClassName\n"
        "  cmpl %esp, %esi\n  je 4f\n  movl %esp, %edx\n  subl %esi, %edx\n  movl $4, %eax\n  call _wsrec\n  movl %esi, %esp\n"
        "4: pushl $64\n  pushl $_g_cbuf\n  pushl 8(%esi)\n  call *_g_pGetWindowText\n"
        "  cmpl %esp, %esi\n  je 5f\n  movl %esp, %edx\n  subl %esi, %edx\n  movl $5, %eax\n  call _wsrec\n  movl %esi, %esp\n"
        "5: popl %esi\n  movl $1, %eax\n  ret $8\n");
void wsprobe(void);
__asm__(".text\n.globl _wsprobe\n_wsprobe:\n"
        "  pushl %esi\n  pushl %edi\n  pushl %ebx\n  pushl %ebp\n  movl %esp, %esi\n  movl $0, _g_cbesp\n"
        "  movl _g_view, %eax\n  incl 8(%eax)\n"
        "  pushl $0x5EA5EA5E\n  pushl $_cbprobe@8\n  call *_g_pEnumWindows\n"
        "  cmpl %esp, %esi\n  je 1f\n  movl %esp, %edx\n  subl %esi, %edx\n  movl $1, %eax\n  call _wsrec\n  movl %esi, %esp\n"
        "1: popl %ebp\n  popl %ebx\n  popl %edi\n  popl %esi\n  ret\n");

/* modes 6-10: the top-level callback calls exactly ONE function on every visible window, to find which part of a
 * window-list tool's work is needed: 6 GetClassNameA, 7 GetWindowTextA, 8 GetWindowRect, 9 GetWindowThreadProcessId,
 * 10 EnumChildWindows (with a do-nothing child callback). */
static BOOL CALLBACK kidnull(HWND h, LPARAM l) { (void)h; (void)l; return TRUE; }
static BOOL CALLBACK one(HWND h, LPARAM l)
{
    char b[256]; RECT r; DWORD pid;
    if (!IsWindowVisible(h)) return TRUE;
    switch (g_mode) {
    case 6: GetClassNameA(h, b, 64); break;
    case 7: GetWindowTextA(h, b, 256); break;
    case 8: GetWindowRect(h, &r); break;
    case 9: GetWindowThreadProcessId(h, &pid); break;
    case 10: EnumChildWindows(h, kidnull, 0); break;
    }
    InterlockedIncrement(&g_calls);
    return TRUE;
}
static DWORD WINAPI spam(LPVOID p)
{
    (void)p;
    char txt[256]; DWORD r;
    while (!g_stop) {
        if (g_mode >= 6) EnumWindows(one, 0);
        else if (g_mode == 5) wsprobe();
        else if (g_mode == 4) enumnest();
        else if (g_mode == 3) enumchk();
        else if (g_mode == 0) EnumWindows(top, 0);
        else if (g_mode == 1) { GetWindowTextA(g_tray, txt, 256); InterlockedIncrement(&g_calls); }
        else { SendMessageTimeoutA(g_tray, WM_NULL, 0, 0, SMTO_NORMAL, 1000, &r); InterlockedIncrement(&g_calls); }
        InterlockedIncrement(&g_rounds); if (g_pause) Sleep(g_pause);
    }
    return 0;
}
int main(int argc, char **argv)
{
    int secs = argc > 1 ? atoi(argv[1]) : 60, nt = argc > 2 ? atoi(argv[2]) : 1, i; HANDLE h[8]; DWORD tid, t0;
    FILE *log = fopen("C:\\WINSPAM.LOG", "a");
    g_pause = argc > 3 ? strtoul(argv[3], NULL, 10) : 0;
    g_mode = argc > 4 ? (!strcmp(argv[4], "tray") ? 1 : !strcmp(argv[4], "null") ? 2 : !strcmp(argv[4], "enumchk") ? 3 : !strcmp(argv[4], "enumnest") ? 4 : !strcmp(argv[4], "probe") ? 5 :
             !strcmp(argv[4], "cls") ? 6 : !strcmp(argv[4], "txt") ? 7 : !strcmp(argv[4], "rect") ? 8 :
             !strcmp(argv[4], "pid") ? 9 : !strcmp(argv[4], "kids") ? 10 : 0) : 0;
    g_pGetWindowText = (void *)GetProcAddress(GetModuleHandleA("USER32.DLL"), "GetWindowTextA");
    if (g_mode == 5) {
        HANDLE fm = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x20000, "WSPROBE_V1");
        FILE *va = fopen("C:\\WINSPAM.VA", "w");
        g_view = fm ? (DWORD *)MapViewOfFile(fm, FILE_MAP_WRITE, 0, 0, 0) : NULL;
        if (g_view) { memset(g_view, 0, 0x20000); g_view[0] = 0x31505357; }
        if (va) { fprintf(va, "view %08lx\n", (DWORD)(ULONG_PTR)g_view); fclose(va); }
        nt = 1;
    }
    g_pGetClassName = (void *)GetProcAddress(GetModuleHandleA("USER32.DLL"), "GetClassNameA");
    g_pEnumWindows = (void *)GetProcAddress(GetModuleHandleA("USER32.DLL"), "EnumWindows");
    g_pEnumChild = (void *)GetProcAddress(GetModuleHandleA("USER32.DLL"), "EnumChildWindows");
    g_tray = FindWindowA("Shell_TrayWnd", NULL);
    if (nt < 1) nt = 1;
    if (nt > 8) nt = 8;
    fprintf(log, "\n##### WINSPAM %d s, %d thread(s), pause %lu ms\n", secs, nt, g_pause); fflush(log);
    for (i = 0; i < nt; i++) h[i] = CreateThread(NULL, 0, spam, NULL, 0, &tid);
    t0 = GetTickCount();
    while (GetTickCount() - t0 < (DWORD)secs * 1000) {
        Sleep(5000); fprintf(log, "  %3lu s: %ld rounds, %ld windows queried\n", (GetTickCount() - t0) / 1000, g_rounds, g_calls); fflush(log);
    }
    g_stop = 1; WaitForMultipleObjects(nt, h, TRUE, 5000);
    if (g_view) fprintf(log, "probe: %lu records, %lu rounds, %lu callbacks\n", g_view[1], g_view[2], g_view[3]);
    fprintf(log, "result: %ld rounds, %ld windows queried\n", g_rounds, g_calls); fclose(log);
    return 0;
}
