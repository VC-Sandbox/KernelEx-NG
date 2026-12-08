/*
 * hwbp_ext.c - KernelEx-NG diagnostic: logging hardware breakpoints (no program code is changed).
 *
 * Build 170 (Chromium plan W2): a Chromium renderer ends itself while its page loads (blank tab) and nothing kexnt
 * sees says why; a debugger changes Chromium's behaviour (chrome_elf CHECKs under KEXDBG). This uses the CPU's debug
 * registers instead: HKLM\Software\KernelEx\KexNG\HwBreak (string) =
 *     "<command-line part>|<module>+<hex offset>[,<module>+<hex offset>...]"     (up to 4 addresses)
 * e.g. "--type=renderer|CHROME.DLL+89e44a0,CHROME.DLL+1784e460". In every process whose command line contains the part,
 * a kexnt thread puts the addresses into DR0-DR3 of every thread (new threads within 100 ms), and a vectored handler
 * logs each hit to KEXCRASH (first 5 per address: address, return address, thread, then the EBP caller chain) and
 * continues with the resume flag set. An offset ending in 'r' (ring mode, for a task runner) logs nothing per hit but
 * remembers the base::Location of the last 24 tasks per thread, written to KEXCRASH when the process ends; 'p' logs
 * the arguments and the words they point at for the first 3 hits (to find a structure layout).
 * Not set (the default) = nothing runs.
 */
#include "kexnt_common.h"
#include <tlhelp32.h>

void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
void kex_crashlog_callers(const char *what, DWORD ebp, int max);
void kex_crashlog_arm(void);
PVOID KEXAPI kex_AddVectoredExceptionHandler(ULONG first, PVECTORED_EXCEPTION_HANDLER fn);
FARPROC kex_prev_impl(const char *dll, const char *name);

static char *chr_(char *s, char c) { for (; *s; s++) if (*s == c) return s; return NULL; }
static BOOL has_(const char *h, const char *n) { int i; for (; *h; h++) { for (i = 0; n[i] && h[i] == n[i]; i++) ; if (!n[i]) return TRUE; } return !*n; }
static DWORD hexval(const char *p) { DWORD v = 0; for (; *p; p++) { int d = *p >= '0' && *p <= '9' ? *p - '0' : (*p | 32) >= 'a' && (*p | 32) <= 'f' ? (*p | 32) - 'a' + 10 : -1; if (d < 0) break; v = v * 16 + d; } return v; }
static DWORD g_bp[4], g_hits[4]; static int g_nbp;
static char g_mod[4][32]; static DWORD g_off[4];
#define MAXT 256
static int g_ring[4];                                  /* 2 = dump mode: log arguments + what they point at */                                  /* 1 = ring mode: remember the task Locations, log nothing */
#define RT 48
#define RN 24
static struct { DWORD tid, n; DWORD fn[RN], file[RN], line[RN], tick[RN]; } g_rt[RT];
static DWORD g_dll_lo, g_dll_hi; static volatile LONG g_rhits, g_rrec, g_rnoloc;
static BOOL is_path(DWORD a)
{
    const char *c = (const char *)(ULONG_PTR)a; int i, sl = 0, dot = 0;
    if (a < g_dll_lo || a >= g_dll_hi) return FALSE;
    for (i = 0; i < 120 && c[i]; i++) {                 /* "content\child\x.cc": printable, a backslash, ".c" / ".h" */
        if (c[i] < 0x20 || c[i] > 0x7e) return FALSE;
        if (c[i] == '\\') sl = 1;
        if (c[i] == '.' && (c[i + 1] == 'c' || c[i + 1] == 'h')) dot = 1;
    }
    return sl && dot && !c[i];
}
static BOOL is_name(DWORD a)
{
    const char *c = (const char *)(ULONG_PTR)a; int i;
    if (a < g_dll_lo || a >= g_dll_hi) return FALSE;
    for (i = 0; i < 3; i++) if (c[i] < 0x21 || c[i] > 0x7e) return FALSE;
    return TRUE;
}
/* a base::Location {function_name, file_name, line, pc} somewhere in the first words the stack arguments point at */
static void ring_note(PCONTEXT c)
{
    DWORD tid = GetCurrentThreadId(), *sp = (DWORD *)c->Esp; int i, j, k, slot = -1;
    for (k = 0; k < RT; k++) { if (g_rt[k].tid == tid) { slot = k; break; } if (!g_rt[k].tid && slot < 0) slot = k; }
    InterlockedIncrement(&g_rhits);
    if (slot < 0) return;
    for (i = 1; i <= 6; i++) {
        DWORD *p;
        if (IsBadReadPtr(sp + i, 4)) break;
        p = (DWORD *)(ULONG_PTR)sp[i];
        if ((DWORD)(ULONG_PTR)p < 0x10000 || IsBadReadPtr(p, 0x40)) continue;
        for (j = 1; j < 14; j++) if (is_path(p[j]) && p[j + 1] < 100000) {
            DWORD n;
            if (!g_rt[slot].tid) g_rt[slot].tid = tid;
            n = g_rt[slot].n++ % RN;
            g_rt[slot].fn[n] = is_name(p[j - 1]) ? p[j - 1] : 0; g_rt[slot].file[n] = p[j];
            g_rt[slot].line[n] = p[j + 1]; g_rt[slot].tick[n] = GetTickCount();
            InterlockedIncrement(&g_rrec); return;
        }
    }
}
void kex_crashnote_text(const char *text);
static char *ap_s(char *o, const char *s, int max) { while (*s && max-- > 0) *o++ = *s++; *o = 0; return o; }
static char *ap_x(char *o, DWORD v) { int k; for (k = 28; k >= 0; k -= 4) *o++ = "0123456789abcdef"[(v >> k) & 15]; *o = 0; return o; }
static char *ap_d(char *o, DWORD v) { char t[12]; int i = 0; do { t[i++] = (char)('0' + v % 10); v /= 10; } while (v); while (i) *o++ = t[--i]; *o = 0; return o; }
/* crashlog_ext.c log_exit: the last tasks of every thread of this process (ring mode only) */
void kex_hwbp_dump(void)
{
    int k, i; char t[300];
    if (!g_nbp || !(g_ring[0] | g_ring[1] | g_ring[2] | g_ring[3])) return;
    kex_crashnote("HW BREAK task ring: hits, recorded, dll start, dll end", (DWORD)g_rhits, (DWORD)g_rrec, g_dll_lo, g_dll_hi);
    for (k = 0; k < RT; k++) {
        DWORD n = g_rt[k].n;
        if (!g_rt[k].tid || !n) continue;
        { char *o = ap_s(t, "--- HW BREAK task ring: thread ", 99); o = ap_x(o, g_rt[k].tid); o = ap_s(o, ", tasks ", 99); o = ap_d(o, n);
          ap_s(o, ", last ones (oldest first, tick function file:line):\r\n", 99); }
        kex_crashnote_text(t);
        for (i = n > RN ? (int)(n - RN) : 0; i < (int)n; i++) {
            int x = i % RN; const char *f = (const char *)(ULONG_PTR)g_rt[k].file[x], *fn = (const char *)(ULONG_PTR)g_rt[k].fn[x];
            {   char *o = ap_s(t, "      ", 9); o = ap_d(o, g_rt[k].tick[x]); o = ap_s(o, " ", 2); o = ap_s(o, fn ? fn : "?", 40);
                o = ap_s(o, " ", 2); o = ap_s(o, f, 90); o = ap_s(o, ":", 2); o = ap_d(o, g_rt[k].line[x]); ap_s(o, "\r\n", 3); }
            kex_crashnote_text(t);
        }
    }
}
static DWORD g_armed[MAXT]; static int g_narmed;

static LONG CALLBACK hw_veh(PEXCEPTION_POINTERS ep)
{
    PCONTEXT c = ep->ContextRecord; int i;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP) return EXCEPTION_CONTINUE_SEARCH;
    for (i = 0; i < g_nbp; i++) if (g_bp[i] && c->Eip == g_bp[i]) break;
    if (i == g_nbp) return EXCEPTION_CONTINUE_SEARCH;
    if (g_ring[i] == 2) {
        if (InterlockedIncrement((LONG *)&g_hits[i]) <= 3) {
            DWORD *sp = (DWORD *)c->Esp; int a, w;
            kex_crashnote("HW BREAK dump: ecx, esp, ret, hit", c->Ecx, c->Esp, IsBadReadPtr(sp, 4) ? 0 : sp[0], g_hits[i]);
            for (a = 0; a <= 4; a++) {
                DWORD *q = (DWORD *)(ULONG_PTR)(a == 0 ? c->Ecx : (IsBadReadPtr(sp + a, 4) ? 0 : sp[a]));
                if ((DWORD)(ULONG_PTR)q < 0x10000 || IsBadReadPtr(q, 0x40)) continue;
                for (w = 0; w < 16; w += 4) kex_crashnote(a == 0 ? "  [ecx] words" : "  [arg] words", q[w], q[w + 1], q[w + 2], q[w + 3]);
            }
        }
    }
    else if (g_ring[i]) ring_note(c);
    else if (InterlockedIncrement((LONG *)&g_hits[i]) <= 5) {
        char t[160]; DWORD ret = 0;
        if (!IsBadReadPtr((void *)c->Esp, 4)) ret = *(DWORD *)c->Esp;
        DWORD arg1 = IsBadReadPtr((void *)(c->Esp + 4), 4) ? 0 : *(DWORD *)(c->Esp + 4);
        lstrcpyA(t, "HW BREAK hit: "); lstrcatA(t, g_mod[i]); lstrcatA(t, " (address, return address or [esp], first stack argument, edx)");
        kex_crashnote(t, c->Eip, ret, arg1, c->Edx);
        kex_crashnote("  HW BREAK hit in process (process, hit number, eax, ecx)", GetCurrentProcessId(), g_hits[i], c->Eax, c->Ecx);
        kex_crashlog_callers("  HW BREAK callers (EBP chain)", c->Ebp, 24);
    }
    c->Dr6 = 0;
    c->EFlags |= 0x10000;                   /* RF: do not stop again on this instruction */
    return EXCEPTION_CONTINUE_EXECUTION;
}

static BOOL armed_already(DWORD tid) { int i; for (i = 0; i < g_narmed; i++) if (g_armed[i] == tid) return TRUE; return FALSE; }

static void arm_all(void)
{
    typedef HANDLE (WINAPI *T_OT)(DWORD, BOOL, DWORD); static T_OT ot;
    HANDLE s; THREADENTRY32 te; DWORD me = GetCurrentThreadId(), pid = GetCurrentProcessId();
    if (!ot) ot = (T_OT)(void *)kex_prev_impl("KERNEL32.DLL", "OpenThread");
    if (!ot || (s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)) == INVALID_HANDLE_VALUE) return;
    te.dwSize = sizeof(te);
    if (Thread32First(s, &te)) do {
        HANDLE h; CONTEXT c; int i; BOOL ok;
        if (te.th32OwnerProcessID != pid || te.th32ThreadID == me || armed_already(te.th32ThreadID) || g_narmed >= MAXT) continue;
        if (!(h = ot(THREAD_ALL_ACCESS, FALSE, te.th32ThreadID))) continue;
        SuspendThread(h);
        c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        ok = GetThreadContext(h, &c);
        if (ok) {
            c.Dr7 = 0;
            for (i = 0; i < g_nbp && i < 4; i++) { (&c.Dr0)[i] = g_bp[i]; c.Dr7 |= 1u << (i * 2); }   /* local enable, execute, 1 byte */
            c.Dr6 = 0;
            ok = SetThreadContext(h, &c);
        }
        ResumeThread(h); CloseHandle(h);
        g_armed[g_narmed++] = te.th32ThreadID;
        if (g_narmed <= 2) kex_crashnote("HW BREAK: thread armed (thread, ok, breakpoints, -)", te.th32ThreadID, (DWORD)ok, (DWORD)g_nbp, 0);
    } while (Thread32Next(s, &te));
    CloseHandle(s);
}

static DWORD WINAPI hw_thread(LPVOID unused)
{
    int i, tries = 0;
    for (;;) {                               /* resolve the module addresses once they are loaded */
        int done = 0;
        for (i = 0; i < g_nbp; i++) {
            if (!g_bp[i]) { HMODULE m = GetModuleHandleA(g_mod[i]);
                if (m) { IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)((BYTE *)m + ((IMAGE_DOS_HEADER *)m)->e_lfanew);
                         g_bp[i] = (DWORD)(ULONG_PTR)m + g_off[i];
                         if (!g_dll_lo) { g_dll_lo = (DWORD)(ULONG_PTR)m; g_dll_hi = g_dll_lo + nt->OptionalHeader.SizeOfImage; } } }
            if (g_bp[i]) done++;
        }
        if (done == g_nbp || ++tries > 600) break;
        Sleep(100);
    }
    kex_crashnote("HW BREAK: addresses (1, 2, 3, 4)", g_bp[0], g_bp[1], g_bp[2], g_bp[3]);
    for (;;) { arm_all(); Sleep(100); }
    return 0;
}

void kex_hwbp_init(void)
{
    HKEY hk; char v[300], *p, *q; DWORD n = sizeof(v) - 1, t;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) != ERROR_SUCCESS) return;
    if (RegQueryValueExA(hk, "HwBreak", NULL, &t, (BYTE *)v, &n) != ERROR_SUCCESS || t != REG_SZ) { RegCloseKey(hk); return; }
    RegCloseKey(hk); v[n] = 0;
    if (!(p = chr_(v, '|'))) return;
    *p++ = 0;
    if (!has_(GetCommandLineA(), v)) return;
    while (p && *p && g_nbp < 4) {
        q = chr_(p, ','); if (q) *q++ = 0;
        {   char *plus = chr_(p, '+');
            if (plus) {
                *plus = 0; lstrcpynA(g_mod[g_nbp], p, sizeof(g_mod[0]));
                g_off[g_nbp] = hexval(plus + 1);
                { char *e = plus + 1; while (*e && *e != ',') e++; g_ring[g_nbp] = e > plus + 1 && (e[-1] | 32) == 'r' ? 1 : e > plus + 1 && (e[-1] | 32) == 'p' ? 2 : 0; }
                g_nbp++;
            }
        }
        p = q;
    }
    if (!g_nbp) return;
    kex_crashlog_arm();
    kex_AddVectoredExceptionHandler(1, hw_veh);
    {   DWORD tid; CreateThread(NULL, 0x10000, hw_thread, NULL, 0, &tid); }
}
