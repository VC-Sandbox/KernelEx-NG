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
 * the arguments and the words they point at for the first 3 hits (to find a structure layout); 'n' (build 205) logs
 * nodeName/nodeType of the IXMLDOMNode* at [EBP-4] (first 12 hits).
 * Not set (the default) = nothing runs.
 * LIMIT (measured build 205, Office 2010 setup and a 5-call test program): on Windows 98 neither RF nor a changed
 * Dr7/TF in the context takes effect when the handler continues, so the breakpoint fires again on the same
 * instruction for ever - only the FIRST hit on each thread is real, and the thread then hangs there.
 */
#include "kexnt_common.h"
#include <tlhelp32.h>
void kex_crashlog_text(const char *s);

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
    else if (g_ring[i] == 4) {           /* 'v': eax and the frame word [EBP-0x84] (a loop counter) */
        if (InterlockedIncrement((LONG *)&g_hits[i]) <= 40) {
            DWORD v = IsBadReadPtr((void *)(c->Ebp - 0x84), 4) ? 0xDEAD : *(DWORD *)(c->Ebp - 0x84);
            kex_crashnote("HW BREAK frame: eip, eax, [ebp-0x84], hit", c->Eip, c->Eax, v, g_hits[i]);
        }
    }
    else if (g_ring[i] == 3) {           /* 'n': [EBP-4] is an IXMLDOMNode* - its nodeName and nodeType */
        if (InterlockedIncrement((LONG *)&g_hits[i]) <= 60) {
            void **pn = (void **)(c->Ebp - 4); void *node = IsBadReadPtr(pn, 4) ? NULL : *pn; char nm[80] = "?"; DWORD ty = 0xFFFF;
            if (node && !IsBadReadPtr(node, 4) && !IsBadReadPtr(*(void **)node, 0x2C)) {
                void **vt = *(void ***)node; WCHAR *b = NULL;
                if (((LONG (WINAPI *)(void *, WCHAR **))vt[7])(node, &b) >= 0 && b) { WideCharToMultiByte(CP_ACP, 0, b, -1, nm, sizeof nm, NULL, NULL); nm[sizeof nm - 1] = 0; }
                ((LONG (WINAPI *)(void *, DWORD *))vt[10])(node, &ty);
            }
            {   char t[400], mp[MAX_PATH] = "?"; MEMORY_BASIC_INFORMATION mb; DWORD vt0 = 0, fn0 = 0;
                if (node && !IsBadReadPtr(node, 4)) { vt0 = *(DWORD *)node; if (!IsBadReadPtr((void *)vt0, 0x20)) fn0 = ((DWORD *)vt0)[7]; }
                if (fn0 && VirtualQuery((void *)fn0, &mb, sizeof mb)) GetModuleFileNameA((HMODULE)mb.AllocationBase, mp, sizeof mp);
                lstrcpyA(t, "HW BREAK node: "); lstrcatA(t, nm); lstrcatA(t, " get_nodeName in "); lstrcatA(t, mp); lstrcatA(t, " (node, type, vtable, hit)");
                kex_crashnote(t, (DWORD)(ULONG_PTR)node, ty, vt0, g_hits[i]);
                if (vt0) {   /* its document: readyState, childNodes length; the node's next sibling */
                    void **vt = (void **)vt0; void *doc = NULL, *sib = NULL, *lst = NULL; LONG rs = -1, len = -1; DWORD sty = 0xFFFF;
                    ((LONG (WINAPI *)(void *, void **))vt[23])(node, &doc);
                    ((LONG (WINAPI *)(void *, void **))vt[16])(node, &sib);
                    if (sib) { ((LONG (WINAPI *)(void *, DWORD *))(*(void ***)sib)[10])(sib, &sty); ((ULONG (WINAPI *)(void *))(*(void ***)sib)[2])(sib); }
                    if (doc) { void **dv = *(void ***)doc;
                        ((LONG (WINAPI *)(void *, LONG *))dv[59])(doc, &rs);
                        ((LONG (WINAPI *)(void *, void **))dv[12])(doc, &lst);
                        if (lst) { ((LONG (WINAPI *)(void *, LONG *))(*(void ***)lst)[8])(lst, &len); ((ULONG (WINAPI *)(void *))(*(void ***)lst)[2])(lst); }
                        {   WCHAR *u = NULL; char ua[300] = "(no url)", t2[340];
                            if (((LONG (WINAPI *)(void *, WCHAR **))dv[61])(doc, &u) >= 0 && u) { WideCharToMultiByte(CP_ACP, 0, u, -1, ua, sizeof ua, NULL, NULL); ua[sizeof ua - 1] = 0; }
                            lstrcpyA(t2, "  HW BREAK node: document url "); lstrcatA(t2, ua); kex_crashlog_text(t2); }
                        ((ULONG (WINAPI *)(void *))dv[2])(doc); }
                    kex_crashnote("  HW BREAK node: document readyState, document childNodes length, next sibling type, args[0]", (DWORD)rs, (DWORD)len, sty,
                                  IsBadReadPtr((void *)(c->Ebp + 8), 4) ? 0 : *(DWORD *)(c->Ebp + 8));
                } }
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

BOOL kex_susp_in(DWORD ms); void kex_susp_out(void);                /* threadterm_ext.c */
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
        if (!kex_susp_in(1000)) { CloseHandle(h); continue; }
        SuspendThread(h);
        c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        ok = GetThreadContext(h, &c);
        if (ok) {
            c.Dr7 = 0;
            for (i = 0; i < g_nbp && i < 4; i++) { (&c.Dr0)[i] = g_bp[i]; c.Dr7 |= 1u << (i * 2); }   /* local enable, execute, 1 byte */
            c.Dr6 = 0;
            ok = SetThreadContext(h, &c);
        }
        ResumeThread(h); kex_susp_out(); CloseHandle(h);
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
        if (done == g_nbp || ++tries > 600 || g_mod[0][0] == '@') break;
        Sleep(100);
    }
    kex_crashnote("HW BREAK: addresses (1, 2, 3, 4)", g_bp[0], g_bp[1], g_bp[2], g_bp[3]);
    for (;;) {
        if (g_mod[0][0] == '@') {          /* "@Export": the module that exports that name, found again every 100 ms
                                              (a custom-action DLL loaded and unloaded under changing temp names) */
            HANDLE ms = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId()); MODULEENTRY32 me; DWORD base = 0;
            me.dwSize = sizeof(me);
            if (ms != INVALID_HANDLE_VALUE) {
                if (Module32First(ms, &me)) do { if (GetProcAddress(me.hModule, g_mod[0] + 1)) { base = (DWORD)(ULONG_PTR)me.hModule; break; } } while (Module32Next(ms, &me));
                CloseHandle(ms);
            }
            if (base && (DWORD)(g_bp[0] - g_off[0]) != base) {
                for (i = 0; i < g_nbp; i++) g_bp[i] = base + g_off[i];
                g_narmed = 0;              /* every thread again, with the new addresses */
                kex_crashnote("HW BREAK: export module found (base, 1, 2, 3)", base, g_bp[0], g_bp[1], g_bp[2]);
            }
        }
        arm_all(); Sleep(100);
    }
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
                { char *e = plus + 1; while (*e && *e != ',') e++; g_ring[g_nbp] = e > plus + 1 && (e[-1] | 32) == 'r' ? 1 : e > plus + 1 && (e[-1] | 32) == 'p' ? 2 : e > plus + 1 && (e[-1] | 32) == 'n' ? 3 : e > plus + 1 && (e[-1] | 32) == 'v' ? 4 : 0; }
                g_nbp++;
            }
        }
        p = q;
    }
    if (!g_nbp) return;
    kex_crashlog_arm();
    kex_AddVectoredExceptionHandler(1, hw_veh);
    {   DWORD tid; kex_service_thread(0x10000, hw_thread, NULL, 0, &tid); }
}
