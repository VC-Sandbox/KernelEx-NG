/*
 * tebole_ext.c - two places of NT's thread block (TEB) that programs use directly, without any call (approved by the project owner; no program code
 * is changed; KexNG\TebOleRedirect=0 turns the first one off).
 *
 * 1. TEB->ReservedForOle, +0F80h. Chromium does not ask COM for the thread's apartment, it reads (base/win/com_init_util.cc)
 *        mov r,fs:[18h] / mov r,[r+0F80h] / test r,r / jz none / <flags at [r+0Ch]: 80h single-threaded, 140h multithreaded>
 * Windows 98's thread block is far smaller: +0F80h is a record of KERNEL32 (zeros, small numbers, stray pointers). It cannot be written, and a data breakpoint on it was
 * tried and given up (2026-12-29): Windows itself uses that memory, a report reached the DOS side as interrupt 1 and Windows stopped ("fatal exception 06 at 0008:00000093").
 * What a wrong answer does depends on the place, and there are many (Chrome 158 has 39, Edge 159 nine, Chrome 159 and Supermium 150 one):
 *   a) the place is a CHECK: both "no" jumps go to the same int3 and the program ends (Chrome 158, BeginDownload, some 90 s after its start). That int3 is an exception
 *      kexnt sees. The thread is sent to a routine of kexnt that asks COM; if the apartment is the one the program insists on, the thread goes on where the right
 *      answer would have led it, with the registers that answer gives. If not, the int3 stands: the program stops, as on NT. No limit on the number of places.
 *   b) the place uses the answer: an execute breakpoint on the load (up to four, together with 2.) gives the register the value NT has there.
 *   c) in either, junk at +0F80h that cannot be read faults at [r+0Ch]: the register gets the right block and the instruction runs again.
 * The answer is never worked out in the exception handler itself: it starts and stops COM, and threads waiting for OLE32's locks in there got stuck (probes/olestorm.c).
 *
 * 2. TEB->LastStatusValue, +0BF4h: see kex_tebstat_site.
 *
 * peb_ext.c finds the places while it visits a module's fs:[18h] loads (find_teb_use). Threads that exist then are armed by a helper thread, new ones by
 * kex_CreateThread (yield_ext.c) before they run.
 */
#include "kexnt_common.h"
#include <tlhelp32.h>

void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);   /* crashlog_ext.c */
HRESULT KEXAPI kex_CoGetApartmentType(int *type, int *qual);              /* sysdll_ext.c */
PVOID KEXAPI kex_AddVectoredExceptionHandler(ULONG first, PVECTORED_EXCEPTION_HANDLER fn);   /* veh_ext.c */
FARPROC kex_prev_impl(const char *dll, const char *name);                                    /* gdiguard_ext.c */

/* Chromium's ComApartmentType for the calling thread: 0 none, 1 single-threaded, 2 multithreaded */
static int kex_com_apartment(void)
{
    int type, qual, r = 0; DWORD le = GetLastError();
    if (GetModuleHandleA("OLE32.DLL") && kex_CoGetApartmentType(&type, &qual) == S_OK) {
        if (type == 0 || type == 3) r = 1;                 /* APTTYPE_STA / APTTYPE_MAINSTA */
        else if (type == 1 && qual == 0) r = 2;            /* APTTYPE_MTA, joined explicitly */
    }                                                      /* implicit MTA / no COM: NONE, as NT's NULL OleTlsData */
    SetLastError(le);
    return r;
}
static int switch_on(void)
{
    static LONG on = -1;
    if (on < 0) {
        HKEY hk; DWORD v = 1, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "TebOleRedirect", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 1;
            RegCloseKey(hk);
        }
        on = v != 0;
    }
    return (int)on;
}

/* ---- the breakpoints: execute only, on the program's own instructions ---- */
static volatile struct { DWORD at; int len; } g_bp[4];      /* len 0: a load of +0F80h; else a store to +0BF4h of that length */
static volatile LONG g_nbp;
static HANDLE g_arm;
static BOOL arm(HANDLE h)
{
    CONTEXT c; int i;
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(h, &c)) return FALSE;
    for (i = 0; i < 4; i++) if (g_bp[i].at) {
        *(&c.Dr0 + i) = g_bp[i].at;                          /* Dr0-Dr3 follow each other in CONTEXT */
        c.Dr7 = (c.Dr7 & ~(0xFUL << (16 + 4 * i))) | (1UL << (2 * i));   /* on for this thread; R/W 00 LEN 00: execute */
    }
    c.Dr6 = 0;
    return SetThreadContext(h, &c);
}
/* yield_ext.c kex_CreateThread: the thread was created suspended; arm it before it runs. */
BOOL kex_tebole_active(void) { return g_nbp != 0; }
void kex_tebole_new_thread(HANDLE h, DWORD tid)
{
    static LONG n, bad;
    if (!arm(h)) { if (InterlockedIncrement(&bad) <= 5) kex_crashnote("breakpoints of kexnt: a new thread could not be armed (error, breakpoints, -, thread)", GetLastError(), (DWORD)g_nbp, 0, tid); }
    else if (InterlockedIncrement(&n) == 1 || n == 20 || n == 100) kex_crashnote("breakpoints of kexnt: new threads armed so far (count, breakpoints, -, -)", (DWORD)n, (DWORD)g_nbp, 0, 0);
}
typedef HANDLE (WINAPI *T_OT)(DWORD, BOOL, DWORD);
BOOL kex_susp_in(DWORD ms); void kex_susp_out(void);                /* threadterm_ext.c */
static DWORD WINAPI arm_existing(LPVOID p)
{
    static T_OT ot; HANDLE s; THREADENTRY32 te; DWORD me = GetCurrentThreadId(), pid = GetCurrentProcessId(); int n = 0, ok = 0;
    (void)p;
    if (!ot) ot = (T_OT)(void *)kex_prev_impl("KERNEL32.DLL", "OpenThread");
    if (!ot || (s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)) == INVALID_HANDLE_VALUE) return 0;
    te.dwSize = sizeof(te);
    if (Thread32First(s, &te)) do {
        HANDLE h;
        if (te.th32OwnerProcessID != pid || te.th32ThreadID == me) continue;
        if (!(h = ot(THREAD_ALL_ACCESS, FALSE, te.th32ThreadID))) continue;
        n++;
        if (kex_susp_in(1000)) { if (SuspendThread(h) != (DWORD)-1) { ok += arm(h) ? 1 : 0; ResumeThread(h); } kex_susp_out(); }
        CloseHandle(h);
    } while (Thread32Next(s, &te));
    CloseHandle(s);
    kex_crashnote("breakpoints of kexnt: threads armed (breakpoints, threads, armed, first place)", (DWORD)g_nbp, (DWORD)n, (DWORD)ok, g_bp[0].at);
    return 0;
}
/* peb_ext.c, while the module is prepared (before its DllMain, usually under the loader's lock). The helper thread that arms this thread too can only run once
 * the load is over; loader_ext.c waits for it there, before the program goes on. */
static BOOL breakpoint(DWORD at, int len)
{
    DWORD tid; LONG i;
    for (i = 0; i < 4; i++) if (g_bp[i].at == at) return TRUE;
    if ((i = InterlockedIncrement(&g_nbp) - 1) >= 4) { InterlockedDecrement(&g_nbp); return FALSE; }
    g_bp[i].len = len; g_bp[i].at = at;
    if (!g_arm) g_arm = CreateThread(NULL, 0, arm_existing, NULL, CREATE_SUSPENDED, &tid);   /* runs when all places are known */
    return TRUE;
}
void kex_tebstat_wait(void)
{
    HANDLE h = (HANDLE)InterlockedExchange((LONG *)&g_arm, 0); DWORD e;
    if (!h) return;
    e = GetLastError(); ResumeThread(h);
    if (WaitForSingleObject(h, 3000) != WAIT_OBJECT_0) kex_crashnote("breakpoints of kexnt: the threads are not armed yet", 0, 0, 0, 0);
    CloseHandle(h); SetLastError(e);
}

/* ---- 1. +0F80h ---- */
#define OLE_OFF 0x0F80UL
#define ST_OFF  0x0BF4UL
static DWORD g_blk[3][8] = { { 0 }, { 0, 0, 0, 0x80 }, { 0, 0, 0, 0x140 } };   /* what NT's block has at +0Ch: none, STA, MTA */
typedef struct {
    DWORD load, none, stop, flags;       /* the load; behind "jz none"; the int3 both jumps go to (0: not a CHECK); behind the jump on the flags */
    BYTE reg, mask, want, hits;          /* register of the block; register of the masked flags (8: none); 1 STA or 2 MTA */
    BYTE val;                            /* 1: the register gets the ComApartmentType itself (a caller of the function, fn_site) */
    DWORD fn;                            /* the load is in the function that returns the type (Chrome 159): its address */
} SITE;
static SITE g_site[128]; static volatile LONG g_nsite, g_site_lock;

static int mlen(const BYTE *m)           /* ModRM with SIB and displacement */
{
    int mod = m[0] >> 6, rm = m[0] & 7, n = 1;
    if (mod == 3) return 1;
    if (rm == 4) { n++; if (mod == 0 && (m[1] & 7) == 5) n += 4; } else if (mod == 0 && rm == 5) return 5;
    return n + (mod == 1 ? 1 : mod == 2 ? 4 : 0);
}
/* a jump with this condition at p: its target, *next = behind it; 0: something else */
static DWORD jcc(const BYTE *p, int cond, const BYTE **next)
{
    if (p[0] == 0x70 + cond) { *next = p + 2; return (DWORD)(ULONG_PTR)(p + 2) + (LONG)(signed char)p[1]; }
    if (p[0] == 0x0F && p[1] == 0x80 + cond) { *next = p + 6; return (DWORD)(ULONG_PTR)(p + 6) + *(const DWORD *)(p + 2); }
    return 0;
}
/* a register load the compiler put in between (mov r32, r32 or memory), not of register r: its length, else 0 */
static int plain_mov(const BYTE *p, int r) { return p[0] == 0x8B && ((p[1] >> 3) & 7) != r ? 1 + mlen(p + 1) : p[0] == 0x89 && (p[1] >> 6) == 3 && (p[1] & 7) != r ? 2 : 0; }

static void parse(SITE *s)
{
    const BYTE *p = (const BYTE *)(ULONG_PTR)s->load + 6, *q; int r = s->reg, k, l, x; DWORD t1, t2;
    if (p[0] != 0x85 || p[1] != (0xC0 | r * 9)) return;              /* test r,r */
    p += 2;
    for (k = 0; k < 3 && !(t1 = jcc(p, 4, &q)); k++) { if (!(l = plain_mov(p, r))) return; p += l; }
    if (!t1) return;
    p = q; s->none = (DWORD)(ULONG_PTR)p;
    for (k = 0; k < 3; k++) {
        if (p[0] == 0xF6 && p[1] == (0x40 | r) && p[2] == 0x0C && p[3] == 0x80) {       /* test byte [r+0Ch],80h / jz stop */
            if ((t2 = jcc(p + 4, 4, &q)) == t1) { s->want = 1; s->mask = 8; s->flags = (DWORD)(ULONG_PTR)q; s->stop = t1; }
            break;
        }
        if (p[0] >= 0xB8 && p[0] <= 0xBF && *(const DWORD *)(p + 1) == 0x1C0) {          /* mov x,1C0h / and x,[r+0Ch] / cmp x,140h / jnz stop */
            x = p[0] & 7; p += 5;
            if (x == r || p[0] != 0x23 || p[1] != (0x40 | x << 3 | r) || p[2] != 0x0C) break;
            p += 3;
            if (p[0] == 0x81 && p[1] == (0xF8 | x) && *(const DWORD *)(p + 2) == 0x140) p += 6;
            else if (x == 0 && p[0] == 0x3D && *(const DWORD *)(p + 1) == 0x140) p += 5;
            else break;
            if ((t2 = jcc(p, 5, &q)) == t1) { s->want = 2; s->mask = (BYTE)x; s->flags = (DWORD)(ULONG_PTR)q; s->stop = t1; }
            break;
        }
        if (!(l = plain_mov(p, r))) break;
        p += l;
    }
    if (s->stop && *(const BYTE *)(ULONG_PTR)s->stop != 0xCC) s->stop = 0;
}

/* Chrome 159: the load sits in ONE function that returns the type (compared byte by byte here), and the CHECKs are at its callers:
 *     call function / cmp eax,2 / jnz stop      stop: int3
 * The breakpoint on the load answers. Should it be missed (under KVM one report in some 100 000 is lost: Chrome 159 ended in BeginDownload, EAX = 1, 83 s after its start,
 * 2026-12-31), the int3 is the second chance, as in a). Its caller is looked for only then: the one jump that leads to this int3 must be such a compare. A second
 * jump to it, of any kind, and it is left alone: nobody could tell which check failed. */
static DWORD type_function(DWORD load)
{
    static const BYTE head[9] = { 0x55, 0x89, 0xE5, 0x64, 0xA1, 0x18, 0, 0, 0 };
    static const BYTE body[] = { 0x8B, 0x80, 0x80, 0x0F, 0, 0, 0x85, 0xC0, 0x74, 0x1D, 0x8B, 0x48, 0x0C, 0x84, 0xC9, 0x79, 0x05, 0x31, 0xC0, 0x40, 0xEB, 0x13, 0xF7, 0xD1,
        0x31, 0xC0, 0xF7, 0xC1, 0x40, 0x01, 0, 0, 0x0F, 0x94, 0xC0, 0x01, 0xC0, 0xEB, 0x02, 0x31, 0xC0, 0x5D, 0xC3 };
    const BYTE *p = (const BYTE *)(ULONG_PTR)load;
    return !IsBadReadPtr(p - 9, 9 + sizeof(body)) && !memcmp(p - 9, head, 9) && !memcmp(p, body, sizeof(body)) ? load - 9 : 0;
}
#define FN_REACH 0x3000
static int fn_site(DWORD stop, DWORD eax)                                  /* a new place for this int3, or -1 */
{
    MEMORY_BASIC_INFORMATION m; const BYTE *p, *lo, *hi, *hit = NULL, *next = NULL; DWORD fn = 0, t; int i, n = (int)g_nsite, jumps = 0, r = -1; SITE *s;
    if (eax > 2) return -1;
    for (i = 0; i < n && !fn; i++) fn = g_site[i].fn;
    if (!fn || !VirtualQuery((LPCVOID)(ULONG_PTR)stop, &m, sizeof(m)) || m.State != MEM_COMMIT) return -1;
    lo = (const BYTE *)m.BaseAddress; hi = lo + m.RegionSize;
    if ((DWORD)(ULONG_PTR)lo + FN_REACH < stop) lo = (const BYTE *)(ULONG_PTR)(stop - FN_REACH);
    if ((DWORD)(ULONG_PTR)hi - stop > FN_REACH) hi = (const BYTE *)(ULONG_PTR)(stop + FN_REACH);
    for (p = lo + 8; p + 6 <= hi; p++) {
        const BYTE *q;
        if (p[0] >= 0x70 && p[0] <= 0x7F) t = (DWORD)(ULONG_PTR)(q = p + 2) + (LONG)(signed char)p[1];
        else if (p[0] == 0xEB) t = (DWORD)(ULONG_PTR)(q = p + 2) + (LONG)(signed char)p[1];
        else if (p[0] == 0x0F && (p[1] & 0xF0) == 0x80) t = (DWORD)(ULONG_PTR)(q = p + 6) + *(const DWORD *)(p + 2);
        else if (p[0] == 0xE9) t = (DWORD)(ULONG_PTR)(q = p + 5) + *(const DWORD *)(p + 1);
        else continue;
        if (t != stop) continue;
        jumps++;
        if ((p[0] == 0x75 || (p[0] == 0x0F && p[1] == 0x85)) && p[-3] == 0x83 && p[-2] == 0xF8 && (p[-1] == 1 || p[-1] == 2) && p[-8] == 0xE8 &&
            (DWORD)(ULONG_PTR)(p - 3) + *(const DWORD *)(p - 7) == fn) { hit = p; next = q; }
    }
    if (jumps != 1 || !hit || hit[-1] == eax) return -1;
    kex_spin_acquire(&g_site_lock);
    for (i = 0, n = (int)g_nsite; i < n; i++) if (g_site[i].stop == stop) r = i;
    if (r < 0 && n < 128) {
        s = &g_site[n]; s->load = 0; s->reg = 0; s->mask = 8; s->want = hit[-1]; s->none = s->flags = (DWORD)(ULONG_PTR)next; s->val = 1; s->fn = 0; s->stop = stop;
        g_nsite = n + 1; r = n;
    }
    InterlockedExchange(&g_site_lock, 0);
    return r;
}

/* The thread was sent here by the handler: stack [what: place << 2 | how][address], then the program's. EFLAGS and all registers are the program's; both can be changed.
 * how 0: before the load (breakpoint), 1: at the int3 after "jz none", 2: at the int3 after the flags, 3: [r+0Ch] faulted */
static struct { volatile DWORD tid, at; } g_let[16];                      /* threads whose int3 is meant: the program is to stop */
void __cdecl kex_ole_resolve(DWORD *regs, DWORD what, DWORD *at) __asm__("_kex_ole_resolve");
void __cdecl kex_ole_resolve(DWORD *regs, DWORD what, DWORD *at)          /* regs: PUSHAL, EDI first */
{
    static LONG notes; SITE *s = &g_site[what >> 2]; int how = (int)(what & 3), t = kex_com_apartment(), i; DWORD le = GetLastError();
    DWORD blk = (DWORD)(ULONG_PTR)g_blk[t], old = regs[7 - s->reg];
    if (how == 1 || how == 2) {
        if (t == s->want) {
            regs[7 - s->reg] = s->val ? (DWORD)t : blk;
            if (how == 2 && s->mask < 8) regs[7 - s->mask] = 0x140;
            *at = how == 1 ? s->none : s->flags;
        } else for (i = 0; i < 16; i++) if (!InterlockedCompareExchange((LONG *)&g_let[i].tid, (LONG)GetCurrentThreadId(), 0)) { g_let[i].at = s->stop; break; }
    } else regs[7 - s->reg] = how == 0 && !t ? 0 : blk;
    if (InterlockedIncrement(&notes) <= 12)
        kex_crashnote(how == 0 ? "COM apartment read from the NT thread block answered by kexnt (0 none 1 STA 2 MTA, place, thread, -)" :
                      how == 3 ? "COM apartment read from the NT thread block: unreadable there, answered by kexnt (0 none 1 STA 2 MTA, place, thread, value there)" :
                      t == s->want ? "COM apartment CHECK of the program failed on Windows 98's thread block, COM says it holds: the program goes on (1 STA 2 MTA, place, thread, value there)" :
                      "COM apartment CHECK of the program failed and COM agrees: the program stops, as on NT (0 none 1 STA 2 MTA, place, thread, value there)", (DWORD)t, s->load, GetCurrentThreadId(), old);
    SetLastError(le);
}
void kex_ole_stub(void);
__asm__(".text\n.globl _kex_ole_stub\n_kex_ole_stub:\n\t"
    "pushfl\n\tpushal\n\tcld\n\t"
    "movl %esp, %eax\n\tleal 40(%esp), %ecx\n\tmovl 36(%esp), %edx\n\t"
    "pushl %ecx\n\tpushl %edx\n\tpushl %eax\n\tcall _kex_ole_resolve\n\taddl $12, %esp\n\t"
    "popal\n\tpopfl\n\tleal 4(%esp), %esp\n\tret\n");
static void send(PCONTEXT c, int place, int how, DWORD at)
{
    DWORD *sp = (DWORD *)(ULONG_PTR)(c->Esp - 8);
    sp[0] = (DWORD)place << 2 | (DWORD)how; sp[1] = at;
    c->Esp -= 8; c->Eip = (DWORD)(ULONG_PTR)kex_ole_stub;
}
static DWORD reg_of(PCONTEXT c, int r)
{
    switch (r) { case 0: return c->Eax; case 1: return c->Ecx; case 2: return c->Edx; case 3: return c->Ebx; case 5: return c->Ebp; case 6: return c->Esi; default: return c->Edi; }
}
static BOOL set_reg(PCONTEXT c, int r, DWORD v)
{
    switch (r) { case 0: c->Eax = v; break; case 1: c->Ecx = v; break; case 2: c->Edx = v; break; case 3: c->Ebx = v; break; case 5: c->Ebp = v; break; case 6: c->Esi = v; break; case 7: c->Edi = v; break; default: return FALSE; }
    return TRUE;
}
static DWORD my_tib(void) { DWORD t; __asm__ volatile("movl %%fs:0x18, %0" : "=r"(t)); return t; }
static LONG CALLBACK teb_veh(PEXCEPTION_POINTERS ep)
{
    PCONTEXT c = ep->ContextRecord; PEXCEPTION_RECORD x = ep->ExceptionRecord; int i, n = (int)g_nsite;
    if (x->ExceptionCode == EXCEPTION_SINGLE_STEP) {
        for (i = 0; i < 4; i++) if (g_bp[i].at && c->Eip == g_bp[i].at) {
            c->Dr6 = 0;
            if (g_bp[i].len) {
                static LONG k; if (InterlockedIncrement(&k) <= 2) kex_crashnote("store to NT's TEB->LastStatusValue left out (address, thread)", c->Eip, GetCurrentThreadId(), 0, 0);
                c->Eip += (DWORD)g_bp[i].len;
                return EXCEPTION_CONTINUE_EXECUTION;
            }
            for (i = 0; i < n; i++) if (g_site[i].load == c->Eip) { send(c, i, 0, c->Eip + 6); return EXCEPTION_CONTINUE_EXECUTION; }
            return EXCEPTION_CONTINUE_SEARCH;
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (x->ExceptionCode == EXCEPTION_BREAKPOINT) {
        for (i = 0; i < n; i++) if (g_site[i].stop && g_site[i].stop == c->Eip) {
            DWORD me = GetCurrentThreadId(); int k;
            for (k = 0; k < 16; k++) if (g_let[k].tid == me) { BOOL same = g_let[k].at == c->Eip; g_let[k].at = 0; g_let[k].tid = 0; if (same) return EXCEPTION_CONTINUE_SEARCH; }
            send(c, i, reg_of(c, g_site[i].reg) ? 2 : 1, c->Eip);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        if (n && c->Eip < 0x80000000UL && (i = fn_site(c->Eip, c->Eax)) >= 0) { send(c, i, 1, c->Eip); return EXCEPTION_CONTINUE_EXECUTION; }
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (x->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || x->NumberParameters < 2) return EXCEPTION_CONTINUE_SEARCH;
    if (x->ExceptionInformation[1] == my_tib() + ST_OFF && c->Eip < 0x80000000UL && x->ExceptionInformation[0] <= 1) {
        /* +0BF4h with no memory at all behind the thread block: a read gives 0 (Firefox saves the value first, xul.dll+ff7850; it ended at its start when the
         * main thread's block was the last of its page), a store on a thread without the breakpoint is left out */
        const BYTE *ip = (const BYTE *)(ULONG_PTR)c->Eip;
        if (x->ExceptionInformation[0] == 0 && ip[0] == 0x8B && (ip[1] >> 6) == 2 && (ip[1] & 7) != 4 && *(const DWORD *)(ip + 2) == ST_OFF && set_reg(c, (ip[1] >> 3) & 7, 0)) { c->Eip += 6; return EXCEPTION_CONTINUE_EXECUTION; }
        for (i = 0; i < 4; i++) if (g_bp[i].at == c->Eip && g_bp[i].len && x->ExceptionInformation[0] == 1) { c->Eip += (DWORD)g_bp[i].len; return EXCEPTION_CONTINUE_EXECUTION; }
    }
    if (x->ExceptionInformation[0] != 0) return EXCEPTION_CONTINUE_SEARCH;
    for (i = 0; i < n; i++) {
        DWORD d = c->Eip - g_site[i].load;
        if (d >= 48 || !g_site[i].load) continue;
        if (d == 0) { send(c, i, 0, c->Eip + 6); return EXCEPTION_CONTINUE_EXECUTION; }           /* no memory at all behind the thread block */
        if (x->ExceptionInformation[1] == reg_of(c, g_site[i].reg) + 0x0C) { send(c, i, 3, c->Eip); return EXCEPTION_CONTINUE_EXECUTION; }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static void watch(void) { static LONG added; if (InterlockedExchange(&added, 1) == 0) kex_AddVectoredExceptionHandler(1, teb_veh); }

/* peb_ext.c: a load of [TEB+0F80h] was seen in a module (one thread at a time) */
void kex_tebole_site(BYTE *load)
{
    LONG n = g_nsite, i; SITE *s = &g_site[n]; BOOL bp = TRUE; static LONG notes;
    if (!switch_on()) return;
    for (i = 0; i < n; i++) if (g_site[i].load == (DWORD)(ULONG_PTR)load) return;
    if (n >= 128) return;
    if (((load[1] >> 3) & 7) == 4) return;
    kex_spin_acquire(&g_site_lock); n = g_nsite;
    if (n >= 128) { InterlockedExchange(&g_site_lock, 0); return; }
    s = &g_site[n]; s->load = (DWORD)(ULONG_PTR)load; s->reg = (load[1] >> 3) & 7; s->none = s->stop = s->flags = 0; s->mask = 8; s->want = 0; s->val = 0; s->fn = 0;
    parse(s);
    if (!s->stop) s->fn = type_function(s->load);
    g_nsite = n + 1;
    InterlockedExchange(&g_site_lock, 0);
    watch();
    if (!s->stop) bp = breakpoint(s->load, 0);
    if (!bp || InterlockedIncrement(&notes) <= 3)
        kex_crashnote(bp ? "COM apartment read from the NT thread block found (place, its int3 or 0: breakpoint, 1 STA 2 MTA, number)" :
                           "COM apartment read from the NT thread block found: no breakpoint left for it (place, -, -, number)", s->load, s->stop, s->want, (DWORD)n);
}

/* ---- 2. +0BF4h ----
 * Firefox (since about 160; mozglue/misc/WindowsDiagnostics.h WinErrorState) sets the last NT status itself: mov [TEB+0BF4h],reg - at every start, on the main thread.
 * Windows 98's thread block is far smaller; the zero hit whatever record of KERNEL32's shared memory was there. Seen (2026-12-28, 162.0.2): a program's list of
 * DLLs cut in the middle, so DLL records freed while in use or never given back, new threads without static TLS, faults in KERNEL32 and KRNL386 of other
 * programs, Windows at a standstill - within some 8 starts. Proof: the link that had become 0 lay exactly at thread block + 0BF4h of Firefox's main thread.
 * An execute breakpoint on the store, and the handler goes on behind it. */
void kex_tebstat_site(BYTE *store, int len)
{
    watch();
    if (breakpoint((DWORD)(ULONG_PTR)store, len)) kex_crashnote("store to NT's TEB->LastStatusValue found (address, length)", (DWORD)(ULONG_PTR)store, (DWORD)len, 0, 0);
    else kex_crashnote("store to NT's TEB->LastStatusValue: no breakpoint left (address)", (DWORD)(ULONG_PTR)store, 0, 0, 0);
}
