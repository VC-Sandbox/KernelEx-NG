/*
 * tebole_ext.c - Chromium's COM apartment check on Windows 98 (2026-12-12; approved by the project owner; no program
 * code is changed; KexNG\TebOleRedirect=0 turns it off).
 *
 * base::win::GetComApartmentTypeForThread() (base/win/com_init_util.cc) does not ask COM. It reads NT's
 * TEB->ReservedForOle directly and then the apartment flags 0Ch further on:
 *     55 89 E5 64 A1 18 00 00 00 8B 80 80 0F 00 00 85 C0 74 xx 8B 48 0C ...
 *     push ebp / mov ebp,esp / mov eax,fs:[18h] / mov eax,[eax+0F80h] / test eax,eax / jz / mov ecx,[eax+0Ch]
 * Windows 98's thread block is far smaller: TIB+0F80h is other kernel-heap memory (probes/teb0f80.c: zeros, stray
 * pointers, small numbers, uncommitted pages; never changed by COM). Chromium's component updater then fails
 * CHECK_EQ(GetComApartmentTypeForThread(), MTA) (delivery_optimization_downloader_win.cc:489, ~80 s after start) or
 * faults reading [small value + 0Ch] (the user's VM, CHROME.DLL+ad55be3 reading 00000010) - the whole browser dies.
 * A zero there is as bad and faults nowhere: Chrome 158 has the check built into 39 places (chrome.dll+c99d6cd, BeginDownload: "je" to an int3 when the
 * value is 0) and stopped some two minutes after its start on a real Windows 98; Edge 159 has nine places, Chromium 159 and Supermium 150 one function.
 *
 * No API call is involved and the memory is not kexnt's, so the READ is answered: every thread of a program with such a module has a data breakpoint (DR3, read or
 * write, 4 bytes) on its own TIB+0F80h. The processor reports it right after "mov r,[r+0F80h]", in whichever copy; the vectored handler puts into r what NT has
 * there: 0 for a thread without COM, otherwise the address of a block with NT's apartment flags at +0Ch (kex_com_apartment). No program code is changed and what lies there does not matter.
 * KERNEL32 may touch that memory too (it is a record of its own): such reports are passed over; ring 0 causes none (probes/databp.c). Execute breakpoints
 * on the places, as before, end at four. peb_ext.c finds the modules while it visits their fs:[18h] loads (find_teb_use), so the one-time search through the module's
 * file (KexNG\TebOle, builds 192 to 220) is gone. Threads that exist then are armed by a helper thread, new ones by kex_CreateThread (yield_ext.c) before they run.
 */
#include "kexnt_common.h"

void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);   /* crashlog_ext.c */
HRESULT KEXAPI kex_CoGetApartmentType(int *type, int *qual);              /* sysdll_ext.c */

#define TO_MINIMAGE 0x02000000UL

/* The replacement: Chromium's ComApartmentType for the calling thread. cdecl, no arguments, like the original. */
static int __cdecl kex_com_apartment(void)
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

/* ---- the breakpoint ---- */
#include <tlhelp32.h>
PVOID KEXAPI kex_AddVectoredExceptionHandler(ULONG first, PVECTORED_EXCEPTION_HANDLER fn);   /* veh_ext.c */
FARPROC kex_prev_impl(const char *dll, const char *name);                                    /* gdiguard_ext.c */
static volatile DWORD g_st[2];
static volatile LONG g_ole;                        /* 1: this program has the check */
#define OLE_OFF 0x0F80UL
static DWORD g_blk[3][8] = { { 0 }, { 0, 0, 0, 0x80 }, { 0, 0, 0, 0x140 } };   /* NT's OleTlsData flags (+0Ch): none, STA, MTA */
static DWORD ole_value(void) { int t = kex_com_apartment(); return t ? (DWORD)(ULONG_PTR)g_blk[t] : 0; }
/* The answer is not worked out in the exception handler: it starts and stops COM once, that takes locks of OLE32 and KERNEL32, and threads that wait for locks inside
 * a handler got stuck for good on Windows 98 (probes/olestorm.c, 2026-12-29: 3 of 3 runs of 30 s; none with breakpoints that nobody asks about). So the handler only
 * sends the thread to answer_stub, as if the program had called it: registers and flags stay, the one the program loads gets the answer, and it goes on at `back`. */
static volatile LONG g_other;
static DWORD __cdecl answer(DWORD back)
{
    static LONG hits; DWORD le = GetLastError(), v = ole_value();
    if (InterlockedIncrement(&hits) <= 5)
        kex_crashnote("COM apartment read from the NT thread block answered by kexnt (0 none, else flags; address; thread; uses by Windows passed over)", v ? ((DWORD *)(ULONG_PTR)v)[3] : 0, back, GetCurrentThreadId(), (DWORD)g_other);
    SetLastError(le);
    return v;
}
void kex_ole_answer_stub(void); DWORD *kex_ole_none __asm__("_kex_ole_none") = g_blk[0];
DWORD __cdecl kex_ole_answer(DWORD back) __asm__("_kex_ole_answer");
DWORD __cdecl kex_ole_answer(DWORD back) { return answer(back); }
/* stack: [place of the register in PUSHAL's block, bytes][back] */
__asm__(".text\n.globl _kex_ole_answer_stub\n_kex_ole_answer_stub:\n\t"
    "pushfl\n\tpushal\n\tcld\n\t"
    "pushl 40(%esp)\n\tcall _kex_ole_answer\n\taddl $4, %esp\n\t"
    "movl 36(%esp), %ecx\n\ttestl $0x100, %ecx\n\tjz 1f\n\tandl $0xff, %ecx\n\ttestl %eax, %eax\n\tjnz 1f\n\tmovl _kex_ole_none, %eax\n1:\tmovl %eax, (%esp,%ecx)\n\t"
    "popal\n\tpopfl\n\tleal 4(%esp), %esp\n\tret\n");
static BOOL send_to_answer(PCONTEXT c, int reg, DWORD back)
{
    DWORD *sp = (DWORD *)(ULONG_PTR)(c->Esp - 8);
    if (reg == 4) return FALSE;
    sp[0] = reg == 8 ? 28 | 0x100 : (DWORD)(7 - reg) * 4; sp[1] = back;           /* PUSHAL: EDI lowest ... EAX highest; 8: EAX for code that already read it, never 0 */
    c->Esp -= 8; c->Eip = (DWORD)(ULONG_PTR)kex_ole_answer_stub;
    return TRUE;
}
/* "mov r2, [r+disp32]" at ip: gives r2 the value */
static BOOL load_answer(PCONTEXT c, const BYTE *ip, DWORD disp, DWORD v)
{
    if (ip[0] != 0x8B || (ip[1] >> 6) != 2 || (ip[1] & 7) == 4 || *(const DWORD *)(ip + 2) != disp) return FALSE;
    switch ((ip[1] >> 3) & 7) {
    case 0: c->Eax = v; break; case 1: c->Ecx = v; break; case 2: c->Edx = v; break; case 3: c->Ebx = v; break;
    case 5: c->Ebp = v; break; case 6: c->Esi = v; break; case 7: c->Edi = v; break; default: return FALSE;
    }
    return TRUE;
}
static DWORD my_tib(void) { DWORD t; __asm__ volatile("movl %%fs:0x18, %0" : "=r"(t)); return t; }
/* veh_ext.c kex_veh_dispatch, before anything else: the breakpoint was reported for somebody else's access - Windows' own use of its record. It may be in the middle of
 * changing its lists with its locks held, and kexnt may be handling another exception: so no call of any kind here, just go on. */
static BOOL ours(DWORD eip)                        /* right behind a "mov r2,[r+0F80h]" of the program? The instruction has just run: its bytes are there */
{
    return eip < 0x80000000UL && eip > 0x10006UL && *(const DWORD *)(ULONG_PTR)(eip - 4) == OLE_OFF && *(const BYTE *)(ULONG_PTR)(eip - 6) == 0x8B;
}
BOOL kex_tebole_pass(PCONTEXT c, PEXCEPTION_RECORD r)
{
    if (r->ExceptionCode != EXCEPTION_SINGLE_STEP || !g_ole || !(c->Dr6 & 8) || (c->Eip < 0x80000000UL && (c->Eip & 0xFFF) >= 6 && ours(c->Eip))) return FALSE;
    if (c->Eip < 0x80000000UL && (c->Eip & 0xFFF) < 6) return FALSE;      /* the bytes are on the page before: ole_veh looks carefully */
    g_other++; c->Dr6 = 0;
    return TRUE;
}
/* The end of the program: once kexnt no longer sees the exceptions (veh_ext.c kex_veh_detach), Windows goes on tidying up on this very thread, and a report for its own
 * access to the watched record found nobody: Supermium, 2026-12-29, KERNEL32+18ece (a list of its own, its lock held), Windows at a standstill. So the thread's breakpoint
 * goes first. Windows 98 takes SetThreadContext for the calling thread itself (probes/databp.c); probes/dbexit.c has every way to end. No Windows call but these two. */
void kex_tebole_off(void)
{
    CONTEXT c;
    if (!g_ole && !g_st[0]) return;
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(GetCurrentThread(), &c)) return;
    if (g_ole) { c.Dr3 = 0; c.Dr7 &= ~((0xFUL << 28) | (3UL << 6)); }
    c.Dr6 = 0;
    SetThreadContext(GetCurrentThread(), &c);
}
static LONG CALLBACK ole_veh(PEXCEPTION_POINTERS ep)
{
    PCONTEXT c = ep->ContextRecord; DWORD code = ep->ExceptionRecord->ExceptionCode; const BYTE *ip = (const BYTE *)c->Eip;
    if (code == EXCEPTION_SINGLE_STEP) {
        if (!g_ole || !(c->Dr6 & 8)) return EXCEPTION_CONTINUE_SEARCH;
        c->Dr6 = 0;
        if (!IsBadReadPtr(ip - 6, 6) && ours(c->Eip) && (ip[-5] >> 6) == 2 && (ip[-5] & 7) != 4) send_to_answer(c, (ip[-5] >> 3) & 7, c->Eip);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    /* no memory behind the thread block: the load itself faults */
    if (code != EXCEPTION_ACCESS_VIOLATION || !g_ole || ep->ExceptionRecord->NumberParameters < 2 || ep->ExceptionRecord->ExceptionInformation[0] != 0 ||
        ep->ExceptionRecord->ExceptionInformation[1] != my_tib() + OLE_OFF || IsBadReadPtr(ip, 6) || ip[0] != 0x8B || (ip[1] >> 6) != 2 || (ip[1] & 7) == 4 ||
        *(const DWORD *)(ip + 2) != OLE_OFF || !send_to_answer(c, (ip[1] >> 3) & 7, c->Eip + 6)) return EXCEPTION_CONTINUE_SEARCH;
    return EXCEPTION_CONTINUE_EXECUTION;
}
/* another thread's TIB: thread id = thread record ^ a constant of this start of Windows, TIB = record + 8 */
static DWORD tib_of(DWORD tid)
{
    DWORD me = my_tib(), t = (tid ^ ((me - 8) ^ GetCurrentThreadId())) + 8;
    return t >= 0x80000000UL && !(t & 3) && !IsBadReadPtr((void *)(ULONG_PTR)(t - 8), 0x40) && *(WORD *)(ULONG_PTR)(t - 8) == 7 && *(DWORD *)(ULONG_PTR)(t + 0x18) == t ? t : 0;
}

/* ---- NT's TEB->LastStatusValue written directly (peb_ext.c find_teb_use) ----
 * Firefox (since about 160; mozglue/misc/WindowsDiagnostics.h WinErrorState) sets the last NT status itself: mov [TEB+0BF4h],reg - at every start, on the main thread.
 * Windows 98's thread block is far smaller; the zero hit whatever record of KERNEL32's shared memory was there. Seen (2026-12-28, 162.0.2): a program's list of
 * DLLs cut in the middle, so DLL records freed while in use or never given back, new threads without static TLS, faults in KERNEL32 and KRNL386 of other
 * programs, Windows at a standstill - within some 8 starts. Proof: the link that had become 0 lay exactly at thread block + 0BF4h of Firefox's main thread.
 * As above no program code is changed: an execute breakpoint (DR1, DR2) on the store, and the handler goes on behind it. */
#define ST_OFF 0x0BF4UL
static int g_stlen[2]; static volatile LONG g_nst;
static LONG CALLBACK tebstat_veh(PEXCEPTION_POINTERS ep)
{
    PCONTEXT c = ep->ContextRecord; DWORD code = ep->ExceptionRecord->ExceptionCode; const BYTE *ip = (const BYTE *)c->Eip; int i;
    if (code == EXCEPTION_SINGLE_STEP) {
        for (i = 0; i < 2; i++) if (g_st[i] && c->Eip == g_st[i]) {
            static LONG n; if (InterlockedIncrement(&n) <= 2) kex_crashnote("store to NT's TEB->LastStatusValue left out (address, thread)", c->Eip, GetCurrentThreadId(), 0, 0);
            c->Eip += g_stlen[i]; c->Dr6 = 0;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (code != EXCEPTION_ACCESS_VIOLATION || ep->ExceptionRecord->NumberParameters < 2 || ep->ExceptionRecord->ExceptionInformation[0] != 0) return EXCEPTION_CONTINUE_SEARCH;
    /* the same field read, with nothing behind the thread block: 0 */
    if (ep->ExceptionRecord->ExceptionInformation[1] != my_tib() + ST_OFF || !load_answer(c, ip, ST_OFF, 0)) return EXCEPTION_CONTINUE_SEARCH;
    c->Eip += 6;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static BOOL arm(HANDLE h, DWORD tid)
{
    CONTEXT c; DWORD t = g_ole ? tib_of(tid) : 0, s1 = g_st[0], s2 = g_st[1];
    if (g_ole && !t) return FALSE;
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(h, &c)) return FALSE;
    if (t) { c.Dr3 = t + OLE_OFF; c.Dr7 = c.Dr7 | (0xFUL << 28) | (1UL << 6); }  /* L3; R/W3 = 11 read or write, LEN3 = 11 four bytes */
    if (s1) { c.Dr2 = s1; c.Dr7 = (c.Dr7 & ~(0xFUL << 24)) | (1UL << 4); }        /* execute */
    if (s2) { c.Dr1 = s2; c.Dr7 = (c.Dr7 & ~(0xFUL << 20)) | (1UL << 2); }
    c.Dr6 = 0;
    return SetThreadContext(h, &c);
}

/* yield_ext.c kex_CreateThread: the thread was created suspended; arm it before it runs. */
BOOL kex_tebole_active(void) { return g_ole != 0 || g_st[0] != 0; }
void kex_tebole_new_thread(HANDLE h, DWORD tid)
{
    static LONG n, bad;
    if (!arm(h, tid)) { if (InterlockedIncrement(&bad) <= 5) kex_crashnote("breakpoints of kexnt: a new thread could not be armed (error, COM check, status store, thread)", GetLastError(), (DWORD)g_ole, g_st[0], tid); }
    else if (InterlockedIncrement(&n) == 1 || n == 20 || n == 100) kex_crashnote("breakpoints of kexnt: new threads armed so far (count, COM check, status store, -)", (DWORD)n, (DWORD)g_ole, g_st[0], 0);
}

typedef HANDLE (WINAPI *T_OT)(DWORD, BOOL, DWORD);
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
        if (SuspendThread(h) != (DWORD)-1) { ok += arm(h, te.th32ThreadID) ? 1 : 0; ResumeThread(h); }
        CloseHandle(h);
    } while (Thread32Next(s, &te));
    CloseHandle(s);
    kex_crashnote("breakpoints of kexnt: threads armed (COM check, threads, armed, status store)", (DWORD)g_ole, (DWORD)n, (DWORD)ok, g_st[0]);
    return 0;
}

/* peb_ext.c, while the module is prepared (before its DllMain, usually under the loader's lock). The helper thread that arms this thread too can only run once
 * the load is over; loader_ext.c waits for it there, before the program goes on. */
static HANDLE g_st_arm;
void kex_tebstat_site(BYTE *store, int len)
{
    static LONG veh_added; LONG i; DWORD tid;
    for (i = 0; i < 2; i++) if (g_st[i] == (DWORD)(ULONG_PTR)store) return;
    if ((i = InterlockedIncrement(&g_nst) - 1) >= 2) { kex_crashnote("store to NT's TEB->LastStatusValue: no breakpoint left (address)", (DWORD)(ULONG_PTR)store, 0, 0, 0); return; }
    if (InterlockedExchange(&veh_added, 1) == 0) kex_AddVectoredExceptionHandler(1, tebstat_veh);
    g_stlen[i] = len; g_st[i] = (DWORD)(ULONG_PTR)store;
    kex_crashnote("store to NT's TEB->LastStatusValue found (address, length)", (DWORD)(ULONG_PTR)store, (DWORD)len, 0, 0);
    if (!g_st_arm) g_st_arm = CreateThread(NULL, 0, arm_existing, NULL, CREATE_SUSPENDED, &tid);   /* runs when all places are known */
}
/* the same moment: a load of [TEB+0F80h] was seen in a module */
void kex_tebole_site(BYTE *load)
{
    static LONG veh_added; DWORD tid;
    if (g_ole || !switch_on()) return;
    if (InterlockedExchange(&veh_added, 1) == 0) kex_AddVectoredExceptionHandler(1, ole_veh);
    g_ole = 1;
    kex_crashnote("COM apartment check that reads the NT thread block found (first place)", (DWORD)(ULONG_PTR)load, 0, 0, 0);
    if (!g_st_arm) g_st_arm = CreateThread(NULL, 0, arm_existing, NULL, CREATE_SUSPENDED, &tid);
}
void kex_tebstat_wait(void)
{
    HANDLE h = (HANDLE)InterlockedExchange((LONG *)&g_st_arm, 0); DWORD e;
    if (!h) return;
    e = GetLastError(); ResumeThread(h);
    if (WaitForSingleObject(h, 3000) != WAIT_OBJECT_0) kex_crashnote("store to NT's TEB->LastStatusValue: the threads are not armed yet", 0, 0, 0, 0);
    CloseHandle(h); SetLastError(e);
}

/* ---- build 216, now for threads kexnt did not arm (made by Windows' own DLLs): the check built into other functions ----
 * Microsoft Edge 159's msedge.dll has nine copies inside larger functions (msedge.dll+75568f5 read 0000100c on a pool
 * thread and the browser ended), all of the form
 *     mov eax,fs:[18h] / mov eax,[eax+0F80h] / test eax,eax / jz none / <read of [eax+0Ch]>
 * More places than there are debug registers, so the read is answered where it faults: EAX is pointed at a block that has
 * at +0Ch the flags NT's COM keeps for this apartment, and the instruction runs again. Only that exact sequence, in a
 * module of TO_MINIMAGE or more, is answered. Limit: when TIB+0F80h happens to hold a readable address nothing faults
 * and the program sees those flags. */
static volatile BYTE *g_big[4]; static DWORD g_bigsize[4]; static volatile LONG g_nbig;
static LONG CALLBACK teboleread_veh(PEXCEPTION_POINTERS ep)
{
    static const BYTE load[] = { 0x8B, 0x80, 0x80, 0x0F, 0x00, 0x00, 0x85, 0xC0 };
    PCONTEXT c = ep->ContextRecord; const BYTE *ip = (const BYTE *)c->Eip, *q; int i, k, back;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || ep->ExceptionRecord->NumberParameters < 2 ||
        ep->ExceptionRecord->ExceptionInformation[0] != 0 || ep->ExceptionRecord->ExceptionInformation[1] != c->Eax + 0x0C) return EXCEPTION_CONTINUE_SEARCH;
    for (i = 0; i < g_nbig && i < 4; i++)
        if (g_big[i] && (DWORD)(ip - (const BYTE *)g_big[i]) - 0x1000 < g_bigsize[i] - 0x2000) break;
    if (i >= g_nbig || i >= 4) return EXCEPTION_CONTINUE_SEARCH;
    if ((ip[1] & 0xC7) != 0x40 || ip[2] != 0x0C) return EXCEPTION_CONTINUE_SEARCH;       /* modrm [eax+disp8], disp 0Ch */
    for (back = 10; back <= 24; back++) {                                                 /* jz short or near, then up to 8 bytes */
        q = ip - back;
        for (k = 0; k < (int)sizeof(load) && q[k] == load[k]; k++) ;
        if (k == (int)sizeof(load) && (q[8] == 0x74 || (q[8] == 0x0F && q[9] == 0x84))) break;
    }
    if (back > 24) return EXCEPTION_CONTINUE_SEARCH;
    if (!send_to_answer(c, 8, c->Eip)) return EXCEPTION_CONTINUE_SEARCH;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void watch_reads(BYTE *base, DWORD size)
{
    static LONG added; int i; LONG n;
    for (i = 0; i < g_nbig && i < 4; i++) if (g_big[i] == base) return;
    if (g_nbig >= 4) return;
    n = g_nbig; g_bigsize[n] = size; g_big[n] = base; g_nbig = n + 1;       /* called under the loader's lock */
    if (InterlockedExchange(&added, 1) == 0) kex_AddVectoredExceptionHandler(1, teboleread_veh);
}

/* veh_ext.c, DLL-entry hook: before Windows runs the module's DllMain(PROCESS_ATTACH). */
void kex_tebole_module(BYTE *base, IMAGE_NT_HEADERS32 *nt, const char *path)
{
    (void)path;
    if (!base || !nt || nt->OptionalHeader.SizeOfImage < TO_MINIMAGE) return;
    if (!switch_on()) return;
    watch_reads(base, nt->OptionalHeader.SizeOfImage);
}
