/*
 * teb34_ext.c - fs:[34h] for programs that use it as NT's last error (after build 226).
 *
 * On NT fs:[34h] is TEB.LastErrorValue. Go's runtime (asmstdcall) writes 0 there before every API call and reads the error
 * from there afterwards. On Windows 98 the place is the head of the thread's list of free descriptor cells, which KERNEL32
 * uses to pass memory to 16-bit code: after the 0 the next such call faulted (KERNEL32+1ed6, probes/teb34.c).
 *
 * Neither the program's code nor Windows is changed. The place is handed over at the border between the two: the program
 * gets a small entry of ours for every function it imports or asks GetProcAddress for. On the way in, Windows' value is put
 * back (and what the program wrote becomes the last error); on the way out it is taken away again and the last error stands
 * there. Only programs with such a write in their code get this; for all others nothing is different.
 *
 * - The caller's address stays inside the program (KernelEx and kexnt choose by it): the function returns to a "jmp reg"
 *   that the program's code happens to contain, with our address in reg, a register every function preserves.
 * - Callbacks (window procedures ...): the program writes 0 while Windows' value stands there. The list is put together
 *   again from the cells seen before: a cell in use has a limit of FFFFh in its low word, a free one a link to
 *   another cell of the list. A cell that KERNEL32 gave back may be anybody's descriptor by now: only what still looks like
 *   KERNEL32's (access byte F3h, an address) and links to a known cell is taken. When the callback is over, Windows finds the program's value: 0
 *   faults in KERNEL32's "take a cell" (kex_teb34_fix, called first by the exception dispatcher), an odd one means "list
 *   empty" there, which is harmless.
 */
#include "kexnt_common.h"
void kex_trace(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);

#define NFRAME 64
#define NKNOWN 48
typedef struct { DWORD *esp, ret, reg; struct entry *e; } FRAME;
typedef struct {
    int depth, prog, nknown;            /* prog: the program's value stands in fs:[34h], Windows' list is in win */
    DWORD win, known[NKNOWN];
    FRAME f[NFRAME];
} STATE;
typedef struct entry { BYTE push, jmp; DWORD self; DWORD rel; DWORD target; DWORD gpa; struct entry *next; } __attribute__((packed)) ENTRY;

static int g_on, g_reg;                 /* g_reg: which of pushal's registers the "jmp reg" uses */
static DWORD g_cell, g_gadget, g_exe, g_exe_end, g_tls = TLS_OUT_OF_INDEXES;
static ENTRY *g_hash[1024], *g_pool; static int g_left; static CRITICAL_SECTION g_cs;
static LONG g_fixed, g_rebuilt;

static __inline__ DWORD slot_get(void) { DWORD v; __asm__ volatile("movl %%fs:0x34, %0" : "=r"(v)); return v; }
static __inline__ void slot_set(DWORD v) { __asm__ volatile("movl %0, %%fs:0x34" : : "r"(v)); }
/* the thread's TLS array, read directly: TlsGetValue changes the last error */
static __inline__ STATE **state_at(void) { DWORD *t; __asm__ volatile("movl %%fs:0x2c, %0" : "=r"(t)); return (STATE **)(t + g_tls); }

static __inline__ BOOL is_cell(DWORD v) { return !(v & 7) && v - (g_cell - 0x10000) < 0x20000; }
static void know(STATE *s, DWORD c)
{
    int i;
    for (i = 0; i < s->nknown; i++) if (s->known[i] == c) return;
    if (s->nknown < NKNOWN) s->known[s->nknown++] = c;
}
static BOOL knows(STATE *s, DWORD c) { int i; for (i = 0; i < s->nknown; i++) if (s->known[i] == c) return TRUE; return FALSE; }
/* the good part of a list; returns its last cell (0: none) */
static DWORD walk(STATE *s, DWORD v)
{
    DWORD last = 0; int n = 0;
    while (is_cell(v) && n++ < 64) { know(s, v); last = v; v = *(DWORD *)(ULONG_PTR)v; }
    return last;
}
/* fs:[34h] := Windows' list, whatever stands there now */
static void to_windows(STATE *s)
{
    DWORD v = slot_get(), last, head = 1, f[NKNOWN]; int i, k, n = 0;
    if (s->prog && is_cell(v)) {        /* Windows returned cells on top of the program's value after a callback */
        last = walk(s, v); *(DWORD *)(ULONG_PTR)last = s->win; s->prog = 0; return;
    }
    if (s->prog && !s->depth) { slot_set(s->win); s->prog = 0; return; }       /* the normal case */
    if (!s->prog && (is_cell(v) || v == 1)) { walk(s, v); return; }               /* nothing was written over it */
    /* inside a callback the program may have written over a list: the free cells among those seen in it */
    { static LONG notes; if (InterlockedIncrement(&notes) <= 5) kex_trace("fs:[34h]: list put together again (value found, the program's 1/Windows' 0, calls deep, cells known)", v, s->prog, s->depth, s->nknown); }
    for (i = k = 0; i < s->nknown; i++) {
        DWORD *c = (DWORD *)(ULONG_PTR)s->known[i];
        if (!((c[1] & 0x00FFFF00) == 0xF300 && c[1] != 0xF300)) continue;    /* not one of KERNEL32's used cells any more: given back, or somebody else's */
        if ((c[0] & 0xFFFF) != 0xFFFF) {             /* else: in use further up the stack */
            if (c[0] >= 0x10000 && !knows(s, c[0])) continue;                /* no link of this list */
            f[n++] = s->known[i];
        }
        s->known[k++] = s->known[i];
    }
    for (i = 0; i < n; i++) { *(DWORD *)(ULONG_PTR)f[i] = head; head = f[i]; }
    s->nknown = k; s->prog = 0; slot_set(head); InterlockedIncrement(&g_rebuilt);
}
static STATE *state(void)
{
    STATE **p = state_at(), *s = *p;
    if (!s) {
        DWORD v = slot_get();
        if (!is_cell(v) && !(v & 1)) slot_set(1);    /* a new thread: the program's 0 is already there; the list was empty or nearly */
        s = (STATE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(STATE));
        if (s) { s->win = 1; *p = s; }
    }
    return s;
}

static DWORD wrap(DWORD target, BOOL gpa);
extern void kex_teb34_in(void), kex_teb34_out(void);

/* r: pushal's registers (edi esi ebp esp ebx edx ecx eax), then our entry, the return address, the arguments */
void __cdecl kex_teb34_enter(DWORD *r)
{
    ENTRY *e = (ENTRY *)(ULONG_PTR)r[8]; DWORD wrote = slot_get(); STATE *s = state(); FRAME *f; BOOL its;
    r[8] = e->target;
    if (!s) return;
    its = s->prog || !(is_cell(wrote) || wrote == 1);
    while (s->depth && s->f[s->depth - 1].esp <= r + 9) s->depth--;       /* left without returning (exceptions) */
    to_windows(s);
    if (its && !is_cell(wrote)) SetLastError(wrote);
    if (s->depth == NFRAME) return;
    f = &s->f[s->depth++];
    f->esp = r + 9; f->ret = r[9]; f->reg = r[g_reg]; f->e = e;
    r[9] = g_gadget; r[g_reg] = (DWORD)(ULONG_PTR)kex_teb34_out;
}
/* r: pushal's registers, then room for the return address */
void __cdecl kex_teb34_leave(DWORD *r)
{
    DWORD err = GetLastError(), v, last; STATE *s = *state_at(); FRAME *f;
    while (s->depth > 1 && s->f[s->depth - 2].esp < r + 9) s->depth--;     /* deeper ones never returned (exceptions) */
    if (s->prog) to_windows(s);                                               /* a callback came last */
    f = &s->f[--s->depth];
    r[8] = f->ret; r[g_reg] = f->reg;
    if (f->e->gpa && r[7]) r[7] = wrap(r[7], FALSE);
    if (!s->depth && s->nknown == NKNOWN) s->nknown = 0;                      /* only the ones in the list now */
    v = slot_get(); last = walk(s, v);
    if (last && !(*(DWORD *)(ULONG_PTR)last & 1)) *(DWORD *)(ULONG_PTR)last = 1;
    s->win = last ? v : 1;
    /* inside a callback this value may be the one Windows finds: an even one above 64K could be a readable address there. Odd
     * is "list empty". Such codes (HRESULTs) come with the lowest bit set in callbacks, nowhere else. */
    if (s->depth && err >= 0x10000) err |= 1;
    s->prog = 1; slot_set(err);
}
__asm__(
    ".text\n"
    ".globl _kex_teb34_in\n_kex_teb34_in:\n\t"
    "pushal\n\tcld\n\tpushl %esp\n\tcall _kex_teb34_enter\n\taddl $4, %esp\n\tpopal\n\tret\n"
    ".globl _kex_teb34_out\n_kex_teb34_out:\n\t"
    "pushl $0\n\tpushal\n\tpushl %esp\n\tcall _kex_teb34_leave\n\taddl $4, %esp\n\tpopal\n\tret\n");

/* our entry for a function; the same one every time */
static DWORD wrap(DWORD target, BOOL gpa)
{
    MEMORY_BASIC_INFORMATION mi; ENTRY *e; int h = (target >> 2) & 1023;
    if (target >= g_exe && target < g_exe_end) return target;
    for (e = g_hash[h]; e; e = e->next) if (e->target == target) return (DWORD)(ULONG_PTR)e;
    if (!VirtualQuery((void *)(ULONG_PTR)target, &mi, sizeof(mi)) || mi.State != MEM_COMMIT) return target;
    if (target < 0x80000000UL && (mi.Protect & (PAGE_READWRITE | PAGE_WRITECOPY))) return target;           /* data */
    EnterCriticalSection(&g_cs);
    for (e = g_hash[h]; e; e = e->next) if (e->target == target) goto out;
    if (!g_left) {
        g_pool = (ENTRY *)VirtualAlloc(NULL, 0x4000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!g_pool) goto out;
        g_left = 0x4000 / sizeof(ENTRY);
    }
    e = g_pool++; g_left--;
    ((BYTE *)e)[0] = 0x68; *(DWORD *)((BYTE *)e + 1) = (DWORD)(ULONG_PTR)e;                       /* push e */
    ((BYTE *)e)[5] = 0xE9; *(DWORD *)((BYTE *)e + 6) = (DWORD)(ULONG_PTR)kex_teb34_in - ((DWORD)(ULONG_PTR)e + 10);
    e->target = target; e->gpa = gpa; e->next = g_hash[h];
    __asm__ volatile("" : : : "memory");
    g_hash[h] = e;
out:
    LeaveCriticalSection(&g_cs);
    return e ? (DWORD)(ULONG_PTR)e : target;
}

/* veh_ext.c, before every handler: KERNEL32 took a cell from the value a callback left behind. The place loads fs:[34h], tests
 * the lowest bit and reads the cell; it is run again from the load, with Windows' list back in place. */
int kex_teb34_fix(PCONTEXT c, PEXCEPTION_RECORD rec)
{
    /* the faulting read, distance to the load, register loaded, what was done in between: 1 argument replaced, 2 ebx pushed */
    static const struct { BYTE op, rm, back, load, undo; } at[] = {
        { 0x8B, 0x0A, 12, 0x15, 0 }, { 0x8B, 0x0A, 14, 0x15, 1 }, { 0x8B, 0x12, 18, 0x15, 0 }, { 0x8B, 0x01, 13, 0x0D, 2 } };
    BYTE *p = (BYTE *)(ULONG_PTR)c->Eip, *l; STATE *s; int i;
    if (!g_on || rec->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || (DWORD)(ULONG_PTR)p < 0x80000000UL || !(s = *state_at()) || !s->prog) return 0;
    for (i = 0; i < 4; i++) {
        l = p - at[i].back;
        if (p[0] == at[i].op && p[1] == at[i].rm && l[0] == 0x64 && l[1] == 0x8B && l[2] == at[i].load && *(DWORD *)(l + 3) == 0x34) break;
    }
    if (i == 4) return 0;
    if (at[i].undo == 1) *(DWORD *)(ULONG_PTR)c->Ecx = c->Eax;
    if (at[i].undo == 2) c->Esp += 4;
    to_windows(s);
    c->Eip -= at[i].back; InterlockedIncrement(&g_fixed);
    return 1;
}
/* a new thread, before the program's code writes its 0: which cells are in its list */
void kex_teb34_thread_attach(void)
{
    STATE *s;
    if (g_on && (s = state()) != NULL) walk(s, slot_get());
}
void kex_teb34_thread_detach(void)
{
    STATE **p, *s;
    if (!g_on || !(s = *(p = state_at()))) return;
    if (s->prog) to_windows(s);
    *p = NULL; HeapFree(GetProcessHeap(), 0, s);
}
/* the last thread: the DLLs that are still to be told of the end call Windows without us */
void kex_teb34_process_detach(void)
{
    STATE *s;
    if (g_on && (s = *state_at()) != NULL && s->prog) to_windows(s);
}
/* for tests: faults repaired, lists put together again */
DWORD KEXAPI kex_KexTeb34Diag(DWORD *fixed, DWORD *rebuilt) { if (fixed) *fixed = g_fixed; if (rebuilt) *rebuilt = g_rebuilt; return g_on; }

/* process start: does the program write to fs:[34h]? Only programs linked by Go's linker (3.0), or by GNU's (2.x) with Go's
 * imports, are looked through: no reading of the code of all others. */
void kex_teb34_init(void)
{
    BYTE *b = (BYTE *)GetModuleHandleA(NULL), *p, *end, *site = NULL; IMAGE_NT_HEADERS32 *nt; IMAGE_SECTION_HEADER *sec; int i, n = 0, pass;
    IMAGE_IMPORT_DESCRIPTOR *d; DWORD rva, le = GetLastError(), ver = GetVersion(), old; BOOL port = FALSE, timer = FALSE;
    static const BYTE wr[] = { 0x64, 0xC7, 0x05, 0x34, 0, 0, 0 };
    typedef DWORD (WINAPI *T_MAP)(LPVOID); typedef void (WINAPI *T_UNMAP)(DWORD); T_MAP map; T_UNMAP unmap; HMODULE k = GetModuleHandleA("KERNEL32.DLL");
    if ((ver & 0xFFFF) != 0x0A04 || !(ver & 0x80000000UL) || !b) return;              /* measured on Windows 98 only */
    nt = (IMAGE_NT_HEADERS32 *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (!rva || nt->OptionalHeader.MajorLinkerVersion < 2 || nt->OptionalHeader.MajorLinkerVersion > 3) return;
    for (pass = 0; pass < 2; pass++) {
        for (d = (IMAGE_IMPORT_DESCRIPTOR *)(b + rva); d->Name; d++) {
            DWORD *iat = (DWORD *)(b + d->FirstThunk), *names = d->OriginalFirstThunk ? (DWORD *)(b + d->OriginalFirstThunk) : NULL;
            if (!names) continue;
            for (i = 0; names[i]; i++) {
                const char *nm = names[i] & 0x80000000UL ? "" : (const char *)(b + names[i] + 2); DWORD w;
                if (!pass) { if (!lstrcmpA(nm, "CreateIoCompletionPort")) port = TRUE; if (!lstrcmpA(nm, "SetWaitableTimer")) timer = TRUE; continue; }
                if ((w = wrap(iat[i], !lstrcmpA(nm, "GetProcAddress"))) == iat[i]) continue;
                if (VirtualProtect(iat + i, 4, PAGE_READWRITE, &old)) { iat[i] = w; n++; if (!(old & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE | PAGE_WRITECOPY))) VirtualProtect(iat + i, 4, old, &old); }
            }
        }
        if (pass) break;
        if (!port || (nt->OptionalHeader.MajorLinkerVersion == 2 && !timer)) goto done;
        for (sec = IMAGE_FIRST_SECTION(nt), i = 0; i < nt->FileHeader.NumberOfSections && !(site && g_gadget); i++, sec++) {
            if (!(sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) || sec->Misc.VirtualSize < 16) continue;
            for (p = b + sec->VirtualAddress, end = p + sec->Misc.VirtualSize - 11; p < end && !(site && g_gadget); p++) {
                if (*p == 0x64 && !site && !memcmp(p, wr, sizeof(wr))) site = p;
                if (*p == 0xFF && !g_gadget && (p[1] == 0xE3 || p[1] == 0xE6 || p[1] == 0xE7)) { g_gadget = (DWORD)(ULONG_PTR)p; g_reg = p[1] == 0xE3 ? 4 : p[1] == 0xE6 ? 1 : 0; }
            }
        }
        if (!site || !g_gadget) goto done;
        /* where the cells are: let Windows use one */
        map = (T_MAP)GetProcAddress(k, "MapLS"); unmap = (T_UNMAP)GetProcAddress(k, "UnMapLS");
        if (map && unmap) { DWORD m = map(b); if (m) unmap(m); }
        g_cell = slot_get();
        if ((g_cell & 7) || g_cell < 0x80000000UL || (g_tls = TlsAlloc()) >= 64) { kex_crashnote("fs:[34h]: the program uses it as the last error, but Windows' value looks unknown (value, TLS)", g_cell, g_tls, 0, 0); goto done; }
        InitializeCriticalSection(&g_cs); g_exe = (DWORD)(ULONG_PTR)b; g_exe_end = g_exe + nt->OptionalHeader.SizeOfImage;
        { STATE *s; void kex_veh_ensure(void); kex_veh_ensure(); s = state(); if (!s) goto done; walk(s, slot_get()); }
        g_on = 1;
    }
    kex_trace("fs:[34h] is the program's last error: handed over at each call (write at, jmp reg at, functions, a cell)", (DWORD)(ULONG_PTR)site, g_gadget, n, g_cell);
done:
    SetLastError(le);
}
