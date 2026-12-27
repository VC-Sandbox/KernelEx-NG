/*
 * sse3_ext.c - KernelEx-NG: programs compiled for SSE3 on processors that have SSE2 but not SSE3 (Pentium M, Pentium 4 Willamette /
 * Northwood, early Athlon 64). Chromium 89 and later (Chrome, Edge, Supermium ...) has about 8,400 such instructions as ordinary
 * compiled code; the first one ended the program with an illegal instruction (c000001d).
 *
 * Two ways lead to the same computation (sse3/sse3core.h, compared bit for bit with a processor that has SSE3: probes/sse3chk.c):
 *   KXSSE3.VXD (vxd_sse3/kxsse3.c)  in ring 0, for each registered process; several times faster than the way below
 *   kex_sse3_fault (here)            from the exception dispatcher hook (veh_ext.c), before any handler of the program: everything the driver
 *                                    passes on - a page that has to be read in, FS / GS operands, faults of the operand - or all of them
 *                                    when the driver is not there
 * What the instruction itself would raise reaches the program as that exception at the instruction's address: an access violation for an
 * address that cannot be read or written or that is not 16-byte aligned, an x87 exception that was pending in front of FISTTP. An unmasked SSE
 * exception stays an illegal instruction: Windows 98 never sets CR4.OSXMMEXCPT (measured: CR4 = 200h) and the processor then raises
 * exactly that for ADDPS and the others, too.
 *
 * Nothing is done on a processor with SSE3 or without SSE2, nor in Windows 9x programs (kexnt stays out of them). CPUID is untouched: programs that
 * look see that SSE3 is missing. The program's code is not changed.
 * Switches: KexNG\NoSse3=1 (off), KexNG\NoSse3Vxd=1 (without the driver, for tests).
 */
#include "kexnt_common.h"

/* EAX = a, EDX = b, call code */
#define S3_CALL2(c, a, b) do { DWORD s3_a = (DWORD)(ULONG_PTR)(a); __asm__ volatile("call *%1" : "+a"(s3_a) : "r"((const void *)(c)), "d"((const void *)(b)) : "memory", "cc"); } while (0)
#define S3_CALL1(c, a) S3_CALL2(c, a, 0)
#include "sse3/sse3core.h"

void kex_veh_ensure(void);
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);

static int g_need;                                    /* 1 = this process gets SSE3 */
static HANDLE g_vxd = INVALID_HANDLE_VALUE;
static DWORD g_vxd_err;
static volatile LONG g_done3, g_faults3;            /* computed here; turned into an access violation */

static DWORD sw(const char *name)
{
    HKEY k; DWORD v = 0, t, n = sizeof(v);
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
        if (RegQueryValueExA(k, name, NULL, &t, (BYTE *)&v, &n) != ERROR_SUCCESS || t != REG_DWORD) v = 0;
        RegCloseKey(k);
    }
    return v;
}
static BOOL cpu_needs_it(void)
{
    DWORD a, b, c, d, f1, f2;
    __asm__ volatile("pushfl\n\tpopl %0\n\tmovl %0, %1\n\txorl $0x200000, %0\n\tpushl %0\n\tpopfl\n\tpushfl\n\tpopl %0\n\tpushl %1\n\tpopfl" : "=&r"(f1), "=&r"(f2) : : "cc");
    if (!((f1 ^ f2) & 0x200000)) return FALSE;       /* no CPUID */
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(0));
    if (!a) return FALSE;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(1));
    return (d & 0x07000000UL) == 0x07000000UL && !(c & 1);    /* FXSR, SSE, SSE2 without SSE3 */
}

/* process start of a modern program, before a sandbox can lock it down */
void kex_sse3_init(void)
{
    char path[MAX_PATH + 16], *slash = NULL; int i; DWORD got; MEMORY_BASIC_INFORMATION m; WORD cs, ds; DWORD in[2];
    if (!cpu_needs_it() || sw("NoSse3")) return;
    g_need = 1;
    kex_veh_ensure();
    if (sw("NoSse3Vxd")) { g_vxd_err = 1; return; }
    lstrcpyA(path, "\\\\.\\");
    if (VirtualQuery((LPCVOID)kex_sse3_init, &m, sizeof(m)) && GetModuleFileNameA((HMODULE)m.AllocationBase, path + 4, MAX_PATH - 20)) {
        for (i = 4; path[i]; i++) if (path[i] == '\\') slash = path + i;
        if (slash) { lstrcpyA(slash + 1, "KXSSE3.VXD"); g_vxd = CreateFileA(path, 0, 0, NULL, 0, 0, NULL); }
    }
    if (g_vxd == INVALID_HANDLE_VALUE) g_vxd = CreateFileA("\\\\.\\KXSSE3.VXD", 0, 0, NULL, 0, 0, NULL);
    if (g_vxd == INVALID_HANDLE_VALUE) { g_vxd_err = GetLastError(); if (!g_vxd_err) g_vxd_err = 2; }
    else {
        __asm__ volatile("movw %%cs, %0\n\tmovw %%ds, %1" : "=r"(cs), "=r"(ds)); in[0] = cs; in[1] = ds;
        if (!DeviceIoControl(g_vxd, 2, in, 8, NULL, 0, &got, NULL)) { g_vxd_err = GetLastError(); if (!g_vxd_err) g_vxd_err = 31; CloseHandle(g_vxd); g_vxd = INVALID_HANDLE_VALUE; }
    }                                                 /* the handle stays open: its end is the end of the registration */
    if (g_vxd_err) kex_crashnote("SSE3 on this processor: KXSSE3.VXD not used, all in ring 3 (error)", g_vxd_err, 0, 0, 0);
}

/* Bytes through a selector of the program: mode 0 reads into d, 1 tests writing (OR 0), 2 writes d. Returns 0, or 1 after a fault, which
 * kex_sse3_fault finds by its address: it keeps the exception in f (EBP = the structure all the time) and resumes at the end. */
typedef struct { DWORD code, info[2], ofs, res; DWORD d[4]; DWORD sel, off, n, mode; } CP;      /* offsets 20 d, 36 sel, 40 off, 44 n, 48 mode */
DWORD __cdecl kex_s3_copy(CP *p);
extern BYTE kex_s3_copy_a[], kex_s3_copy_z[];
__asm__(
    ".text\n.globl _kex_s3_copy, _kex_s3_copy_a, _kex_s3_copy_z\n_kex_s3_copy:\n\t"
    "pushl %ebp\n\tpushl %ebx\n\tpushl %esi\n\tpushl %edi\n\tpushl %gs\n\t"
    "movl 24(%esp), %ebp\n\tleal 20(%ebp), %edi\n\tmovl 36(%ebp), %edx\n\tmovl 40(%ebp), %ebx\n\tmovl 44(%ebp), %ecx\n\tmovl 48(%ebp), %esi\n"
    "_kex_s3_copy_a:\n\t"
    "movw %dx, %gs\n\t"
    "cmpl $1, %esi\n\tje 2f\n\tja 3f\n"
    "1:\tmovb %gs:(%ebx), %al\n\tmovb %al, (%edi)\n\tincl %ebx\n\tincl %edi\n\tdecl %ecx\n\tjnz 1b\n\tjmp 4f\n"
    "2:\torb $0, %gs:(%ebx)\n\tincl %ebx\n\tdecl %ecx\n\tjnz 2b\n\tjmp 4f\n"
    "3:\tmovb (%edi), %al\n\tmovb %al, %gs:(%ebx)\n\tincl %ebx\n\tincl %edi\n\tdecl %ecx\n\tjnz 3b\n"
    "4:\txorl %eax, %eax\n"
    "_kex_s3_copy_z:\n\t"
    "popl %gs\n\tpopl %edi\n\tpopl %esi\n\tpopl %ebx\n\tpopl %ebp\n\tret\n");
static DWORD s3_copy(CP *p, DWORD sel, DWORD off, DWORD n, DWORD mode) { p->sel = sel; p->off = off; p->n = n; p->mode = mode; return kex_s3_copy(p); }
static int copy_fault(PCONTEXT c, PEXCEPTION_RECORD r)
{
    CP *p;
    if (c->Eip < (DWORD)(ULONG_PTR)kex_s3_copy_a || c->Eip >= (DWORD)(ULONG_PTR)kex_s3_copy_z) return 0;
    p = (CP *)(ULONG_PTR)c->Ebp;
    p->code = r->ExceptionCode; p->ofs = c->Ebx;
    p->info[0] = r->NumberParameters ? r->ExceptionInformation[0] : 0; p->info[1] = r->NumberParameters > 1 ? r->ExceptionInformation[1] : 0;
    c->Eax = 1; c->Eip = (DWORD)(ULONG_PTR)kex_s3_copy_z;
    return 1;
}
/* x87: waits for a pending exception, then goes back to the instruction */
void kex_s3_wait(void);
__asm__(".text\n.globl _kex_s3_wait\n_kex_s3_wait:\n\tfwait\n\tret\n");
static DWORD fnstsw(void) { WORD w; __asm__ volatile("fnstsw %0" : "=m"(w)); return w; }

/* the fault of the operand becomes the program's exception, at the SSE3 instruction (what Windows 98 could not tell, FFFFFFFF, stays that:
 * av_address in veh_ext.c works it out as for every other instruction) */
static int give_fault(PEXCEPTION_RECORD rec, const CP *f)
{
    InterlockedIncrement(&g_faults3);
    rec->ExceptionCode = f->code;
    rec->NumberParameters = 2; rec->ExceptionInformation[0] = f->info[0]; rec->ExceptionInformation[1] = f->info[1] == 0xFFFFFFFFUL ? f->info[1] : f->ofs;
    return 0;
}

/* Called first for every exception of the process. 1 = continue with *ctx, 0 = an exception for the program (*rec may have been changed to
 * what the instruction raises). */
int kex_sse3_fault(PCONTEXT ctx, PEXCEPTION_RECORD rec)
{
    BYTE b[16]; DWORD g[8], sel, i, v[4], x[4]; S3INS o; CP p; int n;
    if (!g_need) return 0;
    if (rec->ExceptionCode != EXCEPTION_ILLEGAL_INSTRUCTION) return copy_fault(ctx, rec);
    for (n = 0; n < 15; n++) {                        /* as far as the bytes can be read */
        if (n == 0 || !((ctx->Eip + n) & 0xFFF)) { if (s3_copy(&p, ctx->SegCs, ctx->Eip + n, 1, 0)) break; b[n] = (BYTE)p.d[0]; }
        else b[n] = *(BYTE *)(ULONG_PTR)(ctx->Eip + n);
    }
    g[0] = ctx->Eax; g[1] = ctx->Ecx; g[2] = ctx->Edx; g[3] = ctx->Ebx; g[4] = ctx->Esp; g[5] = ctx->Ebp; g[6] = ctx->Esi; g[7] = ctx->Edi;
    i = (DWORD)s3_decode(b, n, g, &o);
    if (!i) return 0;                                 /* a real illegal instruction */
    if (i != 1) return n ? give_fault(rec, &p) : 0;     /* the rest of the instruction is on a page that cannot be read */
    sel = o.seg == 0x2E ? ctx->SegCs : o.seg == 0x36 || (!o.seg && o.ss) ? ctx->SegSs : o.seg == 0x26 ? ctx->SegEs : o.seg == 0x64 ? ctx->SegFs : o.seg == 0x65 ? ctx->SegGs : ctx->SegDs;
    if (o.op == S3_FISTTP) {
        FLOATING_SAVE_AREA *fs = (ctx->ContextFlags & CONTEXT_FLOATING_POINT) == CONTEXT_FLOATING_POINT ? &ctx->FloatSave : NULL; BYTE mine[108]; DWORD done;
        /* fs: the program's x87 registers are in the CONTEXT and go back with it; else they are the live ones */
        if ((fs ? fs->StatusWord : fnstsw()) & 0x80) {                  /* an exception is pending: the program gets it first, then the instruction again */
            p.d[0] = ctx->Eip;
            if (s3_copy(&p, ctx->SegSs, ctx->Esp - 4, 4, 2)) return give_fault(rec, &p);
            ctx->Esp -= 4; ctx->Eip = (DWORD)(ULONG_PTR)kex_s3_wait;
            return 1;
        }
        if (s3_copy(&p, sel, o.ea, o.size, 1)) return give_fault(rec, &p);
        if (fs) { S3_CALL1(s3_fnsave, mine); S3_CALL1(s3_frstor, fs); }
        done = s3_fisttp(o.size, (s3d *)p.d);
        if (fs) {
            S3_CALL1(s3_fnsave, fs); S3_CALL1(s3_frstor, mine);
            fs->ErrorOffset = ctx->Eip; fs->ErrorSelector = (ctx->SegCs & 0xFFFF) | ((o.size == 4 ? 0x300UL : o.size == 8 ? 0x500UL : 0x700UL) | o.m) << 16;
            fs->DataOffset = o.ea; fs->DataSelector = 0xFFFF0000UL | (sel & 0xFFFF);
        }
        if (done && s3_copy(&p, sel, o.ea, o.size, 2)) return give_fault(rec, &p);
    } else {
        if (o.mem) {
            if (o.aligned && (o.ea & 15)) {           /* #GP: Windows 98 reports it like this for MOVAPS too */
                InterlockedIncrement(&g_faults3);
                rec->ExceptionCode = EXCEPTION_ACCESS_VIOLATION; rec->NumberParameters = 2; rec->ExceptionInformation[0] = 0; rec->ExceptionInformation[1] = 0xFFFFFFFFUL;
                return 0;
            }
            if (s3_copy(&p, sel, o.ea, o.size, 0)) return give_fault(rec, &p);
            for (i = 0; i < 4; i++) v[i] = p.d[i];
        } else S3_CALL1(&s3_st[o.rm], v);
        S3_CALL1(&s3_st[o.reg], x);
        if (!s3_xmm(o.op, (s3d *)x, (const s3d *)v)) return 0;      /* unmasked SSE exception (see above) */
        S3_CALL1(&s3_ld[o.reg], x);
    }
    ctx->Eip += o.len; ctx->EFlags &= ~0x10000UL;
    InterlockedIncrement(&g_done3);
    if (ctx->EFlags & 0x100) {                        /* single-stepped: the step ends behind this instruction */
        ctx->EFlags &= ~0x100UL; rec->ExceptionCode = EXCEPTION_SINGLE_STEP; rec->NumberParameters = 0; rec->ExceptionAddress = (PVOID)(ULONG_PTR)ctx->Eip;
        return 0;
    }
    return 1;
}

/* For the test programs: the ring-3 way on any processor with SSE2, for an exception a test raised itself (UD2 in front of the instruction). */
LONG KEXAPI kex_KexSse3Emulate(PCONTEXT ctx, PEXCEPTION_RECORD rec)
{
    int old = g_need, r;
    kex_veh_ensure();                                 /* faults of the operand come through the dispatcher hook */
    g_need = 1; rec->ExceptionCode = EXCEPTION_ILLEGAL_INSTRUCTION; r = kex_sse3_fault(ctx, rec); g_need = old;
    if (!r) { void kex_av_address(PCONTEXT c, PEXCEPTION_RECORD r); kex_av_address(ctx, rec); }      /* as the dispatcher does next */
    return r;
}

/* Diagnostics (kextest, probes/sse3chk.c): out[0] SSE3 computed for this process, [1] driver error (0 = registered), [2] computed in ring 3, [3] turned
 * into access violations, then the driver's 20 counters for the whole system (IOCTL 3). Returns 1 when the driver's are there. */
DWORD KEXAPI kex_KexSse3State(PDWORD out)
{
    DWORD got = 0;
    out[0] = (DWORD)g_need; out[1] = g_vxd_err; out[2] = (DWORD)g_done3; out[3] = (DWORD)g_faults3;
    if (g_vxd == INVALID_HANDLE_VALUE) return 0;
    return DeviceIoControl(g_vxd, 3, NULL, 0, out + 4, 80, &got, NULL) && got == 80;
}
