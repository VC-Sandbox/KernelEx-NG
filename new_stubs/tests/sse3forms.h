/* sse3forms.h - every SSE3 instruction in every operand form, with random and special values, rounding modes, flags and masks; what the program sees
 * afterwards (all registers, MXCSR, x87 state, memory, exceptions with their address) goes into one checksum per instruction. The expected
 * checksums (sse3expect.h) come from a processor that has SSE3 (Windows 98 SE under KVM on an AMD Zen 2), so the same run on a processor
 * without SSE3 compares kexnt / KXSSE3.VXD with real hardware. Used by kextest and probes/sse3chk.c. */
#include <windows.h>
#include <string.h>

#define S3F_OPS 11
static const char *const s3f_name[S3F_OPS] = { "movsldup", "movshdup", "movddup", "lddqu", "haddps", "haddpd", "hsubps", "hsubpd", "addsubps", "addsubpd", "fisttp" };
static DWORD s3f_rs[2];
static DWORD s3f_r(void) { ULONGLONG x = ((ULONGLONG)s3f_rs[1] << 32) | s3f_rs[0]; x ^= x << 13; x ^= x >> 7; x ^= x << 17; s3f_rs[0] = (DWORD)x; s3f_rs[1] = (DWORD)(x >> 32); return (DWORD)(x >> 16); }
static DWORD s3f_f32(void)
{
    static const DWORD s[20] = { 0, 0x80000000, 1, 0x80000001, 0x7FFFFF, 0x807FFFFF, 0x800000, 0x80800000, 0x3F800000, 0xBF800000, 0x7F7FFFFF, 0xFF7FFFFF, 0x7F800000, 0xFF800000, 0x7FC00000, 0xFFC00001, 0x7F800001, 0xFFBFFFFF, 0x00800001, 0x33800000 };
    DWORD k = s3f_r() % 8;
    if (k < 2) return s[s3f_r() % 20];
    if (k == 2) return s3f_r();
    if (k == 3) return s3f_r() & 0x80FFFFFF;
    return 0x3F000000 + (s3f_r() & 0x81FFFFFF);
}
static void s3f_f64(DWORD *o)
{
    static const DWORD hi[18] = { 0, 0x80000000, 0, 0x80000000, 0xFFFFF, 0x100000, 0x80100000, 0x3FF00000, 0xBFF00000, 0x7FEFFFFF, 0xFFEFFFFF, 0x7FF00000, 0xFFF00000, 0x7FF80000, 0xFFF80000, 0x7FF00000, 0xFFF7FFFF, 0x3CA00000 };
    static const DWORD lo[18] = { 0, 0, 1, 1, 0xFFFFFFFF, 0, 0, 0, 0, 0xFFFFFFFF, 0xFFFFFFFF, 0, 0, 0, 1, 1, 0xFFFFFFFF, 0 };
    DWORD k = s3f_r() % 8, i;
    o[0] = s3f_r(); o[1] = s3f_r();
    if (k < 2) { i = s3f_r() % 18; o[0] = lo[i]; o[1] = hi[i]; }
    else if (k == 3) o[1] &= 0x801FFFFF;
    else if (k > 3) o[1] = 0x3FE00000 + (o[1] & 0x803FFFFF);
}
static DWORD s3f_crc(DWORD c, const void *p, DWORD n) { const BYTE *b = (const BYTE *)p; int k; c = ~c; while (n--) { c ^= *b++; for (k = 0; k < 8; k++) c = (c >> 1) ^ (c & 1 ? 0xEDB88320UL : 0); } return ~c; }

typedef struct { DWORD xmm[8][4], mxcsr, cw, r[8], x87[27], stk[4], esp; } S3F_ST;
static S3F_ST s3f_in, s3f_out;
static LONG (WINAPI *s3f_emu)(CONTEXT *, EXCEPTION_RECORD *);     /* set: UD2 stands in front of every instruction and kexnt computes it, also where the processor could */
static volatile DWORD s3f_exc, s3f_ei0, s3f_ei1, s3f_eip, s3f_len, s3f_site;
static EXCEPTION_DISPOSITION __cdecl s3f_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, void *d)
{
    (void)frame; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    if (s3f_emu && c->Eip == s3f_site - 2) { c->Eip += 2; if (s3f_emu(c, r)) return ExceptionContinueExecution; }
    if (!s3f_exc) { s3f_exc = r->ExceptionCode; s3f_eip = c->Eip - s3f_site; s3f_ei0 = r->NumberParameters > 1 ? r->ExceptionInformation[0] : 0; s3f_ei1 = r->NumberParameters > 1 ? r->ExceptionInformation[1] : 0; }
    c->Eip = s3f_site + s3f_len;
    return ExceptionContinueExecution;
}
static BYTE *s3f_b(BYTE *q, const char *s, int n) { memcpy(q, s, n); return q + n; }
static BYTE *s3f_d(BYTE *q, DWORD v) { *(DWORD *)q = v; return q + 4; }

/* the instruction with operand address `ea` (0 = registers); regs = register values that make it so. Returns the length. */
static int s3f_ins(BYTE *q, int op, int fsize, int reg, int rm, DWORD ea, int onstack, int seg, DWORD *regs)
{
    static const BYTE pre[10] = { 0xF3, 0xF3, 0xF2, 0xF2, 0xF2, 0x66, 0xF2, 0x66, 0xF2, 0x66 }, opc[10] = { 0x12, 0x16, 0x12, 0xF0, 0x7C, 0x7C, 0x7D, 0x7D, 0xD0, 0xD0 };
    BYTE *s = q; int extra = s3f_r() % 6, k;
    if (extra == 1) *q++ = 0x3E;                         /* a segment prefix that the later one replaces */
    if (seg) *q++ = (BYTE)seg;
    if (op == 10) {
        if (extra == 2) *q++ = 0x66;
        *q++ = fsize == 2 ? 0xDF : fsize == 4 ? 0xDB : 0xDD; reg = 1;
    } else {
        if (extra == 2 && pre[op] != 0x66) *q++ = 0x66;  /* outranked by F2 / F3 */
        if (extra == 3 && pre[op] != 0x66) *q++ = pre[op] ^ 1;       /* the last one counts */
        *q++ = pre[op]; *q++ = 0x0F; *q++ = opc[op];
    }
    if (!ea) { *q++ = (BYTE)(0xC0 | reg << 3 | rm); return (int)(q - s); }
    if (onstack) {                                        /* ESP + index * scale + displacement = ESP */
        int idx = s3f_r() % 8; DWORD d = 0; int sc = s3f_r() % 4;
        if (idx == 4) sc = 0; else { regs[idx] = (DWORD)((int)(s3f_r() % 33) - 16); d = (DWORD)-(LONG)(regs[idx] << sc); }
        if (d == 0 && (s3f_r() & 1)) { *q++ = (BYTE)(4 | reg << 3); *q++ = (BYTE)(sc << 6 | idx << 3 | 4); }
        else if (((LONG)d >= -128 && (LONG)d < 128) && (s3f_r() & 1)) { *q++ = (BYTE)(0x44 | reg << 3); *q++ = (BYTE)(sc << 6 | idx << 3 | 4); *q++ = (BYTE)d; }
        else { *q++ = (BYTE)(0x84 | reg << 3); *q++ = (BYTE)(sc << 6 | idx << 3 | 4); q = s3f_d(q, d); }
        return (int)(q - s);
    }
    k = s3f_r() % 7;
    {   int b, i, sc = s3f_r() % 4; DWORD d;
        do b = s3f_r() % 8; while (b == 4);
        do i = s3f_r() % 8; while (i == 4 || i == b);
        switch (k) {
        case 0: *q++ = (BYTE)(5 | reg << 3); q = s3f_d(q, ea); break;                                          /* [disp32] */
        case 1: if (b == 5) b = 0; regs[b] = ea; *q++ = (BYTE)(b | reg << 3); break;                            /* [base] */
        case 2: d = (DWORD)((int)(s3f_r() % 256) - 128); regs[b] = ea - d; *q++ = (BYTE)(0x40 | b | reg << 3); *q++ = (BYTE)d; break;
        case 3: regs[b] = s3f_r(); *q++ = (BYTE)(0x80 | b | reg << 3); q = s3f_d(q, ea - regs[b]); break;
        case 4: regs[i] = s3f_r(); *q++ = (BYTE)(4 | reg << 3); *q++ = (BYTE)(sc << 6 | i << 3 | 5); q = s3f_d(q, ea - (regs[i] << sc)); break;   /* [index * scale + disp32] */
        case 5: d = (DWORD)((int)(s3f_r() % 256) - 128); regs[i] = s3f_r() % 5000; regs[b] = ea - d - (regs[i] << sc);
                *q++ = (BYTE)(0x44 | reg << 3); *q++ = (BYTE)(sc << 6 | i << 3 | b); *q++ = (BYTE)d; break;
        default: regs[i] = s3f_r(); regs[b] = s3f_r(); *q++ = (BYTE)(0x84 | reg << 3); *q++ = (BYTE)(sc << 6 | i << 3 | b); q = s3f_d(q, ea - regs[b] - (regs[i] << sc)); break;
        }
    }
    return (int)(q - s);
}

/* runs `n` cases per instruction; crc[] gets the checksums. show(text) is called with one line per case when it is not NULL. Returns the number of cases that
 * raised an exception, -1 = no memory */
typedef struct { void *next, *fn; } S3F_FRAME;
static int s3f_run(int n, DWORD *crc, void (*show)(const char *))
{
    BYTE *code = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE), *mem = VirtualAlloc(NULL, 0x8000, MEM_RESERVE, PAGE_NOACCESS), *q; S3F_FRAME f;
    int op, i, k, exc = 0; DWORD old;
    /* pages: 0-1 read/write, 2 not there; 3 read only, 4 not there; 5 fresh (committed for one case); 6 not there */
    if (!code || !mem || !VirtualAlloc(mem, 0x2000, MEM_COMMIT, PAGE_READWRITE) || !VirtualAlloc(mem + 0x3000, 0x1000, MEM_COMMIT, PAGE_READWRITE)) return -1;
    memset(mem + 0x3000, 0x40, 0x1000); VirtualProtect(mem + 0x3000, 0x1000, PAGE_READONLY, &old);
    f.fn = (void *)s3f_handler;
    __asm__ volatile("movl %%fs:0, %0" : "=r"(f.next)); __asm__ volatile("movl %0, %%fs:0" : : "r"(&f));
    for (op = 0; op < S3F_OPS; op++) {
        crc[op] = 0; s3f_rs[0] = 0x12345678 + op; s3f_rs[1] = 0x9ABCDEF0;
        for (i = 0; i < n; i++) {
            int reg = s3f_r() % 8, rm = s3f_r() % 8, fs = 2 << (s3f_r() % 3), size = op == 10 ? fs : op == 2 ? 8 : 16, where, onstack = 0, seg = 0, fresh = 0, dbl = op == 5 || op == 7 || op == 9; DWORD ea = 0, ofs = 0, v[4]; BYTE *t;
            for (k = 0; k < 8; k++) if (dbl) { s3f_f64(s3f_in.xmm[k]); s3f_f64(s3f_in.xmm[k] + 2); } else { int j; for (j = 0; j < 4; j++) s3f_in.xmm[k][j] = s3f_f32(); }
            if (dbl) { s3f_f64(v); s3f_f64(v + 2); } else for (k = 0; k < 4; k++) v[k] = s3f_f32();
            s3f_in.mxcsr = s3f_r() & 0xE03F; s3f_in.mxcsr |= s3f_r() % 8 ? 0x1F80 : s3f_r() & 0x1F80;
            for (k = 0; k < 8; k++) s3f_in.r[k] = s3f_r();
            memset(s3f_in.x87, 0, 108);
            if (op == 10) {
                DWORD top = s3f_r() & 7, cw = 0x7F | (s3f_r() & 0xF00);      /* all masked: Windows 98 runs with CR0.NE = 0, an x87 exception comes as IRQ 13 some time later */
                s3f_in.x87[0] = 0xFFFF0000 | cw; s3f_in.x87[1] = 0xFFFF0000 | top << 11 | (s3f_r() & 0x4700) | (s3f_r() & (cw | 0x40) & 0x7F);
                s3f_in.x87[2] = 0xFFFF0000 | (s3f_r() % 6 ? 0 : 3 << (2 * top)); s3f_in.x87[6] = 0xFFFF0000;
                for (k = 0; k < 8; k++) {
                    BYTE *p = (BYTE *)(s3f_in.x87 + 7) + 10 * k; DWORD m0 = s3f_r(), m1 = s3f_r() | 0x80000000; WORD e = (WORD)(0x3FFF - 3 + s3f_r() % 72);
                    if (!(s3f_r() % 4)) { m0 = 0; m1 &= ~0UL << (s3f_r() % 32); }
                    if (!(s3f_r() % 8)) e = 0x7FFF;
                    if (!(s3f_r() % 9)) { m0 = m1 = 0; e = 0; }
                    if (!(s3f_r() % 12)) { e = 0; m1 &= 0x7FFFFFFF; }
                    if (s3f_r() & 1) e |= 0x8000;
                    *(DWORD *)p = m0; *(DWORD *)(p + 4) = m1; *(WORD *)(p + 8) = e;
                }
            } else { s3f_in.x87[0] = 0xFFFF037F; s3f_in.x87[1] = 0xFFFF0000; s3f_in.x87[2] = 0xFFFFFFFF; s3f_in.x87[6] = 0xFFFF0000; }
            /* where the operand is */
            where = s3f_r() % 16; if (op == 3 && where < 5) where = 5; if (op == 10 && where < 5) where = 5;
            if (where < 5) ;                                                                                     /* register */
            else if (where < 11) ofs = 0x100 + (s3f_r() % 0x1E00 & ~15U);                                        /* memory */
            else if (where == 11) onstack = 1;
            else if (where == 12) ofs = 0x100 + s3f_r() % 0x1E00;                                                 /* any alignment, also over the page end */
            else if (where == 13) ofs = 0x2000 - s3f_r() % 24;                                                    /* at a page that is not there */
            else if (where == 14) ofs = 0x3000 + s3f_r() % 0x1010;                                                /* read only */
            else { fresh = 1; ofs = 0x5000 + (s3f_r() % 0xFE0 & ~15U); }
            if (ofs) ea = (DWORD)(ULONG_PTR)mem + ofs;
            if (ea && s3f_r() % 4 == 0) { static const BYTE sg[5] = { 0x26, 0x2E, 0x36, 0x3E, 0x65 }; seg = sg[s3f_r() % 5]; }
            memset(mem, 0x33, 0x2000); if (fresh) VirtualAlloc(mem + 0x5000, 0x1000, MEM_COMMIT, PAGE_READWRITE);
            if (where >= 5 && where < 14 && !onstack) { DWORD m = 0x2000 - ofs; if (ofs < 0x2000) memcpy(mem + ofs, v, m < 16 ? m : 16); }
            /* code: state in, instruction, state out */
            q = code; *q++ = 0x60;                                                                              /* pushad */
            if (seg == 0x65) q = s3f_b(q, "\x0F\xA8\x1E\x0F\xA9", 5);                                         /* push gs / push ds / pop gs */
            *q++ = 0x89; *q++ = 0x25; q = s3f_d(q, (DWORD)(ULONG_PTR)&s3f_in.esp);                              /* mov [esp0], esp */
            q = s3f_b(q, "\x83\xE4\xF0", 3);                                                                   /* and esp, -16 */
            for (k = 3; k >= 0; k--) { *q++ = 0x68; q = s3f_d(q, v[k]); }
            for (k = 0; k < 8; k++) { *q++ = 0x0F; *q++ = 0x10; *q++ = (BYTE)(5 | k << 3); q = s3f_d(q, (DWORD)(ULONG_PTR)s3f_in.xmm[k]); }
            *q++ = 0x0F; *q++ = 0xAE; *q++ = 0x15; q = s3f_d(q, (DWORD)(ULONG_PTR)&s3f_in.mxcsr);
            *q++ = 0xDD; *q++ = 0x25; q = s3f_d(q, (DWORD)(ULONG_PTR)s3f_in.x87);
            t = q; q += 7 * 6; if (s3f_emu) { *q++ = 0x0F; *q++ = 0x0B; }                                                                                 /* registers: after the instruction is known */
            s3f_site = (DWORD)(ULONG_PTR)q; s3f_len = s3f_ins(q, op, fs, reg, rm, onstack ? 1 : ea, onstack, seg, s3f_in.r); q += s3f_len;
            { BYTE *e = q; q = t; for (k = 0; k < 8; k++) if (k != 4) { *q++ = 0x8B; *q++ = (BYTE)(5 | k << 3); q = s3f_d(q, (DWORD)(ULONG_PTR)&s3f_in.r[k]); } if (s3f_emu) { *q++ = 0x0F; *q++ = 0x0B; } q = e; }
            for (k = 0; k < 8; k++) if (k != 4) { *q++ = 0x89; *q++ = (BYTE)(5 | k << 3); q = s3f_d(q, (DWORD)(ULONG_PTR)&s3f_out.r[k]); }
            for (k = 0; k < 8; k++) { *q++ = 0x0F; *q++ = 0x11; *q++ = (BYTE)(5 | k << 3); q = s3f_d(q, (DWORD)(ULONG_PTR)s3f_out.xmm[k]); }
            *q++ = 0x0F; *q++ = 0xAE; *q++ = 0x1D; q = s3f_d(q, (DWORD)(ULONG_PTR)&s3f_out.mxcsr);
            *q++ = 0xDD; *q++ = 0x35; q = s3f_d(q, (DWORD)(ULONG_PTR)s3f_out.x87);
            for (k = 0; k < 4; k++) { *q++ = 0x8F; *q++ = 0x05; q = s3f_d(q, (DWORD)(ULONG_PTR)&s3f_out.stk[k]); }
            *q++ = 0x8B; *q++ = 0x25; q = s3f_d(q, (DWORD)(ULONG_PTR)&s3f_in.esp);
            if (seg == 0x65) q = s3f_b(q, "\x0F\xA9", 2);
            *q++ = 0x61; *q++ = 0xC3;
            s3f_exc = 0; s3f_ei0 = s3f_ei1 = s3f_eip = 0; memset(&s3f_out, 0, sizeof s3f_out);
            { DWORD one = 0x1F80; __asm__ volatile("call *%0" : : "r"(code) : "memory", "cc"); __asm__ volatile(".byte 0x0F,0xAE,0x10\n\tfninit" : : "a"(&one)); }
            {   /* what counts; addresses relative to our memory */
                DWORD w[90], m = 0; int j = 0;
                w[j++] = s3f_exc; w[j++] = s3f_ei0; w[j++] = s3f_ei1 - (s3f_ei1 >= (DWORD)(ULONG_PTR)mem && s3f_ei1 < (DWORD)(ULONG_PTR)mem + 0x8000 ? (DWORD)(ULONG_PTR)mem : 0);
                w[j++] = s3f_exc && s3f_eip > 15 ? 0xFFFF : s3f_eip;
                memcpy(w + j, s3f_out.xmm, 128); j += 32; w[j++] = s3f_out.mxcsr; w[j++] = s3f_out.x87[0] & 0xFFFF; w[j++] = s3f_out.x87[1] & 0xFFFF; w[j++] = s3f_out.x87[2] & 0xFFFF; memcpy(w + j, s3f_out.x87 + 7, 80); j += 20;
                for (k = 0; k < 8; k++) m |= k != 4 ? s3f_in.r[k] ^ s3f_out.r[k] : 0;                    /* no general register changes */
                w[j++] = m; memcpy(w + j, s3f_out.stk, 16); j += 4;
                m = s3f_crc(0, mem, 0x2000); if (fresh) m = s3f_crc(m, mem + 0x5000, 0x1000); w[j++] = m;
                if (s3f_exc) exc++;
                if (show) {
                    static char ln[700]; char *c = ln; int z;
                    c += wsprintfA(c, "%s %d where %d size %d ofs %lx seg %x bytes ", s3f_name[op], i, where, size, ofs, seg); for (z = 0; z < (int)s3f_len; z++) c += wsprintfA(c, "%02x", ((BYTE *)(ULONG_PTR)s3f_site)[z]);
                    c += wsprintfA(c, " mx %lx cw %lx sw %lx tag %lx :", s3f_in.mxcsr, s3f_in.x87[0] & 0xFFFF, s3f_in.x87[1] & 0xFFFF, s3f_in.x87[2] & 0xFFFF);
                    for (z = 0; z < 4; z++) c += wsprintfA(c, " %lx", w[z]);
                    c += wsprintfA(c, " x"); for (z = 0; z < 4; z++) c += wsprintfA(c, " %08lx", s3f_out.xmm[reg][z]);
                    c += wsprintfA(c, " xc %08lx mx %lx cw %lx sw %lx tag %lx rc %08lx g %lx stk %08lx %08lx mem %08lx", s3f_crc(0, s3f_out.xmm, 128), w[36], w[37], w[38], w[39], s3f_crc(0, s3f_out.x87 + 7, 80), w[60], w[61], w[62], w[65]);
                    show(ln);
                }
                crc[op] = s3f_crc(crc[op], w, j * 4);
            }
            if (fresh) VirtualFree(mem + 0x5000, 0x1000, MEM_DECOMMIT);
        }
    }
    __asm__ volatile("movl %0, %%fs:0" : : "r"(f.next));
    VirtualFree(code, 0, MEM_RELEASE); VirtualFree(mem, 0, MEM_RELEASE);
    return exc;
}
