/*
 * ndr5_ext.c - KernelEx-NG: RPC stubs in the NT 5 NDR format on Windows 98's NDR engine (NdrClientCall2,
 * NdrServerCall2).
 *
 * Office 2007 setup (OSETUP.DLL client, OSE.EXE server; MIDL 6.00.0361 /Oicf /robust) failed with "Cannot start
 * standalone OSE ... 0x80070725" (RPC_X_WRONG_STUB_VERSION). Proven on RPCRT4 4.71.3336 (Windows 98 SE):
 * NdrClientInitializeNew / NdrServerInitializeNew raise 1829 for MIDL_STUB_DESC.Version above 0x20000 (the stubs say
 * 0x50002), and NdrClientCall2 reads the parameter list right after the 6-byte Oi2 header (it does not know the Oi2
 * header extension, flag 0x40, that MIDL 5+ writes).
 *
 * Everything else NT 5 stubs use is a variation of what the NT 4 format (which this engine executes) can say. So
 * when a stub is newer than 0x20000, kexnt gives the system engine a translated copy:
 *   - MIDL_STUB_DESC copy: Version 0x20000, the NT 5 fields (NotifyRoutineTable, mFlags, CsRoutineTables,
 *     ProxyServerInfo, pExprInfo) cleared - NT 4 reserved them - and a rewritten type format string;
 *     fCheckBounds cleared: with it, RPCRT4 4.71's NdrConformantStringUnmarshall checks that the received buffer
 *     holds MaxCount characters of a conformant string, but NDR sends only ActualCount of them, so every
 *     [size_is(n), string] buffer with room to spare failed with RPC_S_INVALID_BOUND 1734 (proven on 4.71.2900:
 *     the check at NdrConformantStringUnmarshall's fCheckBounds branch, MIDL_STUB_MESSAGE+0x6c; probes/ndr5.c S1
 *     passed only with size_is == length + 1). Office 2007's "create download" call sends such strings;
 *   - type format string: rebuilt in one pass from start to end (MIDL writes the descriptions one after another),
 *     every relative offset moved to the new layout:
 *       correlation descriptors ([size_is], [length_is], [switch_is], [iid_is]): the 6-byte NT 5 form (with
 *         /robust flags, stub flag 0x01 in the Oi2 extension) -> the 4-byte NT 4 form;
 *       FC_RANGE ([range], 10 bytes) -> an FC_STRUCT holding the one base type: same memory and wire layout, the
 *         range check (a server-side validation) is dropped;
 *   - each procedure without its Oi2 extension (flag 0x40 cleared, the bytes dropped), type offsets moved, a
 *     top-level [range] parameter turned into the plain base-type parameter.
 * Not translated (passed on unchanged, so they fail as before; the first per process is noted in KEXCRASH): notify
 * routines, pipes (asynchronous procedures: rpcasync_ext.c, build NEXT), and any type the rewriter does not know (it stops at the first unknown
 * byte instead of guessing a length). On the server a procedure that cannot be translated goes to the system engine
 * as it is; the other procedures of the interface still work. Stubs of Version <= 0x20000 always go straight to the
 * system engine.
 * Tests: probes/ndr5.c (widl-generated stubs: base types, [string], [size_is], [range], conformant and complex
 * structures; client and server in one process and in two), then Office 2007 setup itself.
 * Format references: the public MIDL/NDR format string documentation and Wine's include/ndrtypes.h.
 */
#include "kexnt_common.h"

FARPROC kex_prev_impl(const char *dll, const char *name);   /* gdiguard_ext.c */
void kex_crashlog_text(const char *s);                      /* crashlog_ext.c */
void kex_trace(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);

typedef unsigned char u8;

#define NDR_OLD_VERSION 0x20000UL
#define STUBDESC_SIZE   0x50     /* MIDL_STUB_DESC (x86, NT 5+) */
#define SRVINFO_SIZE    0x20     /* MIDL_SERVER_INFO */
#define SRVIFACE_SIZE   0x44     /* RPC_SERVER_INTERFACE */
#define TYPES_MAX       0x10000  /* type format offsets are 16-bit */

static void *ndr_alloc(DWORD n) { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n); }
static void ndr_free(void *p) { if (p) HeapFree(GetProcessHeap(), 0, p); }

/* ======================================================================== type format string rewriter */
typedef struct {
    const u8 *in; u8 *out; unsigned short *map;    /* map: old position -> new position (0xffff: none) */
    unsigned on, corr;                              /* bytes written; size of a correlation descriptor (6 or 4) */
    unsigned nfix; unsigned (*fix)[2];              /* offset fields: new position, old target */
    unsigned arms[64]; int narms;                   /* union arm blocks still to come */
    int err, parr;                                  /* parr: has arrays of pointers in the "complex array" form */
} NX;
#define NX_FIXMAX 4096

static void nx_cp(NX *x, unsigned *p, unsigned n)   /* copy n bytes */
{
    while (n--) {
        if (*p >= TYPES_MAX || x->on >= TYPES_MAX) { x->err = 1; return; }
        x->map[*p] = (unsigned short)x->on; x->out[x->on++] = x->in[(*p)++];
    }
}
static void nx_drop(NX *x, unsigned *p, unsigned n)  /* skip n bytes (they map to the next byte written) */
{
    while (n--) { if (*p >= TYPES_MAX) { x->err = 1; return; } x->map[(*p)++] = (unsigned short)x->on; }
}
static void nx_emit(NX *x, u8 b) { if (x->on >= TYPES_MAX) { x->err = 1; return; } x->out[x->on++] = b; }
static void nx_off(NX *x, unsigned *p)                /* a relative offset to another description */
{
    short v = (short)(x->in[*p] | (x->in[*p + 1] << 8));
    if (v && x->nfix < NX_FIXMAX) { x->fix[x->nfix][0] = x->on; x->fix[x->nfix][1] = (unsigned)((int)*p + v); x->nfix++; }
    else if (v) x->err = 1;
    nx_cp(x, p, 2);
}
static void nx_corr(NX *x, unsigned *p) { nx_cp(x, p, 4); if (x->corr == 6) nx_drop(x, p, 2); }

static int nx_base(u8 c) { return (c >= 0x01 && c <= 0x10) || c == 0xb8 || c == 0xb9; }
static unsigned nx_base_size(u8 c)
{
    switch (c) {
    case 0x01: case 0x02: case 0x03: case 0x04: return 1;
    case 0x05: case 0x06: case 0x07: case 0x0d: return 2;
    case 0x0b: case 0x0c: return 8;
    }
    return 4;
}

static void nx_ptr(NX *x, unsigned *p)                /* FC_RP/UP/OP/FP */
{
    if (x->in[*p + 1] & 0x08) {                       /* FC_SIMPLE_POINTER: type + FC_PAD (a [string] is unsized) */
        u8 c = x->in[*p + 2];
        if (!nx_base(c) && c != 0x22 && c != 0x25) { x->err = 1; return; }
        nx_cp(x, p, 4);
    } else { nx_cp(x, p, 2); nx_off(x, p); }
}

static void nx_members(NX *x, unsigned *p)           /* structure / array element layout up to FC_END */
{
    for (;;) {
        u8 c = x->in[*p];
        if (x->err) return;
        if (c == 0x5b) { nx_cp(x, p, 1); return; }                          /* FC_END */
        if (c == 0x4c) { nx_cp(x, p, 2); nx_off(x, p); continue; }          /* FC_EMBEDDED_COMPLEX pad offset */
        if (nx_base(c) || c == 0x36 || (c >= 0x37 && c <= 0x39) || (c >= 0x3d && c <= 0x43) || c == 0x5c || c == 0x5a)
            { nx_cp(x, p, 1); continue; }                                   /* FC_POINTER, alignment, padding */
        x->err = 1; return;
    }
}

static void nx_pp(NX *x, unsigned *p)                /* FC_PP pointer layout: 4b 5c ... 5b */
{
    nx_cp(x, p, 2);
    for (;;) {
        u8 c = x->in[*p]; unsigned n, k;
        if (x->err) return;
        if (c == 0x5b) { nx_cp(x, p, 1); return; }
        if (c == 0x46) { nx_cp(x, p, 2 + 4); nx_ptr(x, p); continue; }      /* FC_NO_REPEAT */
        if (c == 0x47 || c == 0x48) {                                       /* FC_FIXED_REPEAT, FC_VARIABLE_REPEAT */
            unsigned hdr = c == 0x47 ? 2 + 2 + 2 + 2 : 2 + 2 + 2;
            nx_cp(x, p, hdr);
            n = x->in[*p] | (x->in[*p + 1] << 8);
            nx_cp(x, p, 2);
            for (k = 0; k < n && !x->err; k++) { nx_cp(x, p, 4); nx_ptr(x, p); }
            continue;
        }
        x->err = 1; return;
    }
}

static void nx_array_tail(NX *x, unsigned *p)        /* [pointer layout] element description FC_END */
{
    if (x->in[*p] == 0x4b) nx_pp(x, p);
    nx_members(x, p);
}

static void nx_arms(NX *x, unsigned *p)              /* union arms: count|align<<12, {value(4), arm(2)}*, default(2) */
{
    unsigned n = (x->in[*p] | (x->in[*p + 1] << 8)) & 0x0fff, k;
    nx_cp(x, p, 2);
    for (k = 0; k <= n && !x->err; k++) {
        unsigned short a;
        if (k < n) nx_cp(x, p, 4);
        a = (unsigned short)(x->in[*p] | (x->in[*p + 1] << 8));
        if ((a & 0xff00) == 0x8000 || a == 0 || a == 0xffff) nx_cp(x, p, 2);   /* simple arm, empty, no default */
        else nx_off(x, p);
    }
}

/* build NEXT: FC_BOGUS_ARRAY whose elements are pointers, named in place: attributes and an offset (or a simple string). Only
 * the forms that pa_mine() below can marshal; Windows 98's engine cannot (see there). */
static int nx_corr_ok(const u8 *c) { u8 h = c[0] & 0xf0; return (h == 0x10 || h == 0x20 || h == 0x40) && (h == 0x40 || c[1] == 0 || (c[1] >= 0x54 && c[1] <= 0x58)); }
static void nx_ptr_array(NX *x, unsigned *p)
{
    const u8 *c = x->in + *p + 4, *e = c + 2 * x->corr; u8 t = e[2];
    static const u8 none[4] = { 0xff, 0xff, 0xff, 0xff };
    if ((memcmp(c, none, 4) && !nx_corr_ok(c)) || memcmp(c + x->corr, none, 4) || e[0] == 0x14 || (e[1] != 0 && !(e[1] == 0x08 && (t == 0x22 || t == 0x25)))) { x->err = 1; return; }
    x->parr = 1;
    nx_cp(x, p, 4); nx_corr(x, p); nx_corr(x, p); nx_ptr(x, p); nx_members(x, p);
}

static void nx_type(NX *x, unsigned *p)
{
    u8 c = x->in[*p]; int i;
    for (i = 0; i < x->narms; i++)
        if (x->arms[i] == *p) {                        /* the size-and-arms block of a non-encapsulated union */
            x->arms[i] = x->arms[--x->narms];
            nx_cp(x, p, 2); nx_arms(x, p); return;
        }
    switch (c) {
    case 0x11: case 0x12: case 0x13: case 0x14: nx_ptr(x, p); return;
    case 0x15: nx_cp(x, p, 4); nx_members(x, p); return;                           /* FC_STRUCT */
    case 0x16: nx_cp(x, p, 4); nx_pp(x, p); nx_members(x, p); return;              /* FC_PSTRUCT */
    case 0x17: case 0x19:                                                          /* FC_CSTRUCT, FC_CVSTRUCT */
        nx_cp(x, p, 4); nx_off(x, p);
        if (x->in[*p] == 0x4b) nx_pp(x, p);
        nx_members(x, p); return;
    case 0x18: nx_cp(x, p, 4); nx_off(x, p); nx_pp(x, p); nx_members(x, p); return; /* FC_CPSTRUCT */
    case 0x1a: nx_cp(x, p, 4); nx_off(x, p); nx_off(x, p); nx_members(x, p); return; /* FC_BOGUS_STRUCT */
    case 0x1b: nx_cp(x, p, 4); nx_corr(x, p); nx_array_tail(x, p); return;         /* FC_CARRAY */
    case 0x1c: nx_cp(x, p, 4); nx_corr(x, p); nx_corr(x, p); nx_array_tail(x, p); return;   /* FC_CVARRAY */
    case 0x1d: nx_cp(x, p, 4); nx_array_tail(x, p); return;                        /* FC_SMFARRAY */
    case 0x1e: nx_cp(x, p, 6); nx_array_tail(x, p); return;                        /* FC_LGFARRAY */
    case 0x1f: nx_cp(x, p, 8); nx_corr(x, p); nx_array_tail(x, p); return;         /* FC_SMVARRAY */
    case 0x20: nx_cp(x, p, 14); nx_corr(x, p); nx_array_tail(x, p); return;        /* FC_LGVARRAY */
    case 0x21:
        i = x->in[*p + 4 + 2 * x->corr];
        if (i >= 0x11 && i <= 0x14) { nx_ptr_array(x, p); return; }
        nx_cp(x, p, 4); nx_corr(x, p); nx_corr(x, p); nx_members(x, p); return;      /* FC_BOGUS_ARRAY */
    case 0x22: case 0x23: case 0x25:                                               /* conformant strings */
        if (x->in[*p + 1] == 0x44) { nx_cp(x, p, 2); nx_corr(x, p); }              /* FC_STRING_SIZED */
        else if (x->in[*p + 1] == 0x5c) nx_cp(x, p, 2);
        else x->err = 1;
        return;
    case 0x26: case 0x29: nx_cp(x, p, 4); return;                                  /* fixed-size strings */
    case 0x2a: nx_cp(x, p, 4); nx_arms(x, p); return;                              /* FC_ENCAPSULATED_UNION */
    case 0x2b: {                                                                   /* FC_NON_ENCAPSULATED_UNION */
        unsigned t;
        nx_cp(x, p, 2); nx_corr(x, p);
        t = (unsigned)((int)*p + (short)(x->in[*p] | (x->in[*p + 1] << 8)));
        if (t <= *p || x->narms >= 64) { x->err = 1; return; }                      /* arms come later in the string */
        x->arms[x->narms++] = t;
        nx_off(x, p); return;
    }
    case 0x2d: case 0x2e: case 0xb4: nx_cp(x, p, 8); nx_off(x, p); return;         /* transmit/represent_as, user_marshal */
    case 0x2f:                                                                     /* FC_IP */
        if (x->in[*p + 1] == 0x5a) nx_cp(x, p, 18);                                /* constant IID */
        else if (x->in[*p + 1] == 0x5c) { nx_cp(x, p, 2); nx_corr(x, p); }         /* [iid_is] */
        else x->err = 1;
        return;
    case 0x30: nx_cp(x, p, 4); return;                                             /* FC_BIND_CONTEXT */
    case 0xb7: {                                                                   /* FC_RANGE -> FC_STRUCT */
        u8 b = x->in[*p + 1]; unsigned sz = nx_base_size(b);
        if (!nx_base(b)) { x->err = 1; return; }
        x->map[*p] = (unsigned short)x->on;
        nx_emit(x, 0x15); nx_emit(x, (u8)(sz - 1)); nx_emit(x, (u8)sz); nx_emit(x, 0); nx_emit(x, b); nx_emit(x, 0x5b);
        (*p)++; nx_drop(x, p, 9);
        return;
    }
    }
    if (nx_base(c)) { nx_cp(x, p, 1); return; }
    x->err = 1;
}

static int pa_install(void);
static int g_pa_used;                                     /* a type with an array of pointers was translated */

/* rewrite a whole type format string; returns the new string (and its old -> new map), NULL if not possible */
static u8 *nx_rewrite(const u8 *in, unsigned corr, unsigned short **mapout, unsigned *oldlen)
{
    NX x; unsigned p = 0, k; u8 *res = NULL;
    memset(&x, 0, sizeof(x));
    x.in = in; x.corr = corr;
    x.out = (u8 *)ndr_alloc(TYPES_MAX + 16);
    x.map = (unsigned short *)ndr_alloc(TYPES_MAX * 2 + 16);
    x.fix = (unsigned (*)[2])ndr_alloc(NX_FIXMAX * 2 * sizeof(unsigned));
    if (!x.out || !x.map || !x.fix) goto done;
    memset(x.map, 0xff, TYPES_MAX * 2);
    if (in[0] || in[1]) goto done;                   /* MIDL/widl strings start with NdrFcShort(0) */
    nx_cp(&x, &p, 2);
    while (!x.err && p < TYPES_MAX - 32 && in[p]) nx_type(&x, &p);
    if (x.err || x.narms || p >= TYPES_MAX - 32 || (x.parr && !pa_install())) goto done;
    x.map[p] = (unsigned short)x.on;
    nx_emit(&x, 0);
    for (k = 0; k < x.nfix; k++) {
        unsigned np = x.fix[k][0], ot = x.fix[k][1]; int v;
        if (ot >= TYPES_MAX || x.map[ot] == 0xffff) goto done;
        v = (int)x.map[ot] - (int)np;
        x.out[np] = (u8)v; x.out[np + 1] = (u8)(v >> 8);
    }
    if (!(res = (u8 *)ndr_alloc(x.on + 4))) goto done;
    memcpy(res, x.out, x.on);
    if (mapout) {
        if (!(*mapout = (unsigned short *)ndr_alloc((p + 1) * 2))) { ndr_free(res); res = NULL; goto done; }
        memcpy(*mapout, x.map, (p + 1) * 2);
    }
    if (oldlen) *oldlen = p + 1;
done:
    ndr_free(x.out); ndr_free(x.map); ndr_free(x.fix);
    return res;
}

/* ======================================================================== arrays of pointers (build NEXT)
 * PowerPoint's and Word's Insert > Chart (Office 2010) failed with 800706E6. The chart engine in OART.DLL talks to Excel through
 * COM interfaces of its own (ChDataSource, ChDataSourceFactory, ChDataSink; stub version 0x50002), and one of their types is an
 * array of [unique] pointers to arrays of double, whose length is a member of the structure around both. MIDL writes that as a
 * "complex" array with the pointer as its element. The rewriter did not know that form and refused the whole type string; the
 * interfaces went on to KernelEx's in-place patch, which left the 6-byte correlation descriptors, and RPCRT4 raised 1766.
 * Translated, it is still too much for RPCRT4 4.71: NdrComplexArrayMarshall hands its pointer routine a NULL for the place of the
 * pointer's id and faults (measured: write to 0 at RPCRT4+3025), and NdrComplexArrayBufferSize does not count the ids. It only
 * ever knew [ref] elements there. So these arrays are marshalled here, in the NDR form of the public DCE specification: the
 * conformance count, one 4-byte id per element (0 = NULL), then what each pointer points to.
 * The engine finds the routine for a type through five tables (index: the type's number & 7F) that it reaches by pointers in its
 * data section. When a program brings the first such type, three of these pointers (size, marshal, unmarshal) are set to copies of
 * the tables with our entry for 21h, in that process only; every other array goes to the engine's own routine. The pointers
 * are found by content: a table is one whose entries for simple structures, conformant arrays and complex arrays are
 * RPCRT4's exported routines. Not found (another RPCRT4) = such a type is refused as before. NdrComplexArrayFree is right as it is. */
enum { SM_BUF = 0x04, SM_BUFSTART = 0x08, SM_BUFEND = 0x0c, SM_BUFLEN = 0x14, SM_MEMORY = 0x1c, SM_IGNOREPTR = 0x30, SM_PTRMARK = 0x34,
       SM_MAXCOUNT = 0x3c, SM_OFFSET = 0x40, SM_ACTUAL = 0x44, SM_STACKTOP = 0x50, SM_ARRAYINFO = 0x88 };   /* MIDL_STUB_MESSAGE, x86 */
#define SM(m, o) (*(DWORD *)((u8 *)(m) + (o)))
typedef void (WINAPI *T_SIZE)(void *, u8 *, const u8 *);
typedef u8 *(WINAPI *T_MAR)(void *, u8 *, const u8 *);
typedef u8 *(WINAPI *T_UNM)(void *, u8 **, const u8 *, u8);
#define PA_ENTRIES 0x36
static const void *g_pa_tab[3][PA_ENTRIES];     /* our copies: size, marshal, unmarshal */
static const void *g_pa_orig[3];
static const void **volatile g_pa_slot[3];

static void pa_raise(DWORD code)
{
    typedef void (WINAPI *T)(LONG); T f = (T)(void *)kex_sysproc("RPCRT4.DLL", "RpcRaiseException");
    if (f) f((LONG)code);
}
static int pa_mine(const void *m, const u8 *f)   /* the form nx_ptr_array accepts, with 4-byte correlation descriptors */
{
    return f[0] == 0x21 && f[12] >= 0x11 && f[12] <= 0x13 && *(const DWORD *)(f + 8) == 0xffffffffUL && !SM(m, SM_ARRAYINFO)
        && (*(const DWORD *)(f + 4) == 0xffffffffUL || nx_corr_ok(f + 4)) && (f[13] == 0 || (f[13] == 0x08 && (f[14] == 0x22 || f[14] == 0x25)));
}
static const u8 *pa_target(const u8 *f) { return f[13] & 0x08 ? f + 14 : f + 14 + *(const short *)(f + 14); }
static DWORD pa_count(void *m, const u8 *f, int *conf)
{
    const u8 *c = f + 4, *a; DWORD v;
    *conf = *(const DWORD *)c != 0xffffffffUL;
    if (!*conf) return *(const unsigned short *)(f + 2);
    if ((c[0] & 0xf0) == 0x40) v = ((DWORD)c[1] << 16) | *(const unsigned short *)(c + 2);
    else {
        a = (const u8 *)(ULONG_PTR)SM(m, (c[0] & 0xf0) == 0x10 ? SM_MEMORY : SM_STACKTOP);
        if (!a) v = SM(m, SM_MAXCOUNT);
        else {
            a += *(const short *)(c + 2);
            if (c[1] == 0x54) a = *(const u8 *const *)a;
            switch (c[0] & 0x0f) {
                case 0x03: v = (DWORD)(LONG)*(const signed char *)a; break;
                case 0x01: case 0x02: case 0x04: v = *a; break;
                case 0x06: v = (DWORD)(LONG)*(const short *)a; break;
                case 0x05: case 0x07: case 0x0d: v = *(const unsigned short *)a; break;
                default: v = *(const DWORD *)a;
            }
            switch (c[1]) { case 0x55: v = (DWORD)((LONG)v / 2); break; case 0x56: v *= 2; break; case 0x57: v++; break; case 0x58: v--; break; }
        }
    }
    if (v > 0x1fffffffUL) { pa_raise(1734); v = 0; }          /* RPC_S_INVALID_BOUND */
    SM(m, SM_MAXCOUNT) = v;
    return v;
}
static void WINAPI pa_size(void *m, u8 *mem, const u8 *f)
{
    DWORD n, i, base = SM(m, SM_MEMORY); int conf; const u8 *t;
    if (!pa_mine(m, f)) { ((T_SIZE)g_pa_orig[0])(m, mem, f); return; }
    n = pa_count(m, f, &conf); t = pa_target(f);
    if (n && !mem) { pa_raise(1780); return; }                /* RPC_X_NULL_REF_POINTER */
    SM(m, SM_BUFLEN) = ((SM(m, SM_BUFLEN) + 3) & ~3UL) + (conf ? 4 : 0) + n * 4;
    if (SM(m, SM_IGNOREPTR)) return;
    for (i = 0; i < n; i++) {
        u8 *e = ((u8 **)mem)[i];
        if (!e) { if (f[12] == 0x11) pa_raise(1780); continue; }
        ((T_SIZE)g_pa_tab[0][t[0] & 0x7f])(m, e, t);
        SM(m, SM_MEMORY) = base; SM(m, SM_ARRAYINFO) = 0;
    }
}
static u8 *WINAPI pa_marshal(void *m, u8 *mem, const u8 *f)
{
    DWORD n, i, base = SM(m, SM_MEMORY), mark, *id, end; int conf; const u8 *t;
    if (!pa_mine(m, f)) return ((T_MAR)g_pa_orig[1])(m, mem, f);
    n = pa_count(m, f, &conf); t = pa_target(f);
    if (n && !mem) { pa_raise(1780); return NULL; }
    id = (DWORD *)(ULONG_PTR)((SM(m, SM_BUF) + 3) & ~3UL);
    if (conf) *id++ = n;
    end = (DWORD)(ULONG_PTR)(id + n);
    mark = SM(m, SM_PTRMARK);                                 /* set: the pointees belong behind the structure around this array */
    SM(m, SM_BUF) = mark ? mark : end; SM(m, SM_PTRMARK) = 0;
    for (i = 0; i < n; i++) {
        u8 *e = ((u8 **)mem)[i];
        id[i] = (DWORD)(ULONG_PTR)e;
        if (!e) { if (f[12] == 0x11) pa_raise(1780); continue; }
        ((T_MAR)g_pa_tab[1][t[0] & 0x7f])(m, e, t);
        SM(m, SM_MEMORY) = base; SM(m, SM_ARRAYINFO) = 0;
    }
    if (mark) { SM(m, SM_PTRMARK) = SM(m, SM_BUF); SM(m, SM_BUF) = end; }
    return NULL;
}
/* The end of the received data: BufferEnd; where the caller left it unset, the message's own length; 0 = not known. */
static DWORD pa_end(const void *m)
{
    const DWORD *msg = (const DWORD *)(ULONG_PTR)SM(m, 0);        /* RPC_MESSAGE: [2] Buffer, [3] BufferLength */
    if (SM(m, SM_BUFEND)) return SM(m, SM_BUFEND);
    if (msg && !IsBadReadPtr(msg, 16) && msg[2] && msg[3] && SM(m, SM_BUF) >= msg[2] && SM(m, SM_BUF) <= msg[2] + msg[3]) return msg[2] + msg[3];
    return 0;
}
static int pa_room(const DWORD *id, DWORD n, DWORD end)
{
    if (n > 0x1fffffffUL) return 0;
    if (end) return (DWORD)(ULONG_PTR)id <= end && n <= (end - (DWORD)(ULONG_PTR)id) / 4;
    return !n || !IsBadReadPtr(id, n * 4);
}
static u8 *WINAPI pa_unmarshal(void *m, u8 **pmem, const u8 *f, u8 must)
{
    typedef void *(WINAPI *T_AL)(void *, SIZE_T); static T_AL al;
    DWORD n, i, base = SM(m, SM_MEMORY), mark, *id, end; const u8 *t; u8 **a;
    if (!pa_mine(m, f)) return ((T_UNM)g_pa_orig[2])(m, pmem, f, must);
    t = pa_target(f);
    id = (DWORD *)(ULONG_PTR)((SM(m, SM_BUF) + 3) & ~3UL);
    end = pa_end(m);
    if (!pa_room(id, 1, end)) { pa_raise(1783); return NULL; }
    if (*(const DWORD *)(f + 4) != 0xffffffffUL) n = *id++; else n = *(const unsigned short *)(f + 2);
    if (n > 0x1fffffffUL || !pa_room(id, n, end)) { pa_raise(1783); return NULL; }   /* RPC_X_BAD_STUB_DATA */
    SM(m, SM_MAXCOUNT) = n; SM(m, SM_OFFSET) = 0; SM(m, SM_ACTUAL) = n;
    end = (DWORD)(ULONG_PTR)(id + n);
    if (must || !*pmem) {
        if (!al) al = (T_AL)(void *)kex_sysproc("RPCRT4.DLL", "NdrAllocate");
        if (!al || !(*pmem = (u8 *)al(m, n * 4 + 4))) { pa_raise(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
        memset(*pmem, 0, n * 4);
    }
    a = (u8 **)*pmem;
    mark = SM(m, SM_PTRMARK);
    SM(m, SM_BUF) = mark ? mark : end; SM(m, SM_PTRMARK) = 0;
    for (i = 0; i < n; i++) {
        if (!id[i]) { a[i] = NULL; if (f[12] == 0x11) pa_raise(1780); continue; }
        ((T_UNM)g_pa_tab[2][t[0] & 0x7f])(m, &a[i], t, (u8)(must || !a[i]));   /* nothing there yet: the engine must allocate */
        SM(m, SM_MEMORY) = base; SM(m, SM_ARRAYINFO) = 0;
    }
    if (mark) { SM(m, SM_PTRMARK) = SM(m, SM_BUF); SM(m, SM_BUF) = end; }
    return NULL;
}
static int pa_install(void)
{
    static const char *const nm[3][3] = {
        { "NdrSimpleStructBufferSize", "NdrConformantArrayBufferSize", "NdrComplexArrayBufferSize" },
        { "NdrSimpleStructMarshall", "NdrConformantArrayMarshall", "NdrComplexArrayMarshall" },
        { "NdrSimpleStructUnmarshall", "NdrConformantArrayUnmarshall", "NdrComplexArrayUnmarshall" } };
    static const void *const mine[3] = { (const void *)pa_size, (const void *)pa_marshal, (const void *)pa_unmarshal };
    static volatile LONG lock;
    const u8 *b = (const u8 *)GetModuleHandleA("RPCRT4.DLL"); const IMAGE_NT_HEADERS *nh; const IMAGE_SECTION_HEADER *sh; int k, i, ok = 0;
    if (!b) return 0;
    nh = (const IMAGE_NT_HEADERS *)(b + ((const IMAGE_DOS_HEADER *)b)->e_lfanew);
    kex_spin_acquire(&lock);
    for (k = 0; k < 3; k++) {
        const void *want[3]; DWORD size = nh->OptionalHeader.SizeOfImage;
        if (g_pa_slot[k] && !IsBadReadPtr((void *)g_pa_slot[k], 4) && *g_pa_slot[k] == (const void *)g_pa_tab[k]) { ok++; continue; }
        for (i = 0; i < 3; i++) want[i] = (const void *)kex_sysproc("RPCRT4.DLL", nm[k][i]);
        if (!want[0] || !want[1] || !want[2]) break;
        sh = IMAGE_FIRST_SECTION(nh);
        for (i = 0; i < nh->FileHeader.NumberOfSections; i++, sh++) {
            const u8 *q = b + sh->VirtualAddress, *qe = q + sh->Misc.VirtualSize;
            if (!(sh->Characteristics & IMAGE_SCN_MEM_WRITE) || (sh->Characteristics & IMAGE_SCN_CNT_CODE)) continue;
            for (; q + 4 <= qe; q += 4) {
                const void *const *t = *(const void *const *const *)q; DWORD off = (DWORD)((const u8 *)t - b);
                if ((off & 3) || off < 0x1000 || off > size - PA_ENTRIES * 4) continue;
                if (t[0x15] != want[0] || t[0x1b] != want[1] || t[0x21] != want[2]) continue;
                memcpy(g_pa_tab[k], t, sizeof(g_pa_tab[k]));
                g_pa_orig[k] = t[0x21]; g_pa_tab[k][0x21] = mine[k];
                g_pa_slot[k] = (const void **)q;
                break;
            }
            if (q + 4 <= qe) { ok++; break; }
        }
    }
    if (ok == 3) g_pa_used = 1;
    if (ok == 3) for (k = 0; k < 3; k++) *g_pa_slot[k] = (const void *)g_pa_tab[k];   /* all or nothing */
    InterlockedExchange(&lock, 0);
    kex_trace("NDR: arrays of pointers handled by kexnt (tables found, RPCRT4)", (DWORD)ok, (DWORD)(ULONG_PTR)b, 0, 0);
    return ok == 3;
}

/* ======================================================================== procedures */
/* build 215: the tables of this file are lists without a limit. They held 32 stubs, 128 client procedures, 32 server interfaces,
 * 256 COM interfaces and 32 proxy file lists (of 64 files each; the rest of a longer list was lost); whatever came after that went
 * to Windows 98's engine as it was, which cannot read it (error 1829, or a crash with a wrong stack). A refused client procedure
 * was also never found again and took a new entry at every call, so a few such calls filled that table for everybody.
 * Rules: an entry is complete before it is linked, and is never moved, freed or (but for NdrTrace's allocator) changed afterwards (calls in progress and other
 * entries point to it); g_ndr_lock covers only the search and the linking, translating is done without it, and a thread that
 * finds its work already linked by another one frees its own copy. The keys are addresses inside the program's DLLs, and another
 * DLL can be loaded where one was unloaded: each entry keeps a copy of what it was made from (SIG_SIZE bytes of the stub
 * description ...) and is not used when that differs; the new DLL then gets an entry of its own. */
#define SIG_SIZE 0x3c             /* the part of MIDL_STUB_DESC that every version has */
typedef struct NSTUB {            /* a translated stub: copy of MIDL_STUB_DESC + type string + map; desc NULL = refused */
    struct NSTUB *next;
    const void *orig; u8 *desc; const u8 *otypes; u8 *types; unsigned short *map; unsigned maplen; u8 sig[SIG_SIZE];
} NSTUB;

static unsigned ndr_proc_corr(const u8 *p, unsigned *hdrp, unsigned *extp)
{   /* header length, extension length; returns the correlation descriptor size this procedure's stub uses, 0 = no */
    unsigned i = 2, hdr, ext = 0; u8 oi2, flags2 = 0;
    if (p[1] & 0x08) i += 4;                     /* Oi_HAS_RPCFLAGS */
    i += 4;                                       /* procnum, stack size */
    if (p[0] == 0) i += p[i] == 0x32 ? 4 : 6;     /* explicit handle: primitive 4 bytes, generic/context 6 */
    oi2 = p[i + 4]; hdr = i + 6;
    if (oi2 & (0x08 | 0x20)) return 0;            /* pipes, async uuid; 0x80 async handle: rpcasync_ext.c (build NEXT) */
    if (oi2 & 0x40) {
        ext = p[hdr]; flags2 = p[hdr + 1];
        if (ext < 2 || (flags2 & ~0x07)) return 0;   /* notify routines or unknown flags */
    }
    *hdrp = hdr; *extp = ext;
    return (flags2 & 0x01) ? 6 : 4;
}

/* translate one Oicf procedure for a translated stub; out == NULL: only measure. 0 = not possible */
static unsigned ndr_xlate_proc(const NSTUB *s, const u8 *p, u8 *out)
{
    unsigned hdr, ext, np, k, i, corr = ndr_proc_corr(p, &hdr, &ext);
    if (!corr) return 0;
    i = hdr - 6; np = p[i + 5];
    for (k = 0; k < np; k++) {                    /* every type a parameter names must be in the new string */
        const u8 *pa = p + hdr + ext + k * 6;
        unsigned at = pa[0] | (pa[1] << 8), to = pa[4] | (pa[5] << 8);
        if (!(at & 0x40) && (to >= s->maplen || s->map[to] == 0xffff)) return 0;
    }
    if (out) {
        memcpy(out, p, hdr);
        out[i + 4] = p[i + 4] & ~0xc0;
        for (k = 0; k < np; k++) {
            const u8 *pa = p + hdr + ext + k * 6; u8 *pn = out + hdr + k * 6;
            unsigned at = pa[0] | (pa[1] << 8), to = pa[4] | (pa[5] << 8);
            memcpy(pn, pa, 6);
            if (at & 0x40) continue;
            if (s->otypes[to] == 0xb7 && !(at & 0x100)) {   /* top-level [range] value: the plain base type */
                at = (at & ~(0x0001 | 0x0002 | 0x0080)) | 0x0040;
                pn[0] = (u8)at; pn[1] = (u8)(at >> 8); pn[4] = s->otypes[to + 1]; pn[5] = 0;
            } else { unsigned nt = s->map[to]; pn[4] = (u8)nt; pn[5] = (u8)(nt >> 8); }
        }
    }
    return hdr + np * 6;
}

static volatile LONG g_ndr_lock;
static NSTUB *g_stubs;

/* NdrTrace only: the client stub's allocator (MIDL_STUB_DESC.pfnAllocate, +4) is called through ndr_ualloc, which
 * counts the allocations of the current call per thread - an [out] pointer filled without one points into the RPC
 * receive buffer, which the engine frees when the call returns. */
typedef void *(WINAPI *T_UALLOC)(SIZE_T);
typedef struct { T_UALLOC orig; DWORD count; void *last; } NDR_UA;
static DWORD g_ndr_tls = TLS_OUT_OF_INDEXES; static T_UALLOC g_ndr_ua_any;
static void *WINAPI ndr_ualloc(SIZE_T n)
{
    NDR_UA *u = g_ndr_tls != TLS_OUT_OF_INDEXES ? (NDR_UA *)TlsGetValue(g_ndr_tls) : NULL; void *r;
    if (!u || !u->orig) return g_ndr_ua_any ? g_ndr_ua_any(n) : NULL;   /* a call on another thread of this stub */
    r = u->orig(n); u->count++; u->last = r;
    return r;
}
static int ndr_trace_on(void);

static NSTUB *ndr_stub_find(const void *stub)   /* under g_ndr_lock */
{
    NSTUB *s;
    for (s = g_stubs; s; s = s->next) if (s->orig == stub && !memcmp(s->sig, stub, SIG_SIZE)) break;
    return s;
}
static const NSTUB *ndr_stub(const void *stub, unsigned corr)   /* without g_ndr_lock */
{
    NSTUB *s, *o;
    kex_spin_acquire(&g_ndr_lock);
    s = ndr_stub_find(stub);
    InterlockedExchange(&g_ndr_lock, 0);
    if (s && s->desc && g_pa_used) pa_install();      /* RPCRT4 may have been unloaded and loaded again since */
    if (s) return s->desc ? s : NULL;
    if (!(s = (NSTUB *)ndr_alloc(sizeof(*s)))) return NULL;
    s->orig = stub; memcpy(s->sig, stub, SIG_SIZE);
    s->otypes = *(const u8 **)((const char *)stub + 0x20);
    if (s->otypes && (s->types = nx_rewrite(s->otypes, corr, &s->map, &s->maplen)) && (s->desc = (u8 *)ndr_alloc(STUBDESC_SIZE))) {
        memcpy(s->desc, stub, STUBDESC_SIZE);
        *(DWORD *)(s->desc + 0x28) = NDR_OLD_VERSION;
        *(u8 **)(s->desc + 0x20) = s->types;
        *(DWORD *)(s->desc + 0x24) = 0;   /* fCheckBounds: see the header (98's string bound check counts MaxCount) */

        memset(s->desc + 0x3c, 0, STUBDESC_SIZE - 0x3c);
    }
    kex_spin_acquire(&g_ndr_lock);
    if (!(o = ndr_stub_find(stub))) { s->next = g_stubs; g_stubs = s; }
    InterlockedExchange(&g_ndr_lock, 0);
    if (o) { ndr_free(s->types); ndr_free(s->map); ndr_free(s->desc); ndr_free(s); s = o; }   /* another thread was first */
    return s->desc ? s : NULL;
}

static void ndr_note(const char *what, const void *p)
{
    static LONG noted;
    char b[160], h[9]; int i; DWORD v = (DWORD)p;
    if (InterlockedExchange(&noted, 1)) return;
    for (i = 7; i >= 0; i--, v >>= 4) h[i] = "0123456789ABCDEF"[v & 15];
    h[8] = 0;
    lstrcpyA(b, "kexnt NDR: "); lstrcatA(b, what); lstrcatA(b, " "); lstrcatA(b, h);
    lstrcatA(b, " left to the system engine (cannot be translated to the NT 4 format)");
    kex_crashlog_text(b);
}

/* ---- diagnostics: HKLM\Software\KernelEx\KexNG "NdrTrace" (DWORD) = 1 logs each translated call to KEXCRASH:
 *      client: procedure number, return value, the first argument dwords and what pointer arguments point to after
 *      the call; server: procedure number and whether it was translated (Office 2010 licensing: 0x8007000D). */
static int ndr_trace_on(void)
{
    static LONG on = -1;
    if (on < 0) {
        HKEY k; DWORD v = 0, n = sizeof v;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
            if (RegQueryValueExA(k, "NdrTrace", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 0;
            RegCloseKey(k);
        }
        on = v != 0;
    }
    return (int)on;
}
static unsigned ndr_procnum(const u8 *f) { return f[1] & 0x08 ? (unsigned)(f[6] | (f[7] << 8)) : (unsigned)(f[2] | (f[3] << 8)); }
static void ndr_hex(char *o, DWORD v) { int i; for (i = 7; i >= 0; i--, v >>= 4) o[i] = "0123456789abcdef"[v & 15]; o[8] = ' '; o[9] = 0; }
static void ndr_trace(const char *what, const void *stub, const u8 *fmt, DWORD ret, const DWORD *args, int nargs)
{
    /* 300 lines per stub (8 stubs), so a busy interface (Office setup's OSE polling) does not hide the others */
    static const void *stubs[8]; static LONG lines[9]; char b[1200]; int i, k; DWORD le = GetLastError();
    if (!ndr_trace_on()) { SetLastError(le); return; }
    for (k = 0; k < 8 && stubs[k] != stub; k++)
        if (!stubs[k] && InterlockedCompareExchange((LONG *)&stubs[k], (LONG)stub, 0) == 0) break;
    if (InterlockedIncrement(&lines[k]) > 300) { SetLastError(le); return; }
    lstrcpyA(b, "kexnt NDR "); lstrcatA(b, what); lstrcatA(b, " tid "); ndr_hex(b + lstrlenA(b), GetCurrentThreadId());
    lstrcatA(b, "stub "); ndr_hex(b + lstrlenA(b), (DWORD)stub);
    lstrcatA(b, "proc "); ndr_hex(b + lstrlenA(b), fmt ? ndr_procnum(fmt) : 0xffffffff);
    lstrcatA(b, "ret "); ndr_hex(b + lstrlenA(b), ret);
    if (args) {
        lstrcatA(b, "args ");
        for (i = 0; i < nargs; i++) {
            DWORD a; if (IsBadReadPtr(args + i, 4)) break;
            a = args[i]; ndr_hex(b + lstrlenA(b), a);
            if (a > 0x10000 && !IsBadReadPtr((void *)a, 4)) {
                DWORD v = *(DWORD *)a;
                b[lstrlenA(b) - 1] = 0; lstrcatA(b, "->"); ndr_hex(b + lstrlenA(b), v);
                if (v > 0x10000 && !IsBadReadPtr((void *)v, 16)) {   /* an out pointer to a buffer: its first 16 bytes */
                    int j; b[lstrlenA(b) - 1] = 0; lstrcatA(b, "=>");
                    for (j = 0; j < 4; j++) { ndr_hex(b + lstrlenA(b), ((DWORD *)v)[j]); b[lstrlenA(b) - 1] = j < 3 ? '.' : ' '; }
                }
            }
        }
    }
    kex_crashlog_text(b);
    SetLastError(le);
}

/* ---- client: NdrClientCall2(stubdesc, procformat, &firstarg) ---- */
#define FSIG_SIZE 12   /* the shortest procedure header: flags, number, stack size, buffer sizes, Oi2 flags, parameter count */
typedef struct NDR_CENT {   /* nfmt NULL = refused; the new procedure string follows the entry */
    struct NDR_CENT *next; const void *fmt, *stub; const NSTUB *s; void *nfmt; u8 sig[SIG_SIZE], fsig[FSIG_SIZE];
} NDR_CENT;
static NDR_CENT *g_ndr_c[256];   /* by procedure string address: searched at every call */
#define NDR_CHASH(f) ((((DWORD)(f) >> 1) ^ ((DWORD)(f) >> 9)) & 255)

static NDR_CENT *ndr_cent_find(const void *stub, const void *fmt)   /* under g_ndr_lock */
{
    NDR_CENT *c;
    for (c = g_ndr_c[NDR_CHASH(fmt)]; c; c = c->next)
        if (c->fmt == fmt && c->stub == stub && !memcmp(c->sig, stub, SIG_SIZE) && !memcmp(c->fsig, fmt, FSIG_SIZE)) break;
    return c;
}
static const NDR_CENT *ndr_cent(const void *stub, const void *fmt)   /* NULL: no memory */
{
    NDR_CENT *c, *o; const NSTUB *s = NULL; unsigned hdr, ext, corr, n = 0;
    kex_spin_acquire(&g_ndr_lock);
    c = ndr_cent_find(stub, fmt);
    InterlockedExchange(&g_ndr_lock, 0);
    if (c) return c;
    if ((corr = ndr_proc_corr((const u8 *)fmt, &hdr, &ext)) && (s = ndr_stub(stub, corr))) n = ndr_xlate_proc(s, (const u8 *)fmt, NULL);
    if (!(c = (NDR_CENT *)ndr_alloc(sizeof(*c) + n))) return NULL;
    c->fmt = fmt; c->stub = stub; memcpy(c->sig, stub, SIG_SIZE); memcpy(c->fsig, fmt, FSIG_SIZE);
    if (n) { c->s = s; c->nfmt = c + 1; ndr_xlate_proc(s, (const u8 *)fmt, (u8 *)c->nfmt); }
    kex_spin_acquire(&g_ndr_lock);
    if (!(o = ndr_cent_find(stub, fmt))) { c->next = g_ndr_c[NDR_CHASH(fmt)]; g_ndr_c[NDR_CHASH(fmt)] = c; }
    InterlockedExchange(&g_ndr_lock, 0);
    if (o) { ndr_free(c); c = o; }
    return c;
}

/* for rpcasync_ext.c: what the system engine can read of a procedure (stub description, procedure string); FALSE: not translatable */
BOOL kex_ndr_client_formats(const void *stub, const void *fmt, const void **nstub, const void **nfmt)
{
    const NDR_CENT *c;
    if (!stub || *(DWORD *)((char *)stub + 0x28) <= NDR_OLD_VERSION) { *nstub = stub; *nfmt = fmt; return stub != NULL; }
    c = ndr_cent(stub, fmt);
    if (!c || !c->nfmt || !c->s) { ndr_note("asynchronous client stub", stub); return FALSE; }
    *nstub = c->s->desc; *nfmt = c->nfmt;
    return TRUE;
}

void *__cdecl kex_c_NdrClientCall2(void *stub, void *fmt, void *args)
{
    typedef void *(__cdecl *T)(void *, void *, void *);
    static T prev;
    void *nfmt; const NSTUB *s; const NDR_CENT *c;
    if (!prev && !(prev = (T)(void *)kex_prev_impl("RPCRT4.DLL", "NdrClientCall2"))) {
        ULONG_PTR a = 1722; RaiseException(1722, EXCEPTION_NONCONTINUABLE, 1, &a); return NULL;
    }
    if (!stub || *(DWORD *)((char *)stub + 0x28) <= NDR_OLD_VERSION) return prev(stub, fmt, args);
    c = ndr_cent(stub, fmt);
    nfmt = c ? c->nfmt : NULL; s = c ? c->s : NULL;
    if (!nfmt) { ndr_note("client stub", stub); return prev(stub, fmt, args); }
    if (ndr_trace_on() && *(void **)((char *)stub + 4)) {   /* client stubs only (a server's allocations stay as they are) */
        kex_spin_acquire(&g_ndr_lock);
        if (g_ndr_tls == TLS_OUT_OF_INDEXES) g_ndr_tls = TlsAlloc();
        if (g_ndr_tls != TLS_OUT_OF_INDEXES) {
            if (!g_ndr_ua_any) g_ndr_ua_any = *(T_UALLOC *)((char *)stub + 4);
            *(void **)(s->desc + 4) = (void *)ndr_ualloc;
        }
        InterlockedExchange(&g_ndr_lock, 0);
    }
    if (ndr_trace_on() && g_ndr_tls != TLS_OUT_OF_INDEXES && *(void **)(s->desc + 4) == (void *)ndr_ualloc) {
        NDR_UA u; void *r; DWORD a[2];
        u.orig = *(T_UALLOC *)((char *)stub + 4); u.count = 0; u.last = NULL;
        TlsSetValue(g_ndr_tls, &u);
        r = prev(s->desc, nfmt, args);
        TlsSetValue(g_ndr_tls, NULL);
        ndr_trace("client", stub, (const u8 *)fmt, (DWORD)r, (const DWORD *)args, 8);   /* the procedure's own arguments */
        a[0] = u.count; a[1] = (DWORD)u.last;
        ndr_trace("client allocations (count, last)", stub, (const u8 *)fmt, (DWORD)r, a, 2);
        return r;
    }
    {   void *r = prev(s->desc, nfmt, args);
        ndr_trace("client", stub, (const u8 *)fmt, (DWORD)r, (const DWORD *)args, 8);   /* the procedure's own arguments */
        return r; }
}

/* ---- type pickling (build 215): NdrMesTypeDecode2 / Encode2 / AlignSize2 / Free2 of NT 5. ----
 * Outlook 2010's junk mail filter (OUTLFLTR.DLL) reads its data file with them and could not load. The first three are NT 4's
 * functions with a translated stub description and type; MIDL_TYPE_PICKLING_INFO's flag 2 (HasNewCorrDesc) says which
 * correlation form the types have. Free2 releases what a decoded object points to with the engine's own Ndr...Free. */
static int mes_xlate(const DWORD *pick, const void *stub, const u8 *fmt, const void **ns, const u8 **nf)
{
    const NSTUB *s; unsigned at;
    *ns = stub; *nf = fmt;
    if (!stub || !fmt || *(DWORD *)((char *)stub + 0x28) <= NDR_OLD_VERSION) return 1;
    s = ndr_stub(stub, pick && (pick[1] & 2) ? 6 : 4);
    if (!s || fmt < s->otypes || (at = (unsigned)(fmt - s->otypes)) >= s->maplen || s->map[at] == 0xffff) { ndr_note("pickled type", stub); return 0; }
    *ns = s->desc; *nf = s->types + s->map[at];
    return 1;
}
#define MES_FAIL() do { ULONG_PTR a_ = 1829; RaiseException(1829 /* RPC_X_WRONG_STUB_VERSION */, EXCEPTION_NONCONTINUABLE, 1, &a_); } while (0)
void KEXAPI kex_NdrMesTypeDecode2(void *h, const DWORD *pick, const void *stub, const u8 *fmt, void *obj)
{
    typedef void (WINAPI *T)(void *, const void *, const u8 *, void *); static T f; const void *ns; const u8 *nf;
    if (!f) f = (T)(void *)kex_sysproc("RPCRT4.DLL", "NdrMesTypeDecode");
    if (!f || !mes_xlate(pick, stub, fmt, &ns, &nf)) { MES_FAIL(); return; }
    f(h, ns, nf, obj);
}
void KEXAPI kex_NdrMesTypeEncode2(void *h, const DWORD *pick, const void *stub, const u8 *fmt, const void *obj)
{
    typedef void (WINAPI *T)(void *, const void *, const u8 *, const void *); static T f; const void *ns; const u8 *nf;
    if (!f) f = (T)(void *)kex_sysproc("RPCRT4.DLL", "NdrMesTypeEncode");
    if (!f || !mes_xlate(pick, stub, fmt, &ns, &nf)) { MES_FAIL(); return; }
    f(h, ns, nf, obj);
}
SIZE_T KEXAPI kex_NdrMesTypeAlignSize2(void *h, const DWORD *pick, const void *stub, const u8 *fmt, const void *obj)
{
    typedef SIZE_T (WINAPI *T)(void *, const void *, const u8 *, const void *); static T f; const void *ns; const u8 *nf;
    if (!f) f = (T)(void *)kex_sysproc("RPCRT4.DLL", "NdrMesTypeAlignSize");
    if (!f || !mes_xlate(pick, stub, fmt, &ns, &nf)) { MES_FAIL(); return 0; }
    return f(h, ns, nf, obj);
}
void KEXAPI kex_NdrMesTypeFree2(void *h, const DWORD *pick, const void *stub, const u8 *fmt, void *obj)
{
    typedef void (WINAPI *T)(DWORD *, void *, const u8 *); T f; const void *ns; const u8 *nf; const char *n = NULL; DWORD msg[64]; int ind = 0;
    if (!obj || !mes_xlate(pick, stub, fmt, &ns, &nf)) return;
    switch (nf[0]) {
        case 0x11: case 0x12: case 0x13: case 0x14: n = "NdrPointerFree"; ind = 1; break;
        case 0x15: case 0x16: n = "NdrSimpleStructFree"; break;
        case 0x17: case 0x18: n = "NdrConformantStructFree"; break;
        case 0x19: n = "NdrConformantVaryingStructFree"; break;
        case 0x1a: n = "NdrComplexStructFree"; break;
        case 0x1b: n = "NdrConformantArrayFree"; break;
        case 0x1c: n = "NdrConformantVaryingArrayFree"; break;
        case 0x1d: case 0x1e: n = "NdrFixedArrayFree"; break;
        case 0x1f: case 0x20: n = "NdrVaryingArrayFree"; break;
        case 0x21: n = "NdrComplexArrayFree"; break;
        case 0x2a: n = "NdrEncapsulatedUnionFree"; break;
        case 0x2b: n = "NdrNonEncapsulatedUnionFree"; break;
        case 0x2f: n = "NdrInterfacePointerFree"; ind = 1; break;
        case 0xb4: n = "NdrUserMarshalFree"; break;
        default: return;                                   /* base types and strings held in place: nothing to free */
    }
    if (ind) { obj = *(void **)obj; if (!obj) return; }
    if (!(f = (T)(void *)kex_sysproc("RPCRT4.DLL", n))) return;
    memset(msg, 0, sizeof(msg));                           /* MIDL_STUB_MESSAGE, x86 */
    msg[0x48 / 4] = *(DWORD *)((char *)ns + 4); msg[0x4C / 4] = *(DWORD *)((char *)ns + 8);   /* pfnAllocate, pfnFree */
    msg[0x60 / 4] = (DWORD)(ULONG_PTR)ns;                  /* StubDesc */
    f(msg, obj, nf);
}

/* ---- server: NdrServerCall2(PRPC_MESSAGE). The interface's MIDL_SERVER_INFO is reached through
 *      RPC_MESSAGE.RpcInterfaceInformation (+0x18); the system engine gets a translated interface copy:
 *      RPC_SERVER_INTERFACE | MIDL_SERVER_INFO | count | new offsets | refused flags | procedures ---- */
typedef struct NDR_SENT { struct NDR_SENT *next; const void *iface, *info; void *niface; u8 sig[0x30]; } NDR_SENT;   /* niface NULL = refused */
static NDR_SENT *g_ndr_s;

static void *ndr_xlate_iface(const u8 *iface)
{
    const u8 *si = *(const u8 **)(iface + 0x3c), *disp = *(const u8 **)(iface + 0x2c), *stub, *procs;
    const unsigned short *offs; const NSTUB *s = NULL;
    u8 *ni, *buf, *refused; unsigned short *noffs; unsigned n, k, total = 0, pos = 0, hdr, ext, corr = 0;
    if (!si || !disp) return NULL;
    stub = *(const u8 **)si; procs = *(const u8 **)(si + 8); offs = *(const unsigned short **)(si + 12);
    n = *(const DWORD *)disp;
    if (!stub || !procs || !offs || !n || n > 4096) return NULL;
    for (k = 0; k < n && !corr; k++) if (offs[k] != 0xffff) corr = ndr_proc_corr(procs + offs[k], &hdr, &ext);
    if (!corr || !(s = ndr_stub(stub, corr))) return NULL;
    for (k = 0; k < n; k++)
        if (offs[k] != 0xffff && ndr_proc_corr(procs + offs[k], &hdr, &ext) == corr) total += ndr_xlate_proc(s, procs + offs[k], NULL);
    if (!total) return NULL;
    ni = (u8 *)ndr_alloc(SRVIFACE_SIZE + SRVINFO_SIZE + 4 + n * 3 + total + 8);
    if (!ni) return NULL;
    memcpy(ni, iface, SRVIFACE_SIZE);
    *(void **)(ni + 0x3c) = ni + SRVIFACE_SIZE;
    memcpy(ni + SRVIFACE_SIZE, si, SRVINFO_SIZE);
    *(void **)(ni + SRVIFACE_SIZE) = s->desc;
    *(DWORD *)(ni + SRVIFACE_SIZE + SRVINFO_SIZE) = n;
    noffs = (unsigned short *)(ni + SRVIFACE_SIZE + SRVINFO_SIZE + 4);
    refused = (u8 *)(noffs + n);
    buf = refused + n;
    for (k = 0; k < n; k++) {
        unsigned m = offs[k] == 0xffff || ndr_proc_corr(procs + offs[k], &hdr, &ext) != corr ? 0 : ndr_xlate_proc(s, procs + offs[k], buf + pos);
        noffs[k] = m ? (unsigned short)pos : 0xffff;
        refused[k] = offs[k] != 0xffff && !m;
        pos += m;
    }
    *(void **)(ni + SRVIFACE_SIZE + 8) = buf;
    *(void **)(ni + SRVIFACE_SIZE + 12) = noffs;
    return ni;
}

static NDR_SENT *ndr_sent_find(const u8 *iface)   /* under g_ndr_lock; sig: length, both syntaxes, dispatch table */
{
    NDR_SENT *e;
    for (e = g_ndr_s; e; e = e->next)
        if (e->iface == iface && e->info == *(void *const *)(iface + 0x3c) && !memcmp(e->sig, iface, sizeof(e->sig))) break;
    return e;
}
static void *ndr_server_iface(const u8 *iface)   /* the translated interface, NULL = refused */
{
    NDR_SENT *e, *o;
    kex_spin_acquire(&g_ndr_lock);
    e = ndr_sent_find(iface);
    InterlockedExchange(&g_ndr_lock, 0);
    if (e) return e->niface;
    if (!(e = (NDR_SENT *)ndr_alloc(sizeof(*e)))) return NULL;
    e->iface = iface; e->info = *(void *const *)(iface + 0x3c); memcpy(e->sig, iface, sizeof(e->sig));
    e->niface = ndr_xlate_iface(iface);
    kex_spin_acquire(&g_ndr_lock);
    if (!(o = ndr_sent_find(iface))) { e->next = g_ndr_s; g_ndr_s = e; }
    InterlockedExchange(&g_ndr_lock, 0);
    if (o) { ndr_free(e->niface); ndr_free(e); e = o; }
    return e->niface;
}

void KEXAPI kex_NdrServerCall2(void *msg)
{
    typedef void (WINAPI *T)(void *);
    static T prev;
    void **pif = (void **)((char *)msg + 0x18), *orig = *pif, *ni;
    const u8 *si;
    if (!prev && !(prev = (T)(void *)kex_prev_impl("RPCRT4.DLL", "NdrServerCall2"))) return;
    si = orig ? *(const u8 **)((char *)orig + 0x3c) : NULL;
    if (!si || !*(void **)si || *(DWORD *)(*(char **)si + 0x28) <= NDR_OLD_VERSION) { prev(msg); return; }
    ni = ndr_server_iface((const u8 *)orig);
    if (ni) {   /* a procedure that could not be translated goes to the system engine as it is (it refuses it cleanly) */
        u8 *x = (u8 *)ni + SRVIFACE_SIZE + SRVINFO_SIZE;
        DWORD pn = *(DWORD *)((char *)msg + 0x10), cnt = *(DWORD *)x;
        if (pn >= cnt || x[4 + cnt * 2 + pn]) ni = NULL;
    }
    if (!ni) { ndr_note("server interface", orig); { DWORD pn = *(DWORD *)((char *)msg + 0x10); ndr_trace("server NOT translated (procnum)", orig, NULL, 0, &pn, 1); } prev(msg); return; }
    *pif = ni;
    prev(msg);
    *pif = orig;
    {   /* the reply: RPC_MESSAGE.Buffer (+8), BufferLength (+0xc); a procedure's return value is its last dword */
        const u8 *rb = *(const u8 **)((char *)msg + 8); DWORD rl = *(DWORD *)((char *)msg + 0xc), rv[2];
        DWORD dump[18]; unsigned j, nd = rb && !IsBadReadPtr(rb, rl) ? (rl > 64 ? 16 : rl / 4) : 0;
        rv[0] = *(DWORD *)((char *)msg + 0x10); rv[1] = rb && rl >= 4 && !IsBadReadPtr(rb, rl) ? *(const DWORD *)(rb + rl - 4) : 0xdeadbeef;
        dump[0] = rv[0]; dump[1] = rv[1]; for (j = 0; j < nd; j++) dump[2 + j] = ((const DWORD *)rb)[j];
        ndr_trace("server (procnum, last reply dword, reply dwords)", orig, NULL, rl, dump, 2 + nd); }
}


/* ======================================================================== COM proxies and stubs (build 190)
 * Office 2007's OLMAPI32 (and MSO) build their COM proxy/stub DLL parts with MIDL 6.00.0361 /Oicf (stub version
 * 0x50002). A COM call across threads goes through RPCRT4's stubless proxy thunks (ObjectStublessClientN) and the
 * stub's NdrStubCall2 - inside RPCRT4, never through the NdrClientCall2 / NdrServerCall2 imports above - and
 * Windows 98's engine cannot read those procedures. Measured with Outlook 2007 and a POP3 account: OLMAPI32's
 * thunk for method 6 of a proxy came back with a wrong stack size in ECX (the thunk adds it to ESP and jumps to
 * the return address in EDX), so Outlook crashed at a plain "push ebx" with ESP above EBP (0x02a763b7) - every
 * start, same place. The proxy file's tables reach RPCRT4 through one call, NdrDllGetClassObject(..., ProxyFileList,
 * ...), made from the DLL's DllGetClassObject. kexnt hands the system a translated copy of that list: for every
 * interface whose stub is newer than 0x20000 a new proxy vtable (header -> translated MIDL_STUBLESS_PROXY_INFO) and a
 * new stub vtable (header -> translated MIDL_SERVER_INFO), the procedures translated exactly as for plain RPC above.
 * An interface with a procedure that cannot be translated is passed on unchanged (noted). The DLL's own tables are
 * not touched. Layouts (x86): ProxyFileInfo 0x28 (+0 proxy list, +4 stub list, +0x14 TableSize); CInterfaceProxyVtbl
 * = {MIDL_STUBLESS_PROXY_INFO *, IID *} + methods; CInterfaceStubVtbl = {IID *, MIDL_SERVER_INFO *, method count,
 * dispatch table} + 10 IRpcStubBuffer methods. */
typedef struct NDR_OI {   /* nprocs NULL = refused; own: a stub copy of this entry alone */
    struct NDR_OI *next; const void *stub, *procs, *offs; unsigned n; const NSTUB *s; NSTUB *own; u8 *nprocs; unsigned short *noffs; u8 sig[SIG_SIZE];
} NDR_OI;
static NDR_OI *g_ndr_oi;

static void ndr_xlate_oi(NDR_OI *o, const void *stub, const u8 *procs, const unsigned short *offs, unsigned n)   /* fill a new entry */
{
    unsigned k, corr = 0, hdr, ext, total = 0, pos = 0;
    if (!procs || !offs || n < 3 || n > 1024) return;
    for (k = 3; k < n && !corr; k++) if (offs[k] != 0xffff) corr = ndr_proc_corr(procs + offs[k], &hdr, &ext);
    /* build 214: an interface with no procedure of its own (every method forwarded to its base interface's proxy: offset FFFF,
     * TPCPS.DLL of the ink engine) has nothing to translate but the stub's version: a copy of its own, not the cached one, whose
     * type string depends on the correlation size of the interfaces that do have procedures */
    if (!corr) {
        NSTUB *p = (NSTUB *)ndr_alloc(sizeof(NSTUB) + STUBDESC_SIZE);
        if (!p) return;
        p->orig = stub; p->desc = (u8 *)(p + 1); memcpy(p->desc, stub, STUBDESC_SIZE);
        *(DWORD *)(p->desc + 0x28) = NDR_OLD_VERSION; memset(p->desc + 0x3c, 0, STUBDESC_SIZE - 0x3c);
        o->s = o->own = p;
    }
    else if (!(o->s = ndr_stub(stub, corr))) return;
    for (k = 3; k < n; k++) {
        unsigned m;
        if (offs[k] == 0xffff) continue;
        if (ndr_proc_corr(procs + offs[k], &hdr, &ext) != corr || !(m = ndr_xlate_proc(o->s, procs + offs[k], NULL))) return;
        total += m;
    }
    if (!(o->noffs = (unsigned short *)ndr_alloc(n * 2 + total + 4))) return;
    o->nprocs = (u8 *)(o->noffs + n);
    for (k = 0; k < n; k++) {
        if (k < 3 || offs[k] == 0xffff) { o->noffs[k] = k < 3 ? 0 : 0xffff; continue; }
        o->noffs[k] = (unsigned short)pos;
        pos += ndr_xlate_proc(o->s, procs + offs[k], o->nprocs + pos);
    }
}
static NDR_OI *ndr_oi_find(const void *stub, const u8 *procs, const unsigned short *offs, unsigned n)   /* under g_ndr_lock */
{
    NDR_OI *o;
    for (o = g_ndr_oi; o; o = o->next)
        if (o->stub == stub && o->procs == procs && o->offs == offs && o->n == n && !memcmp(o->sig, stub, SIG_SIZE)) break;
    return o;
}
static const NDR_OI *ndr_xlate_oif(const void *stub, const u8 *procs, const unsigned short *offs, unsigned n)   /* NULL = refused */
{
    NDR_OI *o, *w;
    kex_spin_acquire(&g_ndr_lock);
    o = ndr_oi_find(stub, procs, offs, n);
    InterlockedExchange(&g_ndr_lock, 0);
    if (o) return o->nprocs ? o : NULL;
    if (!(o = (NDR_OI *)ndr_alloc(sizeof(*o)))) return NULL;
    o->stub = stub; o->procs = procs; o->offs = offs; o->n = n; memcpy(o->sig, stub, SIG_SIZE);
    ndr_xlate_oi(o, stub, procs, offs, n);
    kex_spin_acquire(&g_ndr_lock);
    if (!(w = ndr_oi_find(stub, procs, offs, n))) { o->next = g_ndr_oi; g_ndr_oi = o; }
    InterlockedExchange(&g_ndr_lock, 0);
    if (w) { ndr_free(o->noffs); ndr_free(o->own); ndr_free(o); o = w; }
    return o->nprocs ? o : NULL;
}

/* one proxy file list: copy NULL = nothing to change; src: for each of the n files its address and first 0x18 bytes
 * (all that the oldest table version has: reading more could run off the end of its section) */
#define PFI_SIZE 0x18
typedef struct { const void *pfi; u8 sig[PFI_SIZE]; } NDR_PFSRC;
typedef struct NDR_PF { struct NDR_PF *next; const void *orig; const void **copy; unsigned n; NDR_PFSRC src[1]; } NDR_PF;
static NDR_PF *g_ndr_pf;

static void *ndr_xlate_pfi(const u8 *pfi)   /* one ProxyFileInfo; NULL = nothing to change */
{
    const u8 *const *pl = *(const u8 *const *const *)pfi, *const *sl = *(const u8 *const *const *)(pfi + 4);
    unsigned n = *(const unsigned short *)(pfi + 0x14), i, changed = 0;
    u8 *npfi; const u8 **npl, **nsl;
    /* TableVersion (+0x16) 1: fully compiled proxies (MIDL /Os, e.g. Windows 98's WMI WBEMSVC.DLL) - the proxy vtable's
     * header is { piid } with no MIDL_STUBLESS_PROXY_INFO pointer, nothing to translate (RPCRT4 makes the same test).
     * Reading the IID as that pointer crashed WINMGMT.EXE (kexnt+c6cc5 reading 7c857829, the IID's first dword). */
    if (*(const unsigned short *)(pfi + 0x16) < 2) return NULL;
    if (!pl || !sl || !n || n > 512) return NULL;
    if (!(npfi = (u8 *)ndr_alloc(0x28 + (n + 1) * 8))) return NULL;
    memcpy(npfi, pfi, 0x28);
    npl = (const u8 **)(npfi + 0x28); nsl = npl + n + 1;
    *(const u8 ***)npfi = npl; *(const u8 ***)(npfi + 4) = nsl;
    for (i = 0; i < n; i++) {
        const u8 *pv = pl[i], *sv = sl[i], *pi, *si, *stub; const NDR_OI *o; unsigned cnt; u8 *np, *ns, *npi, *nsi;
        npl[i] = pv; nsl[i] = sv;
        if (!pv || !sv) continue;
        if (IsBadReadPtr(pv, 8) || IsBadReadPtr(sv, 12)) continue;
        pi = *(const u8 *const *)pv; si = *(const u8 *const *)(sv + 4); cnt = *(const DWORD *)(sv + 8);
        if (!pi || IsBadReadPtr(pi, 12) || !(stub = *(const u8 *const *)pi) || IsBadReadPtr(stub, 0x2c)
            || *(const DWORD *)(stub + 0x28) <= NDR_OLD_VERSION) continue;
        if (!(o = ndr_xlate_oif(stub, *(const u8 *const *)(pi + 4), *(const unsigned short *const *)(pi + 8), cnt))) { ndr_note("COM interface", pv); continue; }
        if (!(np = (u8 *)ndr_alloc(8 + cnt * 4 + 24 + 56 + 0x20))) continue;
        npi = np + 8 + cnt * 4; ns = npi + 24; nsi = ns + 56;
        memcpy(np, pv, 8 + cnt * 4);                  /* header + methods (RPCRT4 fills the -1 stubless slots) */
        *(u8 **)np = npi;
        *(const void **)npi = o->s->desc; *(const u8 **)(npi + 4) = o->nprocs; *(unsigned short **)(npi + 8) = o->noffs;
        memcpy(ns, sv, 56);
        if (si) {
            memcpy(nsi, si, 0x20);
            *(const void **)nsi = o->s->desc; *(const u8 **)(nsi + 8) = o->nprocs; *(unsigned short **)(nsi + 12) = o->noffs;
            memset(nsi + 0x14, 0, 0x0c);              /* NT 5 transfer syntax fields: NT 4 has none */
            *(u8 **)(ns + 4) = nsi;
        }
        npl[i] = np; nsl[i] = ns; changed++;
    }
    if (!changed) { ndr_free(npfi); return NULL; }
    return npfi;
}

static void ndr_free_pfi(u8 *npfi, const u8 *pfi)   /* a copy made by ndr_xlate_pfi that nobody has seen yet */
{
    const u8 *const *npl = *(const u8 *const *const *)npfi, *const *pl = *(const u8 *const *const *)pfi;
    unsigned n = *(const unsigned short *)(npfi + 0x14), i;
    for (i = 0; i < n; i++) if (npl[i] != pl[i]) ndr_free((void *)npl[i]);   /* the stub vtable is in the same block */
    ndr_free(npfi);
}

static NDR_PF *ndr_pf_find(const void *const *list)   /* under g_ndr_lock */
{
    NDR_PF *f; unsigned k;
    for (f = g_ndr_pf; f; f = f->next) {
        if (f->orig != list) continue;
        for (k = 0; k < f->n && list[k] == f->src[k].pfi && !memcmp(f->src[k].sig, list[k], PFI_SIZE); k++) ;
        if (k == f->n && !list[k]) break;
    }
    return f;
}

static const void *const *ndr_xlate_pflist(const void *const *list)
{
    NDR_PF *f, *o; unsigned k, n, changed = 0;
    if (!list) return list;
    kex_spin_acquire(&g_ndr_lock);
    f = ndr_pf_find(list);
    InterlockedExchange(&g_ndr_lock, 0);
    if (f) return f->copy ? f->copy : list;
    for (n = 0; list[n]; n++) ;
    if (!(f = (NDR_PF *)ndr_alloc(sizeof(*f) + n * sizeof(NDR_PFSRC)))) return list;
    f->orig = list; f->n = n;
    for (k = 0; k < n; k++) { f->src[k].pfi = list[k]; memcpy(f->src[k].sig, list[k], PFI_SIZE); }
    if ((f->copy = (const void **)ndr_alloc((n + 1) * sizeof(void *))) != NULL)
        for (k = 0; k < n; k++) { void *c = ndr_xlate_pfi((const u8 *)list[k]); f->copy[k] = c ? c : list[k]; if (c) changed++; }
    if (f->copy && !changed) { ndr_free(f->copy); f->copy = NULL; }
    kex_spin_acquire(&g_ndr_lock);
    if (!(o = ndr_pf_find(list))) { f->next = g_ndr_pf; g_ndr_pf = f; }
    InterlockedExchange(&g_ndr_lock, 0);
    if (o) {
        if (f->copy) for (k = 0; k < n; k++) if (f->copy[k] != list[k]) ndr_free_pfi((u8 *)f->copy[k], (const u8 *)list[k]);
        ndr_free(f->copy); ndr_free(f); f = o;
    }
    return f->copy ? f->copy : list;
}

/* build 214: KernelEx 4.5.2's NdrDllGetClassObject patches the format strings of stubs newer than 0x20000 in place and takes
 * every offset as one, also FFFF = "forwarded to the base interface": page fault at kexbasen+aa8c (TPCPS.DLL: procedure string +
 * FFFF), which COM reported as RPC_E_SERVERFAULT. A list that still holds such an interface goes to RPCRT4 itself. */
static int ndr_forwarding_left(const void *const *list)
{
    int k; unsigned i, j, n;
    for (k = 0; list && list[k]; k++) {
        const u8 *pfi = (const u8 *)list[k]; const u8 *const *sl = *(const u8 *const *const *)(pfi + 4);
        if (*(const unsigned short *)(pfi + 0x16) < 2 || !sl) continue;
        for (i = 0, n = *(const unsigned short *)(pfi + 0x14); i < n && i < 512; i++) {
            const u8 *sv = sl[i], *si; const unsigned short *offs; DWORD cnt;
            if (!sv || IsBadReadPtr(sv, 12) || !(si = *(const u8 *const *)(sv + 4)) || IsBadReadPtr(si, 16) || !*(const u8 *const *)si ||
                IsBadReadPtr(*(const u8 *const *)si, 0x2c) || *(const DWORD *)(*(const u8 *const *)si + 0x28) <= NDR_OLD_VERSION) continue;
            offs = *(const unsigned short *const *)(si + 12); cnt = *(const DWORD *)(sv + 8);
            if (!offs || cnt > 1024 || IsBadReadPtr(offs, cnt * 2)) continue;
            for (j = 3; j < cnt; j++) if (offs[j] == 0xffff) return 1;
        }
    }
    return 0;
}
HRESULT KEXAPI kex_NdrDllGetClassObject(const void *clsid, const void *iid, void **ppv, const void *const *list, const void *pclsid, void *factory)
{
    typedef HRESULT (WINAPI *T)(const void *, const void *, void **, const void *const *, const void *, void *);
    static T prev, sys;
    if (!prev && !(prev = (T)(void *)kex_prev_impl("RPCRT4.DLL", "NdrDllGetClassObject"))) { if (ppv) *ppv = NULL; return E_NOTIMPL; }
    list = ndr_xlate_pflist(list);
    if (ndr_forwarding_left(list) && (sys || (sys = (T)(void *)kex_sysproc("RPCRT4.DLL", "NdrDllGetClassObject")) != NULL)) return sys(clsid, iid, ppv, list, pclsid, factory);
    return prev(clsid, iid, ppv, list, pclsid, factory);
}

#ifdef NDR5_HOST_TEST
/* host-side test hook: rewrite a type string (tools: gcc -DNDR5_HOST_TEST ...) */
u8 *ndr5_test_rewrite(const u8 *in, unsigned corr, unsigned short **map, unsigned *oldlen) { return nx_rewrite(in, corr, map, oldlen); }
#endif
