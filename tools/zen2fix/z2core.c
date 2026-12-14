/*
 * z2core.c - patch logic of ZEN2FIX (portable C, no OS calls).
 *
 * Problem: Windows 95/98/ME guests on AMD Zen 2 hosts (KVM, nested KVM) crash at random with impossible stack
 * pointers (EIP 0, "ret" to garbage, ESP shifted by +0x44 or odd amounts). The corruption is tied to the 16<->32 bit
 * thunk stack switches in KERNEL32 (QT_Thunk / FT_Thunk: "mov ss,dx ; mov esp,esi" and "mov ss,di ; lea esp,[ecx+ebx]").
 * A VM exit (cpuid) placed directly at every one of these switches removes the crashes (test rounds 9 and 37: 67/68
 * runs clean vs 20/60 unpatched); serialising without an exit, delays and return-stack refills do not.
 *
 * The patch: every switch is moved to a cave in the zero slack at the end of a code section:
 *   32->16  site "8E D2 8B E6 2B EB" (mov ss,dx ; mov esp,esi ; sub ebp,ebx) -> jmp cave ; int3
 *           cave: save eax..edx below ESP ; cpuid ; restore ; mov ss,dx ; mov esp,esi ; sub ebp,ebx ; jmp site+6
 *   16->32  site "8E D7 8D 24 19" (mov ss,di ; lea esp,[ecx+ebx])         -> jmp cave
 *           cave: mov ss,di ; lea esp,[ecx+ebx] ; save ; cpuid ; restore ; jmp site+5
 * The save/restore uses plain mov to [esp-4..-16] (no push/pop). Sites are found by byte signature, so the same code
 * patches Windows 95 (4+4 sites) and 98 SE (5+5 sites). The section VirtualSize is raised to cover the caves.
 */
#include "z2core.h"
#include <string.h>

static const unsigned char SIG_PRE[]  = {0x8e,0xd2,0x8b,0xe6,0x2b,0xeb,0x8c,0xe6,0x66,0xcb};      /* replace 6 */
static const unsigned char SIG_POST[] = {0x8e,0xd7,0x8d,0x24,0x19,0x33,0xff,0x8e,0xe6,0x8e,0xef}; /* replace 5 */
static const unsigned char CPUID_STUB[] = {
    0x89,0x44,0x24,0xfc, 0x89,0x5c,0x24,0xf8, 0x89,0x4c,0x24,0xf4, 0x89,0x54,0x24,0xf0,   /* mov [esp-4..-16],eax..edx */
    0x0f,0xa2,                                                                           /* cpuid */
    0x8b,0x44,0x24,0xfc, 0x8b,0x5c,0x24,0xf8, 0x8b,0x4c,0x24,0xf4, 0x8b,0x54,0x24,0xf0 }; /* restore */
static const unsigned char MARKER[8] = {'K','E','X','Z','2','F','I','X'};
#define CAVE_PRE  (sizeof CPUID_STUB + 6 + 5)
#define CAVE_POST (5 + sizeof CPUID_STUB + 5)
#define MAXSITES 16
#define MAXSEC 32

static unsigned rd16(const unsigned char *p) { return p[0] | p[1] << 8; }
static unsigned long rd32(const unsigned char *p) { return p[0] | p[1] << 8 | (unsigned long)p[2] << 16 | (unsigned long)p[3] << 24; }
static void wr32(unsigned char *p, unsigned long v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

struct sec { unsigned long va, vs, ro, rs, ch; unsigned char *hdr; int code; };
struct pe { unsigned char *b; unsigned long len, base; int ns; struct sec s[MAXSEC]; };

static int pe_parse(struct pe *p, unsigned char *b, unsigned long len)
{
    unsigned long o, sh; int i;
    p->b = b; p->len = len;
    if (len < 0x200 || b[0] != 'M' || b[1] != 'Z') return 0;
    o = rd32(b + 0x3c);
    if (o + 0xf8 > len || memcmp(b + o, "PE\0\0", 4) || rd16(b + o + 4) != 0x14c) return 0;
    p->ns = rd16(b + o + 6);
    if (p->ns < 1 || p->ns > MAXSEC) return 0;
    p->base = rd32(b + o + 24 + 28);
    sh = o + 24 + rd16(b + o + 20);
    if (sh + 40ul * p->ns > len) return 0;
    for (i = 0; i < p->ns; i++) {
        unsigned char *h = b + sh + 40 * i;
        struct sec *s = &p->s[i];
        s->hdr = h; s->vs = rd32(h + 8); s->va = rd32(h + 12); s->rs = rd32(h + 16); s->ro = rd32(h + 20); s->ch = rd32(h + 36);
        if (s->ro + s->rs > len) return 0;
        /* code section, not an init-only section that KERNEL32 may discard */
        s->code = (s->ch & 0x20) && memcmp(h, "_INIT", 5) != 0;
    }
    return 1;
}

static long find(const unsigned char *b, unsigned long from, unsigned long to, const unsigned char *sig, unsigned n)
{
    unsigned long i;
    for (i = from; i + n <= to; i++) if (!memcmp(b + i, sig, n)) return (long)i;
    return -1;
}

int z2_status(unsigned char *b, unsigned long len, struct z2info *inf)
{
    struct pe p; int i;
    memset(inf, 0, sizeof *inf);
    if (!pe_parse(&p, b, len)) return Z2_NOTPE;
    for (i = 0; i < p.ns; i++) {
        struct sec *s = &p.s[i]; long f; unsigned long a;
        if (!s->code) continue;
        for (a = s->ro; (f = find(b, a, s->ro + s->rs, SIG_PRE, sizeof SIG_PRE)) >= 0; a = f + 1) inf->pre++;
        for (a = s->ro; (f = find(b, a, s->ro + s->rs, SIG_POST, sizeof SIG_POST)) >= 0; a = f + 1) inf->post++;
        if (find(b, s->ro, s->ro + s->rs, MARKER, sizeof MARKER) >= 0) inf->patched = 1;
    }
    if (inf->patched) return Z2_PATCHED;
    if (!inf->pre || inf->pre != inf->post || inf->pre > MAXSITES / 2) return Z2_UNKNOWN;
    return Z2_OK;
}

/* cave allocator over the zero raw slack of the code sections */
struct cave { int sec; unsigned long cur, end; };

static int cave_take(struct pe *p, struct cave *c, int *nc, unsigned long need, unsigned long *fileoff)
{
    int k;
    for (k = 0; k < *nc; k++) {
        unsigned long a = (c[k].cur + 15) & ~15ul;
        if (a + need > c[k].end) a = c[k].cur;           /* no room for alignment: pack */
        if (a + need <= c[k].end) { *fileoff = a; c[k].cur = a + need; return k; }
    }
    (void)p;
    return -1;
}

int z2_patch(unsigned char *b, unsigned long len, struct z2info *inf)
{
    struct pe p; struct cave c[MAXSEC]; int nc = 0, i, k, st;
    unsigned long site[MAXSITES]; int kind[MAXSITES], ns = 0;
    st = z2_status(b, len, inf);
    if (st != Z2_OK) return st;
    pe_parse(&p, b, len);
    for (i = 0; i < p.ns; i++) {
        struct sec *s = &p.s[i]; long f; unsigned long a, lo;
        if (!s->code) continue;
        for (a = s->ro; (f = find(b, a, s->ro + s->rs, SIG_PRE, sizeof SIG_PRE)) >= 0; a = f + 1) { site[ns] = f; kind[ns++] = 0; }
        for (a = s->ro; (f = find(b, a, s->ro + s->rs, SIG_POST, sizeof SIG_POST)) >= 0; a = f + 1) { site[ns] = f; kind[ns++] = 1; }
        lo = s->ro + (s->vs < s->rs ? s->vs : s->rs);
        for (a = lo; a < s->ro + s->rs && !b[a]; a++) ;
        if (a == s->ro + s->rs && s->ro + s->rs > lo) { c[nc].sec = i; c[nc].cur = lo; c[nc].end = s->ro + s->rs; nc++; }
    }
    /* marker first, so that a lack of space fails before anything is written */
    {
        unsigned long need = sizeof MARKER, off;
        for (i = 0; i < ns; i++) need += kind[i] ? CAVE_POST : CAVE_PRE;
        inf->cave_need = need;
        for (k = 0, off = 0; k < nc; k++) off += c[k].end - c[k].cur;
        inf->cave_free = off;
    }
    {
        unsigned long tmpoff[MAXSITES], moff; int tsec[MAXSITES];
        struct cave c2[MAXSEC]; memcpy(c2, c, sizeof c);
        for (i = 0; i < ns; i++) {
            tsec[i] = cave_take(&p, c2, &nc, kind[i] ? CAVE_POST : CAVE_PRE, &tmpoff[i]);
            if (tsec[i] < 0) return Z2_NOSPACE;
        }
        if (cave_take(&p, c2, &nc, sizeof MARKER, &moff) < 0) return Z2_NOSPACE;
        /* all placed: write */
        for (i = 0; i < ns; i++) {
            struct sec *s = &p.s[c[tsec[i]].sec];
            unsigned long co = tmpoff[i], so = site[i];
            unsigned long cva = p.base + s->va + (co - s->ro);
            struct sec *ss = 0; int j; unsigned long sva;
            unsigned char *q = b + co;
            for (j = 0; j < p.ns; j++) if (so >= p.s[j].ro && so < p.s[j].ro + p.s[j].rs) ss = &p.s[j];
            sva = p.base + ss->va + (so - ss->ro);
            if (!kind[i]) {
                memcpy(q, CPUID_STUB, sizeof CPUID_STUB); q += sizeof CPUID_STUB;
                memcpy(q, SIG_PRE, 6); q += 6;
                *q = 0xe9; wr32(q + 1, (sva + 6) - (cva + CAVE_PRE));
                b[so] = 0xe9; wr32(b + so + 1, cva - (sva + 5)); b[so + 5] = 0xcc;
            } else {
                memcpy(q, SIG_POST, 5); q += 5;
                memcpy(q, CPUID_STUB, sizeof CPUID_STUB); q += sizeof CPUID_STUB;
                *q = 0xe9; wr32(q + 1, (sva + 5) - (cva + CAVE_POST));
                b[so] = 0xe9; wr32(b + so + 1, cva - (sva + 5));
            }
            inf->site_va[i] = sva; inf->cave_va[i] = cva;
        }
        memcpy(b + moff, MARKER, sizeof MARKER);
        /* raise VirtualSize of each section that received caves */
        for (k = 0; k < nc; k++) {
            struct sec *s = &p.s[c[k].sec];
            if (c2[k].cur > c[k].cur) {
                unsigned long nvs = c2[k].cur - s->ro;
                if (nvs > s->vs) wr32(s->hdr + 8, nvs);
            }
        }
        inf->sites = ns;
    }
    return Z2_OK;
}
