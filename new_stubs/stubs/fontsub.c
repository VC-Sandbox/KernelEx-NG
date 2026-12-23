/* fontsub.dll for Windows 98 SE (build NEXT): CreateFontPackage - a TrueType font reduced to the glyphs a document uses.
 *
 * Windows has the DLL since Windows 2000; Office 2010's PDF export (MSO.DLL) embeds every font through it. Without it a text in Latin-1
 * came out with an empty font in the file, any other text ended the export with 80004005.
 * Written from the public documentation of the function and of the TrueType file format; no foreign code.
 *
 * As documented the glyph numbers stay what they are: glyphs left out have no outline ('loca' entries of equal value). 'cmap' lists the
 * kept characters only, 'post' loses the glyph names, tables for layout, bitmaps and device metrics go. Not supported, answered with
 * ERR_GENERIC: compressed packages (TTFCFP_FLAGS_COMPRESS), the formats for later merging (TTFCFP_SUBSET1, TTFCFP_DELTA) and
 * MergeFontPackage. Fonts with PostScript outlines: ERR_FORMAT. */
#include <windows.h>
#include <string.h>

typedef void *(__cdecl *ALLOCPROC)(size_t);
typedef void *(__cdecl *REALLOCPROC)(void *, size_t);
typedef void (__cdecl *FREEPROC)(void *);
typedef unsigned char U8; typedef unsigned short U16; typedef unsigned long U32;
#define ERR_GENERIC     1000
#define ERR_READOUTOFBOUNDS 1001
#define ERR_MEM         1005
#define ERR_FORMAT      1006
#define ERR_NO_GLYPHS   1009
#define ERR_PARAMETER0  1100    /* + number of the parameter */
#define F_SUBSET    1
#define F_COMPRESS  2
#define F_TTC       4
#define F_GLYPHLIST 8

static U32 g16(const U8 *p) { return (U32)p[0] << 8 | p[1]; }
static U32 g32(const U8 *p) { return g16(p) << 16 | g16(p + 2); }
static void p16(U8 *p, U32 v) { p[0] = (U8)(v >> 8); p[1] = (U8)v; }
static void p32(U8 *p, U32 v) { p16(p, v >> 16); p16(p + 2, v); }
#define TAG(a, b, c, d) ((U32)(a) << 24 | (U32)(b) << 16 | (U32)(c) << 8 | (U32)(d))

typedef struct { const U8 *p; U32 n; } TAB;
typedef struct { const U8 *src; U32 len, dir, count; } FONT;
typedef struct { TAB head, maxp, loca, glyf, cmap, hhea; U32 glyphs; int wide; } PARTS;

static TAB table(const FONT *f, U32 tag)
{
    TAB t = { NULL, 0 }; U32 i;
    for (i = 0; i < f->count; i++) {
        const U8 *e = f->src + f->dir + 12 + 16 * i; U32 o = g32(e + 8), n = g32(e + 12);
        if (g32(e) == tag && o <= f->len && n <= f->len - o) { t.p = f->src + o; t.n = n; break; }
    }
    return t;
}
static int has(const U8 *set, U32 i) { return set[i >> 3] >> (i & 7) & 1; }
static void add(U8 *set, U32 i) { set[i >> 3] |= (U8)(1 << (i & 7)); }

/* the outline of a glyph; an empty one has n 0 */
static TAB glyph(const PARTS *q, U32 g)
{
    TAB t = { NULL, 0 }; U32 a, b;
    if (g >= q->glyphs) return t;
    if (q->wide) { a = g32(q->loca.p + 4 * g); b = g32(q->loca.p + 4 * g + 4); } else { a = 2 * g16(q->loca.p + 2 * g); b = 2 * g16(q->loca.p + 2 * g + 2); }
    if (a < b && b <= q->glyf.n && b - a >= 10) { t.p = q->glyf.p + a; t.n = b - a; }
    return t;
}
/* the parts of the composite glyphs, until nothing is added any more */
static void close_set(const PARTS *q, U8 *set)
{
    U32 g; int more = 1, pass;
    for (pass = 0; more && pass < 64; pass++) {                       /* real fonts nest two or three deep */
        more = 0;
        for (g = 0; g < q->glyphs; g++) {
            TAB t; U32 at = 10, fl;
            if (!has(set, g)) continue;
            t = glyph(q, g); if (!t.n || !(t.p[0] & 0x80)) continue;                    /* contours >= 0: a simple glyph */
            do {
                U32 c; if (at + 4 > t.n) break;
                fl = g16(t.p + at); c = g16(t.p + at + 2); if (c < q->glyphs && !has(set, c)) { add(set, c); if (c < g) more = 1; }
                at += 4 + (fl & 1 ? 4 : 2) + (fl & 8 ? 2 : fl & 0x40 ? 4 : fl & 0x80 ? 8 : 0);
            } while (fl & 0x20);
        }
    }
}
/* the character table to use: Windows' own for the wanted encoding, else any of Windows', else any that can be read here: format 4, 12
 * (its first 65536 characters), 6 and 0. The first 10 bytes of each table are there, find_cmap has seen to that. */
static U32 cm_len(const U8 *p, U32 l)                                /* the bytes a table needs, 0: not readable */
{
    U32 f = g16(p), n;
    if (f == 4) n = 16 + 4 * g16(p + 6);                             /* the glyph array behind is checked for each character */
    else if (f == 0) n = 262;
    else if (f == 6) n = 10 + 2 * g16(p + 8);
    else if (f == 12) { if (l < 16) return 0; n = g32(p + 12); if (n > (l - 16) / 12) return 0; n = 16 + 12 * n; }
    else return 0;
    return n <= l ? n : 0;
}
static TAB find_cmap(const PARTS *q, U32 plat, U32 enc, U32 *gotp, U32 *gote)
{
    TAB t = { NULL, 0 }; U32 i, k, best = 0;
    if (q->cmap.n < 4) return t;
    k = g16(q->cmap.p + 2);
    for (i = 0; i < k && 12 + 8 * i <= q->cmap.n; i++) {
        const U8 *e = q->cmap.p + 4 + 8 * i; U32 p = g16(e), n = g16(e + 2), o = g32(e + 4), l, rank;
        if (o > q->cmap.n || q->cmap.n - o < 10) continue;
        l = q->cmap.n - o; if (!cm_len(q->cmap.p + o, l)) continue;
        rank = p == plat && n == enc ? 10 : p == 3 && n <= 1 ? 8 : p == 3 && n == 10 ? 6 : p == 3 ? 4 : 2;
        if (g16(q->cmap.p + o) == 4) rank++;
        if (rank > best) { best = rank; t.p = q->cmap.p + o; t.n = l; *gotp = p; *gote = n; }
    }
    if (*gotp == 3 && *gote == 10) *gote = 1;                        /* written as format 4: 16-bit characters */
    return t;
}
static U32 lookup4(const TAB *t, U32 s, U32 c)                      /* s: the segment c lies in */
{
    U32 seg2 = g16(t->p + 6) & ~1U, d = g16(t->p + 16 + 2 * seg2 + 2 * s), at = 16 + 3 * seg2 + 2 * s, o = g16(t->p + at), g;
    if (!o) return (c + d) & 0xFFFF;
    at += o + 2 * (c - g16(t->p + 16 + seg2 + 2 * s)); if (at + 2 > t->n) return 0;
    g = g16(t->p + at); return g ? (g + d) & 0xFFFF : 0;
}
/* walk over all characters of a table: keep the glyphs of the wanted ones (map NULL), or write down the glyph of each. The ranges of formats
 * 4 and 12 are in order; one that goes back belongs to a damaged font and would only cost time. */
static void walk(const TAB *t, const U8 *want, U8 *glyphs, U16 *map, U32 count)
{
    U32 f = g16(t->p), s, segs = f == 4 ? g16(t->p + 6) / 2 : f == 12 ? g32(t->p + 12) : 1, c, g, lo, hi, next = 0;
    for (s = 0; s < segs && next < 0x10000; s++) {
        if (f == 4) { hi = g16(t->p + 14 + 2 * s); lo = g16(t->p + 16 + (g16(t->p + 6) & ~1U) + 2 * s); }
        else if (f == 12) { lo = g32(t->p + 16 + 12 * s); hi = g32(t->p + 20 + 12 * s); if (lo > 0xFFFE) break; }
        else if (f == 6) { lo = g16(t->p + 6); if (!g16(t->p + 8)) break; hi = lo + g16(t->p + 8) - 1; }
        else { lo = 0; hi = 255; }
        if (lo > hi || lo < next) continue;
        next = hi < 0xFFFF ? hi + 1 : 0x10000;
        for (c = lo; c <= hi && c < 0xFFFF; c++) {
            g = f == 4 ? lookup4(t, s, c) : f == 12 ? g32(t->p + 24 + 12 * s) + (c - lo) : f == 6 ? g16(t->p + 10 + 2 * (c - lo)) : t->p[6 + c];
            if (!g || g >= count) continue;
            if (map) { if (has(glyphs, g) && (!want || has(want, c)) && !map[c]) map[c] = (U16)g; }
            else if (has(want, c)) add(glyphs, g);
        }
    }
}
/* a new cmap with one format 4 table: segments of neighbouring characters, each with a constant distance to its glyphs. out NULL: size */
static U32 make_cmap(const U16 *map, U32 plat, U32 enc, U8 *out)
{
    U32 c, segs = 1, s = 0, n, e = 1, l = 0; U8 *b;
    for (c = 0; c < 0xFFFF; c++) if (map[c] && !(c && map[c - 1] && map[c] == map[c - 1] + 1)) segs++;
    n = 16 + 8 * segs; if (n > 0xFFFF) return 0;
    if (!out) return 12 + n;
    memset(out, 0, 12 + n); p16(out + 2, 1); p16(out + 4, plat); p16(out + 6, enc); p32(out + 8, 12); b = out + 12;
    while (e * 2 <= segs) { e *= 2; l++; }
    p16(b, 4); p16(b + 2, n); p16(b + 6, 2 * segs); p16(b + 8, 2 * e); p16(b + 10, l); p16(b + 12, 2 * (segs - e));
    for (c = 0; c < 0xFFFF; c++) {
        U32 lo = c; if (!map[c]) continue;
        while (c + 1 < 0xFFFF && map[c + 1] == map[c] + 1) c++;
        p16(b + 14 + 2 * s, c); p16(b + 16 + 2 * segs + 2 * s, lo); p16(b + 16 + 4 * segs + 2 * s, map[lo] - lo); s++;
    }
    p16(b + 14 + 2 * s, 0xFFFF); p16(b + 16 + 2 * segs + 2 * s, 0xFFFF); p16(b + 16 + 4 * segs + 2 * s, 1);
    return 12 + n;
}
static U32 sum(const U8 *p, U32 n) { U32 s = 0; for (; n >= 4; n -= 4, p += 4) s += g32(p); if (n) { U8 t[4] = { 0, 0, 0, 0 }; memcpy(t, p, n); s += g32(t); } return s; }

ULONG __cdecl CreateFontPackage(const U8 *src, ULONG src_len, U8 **dest, ULONG *dest_len, ULONG *written, USHORT flags, USHORT face, USHORT format, USHORT lang,
                                USHORT platform, USHORT encoding, const USHORT *list, USHORT count, ALLOCPROC alloc, REALLOCPROC resize, FREEPROC release, void *reserved);
ULONG __cdecl MergeFontPackage(const U8 *a, ULONG na, const U8 *b, ULONG nb, U8 **dest, ULONG *dest_len, ULONG *written, USHORT mode, ALLOCPROC alloc, REALLOCPROC resize, FREEPROC release, void *reserved);

ULONG __cdecl CreateFontPackage(const U8 *src, ULONG src_len, U8 **dest, ULONG *dest_len, ULONG *written, USHORT flags, USHORT face, USHORT format, USHORT lang,
                                USHORT platform, USHORT encoding, const USHORT *list, USHORT count, ALLOCPROC alloc, REALLOCPROC resize, FREEPROC release, void *reserved)
{
    static const U32 keep[] = { TAG('O','S','/','2'), TAG('c','m','a','p'), TAG('c','v','t',' '), TAG('f','p','g','m'), TAG('g','l','y','f'), TAG('h','e','a','d'), TAG('h','h','e','a'), TAG('h','m','t','x'),
                                TAG('l','o','c','a'), TAG('m','a','x','p'), TAG('n','a','m','e'), TAG('p','o','s','t'), TAG('p','r','e','p'), TAG('v','h','e','a'), TAG('v','m','t','x') };   /* sorted, as the directory */
    FONT f; PARTS q; TAB cm = { NULL, 0 }, t[15]; U8 *set = NULL, *want = NULL, *out = NULL, *p; U16 *map = NULL; U32 i, k, n, g, cp = 3, ce = 1, cmn = 0, gl = 0, size, at, err = ERR_MEM; int sub = flags & F_SUBSET, wide;
    (void)lang; (void)resize; (void)reserved;
    if (dest) *dest = NULL;
    if (dest_len) *dest_len = 0;
    if (written) *written = 0;
    if (!src) return ERR_PARAMETER0;
    if (src_len < 12 || src_len > 0x08000000) return ERR_PARAMETER0 + 1;     /* 15 tables of that size still fit into 32 bits */
    if (!dest) return ERR_PARAMETER0 + 2;
    if (!dest_len) return ERR_PARAMETER0 + 3;
    if (!written) return ERR_PARAMETER0 + 4;
    if ((flags & F_COMPRESS) || (sub && format != 0)) return ERR_GENERIC;
    if (sub && (!list || !count)) return ERR_PARAMETER0 + 11;
    if (!alloc) return ERR_PARAMETER0 + 13;
    if (!release) return ERR_PARAMETER0 + 15;
    f.src = src; f.len = src_len; f.dir = 0;
    if (g32(src) == TAG('t','t','c','f')) {
        if (!(flags & F_TTC) || face >= g32(src + 8) || 16 + 4 * (U32)face > src_len) return ERR_FORMAT;
        f.dir = g32(src + 12 + 4 * (U32)face); if (f.dir > src_len - 12) return ERR_READOUTOFBOUNDS;
    }
    n = g32(src + f.dir); if (n != 0x00010000 && n != TAG('t','r','u','e')) return ERR_FORMAT;
    f.count = g16(src + f.dir + 4); if (12 + 16 * f.count > src_len - f.dir) return ERR_READOUTOFBOUNDS;
    q.head = table(&f, TAG('h','e','a','d')); q.maxp = table(&f, TAG('m','a','x','p')); q.loca = table(&f, TAG('l','o','c','a')); q.glyf = table(&f, TAG('g','l','y','f')); q.cmap = table(&f, TAG('c','m','a','p')); q.hhea = table(&f, TAG('h','h','e','a'));
    if (q.head.n < 54 || q.maxp.n < 6 || !q.glyf.p || q.hhea.n < 36) return ERR_FORMAT;
    q.glyphs = g16(q.maxp.p + 4); q.wide = g16(q.head.p + 50) != 0;
    if (!q.glyphs || q.loca.n < (q.glyphs + 1) * (q.wide ? 4 : 2)) return ERR_FORMAT;
    if (!(set = (U8 *)alloc(8192)) || !(want = (U8 *)alloc(8192)) || !(map = (U16 *)alloc(0x20000))) goto done;
    memset(set, sub ? 0 : 0xFF, 8192); memset(want, 0, 8192); memset(map, 0, 0x20000);
    cm = find_cmap(&q, platform, encoding, &cp, &ce);
    if (sub) {
        if (flags & F_GLYPHLIST) { for (i = 0; i < count; i++) if (list[i] < q.glyphs) add(set, list[i]); }
        else {
            for (i = 0; i < count; i++) { add(want, list[i]); if (cp == 3 && ce == 0 && list[i] < 0x100) add(want, 0xF000 + list[i]); }
            if (cm.p) walk(&cm, want, set, NULL, q.glyphs);
        }
        for (i = 0; i < q.glyphs && !has(set, i); i++) ;
        if (i == q.glyphs) { err = ERR_NO_GLYPHS; goto done; }
        add(set, 0); close_set(&q, set);                               /* 0: the box for a missing character */
    }
    if (sub && cm.p) { walk(&cm, flags & F_GLYPHLIST ? NULL : want, set, map, q.glyphs); cmn = make_cmap(map, cp, ce, NULL); }
    for (g = 0; g < q.glyphs; g++) if (has(set, g)) {                     /* a damaged font can name the same megabytes for every glyph */
        gl += (glyph(&q, g).n + 3) & ~3UL; if (gl > 0x10000000) { err = ERR_FORMAT; goto done; }
    }
    wide = gl >= 0x20000;
    for (i = k = 0, size = 12; i < 15; i++) {
        t[i] = table(&f, keep[i]);
        if (keep[i] == TAG('g','l','y','f')) t[i].n = gl;
        if (keep[i] == TAG('l','o','c','a')) t[i].n = (q.glyphs + 1) * (wide ? 4 : 2);
        if (keep[i] == TAG('c','m','a','p') && cmn) t[i].n = cmn;
        if (keep[i] == TAG('p','o','s','t')) { if (t[i].n < 32) t[i].p = NULL; else t[i].n = 32; }
        if (t[i].p) { k++; size += 16 + ((t[i].n + 3) & ~3UL); }
    }
    if (!(out = (U8 *)alloc(size))) goto done;
    memset(out, 0, size); p32(out, 0x00010000); p16(out + 4, k);
    for (n = 1, i = 0; n * 2 <= k; n *= 2) i++;
    p16(out + 6, 16 * n); p16(out + 8, i); p16(out + 10, 16 * (k - n));
    for (i = 0, p = out + 12, at = 12 + 16 * k; i < 15; i++) {
        U8 *o = out + at; if (!t[i].p) continue;
        if (keep[i] == TAG('g','l','y','f')) { U32 w = 0; for (g = 0; g < q.glyphs; g++) if (has(set, g)) { TAB u = glyph(&q, g); if (u.n) memcpy(o + w, u.p, u.n); w += (u.n + 3) & ~3UL; } }
        else if (keep[i] == TAG('l','o','c','a')) { U32 w = 0; for (g = 0; g <= q.glyphs; g++) { if (wide) p32(o + 4 * g, w); else p16(o + 2 * g, w / 2); if (g < q.glyphs && has(set, g)) w += (glyph(&q, g).n + 3) & ~3UL; } }
        else if (keep[i] == TAG('c','m','a','p') && cmn) make_cmap(map, cp, ce, o);
        else memcpy(o, t[i].p, t[i].n);
        if (keep[i] == TAG('h','e','a','d')) { p32(o + 8, 0); p16(o + 50, wide); q.head.p = o; }
        if (keep[i] == TAG('p','o','s','t')) p32(o, 0x00030000);                      /* no glyph names */
        p32(p, keep[i]); p32(p + 4, sum(o, t[i].n)); p32(p + 8, at); p32(p + 12, t[i].n); p += 16; at += (t[i].n + 3) & ~3UL;
    }
    p32((U8 *)q.head.p + 8, 0xB1B0AFBAUL - sum(out, size));
    *dest = out; *dest_len = *written = size; err = 0;
done:
    if (set) release(set);
    if (want) release(want);
    if (map) release(map);
    return err;
}
ULONG __cdecl MergeFontPackage(const U8 *a, ULONG na, const U8 *b, ULONG nb, U8 **dest, ULONG *dest_len, ULONG *written, USHORT mode, ALLOCPROC alloc, REALLOCPROC resize, FREEPROC release, void *reserved)
{
    (void)a; (void)na; (void)b; (void)nb; (void)mode; (void)alloc; (void)resize; (void)release; (void)reserved;
    if (dest) *dest = NULL;
    if (dest_len) *dest_len = 0;
    if (written) *written = 0;
    return ERR_GENERIC;
}
