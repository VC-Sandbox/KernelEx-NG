/* kxencode.c - KernelEx-NG: JPEG, TIFF, PNG and BMP files from Wine's gdiplus when Windows has no Windows Imaging Component
 * (LGPL 2.1+ like the rest of this folder). Wine's gdiplus writes every format through WIC; without it Office 2010 saved slides as
 * JPEG and TIFF with 0 bytes. Own code, from ITU-T T.81 (baseline JPEG and its example tables), JFIF 1.02, TIFF 6.0 (PackBits),
 * the PNG specification, RFC 1950/1951 and the GIF89a specification. GIF is written here even when there is a WIC, whose encoder
 * wants a palette (Excel 2010 exports charts as GIF). TIFF files can hold several pictures. */
#include <windows.h>
#include <objidl.h>
#include <math.h>
#include "gdiplus.h"

typedef struct { BYTE *data; DWORD len, size; int err; DWORD bits; int nbits; } OUT_;

static void put(OUT_ *o, const void *p, DWORD n)
{
    if (o->err) return;
    if (n > o->size - o->len) {
        DWORD size = max(o->size * 2, o->len + n + 65536); BYTE *d;
        if (size < o->size || size < o->len + n) { o->err = 1; return; }
        d = o->data ? HeapReAlloc(GetProcessHeap(), 0, o->data, size) : HeapAlloc(GetProcessHeap(), 0, size);
        if (!d) { o->err = 1; return; }
        o->data = d; o->size = size;
    }
    memcpy(o->data + o->len, p, n); o->len += n;
}
static void p8(OUT_ *o, DWORD v) { BYTE b = (BYTE)v; if (!o->err && o->len < o->size) o->data[o->len++] = b; else put(o, &b, 1); }
static void be16(OUT_ *o, DWORD v) { p8(o, v >> 8); p8(o, v); }
static void be32(OUT_ *o, DWORD v) { be16(o, v >> 16); be16(o, v); }
static void le16(OUT_ *o, DWORD v) { p8(o, v); p8(o, v >> 8); }
static void le32(OUT_ *o, DWORD v) { le16(o, v); le16(o, v >> 16); }

/* the picture: rows of B, G, R, A from the top */
typedef struct { UINT w, h; int alpha; float dpix, dpiy; const BYTE *px; int stride; } PIC;
static const BYTE *row(const PIC *p, UINT y) { return p->px + (int)y * p->stride; }

/* ---------------- BMP ---------------- */
static void bmp(OUT_ *o, const PIC *p)
{
    int bpp = p->alpha ? 4 : 3; UINT x, y, line = (p->w * bpp + 3) & ~3U;
    p8(o, 'B'); p8(o, 'M'); le32(o, 54 + line * p->h); le32(o, 0); le32(o, 54);
    le32(o, 40); le32(o, p->w); le32(o, p->h); le16(o, 1); le16(o, bpp * 8); le32(o, 0); le32(o, line * p->h);
    le32(o, (DWORD)(p->dpix / 0.0254f + 0.5f)); le32(o, (DWORD)(p->dpiy / 0.0254f + 0.5f)); le32(o, 0); le32(o, 0);
    for (y = p->h; y-- && !o->err; ) {
        const BYTE *s = row(p, y);
        for (x = 0; x < p->w; x++) put(o, s + 4 * x, bpp);
        for (x = p->w * bpp; x < line; x++) p8(o, 0);
    }
}

/* ---------------- PNG ---------------- */
static DWORD crc_table[256];
static DWORD crc(const BYTE *d, DWORD n)
{
    DWORD c = 0xFFFFFFFFUL, i, k;
    if (!crc_table[1]) for (i = 256; i--; ) { DWORD v = i; for (k = 0; k < 8; k++) v = (v & 1) ? 0xEDB88320UL ^ (v >> 1) : v >> 1; crc_table[i] = v; }
    while (n--) c = crc_table[(c ^ *d++) & 255] ^ (c >> 8);
    return ~c;
}
static void chunk(OUT_ *o, const char *type, const BYTE *d, DWORD n)
{
    DWORD at;
    be32(o, n); at = o->len; put(o, type, 4); if (n) put(o, d, n);
    if (!o->err) be32(o, crc(o->data + at, n + 4));
}
static void lsb(OUT_ *o, DWORD v, int n)         /* deflate: lowest bit first */
{
    o->bits |= v << o->nbits; o->nbits += n;
    while (o->nbits >= 8) { p8(o, o->bits); o->bits >>= 8; o->nbits -= 8; }
}
static void code(OUT_ *o, DWORD v, int n)        /* Huffman codes: highest bit first */
{
    DWORD r = 0; int i;
    for (i = 0; i < n; i++) r |= ((v >> i) & 1) << (n - 1 - i);
    lsb(o, r, n);
}
static void literal(OUT_ *o, int s)              /* RFC 1951 3.2.6, the fixed codes */
{
    if (s < 144) code(o, 0x30 + s, 8); else if (s < 256) code(o, 0x190 + s - 144, 9);
    else if (s < 280) code(o, s - 256, 7); else code(o, 0xC0 + s - 280, 8);
}
static void pair(OUT_ *o, int len, int dist)
{
    static const WORD lb[29] = {3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258};
    static const WORD db[30] = {1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577};
    int i = 28, e;
    while (lb[i] > len) i--;
    literal(o, 257 + i); e = (i < 8 || i == 28) ? 0 : i / 4 - 1; lsb(o, len - lb[i], e);
    i = 29; while (db[i] > dist) i--;
    code(o, i, 5); e = i < 4 ? 0 : i / 2 - 1; lsb(o, dist - db[i], e);
}
static void zlib(OUT_ *o, const BYTE *d, DWORD n)
{
    DWORD i = 0, k, a = 1, b = 0, *last = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 4096 * sizeof(DWORD));   /* position + 1 */
    if (!last) { o->err = 1; return; }
    p8(o, 0x78); p8(o, 0x01); lsb(o, 1, 1); lsb(o, 1, 2);
    while (i < n && !o->err) {
        DWORD len = 0, from = 0;
        if (n - i >= 4) {
            DWORD h = ((d[i] | d[i + 1] << 8 | d[i + 2] << 16 | (DWORD)d[i + 3] << 24) * 2654435761UL) >> 20;
            from = last[h]; last[h] = i + 1;
            if (from && i + 1 - from <= 32768) { from--; while (len < 258 && i + len < n && d[from + len] == d[i + len]) len++; }
        }
        if (len >= 4) { pair(o, len, i - from); i += len; } else literal(o, d[i++]);
    }
    literal(o, 256); lsb(o, 0, 7); o->bits = 0; o->nbits = 0;
    for (i = 0; i < n; ) { for (k = 0; k < 3800 && i < n; k++) { a += d[i++]; b += a; } a %= 65521; b %= 65521; }
    be32(o, b << 16 | a);
    HeapFree(GetProcessHeap(), 0, last);
}
static void png(OUT_ *o, const PIC *p)
{
    static const BYTE sig[8] = { 0x89, 'P', 'N', 'G', 13, 10, 26, 10 };
    OUT_ h = {0}, raw = {0}, z = {0}; UINT x, y, bpp = p->alpha ? 4 : 3, n = p->w * bpp;
    BYTE *prev = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 2 * n), *line = prev + n;
    if (!prev) { o->err = 1; return; }
    be32(&h, p->w); be32(&h, p->h); p8(&h, 8); p8(&h, p->alpha ? 6 : 2); p8(&h, 0); p8(&h, 0); p8(&h, 0);
    be32(&h, (DWORD)(p->dpix / 0.0254f + 0.5f)); be32(&h, (DWORD)(p->dpiy / 0.0254f + 0.5f)); p8(&h, 1);
    for (y = 0; y < p->h && !raw.err; y++) {
        const BYTE *s = row(p, y); DWORD at = raw.len, sum[3] = {0}; int f, best = 0;
        p8(&raw, 0);
        for (x = 0; x < p->w; x++, s += 4) { p8(&raw, s[2]); p8(&raw, s[1]); p8(&raw, s[0]); if (p->alpha) p8(&raw, s[3]); }
        if (raw.err) break;
        /* the filter (none, left, above) with the smallest differences; "above" is worked out in "line" */
        for (x = 0; x < n; x++) {
            signed char v[3];
            v[0] = (signed char)raw.data[at + 1 + x]; v[1] = (signed char)(v[0] - (x < bpp ? 0 : raw.data[at + 1 + x - bpp])); v[2] = (signed char)(v[0] - prev[x]);
            for (f = 0; f < 3; f++) sum[f] += v[f] < 0 ? -v[f] : v[f];
            line[x] = v[2];
        }
        for (f = 1; f < 3; f++) if (sum[f] < sum[best]) best = f;
        memcpy(prev, raw.data + at + 1, n);
        raw.data[at] = (BYTE)best;
        if (best == 2) memcpy(raw.data + at + 1, line, n);
        else if (best == 1) for (x = n; x-- > bpp; ) raw.data[at + 1 + x] -= raw.data[at + 1 + x - bpp];
    }
    if (!raw.err) zlib(&z, raw.data, raw.len);
    if (h.err || raw.err || z.err) o->err = 1;
    else { put(o, sig, 8); chunk(o, "IHDR", h.data, 13); chunk(o, "pHYs", h.data + 13, 9); chunk(o, "IDAT", z.data, z.len); chunk(o, "IEND", NULL, 0); }
    HeapFree(GetProcessHeap(), 0, prev);
    if (h.data) HeapFree(GetProcessHeap(), 0, h.data);
    if (raw.data) HeapFree(GetProcessHeap(), 0, raw.data);
    if (z.data) HeapFree(GetProcessHeap(), 0, z.data);
}

/* ---------------- TIFF ---------------- */
static void packbits(OUT_ *o, const BYTE *d, UINT n)
{
    UINT i = 0;
    while (i < n) {
        UINT run = 1, k;
        while (i + run < n && run < 128 && d[i + run] == d[i]) run++;
        if (run >= 3) { p8(o, 257 - run); p8(o, d[i]); i += run; continue; }
        for (k = 0; i + k < n && k < 128; k++) if (i + k + 2 < n && d[i + k] == d[i + k + 1] && d[i + k] == d[i + k + 2]) break;
        p8(o, k - 1); put(o, d + i, k); i += k;
    }
}
static void tag(OUT_ *o, int id, int type, DWORD n, DWORD v) { le16(o, id); le16(o, type); le32(o, n); if (type == 3 && n == 1) { le16(o, v); le16(o, 0); } else le32(o, v); }
/* LZW: "tiff" = highest bit first and longer codes one code early; otherwise GIF's, lowest bit first */
static void lzw_code(OUT_ *o, int c, int width, int tiff)
{
    if (!tiff) { lsb(o, c, width); return; }
    o->bits = o->bits << width | c; o->nbits += width;
    while (o->nbits >= 8) { p8(o, o->bits >> (o->nbits - 8)); o->nbits -= 8; }
}
static void lzw(OUT_ *o, const BYTE *d, DWORD n, int bits, int tiff)
{
    enum { SIZE = 16384 };                       /* open hash: (string << 8 | byte) + 1 -> code */
    struct { DWORD key[SIZE]; WORD code[SIZE]; } *t = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*t));
    int clear = 1 << bits, next = clear + 2, width = bits + 1, now; DWORD i;
    if (!t) { o->err = 1; return; }
    o->bits = 0; o->nbits = 0;
    lzw_code(o, clear, width, tiff);
    now = d[0];
    for (i = 1; i < n && !o->err; i++) {
        DWORD key = ((DWORD)now << 8 | d[i]) + 1, h = (key * 2654435761UL) >> 18;
        while (t->key[h] && t->key[h] != key) h = (h + 1) & (SIZE - 1);
        if (t->key[h]) { now = t->code[h]; continue; }
        lzw_code(o, now, width, tiff);
        t->key[h] = key; t->code[h] = (WORD)next++;
        if (next == 4096 - tiff) {               /* no more codes: start again */
            lzw_code(o, clear, width, tiff);
            memset(t->key, 0, sizeof(t->key)); next = clear + 2; width = bits + 1;
        } else if (next - 1 + tiff == 1 << width && width < 12) width++;
        now = d[i];
    }
    lzw_code(o, now, width, tiff);
    if (next + tiff == 1 << width && width < 12) width++;      /* the reader has added a code */
    lzw_code(o, clear + 1, width, tiff);
    if (o->nbits) p8(o, tiff ? o->bits << (8 - o->nbits) : o->bits);
    o->bits = 0; o->nbits = 0;
    HeapFree(GetProcessHeap(), 0, t);
}

/* one picture of a TIFF file. "base" = where o's data goes in the file: 0 = with the file's header. Returns the place in the file
 * of the entry that is to point to the next picture. */
static DWORD tiff(OUT_ *o, const PIC *p, int how, DWORD base)
{
    int spp = p->alpha ? 4 : 3, i, ntags = p->alpha ? 14 : 13; UINT x, y, line = p->w * spp, rows = max(1, min(p->h, 65536 / line)), strips = (p->h + rows - 1) / rows;
    BYTE *part = HeapAlloc(GetProcessHeap(), 0, line * rows); DWORD *off = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 2 * strips * sizeof(DWORD));
    DWORD extra, ifd, link = 0;
    if (!part || !off) { o->err = 1; goto done; }
    if (!base) { p8(o, 'I'); p8(o, 'I'); le16(o, 42); le32(o, 0); }
    for (y = 0; y < p->h && !o->err; y++) {
        const BYTE *s = row(p, y); BYTE *q = part + y % rows * line;
        for (x = 0; x < p->w; x++, s += 4, q += spp) { q[0] = s[2]; q[1] = s[1]; q[2] = s[0]; if (p->alpha) q[3] = s[3]; }
        if (y % rows == rows - 1 || y == p->h - 1) {
            UINT n = y / rows; DWORD at = o->len, k;
            if (how == EncoderValueCompressionLZW) lzw(o, part, line * (y % rows + 1), 8, 1);
            else if (how == EncoderValueCompressionNone) put(o, part, line * (y % rows + 1));
            else for (k = 0; k <= y % rows; k++) packbits(o, part + k * line, line);
            off[n] = base + at; off[strips + n] = o->len - at;
        }
    }
    if (o->len & 1) p8(o, 0);
    extra = base + o->len;
    for (i = 0; i < spp; i++) le16(o, 8);
    le32(o, (DWORD)(p->dpix * 100 + 0.5f)); le32(o, 100); le32(o, (DWORD)(p->dpiy * 100 + 0.5f)); le32(o, 100);
    for (i = 0; i < (int)(2 * strips); i++) le32(o, off[i]);
    ifd = base + o->len; x = extra + 2 * spp;
    le16(o, ntags);
    tag(o, 256, 4, 1, p->w); tag(o, 257, 4, 1, p->h); tag(o, 258, 3, spp, extra);
    tag(o, 259, 3, 1, how == EncoderValueCompressionLZW ? 5 : how == EncoderValueCompressionNone ? 1 : 32773); tag(o, 262, 3, 1, 2);
    tag(o, 273, 4, strips, strips == 1 ? off[0] : x + 16); tag(o, 277, 3, 1, spp); tag(o, 278, 4, 1, rows);
    tag(o, 279, 4, strips, strips == 1 ? off[1] : x + 16 + 4 * strips); tag(o, 282, 5, 1, x); tag(o, 283, 5, 1, x + 8);
    tag(o, 284, 3, 1, 1); tag(o, 296, 3, 1, 2);
    if (p->alpha) tag(o, 338, 3, 1, 2);
    link = base + o->len;
    le32(o, 0);
    if (!o->err && !base) memcpy(o->data + 4, &ifd, 4);
    o->bits = ifd;                               /* for the picture before */
done:
    if (part) HeapFree(GetProcessHeap(), 0, part);
    if (off) HeapFree(GetProcessHeap(), 0, off);
    return link;
}

/* ---------------- GIF ---------------- */
typedef struct { DWORD c[256]; int n, clear; DWORD key[1024]; BYTE at[1024]; } COLORS;       /* clear = transparent entry, or -1 */
static int color(const COLORS *t, DWORD c)
{
    DWORD h = (c * 2654435761UL) >> 22;
    while (t->key[h] && t->key[h] != c + 1) h = (h + 1) & 1023;
    return t->key[h] ? t->at[h] : -1;
}
static BOOL add_color(COLORS *t, DWORD c)
{
    DWORD h = (c * 2654435761UL) >> 22;
    if (color(t, c) >= 0) return TRUE;
    if (t->n == 256) return FALSE;
    while (t->key[h]) h = (h + 1) & 1023;
    t->key[h] = c + 1; t->at[h] = (BYTE)t->n; t->c[t->n++] = c;
    return TRUE;
}
#define RGB24(q) ((DWORD)(q)[2] << 16 | (q)[1] << 8 | (q)[0])
#define CELL(r, g, b) (((r) >> 3) << 10 | ((g) >> 3) << 5 | (b) >> 3)

/* More colors than entries: the 15-bit color cube is cut at the median of the box with the most to gain until every entry has a box. A
 * color that makes up half of its box is kept as it is (the flat areas of charts), others become the box's average. */
typedef struct { BYTE lo[3], hi[3]; DWORD count; } BOX;
typedef struct { DWORD count[32768], best[32768], votes[32768]; ULONGLONG sum[32768][3]; WORD owner[32768]; BOX box[256]; } CUBE;
static void shrink(CUBE *u, BOX *b)
{
    BYTE lo[3] = {31, 31, 31}, hi[3] = {0, 0, 0}; int c[3], i;
    b->count = 0;
    for (c[0] = b->lo[0]; c[0] <= b->hi[0]; c[0]++) for (c[1] = b->lo[1]; c[1] <= b->hi[1]; c[1]++) for (c[2] = b->lo[2]; c[2] <= b->hi[2]; c[2]++) {
        DWORD k = u->count[c[0] << 10 | c[1] << 5 | c[2]];
        if (!k) continue;
        b->count += k;
        for (i = 0; i < 3; i++) { if (c[i] < lo[i]) lo[i] = (BYTE)c[i]; if (c[i] > hi[i]) hi[i] = (BYTE)c[i]; }
    }
    for (i = 0; i < 3; i++) { b->lo[i] = lo[i]; b->hi[i] = hi[i]; }
}
static BOOL cut_colors(const PIC *p, COLORS *t, int room)
{
    CUBE *u = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*u)); UINT x, y; int n = 1, i, j, c[3]; DWORD used[256] = {0}, cand[256], total[256];
    if (!u) return FALSE;
    for (y = 0; y < p->h; y++) { const BYTE *q = row(p, y); for (x = 0; x < p->w; x++, q += 4) {
        DWORD k = CELL(q[2], q[1], q[0]), v = RGB24(q);
        if (p->alpha && q[3] < 128) continue;
        u->count[k]++; u->sum[k][0] += q[2]; u->sum[k][1] += q[1]; u->sum[k][2] += q[0];
        if (!u->votes[k]) { u->best[k] = v; u->votes[k] = 1; } else if (u->best[k] == v) u->votes[k]++; else u->votes[k]--;
    } }
    for (i = 0; i < 3; i++) { u->box[0].lo[i] = 0; u->box[0].hi[i] = 31; }
    shrink(u, &u->box[0]);
    while (n < room) {
        BOX *b = NULL, *e = &u->box[n]; float most = 0; int axis = 0; DWORD half, seen = 0;
        for (i = 0; i < n; i++) for (j = 0; j < 3; j++) {
            int w = u->box[i].hi[j] - u->box[i].lo[j]; float g = (float)w * w * u->box[i].count;
            if (g > most) { most = g; b = &u->box[i]; axis = j; }
        }
        if (!b) break;
        half = b->count / 2;
        for (i = b->lo[axis]; i < b->hi[axis]; i++) {
            int l[3], h[3];
            for (j = 0; j < 3; j++) { l[j] = b->lo[j]; h[j] = b->hi[j]; }
            l[axis] = h[axis] = i;
            for (c[0] = l[0]; c[0] <= h[0]; c[0]++) for (c[1] = l[1]; c[1] <= h[1]; c[1]++) for (c[2] = l[2]; c[2] <= h[2]; c[2]++) seen += u->count[c[0] << 10 | c[1] << 5 | c[2]];
            if (seen >= half || i == b->hi[axis] - 1) break;
        }
        *e = *b; b->hi[axis] = (BYTE)i; e->lo[axis] = (BYTE)(i + 1);
        shrink(u, b); shrink(u, e); n++;
    }
    for (i = 0; i < n; i++) {
        DWORD most = 0; BOX *b = &u->box[i];
        cand[i] = 0;
        for (c[0] = b->lo[0]; c[0] <= b->hi[0]; c[0]++) for (c[1] = b->lo[1]; c[1] <= b->hi[1]; c[1]++) for (c[2] = b->lo[2]; c[2] <= b->hi[2]; c[2]++) {
            DWORD k = c[0] << 10 | c[1] << 5 | c[2];
            u->owner[k] = (WORD)i;
            if (u->count[k] > most) { most = u->count[k]; cand[i] = u->best[k]; }
        }
    }
    for (y = 0; y < p->h; y++) { const BYTE *q = row(p, y); for (x = 0; x < p->w; x++, q += 4)
        if (!(p->alpha && q[3] < 128) && cand[i = u->owner[CELL(q[2], q[1], q[0])]] == RGB24(q)) used[i]++; }
    for (i = 0; i < n; i++) {
        BOX *b = &u->box[i]; ULONGLONG s[3] = {0};
        total[i] = b->count;
        if (!b->count) continue;
        if (used[i] >= (total[i] + 1) / 2) { add_color(t, cand[i]); continue; }
        for (c[0] = b->lo[0]; c[0] <= b->hi[0]; c[0]++) for (c[1] = b->lo[1]; c[1] <= b->hi[1]; c[1]++) for (c[2] = b->lo[2]; c[2] <= b->hi[2]; c[2]++)
            for (j = 0; j < 3; j++) s[j] += u->sum[c[0] << 10 | c[1] << 5 | c[2]][j];
        add_color(t, (DWORD)((s[0] + b->count / 2) / b->count) << 16 | (DWORD)((s[1] + b->count / 2) / b->count) << 8 | (DWORD)((s[2] + b->count / 2) / b->count));
    }
    HeapFree(GetProcessHeap(), 0, u);
    return TRUE;
}
/* one entry for each point; what an entry differs from the point goes to the points beside and below (Floyd and Steinberg), but
 * points whose color is in the palette stay clean */
static BOOL dither(const PIC *p, const COLORS *t, BYTE *out, BOOL spread, int limit)
{
    WORD *near_ = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 32768 * sizeof(WORD)); int size = (p->w + 2) * 3, i, k;
    int *err = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 2 * size * sizeof(int)), *cur = err, *below = err + size, *swap; UINT x, y;
    if (!near_ || !err) { if (near_) HeapFree(GetProcessHeap(), 0, near_); if (err) HeapFree(GetProcessHeap(), 0, err); return FALSE; }
    for (y = 0; y < p->h; y++) {
        const BYTE *q = row(p, y);
        memset(below, 0, size * sizeof(int));
        for (x = 0; x < p->w; x++, q += 4, out++) {
            int v[3], at, *e = cur + 3 * (x + 1), *f = below + 3 * (x + 1); DWORD cell;
            if (p->alpha && t->clear >= 0 && q[3] < limit) { *out = (BYTE)t->clear; continue; }
            if ((at = color(t, RGB24(q))) >= 0) { *out = (BYTE)at; continue; }
            for (i = 0; i < 3; i++) { v[i] = q[2 - i] + e[i] / 16; if (v[i] < 0) v[i] = 0; if (v[i] > 255) v[i] = 255; }
            cell = CELL(v[0], v[1], v[2]);
            if (!near_[cell]) {
                int r = (cell >> 10) * 8 + 4, g = (cell >> 5 & 31) * 8 + 4, b = (cell & 31) * 8 + 4, best = 0x7FFFFFFF;
                for (k = 0; k < t->n; k++) if (k != t->clear) {
                    int dr = r - (int)(t->c[k] >> 16), dg = g - (int)(t->c[k] >> 8 & 255), db = b - (int)(t->c[k] & 255), w = 3 * dr * dr + 6 * dg * dg + db * db;
                    if (w < best) { best = w; near_[cell] = (WORD)(k + 1); }
                }
            }
            *out = (BYTE)(k = near_[cell] - 1);
            if (spread) for (i = 0; i < 3; i++) { int w = v[i] - (int)(t->c[k] >> (16 - 8 * i) & 255); e[3 + i] += 7 * w; f[i - 3] += 3 * w; f[i] += 5 * w; f[i + 3] += w; }
        }
        swap = cur; cur = below; below = swap;
    }
    HeapFree(GetProcessHeap(), 0, near_); HeapFree(GetProcessHeap(), 0, err);
    return TRUE;
}
static void gif(OUT_ *o, const PIC *p, const ColorPalette *own)
{
    COLORS *t = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*t)); BYTE *px = HeapAlloc(GetProcessHeap(), 0, p->w * p->h), *at = px;
    OUT_ z = {0}; UINT x, y; int bits = 1, i; BOOL fits = TRUE, holes = FALSE; DWORD k;
    if (!t || !px || p->w > 65535 || p->h > 65535) { o->err = 1; goto done; }
    t->clear = -1;
    if (own) for (i = 0; i < (int)own->Count && i < 256; i++) {          /* the picture's own palette, in its order */
        DWORD c = own->Entries[i] & 0xFFFFFF;
        if (own->Entries[i] < 0x80000000) { if (t->clear < 0) t->clear = i; t->c[t->n++] = c; }     /* clear: not in the hash, an opaque one may have the same color */
        else if (color(t, c) < 0) add_color(t, c); else t->c[t->n++] = c;
    }
    for (y = 0; y < p->h && fits; y++) { const BYTE *q = row(p, y); for (x = 0; x < p->w && fits; x++, q += 4) if (p->alpha && q[3] < 128) holes = TRUE; else fits = add_color(t, RGB24(q)); }
    if (!fits || (holes && t->clear < 0 && t->n == 256)) {
        for (y = 0; y < p->h && !holes; y++) { const BYTE *q = row(p, y); for (x = 0; x < p->w; x++, q += 4) if (p->alpha && q[3] < 128) { holes = TRUE; break; } }
        memset(t, 0, sizeof(*t)); t->clear = -1;
        if (!cut_colors(p, t, holes ? 255 : 256)) { o->err = 1; goto done; }
    }
    if (holes && t->clear < 0) { t->clear = t->n; t->c[t->n++] = 0; }     /* not in the hash: black stays black */
    if (!dither(p, t, at, TRUE, 128)) { o->err = 1; goto done; }
    while (1 << bits < t->n) bits++;
    put(o, t->clear >= 0 ? "GIF89a" : "GIF87a", 6); le16(o, p->w); le16(o, p->h); p8(o, 0xF0 | (bits - 1)); p8(o, 0); p8(o, 0);
    for (i = 0; i < 1 << bits; i++) { DWORD c = i < t->n ? t->c[i] : 0; p8(o, c >> 16); p8(o, c >> 8); p8(o, c); }
    if (t->clear >= 0) { p8(o, 0x21); p8(o, 0xF9); p8(o, 4); p8(o, 1); le16(o, 0); p8(o, t->clear); p8(o, 0); }
    p8(o, 0x2C); le32(o, 0); le16(o, p->w); le16(o, p->h); p8(o, 0);
    bits = max(bits, 2); p8(o, bits);
    lzw(&z, px, p->w * p->h, bits, 0);
    if (z.err) o->err = 1; else for (k = 0; k < z.len; k += 255) { DWORD n = min(255, z.len - k); p8(o, n); put(o, z.data + k, n); }
    p8(o, 0); p8(o, 0x3B);
done:
    if (t) HeapFree(GetProcessHeap(), 0, t);
    if (px) HeapFree(GetProcessHeap(), 0, px);
    if (z.data) HeapFree(GetProcessHeap(), 0, z.data);
}

/* GdipInitializePalette and GdipBitmapConvertFormat (GDI+ 1.1); Excel 2010 makes the picture of a GIF file with them */
GpStatus kx_optimal_palette(const BitmapData *d, UINT desired, BOOL transparent, ColorPalette *pal)
{
    PIC p = {0}; COLORS *t; UINT x, y; int i, room; BOOL fits = TRUE;
    if (!desired || desired > 256 || (transparent && desired < 2)) return InvalidParameter;
    if (!(t = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*t)))) return OutOfMemory;
    p.w = d->Width; p.h = d->Height; p.px = d->Scan0; p.stride = d->Stride; p.alpha = 1;
    t->clear = -1; room = desired - (transparent != 0);
    for (y = 0; y < p.h && fits; y++) { const BYTE *q = row(&p, y); for (x = 0; x < p.w && fits; x++, q += 4) if (q[3] >= 128) fits = add_color(t, RGB24(q)) && t->n <= room; }
    if (!fits) {
        memset(t, 0, sizeof(*t)); t->clear = -1;
        if (!cut_colors(&p, t, room)) { HeapFree(GetProcessHeap(), 0, t); return OutOfMemory; }
    }
    for (i = 0; i < t->n; i++) pal->Entries[i] = 0xFF000000 | t->c[i];
    if (transparent) pal->Entries[i++] = 0;
    pal->Count = i; pal->Flags = transparent ? PaletteFlagsHasAlpha : 0;
    HeapFree(GetProcessHeap(), 0, t);
    return Ok;
}
/* the palette's index for each point, one byte each; spread = error diffusion, limit = alpha below it takes the clear entry */
GpStatus kx_to_palette(const BitmapData *d, const ColorPalette *pal, BOOL spread, int limit, BYTE *out)
{
    PIC p = {0}; COLORS *t; int i; BOOL ok;
    if (!pal->Count || pal->Count > 256) return InvalidParameter;
    if (!(t = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*t)))) return OutOfMemory;
    p.w = d->Width; p.h = d->Height; p.px = d->Scan0; p.stride = d->Stride; p.alpha = 1; t->clear = -1;
    for (i = 0; i < (int)pal->Count; i++) {
        DWORD c = pal->Entries[i] & 0xFFFFFF;
        if (pal->Entries[i] < 0x80000000) { if (t->clear < 0) t->clear = t->n; t->c[t->n++] = c; }      /* not in the hash */
        else if (color(t, c) < 0) add_color(t, c); else t->c[t->n++] = c;
    }
    ok = (t->n > 1 || t->clear < 0) && dither(&p, t, out, spread, limit);
    HeapFree(GetProcessHeap(), 0, t);
    return ok ? Ok : OutOfMemory;
}

/* ---------------- JPEG (baseline, 4:2:0) ---------------- */
static const BYTE zigzag[64] = { 0,1,8,16,9,2,3,10,17,24,32,25,18,11,4,5,12,19,26,33,40,48,41,34,27,20,13,6,7,14,21,28,
    35,42,49,56,57,50,43,36,29,22,15,23,30,37,44,51,58,59,52,45,38,31,39,46,53,60,61,54,47,55,62,63 };
static const BYTE quant[2][64] = {      /* T.81 tables K.1, K.2 */
    { 16,11,10,16,24,40,51,61, 12,12,14,19,26,58,60,55, 14,13,16,24,40,57,69,56, 14,17,22,29,51,87,80,62,
      18,22,37,56,68,109,103,77, 24,35,55,64,81,104,113,92, 49,64,78,87,103,121,120,101, 72,92,95,98,112,100,103,99 },
    { 17,18,24,47,99,99,99,99, 18,21,26,66,99,99,99,99, 24,26,56,99,99,99,99,99, 47,66,99,99,99,99,99,99,
      99,99,99,99,99,99,99,99, 99,99,99,99,99,99,99,99, 99,99,99,99,99,99,99,99, 99,99,99,99,99,99,99,99 } };
static const BYTE dc_bits[2][16] = { {0,1,5,1,1,1,1,1,1,0,0,0,0,0,0,0}, {0,3,1,1,1,1,1,1,1,1,1,0,0,0,0,0} };     /* tables K.3 to K.6 */
static const BYTE dc_vals[12] = {0,1,2,3,4,5,6,7,8,9,10,11};
static const BYTE ac_bits[2][16] = { {0,2,1,3,3,2,4,3,5,5,4,4,0,0,1,125}, {0,2,1,2,4,4,3,4,7,5,4,4,0,1,2,119} };
static const BYTE ac_vals[2][162] = {
    { 0x01,0x02,0x03,0x00,0x04,0x11,0x05,0x12,0x21,0x31,0x41,0x06,0x13,0x51,0x61,0x07,0x22,0x71,0x14,0x32,0x81,0x91,0xa1,0x08,
      0x23,0x42,0xb1,0xc1,0x15,0x52,0xd1,0xf0,0x24,0x33,0x62,0x72,0x82,0x09,0x0a,0x16,0x17,0x18,0x19,0x1a,0x25,0x26,0x27,0x28,
      0x29,0x2a,0x34,0x35,0x36,0x37,0x38,0x39,0x3a,0x43,0x44,0x45,0x46,0x47,0x48,0x49,0x4a,0x53,0x54,0x55,0x56,0x57,0x58,0x59,
      0x5a,0x63,0x64,0x65,0x66,0x67,0x68,0x69,0x6a,0x73,0x74,0x75,0x76,0x77,0x78,0x79,0x7a,0x83,0x84,0x85,0x86,0x87,0x88,0x89,
      0x8a,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,0xa8,0xa9,0xaa,0xb2,0xb3,0xb4,0xb5,0xb6,
      0xb7,0xb8,0xb9,0xba,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7,0xc8,0xc9,0xca,0xd2,0xd3,0xd4,0xd5,0xd6,0xd7,0xd8,0xd9,0xda,0xe1,0xe2,
      0xe3,0xe4,0xe5,0xe6,0xe7,0xe8,0xe9,0xea,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9,0xfa },
    { 0x00,0x01,0x02,0x03,0x11,0x04,0x05,0x21,0x31,0x06,0x12,0x41,0x51,0x07,0x61,0x71,0x13,0x22,0x32,0x81,0x08,0x14,0x42,0x91,
      0xa1,0xb1,0xc1,0x09,0x23,0x33,0x52,0xf0,0x15,0x62,0x72,0xd1,0x0a,0x16,0x24,0x34,0xe1,0x25,0xf1,0x17,0x18,0x19,0x1a,0x26,
      0x27,0x28,0x29,0x2a,0x35,0x36,0x37,0x38,0x39,0x3a,0x43,0x44,0x45,0x46,0x47,0x48,0x49,0x4a,0x53,0x54,0x55,0x56,0x57,0x58,
      0x59,0x5a,0x63,0x64,0x65,0x66,0x67,0x68,0x69,0x6a,0x73,0x74,0x75,0x76,0x77,0x78,0x79,0x7a,0x82,0x83,0x84,0x85,0x86,0x87,
      0x88,0x89,0x8a,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,0xa8,0xa9,0xaa,0xb2,0xb3,0xb4,
      0xb5,0xb6,0xb7,0xb8,0xb9,0xba,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7,0xc8,0xc9,0xca,0xd2,0xd3,0xd4,0xd5,0xd6,0xd7,0xd8,0xd9,0xda,
      0xe2,0xe3,0xe4,0xe5,0xe6,0xe7,0xe8,0xe9,0xea,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9,0xfa } };
typedef struct { WORD code[256]; BYTE len[256]; } HT;
typedef struct { BYTE q[2][64]; HT dc[2], ac[2]; float cosine[8][8]; } JPG;

static void codes(HT *t, const BYTE *bits, const BYTE *vals)
{
    int l, i; WORD c = 0;
    memset(t, 0, sizeof(*t));
    for (l = 0; l < 16; l++, c <<= 1) for (i = 0; i < bits[l]; i++) { t->code[*vals] = c++; t->len[*vals++] = l + 1; }
}
static void jbits(OUT_ *o, DWORD v, int n)
{
    o->bits = (o->bits << n) | (v & ((1UL << n) - 1)); o->nbits += n;
    while (o->nbits >= 8) { BYTE b = (BYTE)(o->bits >> (o->nbits - 8)); p8(o, b); if (b == 0xFF) p8(o, 0); o->nbits -= 8; }
}
static int category(int v) { int n = 0; if (v < 0) v = -v; while (v) { n++; v >>= 1; } return n; }
static void block(OUT_ *o, const JPG *j, const float *s, int stride, int t, int *dc)
{
    float tmp[8][8]; int z[64], i, k, u, v, run = 0, n;
    for (i = 0; i < 8; i++) for (u = 0; u < 8; u++) { float a = 0; for (k = 0; k < 8; k++) a += s[i * stride + k] * j->cosine[u][k]; tmp[i][u] = a; }
    for (i = 0; i < 64; i++) {
        float a = 0; int q = j->q[t][i];
        v = zigzag[i] >> 3; u = zigzag[i] & 7;
        for (k = 0; k < 8; k++) a += tmp[k][u] * j->cosine[v][k];
        z[i] = a < 0 ? -(int)(-a / q + 0.5f) : (int)(a / q + 0.5f);
    }
    k = z[0] - *dc; *dc = z[0]; n = category(k);
    jbits(o, j->dc[t].code[n], j->dc[t].len[n]); if (n) jbits(o, k < 0 ? k - 1 : k, n);
    for (i = 1; i < 64; i++) {
        if (!z[i]) { run++; continue; }
        for (; run > 15; run -= 16) jbits(o, j->ac[t].code[0xF0], j->ac[t].len[0xF0]);
        n = category(z[i]); jbits(o, j->ac[t].code[run << 4 | n], j->ac[t].len[run << 4 | n]); jbits(o, z[i] < 0 ? z[i] - 1 : z[i], n); run = 0;
    }
    if (run) jbits(o, j->ac[t].code[0], j->ac[t].len[0]);
}
static void jpeg(OUT_ *o, const PIC *p, int quality)
{
    JPG *j = HeapAlloc(GetProcessHeap(), 0, sizeof(*j)); int i, t, x, y, dc[3] = {0}; UINT mx, my;
    float yy[256], cb[64], cr[64];
    if (!j || p->w > 65535 || p->h > 65535) { o->err = 1; goto done; }
    quality = quality < 1 ? 1 : quality > 100 ? 100 : quality;
    i = quality < 50 ? 5000 / quality : 200 - 2 * quality;
    for (t = 0; t < 2; t++) for (x = 0; x < 64; x++) { y = (quant[t][zigzag[x]] * i + 50) / 100; j->q[t][x] = y < 1 ? 1 : y > 255 ? 255 : y; }
    for (t = 0; t < 2; t++) { codes(&j->dc[t], dc_bits[t], dc_vals); codes(&j->ac[t], ac_bits[t], ac_vals[t]); }
    for (y = 0; y < 8; y++) for (x = 0; x < 8; x++) j->cosine[y][x] = (float)(cos((2 * x + 1) * y * 3.14159265358979 / 16) * (y ? 0.5 : 0.353553390593274));
    be16(o, 0xFFD8); be16(o, 0xFFE0); be16(o, 16); put(o, "JFIF\0\1\1\1", 8);
    be16(o, (DWORD)(p->dpix + 0.5f)); be16(o, (DWORD)(p->dpiy + 0.5f)); be16(o, 0);
    for (t = 0; t < 2; t++) { be16(o, 0xFFDB); be16(o, 67); p8(o, t); put(o, j->q[t], 64); }
    be16(o, 0xFFC0); be16(o, 17); p8(o, 8); be16(o, p->h); be16(o, p->w); p8(o, 3);
    p8(o, 1); p8(o, 0x22); p8(o, 0); p8(o, 2); p8(o, 0x11); p8(o, 1); p8(o, 3); p8(o, 0x11); p8(o, 1);
    for (t = 0; t < 2; t++) {
        be16(o, 0xFFC4); be16(o, 19 + 12); p8(o, t); put(o, dc_bits[t], 16); put(o, dc_vals, 12);
        be16(o, 0xFFC4); be16(o, 19 + 162); p8(o, 0x10 | t); put(o, ac_bits[t], 16); put(o, ac_vals[t], 162);
    }
    be16(o, 0xFFDA); be16(o, 12); p8(o, 3); p8(o, 1); p8(o, 0); p8(o, 2); p8(o, 0x11); p8(o, 3); p8(o, 0x11); p8(o, 0); p8(o, 63); p8(o, 0);
    for (my = 0; my < p->h && !o->err; my += 16) for (mx = 0; mx < p->w; mx += 16) {
        memset(cb, 0, sizeof(cb)); memset(cr, 0, sizeof(cr));
        for (y = 0; y < 16; y++) {
            const BYTE *s = row(p, min(my + y, p->h - 1));
            for (x = 0; x < 16; x++) {
                const BYTE *q = s + 4 * min(mx + x, p->w - 1); float b = q[0], g = q[1], r = q[2]; int c = (y >> 1) * 8 + (x >> 1);
                yy[y * 16 + x] = 0.299f * r + 0.587f * g + 0.114f * b - 128.0f;
                cb[c] += 0.25f * (-0.168736f * r - 0.331264f * g + 0.5f * b);
                cr[c] += 0.25f * (0.5f * r - 0.418688f * g - 0.081312f * b);
            }
        }
        for (i = 0; i < 4; i++) block(o, j, yy + (i >> 1) * 128 + (i & 1) * 8, 16, 0, &dc[0]);
        block(o, j, cb, 8, 1, &dc[1]); block(o, j, cr, 8, 1, &dc[2]);
    }
    if (o->nbits) jbits(o, 0x7F, 8 - o->nbits);
    be16(o, 0xFFD9);
done:
    if (j) HeapFree(GetProcessHeap(), 0, j);
}

/* the quality a program asked for (0 to 100), or "none" */
int kx_jpeg_quality(const EncoderParameters *params, int none)
{
    static const GUID quality_param = { 0x1D5BE4B5, 0xFA4A, 0x452D, { 0x9C, 0xDD, 0x5D, 0xB3, 0x51, 0x05, 0xE7, 0xEB } };
    UINT i;
    if (params) for (i = 0; i < params->Count; i++) {
        const EncoderParameter *e = &params->Parameter[i];
        if (IsEqualGUID(&e->Guid, &quality_param) && e->Type == EncoderParameterValueTypeLong && e->NumberOfValues && e->Value)
            return (int)min(*(const ULONG *)e->Value, 100UL);
    }
    return none;
}

/* the value of a parameter with one number, or "none" */
static DWORD number(const EncoderParameters *params, const GUID *id, DWORD none)
{
    UINT i;
    if (params) for (i = 0; i < params->Count; i++) {
        const EncoderParameter *e = &params->Parameter[i];
        if (IsEqualGUID(&e->Guid, id) && e->Type == EncoderParameterValueTypeLong && e->NumberOfValues && e->Value) return *(const ULONG *)e->Value;
    }
    return none;
}

/* a TIFF file that takes more pictures (GdipSaveAdd). "start" = the stream's place of the file's first byte */
typedef struct { IStream *stream; ULARGE_INTEGER start; DWORD len, link; } PAGES;

static HRESULT write_at(IStream *stream, ULONGLONG at, const void *data, DWORD n)
{
    LARGE_INTEGER to; ULONG done = 0; HRESULT hr;
    to.QuadPart = at;
    if (FAILED(hr = IStream_Seek(stream, to, STREAM_SEEK_SET, NULL))) return hr;
    if (FAILED(hr = IStream_Write(stream, data, n, &done))) return hr;
    return done == n ? S_OK : E_FAIL;
}

/* "type": 'B', 'P', 'T', 'J' or 'G'. "pages" = NULL, or where to keep the state of a file with several pictures; when it is set
 * already the picture is added to that file. */
static GpStatus encode(GpImage *image, IStream *stream, int type, const EncoderParameters *params, void **pages, PAGES *add)
{
    static const GUID compression = { 0xE09D739D, 0xCCD4, 0x44EE, { 0x8E, 0xBA, 0x3F, 0xBF, 0x8B, 0xE4, 0xFC, 0x58 } };
    OUT_ o = {0}; PIC p; BitmapData bd; GpRect rc; PixelFormat fmt; GpStatus st; ULONG done; int quality = kx_jpeg_quality(params, 75);
    DWORD how = number(params, &compression, EncoderValueCompressionLZW), link = 0; struct { ColorPalette p; ARGB more[255]; } own;

    if ((st = GdipGetImageWidth(image, &p.w)) != Ok || (st = GdipGetImageHeight(image, &p.h)) != Ok ||
        (st = GdipGetImagePixelFormat(image, &fmt)) != Ok) return st;
    if (!p.w || !p.h || p.w > 0x7FFFFFFF / 4 / p.h) return InvalidParameter;
    if (type == 'T') {                           /* as Microsoft's: LZW by default; the fax kinds are for 1-bit pictures, which are written with LZW here */
        if (how < EncoderValueCompressionLZW || how > EncoderValueCompressionNone) return InvalidParameter;
        if (how != EncoderValueCompressionLZW && how != EncoderValueCompressionNone) { if (fmt != PixelFormat1bppIndexed) return InvalidParameter; how = EncoderValueCompressionLZW; }
    }
    if (GdipGetImageHorizontalResolution(image, &p.dpix) != Ok || !(p.dpix >= 1.0f && p.dpix < 65535.0f)) p.dpix = 96.0f;
    if (GdipGetImageVerticalResolution(image, &p.dpiy) != Ok || !(p.dpiy >= 1.0f && p.dpiy < 65535.0f)) p.dpiy = 96.0f;
    p.alpha = (fmt & PixelFormatAlpha) != 0;
    if ((fmt & PixelFormatIndexed) && type == 'G') {
        UINT i;
        if (GdipGetImagePalette(image, &own.p, sizeof(own)) != Ok) own.p.Count = 0;
        for (i = 0; i < own.p.Count; i++) if (own.p.Entries[i] < 0x80000000) p.alpha = 1;
    }
    rc.X = rc.Y = 0; rc.Width = p.w; rc.Height = p.h;
    if ((st = GdipBitmapLockBits((GpBitmap *)image, &rc, ImageLockModeRead, PixelFormat32bppARGB, &bd)) != Ok) return st;
    p.px = bd.Scan0; p.stride = bd.Stride;
    if (type == 'B') bmp(&o, &p); else if (type == 'P') png(&o, &p); else if (type == 'T') link = tiff(&o, &p, how, add ? add->len : 0);
    else if (type == 'G') gif(&o, &p, (fmt & PixelFormatIndexed) && own.p.Count ? &own.p : NULL); else jpeg(&o, &p, quality);
    GdipBitmapUnlockBits((GpBitmap *)image, &bd);
    if (o.err) st = OutOfMemory;
    else if (add) {
        DWORD ifd = o.bits;
        if (o.len > 0xFFFFFFFE - add->len || FAILED(write_at(stream, add->start.QuadPart + add->len, o.data, o.len)) ||
            FAILED(write_at(stream, add->start.QuadPart + add->link, &ifd, 4))) st = Win32Error;
        else { add->len += (o.len + 1) & ~1; add->link = link; }
    } else {
        PAGES *n = pages ? HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*n)) : NULL; LARGE_INTEGER zero;
        zero.QuadPart = 0;
        if (n && FAILED(IStream_Seek(stream, zero, STREAM_SEEK_CUR, &n->start))) { HeapFree(GetProcessHeap(), 0, n); n = NULL; }
        if (FAILED(IStream_Write(stream, o.data, o.len, &done)) || done != o.len) { st = Win32Error; if (n) HeapFree(GetProcessHeap(), 0, n); }
        else if (n) { n->stream = stream; IStream_AddRef(stream); n->len = (o.len + 1) & ~1; n->link = link; *pages = n; }
    }
    if (o.data) HeapFree(GetProcessHeap(), 0, o.data);
    return st;
}
GpStatus kx_encode_fallback(GpImage *image, IStream *stream, int type, const EncoderParameters *params, void **pages)
{
    if (type != 'B' && type != 'P' && type != 'T' && type != 'J' && type != 'G') return NotImplemented;
    return encode(image, stream, type, params, type == 'T' ? pages : NULL, NULL);
}
GpStatus kx_encode_add(void *pages, GpImage *image, const EncoderParameters *params)
{
    PAGES *p = pages;
    return encode(image, p->stream, 'T', params, NULL, p);
}
GpStatus kx_encode_end(void *pages)
{
    PAGES *p = pages; LARGE_INTEGER to; HRESULT hr;
    to.QuadPart = p->start.QuadPart + p->len;    /* behind the file, where a writer would be */
    IStream_Seek(p->stream, to, STREAM_SEEK_SET, NULL);
    hr = IStream_Commit(p->stream, STGC_DEFAULT);
    IStream_Release(p->stream); HeapFree(GetProcessHeap(), 0, p);
    return FAILED(hr) && hr != E_NOTIMPL ? Win32Error : Ok;
}
