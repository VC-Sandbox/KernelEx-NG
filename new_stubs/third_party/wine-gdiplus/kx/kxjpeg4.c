/* kxjpeg4.c - KernelEx-NG (build NEXT): JPEG files with four inks (CMYK and YCCK, as Photoshop writes them).
 * OLEAUT32's decoder takes them for something else: a black or red picture. Own code, from ITU-T T.81 (baseline and progressive, Huffman);
 * the segments were checked by jpeg_sane (kxdecode.c) before. The way from ink to light is a small model of its own, fitted to what
 * Microsoft's GDI+ 5.2 shows for 6561 mixtures (greatest difference 2 of 255). GPL-2.0 like the rest of KernelEx-NG. */
#include <windows.h>
typedef struct { BYTE count[17], sym[256]; } HT;
typedef struct { UINT id, h, v, q, across, down, wide; int pred; short *co; WORD qt[64]; BOOL seen; BYTE dc, ac, *out; } COMP;
typedef struct { const BYTE *p, *e; DWORD bits; int have, over; } BITS;
static const BYTE zig[64] = { 0,1,8,16,9,2,3,10,17,24,32,25,18,11,4,5,12,19,26,33,40,48,41,34,27,20,13,6,7,14,21,28,35,42,49,56,57,50,43,36,29,22,15,23,
    30,37,44,51,58,59,52,45,38,31,39,46,53,60,61,54,47,55,62,63 };
static void *get(SIZE_T n) { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n); }
static void drop(void *p) { if (p) HeapFree(GetProcessHeap(), 0, p); }
static int bit(BITS *b)
{
    if (!b->have) {
        if (b->p >= b->e || (b->p[0] == 0xFF && (b->p + 1 >= b->e || b->p[1]))) { b->over++; return 0; }      /* a marker: zeros from here on */
        b->bits = *b->p; b->p += b->bits == 0xFF ? 2 : 1; b->have = 8;
    }
    b->have--;
    return b->bits >> b->have & 1;
}
static int bits(BITS *b, int n) { int v = 0; while (n--) v = v << 1 | bit(b); return v; }
static int number(BITS *b, int n) { int v = bits(b, n); return n && v < 1 << (n - 1) ? v - (1 << n) + 1 : v; }
static int symbol(BITS *b, const HT *t)
{
    int code = 0, first = 0, at = 0, i;
    for (i = 1; i <= 16; i++) {
        code |= bit(b);
        if (code - first < t->count[i]) return t->sym[at + code - first];
        at += t->count[i]; first = (first + t->count[i]) << 1; code <<= 1;
    }
    b->over++; return 0;
}
static void block(BITS *b, short *co, COMP *c, const HT *dc, const HT *ac, int from, int to, int again, int low, int *run, BOOL prog)
{
    int k = from, s, r;
    if (!k) {
        if (again) { if (bit(b)) co[0] |= 1 << low; }
        else { c->pred += number(b, symbol(b, dc) & 15); co[0] = (short)(c->pred * (1 << low)); }
        k = 1;
    }
    if (!again) {
        if (*run) { --*run; return; }
        for (; k <= to; k++) {
            s = symbol(b, ac); r = s >> 4; s &= 15;
            if (!s) {
                if (r == 15) { k += 15; continue; }
                if (prog) *run = (1 << r) - 1 + bits(b, r);
                return;
            }
            k += r; r = number(b, s);
            if (k <= to) co[zig[k]] = (short)(r * (1 << low));
        }
        return;
    }
    if (!*run) for (; k <= to; k++) {                                            /* one more bit of numbers that are known */
        int skip, put = 0;
        s = symbol(b, ac); skip = s >> 4; s &= 15;
        if (s) put = bit(b) ? 1 << low : -(1 << low);
        else if (skip < 15) { *run = (1 << skip) + bits(b, skip); break; }
        for (; k <= to; k++) {
            short *q = &co[zig[k]];
            if (*q) { if (bit(b) && !(*q & 1 << low)) *q += *q > 0 ? 1 << low : -(1 << low); }
            else if (!skip--) { if (put) *q = (short)put; break; }
        }
        if (b->over > 64) return;
    }
    if (*run) {
        for (; k <= to; k++) { short *q = &co[zig[k]]; if (*q && bit(b) && !(*q & 1 << low)) *q += *q > 0 ? 1 << low : -(1 << low); }
        --*run;
    }
}
/* cos(k * pi / 16) * 4096 */
static void wave(const int *in, int step, int *o)
{
    int a = (in[0] + in[4 * step]) * 2896, b = (in[0] - in[4 * step]) * 2896, c = in[2 * step] * 3784 + in[6 * step] * 1567, d = in[2 * step] * 1567 - in[6 * step] * 3784;
    int x = in[step], y = in[3 * step], z = in[5 * step], w = in[7 * step], e[4], f[4], i;
    e[0] = a + c; e[1] = b + d; e[2] = b - d; e[3] = a - c;
    f[0] = x * 4017 + y * 3406 + z * 2276 + w * 799; f[1] = x * 3406 - y * 799 - z * 4017 - w * 2276;
    f[2] = x * 2276 - y * 4017 + z * 799 + w * 3406; f[3] = x * 799 - y * 2276 + z * 3406 - w * 4017;
    for (i = 0; i < 4; i++) { o[i] = e[i] + f[i]; o[7 - i] = e[i] - f[i]; }
}
static int in(int v, int lo, int hi) { return v < lo ? lo : v > hi ? hi : v; }
static void picture(const short *co, const WORD *qt, BYTE *out, UINT stride)
{
    int t[64], o[8], m[64], x, y;
    for (x = 0; x < 64; x++) t[x] = in(co[x] * (int)qt[x], -16384, 16383);
    for (x = 0; x < 8; x++) { wave(t + x, 8, o); for (y = 0; y < 8; y++) m[y * 8 + x] = in((o[y] + 512) >> 10, -65536, 65535); }
    for (y = 0; y < 8; y++) { wave(m + y * 8, 1, o); for (x = 0; x < 8; x++) out[y * stride + x] = (BYTE)in(((o[x] + (1 << 15)) >> 16) + 128, 0, 255); }
}
/* the light through each ink at three quarters of it (the curve bends there), and of the eight mixtures of full inks */
static const WORD bend[3][4] = { { 2474, 1556, 2478, 2687 }, { 2810, 2249, 1884, 2687 }, { 143, 2806, 2302, 2687 } };      /* of 4096: C M Y K for R, G, B */
static const BYTE full[3][8] = { { 253, 0, 205, 0, 253, 0, 206, 0 }, { 253, 151, 0, 0, 242, 145, 0, 0 }, { 253, 241, 110, 105, 27, 26, 12, 11 } };
static DWORD ink(int c, int m, int y, int k, const WORD (*a)[4][256])
{
    DWORD px = 0xFF; int i;
    for (i = 0; i < 3; i++) {
        const BYTE *f = full[i]; int C = a[i][0][c], M = a[i][1][m], Y = a[i][2][y], p, q, r, s;
        p = f[0] * 4096 + (f[1] - f[0]) * C; q = f[2] * 4096 + (f[3] - f[2]) * C; r = f[4] * 4096 + (f[5] - f[4]) * C; s = f[6] * 4096 + (f[7] - f[6]) * C;
        p += ((q - p) >> 8) * M >> 4; r += ((s - r) >> 8) * M >> 4; p += ((r - p) >> 8) * Y >> 4;
        px = px << 8 | (DWORD)in(((p >> 8) * (4096 - a[i][3][k]) + 32768) >> 16, 0, 255);
    }
    return px;
}
/* one line of an ink at the picture's size. An ink with half the points is drawn out between its neighbours, three parts to one;
 * half the lines alone are just repeated (Microsoft's does the same) */
static void line(const COMP *c, UINT y, UINT w, UINT h, UINT hm, UINT vm, BYTE *o)
{
    UINT stride = c->wide * 8, cw = (w * c->h + hm - 1) / hm, ch = (h * c->v + vm - 1) / vm, at = y * c->v / vm, other = at, x, i, j; const BYTE *a, *b;
    if (vm == 2 * c->v && hm == 2 * c->h) other = y & 1 ? min(at + 1, ch - 1) : at ? at - 1 : 0;
    a = c->out + (SIZE_T)at * stride; b = c->out + (SIZE_T)other * stride;
    for (x = 0; x < w; x++) {
        i = j = x * c->h / hm;
        if (hm == 2 * c->h) j = x & 1 ? min(i + 1, cw - 1) : i ? i - 1 : 0;
        o[x] = (BYTE)((3 * (3 * a[i] + b[i]) + 3 * a[j] + b[j] + (x & 1 ? 7 : 8)) >> 4);
    }
}
/* the file up to where it is in order -> pixels (HeapFree), opaque; FALSE: not such a file, or no memory */
BOOL kx_jpeg4(const BYTE *d, SIZE_T n, UINT *width, UINT *height, DWORD **px)
{
    COMP c[4]; HT *t = NULL; WORD qt[4][64], (*a)[4][256] = NULL; UINT i, j, k, x, y, w = 0, h = 0, hm = 1, vm = 1, across = 0, down = 0, every = 0, coded = 0; BOOL prog = FALSE, ok = FALSE; int way = 0; BYTE *lines = NULL;
    SIZE_T at = 2; ULONGLONG total = 0; DWORD *out = NULL;
    memset(c, 0, sizeof(c)); memset(qt, 0, sizeof(qt));
    if (!(t = (HT *)get(8 * sizeof(HT)))) return FALSE;
    while (at + 4 <= n) {
        const BYTE *q; UINT len; BYTE m;
        if (d[at] != 0xFF) break;
        while (at < n && d[at] == 0xFF) at++;
        if (at >= n) break;
        m = d[at++];
        if (m == 0xD9) break;
        if (m == 1 || (m >= 0xD0 && m <= 0xD7)) continue;
        if (n - at < 2) break;
        q = d + at; len = (UINT)q[0] << 8 | q[1];
        if (len < 2 || len > n - at) break;
        if (m == 0xDB) {
            for (i = 2; i + 65 <= len; ) {
                BYTE p = q[i++]; if (p >> 4 && i + 128 > len) break;
                for (j = 0; j < 64; j++) if (p >> 4) { qt[p & 3][zig[j]] = (WORD)(q[i] << 8 | q[i + 1]); i += 2; } else qt[p & 3][zig[j]] = q[i++];
            }
        } else if (m == 0xC4) {
            for (i = 2; i + 17 <= len; ) {
                HT *z = &t[(q[i] >> 4 & 1) * 4 + (q[i] & 3)];
                for (j = 1, k = 0; j <= 16; j++) k += z->count[j] = q[i + j];
                i += 17; if (k > 256 || k > len - i) goto end;
                memcpy(z->sym, q + i, k); i += k;
            }
        } else if (m == 0xDD) { if (len >= 4) every = (UINT)q[2] << 8 | q[3]; }
        else if (m == 0xEE) { if (len >= 14 && !memcmp(q + 2, "Adobe", 5)) way = q[13]; }
        else if (m >= 0xC0 && m <= 0xC2) {
            if (w || len != 20 || q[7] != 4) goto end;
            prog = m == 0xC2; h = (UINT)q[3] << 8 | q[4]; w = (UINT)q[5] << 8 | q[6];
            if (!w || !h) goto end;
            for (i = 0; i < 4; i++) {
                c[i].id = q[8 + 3 * i]; c[i].h = q[9 + 3 * i] >> 4; c[i].v = q[9 + 3 * i] & 15; c[i].q = q[10 + 3 * i] & 3;
                if (!c[i].h || !c[i].v || c[i].h > 4 || c[i].v > 4) goto end;
                hm = max(hm, c[i].h); vm = max(vm, c[i].v);
            }
            across = (w + 8 * hm - 1) / (8 * hm); down = (h + 8 * vm - 1) / (8 * vm);
            for (i = 0; i < 4; i++) total += (ULONGLONG)across * c[i].h * down * c[i].v;
            if (total > 0x1000000 || total / 128 > n) goto end;                  /* a block takes a bit at least: a small file cannot claim gigabytes */
            for (i = 0; i < 4; i++) {
                c[i].wide = across * c[i].h; c[i].across = ((w * c[i].h + hm - 1) / hm + 7) / 8; c[i].down = ((h * c[i].v + vm - 1) / vm + 7) / 8;
                if (!(c[i].co = (short *)get((SIZE_T)c[i].wide * down * c[i].v * 128))) goto end;
            }
        } else if (m == 0xDA) {
            COMP *s[4]; UINT ns = q[2], units, left = every; int from, to, again, low, run = 0; BITS b;
            if (!w || !ns || ns > 4 || len != 6 + 2 * ns) break;
            for (i = 0; i < ns; i++) {
                for (k = 0; k < 4 && c[k].id != q[3 + 2 * i]; k++) ;
                if (k == 4) goto show;
                s[i] = &c[k]; s[i]->dc = q[4 + 2 * i] >> 4 & 3; s[i]->ac = q[4 + 2 * i] & 3; s[i]->pred = 0;
                if (!s[i]->seen) { memcpy(s[i]->qt, qt[s[i]->q], 128); s[i]->seen = TRUE; coded++; }
            }
            from = 0; to = 63; again = low = 0;
            if (prog) { from = q[len - 3]; to = q[len - 2]; again = q[len - 1] >> 4; low = q[len - 1] & 15; if (to > 63 || from > to || low > 13) break; }
            memset(&b, 0, sizeof(b)); b.p = q + len; b.e = d + n;
            units = ns == 1 ? s[0]->across * s[0]->down : across * down;
            for (i = 0; i < units && b.over <= 64; i++) {
                if (every && !left--) {
                    left = every - 1; b.have = b.over = run = 0; for (k = 0; k < ns; k++) s[k]->pred = 0;
                    while (b.p + 1 < b.e && !(b.p[0] == 0xFF && b.p[1] && b.p[1] != 0xFF)) b.p++;
                    if (b.p + 1 >= b.e || b.p[1] < 0xD0 || b.p[1] > 0xD7) break;
                    b.p += 2;
                }
                if (ns == 1) block(&b, s[0]->co + (SIZE_T)64 * (i / s[0]->across * s[0]->wide + i % s[0]->across), s[0], &t[s[0]->dc], &t[4 + s[0]->ac], from, to, again, low, &run, prog);
                else for (k = 0; k < ns; k++) for (y = 0; y < s[k]->v; y++) for (x = 0; x < s[k]->h; x++)
                    block(&b, s[k]->co + (SIZE_T)64 * ((i / across * s[k]->v + y) * s[k]->wide + i % across * s[k]->h + x), s[k], &t[s[k]->dc], &t[4 + s[k]->ac], from, to, again, low, &run, prog);
            }
            for (at = b.p - d; at + 1 < n && !(d[at] == 0xFF && d[at + 1] && d[at + 1] != 0xFF && (d[at + 1] < 0xD0 || d[at + 1] > 0xD7)); at++) ;
            continue;
        }
        at += len;
    }
show:
    if (!w || !coded || !(a = get(3 * sizeof(*a))) || !(out = (DWORD *)get((SIZE_T)w * h * 4)) || !(lines = (BYTE *)get(4 * w))) goto end;
    for (i = 0; i < 4; i++) {
        COMP *s = &c[i];
        if (!(s->out = (BYTE *)get((SIZE_T)s->wide * down * s->v * 64))) goto end;
        for (y = 0; y < down * s->v; y++) for (x = 0; x < s->wide; x++) picture(s->co + (SIZE_T)64 * (y * s->wide + x), s->qt, s->out + (SIZE_T)y * 8 * s->wide * 8 + x * 8, s->wide * 8);
        drop(s->co); s->co = NULL;
        for (j = 0; j < 3; j++) for (k = 0; k < 256; k++)
            a[j][i][k] = (WORD)(4 * k <= 765 ? (bend[j][i] * 4 * k + 382) / 765 : bend[j][i] + ((4096 - bend[j][i]) * (4 * k - 765) + 127) / 255);
    }
    for (y = 0; y < h; y++) {
        DWORD *o = out + (SIZE_T)y * w, last = 0, lastpx = 0; BOOL first = TRUE;
        for (i = 0; i < 4; i++) line(&c[i], y, w, h, hm, vm, lines + i * w);
        for (x = 0; x < w; x++) {
            int v[4]; DWORD key;
            for (i = 0; i < 4; i++) v[i] = lines[i * w + x];
            key = (DWORD)v[0] << 24 | v[1] << 16 | v[2] << 8 | v[3];
            if (first || key != last) {
                last = key; first = FALSE;
                if (way) {                                                       /* YCCK: red, green and blue are the amounts of ink */
                    int Y = v[0] * 65536 + 32768, B = v[1] - 128, R = v[2] - 128;
                    v[0] = in((Y + 91881 * R) >> 16, 0, 255); v[1] = in((Y - 22554 * B - 46802 * R) >> 16, 0, 255); v[2] = in((Y + 116130 * B) >> 16, 0, 255);
                } else for (i = 0; i < 3; i++) v[i] = 255 - v[i];                /* the file holds the light, not the ink */
                lastpx = ink(v[0], v[1], v[2], 255 - v[3], (const WORD (*)[4][256])a);
            }
            o[x] = lastpx;
        }
    }
    ok = TRUE; *width = w; *height = h; *px = out;
end:
    if (!ok) drop(out);
    for (i = 0; i < 4; i++) { drop(c[i].co); drop(c[i].out); }
    drop(a); drop(t); drop(lines);
    return ok;
}
