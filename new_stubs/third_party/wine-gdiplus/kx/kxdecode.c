/* kxdecode.c - KernelEx-NG: PNG and BMP for Wine's gdiplus when Windows has no Windows Imaging Component (WIC).
 * Wine's gdiplus decodes every image format through WIC (windowscodecs.dll), which Windows 98 does not have unless the
 * user installs Microsoft's WIC package. These decoders are KernelEx-NG's own (stubs/gdiplus.c, build 125: written from
 * the PNG and zlib (RFC 1950/1951) specifications; BMP through Windows 98's own LoadImage), so WiX Burn setups (their
 * PNG logo) and other programs that only load PNG/BMP work without WIC. GPL-2.0 like the rest of KernelEx-NG. */
#include <windows.h>
#include <objidl.h>
#include "gdiplus.h"
#include <olectl.h>
#define IMG_MAGIC 0x4B58494DUL   /* "MIXK" */
typedef struct { DWORD magic; UINT w, h; DWORD *px; } KIMG;   /* px: w*h premultiplied BGRA, top row first */

static void *zalloc(SIZE_T n) { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n); }
static void zfree(void *p) { if (p) HeapFree(GetProcessHeap(), 0, p); }
static void cpy(void *d, const void *s, SIZE_T n) { BYTE *a = (BYTE *)d; const BYTE *b = (const BYTE *)s; while (n--) *a++ = *b++; }

/* ---------------- inflate (RFC 1951) ---------------- */
typedef struct { const BYTE *in; SIZE_T inlen, inpos; DWORD bitbuf; int bitcnt; BYTE *out; SIZE_T outlen, outpos; int err; } INF;
static int getbit(INF *s)
{
    if (!s->bitcnt) { if (s->inpos >= s->inlen) { s->err = 1; return 0; } s->bitbuf = s->in[s->inpos++]; s->bitcnt = 8; }
    { int b = s->bitbuf & 1; s->bitbuf >>= 1; s->bitcnt--; return b; }
}
static DWORD getbits(INF *s, int n) { DWORD v = 0; int i; for (i = 0; i < n; i++) v |= (DWORD)getbit(s) << i; return v; }
typedef struct { short count[16]; short sym[320]; } HUFF;
static int build(HUFF *h, const BYTE *len, int n)
{
    short offs[16]; int i;
    for (i = 0; i < 16; i++) h->count[i] = 0;
    for (i = 0; i < n; i++) h->count[len[i]]++;
    h->count[0] = 0; offs[1] = 0;
    for (i = 1; i < 15; i++) offs[i + 1] = offs[i] + h->count[i];
    for (i = 0; i < n; i++) if (len[i]) h->sym[offs[len[i]]++] = (short)i;
    return 0;
}
static int decode(INF *s, const HUFF *h)
{
    int code = 0, first = 0, index = 0, len;
    for (len = 1; len < 16; len++) {
        int c;
        code |= getbit(s); c = h->count[len];
        if (code - c < first) return h->sym[index + (code - first)];
        index += c; first += c; first <<= 1; code <<= 1;
        if (s->err) return -1;
    }
    s->err = 1; return -1;
}
static void put(INF *s, BYTE b) { if (s->outpos < s->outlen) s->out[s->outpos++] = b; else s->err = 2; }
static const short lbase[29] = {3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258};
static const short lext[29] = {0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0};
static const short dbase[30] = {1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577};
static const short dext[30] = {0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13};
static void codes(INF *s, const HUFF *lc, const HUFF *dc)
{
    for (;;) {
        int sym = decode(s, lc);
        if (s->err || sym < 0) { s->err = 1; return; }
        if (sym < 256) put(s, (BYTE)sym);
        else if (sym == 256) return;
        else {
            int len, d; SIZE_T dist;
            sym -= 257; if (sym >= 29) { s->err = 1; return; }
            len = lbase[sym] + (int)getbits(s, lext[sym]);
            d = decode(s, dc); if (d < 0 || d >= 30) { s->err = 1; return; }
            dist = (SIZE_T)dbase[d] + getbits(s, dext[d]);
            if (dist > s->outpos) { s->err = 1; return; }
            while (len--) { put(s, s->out[s->outpos - dist]); if (s->err) return; }
        }
    }
}
static int inflate_raw(INF *s)
{
    int last;
    do {
        int type;
        last = getbit(s); type = (int)getbits(s, 2);
        if (s->err) return -1;
        if (type == 0) {
            unsigned len;
            s->bitcnt = 0;
            if (s->inpos + 4 > s->inlen) return -1;
            len = s->in[s->inpos] | (s->in[s->inpos + 1] << 8); s->inpos += 4;
            if (s->inpos + len > s->inlen) return -1;
            while (len--) put(s, s->in[s->inpos++]);
        } else if (type == 1 || type == 2) {
            HUFF lc, dc; BYTE lens[320]; int i;
            if (type == 1) {
                for (i = 0; i < 144; i++) lens[i] = 8;
                for (; i < 256; i++) lens[i] = 9;
                for (; i < 280; i++) lens[i] = 7;
                for (; i < 288; i++) lens[i] = 8;
                build(&lc, lens, 288);
                for (i = 0; i < 30; i++) lens[i] = 5;
                build(&dc, lens, 30);
            } else {
                static const BYTE ord[19] = {16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};
                int nlen = (int)getbits(s, 5) + 257, ndist = (int)getbits(s, 5) + 1, ncode = (int)getbits(s, 4) + 4, idx = 0;
                HUFF cc;
                if (nlen > 286 || ndist > 30) return -1;
                for (i = 0; i < 19; i++) lens[i] = 0;
                for (i = 0; i < ncode; i++) lens[ord[i]] = (BYTE)getbits(s, 3);
                build(&cc, lens, 19);
                while (idx < nlen + ndist) {
                    int sym = decode(s, &cc), rep = 0; BYTE v = 0;
                    if (sym < 0 || s->err) return -1;
                    if (sym < 16) { lens[idx++] = (BYTE)sym; continue; }
                    if (sym == 16) { if (!idx) return -1; v = lens[idx - 1]; rep = 3 + (int)getbits(s, 2); }
                    else if (sym == 17) rep = 3 + (int)getbits(s, 3);
                    else rep = 11 + (int)getbits(s, 7);
                    if (idx + rep > nlen + ndist) return -1;
                    while (rep--) lens[idx++] = v;
                }
                build(&lc, lens, nlen);
                build(&dc, lens + nlen, ndist);
            }
            codes(s, &lc, &dc);
        } else return -1;
        if (s->err) return -1;
    } while (!last);
    return 0;
}

BOOL kx_inflate(const BYTE *in, SIZE_T inlen, BYTE *out, SIZE_T outlen, SIZE_T *got)      /* for kxtiff.c */
{
    INF s; int bad;
    s.in = in; s.inlen = inlen; s.inpos = 0; s.bitbuf = 0; s.bitcnt = 0; s.out = out; s.outlen = outlen; s.outpos = 0; s.err = 0;
    bad = inflate_raw(&s); *got = s.outpos;
    return !bad;
}

/* ---------------- PNG ---------------- */
static DWORD be32(const BYTE *p) { return ((DWORD)p[0] << 24) | ((DWORD)p[1] << 16) | ((DWORD)p[2] << 8) | p[3]; }
static int paeth(int a, int b, int c) { int p = a + b - c, pa = p > a ? p - a : a - p, pb = p > b ? p - b : b - p, pc = p > c ? p - c : c - p;
    return (pa <= pb && pa <= pc) ? a : (pb <= pc ? b : c); }
static KIMG *png_decode(const BYTE *d, SIZE_T n)
{
    UINT w = 0, h = 0, depth = 0, ctype = 0, inter = 0, x, y; SIZE_T pos = 8, idlen = 0, stride, need; BYTE *idat = NULL, *raw = NULL;
    BYTE pal[256][4]; int npal = 0, i, bpp, chans; KIMG *img = NULL; INF s;
    for (i = 0; i < 256; i++) { pal[i][0] = pal[i][1] = pal[i][2] = 0; pal[i][3] = 255; }
    if (n < 8 || d[0] != 0x89 || d[1] != 'P' || d[2] != 'N' || d[3] != 'G') return NULL;
    idat = (BYTE *)zalloc(n);
    if (!idat) return NULL;
    while (pos + 12 <= n) {
        DWORD len = be32(d + pos); const BYTE *t = d + pos + 4, *c = d + pos + 8;
        if (len > n - pos - 12) break;
        if (!memcmp(t, "IHDR", 4) && len >= 13) { w = be32(c); h = be32(c + 4); depth = c[8]; ctype = c[9]; inter = c[12]; }
        else if (!memcmp(t, "PLTE", 4)) { npal = (int)(len / 3); if (npal > 256) npal = 256; for (i = 0; i < npal; i++) { pal[i][0] = c[i*3]; pal[i][1] = c[i*3+1]; pal[i][2] = c[i*3+2]; } }
        else if (!memcmp(t, "tRNS", 4) && ctype == 3) { for (i = 0; i < (int)len && i < 256; i++) pal[i][3] = c[i]; }
        else if (!memcmp(t, "IDAT", 4)) { cpy(idat + idlen, c, len); idlen += len; }
        else if (!memcmp(t, "IEND", 4)) break;
        pos += 12 + len;
    }
    chans = ctype == 2 ? 3 : ctype == 4 ? 2 : ctype == 6 ? 4 : 1;
    if (!w || !h || w > 16384 || h > 16384 || inter || idlen < 2 ||
        !(depth == 8 || depth == 16 || (ctype == 3 && depth <= 8) || (ctype == 0 && depth <= 8))) goto out;
    bpp = (int)((chans * depth + 7) / 8);
    stride = ((SIZE_T)w * chans * depth + 7) / 8;
    need = (stride + 1) * h;
    raw = (BYTE *)zalloc(need + 16);
    if (!raw) goto out;
    s.in = idat + 2; s.inlen = idlen - 2; s.inpos = 0; s.bitbuf = 0; s.bitcnt = 0;   /* skip the zlib header */
    s.out = raw; s.outlen = need; s.outpos = 0; s.err = 0;
    if (inflate_raw(&s) || s.outpos < need) goto out;
    for (y = 0; y < h; y++) {                       /* undo the filters in place */
        BYTE *row = raw + y * (stride + 1), f = row[0], *cur = row + 1, *prev = y ? raw + (y - 1) * (stride + 1) + 1 : NULL;
        SIZE_T k;
        for (k = 0; k < stride; k++) {
            int a = k >= (SIZE_T)bpp ? cur[k - bpp] : 0, b = prev ? prev[k] : 0, c = (prev && k >= (SIZE_T)bpp) ? prev[k - bpp] : 0;
            switch (f) { case 1: cur[k] += a; break; case 2: cur[k] += b; break; case 3: cur[k] += (a + b) / 2; break;
                         case 4: cur[k] += paeth(a, b, c); break; default: break; }
        }
    }
    img = (KIMG *)zalloc(sizeof(KIMG));
    if (!img || !(img->px = (DWORD *)zalloc((SIZE_T)w * h * 4))) { zfree(img); img = NULL; goto out; }
    img->magic = IMG_MAGIC; img->w = w; img->h = h;
    for (y = 0; y < h; y++) {
        const BYTE *r = raw + y * (stride + 1) + 1;
        for (x = 0; x < w; x++) {
            int R, G, B, A = 255;
            if (depth == 16) {
                const BYTE *p = r + x * chans * 2;
                if (chans >= 3) { R = p[0]; G = p[2]; B = p[4]; if (chans == 4) A = p[6]; }
                else { R = G = B = p[0]; if (chans == 2) A = p[2]; }
            } else if (depth == 8) {
                const BYTE *p = r + x * chans;
                if (ctype == 3) { R = pal[p[0]][0]; G = pal[p[0]][1]; B = pal[p[0]][2]; A = pal[p[0]][3]; }
                else if (chans >= 3) { R = p[0]; G = p[1]; B = p[2]; if (chans == 4) A = p[3]; }
                else { R = G = B = p[0]; if (chans == 2) A = p[1]; }
            } else {                                  /* 1/2/4-bit palette or grey */
                int per = 8 / depth, v = (r[x / per] >> ((per - 1 - (int)(x % per)) * depth)) & ((1 << depth) - 1);
                if (ctype == 3) { R = pal[v][0]; G = pal[v][1]; B = pal[v][2]; A = pal[v][3]; }
                else { R = G = B = v * 255 / ((1 << depth) - 1); }
            }
            R = R * A / 255; G = G * A / 255; B = B * A / 255;   /* premultiplied, as AlphaBlend wants */
            img->px[y * w + x] = ((DWORD)A << 24) | ((DWORD)R << 16) | ((DWORD)G << 8) | (DWORD)B;
        }
    }
out:
    zfree(idat); zfree(raw);
    return img;
}

static DWORD le16(const BYTE *p) { return p[0] | p[1] << 8; }
static DWORD le32(const BYTE *p) { return le16(p) | le16(p + 2) << 16; }
/* Build NEXT: BMP, read here. Windows 98's LoadImage, which did it before, ended the program at files that store their rows from the
 * top down and at damaged headers, and knew no color masks (probes/gdipbmp.c). Colors as Microsoft's GDI+ has them: always opaque,
 * indexes behind the palette are black, 5 bits become 8 by repeating them, or by repeating the last bit in files with color masks.
 * Pixels that an RLE file leaves out get the first color (Microsoft's show whatever was in the memory). Pixels behind the file's end are
 * black. */
static DWORD mask_part(DWORD v, DWORD m, BOOL last)
{
    int low = 0, bits = 0; DWORD c, r;
    if (!m) return 0;
    while (!(m >> low & 1)) low++;
    while (low + bits < 32 && (m >> (low + bits) & 1)) bits++;
    c = (v & m) >> low;
    if (bits >= 8) return c >> (bits - 8);
    if (last) return c << (8 - bits) | (c & 1 ? (1u << (8 - bits)) - 1 : 0);
    for (r = c << (8 - bits); bits < 8; bits *= 2) r |= r >> bits;
    return r;
}
static BOOL mask_ok(DWORD m) { if (!m) return FALSE; while (!(m & 1)) m >>= 1; return !(m & (m + 1)); }
static KIMG *bmp_decode(const BYTE *d, SIZE_T n)
{
    DWORD at, head, bits, how = 0, used = 0, colors = 0, stride, x, y, i, pal[256], mr = 0, mg = 0, mb = 0; LONG w, h; UINT rows; KIMG *img;
    const BYTE *p; DWORD *row; BOOL down;
    if (n < 26 || d[0] != 'B' || d[1] != 'M') return NULL;
    at = le32(d + 10); head = le32(d + 14);
    if (head == 12) { w = (LONG)le16(d + 18); h = (LONG)le16(d + 20); bits = le16(d + 24); }
    else {
        if (head < 40 || head > 1024 || n < 54) return NULL;
        w = (LONG)le32(d + 18); h = (LONG)le32(d + 22); bits = le16(d + 28); how = le32(d + 30); used = le32(d + 46);
    }
    if (w <= 0 || w > 32767 || !h || h > 32767 || h < -32767) return NULL;
    down = h < 0; rows = (UINT)(down ? -h : h);
    if (bits != 1 && bits != 4 && bits != 8 && bits != 16 && bits != 24 && bits != 32) return NULL;
    if (how == 1 ? bits != 8 || down : how == 2 ? bits != 4 || down : how == 3 ? bits != 16 && bits != 32 : how) return NULL;
    if (at >= n || (SIZE_T)14 + head > n || (DWORD)w * rows > 0x4000000) return NULL;
    for (i = 0; i < 256; i++) pal[i] = 0xFF000000UL;
    if (bits <= 8) {
        DWORD entry = head == 12 ? 3 : 4;
        colors = used && used < 1u << bits ? used : 1u << bits;
        if ((SIZE_T)14 + head + colors * entry > n) return NULL;
        for (i = 0; i < colors; i++) { p = d + 14 + head + i * entry; pal[i] |= p[0] | p[1] << 8 | (DWORD)p[2] << 16; }
    } else if (how == 3) {
        if (n < 66) return NULL;
        mr = le32(d + 54); mg = le32(d + 58); mb = le32(d + 62);
        if (!mask_ok(mr) || !mask_ok(mg) || !mask_ok(mb)) return NULL;
    } else if (bits == 16) { mr = 0x7C00; mg = 0x3E0; mb = 0x1F; }
    stride = ((DWORD)w * bits + 31) / 32 * 4;
    if (how != 1 && how != 2 && (DWORD)w * rows > 0x400000 && (ULONGLONG)stride * rows / 64 > n - at) return NULL;   /* a small file that claims a giant picture */
    if (!(img = (KIMG *)zalloc(sizeof(KIMG)))) return NULL;
    if (!(img->px = (DWORD *)zalloc((SIZE_T)w * rows * 4))) { zfree(img); return NULL; }
    img->magic = IMG_MAGIC; img->w = (UINT)w; img->h = rows;
    if (how == 1 || how == 2) {
        const BYTE *end = d + n;
        for (i = 0; i < (DWORD)w * rows; i++) img->px[i] = pal[0];
        for (p = d + at, x = y = 0; y < rows && end - p >= 2;) {
            DWORD c = p[0], v = p[1], k; const BYTE *q = NULL;
            p += 2;
            if (!c) {
                if (v == 0) { x = 0; y++; continue; }
                if (v == 1) break;
                if (v == 2) { if (end - p < 2) break; x += p[0]; y += p[1]; p += 2; continue; }
                c = v; q = p; k = how == 1 ? c : (c + 1) / 2;
                if ((DWORD)(end - p) < k) break;
                p += k; if ((k & 1) && p < end) p++;
            }
            row = img->px + (SIZE_T)(rows - 1 - y) * w;
            for (k = 0; k < c; k++, x++) {
                DWORD e = how == 1 ? (q ? q[k] : v) : (q ? q[k / 2] : v) >> (k & 1 ? 0 : 4) & 15;
                if (x < (DWORD)w) row[x] = pal[e];
            }
        }
        return img;
    }
    for (y = 0; y < rows; y++) {
        ULONGLONG off = (ULONGLONG)stride * y, left = off < n - at ? n - at - off : 0;
        DWORD have = left >= stride ? (DWORD)w : min((DWORD)w, (DWORD)(left * 8 / bits));    /* files are often a few bytes short */
        p = d + at + (SIZE_T)(left ? off : 0); row = img->px + (SIZE_T)(down ? y : rows - 1 - y) * w;
        for (x = have; x < (DWORD)w; x++) row[x] = 0xFF000000UL;
        for (x = 0; x < have; x++) switch (bits) {
            case 1: row[x] = pal[p[x >> 3] >> (7 - (x & 7)) & 1]; break;
            case 4: row[x] = pal[p[x >> 1] >> (x & 1 ? 0 : 4) & 15]; break;
            case 8: row[x] = pal[p[x]]; break;
            case 24: row[x] = 0xFF000000UL | p[x * 3] | p[x * 3 + 1] << 8 | (DWORD)p[x * 3 + 2] << 16; break;
            default: {
                DWORD v = bits == 16 ? le16(p + x * 2) : le32(p + x * 4);
                row[x] = 0xFF000000UL | (mr ? mask_part(v, mr, how == 3) << 16 | mask_part(v, mg, how == 3) << 8 | mask_part(v, mb, how == 3) : v);
            }
        }
    }
    return img;
}
/* Build 204: JPEG through Windows' own decoder. Without WIC, Wine's GDI+ cannot read JPEG; Groove (Office 2007) drew
 * "Invalid or unsupported image format." for every JPEG of its dialogs (GDIPDBG: all failing streams start FF D8 FF).
 * OleLoadPicture (OLEAUT32, Windows 98 with Internet Explorer) decodes JPEG into a bitmap; GetDIBits copies it out as
 * 32-bit BGRA, opaque. */
/* Build NEXT: OLEAUT32's decoder never comes back from a file that is cut short, or has a wrong length, an unknown marker or a wrong
 * Huffman table, frame or scan header in it (probes/gdipcut.c; Microsoft's GDI+ refuses the damaged ones). So all of that is checked
 * first, what follows a fault behind the first scan is left out, and the file ends in "end of image" markers for longer than one
 * segment can be. */
#define JPEG_TAIL 0x20000
static BOOL jpeg_huffman(const BYTE *d, DWORD len, BYTE *have)
{
    DWORD i, total, room;
    while (len) {
        if (len < 17 || d[0] > 0x1F || (d[0] & 15) > 3) return FALSE;
        for (i = 1, total = 0, room = 1; i <= 16; i++) {              /* more codes than their length allows */
            room *= 2;
            if (d[i] > room) return FALSE;
            room -= d[i]; total += d[i];
        }
        if (total > 256 || total > len - 17) return FALSE;
        if (!(d[0] >> 4)) for (i = 0; i < total; i++) if (d[17 + i] > 15) return FALSE;
        *have |= 1 << ((d[0] >> 4) * 4 + (d[0] & 15));
        d += 17 + total; len -= 17 + total;
    }
    return TRUE;
}
/* how many bytes of the file can be given to OleLoadPicture; 0: none */
static SIZE_T jpeg_sane(const BYTE *d, SIZE_T n, UINT *inks)
{
    SIZE_T at = 2, good = 0; const BYTE *frame = NULL; BYTE have = 0; BOOL tables = FALSE; DWORD i, k;
    for (;;) {
        DWORD len; BYTE m; const BYTE *q;
        if (at >= n || d[at] != 0xFF) return good;
        while (at < n && d[at] == 0xFF) at++;
        if (at >= n) return good;
        m = d[at++];
        if (m == 0xD9) return good ? at : 0;
        if (m == 1 || (m >= 0xD0 && m <= 0xD7)) continue;             /* without a length */
        if (!m || m == 0xD8 || n - at < 2) return good;
        len = (DWORD)d[at] << 8 | d[at + 1]; q = d + at;
        if (len < 2 || len > n - at) return good;
        if (m == 0xDB) {
            for (i = 2; i < len; i += k) { k = q[i] >> 4 ? 129 : 65; if (q[i] > 0x1F || (q[i] & 15) > 3 || k > len - i) return good; }
            tables = TRUE;
        } else if (m == 0xC4) {
            if (!jpeg_huffman(q + 2, len - 2, &have)) return good;
        } else if (m == 0xDD) {
            if (len != 4) return good;
        } else if (m >= 0xC0 && m <= 0xCF) {                          /* only Huffman-coded frames in one part */
            if (m > 0xC2 || frame || len < 11 || q[2] != 8 || !(q[3] | q[4]) || !(q[5] | q[6]) || !q[7] || q[7] > 4 || len != 8u + 3 * q[7]) return good;
            for (i = 0; i < q[7]; i++) {
                k = q[9 + 3 * i];
                if (!(k >> 4) || k >> 4 > 4 || !(k & 15) || (k & 15) > 4 || q[10 + 3 * i] > 3) return good;
            }
            i = (DWORD)q[3] << 8 | q[4]; k = (DWORD)q[5] << 8 | q[6];
            if (i > 32767 || k > 32767 || (ULONGLONG)i * k > 0x4000000) return good;   /* no memory for 7 bytes a pixel */
            frame = q; *inks = q[7];
        } else if (m == 0xDA) {
            BOOL progressive = frame && frame[-1] == 0xC2;
            if (!frame || !tables || len < 8 || !q[2] || q[2] > 4 || len != 6u + 2 * q[2] || len >= n - at) return good;
            for (i = 0; i < q[2]; i++) {
                BYTE t = q[4 + 2 * i], first = q[len - 3], again = q[len - 1] >> 4;
                for (k = 0; k < frame[7] && frame[8 + 3 * k] != q[3 + 2 * i]; k++) ;
                if (k == frame[7] || t >> 4 > 3 || (t & 15) > 3) return good;
                if ((!progressive || (!first && !again)) && !(have & 1 << (t >> 4))) return good;
                if ((!progressive || first) && !(have & 16 << (t & 15))) return good;
            }
            if (progressive && (q[len - 2] > 63 || q[len - 3] > q[len - 2] || (!q[len - 3] && q[len - 2]) || (q[len - 3] && q[2] != 1))) return good;
            for (at += len; at < n && !(d[at] == 0xFF && at + 1 < n && d[at + 1] && d[at + 1] != 0xFF && (d[at + 1] < 0xD0 || d[at + 1] > 0xD7)); at++) ;
            good = at;
            continue;
        } else if (m < 0xE0 || (m > 0xEF && m != 0xFE)) return good;  /* no other kind has a place in such a file */
        at += len;
    }
}
BOOL kx_jpeg4(const BYTE *d, SIZE_T n, UINT *width, UINT *height, DWORD **px);                  /* kxjpeg4.c: four inks */
static KIMG *ole_decode(const BYTE *d, SIZE_T n)
{
    HGLOBAL hg; void *p; IStream *st = NULL; IPicture *pic = NULL; KIMG *img = NULL; OLE_HANDLE h = 0; SHORT type = 0;
    BITMAP bm; BITMAPINFOHEADER bi; HDC dc; UINT i, inks = 0;
    if (n < 4 || d[0] != 0xFF || d[1] != 0xD8 || d[2] != 0xFF || !(n = jpeg_sane(d, n, &inks))) return NULL;
    if (inks == 4) {
        if (!(img = (KIMG *)zalloc(sizeof(KIMG)))) return NULL;
        if (kx_jpeg4(d, n, &img->w, &img->h, &img->px)) return img;
        zfree(img); return NULL;
    }
    if (!(hg = GlobalAlloc(GMEM_MOVEABLE, n + JPEG_TAIL))) return NULL;
    if (!(p = GlobalLock(hg))) { GlobalFree(hg); return NULL; }
    cpy(p, d, n);
    for (i = 0; i < JPEG_TAIL; i++) ((BYTE *)p)[n + i] = i & 1 ? 0xD9 : 0xFF;
    n += JPEG_TAIL; GlobalUnlock(hg);
    if (FAILED(CreateStreamOnHGlobal(hg, TRUE, &st))) { GlobalFree(hg); return NULL; }
    if (SUCCEEDED(OleLoadPicture(st, (LONG)n, FALSE, &IID_IPicture, (void **)&pic)) && pic
        && SUCCEEDED(IPicture_get_Type(pic, &type)) && type == PICTYPE_BITMAP
        && SUCCEEDED(IPicture_get_Handle(pic, &h)) && h
        && GetObjectA((HBITMAP)(ULONG_PTR)h, sizeof(bm), &bm) && bm.bmWidth > 0 && bm.bmHeight > 0 && bm.bmWidth < 32768 && bm.bmHeight < 32768
        && (img = (KIMG *)zalloc(sizeof(KIMG))) != NULL
        && (img->px = (DWORD *)zalloc((SIZE_T)bm.bmWidth * bm.bmHeight * 4)) != NULL) {
        img->w = (UINT)bm.bmWidth; img->h = (UINT)bm.bmHeight;
        memset(&bi, 0, sizeof(bi)); bi.biSize = sizeof(bi); bi.biWidth = bm.bmWidth; bi.biHeight = -bm.bmHeight;
        bi.biPlanes = 1; bi.biBitCount = 32; bi.biCompression = BI_RGB;
        dc = GetDC(NULL);
        if (!dc || GetDIBits(dc, (HBITMAP)(ULONG_PTR)h, 0, (UINT)bm.bmHeight, img->px, (BITMAPINFO *)&bi, DIB_RGB_COLORS) != bm.bmHeight) {
            zfree(img->px); zfree(img); img = NULL;
        } else for (i = 0; i < img->w * img->h; i++) img->px[i] |= 0xFF000000;
        if (dc) ReleaseDC(NULL, dc);
    } else if (img) { zfree(img); img = NULL; }
    if (pic) IPicture_Release(pic);
    IStream_Release(st);
    return img;
}
static KIMG *decode_any(const BYTE *d, SIZE_T n) { KIMG *i = png_decode(d, n); if (!i) i = bmp_decode(d, n); return i ? i : ole_decode(d, n); }

GpStatus kx_tiff_load(const BYTE *d, DWORD n, UINT page, GpBitmap **bitmap, UINT *pages);      /* kxtiff.c */
GpStatus kx_gif_load(const BYTE *d, DWORD n, GpBitmap **bitmap);

/* the whole stream -> PNG/BMP/JPEG decoder -> a 32bppPARGB GpBitmap; format = ImageFormatPNG / ImageFormatBMP.
 * TIFF and GIF (build NEXT) keep their own pixel format. Of a TIFF with several pictures the file is kept for
 * GdipImageSelectActiveFrame: *file (HeapFree), *size and *frames. */
GpStatus kx_decode_fallback(IStream *st, GpImage **image, GUID *format, BYTE **file, DWORD *size, UINT *frames)
{
    static const GUID tif = {0xb96b3cb1,0x0728,0x11d3,{0x9d,0x7b,0x00,0x00,0xf8,0x1e,0xf3,0x2e}};
    static const GUID gif = {0xb96b3cb0,0x0728,0x11d3,{0x9d,0x7b,0x00,0x00,0xf8,0x1e,0xf3,0x2e}};
    STATSTG ss; LARGE_INTEGER z; ULONG got; BYTE *buf; KIMG *img; GpBitmap *bmp = NULL; BitmapData bd; GpRect r; UINT y;
    static const GUID png = {0xb96b3caf,0x0728,0x11d3,{0x9d,0x7b,0x00,0x00,0xf8,0x1e,0xf3,0x2e}};
    static const GUID bmpf = {0xb96b3cab,0x0728,0x11d3,{0x9d,0x7b,0x00,0x00,0xf8,0x1e,0xf3,0x2e}};
    static const GUID jpg = {0xb96b3cae,0x0728,0x11d3,{0x9d,0x7b,0x00,0x00,0xf8,0x1e,0xf3,0x2e}};
    if (FAILED(IStream_Stat(st, &ss, STATFLAG_NONAME)) || !ss.cbSize.LowPart || ss.cbSize.HighPart) return UnknownImageFormat;
    z.QuadPart = 0;
    if (FAILED(IStream_Seek(st, z, STREAM_SEEK_SET, NULL))) return UnknownImageFormat;
    if (!(buf = (BYTE *)zalloc(ss.cbSize.LowPart))) return OutOfMemory;
    if (FAILED(IStream_Read(st, buf, ss.cbSize.LowPart, &got)) || got != ss.cbSize.LowPart) { zfree(buf); return UnknownImageFormat; }
    *file = NULL; *size = 0; *frames = 1;
    if (got > 7 && (!memcmp(buf, "II*", 4) || !memcmp(buf, "MM\0*", 4) || !memcmp(buf, "GIF8", 4))) {
        BOOL g = buf[0] == 'G'; GpStatus r = g ? kx_gif_load(buf, got, &bmp) : kx_tiff_load(buf, got, 0, &bmp, frames);
        if (r != Ok || *frames < 2) zfree(buf); else { *file = buf; *size = got; }
        if (r == Ok) { *image = (GpImage *)bmp; *format = g ? gif : tif; }
        return r;
    }
    img = decode_any(buf, got);
    if (img && format) *format = (got > 1 && buf[0] == 'B' && buf[1] == 'M') ? bmpf : (got > 1 && buf[0] == 0xFF && buf[1] == 0xD8) ? jpg : png;
    zfree(buf);
    if (!img) return UnknownImageFormat;
    if (GdipCreateBitmapFromScan0((INT)img->w, (INT)img->h, 0, PixelFormat32bppPARGB, NULL, &bmp) != Ok) { zfree(img->px); zfree(img); return OutOfMemory; }
    r.X = 0; r.Y = 0; r.Width = (INT)img->w; r.Height = (INT)img->h;
    if (GdipBitmapLockBits(bmp, &r, ImageLockModeWrite, PixelFormat32bppPARGB, &bd) == Ok) {
        for (y = 0; y < img->h; y++) cpy((BYTE *)bd.Scan0 + (SIZE_T)y * bd.Stride, img->px + (SIZE_T)y * img->w, (SIZE_T)img->w * 4);
        GdipBitmapUnlockBits(bmp, &bd);
    }
    zfree(img->px); zfree(img);
    *image = (GpImage *)bmp;
    return Ok;
}
