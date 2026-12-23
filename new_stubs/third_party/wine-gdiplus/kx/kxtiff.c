/* kxtiff.c - KernelEx-NG (build NEXT): TIFF and GIF files for Wine's gdiplus when Windows has no Windows Imaging Component
 * (LGPL 2.1+ like the rest of this folder). Own code, from TIFF 6.0 (baseline, tiles, LZW, PackBits, differencing), Adobe's
 * Deflate compression of TIFF and the GIF89a specification. Not read: fax (CCITT), JPEG and old LZW compression, YCbCr.
 * Of a GIF the first picture is read. */
#include <windows.h>
#include <objidl.h>
#include "gdiplus.h"

BOOL kx_inflate(const BYTE *in, SIZE_T inlen, BYTE *out, SIZE_T outlen, SIZE_T *got);   /* kxdecode.c */

static void *zalloc(SIZE_T n) { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n); }
static void zfree(void *p) { if (p) HeapFree(GetProcessHeap(), 0, p); }

/* ---------------- LZW ---------------- */
/* tiff: highest bit first, and codes grow by a bit one code early; GIF: lowest bit first. Returns the bytes written. */
static DWORD lzw(const BYTE *in, DWORD n, BYTE *out, DWORD size, int bits, int tiff)
{
    struct { WORD prev[4096]; BYTE last[4096], stack[4096]; } *t = zalloc(sizeof(*t));
    DWORD acc = 0, at = 0, len = 0; int have = 0, width = bits + 1, clear = 1 << bits, next = clear + 2, old = -1, first = 0, i;
    if (!t) return 0;
    for (i = 0; i < clear; i++) t->last[i] = (BYTE)i;
    for (;;) {
        int code, in_code, sp = 0;
        while (have < width && at < n) {
            if (tiff) acc = acc << 8 | in[at++]; else acc |= (DWORD)in[at++] << have;
            have += 8;
        }
        if (have < width) break;
        if (tiff) code = (acc >> (have - width)) & ((1 << width) - 1);
        else { code = acc & ((1 << width) - 1); acc >>= width; }
        have -= width;
        if (code == clear) { width = bits + 1; next = clear + 2; old = -1; continue; }
        if (code == clear + 1) break;
        in_code = code;
        if (old < 0) { if (code > clear) break; }
        else if (code >= next) { if (code > next) break; t->stack[sp++] = (BYTE)first; code = old; }
        while (code >= clear) { t->stack[sp++] = t->last[code]; code = t->prev[code]; }      /* each prefix is smaller */
        first = t->last[code]; t->stack[sp++] = (BYTE)first;
        while (sp && len < size) out[len++] = t->stack[--sp];
        if (len == size) break;
        if (old >= 0 && next < 4096) { t->prev[next] = (WORD)old; t->last[next] = (BYTE)first; next++; }
        if (next + tiff >= 1 << width && width < 12) width++;
        old = in_code;
    }
    zfree(t);
    return len;
}

/* ---------------- TIFF ---------------- */
typedef struct { const BYTE *d; DWORD n; int be; } TIF;
typedef struct { DWORD type, count, at; } TAG;
static DWORD g16(const TIF *t, DWORD at) { const BYTE *p = t->d + at; if (at > t->n || t->n - at < 2) return 0; return t->be ? p[0] << 8 | p[1] : p[1] << 8 | p[0]; }
static DWORD g32(const TIF *t, DWORD at) { return t->be ? g16(t, at) << 16 | g16(t, at + 2) : g16(t, at + 2) << 16 | g16(t, at); }

/* the entry of a tag in the directory at "ifd"; at = where its values are */
static BOOL find(const TIF *t, DWORD ifd, DWORD id, TAG *g)
{
    static const BYTE size[13] = { 0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8 };
    DWORD i, count = g16(t, ifd);
    for (i = 0; i < count; i++) {
        DWORD e = ifd + 2 + 12 * i, bytes;
        if (e > t->n || t->n - e < 12) return FALSE;
        if (g16(t, e) != id) continue;
        g->type = g16(t, e + 2); g->count = g32(t, e + 4);
        if (!g->type || g->type > 12 || !g->count || g->count > t->n) return FALSE;
        if ((ULONGLONG)g->count * size[g->type] > t->n) return FALSE;
        bytes = g->count * size[g->type];
        g->at = bytes <= 4 ? e + 8 : g32(t, e + 8);
        return g->at <= t->n && bytes <= t->n - g->at;
    }
    return FALSE;
}
static DWORD value(const TIF *t, const TAG *g, DWORD i)
{
    if (i >= g->count) return 0;
    return g->type == 3 ? g16(t, g->at + 2 * i) : g->type == 4 ? g32(t, g->at + 4 * i) : g->type == 1 ? t->d[g->at + i] : 0;
}
static DWORD number(const TIF *t, DWORD ifd, DWORD id, DWORD none) { TAG g; return find(t, ifd, id, &g) ? value(t, &g, 0) : none; }
static float ratio(const TIF *t, DWORD ifd, DWORD id)
{
    TAG g; DWORD b;
    if (!find(t, ifd, id, &g) || g.type != 5 || !(b = g32(t, g.at + 4))) return 0;
    return (float)g32(t, g.at) / b;
}
static DWORD directory(const TIF *t, UINT page, UINT *pages)
{
    DWORD ifd = g32(t, 4), found = 0; UINT i;
    for (i = 0; ifd && ifd < t->n && i < 65535; i++) {
        DWORD end = ifd + 2 + 12 * g16(t, ifd);
        if (!g16(t, ifd) || end > t->n) break;
        if (i == page) found = ifd;
        if (i == page && !pages) break;
        ifd = t->n - end < 4 ? 0 : g32(t, end);
    }
    if (pages) *pages = i;
    return found;
}
static DWORD unpack(const BYTE *in, DWORD n, BYTE *out, DWORD size, DWORD how, DWORD fill)
{
    DWORD at = 0, len = 0; BYTE *flip = NULL; SIZE_T got = 0;
    if (fill == 2) {                                  /* bits of each byte in the other order */
        if (!(flip = zalloc(n + 1))) return 0;
        for (at = 0; at < n; at++) { BYTE b = in[at], r = 0; int k; for (k = 0; k < 8; k++) if (b & 1 << k) r |= 0x80 >> k; flip[at] = r; }
        in = flip; at = 0;
    }
    switch (how) {
    case 1: len = min(n, size); memcpy(out, in, len); break;
    case 5: len = lzw(in, n, out, size, 8, 1); break;
    case 8: case 32946: if (n > 2) { kx_inflate(in + 2, n - 2, out, size, &got); len = (DWORD)got; } break;
    case 32773:
        while (at < n && len < size) {
            int c = (signed char)in[at++]; DWORD k;
            if (c >= 0) { k = min((DWORD)c + 1, min(n - at, size - len)); memcpy(out + len, in + at, k); at += c + 1; len += k; }
            else if (c != -128 && at < n) { k = min((DWORD)(1 - c), size - len); memset(out + len, in[at++], k); len += k; }
        }
        break;
    }
    zfree(flip);
    return len;
}

/* one picture of the file. GDI+'s own formats: 1, 4 and 8 bits with a palette, 24 bits, 32 bits with alpha */
GpStatus kx_tiff_load(const BYTE *d, DWORD n, UINT page, GpBitmap **bitmap, UINT *pages)
{
    static const GpRect all = { 0, 0, 0, 0 };
    TIF t; DWORD ifd, w, h, bps, how, photo, spp, planar, predictor, extra, fill, tile, bw, bh, across, down, planes, line, block, x, y, k, p, i;
    ULONGLONG need; TAG g, off, cnt, map; BYTE *raw = NULL, *part = NULL; PixelFormat fmt; BitmapData bd; GpStatus st; GpBitmap *b = NULL;
    float dx, dy; GpRect rc = all; ULONGLONG work = 0;

    if (n < 8 || !((d[0] == 'I' && d[1] == 'I') || (d[0] == 'M' && d[1] == 'M'))) return UnknownImageFormat;
    t.d = d; t.n = n; t.be = d[0] == 'M';
    if (g16(&t, 2) != 42 || !(ifd = directory(&t, page, pages))) return UnknownImageFormat;
    w = number(&t, ifd, 256, 0); h = number(&t, ifd, 257, 0); how = number(&t, ifd, 259, 1); photo = number(&t, ifd, 262, 1);
    bps = number(&t, ifd, 258, 1); spp = number(&t, ifd, 277, 1); planar = number(&t, ifd, 284, 1) == 2; predictor = number(&t, ifd, 317, 1);
    extra = number(&t, ifd, 338, 0); fill = number(&t, ifd, 266, 1);
    if (find(&t, ifd, 258, &g)) for (i = 1; i < g.count && i < spp; i++) if (value(&t, &g, i) != bps) return UnknownImageFormat;
    if (!w || !h || w > 0xFFFF || h > 0xFFFF || !spp || spp > 8 || (bps != 1 && bps != 2 && bps != 4 && bps != 8 && bps != 16) ||
        (how != 1 && how != 5 && how != 8 && how != 32946 && how != 32773) || (photo > 3 && photo != 5) || (photo == 2 && (spp < 3 || bps < 8)) ||
        (photo == 5 && (spp < 4 || bps < 8)) ||
        (photo == 3 && (bps > 8 || !find(&t, ifd, 320, &map) || map.type != 3 || map.count < 3u << bps)) ||
        (predictor != 1 && (predictor != 2 || bps < 8))) return UnknownImageFormat;

    tile = find(&t, ifd, 324, &off) && find(&t, ifd, 325, &cnt);
    if (tile) { bw = number(&t, ifd, 322, 0); bh = number(&t, ifd, 323, 0); }
    else {
        if (!find(&t, ifd, 273, &off)) return UnknownImageFormat;
        if (!find(&t, ifd, 279, &cnt)) { if (off.count != 1) return UnknownImageFormat; cnt.count = 0; }
        bw = w; bh = number(&t, ifd, 278, h);
    }
    if (bh > h && !tile) bh = h;
    if (!bw || !bh || bw > 0x10000 || bh > 0x10000 || (tile && (bw & 7))) return UnknownImageFormat;
    across = (w + bw - 1) / bw; down = (h + bh - 1) / bh; planes = planar ? spp : 1;
    k = planar ? 1 : spp;                                             /* samples side by side */
    line = (w * bps * k + 7) / 8; block = (bw * bps * k + 7) / 8;
    need = (ULONGLONG)line * h * planes;
    if (need > 0x30000000 || (ULONGLONG)block * bh > 0x30000000 || off.count < across * down * planes) return UnknownImageFormat;
    raw = zalloc((DWORD)need); part = zalloc(block * bh);
    if (!raw || !part) { st = OutOfMemory; goto done; }

    for (p = 0; p < planes; p++) for (i = 0; i < across * down; i++) {
        DWORD from = value(&t, &off, p * across * down + i), size = cnt.count ? value(&t, &cnt, p * across * down + i) : n;
        DWORD left = (i % across) * block, top = (i / across) * bh, rows = min(bh, h - top);
        if (from >= n) continue;                                      /* what is missing stays black, as other programs show it */
        size = min(size, n - from);
        /* not more than the strip can need: strips may overlap, and thousands of them could each cover the whole file. PackBits takes
         * at most two bytes for one, LZW a code of 12 bits for one and one more for each "clear"; Deflate a few bytes for a block. */
        k = block * (tile ? bh : rows);
        size = min(size, how == 1 ? k : k > 0x10000000 ? 0xFFFFFFFF : 2 * k + 4096);
        if ((work += size + k) > 0x40000000) { st = OutOfMemory; goto done; }
        k = planar ? 1 : spp;
        memset(part, 0, block * bh);
        if (!unpack(d + from, size, part, block * (tile ? bh : rows), how, fill)) continue;
        for (y = 0; y < rows; y++) {
            BYTE *q = part + y * block;
            if (predictor == 2 && bps == 8) for (x = k; x < block; x++) q[x] += q[x - k];
            else if (predictor == 2) for (x = k; x < bw * k; x++) {
                DWORD hi = t.be ? 0 : 1, v = (q[2 * x + hi] << 8 | q[2 * x + 1 - hi]) + (q[2 * (x - k) + hi] << 8 | q[2 * (x - k) + 1 - hi]);
                q[2 * x + hi] = (BYTE)(v >> 8); q[2 * x + 1 - hi] = (BYTE)v;
            }
            memcpy(raw + p * line * h + (top + y) * line + left, q, min(block, line - left));
        }
    }

    fmt = photo == 2 ? (spp > 3 && (extra == 1 || extra == 2) ? (extra == 1 ? PixelFormat32bppPARGB : PixelFormat32bppARGB) : PixelFormat24bppRGB)
        : photo == 5 ? PixelFormat24bppRGB
        : bps == 1 ? PixelFormat1bppIndexed : bps == 4 ? PixelFormat4bppIndexed : PixelFormat8bppIndexed;
    if ((st = GdipCreateBitmapFromScan0(w, h, 0, fmt, NULL, &b)) != Ok) goto done;
    if (photo != 2 && photo != 5) {
        struct { UINT flags, count; ARGB c[256]; } pal; DWORD m = bps == 16 ? 256 : 1 << bps, r, gr, bl;
        pal.flags = photo == 3 ? 0 : PaletteFlagsGrayScale; pal.count = bps == 1 ? 2 : bps == 4 ? 16 : 256;
        memset(pal.c, 0, sizeof(pal.c));
        for (i = 0; i < pal.count; i++) {
            if (i >= m) { pal.c[i] = 0xFF000000; continue; }
            if (photo == 3) { r = value(&t, &map, i) / 257; gr = value(&t, &map, m + i) / 257; bl = value(&t, &map, 2 * m + i) / 257; }
            else r = gr = bl = photo == 1 ? i * 255 / (m - 1) : 255 - i * 255 / (m - 1);
            pal.c[i] = 0xFF000000 | r << 16 | gr << 8 | bl;
        }
        GdipSetImagePalette((GpImage *)b, (ColorPalette *)&pal);
    }
    rc.Width = w; rc.Height = h;
    if ((st = GdipBitmapLockBits(b, &rc, ImageLockModeWrite, fmt, &bd)) != Ok) goto done;
    for (y = 0; y < h; y++) {
        BYTE *q = (BYTE *)bd.Scan0 + (INT)y * bd.Stride; const BYTE *s = raw + y * line;
        DWORD step = planar ? 1 : spp, wide = bps / 8, high = bps == 16 && !t.be ? 1 : 0;
        if (photo == 2) {
            DWORD channels = fmt == PixelFormat24bppRGB ? 3 : 4, c;
            static const BYTE to[4] = { 2, 1, 0, 3 };
            for (c = 0; c < channels; c++) {
                const BYTE *f = planar ? s + c * line * h : s + c * wide;
                for (x = 0; x < w; x++) q[x * channels + to[c]] = f[x * step * wide + high];
            }
        } else if (photo == 5) {                                      /* cyan, magenta, yellow, black */
            DWORD next = planar ? line * h : wide, c;
            const BYTE *key = s + 3 * next + high;
            for (c = 0; c < 3; c++) for (x = 0; x < w; x++)
                q[3 * x + 2 - c] = (BYTE)((255 - s[c * next + x * step * wide + high]) * (255 - key[x * step * wide]) / 255);
        } else if (bps >= 8) for (x = 0; x < w; x++) q[x] = s[x * step * wide + high];
        else if (bps != 2 && step == 1) memcpy(q, s, line);
        else for (x = 0; x < w; x++) {                                /* 2 bits, or more samples than are used */
            DWORD at = x * step * bps, v = (s[at / 8] >> (8 - bps - at % 8)) & ((1 << bps) - 1);
            if (bps == 2) q[x] = (BYTE)v;
            else if (bps == 4) q[x / 2] |= (BYTE)(x & 1 ? v : v << 4);
            else q[x / 8] |= (BYTE)(v << (7 - x % 8));
        }
    }
    st = GdipBitmapUnlockBits(b, &bd);
    dx = ratio(&t, ifd, 282); dy = ratio(&t, ifd, 283); k = number(&t, ifd, 296, 2);
    if (k == 3) { dx *= 2.54f; dy *= 2.54f; }
    if (k != 1 && dx > 0 && dy > 0) GdipBitmapSetResolution(b, dx, dy);
done:
    zfree(raw); zfree(part);
    if (st == Ok) *bitmap = b; else if (b) GdipDisposeImage((GpImage *)b);
    return st;
}

/* ---------------- GIF ---------------- */
GpStatus kx_gif_load(const BYTE *d, DWORD n, GpBitmap **bitmap)
{
    static const GpRect all = { 0, 0, 0, 0 };
    struct { UINT flags, count; ARGB c[256]; } pal; DWORD at = 13, w, h, i, len = 0, size, left, top, iw, ih, x, y; int clear = -1, back, flags, bits;
    const BYTE *table = NULL; DWORD entries = 0; BYTE *data = NULL, *px = NULL; GpBitmap *b = NULL; BitmapData bd; GpStatus st; GpRect rc = all;

    if (n < 13 || memcmp(d, "GIF8", 4)) return UnknownImageFormat;
    w = d[6] | d[7] << 8; h = d[8] | d[9] << 8; back = d[11];
    if (d[10] & 0x80) { entries = 2u << (d[10] & 7); if (at + 3 * entries > n) return UnknownImageFormat; table = d + at; at += 3 * entries; }
    for (;;) {                                                        /* the extensions before the first picture */
        if (at >= n) return UnknownImageFormat;
        if (d[at] == 0x2C) break;
        if (d[at] != 0x21 || at + 2 > n) return UnknownImageFormat;
        if (d[at + 1] == 0xF9 && at + 8 <= n && d[at + 2] >= 4) clear = (d[at + 3] & 1) ? d[at + 6] : -1;
        for (at += 2; at < n && d[at]; at += d[at] + 1) ;
        at++;
    }
    if (at + 11 > n) return UnknownImageFormat;
    left = d[at + 1] | d[at + 2] << 8; top = d[at + 3] | d[at + 4] << 8; iw = d[at + 5] | d[at + 6] << 8; ih = d[at + 7] | d[at + 8] << 8;
    flags = d[at + 9]; at += 10;
    if (flags & 0x80) { entries = 2u << (flags & 7); if (at + 3 * entries > n) return UnknownImageFormat; table = d + at; at += 3 * entries; }
    if (!w || !h) { w = left + iw; h = top + ih; }
    if (!iw || !ih || !w || !h || at >= n || (bits = d[at++]) < 1 || bits > 8 || (ULONGLONG)iw * ih > 0x30000000) return UnknownImageFormat;

    if (!(data = zalloc(n - at + 1)) || !(px = zalloc(iw * ih))) { zfree(data); return OutOfMemory; }
    for (; at < n && d[at]; at += size + 1) { size = min(d[at], n - at - 1); memcpy(data + len, d + at + 1, size); len += size; }
    size = lzw(data, len, px, iw * ih, bits, 0);
    /* what is missing at the end is clear, or the first color of the palette as Microsoft's GDI+ has it (which refuses a file
     * that ends within the data; the part that is there is more useful). probes/gdipcut.c */
    memset(px + size, clear >= 0 ? clear : 0, iw * ih - size);

    if ((st = GdipCreateBitmapFromScan0(w, h, 0, PixelFormat8bppIndexed, NULL, &b)) == Ok) {
        pal.flags = 0; pal.count = 256;
        for (i = 0; i < 256; i++) pal.c[i] = i < entries ? 0xFF000000 | table[3 * i] << 16 | table[3 * i + 1] << 8 | table[3 * i + 2] : 0xFF000000;
        if (clear >= 0) { pal.c[clear] &= 0xFFFFFF; pal.flags = PaletteFlagsHasAlpha; back = clear; }
        GdipSetImagePalette((GpImage *)b, (ColorPalette *)&pal);
        rc.Width = w; rc.Height = h;
        if ((st = GdipBitmapLockBits(b, &rc, ImageLockModeWrite, PixelFormat8bppIndexed, &bd)) == Ok) {
            for (y = 0; y < h; y++) memset((BYTE *)bd.Scan0 + (INT)y * bd.Stride, back, w);
            for (i = 0; i < ih; i++) {
                y = i;
                if (flags & 0x40) {                                   /* interlaced: every 8th line, every 8th from 4, 4th from 2, 2nd from 1 */
                    DWORD a = (ih + 7) / 8, c = (ih + 3) / 8, e = (ih + 1) / 4;
                    y = i < a ? 8 * i : i < a + c ? 8 * (i - a) + 4 : i < a + c + e ? 4 * (i - a - c) + 2 : 2 * (i - a - c - e) + 1;
                }
                if (y < ih && top + y < h && left < w) for (x = 0; x < iw && left + x < w; x++) ((BYTE *)bd.Scan0 + (INT)(top + y) * bd.Stride)[left + x] = px[i * iw + x];
            }
            st = GdipBitmapUnlockBits(b, &bd);
        }
        if (st == Ok) *bitmap = b; else GdipDisposeImage((GpImage *)b);
    }
    zfree(data); zfree(px);
    return st;
}
