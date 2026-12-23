/* kxwmf.c - KernelEx-NG (build NEXT): WMF files are checked before Windows gets them.
 * The player of Windows 98 (PlayMetaFile, SetWinMetaFileBits) believes everything in the file. A record of length 0 is played for ever, and
 * all of Windows stands still; the number of a function is an index into a table without a check, 0xFFFF jumps somewhere in GDI, and no
 * program starts any more. Native programs do that, too; here only the records Windows can take are handed on; pictures and texts with
 * small faults are repaired.
 * Own code, from the published description of the format. GPL-2.0 like the rest of KernelEx-NG. */
#include <windows.h>
#include <stdlib.h>
#include <string.h>
static UINT w16(const BYTE *p) { return p[0] | p[1] << 8; }
static DWORD w32(const BYTE *p) { return w16(p) | (DWORD)w16(p + 2) << 16; }

static void put16(BYTE *p, UINT v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void put32(BYTE *p, DWORD v) { put16(p, v & 0xFFFF); put16(p + 2, v >> 16); }

static BOOL rle_ok(const BYTE *p, UINT n, UINT w, UINT h, BOOL four)
{
    UINT at = 0, x = 0, y = 0;
    while (at + 2 <= n) {
        UINT a = p[at], b = p[at + 1]; at += 2;
        if (a) { x += a; if (x > w || y >= h) return FALSE; }
        else if (b == 0) { x = 0; y++; }
        else if (b == 1) return TRUE;
        else if (b == 2) { if (at + 2 > n) return FALSE; x += p[at]; y += p[at + 1]; at += 2; if (x > w || y > h) return FALSE; }
        else { x += b; if (x > w || y >= h) return FALSE; at += ((four ? (b + 1) / 2 : b) + 1) & ~1u; }
    }
    return FALSE;
}
/* a packed DIB of n bytes; at: where its points begin */
typedef struct { DWORD head, w, h, bits, how, colors, extra, entry, at, stride; BOOL down; } DIB;
static BOOL dib_head(const BYTE *p, UINT n, UINT usage, DIB *d)
{
    DWORD used = 0; ULONGLONG at;
    if (n < 12 || usage > 1) return FALSE;
    memset(d, 0, sizeof(*d)); d->head = w32(p);
    if (d->head == 12) { d->w = w16(p + 4); d->h = w16(p + 6); if (w16(p + 8) != 1) return FALSE; d->bits = w16(p + 10); }
    else {
        if (d->head < 40 || d->head > 124 || n < d->head) return FALSE;
        d->w = w32(p + 4); d->h = w32(p + 8); if (d->h >> 31) { d->h = 0 - d->h; d->down = TRUE; }
        if (w16(p + 12) != 1) return FALSE;
        d->bits = w16(p + 14); d->how = w32(p + 16); used = w32(p + 32);
    }
    if (!d->w || !d->h || d->w > 32767 || d->h > 32767 || used > 65536) return FALSE;
    if (d->bits != 1 && d->bits != 4 && d->bits != 8 && d->bits != 16 && d->bits != 24 && d->bits != 32) return FALSE;
    d->colors = d->bits <= 8 && !used ? 1u << d->bits : used;
    if (d->how == 3 && (d->bits == 16 || d->bits == 32)) { if (d->head == 40) d->extra = 12; }
    else if (d->how == 1 ? d->bits != 8 || d->down : d->how == 2 ? d->bits != 4 || d->down : d->how) return FALSE;
    d->entry = usage ? 2 : d->head == 12 ? 3 : 4; d->stride = (d->w * d->bits + 31) / 32 * 4;
    at = (ULONGLONG)d->head + d->extra + d->colors * d->entry;
    if (at >= n && d->bits <= 8 && d->colors > 1u << d->bits) { d->colors = 1u << d->bits; at = d->head + d->extra + d->colors * d->entry; }
    d->at = (DWORD)at;
    return at < n;
}
static BOOL dib_ok(const BYTE *p, UINT n, UINT usage)             /* Windows can have it as it is */
{
    DIB d;
    if (!dib_head(p, n, usage, &d) || (d.head > 12 && w32(p + 32) > (d.bits <= 8 ? 1u << d.bits : 256))) return FALSE;
    if (d.how == 1 || d.how == 2) return rle_ok(p + d.at, n - d.at, d.w, d.h, d.how == 2);
    return d.at + (ULONGLONG)d.stride * d.h <= n;
}
/* the same picture with its runs cut at the edges and an end mark; needs up to 2 * n + 4 bytes */
static UINT rle_fix(const BYTE *p, UINT n, UINT w, UINT h, BOOL four, BYTE *o)
{
    UINT at = 0, x = 0, y = 0, to = 0, i, k, room;
    while (at + 2 <= n && y < h) {
        UINT a = p[at], b = p[at + 1]; at += 2; room = x < w ? w - x : 0;
        if (a) { if ((k = min(a, room))) { o[to++] = (BYTE)k; o[to++] = (BYTE)b; } x += a; }
        else if (b == 0) { o[to++] = 0; o[to++] = 0; x = 0; y++; }
        else if (b == 1) break;
        else if (b == 2) {
            if (at + 2 > n) break;
            k = min(p[at], room); if (y + p[at + 1] >= h) break;
            o[to++] = 0; o[to++] = 2; o[to++] = (BYTE)k; o[to++] = p[at + 1]; x += p[at]; y += p[at + 1]; at += 2;
        } else {
            const BYTE *q = p + at; UINT have = four ? (n - at) * 2 : n - at;
            k = min(min(b, room), have);
            for (i = 0; k >= 3 && i < 2; i++) o[to++] = i ? (BYTE)k : 0;
            if (k >= 3) { for (i = 0; i < (four ? (k + 1) / 2 : k); i++) o[to++] = q[i]; if (i & 1) o[to++] = 0; }
            else for (i = 0; i < k; i++) { BYTE v = four ? (i & 1 ? q[0] & 15 : q[0] >> 4) : q[i]; o[to++] = 1; o[to++] = four ? v << 4 | v : v; }
            x += b; at += ((four ? (b + 1) / 2 : b) + 1) & ~1u;
        }
    }
    o[to++] = 0; o[to++] = 1;
    return to;
}
/* the DIB written anew: rows of its rows of points, from row "first" on (0, 0: all); a palette too long is cut, missing points are zeros.
 * Returns its length, 0: cannot be repaired, or there is no room */
static UINT dib_fix(const BYTE *p, UINT n, UINT usage, UINT first, UINT rows, BYTE *o, UINT room)
{
    DIB d; UINT colors, to, h; ULONGLONG need, from;
    if (!dib_head(p, n, usage, &d)) return 0;
    h = rows ? rows : d.h; colors = d.bits <= 8 ? min(d.colors, 1u << d.bits) : 0; to = d.head + d.extra + colors * d.entry;
    need = d.how == 1 || d.how == 2 ? (ULONGLONG)(n - d.at) * 2 + 4 : (ULONGLONG)d.stride * h;
    if (to + need > room) return 0;
    memcpy(o, p, to);                                                            /* a longer palette ends here */
    if (d.how == 1 || d.how == 2) need = rle_fix(p + d.at, n - d.at, d.w, h, d.how == 2, o + to);
    else {
        from = d.at + (ULONGLONG)first * d.stride; if (from > n) from = n;
        n -= (UINT)from; if (n > need) n = (UINT)need;
        memcpy(o + to, p + from, n); memset(o + to + n, 0, (UINT)need - n);
    }
    if (d.head == 12) { o[6] = (BYTE)h; o[7] = (BYTE)(h >> 8); }
    else { put32(o + 8, d.down ? 0 - h : h); put32(o + 20, (DWORD)need); put32(o + 32, d.bits <= 8 && colors < 1u << d.bits ? colors : 0); put32(o + 36, 0); }
    return to + (UINT)need;
}
/* a bitmap of Windows 2, the points begin at "at" */
static BOOL ddb_ok(const BYTE *p, UINT n, UINT at)
{
    UINT w, h, wide, planes, bits;
    if (n < at) return FALSE;
    w = w16(p + 2); h = w16(p + 4); wide = w16(p + 6); planes = p[8]; bits = p[9];
    if (!w || !h || w > 32767 || h > 32767 || !planes || planes > 4 || !bits || bits > 32) return FALSE;
    return wide >= (w * bits + 15) / 16 * 2 && (ULONGLONG)wide * h * planes <= n - at;
}
static BOOL region_ok(const BYTE *p, UINT n)     /* words: next, type, count (2), size, scans, longest, rectangle (4), then the scans */
{
    UINT scans, at = 22;
    if (n < 22) return FALSE;
    for (scans = w16(p + 10); scans; scans--) {
        UINT k;
        if (at + 8 > n) return FALSE;
        k = w16(p + at);
        if (k & 1 || k > w16(p + 12) || at + 8 + 2 * k > n || w16(p + at + 6 + 2 * k) != k) return FALSE;
        at += 8 + 2 * k;
    }
    return TRUE;
}
static UINT band_height(const BYTE *p) { DWORD h; if (w32(p) == 12) return w16(p + 6); h = w32(p + 8); return h >> 31 ? 0 - h : h; }
/* p: what follows the function's number, n bytes. *saved: how many SaveDC are open; objects: places in use so far */
static BOOL record_ok(UINT func, const BYTE *p, UINT n, UINT *saved, const BYTE *place, UINT places)
{
    static const WORD plain[] = {     /* the high byte is the number of words the function takes */
        0x0201, 0x0102, 0x0103, 0x0104, 0x0105, 0x0106, 0x0107, 0x0108, 0x0209, 0x020A, 0x020B, 0x020C, 0x020D, 0x020E, 0x020F, 0x0211, 0x0213, 0x0214,
        0x0415, 0x0416, 0x0817, 0x0418, 0x0419, 0x081A, 0x041B, 0x061C, 0x061D, 0x041F, 0x0220, 0x012E, 0x0231, 0x0548, 0x0830, 0x0035, 0x0149 };
    UINT i, k, len;
    for (i = 0; i < sizeof(plain) / sizeof(plain[0]); i++) if (func == plain[i]) return n >= 2 * (func >> 8);
    switch (func) {
    case 0x001E: ++*saved; return TRUE;                                          /* SaveDC */
    case 0x0127:                                                                 /* RestoreDC: only what the file has saved */
        if (n < 2) return FALSE;
        i = w16(p); k = i & 0x8000 ? 0x10000 - i : i && i <= *saved ? *saved - i + 1 : 0;
        if (!k || k > *saved) return FALSE;
        *saved -= k; return TRUE;
    case 0x0410: case 0x0412: return n >= 8 && w16(p) && w16(p + 4);             /* ScaleWindowExt, ScaleViewportExt: divisors */
    case 0x012C: return n >= 2 && w16(p) < places && (place[w16(p)] || !w16(p));  /* SelectClipRgn, also with none */
    case 0x012A: case 0x012B: case 0x012D: case 0x01F0:             /* functions of an object */
        return n >= 2 && w16(p) < places && place[w16(p)];
    case 0x0228: return n >= 4 && w16(p) < places && place[w16(p)] && w16(p + 2) < places && place[w16(p + 2)];     /* FillRgn */
    case 0x0429: return n >= 8 && w16(p) < places && place[w16(p)] && w16(p + 2) < places && place[w16(p + 2)];     /* FrameRgn */
    case 0x0234: return n >= 2 && w16(p) < places && place[w16(p)];              /* SelectPalette */
    case 0x0139: return n >= 2 && w16(p) && w16(p) <= 256;                       /* ResizePalette */
    case 0x0324: case 0x0325: return n >= 2 && w16(p) >= 2 && w16(p) <= 16384 && 2 + 4 * w16(p) <= n;               /* Polygon, Polyline */
    case 0x0538:                                                                 /* PolyPolygon */
        if (n < 2 || !(k = w16(p)) || 2 + 2 * k > n) return FALSE;
        for (i = len = 0; i < k; i++) { if (w16(p + 2 + 2 * i) < 2) return FALSE; len += w16(p + 2 + 2 * i); }
        return len <= 16384 && 2 + 2 * k + 4 * len <= n;
    case 0x0521: return n >= 2 && w16(p) <= 32767 && 2 + (w16(p) + 1) / 2 * 2 + 4 <= n;                             /* TextOut */
    case 0x0A32:                                                                 /* ExtTextOut */
        if (n < 8) return FALSE;
        k = w16(p + 4); len = 8 + (w16(p + 6) & 6 ? 8 : 0) + (k + 1) / 2 * 2;
        return k <= 32767 && len <= n && (n - len < 2 || n - len >= 2 * k);      /* and the widths: all or none */
    case 0x0626: return n >= 4 && w16(p) == 15 && 4 + w16(p + 2) <= n;           /* Escape: comments only */
    case 0x0940: return n >= 16 && (n == 18 || dib_ok(p + 16, n - 16, 0));       /* DIBBitBlt, without and with a picture */
    case 0x0B41: return n >= 20 && (n == 22 || dib_ok(p + 20, n - 20, 0));
    case 0x0F43: return n >= 22 && dib_ok(p + 22, n - 22, w16(p + 4));
    case 0x0D33: return n >= 18 && dib_ok(p + 18, n - 18, w16(p)) && w16(p + 2) >= band_height(p + 18);   /* a band: see repair */
    case 0x0922: return n >= 16 && (n == 18 || ddb_ok(p + 16, n - 16, 10));
    case 0x0B23: return n >= 20 && (n == 22 || ddb_ok(p + 20, n - 20, 10));
    case 0x0037: case 0x0436: return n >= 4 && w16(p + 2) <= 256 && w16(p) <= 256 && 4 + 4 * w16(p + 2) <= n;       /* palette entries */
    }
    return FALSE;
}
static BOOL object_ok(UINT func, const BYTE *p, UINT n)
{
    switch (func) {
    case 0x02FA: return n >= 10;                                                 /* pen */
    case 0x02FC: return n >= 8;                                                  /* brush */
    case 0x02FB: return n >= 18;                                                 /* font */
    case 0x0142: return n >= 4 && dib_ok(p + 4, n - 4, w16(p + 2));
    case 0x01F9: return ddb_ok(p, n, 32);
    case 0x00F7: return n >= 4 && w16(p) == 0x300 && w16(p + 2) && w16(p + 2) <= 256 && 4 + 4 * w16(p + 2) <= n;
    case 0x06FF: return region_ok(p, n);
    }
    return FALSE;
}
/* A record that record_ok or object_ok has refused, written anew to o (after the length and the number) with the picture or the text it still
 * has; returns the number of bytes, 0: nothing to save. *func can change; flip: the sign of the logical y axis.
 * SetDIBitsToDevice with a part of the picture's rows (a band; the record has only these): Windows 98 makes a StretchDIBits of the full height
 * out of it, black where the rows are missing, one band over the other. Here it becomes a StretchDIBits of the band's rows at their place.
 * Microsoft's GDI+ does the same, but puts a band that starts at row 0 at the top: the lowest band of a whole picture is lost there. */
static UINT repair(UINT *func, const BYTE *p, UINT n, BYTE *o, UINT room, int flip)
{
    UINT lead = 0, usage = 0, len, k;
    switch (*func) {
    case 0x0A32:                                                                 /* a text with too few widths: without them */
        if (n < 8 || (k = w16(p + 4)) > 32767) return 0;
        len = 8 + (w16(p + 6) & 6 ? 8 : 0);
        if (len >= n) return 0;
        k = min(k, n - len);
        if (!k || len + (k + 1) / 2 * 2 > room) return 0;
        memcpy(o, p, len + k); put16(o + 4, k); len += k; if (len & 1) o[len++] = 0;
        return len;
    case 0x0940: lead = 16; break;
    case 0x0B41: lead = 20; break;
    case 0x0F43: lead = 22; if (n >= lead) usage = w16(p + 4); break;
    case 0x0142: lead = 4; if (n >= lead) usage = w16(p + 2); break;
    case 0x0922: case 0x0B23: case 0x01F9:                                       /* a bitmap of Windows 2 with bytes missing */
        lead = *func == 0x0922 ? 16 : *func == 0x0B23 ? 20 : 0; k = lead ? 10 : 32;
        if (n < lead + k) return 0;
        len = lead + k + (UINT)min((ULONGLONG)w16(p + lead + 6) * w16(p + lead + 4) * p[lead + 8], room);
        if (len > room || len < n || !ddb_ok(p + lead, len - lead, k)) return 0;
        memcpy(o, p, n); memset(o + n, 0, len - n);
        return len + (len & 1);
    case 0x0D33: {
        DIB d; int start, scans, low, high, from, to, ys, xs, w, h, x, y;
        lead = 18;
        if (n < lead || !dib_head(p + lead, n - lead, usage = w16(p), &d)) return 0;
        scans = w16(p + 2); start = w16(p + 4); ys = (short)w16(p + 6); xs = (short)w16(p + 8); h = w16(p + 10); w = w16(p + 12);
        if (scans >= (int)d.h) break;
        /* y axis upwards: as before, with black rows; our player loses several stretched pictures there */
        if (flip < 0 && room > 18 && (len = dib_fix(p + 18, n - 18, usage, 0, 0, o + 18, room - 18))) { memcpy(o, p, 18); return 18 + len + (len & 1); }
        y = (short)w16(p + 14); x = (short)w16(p + 16);
        scans = min(scans, (int)d.h - start);
        low = d.down ? (int)d.h - start - scans : start; high = low + scans;     /* the rows of the picture that are there, from below */
        h = min(ys + h, (int)d.h); from = max(low, ys); to = min(high, h);
        if (xs < 0) { x -= xs; w += xs; xs = 0; }
        w = min(w, (int)d.w - xs);
        if (scans <= 0 || from >= to || w <= 0) return 0;
        y += flip * (h - to); if (flip < 0) y -= to - from;                       /* Windows 98 turns a picture over by the sign of its height only, whatever the axis */
        if (y != (short)y || x != (short)x || room < 22) return 0;
        if (d.how == 1 || d.how == 2) { ys = from - low; k = scans; len = 0; }
        else { ys = 0; k = to - from; len = d.down ? high - to : from - low; }
        put32(o, SRCCOPY); put16(o + 4, usage); put16(o + 6, to - from); put16(o + 8, w); put16(o + 10, ys); put16(o + 12, xs);
        put16(o + 14, to - from); put16(o + 16, w); put16(o + 18, y); put16(o + 20, x);
        len = dib_fix(p + lead, n - lead, usage, len, k, o + 22, room - 22);
        *func = 0x0F43;
        return len ? 22 + len + (len & 1) : 0; }
    default: return 0;
    }
    if (n < lead || room < lead || !(len = dib_fix(p + lead, n - lead, usage, 0, 0, o + lead, room - lead))) return 0;
    memcpy(o, p, lead); len += lead;
    if (len & 1) o[len++] = 0;
    return len;
}
/* The WMF file in data (without the placeable header) -> a new one (free) with only the records that are in order, up to the first one with
 * a wrong length; Microsoft's GDI+ draws the same part. Pictures and texts are repaired where that is possible. An object that cannot be
 * made is replaced by an empty brush, so that the numbers of the others stay. NULL: no WMF file, or no memory */
BYTE *kx_wmf(const BYTE *data, UINT size, UINT *length)
{
    BYTE *out, *place; UINT at = 18, to = 18, most = 3, places = 1, hint = 0, saved = 0, spare; int mode = 8, window = 1, view = 1;
    if (size < 18 || w16(data + 2) != 9 || size > 0x20000000) return NULL;
    spare = size + 0x20000;                                                      /* for what repair adds: points that are not in the file */
    out = malloc((SIZE_T)size * 3 + spare + 32); place = calloc(65536, 1);
    if (!out || !place) { free(out); free(place); return NULL; }
    memcpy(out, data, 18);
    while (at + 6 <= size) {
        DWORD words = w32(data + at); UINT func = w16(data + at + 4), n, len; const BYTE *p = data + at + 6; BOOL fits, object;
        if (words < 3 || words > (size - at) / 2 || !func) break;
        n = words * 2 - 6;
        object = func == 0x00F7 || func == 0x00F8 || func == 0x0142 || func == 0x01F9 || (func >= 0x02FA && func <= 0x02FD) || func == 0x06FE || func == 0x06FF;
        if (object) {
            while (hint < 65535 && place[hint]) hint++;
            if (hint == 65535) break;
            place[hint] = 1; places = max(places, hint + 1);
            fits = object_ok(func, p, n);
        } else if ((fits = record_ok(func, p, n, &saved, place, places))) {
            if (func == 0x01F0) { place[w16(p)] = 0; hint = min(hint, w16(p)); }
            else if (func == 0x0103) mode = w16(p);
            else if (func == 0x020C) window = w16(p) & 0x8000 ? -1 : 1;
            else if (func == 0x020E) view = w16(p) & 0x8000 ? -1 : 1;
        }
        if (fits) { memcpy(out + to, data + at, words * 2); to += words * 2; most = max(most, words); }
        else if ((len = repair(&func, p, n, out + to + 6, (n * 2 + spare) & ~1u, mode < 2 ? 1 : mode < 7 ? -1 : window * view))) {
            if (len > n * 2) spare -= len - n * 2;
            put32(out + to, 3 + len / 2); put16(out + to + 4, func); to += 6 + len; most = max(most, 3 + len / 2);
        } else if (object) {
            static const BYTE none[14] = { 7, 0, 0, 0, 0xFC, 2, 1, 0 };          /* CreateBrushIndirect, BS_NULL */
            memcpy(out + to, none, 14); to += 14; most = max(most, 7);
        }
        at += words * 2;
    }
    memset(out + to, 0, 6); out[to] = 3; to += 6;
    out[6] = (BYTE)(to / 2); out[7] = (BYTE)(to >> 9); out[8] = (BYTE)(to >> 17); out[9] = (BYTE)(to >> 25);
    out[10] = (BYTE)places; out[11] = (BYTE)(places >> 8);
    out[12] = (BYTE)most; out[13] = (BYTE)(most >> 8); out[14] = (BYTE)(most >> 16); out[15] = (BYTE)(most >> 24);
    free(place); *length = to;
    return out;
}
