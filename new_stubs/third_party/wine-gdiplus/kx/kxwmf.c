/* kxwmf.c - KernelEx-NG (build NEXT): WMF files are checked before Windows gets them.
 * The player of Windows 98 (PlayMetaFile, SetWinMetaFileBits) believes everything in the file. A record of length 0 is played for ever, and
 * all of Windows stands still; the number of a function is an index into a table without a check, 0xFFFF jumps somewhere in GDI, and no
 * program starts any more. Native programs do that, too; here only the records Windows can take are handed on.
 * Own code, from the published description of the format. GPL-2.0 like the rest of KernelEx-NG. */
#include <windows.h>
#include <stdlib.h>
#include <string.h>
static UINT w16(const BYTE *p) { return p[0] | p[1] << 8; }
static DWORD w32(const BYTE *p) { return w16(p) | (DWORD)w16(p + 2) << 16; }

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
/* a packed DIB of n bytes */
static BOOL dib_ok(const BYTE *p, UINT n, UINT usage)
{
    DWORD head, w, h, bits, how = 0, used = 0, colors, extra = 0; ULONGLONG at;
    if (n < 12 || usage > 1) return FALSE;
    head = w32(p);
    if (head == 12) { w = w16(p + 4); h = w16(p + 6); if (w16(p + 8) != 1) return FALSE; bits = w16(p + 10); }
    else {
        if (head < 40 || head > 124 || n < head) return FALSE;
        w = w32(p + 4); h = w32(p + 8); if (h >> 31) h = 0 - h;
        if (w16(p + 12) != 1) return FALSE;
        bits = w16(p + 14); how = w32(p + 16); used = w32(p + 32);
    }
    if (!w || !h || w > 32767 || h > 32767 || used > 256) return FALSE;
    if (bits != 1 && bits != 4 && bits != 8 && bits != 16 && bits != 24 && bits != 32) return FALSE;
    colors = bits <= 8 ? used ? used : 1u << bits : used;
    if (bits <= 8 && colors > 1u << bits) return FALSE;
    if (how == 3 && (bits == 16 || bits == 32)) { if (head == 40) extra = 12; }
    else if (how == 1 ? bits != 8 : how == 2 ? bits != 4 : how) return FALSE;
    at = (ULONGLONG)head + extra + colors * (usage ? 2 : head == 12 ? 3 : 4);
    if (at >= n) return FALSE;
    if (how == 1 || how == 2) return !(w32(p + 8) >> 31) && rle_ok(p + at, n - (UINT)at, w, h, how == 2);
    return at + (ULONGLONG)((w * bits + 31) / 32 * 4) * h <= n;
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
    case 0x0D33: return n >= 18 && dib_ok(p + 18, n - 18, w16(p));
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
/* The WMF file in data (without the placeable header) -> a new one (free) with only the records that are in order, up to the first one with
 * a wrong length; Microsoft's GDI+ draws the same part. An object that cannot be made is replaced by an empty brush, so that the
 * numbers of the others stay. NULL: no WMF file, or no memory */
BYTE *kx_wmf(const BYTE *data, UINT size, UINT *length)
{
    BYTE *out, *place; UINT at = 18, to = 18, most = 3, places = 1, hint = 0, saved = 0;
    if (size < 18 || w16(data + 2) != 9 || size > 0x20000000) return NULL;
    out = malloc((SIZE_T)size * 3 + 32); place = calloc(65536, 1);
    if (!out || !place) { free(out); free(place); return NULL; }
    memcpy(out, data, 18);
    while (at + 6 <= size) {
        DWORD words = w32(data + at); UINT func = w16(data + at + 4), n; const BYTE *p = data + at + 6;
        if (words < 3 || words > (size - at) / 2 || !func) break;
        n = words * 2 - 6;
        if (func == 0x00F7 || func == 0x00F8 || func == 0x0142 || func == 0x01F9 || (func >= 0x02FA && func <= 0x02FD) || func == 0x06FE || func == 0x06FF) {                           /* everything that makes an object */
            while (hint < 65535 && place[hint]) hint++;
            if (hint == 65535) break;
            place[hint] = 1; places = max(places, hint + 1);
            if (!object_ok(func, p, n)) {
                static const BYTE none[14] = { 7, 0, 0, 0, 0xFC, 2, 1, 0 };      /* CreateBrushIndirect, BS_NULL */
                memcpy(out + to, none, 14); to += 14; at += words * 2; most = max(most, 7);
                continue;
            }
        } else if (!record_ok(func, p, n, &saved, place, places)) { at += words * 2; continue; }
        else if (func == 0x01F0) { place[w16(p)] = 0; hint = min(hint, w16(p)); }
        memcpy(out + to, data + at, words * 2); to += words * 2; at += words * 2; most = max(most, words);
    }
    memset(out + to, 0, 6); out[to] = 3; to += 6;
    out[6] = (BYTE)(to / 2); out[7] = (BYTE)(to >> 9); out[8] = (BYTE)(to >> 17); out[9] = (BYTE)(to >> 25);
    out[10] = (BYTE)places; out[11] = (BYTE)(places >> 8);
    out[12] = (BYTE)most; out[13] = (BYTE)(most >> 8); out[14] = (BYTE)(most >> 16); out[15] = (BYTE)(most >> 24);
    free(place); *length = to;
    return out;
}
