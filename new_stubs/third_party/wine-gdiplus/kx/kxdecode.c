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

/* BMP and the other formats Windows 98 itself can read (LoadImage): through a temporary file */
static KIMG *gdi_decode(const BYTE *d, SIZE_T n)
{
    char tmp[MAX_PATH], dir[MAX_PATH]; HANDLE f; DWORD wr; HBITMAP hb; BITMAP bm; KIMG *img = NULL; HDC dc; BITMAPINFO bi;
    if (n < 2 || d[0] != 'B' || d[1] != 'M') return NULL;
    if (!GetTempPathA(MAX_PATH, dir) || !GetTempFileNameA(dir, "kgp", 0, tmp)) return NULL;
    f = CreateFileA(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return NULL;
    WriteFile(f, d, (DWORD)n, &wr, NULL); CloseHandle(f);
    hb = (HBITMAP)LoadImageA(NULL, tmp, IMAGE_BITMAP, 0, 0, LR_LOADFROMFILE | LR_CREATEDIBSECTION);
    DeleteFileA(tmp);
    if (!hb) return NULL;
    if (GetObjectA(hb, sizeof(bm), &bm) && bm.bmWidth > 0 && bm.bmHeight > 0 && (img = (KIMG *)zalloc(sizeof(KIMG))) &&
        (img->px = (DWORD *)zalloc((SIZE_T)bm.bmWidth * bm.bmHeight * 4))) {
        UINT i;
        img->magic = IMG_MAGIC; img->w = (UINT)bm.bmWidth; img->h = (UINT)bm.bmHeight;
        ZeroMemory(&bi, sizeof(bi)); bi.bmiHeader.biSize = sizeof(bi.bmiHeader); bi.bmiHeader.biWidth = bm.bmWidth;
        bi.bmiHeader.biHeight = -bm.bmHeight; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
        dc = GetDC(NULL);
        GetDIBits(dc, hb, 0, (UINT)bm.bmHeight, img->px, &bi, DIB_RGB_COLORS);
        ReleaseDC(NULL, dc);
        for (i = 0; i < img->w * img->h; i++) img->px[i] |= 0xFF000000UL;   /* BMPs are opaque */
    } else if (img) { zfree(img); img = NULL; }
    DeleteObject(hb);
    return img;
}
/* Build 204: JPEG through Windows' own decoder. Without WIC, Wine's GDI+ cannot read JPEG; Groove (Office 2007) drew
 * "Invalid or unsupported image format." for every JPEG of its dialogs (GDIPDBG: all failing streams start FF D8 FF).
 * OleLoadPicture (OLEAUT32, Windows 98 with Internet Explorer) decodes JPEG into a bitmap; GetDIBits copies it out as
 * 32-bit BGRA, opaque. */
static KIMG *ole_decode(const BYTE *d, SIZE_T n)
{
    HGLOBAL hg; void *p; IStream *st = NULL; IPicture *pic = NULL; KIMG *img = NULL; OLE_HANDLE h = 0; SHORT type = 0;
    BITMAP bm; BITMAPINFOHEADER bi; HDC dc; UINT i;
    if (n < 4 || d[0] != 0xFF || d[1] != 0xD8 || d[2] != 0xFF) return NULL;
    if (!(hg = GlobalAlloc(GMEM_MOVEABLE, n))) return NULL;
    if (!(p = GlobalLock(hg))) { GlobalFree(hg); return NULL; }
    cpy(p, d, n); GlobalUnlock(hg);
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
/* build NEXT: GIF, the first picture of the file, from the GIF89a specification. Clip Organizer 2010 (MSO.DLL,
 * GdipLoadImageFromStreamICM) drew every GIF thumbnail black: no WIC, and the decoders here knew PNG, BMP and JPEG only.
 * The picture has the size of the logical screen; what the first image does not cover and its transparent colour stay
 * transparent. A file cut short keeps the rows it has. Later pictures of an animation are not read. */
typedef struct { const BYTE *d; SIZE_T n, pos; UINT left; DWORD acc; int bits; } GIFIN;
static int gif_code(GIFIN *g, int size)
{
    int c;
    while (g->bits < size) {
        if (!g->left) {   /* next data sub-block; length 0 ends the data */
            if (g->pos >= g->n || !(g->left = g->d[g->pos++])) return -1;
        }
        if (g->pos >= g->n) return -1;
        g->acc |= (DWORD)g->d[g->pos++] << g->bits; g->bits += 8; g->left--;
    }
    c = (int)(g->acc & ((1UL << size) - 1)); g->acc >>= size; g->bits -= size;
    return c;
}
static KIMG *gif_decode(const BYTE *d, SIZE_T n)
{
    static const BYTE istart[4] = {0,4,2,1}, istep[4] = {8,8,4,2};
    const BYTE *gpal = NULL, *pal; UINT gcol = 0, col, w, h, x0, y0, iw, ih, x = 0, y = 0, pass = 0, lace; int trans = -1;
    SIZE_T p = 13; KIMG *img; GIFIN g; int min, size, clear, next, prev = -1, first = 0;
    WORD *link; BYTE *suf, *stack;
    if (n < 14 || d[0] != 'G' || d[1] != 'I' || d[2] != 'F' || d[3] != '8' || (d[4] != '7' && d[4] != '9') || d[5] != 'a') return NULL;
    w = d[6] | d[7] << 8; h = d[8] | d[9] << 8;
    if (d[10] & 0x80) { gcol = 2U << (d[10] & 7); gpal = d + p; p += 3 * gcol; }
    for (;;) {   /* blocks before the first image */
        if (p >= n) return NULL;
        if (d[p] == 0x2C) break;
        if (d[p] != 0x21 || p + 2 >= n) return NULL;
        if (d[p + 1] == 0xF9 && p + 6 < n && d[p + 2] >= 4 && (d[p + 3] & 1)) trans = d[p + 6];
        for (p += 2; p < n && d[p]; p += (SIZE_T)d[p] + 1) ;
        p++;
    }
    if (p + 11 > n) return NULL;
    x0 = d[p+1] | d[p+2] << 8; y0 = d[p+3] | d[p+4] << 8; iw = d[p+5] | d[p+6] << 8; ih = d[p+7] | d[p+8] << 8;
    lace = d[p+9] & 0x40; pal = gpal; col = gcol;
    if (d[p+9] & 0x80) { col = 2U << (d[p+9] & 7); pal = d + p + 10; p += 3 * col; }
    p += 10;
    if (!iw || !ih || !pal || p + 1 >= n) return NULL;
    if (!w || !h) { w = x0 + iw; h = y0 + ih; }   /* some writers leave the screen size out */
    if (w > 32767 || h > 32767 || w * h > 0x8000000UL) return NULL;
    min = d[p++]; if (min < 1 || min > 8) return NULL;
    if (!(img = (KIMG *)zalloc(sizeof(KIMG)))) return NULL;
    img->magic = IMG_MAGIC; img->w = w; img->h = h; img->px = (DWORD *)zalloc((SIZE_T)w * h * 4);
    link = (WORD *)zalloc(4096 * (sizeof(WORD) + 2) + 1);
    if (!img->px || !link) { zfree(img->px); zfree(link); zfree(img); return NULL; }
    suf = (BYTE *)(link + 4096); stack = suf + 4096;
    g.d = d; g.n = n; g.pos = p; g.left = 0; g.acc = 0; g.bits = 0;
    clear = 1 << min; next = clear + 2; size = min + 1;
    while (y < ih) {
        int code = gif_code(&g, size), c = code, k = 0;
        if (code < 0 || code == clear + 1) break;
        if (code == clear) { next = clear + 2; size = min + 1; prev = -1; continue; }
        if (prev < 0) { if (code > clear) break; first = code; stack[k++] = (BYTE)code; }
        else {
            if (code > next || (code == next && next > 4095)) break;   /* not a code yet: damaged file */
            if (code == next) { stack[k++] = (BYTE)first; c = prev; }
            while (c > clear && k < 4096) { stack[k++] = suf[c]; c = link[c]; }
            first = c; stack[k++] = (BYTE)c;
            if (next < 4096) {
                link[next] = (WORD)prev; suf[next] = (BYTE)first; next++;
                if (next == 1 << size && size < 12) size++;
            }
        }
        prev = code;
        while (k && y < ih) {
            UINT v = stack[--k];
            if (x0 + x < w && y0 + y < h && (int)v != trans && v < col && (SIZE_T)(pal - d) + 3 * v + 2 < n)
                img->px[(SIZE_T)(y0 + y) * w + x0 + x] = 0xFF000000UL | (DWORD)pal[3*v] << 16 | (DWORD)pal[3*v+1] << 8 | pal[3*v+2];
            if (++x < iw) continue;
            x = 0;
            if (!lace) y++;
            else for (y += istep[pass]; y >= ih && pass < 3; y = istart[pass]) pass++;
        }
    }
    zfree(link);
    return img;
}
static KIMG *decode_any(const BYTE *d, SIZE_T n)
{
    KIMG *i = png_decode(d, n);
    if (!i) i = gdi_decode(d, n);
    if (!i) i = ole_decode(d, n);
    return i ? i : gif_decode(d, n);
}

/* the whole stream -> PNG/BMP/JPEG/GIF decoder -> a 32bppPARGB GpBitmap; format = ImageFormatPNG / BMP / JPEG / GIF */
GpStatus kx_decode_fallback(IStream *st, GpImage **image, GUID *format)
{
    STATSTG ss; LARGE_INTEGER z; ULONG got; BYTE *buf; KIMG *img; GpBitmap *bmp = NULL; BitmapData bd; GpRect r; UINT y;
    static const GUID png = {0xb96b3caf,0x0728,0x11d3,{0x9d,0x7b,0x00,0x00,0xf8,0x1e,0xf3,0x2e}};
    static const GUID bmpf = {0xb96b3cab,0x0728,0x11d3,{0x9d,0x7b,0x00,0x00,0xf8,0x1e,0xf3,0x2e}};
    static const GUID giff = {0xb96b3cb0,0x0728,0x11d3,{0x9d,0x7b,0x00,0x00,0xf8,0x1e,0xf3,0x2e}};
    static const GUID jpg = {0xb96b3cae,0x0728,0x11d3,{0x9d,0x7b,0x00,0x00,0xf8,0x1e,0xf3,0x2e}};
    if (FAILED(IStream_Stat(st, &ss, STATFLAG_NONAME)) || !ss.cbSize.LowPart || ss.cbSize.HighPart) return UnknownImageFormat;
    z.QuadPart = 0;
    if (FAILED(IStream_Seek(st, z, STREAM_SEEK_SET, NULL))) return UnknownImageFormat;
    if (!(buf = (BYTE *)zalloc(ss.cbSize.LowPart))) return OutOfMemory;
    if (FAILED(IStream_Read(st, buf, ss.cbSize.LowPart, &got)) || got != ss.cbSize.LowPart) { zfree(buf); return UnknownImageFormat; }
    img = decode_any(buf, got);
    if (img && format) *format = (got > 1 && buf[0] == 'B' && buf[1] == 'M') ? bmpf : (got > 1 && buf[0] == 0xFF && buf[1] == 0xD8) ? jpg
                               : (got > 1 && buf[0] == 'G' && buf[1] == 'I') ? giff : png;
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
