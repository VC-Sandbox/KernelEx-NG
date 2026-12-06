/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  MSZIP for CABINET.DLL: deflate (RFC 1951) data blocks, each starting with "CK", whose matches may reach into
 *  the previous block's 32 KB (the cabinet format's rule). Written from RFC 1951.
 */
#include "k95cab.h"

typedef struct
{
	const u8* in;
	unsigned inlen, pos;
	u32 bits;
	int nbits;
	int err;
} bitin;

static u32 getbits(bitin* b, int n)
{
	u32 v;
	while (b->nbits < n)
	{
		if (b->pos >= b->inlen)
		{
			b->err = 1;
			return 0;
		}
		b->bits |= (u32) b->in[b->pos++] << b->nbits;
		b->nbits += 8;
	}
	v = b->bits & ((1u << n) - 1);
	b->bits >>= n;
	b->nbits -= n;
	return v;
}

/* canonical Huffman decoding (count/symbol tables, as RFC 1951 describes the codes) */
typedef struct { u16 count[16]; u16 symbol[288]; } huff;

static int build(huff* h, const u8* lens, int n)
{
	u16 offs[16];
	int i, left = 1;
	for (i = 0 ; i < 16 ; i++)
		h->count[i] = 0;
	for (i = 0 ; i < n ; i++)
		h->count[lens[i]]++;
	if (h->count[0] == n)
		return 0;
	for (i = 1 ; i < 16 ; i++)
	{
		left <<= 1;
		left -= h->count[i];
		if (left < 0)
			return -1;
	}
	offs[1] = 0;
	for (i = 1 ; i < 15 ; i++)
		offs[i + 1] = offs[i] + h->count[i];
	for (i = 0 ; i < n ; i++)
		if (lens[i])
			h->symbol[offs[lens[i]]++] = (u16) i;
	return 0;
}

static int decode(bitin* b, const huff* h)
{
	int code = 0, first = 0, index = 0, len;
	for (len = 1 ; len < 16 ; len++)
	{
		int count;
		code |= getbits(b, 1);
		if (b->err)
			return -1;
		count = h->count[len];
		if (code - count < first)
			return h->symbol[index + (code - first)];
		index += count;
		first += count;
		first <<= 1;
		code <<= 1;
	}
	return -1;
}

static const u16 lbase[29] = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
		131, 163, 195, 227, 258 };
static const u8 lext[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
static const u16 dbase[30] = { 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
		2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577 };
static const u8 dext[30] = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };

void mszip_reset(mszip_state* s)
{
	s->hist = 0;
}

/* output goes to s->window + s->hist + n; matches may go back into the history */
static int codes(bitin* b, mszip_state* s, unsigned* n, unsigned max, const huff* lc, const huff* dc)
{
	u8* w = s->window + s->hist;
	for (;;)
	{
		int sym = decode(b, lc);
		if (sym < 0)
			return -1;
		if (sym < 256)
		{
			if (*n >= max)
				return -1;
			w[(*n)++] = (u8) sym;
		}
		else if (sym == 256)
			return 0;
		else
		{
			unsigned len, dist;
			sym -= 257;
			if (sym >= 29)
				return -1;
			len = lbase[sym] + getbits(b, lext[sym]);
			sym = decode(b, dc);
			if (sym < 0 || sym >= 30)
				return -1;
			dist = dbase[sym] + getbits(b, dext[sym]);
			if (b->err || dist > *n + s->hist || *n + len > max)
				return -1;
			while (len--)
			{
				w[*n] = w[(int) *n - (int) dist];
				(*n)++;
			}
		}
	}
}

int mszip_block(mszip_state* s, const u8* in, unsigned inlen, u8* out, unsigned outlen)
{
	bitin b;
	unsigned n = 0;
	int last;
	if (inlen < 2 || in[0] != 'C' || in[1] != 'K' || outlen > 32768)
		return -1;
	b.in = in + 2;
	b.inlen = inlen - 2;
	b.pos = 0;
	b.bits = 0;
	b.nbits = 0;
	b.err = 0;
	do
	{
		int type;
		last = getbits(&b, 1);
		type = getbits(&b, 2);
		if (b.err)
			return -1;
		if (type == 0)
		{
			/* stored: byte boundary, LEN, NLEN, data */
			unsigned len;
			b.bits = 0;
			b.nbits = 0;
			if (b.pos + 4 > b.inlen)
				return -1;
			len = b.in[b.pos] | (b.in[b.pos + 1] << 8);
			if ((len ^ 0xffff) != (unsigned) (b.in[b.pos + 2] | (b.in[b.pos + 3] << 8)))
				return -1;
			b.pos += 4;
			if (b.pos + len > b.inlen || n + len > 32768)
				return -1;
			memcpy(s->window + s->hist + n, b.in + b.pos, len);
			b.pos += len;
			n += len;
		}
		else if (type == 1)
		{
			static huff lc, dc;
			static int ready;
			if (!ready)
			{
				u8 l[288];
				int i;
				for (i = 0 ; i < 144 ; i++) l[i] = 8;
				for ( ; i < 256 ; i++) l[i] = 9;
				for ( ; i < 280 ; i++) l[i] = 7;
				for ( ; i < 288 ; i++) l[i] = 8;
				build(&lc, l, 288);
				for (i = 0 ; i < 30 ; i++) l[i] = 5;
				build(&dc, l, 30);
				ready = 1;
			}
			if (codes(&b, s, &n, 32768, &lc, &dc))
				return -1;
		}
		else if (type == 2)
		{
			static const u8 order[19] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };
			u8 lens[320];
			huff lc, dc, cc;
			int nlen = getbits(&b, 5) + 257, ndist = getbits(&b, 5) + 1, ncode = getbits(&b, 4) + 4, i;
			if (b.err || nlen > 286 || ndist > 30)
				return -1;
			for (i = 0 ; i < 19 ; i++)
				lens[order[i]] = i < ncode ? (u8) getbits(&b, 3) : 0;
			if (build(&cc, lens, 19))
				return -1;
			for (i = 0 ; i < nlen + ndist ; )
			{
				int sym = decode(&b, &cc), rep = 0, val = 0;
				if (sym < 0)
					return -1;
				if (sym < 16)
				{
					lens[i++] = (u8) sym;
					continue;
				}
				if (sym == 16)
				{
					if (!i)
						return -1;
					val = lens[i - 1];
					rep = 3 + getbits(&b, 2);
				}
				else if (sym == 17)
					rep = 3 + getbits(&b, 3);
				else
					rep = 11 + getbits(&b, 7);
				if (i + rep > nlen + ndist)
					return -1;
				while (rep--)
					lens[i++] = (u8) val;
			}
			if (build(&lc, lens, nlen) || build(&dc, lens + nlen, ndist))
				return -1;
			if (codes(&b, s, &n, 32768, &lc, &dc))
				return -1;
		}
		else
			return -1;
		if (b.err)
			return -1;
	}
	while (!last);
	if (n != outlen)
		return -1;
	memcpy(out, s->window + s->hist, n);
	/* the last 32 KB of output are the history of the next block */
	{
		unsigned total = s->hist + n, keep = total < 32768 ? total : 32768;
		memmove(s->window, s->window + total - keep, keep);
		s->hist = keep;
	}
	return 0;
}

/******************************** compression ********************************/

/* LZ77 with deflate's fixed codes (RFC 1951 3.2.6), each block on its own; stored when that is smaller */
typedef struct
{
	u8* out;
	unsigned pos;
	u32 bits;
	int nbits;
} bitout;

static void putbits(bitout* b, u32 v, int n)
{
	b->bits |= v << b->nbits;
	b->nbits += n;
	while (b->nbits >= 8)
	{
		b->out[b->pos++] = (u8) b->bits;
		b->bits >>= 8;
		b->nbits -= 8;
	}
}

/* a Huffman code goes out most significant bit first */
static void putcode(bitout* b, u32 code, int len)
{
	u32 r = 0;
	int i;
	for (i = 0 ; i < len ; i++)
		r |= ((code >> i) & 1) << (len - 1 - i);
	putbits(b, r, len);
}

static void put_lit(bitout* b, int sym)
{
	if (sym < 144)
		putcode(b, 0x30 + sym, 8);
	else if (sym < 256)
		putcode(b, 0x190 + sym - 144, 9);
	else if (sym < 280)
		putcode(b, sym - 256, 7);
	else
		putcode(b, 0xC0 + sym - 280, 8);
}

static void put_match(bitout* b, unsigned len, unsigned dist)
{
	int i;
	for (i = 28 ; lbase[i] > len ; i--)
		;
	put_lit(b, 257 + i);
	if (lext[i])
		putbits(b, len - lbase[i], lext[i]);
	for (i = 29 ; dbase[i] > dist ; i--)
		;
	putcode(b, i, 5);
	if (dext[i])
		putbits(b, dist - dbase[i], dext[i]);
}

unsigned mszip_compress(const u8* in, unsigned n, u8* out, void* work)
{
	u16* head = (u16*) work;            /* 32768 hash heads (position + 1) */
	u16* prev = head + 32768;           /* 32768 chain links (position + 1) */
	u8* tmp = (u8*) (prev + 32768);     /* the fixed-code attempt (it may grow past n) */
	bitout b;
	unsigned i = 0;
	memset(head, 0, 32768 * sizeof(u16));
	b.out = tmp;
	b.pos = 0;
	b.bits = 0;
	b.nbits = 0;
	putbits(&b, 1, 1);                  /* last block */
	putbits(&b, 1, 2);                  /* fixed codes */
	while (i < n && b.pos < n)
	{
		unsigned best = 0, bdist = 0;
		if (i + 3 <= n)
		{
			unsigned h = ((in[i] << 10) ^ (in[i + 1] << 5) ^ in[i + 2]) & 32767, cand = head[h], chain = 64;
			while (cand && chain--)
			{
				unsigned p = cand - 1, l = 0, max = n - i < 258 ? n - i : 258;
				while (l < max && in[p + l] == in[i + l])
					l++;
				if (l > best)
				{
					best = l;
					bdist = i - p;
					if (l == max)
						break;
				}
				cand = prev[p];
			}
			prev[i] = head[h];
			head[h] = (u16) (i + 1);
		}
		if (best >= 3)
		{
			unsigned k;
			put_match(&b, best, bdist);
			for (k = 1 ; k < best ; k++)
				if (i + k + 3 <= n)
				{
					unsigned h = ((in[i + k] << 10) ^ (in[i + k + 1] << 5) ^ in[i + k + 2]) & 32767;
					prev[i + k] = head[h];
					head[h] = (u16) (i + k + 1);
				}
			i += best;
		}
		else
			put_lit(&b, in[i++]);
	}
	if (i >= n)
	{
		put_lit(&b, 256);
		if (b.nbits)
			putbits(&b, 0, 8 - b.nbits);
		if (b.pos < n + 5)
		{
			out[0] = 'C';
			out[1] = 'K';
			memcpy(out + 2, tmp, b.pos);
			return b.pos + 2;
		}
	}
	/* stored: last block, type 0, byte boundary, LEN, NLEN */
	out[0] = 'C';
	out[1] = 'K';
	out[2] = 1;
	out[3] = (u8) n;
	out[4] = (u8) (n >> 8);
	out[5] = (u8) ~n;
	out[6] = (u8) (~n >> 8);
	memcpy(out + 7, in, n);
	return n + 7;
}
