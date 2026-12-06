/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  LZX decompression for CABINET.DLL, written from Microsoft's published description of the LZX format (as used
 *  in cabinets): a 2^15..2^21 byte window; a bit stream of 16-bit little-endian words read from the top bit;
 *  verbatim, aligned-offset and uncompressed blocks; Huffman code lengths sent through a 20-symbol pretree as
 *  changes to the previous lengths; three repeated match offsets; output in 32 KB frames (a match may run past a
 *  frame's end into the next); the E8 call translation undone on each frame.
 */
#include "k95cab.h"

#define MAX_MAIN (256 + 50 * 8)
#define NUM_LENGTH 249

typedef struct
{
	int n, maxlen;
	u16 count[17];
	u16 symbol[MAX_MAIN];
} tree;

struct lzx_state
{
	void (*release)(void*);
	u8* window;
	u32 window_size, window_posn, frame_posn;
	u32 decoded, frame_abs;        /* bytes decoded so far and where the current frame starts (absolute) */
	u32 R0, R1, R2;
	int main_elements;
	int header_read, intel_started, block_type;
	int intel_filesize;
	u32 intel_curpos;
	u32 block_remaining, block_length;
	u32 frames;
	u8 main_len[MAX_MAIN], length_len[NUM_LENGTH], aligned_len[8], pre_len[20];
	tree main_t, length_t, aligned_t, pre_t;
	/* the bit reader over the current data block */
	const u8* in;
	unsigned inlen, ipos;
	u32 bitbuf;
	int bits;
	int err;
};

static u8 extra_bits[52];
static u32 position_base[52];
static int tables_ready;

static void make_tables(void)
{
	int i, j = 0;
	if (tables_ready)
		return;
	for (i = 0 ; i < 51 ; i += 2)
	{
		extra_bits[i] = (u8) j;
		extra_bits[i + 1] = (u8) j;
		if (i != 0 && j < 17)
			j++;
	}
	position_base[0] = 0;
	for (i = 0 ; i < 51 ; i++)
		position_base[i + 1] = position_base[i] + (1u << extra_bits[i]);
	tables_ready = 1;
}

/******************************** bits ********************************/

static void ensure(lzx_state* s, int n)
{
	while (s->bits < n)
	{
		u32 w = 0;
		if (s->ipos + 1 < s->inlen)
			w = s->in[s->ipos] | (s->in[s->ipos + 1] << 8);
		else if (s->ipos < s->inlen)
			w = s->in[s->ipos];
		s->ipos += 2;                   /* past the end: zero bits (the last frame may end early) */
		s->bitbuf |= w << (16 - s->bits);
		s->bits += 16;
	}
}

static u32 peek(lzx_state* s, int n)
{
	ensure(s, n);
	return n ? s->bitbuf >> (32 - n) : 0;
}

static void drop(lzx_state* s, int n)
{
	s->bitbuf <<= n;
	s->bits -= n;
}

static u32 readbits(lzx_state* s, int n)
{
	u32 v;
	if (!n)
		return 0;
	if (n > 16)
	{
		v = readbits(s, n - 16) << 16;
		return v | readbits(s, 16);
	}
	v = peek(s, n);
	drop(s, n);
	return v;
}

/******************************** Huffman ********************************/

static int build(tree* t, const u8* lens, int n)
{
	int i, left = 1;
	u16 offs[17];
	t->n = n;
	for (i = 0 ; i <= 16 ; i++)
		t->count[i] = 0;
	for (i = 0 ; i < n ; i++)
		t->count[lens[i]]++;
	t->count[0] = 0;
	for (i = 1 ; i <= 16 ; i++)
	{
		left <<= 1;
		left -= t->count[i];
		if (left < 0)
			return -1;                  /* over-subscribed */
	}
	offs[1] = 0;
	for (i = 1 ; i < 16 ; i++)
		offs[i + 1] = offs[i] + t->count[i];
	for (i = 0 ; i < n ; i++)
		if (lens[i])
			t->symbol[offs[lens[i]]++] = (u16) i;
	return 0;
}

/* canonical code, most significant bit first */
static int decode(lzx_state* s, const tree* t)
{
	u32 bits = peek(s, 16);
	int code = 0, first = 0, index = 0, len;
	for (len = 1 ; len <= 16 ; len++)
	{
		int count = t->count[len];
		code |= (bits >> (16 - len)) & 1;
		if (code - first < count)
		{
			drop(s, len);
			return t->symbol[index + (code - first)];
		}
		index += count;
		first += count;
		first <<= 1;
		code <<= 1;
	}
	s->err = 1;
	return 0;
}

/* code lengths [first, last) as changes through the pretree */
static int read_lengths(lzx_state* s, u8* lens, int first, int last)
{
	int x, z, y;
	for (x = 0 ; x < 20 ; x++)
		s->pre_len[x] = (u8) readbits(s, 4);
	if (build(&s->pre_t, s->pre_len, 20))
		return -1;
	for (x = first ; x < last ; )
	{
		z = decode(s, &s->pre_t);
		if (s->err)
			return -1;
		if (z == 17)
		{
			y = readbits(s, 4) + 4;
			while (y-- && x < last)
				lens[x++] = 0;
		}
		else if (z == 18)
		{
			y = readbits(s, 5) + 20;
			while (y-- && x < last)
				lens[x++] = 0;
		}
		else if (z == 19)
		{
			y = readbits(s, 1) + 4;
			z = decode(s, &s->pre_t);
			if (s->err)
				return -1;
			z = lens[x] - z;
			if (z < 0)
				z += 17;
			while (y-- && x < last)
				lens[x++] = (u8) z;
		}
		else
		{
			z = lens[x] - z;
			if (z < 0)
				z += 17;
			lens[x++] = (u8) z;
		}
	}
	return 0;
}

/******************************** state ********************************/

lzx_state* lzx_create(int window_bits, void* (*alloc)(unsigned long), void (*release)(void*))
{
	lzx_state* s;
	int slots;
	if (window_bits < 15 || window_bits > 21)
		return NULL;
	make_tables();
	s = (lzx_state*) alloc(sizeof(lzx_state));
	if (!s)
		return NULL;
	memset(s, 0, sizeof(*s));
	s->release = release;
	s->window_size = 1u << window_bits;
	s->window = (u8*) alloc(s->window_size);
	if (!s->window)
	{
		release(s);
		return NULL;
	}
	slots = window_bits == 20 ? 42 : window_bits == 21 ? 50 : window_bits * 2;
	s->main_elements = 256 + (slots << 3);
	lzx_reset(s);
	return s;
}

void lzx_destroy(lzx_state* s)
{
	if (s)
	{
		s->release(s->window);
		s->release(s);
	}
}

void lzx_reset(lzx_state* s)
{
	s->R0 = s->R1 = s->R2 = 1;
	s->header_read = 0;
	s->intel_started = 0;
	s->intel_filesize = 0;
	s->intel_curpos = 0;
	s->block_type = 0;
	s->block_remaining = s->block_length = 0;
	s->frames = 0;
	s->window_posn = s->frame_posn = 0;
	s->decoded = s->frame_abs = 0;
	memset(s->main_len, 0, sizeof(s->main_len));
	memset(s->length_len, 0, sizeof(s->length_len));
}

/******************************** decoding ********************************/

static void put(lzx_state* s, u8 b)
{
	s->window[s->window_posn] = b;
	s->window_posn = (s->window_posn + 1) & (s->window_size - 1);
}

static void copy_match(lzx_state* s, u32 offset, int len)
{
	u32 src = (s->window_posn - offset) & (s->window_size - 1);
	while (len--)
	{
		s->window[s->window_posn] = s->window[src];
		s->window_posn = (s->window_posn + 1) & (s->window_size - 1);
		src = (src + 1) & (s->window_size - 1);
	}
}

/* decodes at least run bytes of the current block; returns how many it decoded (a match may go further) */
static int decode_run(lzx_state* s, int run)
{
	int done = 0;
	while (done < run && !s->err)
	{
		int sym = decode(s, &s->main_t), len, slot;
		u32 offset;
		if (s->err)
			break;
		if (sym < 256)
		{
			put(s, (u8) sym);
			done++;
			continue;
		}
		sym -= 256;
		len = sym & 7;
		if (len == 7)
			len += decode(s, &s->length_t);
		len += 2;
		slot = sym >> 3;
		if (slot > 2)
		{
			int extra = extra_bits[slot];
			if (s->block_type == 2)
			{
				offset = position_base[slot] - 2;
				if (extra > 3)
				{
					offset += readbits(s, extra - 3) << 3;
					offset += decode(s, &s->aligned_t);
				}
				else if (extra == 3)
					offset += decode(s, &s->aligned_t);
				else if (extra > 0)
					offset += readbits(s, extra);
				else
					offset = 1;
			}
			else
				offset = slot != 3 ? position_base[slot] - 2 + readbits(s, extra) : 1;
			s->R2 = s->R1;
			s->R1 = s->R0;
			s->R0 = offset;
		}
		else if (slot == 0)
			offset = s->R0;
		else if (slot == 1)
		{
			offset = s->R1;
			s->R1 = s->R0;
			s->R0 = offset;
		}
		else
		{
			offset = s->R2;
			s->R2 = s->R0;
			s->R0 = offset;
		}
		copy_match(s, offset, len);
		done += len;
	}
	return done;
}

static int read_block_header(lzx_state* s)
{
	int i;
	/* the padding byte after an odd-sized uncompressed block */
	if (s->block_type == 3 && (s->block_length & 1))
		s->ipos++;
	s->block_type = readbits(s, 3);
	s->block_length = readbits(s, 16) << 8;
	s->block_length |= readbits(s, 8);
	s->block_remaining = s->block_length;
	switch (s->block_type)
	{
	case 2:
		for (i = 0 ; i < 8 ; i++)
			s->aligned_len[i] = (u8) readbits(s, 3);
		if (build(&s->aligned_t, s->aligned_len, 8))
			return -1;
		/* fall through: then the trees of a verbatim block */
	case 1:
		if (read_lengths(s, s->main_len, 0, 256) || read_lengths(s, s->main_len, 256, s->main_elements) ||
				build(&s->main_t, s->main_len, s->main_elements))
			return -1;
		if (s->main_len[0xE8])
			s->intel_started = 1;
		if (read_lengths(s, s->length_len, 0, NUM_LENGTH) || build(&s->length_t, s->length_len, NUM_LENGTH))
			return -1;
		return 0;
	case 3:
		/* byte-aligned from here: R0, R1, R2, then the raw bytes */
		s->intel_started = 1;
		ensure(s, 16);
		if (s->bits > 16)
			s->ipos -= 2;
		s->bits = 0;
		s->bitbuf = 0;
		if (s->ipos + 12 > s->inlen)
			return -1;
		s->R0 = s->in[s->ipos] | (s->in[s->ipos + 1] << 8) | (s->in[s->ipos + 2] << 16) | ((u32) s->in[s->ipos + 3] << 24);
		s->R1 = s->in[s->ipos + 4] | (s->in[s->ipos + 5] << 8) | (s->in[s->ipos + 6] << 16) | ((u32) s->in[s->ipos + 7] << 24);
		s->R2 = s->in[s->ipos + 8] | (s->in[s->ipos + 9] << 8) | (s->in[s->ipos + 10] << 16) | ((u32) s->in[s->ipos + 11] << 24);
		s->ipos += 12;
		return 0;
	}
	return -1;
}

int lzx_block(lzx_state* s, const u8* in, unsigned inlen, u8* out, unsigned outlen)
{
	int todo;
	u32 frame_end;
	if (outlen > 32768)
		return -1;
	s->in = in;
	s->inlen = inlen;
	s->ipos = 0;
	s->bitbuf = 0;
	s->bits = 0;
	s->err = 0;
	if (!s->header_read)
	{
		if (readbits(s, 1))
		{
			u32 hi = readbits(s, 16);
			s->intel_filesize = (int) ((hi << 16) | readbits(s, 16));
		}
		s->header_read = 1;
	}
	frame_end = s->frame_posn + outlen;
	/* bytes still missing in this frame (a match of the last frame may already have written some) */
	todo = (int) (s->frame_abs + outlen - s->decoded);
	while (todo > 0)
	{
		int run, got;
		if (!s->block_remaining)
		{
			if (read_block_header(s))
				return -1;
			if (!s->block_remaining)
				return -1;
		}
		run = (int) s->block_remaining < todo ? (int) s->block_remaining : todo;
		if (s->block_type == 3)
		{
			if (s->ipos + run > s->inlen)
				return -1;
			for (got = 0 ; got < run ; got++)
				put(s, s->in[s->ipos++]);
		}
		else
		{
			got = decode_run(s, run);
			if (s->err)
				return -1;
		}
		if ((u32) got > s->block_remaining)
			return -1;
		s->block_remaining -= got;
		s->decoded += got;
		todo -= got;
	}
	/* the frame: copied out, E8 translation undone */
	memcpy(out, s->window + s->frame_posn, outlen);
	if (s->intel_started && s->intel_filesize && s->frames < 32768 && outlen > 10)
	{
		u8* p = out;
		u8* end = out + outlen - 10;
		int curpos = (int) s->intel_curpos;
		while (p < end)
		{
			int abs_off, rel_off;
			if (*p++ != 0xE8)
			{
				curpos++;
				continue;
			}
			abs_off = p[0] | (p[1] << 8) | (p[2] << 16) | (p[3] << 24);
			if (abs_off >= -curpos && abs_off < s->intel_filesize)
			{
				rel_off = abs_off >= 0 ? abs_off - curpos : abs_off + s->intel_filesize;
				p[0] = (u8) rel_off;
				p[1] = (u8) (rel_off >> 8);
				p[2] = (u8) (rel_off >> 16);
				p[3] = (u8) (rel_off >> 24);
			}
			p += 4;
			curpos += 5;
		}
	}
	s->intel_curpos += outlen;
	s->frame_abs += outlen;
	s->frames++;
	s->frame_posn = frame_end & (s->window_size - 1);
	return 0;
}
