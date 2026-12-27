/*
 * sse3core.h - KernelEx-NG: the SSE3 instructions computed with SSE2, for processors that have SSE2 but not SSE3 (Pentium M,
 * Pentium 4 Willamette / Northwood, early Athlon 64). One text for the ring-0 driver (vxd_sse3/kxsse3.c, Open Watcom), for
 * kexnt.dll (sse3_ext.c, GCC) and for the test programs (probes/sse3chk.c).
 *
 * All 13 SSE3 instructions but MONITOR / MWAIT (ring 0 only, never in a program):
 *   F3 0F 12 movsldup   F3 0F 16 movshdup   F2 0F 12 movddup   F2 0F F0 lddqu
 *   F2 0F 7C haddps     66 0F 7C haddpd     F2 0F 7D hsubps    66 0F 7D hsubpd   F2 0F D0 addsubps   66 0F D0 addsubpd
 *   DB /1 fisttp m32    DD /1 fisttp m64    DF /1 fisttp m16
 * What decides between them (Intel SDM volume 2, chapter 2 and the instruction pages): of F2 and F3 the last one counts and
 * both outrank 66; LOCK makes every one of them invalid; at most 15 bytes.
 *
 * The user of this file provides S3_CALL1(code, a) / S3_CALL2(code, a, b): call machine code with EAX = a, EDX = b that changes no
 * other general register. The SSE2 instructions themselves are bytes in tables, so no compiler option and no assembler has to know
 * SSE and no object file contains SSE outside a table.
 */
#ifndef SSE3CORE_H
#define SSE3CORE_H

typedef unsigned char  s3b;
typedef unsigned short s3w;
#if defined(__WATCOMC__) || defined(_WIN32)
typedef unsigned long  s3d;
#else
typedef unsigned int   s3d;       /* 32 bits */
#endif

enum { S3_NONE = 0, S3_MOVSLDUP, S3_MOVSHDUP, S3_MOVDDUP, S3_LDDQU, S3_HADDPS, S3_HADDPD, S3_HSUBPS, S3_HSUBPD, S3_ADDSUBPS, S3_ADDSUBPD, S3_FISTTP };

typedef struct {
	s3b op;             /* S3_... */
	s3b len;            /* bytes of the instruction */
	s3b reg;            /* xmm destination */
	s3b rm;             /* xmm source when !mem */
	s3b mem;            /* memory operand */
	s3b seg;            /* 0 default, else the override byte 26 2E 36 3E 64 65 */
	s3b ss;             /* default segment is SS (base EBP / ESP) */
	s3b size;           /* operand bytes: 16, 8, 4, 2 */
	s3b m;              /* the ModRM byte */
	s3b aligned;        /* 16-byte alignment required */
	s3d ea;             /* offset of the operand */
} S3INS;

/* gpr[] in the order of the instruction encoding: EAX ECX EDX EBX ESP EBP ESI EDI. b = the bytes at EIP, avail = how many may be read
 * (15 are always enough). Returns 1 = decoded, 0 = not one of ours, -1 = more bytes needed than avail. 32-bit code only. */
static int s3_decode(const s3b *b, int avail, const s3d *gpr, S3INS *o)
{
	int i = 0, rep = 0, p66 = 0, a16 = 0; s3b c, m, sib; s3d ea = 0;
	o->seg = 0; o->ss = 0; o->mem = 0; o->aligned = 0; o->ea = 0; o->rm = 0; o->op = S3_NONE;
#define S3_NEED(n) do { if (i + (n) > 15) return 0; if (i + (n) > avail) return -1; } while (0)
	for (;;) {
		S3_NEED(1);
		c = b[i++];
		if (c == 0xF2 || c == 0xF3) rep = c;
		else if (c == 0x66) p66 = 1;
		else if (c == 0x67) a16 = 1;
		else if (c == 0x26 || c == 0x2E || c == 0x36 || c == 0x3E || c == 0x64 || c == 0x65) o->seg = c;
		else break;                                             /* F0 (LOCK) ends up in "not ours" */
	}
	if (c == 0x0F) {
		S3_NEED(1);
		c = b[i++];
		o->size = 16; o->aligned = 1;
		if (rep == 0xF3) {
			if (c == 0x12) o->op = S3_MOVSLDUP;
			else if (c == 0x16) o->op = S3_MOVSHDUP;
		} else if (rep == 0xF2) {
			if (c == 0x12) { o->op = S3_MOVDDUP; o->size = 8; o->aligned = 0; }
			else if (c == 0xF0) { o->op = S3_LDDQU; o->aligned = 0; }
			else if (c == 0x7C) o->op = S3_HADDPS;
			else if (c == 0x7D) o->op = S3_HSUBPS;
			else if (c == 0xD0) o->op = S3_ADDSUBPS;
		} else if (p66) {
			if (c == 0x7C) o->op = S3_HADDPD;
			else if (c == 0x7D) o->op = S3_HSUBPD;
			else if (c == 0xD0) o->op = S3_ADDSUBPD;
		}
	} else if (c == 0xDB || c == 0xDD || c == 0xDF) {
		o->op = S3_FISTTP; o->size = c == 0xDB ? 4 : c == 0xDD ? 8 : 2;
	}
	if (!o->op) return 0;
	S3_NEED(1);
	m = o->m = b[i++];
	o->reg = (s3b)((m >> 3) & 7);
	if (o->op == S3_FISTTP && o->reg != 1) return 0;
	if ((m >> 6) == 3) {
		if (o->op == S3_FISTTP || o->op == S3_LDDQU) return 0;     /* fcmovne ... / invalid */
		o->rm = (s3b)(m & 7);
	} else {
		o->mem = 1;
		if (a16) {
			switch (m & 7) {
			case 0: ea = gpr[3] + gpr[6]; break;
			case 1: ea = gpr[3] + gpr[7]; break;
			case 2: ea = gpr[5] + gpr[6]; o->ss = 1; break;
			case 3: ea = gpr[5] + gpr[7]; o->ss = 1; break;
			case 4: ea = gpr[6]; break;
			case 5: ea = gpr[7]; break;
			case 6: if (m >> 6) { ea = gpr[5]; o->ss = 1; } break;
			case 7: ea = gpr[3]; break;
			}
			if ((m >> 6) == 1) { S3_NEED(1); ea += (s3d)(int)(signed char)b[i]; i++; }
			else if ((m >> 6) == 2 || (m & 7) == 6) { S3_NEED(2); ea += (s3d)b[i] | (s3d)b[i + 1] << 8; i += 2; }
			ea &= 0xFFFF;
		} else {
			int base = m & 7, d32 = (m >> 6) == 2;
			if (base == 4) {
				S3_NEED(1);
				sib = b[i++]; base = sib & 7;
				if (((sib >> 3) & 7) != 4) ea = gpr[(sib >> 3) & 7] << (sib >> 6);
			}
			if (base == 5 && (m >> 6) == 0) d32 = 1;
			else { ea += gpr[base]; if (base == 4 || base == 5) o->ss = 1; }
			if ((m >> 6) == 1) { S3_NEED(1); ea += (s3d)(int)(signed char)b[i]; i++; }
			else if (d32) { S3_NEED(4); ea += (s3d)b[i] | (s3d)b[i + 1] << 8 | (s3d)b[i + 2] << 16 | (s3d)b[i + 3] << 24; i += 4; }
		}
		o->ea = ea;
	}
	o->len = (s3b)i;
	return 1;
#undef S3_NEED
}

/* ---- machine code as data */
#define S3_M(i) (((s3d)(i)) << 19)
/* movups [eax], xmm_i / ret and movups xmm_i, [eax] / ret */
static const s3d s3_st[8] = { 0xC300110F | S3_M(0), 0xC300110F | S3_M(1), 0xC300110F | S3_M(2), 0xC300110F | S3_M(3),
                              0xC300110F | S3_M(4), 0xC300110F | S3_M(5), 0xC300110F | S3_M(6), 0xC300110F | S3_M(7) };
static const s3d s3_ld[8] = { 0xC300100F | S3_M(0), 0xC300100F | S3_M(1), 0xC300100F | S3_M(2), 0xC300100F | S3_M(3),
                              0xC300100F | S3_M(4), 0xC300100F | S3_M(5), 0xC300100F | S3_M(6), 0xC300100F | S3_M(7) };
/* movups xmm0,[eax] / movups xmm1,[edx] / OP xmm0,xmm1 / movups [eax],xmm0 / ret */
#define S3_AR(p, op) { 0x0F,0x10,0x00, 0x0F,0x10,0x0A, p, 0x0F,op,0xC1, 0x0F,0x11,0x00, 0xC3, 0,0 }
static const s3b s3_ar[4][16] = { S3_AR(0x3E, 0x58), S3_AR(0x3E, 0x5C), S3_AR(0x66, 0x58), S3_AR(0x66, 0x5C) };   /* addps subps addpd subpd (3E = no meaning) */
static const s3b s3_stmx[4] = { 0x0F, 0xAE, 0x18, 0xC3 };       /* stmxcsr [eax] */
static const s3b s3_ldmx[4] = { 0x0F, 0xAE, 0x10, 0xC3 };       /* ldmxcsr [eax] */
/* x87; fnstcw [eax] / fldcw [eax] / fnsave [eax] / frstor [eax] / fistp m16 m32 m64 [eax] */
static const s3b s3_fnstcw[4] = { 0xD9, 0x38, 0xC3, 0 }, s3_fldcw[4] = { 0xD9, 0x28, 0xC3, 0 };
static const s3b s3_fnsave[4] = { 0xDD, 0x30, 0xC3, 0 }, s3_frstor[4] = { 0xDD, 0x20, 0xC3, 0 };
static const s3b s3_fistp[3][4] = { { 0xDF, 0x18, 0xC3, 0 }, { 0xDB, 0x18, 0xC3, 0 }, { 0xDF, 0x38, 0xC3, 0 } };

#define S3_NAN32(x) (((x) & 0x7FFFFFFF) > 0x7F800000)

/* one operation on four singles or two doubles (code: 0 add, 1 sub, +2 = doubles) or, for ADDSUBxx (code 4 / 6), the subtraction of the first half
 * and the addition of the second half; the unused lanes compute 0 op 0, which raises nothing. a = the result. */
static void s3_arith(int code, s3d *a, const s3d *b)
{
	s3d c[4], d[4], e[4]; int i;
	if (code < 4) { S3_CALL2(s3_ar[code], a, b); return; }
	for (i = 0; i < 2; i++) { c[i] = a[i + 2]; d[i] = b[i + 2]; e[i] = b[i]; }
	for (; i < 4; i++) c[i] = d[i] = e[i] = a[i] = 0;
	code -= 4;
	S3_CALL2(s3_ar[code + 1], a, e); S3_CALL2(s3_ar[code], c, d);
	a[2] = c[0]; a[3] = c[1];
}

/* An unmasked overflow: "inexact" then tells about the result with an unlimited exponent (the program gets it scaled), but a masked overflow
 * always reports it. The same calculation with both operands of such a lane halved says which. */
static s3d s3_halved(int code, const s3d *r, s3d *a, s3d *b)
{
	int i, k, pd = code & 2, st = pd ? 2 : 1, sh = pd ? 20 : 23; s3d em = pd ? 0x7FF : 0xFF, f, *p;
	for (i = pd ? 1 : 0; i < 4; i += st) {
		if (((r[i] >> sh) & em) < em - 1 || ((a[i] >> sh) & em) == em || ((b[i] >> sh) & em) == em) continue;
		for (k = 0; k < 2; k++) { p = k ? b + i : a + i; if (((*p >> sh) & em) > 1) *p -= (s3d)1 << sh; }
	}
	f = 0x1F80; { s3d mx; S3_CALL1(s3_stmx, &mx); f |= mx & 0xE040; }
	S3_CALL1(s3_ldmx, &f); s3_arith(code, a, b); S3_CALL1(s3_stmx, &f);
	return f & 0x20;
}

/* dst = the destination register's value (changed), src = the operand (register or memory). MXCSR and its flags as the instruction leaves them.
 * Returns 1 = done; 0 = the program has an SSE exception unmasked and this one raises it: the flags are set in MXCSR, dst is unchanged. */
static int s3_xmm(int op, s3d *dst, const s3d *src)
{
	s3d a[4], b[4], a0[4], b0[4], save0[4], save1[4], mx, m2, un; int i, code, pd;
	switch (op) {
	case S3_MOVSLDUP: a[0] = src[0]; a[2] = src[2]; dst[0] = dst[1] = a[0]; dst[2] = dst[3] = a[2]; return 1;
	case S3_MOVSHDUP: a[1] = src[1]; a[3] = src[3]; dst[0] = dst[1] = a[1]; dst[2] = dst[3] = a[3]; return 1;
	case S3_MOVDDUP:  a[0] = src[0]; a[1] = src[1]; dst[0] = dst[2] = a[0]; dst[1] = dst[3] = a[1]; return 1;
	case S3_LDDQU:    for (i = 0; i < 4; i++) dst[i] = src[i]; return 1;
	case S3_HADDPS: case S3_HSUBPS:                                  /* pairs of dst, then pairs of src */
		a[0] = dst[0]; a[1] = dst[2]; a[2] = src[0]; a[3] = src[2];
		b[0] = dst[1]; b[1] = dst[3]; b[2] = src[1]; b[3] = src[3]; code = op == S3_HADDPS ? 0 : 1; break;
	case S3_HADDPD: case S3_HSUBPD:
		a[0] = dst[0]; a[1] = dst[1]; a[2] = src[0]; a[3] = src[1];
		b[0] = dst[2]; b[1] = dst[3]; b[2] = src[2]; b[3] = src[3]; code = op == S3_HADDPD ? 2 : 3; break;
	case S3_ADDSUBPS:                                                /* even elements subtracted, odd ones added */
		a[0] = dst[0]; a[1] = dst[2]; a[2] = dst[1]; a[3] = dst[3];
		b[0] = src[0]; b[1] = src[2]; b[2] = src[1]; b[3] = src[3]; code = 4; break;
	default: for (i = 0; i < 4; i++) { a[i] = dst[i]; b[i] = src[i]; } code = 6; break;
	}
	pd = code & 2;
	S3_CALL1(s3_stmx, &mx);
	m2 = (mx & ~(s3d)0x3F) | 0x1F80;                                /* same rounding and DAZ, nothing unmasked, no flags */
	un = ~(mx >> 7) & 0x3F;                                          /* exceptions the program wants */
	if (un & 0x10) m2 &= ~(s3d)0x8000;                               /* flush to zero has no effect with underflow unmasked */
	S3_CALL1(&s3_st[0], save0); S3_CALL1(&s3_st[1], save1);
	S3_CALL1(s3_ldmx, &m2);
	if (un) for (i = 0; i < 4; i++) { a0[i] = a[i]; b0[i] = b[i]; }
	s3_arith(code, a, b);
	S3_CALL1(s3_stmx, &m2);
	m2 &= 0x3F;
	if (un) {
		/* invalid operation and denormal operand are found before the calculation: with one of them unmasked and raised, the others
		 * (overflow, underflow, inexact) are not reported. A denormal result of an addition is always exact: no flag while underflow is
		 * masked, but an exception when it is not. */
		if (m2 & un & 3) m2 &= 3;
		else {
			if (un & 0x10)
				for (i = 0; i < 4; i += pd ? 2 : 1)
					if (pd ? !(a[i + 1] & 0x7FF00000) && (a[i] || (a[i + 1] & 0xFFFFF)) : !(a[i] & 0x7F800000) && (a[i] & 0x7FFFFF)) m2 |= 0x10;
			if (m2 & un & 8) m2 = (m2 & ~(s3d)0x20) | s3_halved(code, a, a0, b0);
		}
	}
	S3_CALL1(&s3_ld[0], save0); S3_CALL1(&s3_ld[1], save1);
	mx |= m2;
	S3_CALL1(s3_ldmx, &mx);
	if (m2 & un) return 0;
	if (code == 4) { dst[0] = a[0]; dst[1] = a[2]; dst[2] = a[1]; dst[3] = a[3]; }
	else for (i = 0; i < 4; i++) dst[i] = a[i];
	return 1;
}

/* FISTTP on the x87 registers as they are; out = the bytes to store. Not to be called with an unmasked exception pending (the instruction
 * itself waits: the program gets #MF first). Returns 1 = store and done, 0 = an unmasked invalid operation: nothing stored, nothing popped, the
 * exception is pending now, as the instruction leaves it. */
static int s3_fisttp(int size, s3d *out)
{
	s3w cw, c2; int k = size == 2 ? 0 : size == 4 ? 1 : 2;
	S3_CALL1(s3_fnstcw, &cw);
	out[0] = out[1] = 0;
	if ((cw & 0x21) == 0x21) {
		c2 = (s3w)(cw | 0x0C00);
		S3_CALL1(s3_fldcw, &c2);
		S3_CALL1(s3_fistp[k], out);
		S3_CALL1(s3_fldcw, &cw);
		return 1;
	} else {
		/* image: [0] control, [1] status, [2] tag, [3..6] pointers, registers from byte 28 */
		s3d im[27], i2[27], sw; int i;
		S3_CALL1(s3_fnsave, im);
		for (i = 0; i < 27; i++) i2[i] = im[i];
		sw = im[1] & 0xFFFF;
		i2[0] = im[0] | 0x0C3F; i2[1] = im[1] & ~(s3d)0x80FF;
		S3_CALL1(s3_frstor, i2);
		S3_CALL1(s3_fistp[k], out);
		S3_CALL1(s3_fnsave, i2);
		if ((i2[1] & 1) && !(cw & 1)) {
			im[1] = (im[1] & ~(s3d)0x0200) | (i2[1] & 0x41) | 0x8080;
			S3_CALL1(s3_frstor, im);
			return 0;
		}
		i2[0] = im[0];
		i2[1] |= sw & 0x7F;
		if (i2[1] & ~cw & 0x3F) i2[1] |= 0x8080;
		S3_CALL1(s3_frstor, i2);
		return 1;
	}
}
#endif
