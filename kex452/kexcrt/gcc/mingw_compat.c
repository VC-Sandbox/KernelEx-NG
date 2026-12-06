/*
 *  KernelEx - clang port helpers for the mingw headers (GPL v2, see LICENSE).
 *
 *  mingw's <stdio.h> turns vsnprintf/snprintf calls in C files into an inline wrapper that calls
 *  __ms_vsnprintf (msvcrt). KernelEx has no msvcrt: forward it to kexcrt's own vsnprintf.
 */
#include <stdarg.h>
#include <stddef.h>

int vsnprintf(char *buffer, size_t n, const char *format, va_list ap);

int __ms_vsnprintf(char *buffer, size_t n, const char *format, va_list ap)
{
	return vsnprintf(buffer, n, format, ap);
}

/*
 *  _control87 - VC6 took it from its static C runtime (libc.lib); kexbasen's unifwd.c saves and restores the
 *  x87 control word with it around loading unicows.dll. Same interface and bit values as MSVC's <float.h>,
 *  so a value read with _control87(0, 0) restores exactly.
 */
static const struct { unsigned int ms, hw; } cw_map[] = {
	{ 0x00000010, 0x0001 },	/* _EM_INVALID    <-> IM */
	{ 0x00080000, 0x0002 },	/* _EM_DENORMAL   <-> DM */
	{ 0x00000008, 0x0004 },	/* _EM_ZERODIVIDE <-> ZM */
	{ 0x00000004, 0x0008 },	/* _EM_OVERFLOW   <-> OM */
	{ 0x00000002, 0x0010 },	/* _EM_UNDERFLOW  <-> UM */
	{ 0x00000001, 0x0020 },	/* _EM_INEXACT    <-> PM */
	{ 0x00040000, 0x1000 },	/* _IC_AFFINE     <-> IC */
};

static unsigned int cw_hw_to_ms(unsigned short hw)
{
	unsigned int ms = 0, i;
	for (i = 0; i < sizeof(cw_map) / sizeof(cw_map[0]); i++)
		if (hw & cw_map[i].hw) ms |= cw_map[i].ms;
	switch (hw & 0x0C00) {	/* rounding: near 0, _RC_DOWN 0x100, _RC_UP 0x200, _RC_CHOP 0x300 */
	case 0x0400: ms |= 0x100; break;
	case 0x0800: ms |= 0x200; break;
	case 0x0C00: ms |= 0x300; break;
	}
	switch (hw & 0x0300) {	/* precision: _PC_24 0x20000, _PC_53 0x10000, _PC_64 0 */
	case 0x0000: ms |= 0x20000; break;
	case 0x0200: ms |= 0x10000; break;
	}
	return ms;
}

static unsigned short cw_ms_to_hw(unsigned int ms, unsigned short keep)
{
	unsigned short hw = keep & ~(0x003F | 0x1000 | 0x0C00 | 0x0300);
	unsigned int i;
	for (i = 0; i < sizeof(cw_map) / sizeof(cw_map[0]); i++)
		if (ms & cw_map[i].ms) hw |= cw_map[i].hw;
	switch (ms & 0x300) {
	case 0x100: hw |= 0x0400; break;
	case 0x200: hw |= 0x0800; break;
	case 0x300: hw |= 0x0C00; break;
	}
	switch (ms & 0x30000) {
	case 0x20000: break;			/* 24 bit */
	case 0x10000: hw |= 0x0200; break;	/* 53 bit */
	default: hw |= 0x0300; break;		/* 64 bit */
	}
	return hw;
}

unsigned int __cdecl _control87(unsigned int newval, unsigned int mask)
{
	unsigned short hw;
	unsigned int ms;
	__asm__ volatile ("fnstcw %0" : "=m" (hw));
	ms = cw_hw_to_ms(hw);
	if (mask) {
		ms = (ms & ~mask) | (newval & mask);
		hw = cw_ms_to_hw(ms, hw);
		__asm__ volatile ("fldcw %0" : : "m" (hw));
	}
	return ms;
}
