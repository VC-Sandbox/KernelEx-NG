/*
 *  KernelEx - Open Watcom port of the VxD (GPL v2)
 *
 *  Diagnostic builds only (make -f Makefile.clang E9DEBUG=1): debug_printf for the VxD that writes to I/O port
 *  0E9h, which QEMU's isa-debugcon device records in a file on the host - so the VxD's DBGPRINTF and ShowError
 *  messages can be read on a retail Windows without a kernel debugger. Release builds do not contain this file.
 *  Formats: %s %c %d %u %x %X with optional zero padding and width, e.g. %08x.
 */
#include <stdarg.h>
#include "../debug.h"

static void e9_putc(char c);
#pragma aux e9_putc = "out 0E9h, al" parm [al];

static void e9_puts(const char* s)
{
	while (*s)
		e9_putc(*s++);
}

static void e9_num(unsigned long v, int base, int width, char pad, int neg)
{
	char buf[16];
	int n = 0;
	do {
		int d = (int) (v % base);
		buf[n++] = (char) (d < 10 ? '0' + d : 'a' + d - 10);
		v /= base;
	} while (v);
	if (neg)
		buf[n++] = '-';
	while (n < width)
		buf[n++] = pad;
	while (n)
		e9_putc(buf[--n]);
}

void e9_vprintf(const char* fmt, va_list ap)
{
	for (; *fmt; fmt++)
	{
		if (*fmt != '%')
		{
			e9_putc(*fmt);
			continue;
		}
		char pad = ' ';
		int width = 0;
		fmt++;
		if (*fmt == '0')
			pad = '0';
		while (*fmt >= '0' && *fmt <= '9')
			width = width * 10 + (*fmt++ - '0');
		switch (*fmt)
		{
		case 's': { const char* s = va_arg(ap, const char*); e9_puts(s ? s : "(null)"); break; }
		case 'c': e9_putc((char) va_arg(ap, int)); break;
		case 'd': { long v = va_arg(ap, long); e9_num(v < 0 ? -v : v, 10, width, pad, v < 0); break; }
		case 'u': e9_num(va_arg(ap, unsigned long), 10, width, pad, 0); break;
		case 'x': case 'X': case 'p': e9_num(va_arg(ap, unsigned long), 16, width, pad, 0); break;
		case 0: return;
		default: e9_putc(*fmt); break;
		}
	}
}

void debug_printf(const char* fmt, ...)
{
	va_list ap;
	e9_puts("VKRNLEX: ");
	va_start(ap, fmt);
	e9_vprintf(fmt, ap);
	va_end(ap);
	e9_putc('\n');
}
