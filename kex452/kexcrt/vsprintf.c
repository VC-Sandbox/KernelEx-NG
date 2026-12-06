/*
 * vsprintf.c
 */

#include <stdarg.h>
#include <stddef.h>
/* clang port: mingw's <stdio.h> defines vsnprintf/vsprintf inline, which clashes with kexcrt's own */
int vsnprintf(char *buffer, size_t n, const char *format, va_list ap);

int vsprintf(char *buffer, const char *format, va_list ap)
{
	return vsnprintf(buffer, ~(size_t) 0, format, ap);
}
