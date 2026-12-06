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
