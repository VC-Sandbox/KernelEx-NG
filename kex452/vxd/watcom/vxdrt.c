/*
 *  KernelEx - Open Watcom port of the VxD (GPL v2)
 *
 *  The few C runtime pieces the VxD needs without a C library (the VC6 build took them from libc.lib and
 *  util.c). Ring 0: no imports, no heap, no floating point.
 */
#include <stdlib.h>
#include <string.h>
/* defined against Watcom's own declarations, so callers and these functions agree on names and convention */

/* like util.c: stop in the debugger */
void abort(void)
{
	_asm int 3
}

/* Watcom C++ calls this for a constructor/destructor that is referenced but never defined */
void __wcpp_4_undefed_cdtor(void);
#pragma aux __wcpp_4_undefed_cdtor "__wcpp_4_undefed_cdtor_";
void __wcpp_4_undefed_cdtor(void)
{
	abort();
}

int strcmp(const char* a, const char* b)
{
	const unsigned char* x = (const unsigned char*) a;
	const unsigned char* y = (const unsigned char*) b;
	while (*x && *x == *y) { x++; y++; }
	return (int) *x - (int) *y;
}

int strncmp(const char* a, const char* b, size_t n)
{
	const unsigned char* x = (const unsigned char*) a;
	const unsigned char* y = (const unsigned char*) b;
	for (; n; n--, x++, y++) {
		if (*x != *y) return (int) *x - (int) *y;
		if (!*x) return 0;
	}
	return 0;
}
