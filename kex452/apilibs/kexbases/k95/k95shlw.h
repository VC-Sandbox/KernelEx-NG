/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  Helpers shared by the k95 SHLWAPI files.
 */
#ifndef __K95SHLW_H
#define __K95SHLW_H

#include <windows.h>

int k95_wlen(LPCWSTR s);
char* k95_w2a(LPCWSTR w);                 /* heap copy, NULL for NULL; free with k95_free */
void k95_free(void* p);
int k95_a2w(LPCSTR a, LPWSTR w, int cch); /* into a buffer; returns characters without the terminator */
FARPROC k95_shfn(const char* dll, const char* name);  /* GetProcAddress, loading the DLL if needed */
int k95_strnicmp(const char* a, const char* b, int n); /* ASCII case-insensitive (kexcrt has no _strnicmp) */
int k95_strcspn(const char* s, const char* set);

#endif
