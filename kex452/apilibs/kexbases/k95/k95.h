/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  K95API: a function Windows 98 has and Windows 95 lacks, implemented for programs on Windows 95.
 *  tools/k95gen.py finds every K95API in apilibs/kexbases/k95/*.c and puts it into the Windows 95 API tables
 *  (k95_apilist.c), which kexbases adds only on Windows 95 - Windows 98/ME never see these functions.
 *  The symbol is _k95_<name>@<N>, so it never collides with the import library's _<name>@<N>.
 */
#ifndef __K95_H
#define __K95_H

#include <windows.h>

#define K95API(dll, ret, name, N, params) \
	extern "C" ret WINAPI k95_##name params __asm__("_k95_" #name "@" #N); \
	extern "C" ret WINAPI k95_##name params

/* kexGetVersion() & 0x8000ffff == 0x80000004 is the run-time test used elsewhere; here GetVersion is enough */
static inline BOOL k95_is_win95(void)
{
	DWORD v = GetVersion();
	return LOBYTE(LOWORD(v)) == 4 && HIBYTE(LOWORD(v)) == 0;
}

/* per-process state of the k95 functions: kexbases.dll is in the shared arena (all its sections are shared by
 * every process), so anything that belongs to one process lives here - KernelEx process storage, created on
 * first use. cs guards the whole block. */
#define K95_MAX_CRYPTREF 64
#define K95_MAX_RASWATCH 16
typedef struct
{
	CRITICAL_SECTION cs;
	LANGID mui_lang;                                                          /* InitMUILanguage */
	struct { ULONG_PTR h; LONG n; } cryptref[K95_MAX_CRYPTREF];               /* CryptContextAddRef */
	struct { HANDLE conn, ev; DWORD flags; int count; BOOL present; } ras[K95_MAX_RASWATCH];
	HANDLE ras_thread;                                                        /* RasConnectionNotification */
	void* edf_proc;                                                           /* EnumDateFormatsExA */
	DWORD edf_cal;
	struct { BYTE* base; DWORD size; } ww[64];                                /* MEM_WRITE_WATCH regions */
	DWORD thread_ref_tls;                                                     /* SHGet/SetThreadRef: TLS index + 1 */
	HANDLE block_thread;                                                      /* BlockInput: the hook thread */
	DWORD block_tid, block_caller, block_next;
	struct { DWORD tid; HHOOK get, call; HMENU menu; UINT id; } nbp[8];            /* MNS_NOTIFYBYPOS hooks */
} k95_proc;

k95_proc* k95_get_proc(void);   /* NULL only when out of memory */

/* VirtualAlloc with MEM_WRITE_WATCH for Windows 95 (k95_kernel32.c); also used by VirtualAllocEx_new */
extern "C" LPVOID WINAPI k95_VirtualAlloc(LPVOID, SIZE_T, DWORD, DWORD) __asm__("_k95_VirtualAlloc@16");
extern "C" BOOL WINAPI k95_VirtualFree(LPVOID, SIZE_T, DWORD) __asm__("_k95_VirtualFree@12");

#endif
