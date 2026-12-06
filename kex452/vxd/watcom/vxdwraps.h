/*
 *  KernelEx - Open Watcom port of the VxD (GPL v2)
 *
 *  Stand-in for the Windows 98 DDK's <vxdwraps.h>: C wrappers for the VMM services VKrnlEx uses, on top of
 *  the MIT-licensed vmm.h in this folder (service numbers, VxDCall/VxDJmp). Written from the documented VMM
 *  calling conventions; nothing is taken from the DDK.
 *
 *  - "_Name" services take C (cdecl) stack arguments: the wrapper jumps straight into the service, which
 *    returns to our caller.
 *  - Register services get a small asm body.
 */
#ifndef __KEX_WATCOM_VXDWRAPS_H
#define __KEX_WATCOM_VXDWRAPS_H

#include "basedef.h"

#ifdef __cplusplus
extern "C" {
#endif
/* Defined out of line in vxdwraps.c on purpose: they are naked and end in a VMM jump or "ret", so they
 * must never be inlined into a caller (Watcom -ox inlines static functions). tools/vxdjmpcheck.py checks it. */
PVOID __cdecl _HeapAllocate(ULONG nbytes, ULONG flags);
ULONG __cdecl _HeapFree(PVOID hAddress, ULONG flags);
ULONG __cdecl _HeapGetSize(PVOID hAddress, ULONG flags);
ULONG __cdecl _LinPageLock(ULONG HLinPgNum, ULONG nPages, ULONG flags);
WORD __cdecl Get_VMM_Version(void);
BOOL __cdecl Test_Sys_VM_Handle(HVM hVM);
#ifdef __cplusplus
}
#endif

/* DDK: GetVxDServiceOrdinal(service) is the service's 32-bit id, defined by the caller as __service */
#define GetVxDServiceOrdinal(service) (__##service)

#endif
