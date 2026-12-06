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

static PVOID __declspec(naked) __cdecl _HeapAllocate(ULONG nbytes, ULONG flags)
{
	VMMJmp(_HeapAllocate)
}

static ULONG __declspec(naked) __cdecl _HeapFree(PVOID hAddress, ULONG flags)
{
	VMMJmp(_HeapFree)
}

static ULONG __declspec(naked) __cdecl _HeapGetSize(PVOID hAddress, ULONG flags)
{
	VMMJmp(_HeapGetSize)
}

static ULONG __declspec(naked) __cdecl _LinPageLock(ULONG HLinPgNum, ULONG nPages, ULONG flags)
{
	VMMJmp(_LinPageLock)
}

/* VMM version in AX (95: 0x0400, 98: 0x040A, ME: 0x045A) */
static WORD __declspec(naked) __cdecl Get_VMM_Version(void)
{
	_asm push ebx
	_asm push ecx
	VMMCall(Get_VMM_Version)
	_asm movzx eax, ax
	_asm pop ecx
	_asm pop ebx
	_asm ret
}

/* TRUE when hVM is the system VM (the service sets ZF) */
static BOOL __declspec(naked) __cdecl Test_Sys_VM_Handle(HVM hVM)
{
	_asm push ebx
	_asm mov ebx, [esp+8]
	VMMCall(Test_Sys_VM_Handle)
	_asm setz al
	_asm movzx eax, al
	_asm pop ebx
	_asm ret
}

#ifdef __cplusplus
}
#endif

/* DDK: GetVxDServiceOrdinal(service) is the service's 32-bit id, defined by the caller as __service */
#define GetVxDServiceOrdinal(service) (__##service)

#endif
