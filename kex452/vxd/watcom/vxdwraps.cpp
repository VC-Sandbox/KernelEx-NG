/*
 *  KernelEx - Open Watcom port of the VxD (GPL v2)
 *
 *  The VMM service wrappers declared in vxdwraps.h - out of line, so the compiler cannot inline these naked
 *  functions (they end in a VMM jump or "ret").
 */
#include "vxdwraps.h"

extern "C" {


PVOID __declspec(naked) __cdecl _HeapAllocate(ULONG nbytes, ULONG flags)
{
	VMMJmp(_HeapAllocate)
}

ULONG __declspec(naked) __cdecl _HeapFree(PVOID hAddress, ULONG flags)
{
	VMMJmp(_HeapFree)
}

ULONG __declspec(naked) __cdecl _HeapGetSize(PVOID hAddress, ULONG flags)
{
	VMMJmp(_HeapGetSize)
}

ULONG __declspec(naked) __cdecl _LinPageLock(ULONG HLinPgNum, ULONG nPages, ULONG flags)
{
	VMMJmp(_LinPageLock)
}

/* VMM version in AX (95: 0x0400, 98: 0x040A, ME: 0x045A) */
WORD __declspec(naked) __cdecl Get_VMM_Version(void)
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
BOOL __declspec(naked) __cdecl Test_Sys_VM_Handle(HVM hVM)
{
	_asm push ebx
	_asm mov ebx, [esp+8]
	VMMCall(Test_Sys_VM_Handle)
	_asm setz al
	_asm movzx eax, al
	_asm pop ebx
	_asm ret
}


/* util.h's Hook_Device_Service for Watcom: eax = service id, esi = hook procedure, carry set on failure */
bool __declspec(naked) __cdecl Hook_Device_Service(ULONG service, ULONG hookproc)
{
	_asm push esi
	_asm mov  eax, [esp+8]
	_asm mov  esi, [esp+12]
	VMMCall(Hook_Device_Service)
	_asm setnc al
	_asm movzx eax, al
	_asm pop esi
	_asm ret
}

} /* extern "C" */
