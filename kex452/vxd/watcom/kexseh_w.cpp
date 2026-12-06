/*
 *  KernelEx - Open Watcom port of the VxD (GPL v2)
 *
 *  setjmp/longjmp for kexseh_w.h, out of line so the compiler can never inline these naked functions.
 */
#include "kexseh_w.h"

extern "C" {

int __declspec(naked) __cdecl kex_seh_setjmp(kex_jmp_buf* b)
{
	_asm {
		mov eax, [esp+4]
		mov [eax], ebx
		mov [eax+4], esi
		mov [eax+8], edi
		mov [eax+12], ebp
		lea ecx, [esp+4]
		mov [eax+16], ecx
		mov ecx, [esp]
		mov [eax+20], ecx
		xor eax, eax
		ret
	}
}

void __declspec(naked) __cdecl kex_seh_longjmp(kex_jmp_buf* b)
{
	_asm {
		mov edx, [esp+4]
		mov ebx, [edx]
		mov esi, [edx+4]
		mov edi, [edx+8]
		mov ebp, [edx+12]
		mov esp, [edx+16]
		mov eax, 1
		jmp dword ptr [edx+20]
	}
}


} /* extern "C" */
