/*
 *  KernelEx - Open Watcom port of the VxD (GPL v2)
 *
 *  __try / __except for the VxD built with Open Watcom C++ (no SEH runtime without the Watcom C library).
 *  Same technique as common/kexseh.h for the DLLs: a guard object on the stack puts a real SEH frame on
 *  fs:[0] - at ring 0 the VMM dispatches VxD faults through that chain too, which is what the VC6 build's
 *  __try relied on - the handler jumps back with a small setjmp/longjmp, and the guard's destructor removes
 *  the frame on every way out of the block. Supported form (the only one VKrnlEx uses):
 *
 *      __try { ... } __except (EXCEPTION_EXECUTE_HANDLER) { ... }
 *
 *  Locals written inside __try and read after a fault must be volatile (no compiler knows this setjmp).
 *  On Windows 95 ring 0 has no FS (selector 0): no frame is registered and a fault is not caught.
 */
#ifndef __KEX_WATCOM_KEXSEH_H
#define __KEX_WATCOM_KEXSEH_H

#ifdef __WATCOMC__

#include <windows.h>

struct kex_jmp_buf { DWORD ebx, esi, edi, ebp, esp, eip; };

/* returns 0 when called, 1 when kex_seh_longjmp jumps back. Defined out of line in kexseh_w.cpp ON PURPOSE:
 * they are naked and end in "ret"/jmp - an inlined copy (Watcom -ox inlines static functions) returns from the
 * CALLER (found in the VM: Begin_PM_App returned in the middle, leaving fs:[0] on a dead frame). */
extern "C" int __cdecl kex_seh_setjmp(kex_jmp_buf* b);
extern "C" void __cdecl kex_seh_longjmp(kex_jmp_buf* b);

static WORD kex_seh_get_fs(void);
#pragma aux kex_seh_get_fs = "mov ax, fs" value [ax];
static DWORD kex_seh_get_fs0(void);
#pragma aux kex_seh_get_fs0 = "mov eax, fs:[0]" value [eax];
static void kex_seh_set_fs0(DWORD v);
#pragma aux kex_seh_set_fs0 = "mov fs:[0], eax" parm [eax];

struct KexSehGuard
{
	/* SEH registration record - must be the first member: the dispatcher passes its address as the frame */
	DWORD prev;
	DWORD handler;
	kex_jmp_buf jb;
	int iter;
	bool registered;

	KexSehGuard() : iter(0), registered(false) {}
	~KexSehGuard() { if (registered) pop(); }

	bool loop() { return iter++ == 0; }

	bool push()
	{
		/* win95 port: the Windows 95 VMM (4.00) runs VxDs with FS = 0 (seen in Begin_PM_App), so there is no
		 * fs:[0] chain to join - the block then runs without a frame, as the 98 build would without __try */
		if (kex_seh_get_fs() == 0)
			return true;
		handler = (DWORD) &kex_seh_handler;
		prev = kex_seh_get_fs0();
		kex_seh_set_fs0((DWORD) this);
		registered = true;
		return true;
	}

	/* also drops the dispatcher's own frames above ours after a jump back from the handler */
	void pop() { kex_seh_set_fs0(prev); registered = false; }

	bool caught() { pop(); return true; }

	static int __cdecl kex_seh_handler(EXCEPTION_RECORD* rec, void* frame, void*, void*)
	{
		if (rec->ExceptionFlags & (0x2 /* EXCEPTION_UNWINDING */ | 0x4 /* EXCEPTION_EXIT_UNWIND */))
			return 1; /* ExceptionContinueSearch */
		kex_seh_longjmp(&((KexSehGuard*) frame)->jb);
		return 1; /* not reached */
	}
};

#define __try \
	for (KexSehGuard __kex_seh; __kex_seh.loop(); ) \
		if (kex_seh_setjmp(&__kex_seh.jb) == 0 && __kex_seh.push())
#define __except(filter) \
		else if (__kex_seh.caught())

#endif /* __WATCOMC__ */

#endif
