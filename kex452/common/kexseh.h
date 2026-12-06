/*
 *  KernelEx - clang port (GPL v2)
 *
 *  __try / __except for clang on the mingw target.
 *
 *  clang accepts "__try { } __except (...) { }" for i686-w64-mingw32 but emits NO exception handling for it,
 *  so a fault inside the block crashes the program instead of reaching the __except block as with VC6.
 *  KernelEx uses __try to probe memory that may be invalid (GDI heap handles, user string buffers, jemalloc
 *  arenas), so the protection matters.
 *
 *  This header gives those blocks a real SEH frame on fs:[0], as the Windows 9x exception dispatcher
 *  expects: a guard object on the stack registers the frame, the handler jumps back to the guard with a
 *  small setjmp/longjmp pair, and the guard's destructor unregisters the frame on every way out of the
 *  block (also "return" from inside __try). Supported form - the only one KernelEx 4.5.2 uses:
 *
 *      __try { ... } __except (EXCEPTION_EXECUTE_HANDLER) { ... }
 *
 *  The filter expression is not evaluated (always "execute handler"); no __finally, no break/continue
 *  out of the __try body. C++ only (the API libraries are compiled as C++).
 */
#ifndef __KEXSEH_H
#define __KEXSEH_H

#if defined(__clang__) && !defined(_MSC_VER) && defined(__cplusplus)

#include <windows.h>

struct kex_jmp_buf { DWORD ebx, esi, edi, ebp, esp, eip; };

/* returns 0 when called, 1 when kex_seh_longjmp jumps back */
static __attribute__((naked, noinline, returns_twice, used)) int kex_seh_setjmp(kex_jmp_buf*)
{
	__asm__ volatile (
		"movl 4(%esp), %eax\n\t"
		"movl %ebx, 0(%eax)\n\t"
		"movl %esi, 4(%eax)\n\t"
		"movl %edi, 8(%eax)\n\t"
		"movl %ebp, 12(%eax)\n\t"
		"leal 4(%esp), %ecx\n\t"      /* esp of the caller after "ret" (cdecl: it pops the argument itself) */
		"movl %ecx, 16(%eax)\n\t"
		"movl (%esp), %ecx\n\t"       /* return address */
		"movl %ecx, 20(%eax)\n\t"
		"xorl %eax, %eax\n\t"
		"ret\n\t");
}

static __attribute__((naked, noinline, noreturn, used)) void kex_seh_longjmp(kex_jmp_buf*)
{
	__asm__ volatile (
		"movl 4(%esp), %edx\n\t"
		"movl 0(%edx), %ebx\n\t"
		"movl 4(%edx), %esi\n\t"
		"movl 8(%edx), %edi\n\t"
		"movl 12(%edx), %ebp\n\t"
		"movl 16(%edx), %esp\n\t"
		"movl $1, %eax\n\t"
		"jmp *20(%edx)\n\t");
}

struct KexSehGuard
{
	/* SEH registration record - must be the first member: the dispatcher passes its address as the frame */
	struct Reg { Reg* prev; void* handler; } reg;
	kex_jmp_buf jb;
	int iter;
	bool registered;

	KexSehGuard() : iter(0), registered(false) {}
	~KexSehGuard() { if (registered) pop(); }

	bool loop() { return iter++ == 0; }

	bool push()
	{
		reg.handler = (void*) handler;
		__asm__ volatile ("movl %%fs:0, %0" : "=r" (reg.prev));
		__asm__ volatile ("movl %0, %%fs:0" : : "r" (&reg) : "memory");
		registered = true;
		return true;
	}

	void pop()
	{
		/* also drops the dispatcher's own frames above ours after a jump back from the handler */
		__asm__ volatile ("movl %0, %%fs:0" : : "r" (reg.prev) : "memory");
		registered = false;
	}

	bool caught() { pop(); return true; }

	static EXCEPTION_DISPOSITION __cdecl handler(EXCEPTION_RECORD* rec, void* frame, CONTEXT*, void*)
	{
		if (rec->ExceptionFlags & (0x2 /* EXCEPTION_UNWINDING */ | 0x4 /* EXCEPTION_EXIT_UNWIND */))
			return ExceptionContinueSearch;
		kex_seh_longjmp(&((KexSehGuard*) frame)->jb);
		return ExceptionContinueSearch; /* not reached */
	}
};

#undef __try
#undef __except
#define __try \
	for (KexSehGuard __kex_seh; __kex_seh.loop(); ) \
		if (kex_seh_setjmp(&__kex_seh.jb) == 0 && __kex_seh.push())
#define __except(filter) \
		else if (__kex_seh.caught())

#endif /* clang, mingw target, C++ */

#endif /* __KEXSEH_H */
