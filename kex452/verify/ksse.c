/*
 *  ksse - SSE support test (GPL v2): does the system let programs use SSE, and does each thread keep its own SSE
 *  registers (XMM0-7, MXCSR) across thread switches - with x87 code, other processes and DOS boxes running at the
 *  same time? Run on Windows 98 SE (reference: its own SSE support) and on Windows 95 with KernelEx's SSE driver.
 *  The SSE instructions are inline assembly, so the program itself is built without SSE and also runs (and reports
 *  "SSE not enabled") where the system does not support it.
 *    ksse [seconds]      the full test (log ksse.log in the EXE's folder)
 *  Build (Windows 4.0):
 *    i686-w64-mingw32-gcc -O1 -march=i586 -mno-sse -Wl,--subsystem,console:4.0 -o ksse.exe ksse.c
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static FILE* g;
static CRITICAL_SECTION log_cs;
#define P(...) do { EnterCriticalSection(&log_cs); fprintf(g, __VA_ARGS__); fprintf(g, "\n"); fflush(g); LeaveCriticalSection(&log_cs); } while (0)

/******************************** faults ********************************/

/* run fn; returns 0 or the exception code it raised (the frame is a plain SEH record on fs:[0]) */
typedef struct { void* next; void* handler; DWORD code; DWORD resume; DWORD esp, ebp; } guard_rec;
static guard_rec* volatile cur_guard;

static EXCEPTION_DISPOSITION __cdecl guard_handler(EXCEPTION_RECORD* er, void* frame, CONTEXT* ctx, void* dc)
{
	guard_rec* r = (guard_rec*) frame;
	if (er->ExceptionFlags & 6)          /* unwinding */
		return ExceptionContinueSearch;
	r->code = er->ExceptionCode;
	ctx->Eip = r->resume;
	ctx->Esp = r->esp;
	ctx->Ebp = r->ebp;
	return ExceptionContinueExecution;
}

static DWORD guarded(void (*fn)(void* arg), void* arg)
{
	volatile guard_rec r;
	DWORD x = (DWORD) (DWORD_PTR) arg;
	volatile guard_rec* rp = &r;
	void (*fp)(void*) = fn;
	r.code = 0;
	r.handler = (void*) guard_handler;
	/* the resume path reads everything back through fs:[0]: the faulting code may have changed any register */
	__asm__ __volatile__(
		"pushl %%ebx\n\tpushl %%esi\n\tpushl %%edi\n\tpushl %%ebp\n\t"
		"movl %%fs:0, %%ebx\n\t"
		"movl %%ebx, (%%eax)\n\t"
		"movl %%eax, %%fs:0\n\t"
		"movl $1f, 12(%%eax)\n\t"
		"movl %%esp, 16(%%eax)\n\t"
		"movl %%ebp, 20(%%eax)\n\t"
		"pushl %%edx\n\t"
		"call *%%ecx\n\t"
		"addl $4, %%esp\n"
		"1:\n\t"
		"movl %%fs:0, %%eax\n\t"
		"movl 8(%%eax), %%edx\n\t"
		"movl (%%eax), %%ecx\n\t"
		"movl %%ecx, %%fs:0\n\t"
		"popl %%ebp\n\tpopl %%edi\n\tpopl %%esi\n\tpopl %%ebx"
		: "+d" (x), "+a" (rp), "+c" (fp) : : "memory", "cc");
	return x;
}

/******************************** SSE helpers (inline assembly) ********************************/

static void sse_probe(void* a) { __asm__ __volatile__("orps %%xmm0, %%xmm0" ::: "memory"); (void) a; }
static void sse2_probe(void* a) { __asm__ __volatile__("orpd %%xmm0, %%xmm0" ::: "memory"); (void) a; }
static void fxsave_probe(void* a) { __asm__ __volatile__("fxsave (%0)" :: "r" (a) : "memory"); }

/* all 8 XMM registers from / into 128 bytes */
static void xmm_load(const void* p)
{
	__asm__ __volatile__(
		"movups 0(%0), %%xmm0\n\tmovups 16(%0), %%xmm1\n\tmovups 32(%0), %%xmm2\n\tmovups 48(%0), %%xmm3\n\t"
		"movups 64(%0), %%xmm4\n\tmovups 80(%0), %%xmm5\n\tmovups 96(%0), %%xmm6\n\tmovups 112(%0), %%xmm7\n\t"
		:: "r" (p) : "memory");
}
static void xmm_store(void* p)
{
	__asm__ __volatile__(
		"movups %%xmm0, 0(%0)\n\tmovups %%xmm1, 16(%0)\n\tmovups %%xmm2, 32(%0)\n\tmovups %%xmm3, 48(%0)\n\t"
		"movups %%xmm4, 64(%0)\n\tmovups %%xmm5, 80(%0)\n\tmovups %%xmm6, 96(%0)\n\tmovups %%xmm7, 112(%0)\n\t"
		:: "r" (p) : "memory");
}
static DWORD mxcsr_get(void) { DWORD v; __asm__ __volatile__("stmxcsr %0" : "=m" (v)); return v; }
static void mxcsr_set(DWORD v) { __asm__ __volatile__("ldmxcsr %0" :: "m" (v)); }

/******************************** results ********************************/

static volatile LONG stop, checks, bad, x87bad, x87checks;
static volatile LONG first_bad_logged;

static void report_bad(int t, int pass, const char* what, DWORD got, DWORD want)
{
	InterlockedIncrement((LONG*) &bad);
	if (InterlockedIncrement((LONG*) &first_bad_logged) <= 10)
		P("  MISMATCH thread %d pass %d %s: %08lx, expected %08lx", t, pass, what, got, want);
}

/* an SSE thread: its own values in every XMM register and MXCSR, checked after every yield */
static DWORD WINAPI sse_thread(void* arg)
{
	int t = (int) (DWORD_PTR) arg, pass = 0, i;
	DWORD want[32], got[32], m;
	/* MXCSR: all exceptions masked, a rounding mode and FZ/DAZ per thread */
	DWORD mx = 0x1F80 | ((t & 3) << 13) | ((t & 4) ? 0x8000 : 0);
	while (!stop)
	{
		for (i = 0 ; i < 32 ; i++)
			want[i] = (t << 24) ^ (pass << 8) ^ (i * 0x01010101) ^ 0x5a000000;
		xmm_load(want);
		mxcsr_set(mx);
		/* give the processor away in several ways */
		switch (pass & 3)
		{
		case 0: Sleep(0); break;
		case 1: Sleep(1); break;
		case 2: { volatile int k; for (k = 0 ; k < 20000 ; k++) ; } break;   /* preempted while spinning */
		case 3: SwitchToThread(); break;
		}
		xmm_store(got);
		m = mxcsr_get();
		InterlockedIncrement((LONG*) &checks);
		for (i = 0 ; i < 32 ; i++)
			if (got[i] != want[i])
			{
				report_bad(t, pass, "XMM dword", got[i], want[i]);
				break;
			}
		if ((m & ~0x3F) != (mx & ~0x3F))     /* (the 6 status flags may be set by nothing here, but ignore them) */
			report_bad(t, pass, "MXCSR", m, mx);
		pass++;
	}
	return 0;
}

/* an x87 thread: its own control word and register stack, checked after every yield */
static DWORD WINAPI x87_thread(void* arg)
{
	int t = (int) (DWORD_PTR) arg, pass = 0;
	WORD cw = 0x027F | ((t & 3) << 10), cw2;
	while (!stop)
	{
		double a = t * 1000.0 + pass, b = 0, c = 0;
		__asm__ __volatile__("fldcw %0" :: "m" (cw));
		__asm__ __volatile__("fldl %0\n\tfld1\n\tfaddp" :: "m" (a));
		Sleep(pass & 1);
		__asm__ __volatile__("fstpl %0" : "=m" (b));
		__asm__ __volatile__("fnstcw %0" : "=m" (cw2));
		c = a + 1.0;
		InterlockedIncrement((LONG*) &x87checks);
		if (b != c || cw2 != cw)
		{
			InterlockedIncrement((LONG*) &x87bad);
			if (InterlockedIncrement((LONG*) &first_bad_logged) <= 10)
				P("  x87 MISMATCH thread %d pass %d: %f / cw %04x, expected %f / %04x", t, pass, b, cw2, c, cw);
		}
		pass++;
	}
	return 0;
}

/* SSE and x87 in one thread */
static DWORD WINAPI mixed_thread(void* arg)
{
	int t = (int) (DWORD_PTR) arg, pass = 0, i;
	DWORD want[32], got[32];
	while (!stop)
	{
		double a = pass * 3.0, b = 0;
		for (i = 0 ; i < 32 ; i++)
			want[i] = 0xC0000000 ^ (t << 20) ^ (pass << 4) ^ i;
		xmm_load(want);
		__asm__ __volatile__("fldl %0\n\tfld %%st(0)\n\tfmulp" :: "m" (a));
		Sleep(pass & 1);
		__asm__ __volatile__("fstpl %0" : "=m" (b));
		xmm_store(got);
		InterlockedIncrement((LONG*) &checks);
		InterlockedIncrement((LONG*) &x87checks);
		if (b != a * a)
		{
			InterlockedIncrement((LONG*) &x87bad);
			if (InterlockedIncrement((LONG*) &first_bad_logged) <= 10)
				P("  mixed x87 MISMATCH thread %d pass %d", t, pass);
		}
		for (i = 0 ; i < 32 ; i++)
			if (got[i] != want[i])
			{
				report_bad(t, pass, "mixed XMM dword", got[i], want[i]);
				break;
			}
		pass++;
	}
	return 0;
}

/******************************** single checks ********************************/

static void t_math(void)
{
	/* SSE2 double arithmetic against x87 */
	double a = 1.0 / 3.0, b = 7.25, r1 = 0, r2;
	__asm__ __volatile__("movsd %1, %%xmm0\n\tmovsd %2, %%xmm1\n\tmulsd %%xmm1, %%xmm0\n\tsqrtsd %%xmm0, %%xmm0\n\t"
			"movsd %%xmm0, %0" : "=m" (r1) : "m" (a), "m" (b) : "memory");
	r2 = a * b;
	__asm__ __volatile__("fldl %1\n\tfsqrt\n\tfstpl %0" : "=m" (r2) : "m" (r2));
	P("SSE2 math: sqrt(1/3*7.25) = %.17g, x87 %.17g: %s", r1, r2, r1 == r2 ? "same" : "DIFFERENT");
}

static void divzero_masked(void* a)
{
	float one = 1.0f, zero = 0.0f, r;
	mxcsr_set(0x1F80);
	__asm__ __volatile__("movss %1, %%xmm0\n\tdivss %2, %%xmm0\n\tmovss %%xmm0, %0" : "=m" (r) : "m" (one), "m" (zero));
	*(float*) a = r;
}
static void divzero_unmasked(void* a)
{
	float one = 1.0f, zero = 0.0f, r;
	mxcsr_set(0x1F80 & ~0x200);          /* ZM clear: divide-by-zero unmasked */
	__asm__ __volatile__("movss %1, %%xmm0\n\tdivss %2, %%xmm0\n\tmovss %%xmm0, %0" : "=m" (r) : "m" (one), "m" (zero));
	*(float*) a = r;
}

static void t_exceptions(void)
{
	float r = 0;
	DWORD c;
	c = guarded(divzero_masked, &r);
	P("masked divide by zero: exception %08lx, result %s, MXCSR %04lx", c, r > 1e30 ? "+inf" : "?", mxcsr_get());
	c = guarded(divzero_unmasked, &r);
	P("unmasked divide by zero: exception %08lx, MXCSR %04lx", c, mxcsr_get());
	mxcsr_set(0x1F80);
	/* the thread goes on with SSE after the fault */
	c = guarded(sse_probe, NULL);
	P("SSE after the fault: exception %08lx", c);
}

static DWORD WINAPI initial_state(void* arg)
{
	DWORD v[32];
	int i, zero = 1;
	xmm_store(v);
	for (i = 0 ; i < 32 ; i++)
		if (v[i])
			zero = 0;
	*(DWORD*) arg = mxcsr_get() | (zero ? 0x80000000 : 0);
	return 0;
}

static void t_new_thread(void)
{
	DWORD r = 0, id;
	HANDLE h;
	/* dirty this thread's registers first: a new thread must not see them */
	DWORD junk[32];
	int i;
	for (i = 0 ; i < 32 ; i++)
		junk[i] = 0xDEAD0000 + i;
	xmm_load(junk);
	mxcsr_set(0x7F80);
	h = CreateThread(NULL, 0, initial_state, &r, 0, &id);
	WaitForSingleObject(h, INFINITE);
	CloseHandle(h);
	P("new thread: MXCSR %04lx, XMM registers %s", r & 0xFFFF, r & 0x80000000 ? "all zero" : "NOT zero");
	mxcsr_set(0x1F80);
}

static DWORD WINAPI churn_thread(void* arg)
{
	DWORD v[32], w[32];
	int i;
	for (i = 0 ; i < 32 ; i++)
		v[i] = (DWORD) (DWORD_PTR) arg * 31 + i;
	xmm_load(v);
	Sleep(0);
	xmm_store(w);
	return memcmp(v, w, sizeof(v)) != 0;
}

/* SSE95.VXD's counters when it is there (Windows 95): version, active, switches, areas, no-area switches, CR4 fixes, table full */
static int drv_stats(DWORD* st)
{
	HANDLE h = CreateFileA("\\\\.\\SSE95", 0, 0, NULL, OPEN_EXISTING, 0, NULL);
	DWORD n = 0;
	BOOL ok;
	if (h == INVALID_HANDLE_VALUE)
		return 0;
	ok = DeviceIoControl(h, 1, NULL, 0, st, 28, &n, NULL);
	CloseHandle(h);
	return ok && n == 28;
}

static void log_drv(const char* when)
{
	DWORD st[7], na[33], n = 0;
	HANDLE h;
	if (!drv_stats(st))
		return;
	P("SSE95.VXD %s: version %lu, active %lu, %lu switches, %lu save areas, %lu switches to threads without one, "
			"%lu CR4 repairs, %lu table full", when, st[0], st[1], st[2], st[3], st[4], st[5], st[6]);
	h = CreateFileA("\\\\.\\SSE95", 0, 0, NULL, OPEN_EXISTING, 0, NULL);
	if (h != INVALID_HANDLE_VALUE && DeviceIoControl(h, 2, NULL, 0, na, sizeof(na), &n, NULL))
		P("  threads that had no save area: %lu", na[0]);
	if (h != INVALID_HANDLE_VALUE)
		CloseHandle(h);
}

static void t_churn(int n)
{
	DWORD st0[7], st1[7];
	int have = drv_stats(st0);
	int i, fails = 0, done = 0;
	DWORD t0 = GetTickCount();
	MEMORYSTATUS ms0, ms1;
	ms0.dwLength = ms1.dwLength = sizeof(ms0);
	GlobalMemoryStatus(&ms0);
	(void) ms0;
	for (i = 0 ; i < n ; i++)
	{
		DWORD id, code = 0;
		HANDLE h = CreateThread(NULL, 0, churn_thread, (void*) (DWORD_PTR) i, 0, &id);
		if (!h)
			break;
		WaitForSingleObject(h, INFINITE);
		GetExitCodeThread(h, &code);
		CloseHandle(h);
		fails += code != 0;
		done++;
	}
	GlobalMemoryStatus(&ms1);
	P("thread churn: %d threads created and ended in %lu ms, %d with wrong XMM values",
			done, GetTickCount() - t0, fails);
	Sleep(500);
	if (have && drv_stats(st1))
		P("  SSE95.VXD save areas before %lu, after %lu (%s)", st0[3], st1[3], st0[3] == st1[3] ? "none left" : "LEAK?");
}

static void t_context(void)
{
	/* what GetThreadContext gives for a thread's extended (FXSAVE) registers */
	CONTEXT c;
	memset(&c, 0, sizeof(c));
	c.ContextFlags = CONTEXT_FULL | CONTEXT_FLOATING_POINT | CONTEXT_EXTENDED_REGISTERS;
	SetLastError(0);
	if (GetThreadContext(GetCurrentThread(), &c))
		P("GetThreadContext(CONTEXT_EXTENDED_REGISTERS): ok, flags %08lx, MXCSR field %08lx",
				c.ContextFlags, *(DWORD*) (c.ExtendedRegisters + 24));
	else
		P("GetThreadContext(CONTEXT_EXTENDED_REGISTERS): FALSE, error %lu", GetLastError());
}

int main(int argc, char** argv)
{
	char log[MAX_PATH], *p;
	int secs = argc > 1 ? atoi(argv[1]) : 60, i;
	DWORD r1, r2, r3, regs[4] = { 0 }, t0;
	static unsigned char fx[512 + 16];
	OSVERSIONINFOA ov;
	HANDLE th[16];
	int nth = 0;
	InitializeCriticalSection(&log_cs);
	GetModuleFileNameA(NULL, log, sizeof(log));
	p = strrchr(log, '\\');
	strcpy(p + 1, "ksse.log");
	g = fopen(log, "w");
	ov.dwOSVersionInfoSize = sizeof(ov);
	GetVersionExA(&ov);
	__asm__ __volatile__("cpuid" : "=a" (regs[0]), "=b" (regs[1]), "=c" (regs[2]), "=d" (regs[3]) : "a" (1));
	P("ksse on Windows %lu.%lu.%lu; CPU: FXSR %d SSE %d SSE2 %d SSE3 %d", ov.dwMajorVersion, ov.dwMinorVersion,
			ov.dwBuildNumber & 0xFFFF, (int) (regs[3] >> 24) & 1, (int) (regs[3] >> 25) & 1, (int) (regs[3] >> 26) & 1,
			(int) regs[2] & 1);
	P("IsProcessorFeaturePresent: XMMI %d XMMI64 %d SSE3 %d", IsProcessorFeaturePresent(6),
			IsProcessorFeaturePresent(10), IsProcessorFeaturePresent(13));
	r1 = guarded(sse_probe, NULL);
	r2 = guarded(sse2_probe, NULL);
	r3 = guarded(fxsave_probe, (void*) (((DWORD_PTR) fx + 15) & ~15));
	P("SSE instruction: %08lx, SSE2 instruction: %08lx, FXSAVE: %08lx", r1, r2, r3);
	if (r1)
	{
		P("SSE is not enabled by the system - nothing more to test");
		P("ksse: done");
		fclose(g);
		return 0;
	}
	P("MXCSR at start %04lx", mxcsr_get());
	log_drv("at start");
	t_math();
	t_exceptions();
	t_new_thread();
	t_context();
	/* threads: 6 SSE, 3 x87, 2 mixed, all at once */
	P("threads for %d s: 6 SSE, 3 x87, 2 SSE+x87", secs);
	for (i = 0 ; i < 6 ; i++)
		th[nth++] = CreateThread(NULL, 0, sse_thread, (void*) (DWORD_PTR) (i + 1), 0, &r1);
	for (i = 0 ; i < 3 ; i++)
		th[nth++] = CreateThread(NULL, 0, x87_thread, (void*) (DWORD_PTR) (i + 1), 0, &r1);
	for (i = 0 ; i < 2 ; i++)
		th[nth++] = CreateThread(NULL, 0, mixed_thread, (void*) (DWORD_PTR) (i + 1), 0, &r1);
	SetThreadPriority(th[2], THREAD_PRIORITY_BELOW_NORMAL);
	SetThreadPriority(th[3], THREAD_PRIORITY_ABOVE_NORMAL);
	t0 = GetTickCount();
	while (GetTickCount() - t0 < (DWORD) secs * 1000)
		Sleep(500);
	stop = 1;
	WaitForMultipleObjects(nth, th, TRUE, 30000);
	P("threads: %ld SSE checks, %ld wrong; %ld x87 checks, %ld wrong", checks, bad, x87checks, x87bad);
	t_churn(2000);
	log_drv("at the end");
	P("RESULT %s", bad || x87bad ? "FAILED" : "OK");
	P("ksse: done");
	fclose(g);
	return 0;
}
