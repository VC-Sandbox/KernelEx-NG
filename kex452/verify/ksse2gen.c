/*
 *  ksse2gen - SSE2 code as a compiler makes it (GPL v2): -msse2 -mfpmath=sse, scalar doubles and SSE2 vectors
 *  (emmintrin.h) in 8 threads that yield in the middle of their work; every thread's result must equal the
 *  single-threaded result bit for bit. Needs an SSE2 CPU and a system with SSE (Windows 98 SE, or Windows 95 with
 *  KernelEx's SSE95.VXD). Output ksse2gen.log in the EXE's folder. Build:
 *    i686-w64-mingw32-gcc -O2 -march=pentium4 -msse2 -mfpmath=sse -Wl,--subsystem,console:4.0 -o ksse2gen.exe ksse2gen.c
 */
#include <windows.h>
#include <emmintrin.h>
#include <stdio.h>
#include <string.h>

#define N 4096
static double ref[4];
static volatile LONG stop, rounds, bad;

static __attribute__((noinline)) void work(int seed, double out[4], int yield)
{
	__m128d acc = _mm_set_pd(1.0, 2.0), v;
	double s = 0.0, p = 1.0;
	int i;
	for (i = 1 ; i <= N ; i++)
	{
		double x = (double) ((i * 7919 + seed) % 1000) / 997.0;
		s += x * x / (1.0 + x);
		p = p * (1.0 + x / 4096.0);
		v = _mm_set_pd(x, 1.0 / (x + 1.0));
		acc = _mm_add_pd(_mm_mul_pd(acc, _mm_set1_pd(0.999)), _mm_sqrt_pd(v));
		if (yield && (i & 511) == 0)
			Sleep(i & 1024 ? 0 : 1);       /* the registers above must survive this */
	}
	out[0] = s;
	out[1] = p;
	_mm_storel_pd(&out[2], acc);
	_mm_storeh_pd(&out[3], acc);
}

static DWORD WINAPI thread(void* arg)
{
	double r[4];
	while (!stop)
	{
		work(12345, r, 1);
		if (memcmp(r, ref, sizeof(r)))
			InterlockedIncrement((LONG*) &bad);
		InterlockedIncrement((LONG*) &rounds);
	}
	return 0;
}

int main(int argc, char** argv)
{
	char log[MAX_PATH], *p;
	FILE* g;
	HANDLE th[8];
	DWORD id, t0;
	int i, secs = argc > 1 ? atoi(argv[1]) : 60;
	GetModuleFileNameA(NULL, log, sizeof(log));
	p = strrchr(log, '\\');
	strcpy(p + 1, "ksse2gen.log");
	g = fopen(log, "w");
	work(12345, ref, 0);
	fprintf(g, "reference %.17g %.17g %.17g %.17g\n", ref[0], ref[1], ref[2], ref[3]);
	fflush(g);
	for (i = 0 ; i < 8 ; i++)
		th[i] = CreateThread(NULL, 0, thread, NULL, 0, &id);
	t0 = GetTickCount();
	while (GetTickCount() - t0 < (DWORD) secs * 1000)
		Sleep(250);
	stop = 1;
	WaitForMultipleObjects(8, th, TRUE, 60000);
	fprintf(g, "%ld rounds in 8 threads, %ld different from the reference\nRESULT %s\n", rounds, bad, bad ? "FAILED" : "OK");
	fclose(g);
	return 0;
}
