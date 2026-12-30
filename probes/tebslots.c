/* tebslots.c - probe: TLS slots read the way NT programs inline it: fs:[0E10h + 4*index] below 64, TEB->TlsExpansionSlots (fs:[0F94h]) from 64 up, on two
 * threads. i686-w64-mingw32-gcc -O1 -s -Wl,--major-subsystem-version,6,--major-os-version,6 -o tebslots.exe tebslots.c */
#include <windows.h>
#include <stdio.h>
static DWORD ix[90]; static int n, bad; static FILE *o;
static DWORD low(DWORD i) { DWORD v; __asm__ volatile("movl %%fs:0xe10(,%1,4), %0" : "=r"(v) : "r"(i)); return v; }
static DWORD high(DWORD i) { DWORD *t; __asm__ volatile("movl %%fs:0xf94, %0" : "=r"(t)); return t[i - 64]; }
static DWORD higha(DWORD i) { DWORD *t; __asm__ volatile("movl %%fs:0xf94, %%eax" : "=a"(t)); return t[i - 64]; }
static DWORD WINAPI th(LPVOID p)
{
    int k, b = 0, lo = 0, hi = 0; DWORD base = (DWORD)(ULONG_PTR)p, e;
    for (k = 0; k < n; k++) if (ix[k] >= 64 && (high(ix[k]) || higha(ix[k]))) b++;                /* never set on this thread */
    for (k = 0; k < n; k++) TlsSetValue(ix[k], (LPVOID)(ULONG_PTR)(base + k));
    SetLastError(1234);
    for (k = 0; k < n; k++) if (ix[k] < 64) { lo++; b += low(ix[k]) != base + k; } else { hi++; b += high(ix[k]) != base + k; b += higha(ix[k]) != base + k; }
    e = GetLastError(); b += e != 1234; bad += b;
    fprintf(o, "thread %lx: %d slots below 64, %d from 64 up, %d wrong\n", base, lo, hi, b); return 0;
}
int main(void)
{
    HANDLE h; DWORD id; if (!(o = fopen("C:\\tebslots.txt", "w"))) return 9;
    while (n < 90 && (ix[n] = TlsAlloc()) != TLS_OUT_OF_INDEXES) n++;
    fprintf(o, "%d slots, %lu to %lu\n", n, ix[0], ix[n - 1]); th((LPVOID)0x10000); h = CreateThread(NULL, 0, th, (LPVOID)0x20000, 0, &id); WaitForSingleObject(h, 10000);
    fprintf(o, "tebslots: %d failures\n", bad); fclose(o); return bad;
}
