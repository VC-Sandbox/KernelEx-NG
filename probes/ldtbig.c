/*
 * ldtbig.c - LDTBIG.EXE: Zen 2 crash hunt experiment. Windows 98's 16<->32-bit thunks (QT_Thunk, FT_Thunk, the
 * KERNEL32 16->32 entry) switch SS between the flat 32-bit selector (B=1) and 16-bit stack selectors (B=0, SP-based
 * stack operations) that alias the same memory. This probe tests whether the 16-bit stack size is the ingredient that
 * desynchronises the Zen 2 stack engine: it rescans the whole LDT every few milliseconds and sets the B (big) flag on
 * every present ring-3 writable expand-up byte-granular data descriptor, so stack operations on those selectors use
 * ESP instead of SP. Expand-down descriptors are left alone (B changes their upper bound). Data change only: no code is
 * patched. Semantics differ only when 16-bit code runs with a non-zero ESP high word or relies on SP wrap-around, so
 * this is for test VMs only.
 * "tib" mode is the narrow version: only each thread's own QT_Thunk stack alias (TIB+7Ch, used by KERNEL32 with an
 * ESP of 5000h..DFFFh, so the ESP high word is 0 there) gets B=1. Threads are found with Toolhelp; a thread ID is the
 * THDB address XOR an obfuscator, the TIB sits at THDB+10h and is validated by its self pointer at TIB+18h.
 *   LDTBIG [seconds [scan|set|tib]]   (default 300 set)   writes C:\LDTBIG.TXT
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <tlhelp32.h>

int main(int argc, char **argv)
{
    int secs = argc > 1 ? atoi(argv[1]) : 300, set = !(argc > 2 && !strcmp(argv[2], "scan"));
    int tib = argc > 2 && !strcmp(argv[2], "tib"); DWORD mytib, obsf, nthr = 0, sels[64], nsel = 0;
    WORD ldt; BYTE gdtr[6], *g, *l; DWORD gdtbase, ldtbase, ldtlim, n, i, changed = 0, scans = 0, cand = 0;
    DWORD t0 = GetTickCount(), lastlog = 0;
    __asm__ volatile("sgdt %0\n  sldt %1" : "=m"(gdtr), "=r"(ldt));
    gdtbase = *(DWORD *)(gdtr + 2); g = (BYTE *)(ULONG_PTR)(gdtbase + (ldt & ~7));
    ldtbase = g[2] | g[3] << 8 | g[4] << 16 | (DWORD)g[7] << 24;
    ldtlim = g[0] | g[1] << 8 | (g[6] & 15) << 16; if (g[6] & 0x80) ldtlim = ldtlim << 12 | 0xFFF;
    n = (ldtlim + 1) / 8;
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
    __asm__ volatile("movl %%fs:0x18, %0" : "=r"(mytib));
    obsf = GetCurrentThreadId() ^ (mytib - 0x10);
    for (;;) {
        DWORD now = GetTickCount(); cand = 0;
        if (tib) {
            HANDLE h = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0); THREADENTRY32 te; te.dwSize = sizeof te; nthr = 0;
            if (h != INVALID_HANDLE_VALUE && Thread32First(h, &te)) do {
                BYTE *t = (BYTE *)(ULONG_PTR)((te.th32ThreadID ^ obsf) + 0x10); WORD sel; DWORD k;
                if (IsBadReadPtr(t, 0x80) || *(DWORD *)(t + 0x18) != (DWORD)(ULONG_PTR)t) continue;
                nthr++; sel = *(WORD *)(t + 0x7C);
                if (!(sel & 4) || (sel >> 3) >= n) continue;
                l = (BYTE *)(ULONG_PTR)(ldtbase + (sel & ~7));
                if ((l[5] & 0xFE) != 0xF2 || (l[6] & 0x80) || (l[6] & 0x40)) continue;
                cand++; *(volatile BYTE *)(l + 6) = l[6] | 0x40; changed++;
                for (k = 0; k < nsel && sels[k] != sel; k++) ;
                if (k == nsel && nsel < 64) sels[nsel++] = sel;
            } while (Thread32Next(h, &te));
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        } else
        for (i = 1; i < n; i++) {
            l = (BYTE *)(ULONG_PTR)(ldtbase + i * 8);
            if ((i & 511) == 0 && IsBadReadPtr(l, 4096)) { i += 511; continue; }
            if ((l[5] & 0xFE) != 0xF2 || (l[6] & 0x80)) continue;   /* P DPL3 data expand-up writable, G=0 */
            if (l[6] & 0x40) continue;
            cand++;
            if (set) { *(volatile BYTE *)(l + 6) = l[6] | 0x40; changed++; }
        }
        scans++;
        if (now - lastlog > 5000 || scans == 1) {
            FILE *o = fopen("C:\\LDTBIG.TXT", "w");
            if (o && tib) { DWORD k; fprintf(o, "LDTBIG tib: threads %lu scans %lu changed %lu t %lu ms sels", nthr, scans,
                                       changed, now - t0); for (k = 0; k < nsel; k++) fprintf(o, " %04lx", sels[k]);
                             fprintf(o, "\n"); fclose(o); o = NULL; }
            if (o) { fprintf(o, "LDTBIG %s: LDTR %04x base %08lx entries %lu scans %lu changed %lu last-scan candidates %lu "
                             "t %lu ms\n", set ? "set" : "scan", ldt, ldtbase, n, scans, changed, cand, now - t0); fclose(o); }
            lastlog = now;
        }
        if ((int)(now - t0) > secs * 1000) break;
        Sleep(20);
    }
    return 0;
}
