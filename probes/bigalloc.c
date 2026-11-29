/* bigalloc.c - probe: can a program get one block of 64/256/512 MB on Windows 98 (+ KernelEx)? The .NET 4.8 offline
 * installer's self-extractor decodes an LZMA stream with a 2^29 (512 MB) dictionary; 4.0's uses 2^26 (64 MB).
 * Built as an NT 5.1 program like that extractor, which allocates with HeapAlloc/HeapCreate/LocalAlloc only. BIGALLOC.EXE > out.txt */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
int main(void) {
    static const DWORD mb[] = { 64, 256, 384, 512 }; int i; MEMORYSTATUS ms; ms.dwLength = sizeof ms; GlobalMemoryStatus(&ms);
    printf("phys %lu MB avail %lu MB, pagefile %lu MB avail %lu, virtual %lu MB avail %lu\n", ms.dwTotalPhys >> 20, ms.dwAvailPhys >> 20,
           ms.dwTotalPageFile >> 20, ms.dwAvailPageFile >> 20, ms.dwTotalVirtual >> 20, ms.dwAvailVirtual >> 20);
    for (i = 0; i < 4; i++) {
        SIZE_T n = (SIZE_T)mb[i] << 20; void *p;
        SetLastError(0); p = VirtualAlloc(NULL, n, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        printf("VirtualAlloc %3lu MB: %p err %lu\n", mb[i], p, p ? 0 : GetLastError()); if (p) VirtualFree(p, 0, MEM_RELEASE);
        SetLastError(0); p = HeapAlloc(GetProcessHeap(), 0, n);
        printf("HeapAlloc    %3lu MB: %p err %lu\n", mb[i], p, p ? 0 : GetLastError()); if (p) HeapFree(GetProcessHeap(), 0, p);
        p = malloc(n); printf("malloc       %3lu MB: %p\n", mb[i], p); free(p);
        { HANDLE h = HeapCreate(0, 0, 0); SetLastError(0); p = h ? HeapAlloc(h, 0, n) : NULL;
          printf("HeapCreate(0,0,0) %3lu MB: %p err %lu\n", mb[i], p, p ? 0 : GetLastError()); if (h) HeapDestroy(h); }
        SetLastError(0); p = (void *)LocalAlloc(LMEM_FIXED, n); printf("LocalAlloc   %3lu MB: %p err %lu\n", mb[i], p, p ? 0 : GetLastError()); if (p) LocalFree(p);
    }
    return 0;
}
