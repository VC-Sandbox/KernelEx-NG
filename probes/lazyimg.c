/* lazyimg.c - LAZYIMG.EXE out dll: a SEC_IMAGE view of a large DLL (kexnt imgsec_ext.c fills it on demand): time of Chromium's warm-up
 * (map, PrefetchVirtualMemory, unmap); every section compared with the file from two threads at once; a write to it must fault */
#include <windows.h>
#include <stdio.h>
static BYTE *v; static const char *dll; static LONG bad, blocks;
static DWORD WINAPI cmp(LPVOID p)
{
    HANDLE f = CreateFileA(dll, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL); BYTE *b = malloc(0x10000); DWORD got, i, o, n, step = 0x31000, start = (DWORD)(ULONG_PTR)p; MEMORYSTATUS ms;
    IMAGE_NT_HEADERS *nt = (void *)(v + ((IMAGE_DOS_HEADER *)v)->e_lfanew); IMAGE_SECTION_HEADER *s = IMAGE_FIRST_SECTION(nt); (void)ms;
    for (i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        DWORD raw = s[i].SizeOfRawData; if (s[i].Misc.VirtualSize && raw > s[i].Misc.VirtualSize) raw = s[i].Misc.VirtualSize;
        for (o = start; o < raw; o += raw > 0x4000000 ? step * 8 : step) {
            n = raw - o < 0x6123 ? raw - o : 0x6123;
            if (SetFilePointer(f, s[i].PointerToRawData + o, NULL, 0) == 0xFFFFFFFF || !ReadFile(f, b, n, &got, NULL) || got != n || memcmp(b, v + s[i].VirtualAddress + o, n)) InterlockedIncrement(&bad);
            InterlockedIncrement(&blocks);
        }
        if (raw) { o = raw > 4096 ? raw - 4096 : 0; SetFilePointer(f, s[i].PointerToRawData + o, NULL, 0); ReadFile(f, b, raw - o, &got, NULL); if (memcmp(b, v + s[i].VirtualAddress + o, raw - o)) InterlockedIncrement(&bad); }   /* its end */
    }
    CloseHandle(f); return 0;
}
int main(int c, char **a)
{
    FILE *o = fopen(a[1], "w"); HANDLE f, m, t[2]; DWORD t0 = GetTickCount(), x, i; MEMORYSTATUS s1, s2; BOOL (WINAPI *pf)(HANDLE, ULONG_PTR, PVOID, ULONG) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "PrefetchVirtualMemory");
    dll = a[2]; GlobalMemoryStatus(&s1);
    for (i = 0; i < 2; i++) {
        f = CreateFileA(dll, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL); m = CreateFileMappingA(f, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL); v = m ? MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0) : NULL;
        if (!v) { fprintf(o, "FAIL no view, error %lu\n", GetLastError()); return 1; }
        if (i) break;
        { struct { void *p; SIZE_T n; } e = { v, 0x1000000 }; if (pf) pf(GetCurrentProcess(), 1, &e, 0); }
        UnmapViewOfFile(v); CloseHandle(m); CloseHandle(f); fprintf(o, "warm-up as Chromium does it: %lu ms\n", GetTickCount() - t0);
    }
    t[0] = CreateThread(NULL, 0, cmp, (LPVOID)0, 0, &x); t[1] = CreateThread(NULL, 0, cmp, (LPVOID)0x2F00, 0, &x); t0 = GetTickCount(); WaitForMultipleObjects(2, t, TRUE, 100000);
    fprintf(o, "%s %ld blocks compared, %ld different, %lu ms\n", bad ? "FAIL" : "PASS", blocks, bad, GetTickCount() - t0);
    x = 0x12345 & ~0xFFF; fprintf(o, "%s IsBadReadPtr says readable\n", IsBadReadPtr(v + 0x700000, 16) ? "FAIL" : "PASS"); fprintf(o, "%s a write is refused\n", IsBadWritePtr(v + 0x5000000, 4) && IsBadWritePtr(v + x, 4) ? "PASS" : "FAIL");
    fprintf(o, "%s unmap\n", UnmapViewOfFile(v) ? "PASS" : "FAIL"); fprintf(o, "%s gone after it\n", IsBadReadPtr(v + 0x1000, 4) ? "PASS" : "FAIL"); fprintf(o, "%s file closed (exclusive open)\n", (CloseHandle(m), CloseHandle(f), (f = CreateFileA(dll, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL)) != INVALID_HANDLE_VALUE) ? "PASS" : "FAIL");
    (void)s2; fclose(o); return bad != 0;
}
