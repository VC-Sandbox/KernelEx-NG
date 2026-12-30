/* emptyname: NT treats an empty object name ("" / L"") as no name - every call makes a new object. Does this
   system? Mypal 78 creates its freezeable shared memory with L"" (KEXCRASH: every section after the first
   "already existed"). Checks file mappings, events, mutexes, semaphores, A and W. Output: emptyname.txt */
#include <windows.h>
#include <stdio.h>
static FILE *o; static int fails;
static void res(const char *what, HANDLE a, HANDLE b, DWORD e)
{
    int ok = a && b && e != ERROR_ALREADY_EXISTS;
    fprintf(o, "%s %s: second call %s (err %lu)\n", ok ? "PASS" : "FAIL", what, e == ERROR_ALREADY_EXISTS ? "OPENED THE FIRST OBJECT" : b ? "made a new object" : "failed", e);
    if (!ok) fails++;
    if (a) CloseHandle(a); if (b) CloseHandle(b);
}
int main(void)
{
    char p[MAX_PATH], *s; HANDLE a, b; DWORD e;
    GetModuleFileNameA(NULL, p, MAX_PATH); s = strrchr(p, '\\'); lstrcpyA(s ? s + 1 : p, "emptyname.txt");
    if (!(o = fopen(p, "w"))) return 1;
    a = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, L""); b = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 65536, L""); e = GetLastError(); res("CreateFileMappingW L\"\"", a, b, e);
    a = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, ""); b = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 65536, ""); e = GetLastError(); res("CreateFileMappingA \"\"", a, b, e);
    a = CreateEventW(NULL, TRUE, FALSE, L""); b = CreateEventW(NULL, TRUE, FALSE, L""); e = GetLastError(); res("CreateEventW L\"\"", a, b, e);
    a = CreateEventA(NULL, TRUE, FALSE, ""); b = CreateEventA(NULL, TRUE, FALSE, ""); e = GetLastError(); res("CreateEventA \"\"", a, b, e);
    a = CreateMutexW(NULL, FALSE, L""); b = CreateMutexW(NULL, FALSE, L""); e = GetLastError(); res("CreateMutexW L\"\"", a, b, e);
    a = CreateMutexA(NULL, FALSE, ""); b = CreateMutexA(NULL, FALSE, ""); e = GetLastError(); res("CreateMutexA \"\"", a, b, e);
    a = CreateSemaphoreW(NULL, 0, 5, L""); b = CreateSemaphoreW(NULL, 0, 5, L""); e = GetLastError(); res("CreateSemaphoreW L\"\"", a, b, e);
    a = CreateSemaphoreA(NULL, 0, 5, ""); b = CreateSemaphoreA(NULL, 0, 5, ""); e = GetLastError(); res("CreateSemaphoreA \"\"", a, b, e);
    /* an empty-name file mapping must still map its own data */
    a = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, L"");
    b = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 460800, L"");
    { BYTE *va = a ? (BYTE *)MapViewOfFile(a, FILE_MAP_ALL_ACCESS, 0, 0, 4096) : NULL, *vb = b ? (BYTE *)MapViewOfFile(b, FILE_MAP_ALL_ACCESS, 0, 0, 460800) : NULL;
      int ok = va && vb && va != vb; if (ok) { va[0] = 1; vb[0] = 2; ok = va[0] == 1 && vb[0] == 2; }
      fprintf(o, "%s two L\"\" mappings (4 KB, 450 KB) map separately: %p %p\n", ok ? "PASS" : "FAIL", (void *)va, (void *)vb); if (!ok) fails++;
      if (va) UnmapViewOfFile(va); if (vb) UnmapViewOfFile(vb); if (a) CloseHandle(a); if (b) CloseHandle(b); }
    fprintf(o, "%d failed\n", fails); fclose(o); return fails;
}
