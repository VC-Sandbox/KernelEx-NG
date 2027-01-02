/* werflags.c - WerSetFlags / WerGetFlags (newer Go programs import both and call them at every start).
 * usage: WERFLAGS <log>      exit code = number of failed checks
 * i686-w64-mingw32-gcc -O1 -o WERFLAGS.EXE werflags.c -Wl,--major-subsystem-version,6 -Wl,--minor-subsystem-version,0 */
#include <windows.h>
#include <stdio.h>
typedef HRESULT (WINAPI *T_SET)(DWORD); typedef HRESULT (WINAPI *T_GET)(HANDLE, DWORD *);
static FILE *o; static int bad;
static void check(int ok, const char *what, HRESULT r, DWORD f)
{ if (!ok) bad++; fprintf(o, "%s  %s (result %08lx, flags %lx)\n", ok ? "ok  " : "FAIL", what, (unsigned long)r, f); }
int main(int argc, char **argv)
{
    HMODULE k = GetModuleHandleA("kernel32.dll"); T_SET set; T_GET get; HRESULT r; DWORD f; HANDLE h;
    if (argc < 2 || !(o = fopen(argv[1], "w"))) return 99;
    set = (T_SET)GetProcAddress(k, "WerSetFlags"); get = (T_GET)GetProcAddress(k, "WerGetFlags");
    check(set != NULL, "KERNEL32 has WerSetFlags", 0, 0); check(get != NULL, "KERNEL32 has WerGetFlags", 0, 0);
    if (set && get) {
        f = 0xdead; r = get(GetCurrentProcess(), &f); check(r == S_OK && f == 0, "nothing set: 0", r, f);
        r = set(4 /* WER_FAULT_REPORTING_FLAG_QUEUE */); check(r == S_OK, "WerSetFlags(4)", r, 4);
        f = 0xdead; r = get(GetCurrentProcess(), &f); check(r == S_OK && f == 4, "read back", r, f);
        r = set(f | 0x20 /* WER_FAULT_REPORTING_NO_UI */); f = 0; r = get(GetCurrentProcess(), &f); check(r == S_OK && f == 0x24, "one more flag, as Go does it", r, f);
        h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, GetCurrentProcessId());
        f = 0; r = get(h, &f); check(h && r == S_OK && f == 0x24, "through a real handle", r, f);
        if (h) CloseHandle(h);
        f = 0; r = get((HANDLE)(LONG_PTR)-1, &f); check(r == S_OK && f == 0x24, "NT's fixed value for this process (-1)", r, f);
        h = NULL; r = DuplicateHandle((HANDLE)(LONG_PTR)-1, (HANDLE)(LONG_PTR)-2, (HANDLE)(LONG_PTR)-1, &h, 0, FALSE, DUPLICATE_SAME_ACCESS); check(r && h, "DuplicateHandle(-1, this thread, -1), as Go does it", r, GetLastError());
        if (h) CloseHandle(h);
        r = get((HANDLE)0x7ffc, &f); check(FAILED(r), "bad handle: an error", r, f);
    }
    fprintf(o, "%d failed\n", bad); fclose(o); return bad;
}
