/* sysroom.c - how many threads and processes the whole system can still make (counts up to 400 and 25).
 * i686-w64-mingw32-gcc -O1 -mwindows -o sysroom.exe sysroom.c -Wl,--major-subsystem-version,4      sysroom LOG
 * Each thread of Windows 98 needs an empty entry in the LDT (8192 at most). After a large print from Word 2010 the 16-bit kernel holds about 6600
 * of them in its own free list and some 60 are empty: 45 threads, then error 8, for every program until Windows is restarted. */
#include <windows.h>
#include <stdio.h>
static DWORD gate(void) { HMODULE m = GetModuleHandleA("KEXNT.DLL"); void (WINAPI *g)(DWORD *, DWORD *) = m ? (void *)GetProcAddress(m, "KexGateInfo") : NULL; DWORD s = 0, w = 0; if (g) g(&s, &w); return s; }
static HANDLE go; static DWORD WINAPI t(void *p) { WaitForSingleObject(go, INFINITE); return 0; }
int main(int c, char **v)
{
    FILE *f = fopen(c > 1 ? v[1] : "C:\\SYSROOM.TXT", "a"); int n, e; DWORD id; HANDLE h; char me[260]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi[60]; int k; int (WINAPI *r)(int) = NULL; HMODULE m = LoadLibraryA("RSRC32.DLL");
    if (c > 2) { Sleep(4000); return 0; }
    if (m) r = (void *)GetProcAddress(m, "_MyGetFreeSystemResources32@4"); go = CreateEventA(NULL, TRUE, FALSE, NULL);
    fprintf(f, "resources free: system %d%% gdi %d%% user %d%%\n", r ? r(0) : -1, r ? r(1) : -1, r ? r(2) : -1);
    for (n = 0; n < 400; n++) { if (!(h = CreateThread(NULL, 0x10000, t, NULL, 0, &id))) break; CloseHandle(h); } e = GetLastError(); fprintf(f, "kexnt state %lu, ", gate()); fprintf(f, "threads: %d%s, error %d\n", n, n == 400 ? " (stopped)" : "", n == 400 ? 0 : e); SetEvent(go); Sleep(1500);
    GetModuleFileNameA(NULL, me, 260); { char q[300]; for (k = 0; k < 25; k++) { sprintf(q, "\"%s\" x y", me); if (!CreateProcessA(NULL, q, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi[k])) break; } e = GetLastError(); fprintf(f, "processes: %d%s, error %d\n", k, k == 25 ? " (stopped)" : "", k == 25 ? 0 : e); while (k--) { WaitForSingleObject(pi[k].hProcess, 9000); CloseHandle(pi[k].hProcess); CloseHandle(pi[k].hThread); } }
    fclose(f); return 0;
}
