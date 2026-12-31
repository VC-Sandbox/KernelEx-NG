/* roshare.c - large read-only data of a DLL is shared between processes (veh_ext.c share_const): what one process writes there must stay its own.
 *   ROSHARE out     (ROSHARED.DLL: 4 MB of constants and its import table in .rdata, imports ROSHAREH.DLL; both beside the EXE)
 * Build (all three with subsystem 6.0):  gcc -shared -DHELPER roshare.c -o ROSHAREH.DLL ; gcc -shared -DBIGDLL roshare.c ROSHAREH.DLL -o ROSHARED.DLL
 *   (-Wl,--image-base=0x20000000, and a linker script with the constants in front of the import table: probes/roshare.sh) ; gcc roshare.c -o ROSHARE.EXE */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#if defined(HELPER)
__declspec(dllexport) int helper(void) { return 4711; }
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) { return TRUE; }
#elif defined(BIGDLL)
__declspec(dllimport) int helper(void); extern void *_imp__helper;
__declspec(dllexport) __attribute__((section(".bigtab"))) const DWORD table[1 << 20] = { 0x11111111, 0x22222222, [500000] = 0x33333333, [(1 << 20) - 1] = 0x44444444 };
__declspec(dllexport) int callhelper(void) { return helper(); }
__declspec(dllexport) void **slot(void) { return (void **)&_imp__helper; }
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) { return TRUE; }
#else
typedef int (*F)(void); typedef void **(*S)(void);
static int fake(void) { return 1; }
static HMODULE m; static volatile DWORD *t; static F call; static S slot;
static int load(void) { m = LoadLibraryA("ROSHARED.DLL"); if (!m) return 0; t = (DWORD *)GetProcAddress(m, "table"); call = (F)GetProcAddress(m, "callhelper"); slot = (S)GetProcAddress(m, "slot"); return t && call && slot; }
static int fresh(void) { return t[0] == 0x11111111 && t[1] == 0x22222222 && t[500000] == 0x33333333 && t[(1 << 20) - 1] == 0x44444444 && call() == 4711; }
static int put(volatile DWORD *p, DWORD v) { DWORD o; if (!VirtualProtect((void *)p, 4, PAGE_READWRITE, &o)) return 0; *p = v; return VirtualProtect((void *)p, 4, o, &o); }
static DWORD other(const char *me, const char *how, HANDLE *keep) { char c[600]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD x = 99; wsprintfA(c, "\"%s\" %s", me, how);
    if (!CreateProcessA(me, c, 0, 0, 0, 0, 0, 0, &si, &pi)) return 98; CloseHandle(pi.hThread); if (keep) { *keep = pi.hProcess; return 0; } WaitForSingleObject(pi.hProcess, 20000); GetExitCodeProcess(pi.hProcess, &x); CloseHandle(pi.hProcess); return x; }
static DWORD commit(void) { HKEY k; DWORD v = 0, t, c = 4; if (!RegOpenKeyExA(HKEY_DYN_DATA, "PerfStats\\StartStat", 0, KEY_READ, &k)) { RegQueryValueExA(k, "VMM\\cpgCommit", 0, &t, (BYTE *)&v, &c); RegCloseKey(k); } Sleep(1200);
    c = 4; if (!RegOpenKeyExA(HKEY_DYN_DATA, "PerfStats\\StatData", 0, KEY_READ, &k)) { RegQueryValueExA(k, "VMM\\cpgCommit", 0, &t, (BYTE *)&v, &c); RegCloseKey(k); } return v >> 10; }
int main(int c, char **v)
{   char me[260]; DWORD c0; FILE *o; int bad = 0; HANDLE r, q, k; MEMORY_BASIC_INFORMATION b; GetModuleFileNameA(0, me, 260);
    r = CreateEventA(0, 0, 0, "roshare_r"); q = CreateEventA(0, 1, 0, "roshare_q");
    if (c > 1 && !strcmp(v[1], "-read")) return !load() ? 1 : fresh() ? 0 : 2;                                /* 0: sees what the file has */
    if (c > 1 && !strcmp(v[1], "-write")) return !load() ? 1 : !fresh() ? 2 : !put(t + 500000, 0xBAD) || !put((DWORD *)slot(), (DWORD)fake) ? 3 : t[500000] != 0xBAD || call() != 1 ? 4 : 0;
    if (c > 1 && !strcmp(v[1], "-stay")) { int e = !load() ? 1 : !fresh() ? 2 : 0; SetEvent(r); WaitForSingleObject(q, 60000); return e ? e : fresh() ? 0 : 5; }
    o = fopen(v[1], "w");
#define T(x, w) do { int ok = (x); if (!ok) bad++; fprintf(o, "%s %s\n", ok ? "ok    " : "FAILED", w); fflush(o); } while (0)
    T(load() && fresh(), "first process reads its constants and calls the import");
    T(VirtualQuery((void *)t, &b, sizeof b) && b.Protect != PAGE_READWRITE && IsBadWritePtr((void *)(t + 500000), 4), "constants are not writable");
    c0 = commit(); T(other(me, "-stay", &k) == 0 && WaitForSingleObject(r, 20000) == 0, "second process stays"); c0 = commit() - c0;
    fprintf(o, "       it was charged for %lu KB: the 4 MB of constants are %s\n", c0, c0 < 4096 ? "SHARED" : "its own copy");
    T(other(me, "-read", 0) == 0, "third process sees the file's data");
    T(other(me, "-write", 0) == 0, "fourth process changes a constant and an import address for itself");
    T(fresh(), "the first process does not see that"); T(other(me, "-read", 0) == 0, "a later process does not see that");
    T(put(t + 500000, 0xBAD) && put((DWORD *)slot(), (DWORD)fake) && t[500000] == 0xBAD && call() == 1, "the first process changes both for itself");
    T(other(me, "-read", 0) == 0, "a later process still sees the file's data");
    SetEvent(q); { DWORD x = 99; WaitForSingleObject(k, 20000); GetExitCodeProcess(k, &x); fprintf(o, "       second process ended with %lu\n", x); T(x == 0, "the second process never saw a change"); }
    fprintf(o, "%d failed\n", bad); fclose(o); return bad; }
#endif
