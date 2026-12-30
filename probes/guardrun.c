/* guardrun.c - GUARDRUN.EXE out exe [args]: CreateProcessW the way Microsoft Edge Update starts the browser installer: plain,
 * with the block of CreateEnvironmentBlock, and while a handle to the EXE from NtOpenFile (0x81, share read) is open. The
 * processes are created suspended and ended at once. */
#include <windows.h>
#include <stdio.h>
typedef struct { USHORT l, m; PWSTR b; } US;
typedef struct { ULONG len; HANDLE root; US *name; ULONG attr; PVOID sd, qos; } OA;
typedef struct { LONG st; ULONG_PTR info; } IO;
typedef LONG (WINAPI *NOF)(PHANDLE, ACCESS_MASK, OA *, IO *, ULONG, ULONG);
static FILE *f;
static void go(const char *what, const WCHAR *cl, LPVOID env, BOOL inh)
{
    WCHAR c[1024]; STARTUPINFOW si; PROCESS_INFORMATION pi; BOOL r;
    lstrcpyW(c, cl); ZeroMemory(&si, sizeof si); si.cb = sizeof si; SetLastError(0);
    r = CreateProcessW(NULL, c, NULL, NULL, inh, CREATE_SUSPENDED | (env ? 0x420 : 0x20), env, NULL, &si, &pi);
    fprintf(f, "%-28s %d error %lu\n", what, r, r ? 0 : GetLastError()); fflush(f);
    if (r) { TerminateProcess(pi.hProcess, 1); WaitForSingleObject(pi.hProcess, 5000); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
}
int main(int c, char **v)
{
    WCHAR cl[1024], nt[600], ex[512]; LPVOID env = NULL; HANDLE h = NULL; US u; OA oa; IO io; LONG s;
    BOOL (WINAPI *ceb)(LPVOID *, HANDLE, BOOL) = (void *)GetProcAddress(LoadLibraryA("userenv.dll"), "CreateEnvironmentBlock");
    NOF nof = (NOF)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtOpenFile");
    if (c < 3 || !(f = fopen(v[1], "a"))) return 1;
    MultiByteToWideChar(CP_ACP, 0, v[2], -1, ex, 512);
    wsprintfW(cl, L"\"%s\" %S", ex, c > 3 ? v[3] : "--msedge --system-level");
    go("plain", cl, NULL, FALSE);
    if (ceb && ceb(&env, NULL, FALSE)) { WCHAR *q = env, *last = NULL; int n = 0, bad = 0;
        for (; *q; q += lstrlenW(q) + 1) { n++; if (last && last[0] != '=' && q[0] < last[0] && (q[0] | 32) < (last[0] | 32)) bad++; last = q; }
        fprintf(f, "block: %d strings, %d out of order\n", n, bad); go("environment block", cl, env, FALSE); } else fprintf(f, "no CreateEnvironmentBlock %lu\n", GetLastError());
    wsprintfW(nt, L"\\??\\%s", ex); u.b = nt; u.l = u.m = (USHORT)(lstrlenW(nt) * 2);
    ZeroMemory(&oa, sizeof oa); oa.len = sizeof oa; oa.name = &u; oa.attr = 0x40;
    s = nof ? nof(&h, 0x81, &oa, &io, 1, 0x200000) : -1; fprintf(f, "guard handle %08lx %p\n", s, (void *)h);
    go("guarded", cl, NULL, FALSE);
    if (env) go("guarded + environment", cl, env, FALSE);
    if (h) CloseHandle(h);
    fclose(f); return 0;
}
