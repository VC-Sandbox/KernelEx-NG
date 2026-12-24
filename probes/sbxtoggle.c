/* sbxtoggle.c [seconds] [io programs] [togglers] - KXSBX.VXD installs its file-system hook with the first registered process and removes it when
 * the last one ends. This does that as often as possible while other programs open and read files. Log C:\SBXTOG.LOG */
#include <windows.h>
#include <stdio.h>
#include <string.h>
static char self[MAX_PATH];
static HANDLE start(const char *a) { char c[MAX_PATH + 60]; STARTUPINFOA si; PROCESS_INFORMATION pi; ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si); sprintf(c, "\"%s\" %s", self, a);
    if (!CreateProcessA(NULL, c, NULL, NULL, FALSE, DETACHED_PROCESS | (a[0] == 'r' ? HIGH_PRIORITY_CLASS : 0), NULL, NULL, &si, &pi)) return NULL; CloseHandle(pi.hThread); return pi.hProcess; }
static int reg(void)
{
    DWORD b[16], got; HANDLE d = CreateFileA("\\\\.\\C:\\WINDOWS\\KERNELEX\\KXSBX.VXD", 0, 0, NULL, 0, 0, NULL); BOOL ok;
    if (d == INVALID_HANDLE_VALUE) return 50;
    b[0] = 0; b[1] = 1; b[2] = 0; b[3] = GetCurrentProcessId(); b[4] = 0; memcpy(b + 5, L"C:\\", 8);
    ok = DeviceIoControl(d, 2, b, 28, NULL, 0, &got, NULL);
    return ok ? 0 : 60 + (GetLastError() & 63);
}
static int io(DWORD ms)
{
    DWORD t = GetTickCount(), n = 0, g; char p[MAX_PATH], buf[4096]; WIN32_FIND_DATAA w; HANDLE h, f;
    while (GetTickCount() - t < ms) {
        if ((h = FindFirstFileA("C:\\WINDOWS\\SYSTEM\\*.*", &w)) == INVALID_HANDLE_VALUE) return 1;
        do { sprintf(p, "C:\\WINDOWS\\SYSTEM\\%s", w.cFileName); f = CreateFileA(p, GENERIC_READ, 3, NULL, OPEN_EXISTING, 0, NULL); if (f != INVALID_HANDLE_VALUE) { ReadFile(f, buf, 4096, &g, NULL); CloseHandle(f); n++; } } while (FindNextFileA(h, &w) && GetTickCount() - t < ms);
        FindClose(h);
    }
    return 0;
}
int main(int argc, char **argv)
{
    DWORD secs = argc > 1 ? atoi(argv[1]) : 60, t = GetTickCount(), n = 0, bad = 0, x, k; int nio = argc > 2 ? atoi(argv[2]) : 3, nt = argc > 3 ? atoi(argv[3]) : 1, i; HANDLE h[16], q[4]; char a[40]; FILE *f;
    GetModuleFileNameA(NULL, self, MAX_PATH);
    if (argc > 1 && !strcmp(argv[1], "reg")) return reg();
    if (argc > 2 && !strcmp(argv[1], "io")) return io(atoi(argv[2]));
    SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
    for (i = 0; i < nio; i++) { sprintf(a, "io %lu", secs * 1000); h[i] = start(a); }
    while (GetTickCount() - t < secs * 1000) {
        for (i = 0; i < nt; i++) q[i] = start("reg");
        for (i = 0; i < nt; i++) if (q[i]) { WaitForSingleObject(q[i], 20000); GetExitCodeProcess(q[i], &x); CloseHandle(q[i]); n++; if (x) { bad++; k = x; } }
    }
    for (i = 0; i < nio; i++) if (h[i]) { WaitForSingleObject(h[i], 20000); CloseHandle(h[i]); }
    if ((f = fopen("C:\\SBXTOG.LOG", "a"))) { fprintf(f, "%lu registrations in %lu s beside %d programs reading files, %lu failed (last %lu)\n", n, secs, nio, bad, bad ? k : 0); fclose(f); }
    return 0;
}
