/* ucrtver.c - what a program (and the Universal CRT it loads) is told about the OS: VerifyVersionInfoW(>= 10.0) from
 * this EXE, then loads the ucrtbase.dll named on the command line, calls errno/strlen-class functions on a worker thread
 * (the CRT's per-thread data is where ucrtbase+a9601 reads TEB+0xFE8 when its own version check said Windows 10). */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
typedef int *(__cdecl *errno_t_)(void);
typedef int (__cdecl *strcmp_t)(const char *, const char *);
static const char *g_dll;
static DWORD WINAPI th(LPVOID p)
{
    HMODULE m = LoadLibraryA(g_dll); errno_t_ e;
    if (!m) { printf("thread: LoadLibrary %s failed %lu\n", g_dll, GetLastError()); return 1; }
    e = (errno_t_)GetProcAddress(m, "_errno");
    *e() = 42; printf("thread: errno = %d (expect 42)\n", *e());
    return 0;
}
int main(int argc, char **argv)
{
    OSVERSIONINFOEXW v; ULONGLONG m = 0; HANDLE t; DWORD d;
    typedef ULONGLONG (WINAPI *vscm_t)(ULONGLONG, DWORD, BYTE); vscm_t vscm = (vscm_t)GetProcAddress(GetModuleHandleA("kernel32"), "VerSetConditionMask");
    g_dll = argc > 1 ? argv[1] : "ucrtbase.dll";
    ZeroMemory(&v, sizeof v); v.dwOSVersionInfoSize = sizeof v; v.dwMajorVersion = 10;
    if (vscm) m = vscm(m, VER_MAJORVERSION, VER_GREATER_EQUAL);
    { DWORD gv = GetVersion(); printf("exe: GetVersion %08lx vscm=%p\n", gv, (void*)vscm); }
    SetLastError(0);
    printf("exe: VerifyVersionInfoW(>=10.0) = %d\n", (int)VerifyVersionInfoW(&v, VER_MAJORVERSION, m)); printf("lasterr %lu mask %I64x\n", GetLastError(), m);
    t = CreateThread(NULL, 0, th, NULL, 0, &d); WaitForSingleObject(t, 20000);
    GetExitCodeThread(t, &d); printf("thread exit %lu\n", d); fflush(stdout);
    return 0;
}
