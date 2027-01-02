/* teb34cb.c - a program that uses fs:[34h] as NT's last error, the way Go's runtime does (call34 = its asmstdcall): 0 written before
 * every call, the error read from there afterwards. Errors, 16-bit calls, GetProcAddress, window procedures that call Windows
 * themselves (nested too), threads that end by returning, selectors (a lost one per callback would use up all 8192), time per call.
 * usage: TEB34CB <log>      exit code = failed checks
 * i686-w64-mingw32-gcc -O1 -o TEB34CB.EXE teb34cb.c -lgdi32 -Wl,--major-subsystem-version,6 -Wl,--minor-subsystem-version,0 */
#define _WIN32_WINNT 0x0600
#include <windows.h>
#include <stdio.h>
#include <string.h>
static FILE *o; static int bad;
static void check(int ok, const char *what, DWORD a, DWORD b) { if (!ok) bad++; fprintf(o, "%s  %s (%lu, %lu)\n", ok ? "ok  " : "FAIL", what, a, b); fflush(o); }
/* DWORD call34(void *f, DWORD *args, int n, DWORD *err) */
DWORD call34(void *f, DWORD *args, int n, DWORD *err);
__asm__(".text\n.globl _call34\n_call34:\n\tpushl %ebp\n\tmovl %esp, %ebp\n\tpushl %esi\n\tpushl %edi\n\t"
        "movl $0, %fs:0x34\n\tmovl 16(%ebp), %ecx\n\tmovl %ecx, %eax\n\tshll $2, %eax\n\tsubl %eax, %esp\n\tmovl %esp, %edi\n\tmovl 12(%ebp), %esi\n\tcld\n\trep movsl\n\t"
        "call *8(%ebp)\n\tleal -8(%ebp), %esp\n\tmovl %fs:0x34, %ecx\n\tmovl 20(%ebp), %edx\n\ttestl %edx, %edx\n\tjz 1f\n\tmovl %ecx, (%edx)\n1:\tpopl %edi\n\tpopl %esi\n\tpopl %ebp\n\tret\n\t"
        "jmp *%esi\n");
#define C(e, f, ...) ({ DWORD a_[] = { __VA_ARGS__ }; call34((void *)(f), a_, sizeof(a_) / 4, e); })
#define D(x) ((DWORD)(ULONG_PTR)(x))
static volatile LONG calls, wrong; static HWND top, inner;
static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    char b[MAX_PATH]; DWORD e, r;
    if (m == WM_APP) {
        calls++;
        r = C(&e, GetSystemDirectoryA, D(b), sizeof(b)); if (!r || r > 200) wrong++;
        r = C(&e, CreateFileA, D("C:\\NO\\SUCH\\X"), GENERIC_READ, 0, 0, OPEN_EXISTING, 0, 0); if (r != ~0UL || e != ERROR_PATH_NOT_FOUND) wrong++;
        if (wp) { r = C(&e, SendMessageA, D(inner), WM_APP, wp - 1, 7); if (r != 1000 + wp - 1) wrong++; }
        r = C(&e, GetWindowTextA, D(top), D(b), sizeof(b)); if (r != 5 || strcmp(b, "probe")) wrong++;
        C(&e, SetLastError, lp & 1 ? 2 : 0);            /* leaves an even error or 0 behind */
        return 1000 + wp;
    }
    return DefWindowProcA(w, m, wp, lp);
}
static BOOL CALLBACK each(HWND w, LPARAM n) { char b[80]; DWORD e; C(&e, GetClassNameA, D(w), D(b), sizeof(b)); if (!b[0]) wrong++; ++*(int *)n; return TRUE; }
static DWORD WINAPI thr(LPVOID p) { char b[MAX_PATH]; DWORD e; int i; for (i = 0; i < 50; i++) if (!C(&e, GetWindowsDirectoryA, D(b), sizeof(b))) wrong++; C(&e, CreateFileA, D("C:\\NO\\X"), 0, 0, 0, 3, 0, 0); return e; }
static double per(void *f, int n) { LARGE_INTEGER q, a, b; int i; DWORD e; QueryPerformanceFrequency(&q); QueryPerformanceCounter(&a); for (i = 0; i < n; i++) call34(f, NULL, 0, &e); QueryPerformanceCounter(&b); return (b.QuadPart - a.QuadPart) * 1e9 / q.QuadPart / n; }
int main(int argc, char **argv)
{
    WNDCLASSA c = { 0 }; char b[MAX_PATH]; DWORD e, r, i, tid, x; HANDLE t[8]; FARPROC f; DWORD (WINAPI *diag)(DWORD *, DWORD *); DWORD fixed = 0, rebuilt = 0; HMODULE kx;
    if (argc < 2 || !(o = fopen(argv[1], "w"))) return 99;
    if (argc > 9) { CreateIoCompletionPort(0, 0, 0, 0); SetWaitableTimer(0, 0, 0, 0, 0, 0); }      /* as Go imports them */
    r = C(&e, GetSystemDirectoryA, D(b), sizeof(b)); check(r > 3 && r < 200, "16-bit call after the 0", r, e);
    r = C(&e, CreateFileA, D("C:\\NO\\SUCH\\X"), GENERIC_READ, 0, 0, OPEN_EXISTING, 0, 0); check(r == ~0UL && e == 3, "error 3 in fs:[34h]", e, GetLastError());
    r = C(&e, GetFileAttributesA, D("C:\\NOFILE.X")); check(r == ~0UL && e == 2, "error 2", e, GetLastError());
    r = C(&e, GetCurrentProcessId); check(r == GetCurrentProcessId() && e == 0, "no error: 0", r, e);
    f = (FARPROC)(ULONG_PTR)C(&e, GetProcAddress, D(GetModuleHandleA("kernel32.dll")), D("GetWindowsDirectoryA"));
    check(f != NULL, "GetProcAddress", D(f), e); r = f ? C(&e, f, D(b), sizeof(b)) : 0; check(r > 3 && r < 200, "function from GetProcAddress", r, e);
    r = C(&e, GetProcAddress, D(GetModuleHandleA("kernel32.dll")), D("NoSuchFunction")); check(!r && e == ERROR_PROC_NOT_FOUND, "GetProcAddress, unknown name: 127", r, e);
    c.lpfnWndProc = proc; c.hInstance = GetModuleHandleA(NULL); c.lpszClassName = "Teb34Cb"; C(&e, RegisterClassA, D(&c));
    top = (HWND)(ULONG_PTR)C(&e, CreateWindowExA, 0, D("Teb34Cb"), D("probe"), WS_OVERLAPPEDWINDOW, 10, 10, 200, 100, 0, 0, D(c.hInstance), 0);
    inner = (HWND)(ULONG_PTR)C(&e, CreateWindowExA, 0, D("Teb34Cb"), D("inner"), WS_CHILD | WS_VISIBLE, 0, 0, 20, 20, D(top), 1, D(c.hInstance), 0);
    check(top && inner, "windows", D(top), D(inner)); C(&e, ShowWindow, D(top), SW_SHOWNA); C(&e, UpdateWindow, D(top));
    for (i = 0; i < 6000; i++) { r = C(&e, SendMessageA, D(top), WM_APP, i % 4, i); if (r != 1000 + i % 4) wrong++; }
    check(calls == 15000 && !wrong, "6000 messages, up to 4 deep (calls, wrong answers)", calls, wrong);
    wrong = 0; for (i = x = 0; i < 300; i++) { r = C(&e, EnumWindows, D(each), D(&x)); if (!r) wrong++; } check(x > 600 && !wrong, "300 x EnumWindows (windows, wrong)", x, wrong);
    for (r = i = 0; i < 40; i++) { int k; for (k = 0; k < 8; k++) t[k] = (HANDLE)(ULONG_PTR)C(&e, CreateThread, 0, 0, D(thr), 0, 0, D(&tid)); C(&e, WaitForMultipleObjects, 8, D(t), TRUE, 20000);
        for (k = 0; k < 8; k++) { x = 0; GetExitCodeThread(t[k], &x); if (x != 3) r++; CloseHandle(t[k]); } }
    check(!r && !wrong, "320 threads that end by returning (bad exit codes, wrong)", r, wrong);
    r = C(&e, GetSystemDirectoryA, D(b), sizeof(b)); check(r > 3 && r < 200, "16-bit call at the end", r, e);
    fprintf(o, "one call: GetCurrentThreadId %.0f ns, GetTickCount %.0f ns\n", per(GetCurrentThreadId, 200000), per(GetTickCount, 200000));
    kx = GetModuleHandleA("kexnt.dll"); diag = kx ? (void *)GetProcAddress(kx, "KexTeb34Diag") : NULL;
    if (diag) { r = diag(&fixed, &rebuilt); fprintf(o, "kexnt: on %lu, faults repaired %lu, lists put together %lu\n", r, fixed, rebuilt); }
    C(&e, DestroyWindow, D(top)); fprintf(o, "%d failed\n", bad); fclose(o); return bad;
}
