/* glpf <mode> [out]: does the OpenGL driver's wglChoosePixelFormatARB work without a current GL context?
   Mypal 78 with layers.acceleration.force-enabled crashed in WebGL setup: it called the ATI Radeon 9000 driver's
   wglChoosePixelFormatARB (EAX inside the ICD), which jumped to address 0.
   mode 1: context current   2: after wglMakeCurrent(0,0)   3: on a second thread with no context.
   Build as subsystem 4.0 (Windows 98 program) and 5.0 (modern, through kexnt) to tell the driver from KernelEx-NG.
   Appends one line per run to the out file (default glpf.txt). A crash ends the process (no line). */
#include <windows.h>
#include <stdio.h>
typedef BOOL (WINAPI *CPF)(HDC, const int *, const FLOAT *, UINT, int *, UINT *);
static CPF g_cpf; static HDC g_dc; static int g_n = -1, g_ok = -1;
static void call(void)
{
    int attr[] = { 0x2010, 1, 0x2003, 0x2027, 0x202D, 1, 0x2011, 1, 0 }, fm[64]; UINT n = 0;
    g_ok = g_cpf(g_dc, attr, NULL, 64, fm, &n); g_n = (int)n;
}
static DWORD WINAPI th(LPVOID p) { (void)p; call(); return 0; }
int main(int argc, char **argv)
{
    int mode = argc > 1 ? atoi(argv[1]) : 1; FILE *o = fopen(argc > 2 ? argv[2] : "glpf.txt", "a");
    PIXELFORMATDESCRIPTOR pfd; HWND w; HGLRC rc; int pf; OSVERSIONINFOA v;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)((BYTE *)GetModuleHandleA(NULL) + ((IMAGE_DOS_HEADER *)GetModuleHandleA(NULL))->e_lfanew);
    if (!o) return 1;
    v.dwOSVersionInfoSize = sizeof v; GetVersionExA(&v);
    w = CreateWindowA("STATIC", "glpf", WS_POPUP, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
    g_dc = GetDC(w);
    memset(&pfd, 0, sizeof pfd); pfd.nSize = sizeof pfd; pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER; pfd.iPixelType = PFD_TYPE_RGBA; pfd.cColorBits = 32;
    pf = ChoosePixelFormat(g_dc, &pfd); SetPixelFormat(g_dc, pf, &pfd);
    rc = wglCreateContext(g_dc);
    if (!rc || !wglMakeCurrent(g_dc, rc)) { fprintf(o, "subsys %d mode %d: no context\n", nt->OptionalHeader.MajorSubsystemVersion, mode); return 2; }
    g_cpf = (CPF)wglGetProcAddress("wglChoosePixelFormatARB");
    fprintf(o, "subsys %d mode %d: fn %p ", nt->OptionalHeader.MajorSubsystemVersion, mode, (void *)g_cpf); fflush(o);
    if (!g_cpf) { fprintf(o, "(none)\n"); return 3; }
    if (mode == 2) wglMakeCurrent(NULL, NULL);
    if (mode == 3) { HANDLE t = CreateThread(NULL, 0, th, NULL, 0, NULL); WaitForSingleObject(t, INFINITE); }
    else call();
    fprintf(o, "-> ok %d, %d formats\n", g_ok, g_n);
    fclose(o); return 0;
}
