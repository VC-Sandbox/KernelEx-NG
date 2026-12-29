/* glask: does a process with an OpenGL layer get told before ANOTHER process ends it (loader_ext.c kex_gl_ask)? Chromium's crash handler does that.
 * Needs FAKEGL.DLL next to it (built from this file with -DLAYER): it exports GfxExEnding, which writes a file, or hangs with FAKEGL_HANG set.
 * Build the EXE with subsystem 6.0.   glask <output file> : a normal end, a layer that hangs (bounded), a process without a layer. */
#include <windows.h>
#include <stdio.h>
#ifdef LAYER
__declspec(dllexport) void WINAPI GfxExEnding(void) { char f[260]; HANDLE h; GetEnvironmentVariableA("FAKEGL_OUT", f, 260); h = CreateFileA(f, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0); CloseHandle(h); if (GetEnvironmentVariableA("FAKEGL_HANG", f, 260)) Sleep(20000); }
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) { (void)h; (void)r; (void)p; return TRUE; }
#else
int main(int c, char **v)
{
    static const char *what[3] = { "layer", "layer that hangs", "no layer" }; char me[260], dir[260], fl[260], s[600]; int k, bad = 0; FILE *f;
    if (c > 1 && !strcmp(v[1], "-c")) { HMODULE m = LoadLibraryA("opengl32.dll"); char n[260] = ""; GetModuleFileNameA(m, n, 260); HANDLE e = OpenEventA(EVENT_MODIFY_STATE, FALSE, "GLASK_UP"); SetEvent(e); Sleep(60000); return 0; }
    GetModuleFileNameA(0, me, 260); strcpy(dir, me); *(strrchr(dir, '\\') + 1) = 0; sprintf(fl, "%sTOLD.TXT", dir); f = fopen(v[1], "w");
    for (k = 0; k < 3; k++) {
        HANDLE up = CreateEventA(0, FALSE, FALSE, "GLASK_UP"); STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD t, code = 0, w; BOOL r; int told;
        DeleteFileA(fl); SetEnvironmentVariableA("FAKEGL_OUT", fl); SetEnvironmentVariableA("FAKEGL_HANG", k == 1 ? "1" : NULL);
        sprintf(s, "%sFAKEGL.DLL", dir); SetEnvironmentVariableA("KEXNG_OPENGLLAYER", k < 2 ? s : NULL);
        sprintf(s, "\"%s\" -c", me); if (!CreateProcessA(0, s, 0, 0, 0, 0, 0, 0, &si, &pi)) { fprintf(f, "FAIL no process\n"); bad++; continue; }
        WaitForSingleObject(up, 10000); Sleep(300); t = GetTickCount(); r = TerminateProcess(pi.hProcess, 0x80000003); w = WaitForSingleObject(pi.hProcess, 5000); t = GetTickCount() - t;
        GetExitCodeProcess(pi.hProcess, &code); told = GetFileAttributesA(fl) != INVALID_FILE_ATTRIBUTES;
        { int ok = r && w == WAIT_OBJECT_0 && code == 0x80000003 && told == (k < 2) && t < (k == 1 ? 3500u : 1000u); bad += !ok; fprintf(f, "%s %s: ended %d, gone %d, code %lx, told %d, %lu ms\n", ok ? "PASS" : "FAIL", what[k], r, w == WAIT_OBJECT_0, code, told, t); }
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(up);
    }
    fprintf(f, "%s\n", bad ? "FAIL" : "ALL PASS"); fclose(f); return bad;
}
#endif
