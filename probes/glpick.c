/* glpick: which file a modern program gets for LoadLibrary("opengl32.dll") (KernelEx-NG build 208 OpenGLLayer).
   Prints the loaded module's path for: bare name (A and W), SYSTEM path, and the LoadLibraryEx data-file form.
   Output: glpick.txt next to the exe. */
#include <windows.h>
#include <stdio.h>
int main(void)
{
    char out[MAX_PATH], sys[MAX_PATH], m[MAX_PATH], *s; FILE *o; HMODULE h;
    GetModuleFileNameA(NULL, out, MAX_PATH); s = strrchr(out, '\\'); lstrcpyA(s ? s + 1 : out, "glpick.txt");
    if (!(o = fopen(out, "w"))) return 1;
    h = LoadLibraryA("opengl32.dll"); m[0] = 0; if (h) GetModuleFileNameA(h, m, MAX_PATH);
    fprintf(o, "A bare: %p %s err %lu\n", (void *)h, m, h ? 0 : GetLastError());
    h = LoadLibraryW(L"Opengl32.dll"); m[0] = 0; if (h) GetModuleFileNameA(h, m, MAX_PATH);
    fprintf(o, "W bare: %p %s\n", (void *)h, m);
    GetSystemDirectoryA(sys, MAX_PATH); lstrcatA(sys, "\\OPENGL32.DLL");
    h = LoadLibraryA(sys); m[0] = 0; if (h) GetModuleFileNameA(h, m, MAX_PATH);
    fprintf(o, "SYSTEM path: %p %s\n", (void *)h, m);
    h = LoadLibraryExA("opengl32.dll", NULL, LOAD_LIBRARY_AS_DATAFILE);
    fprintf(o, "datafile: %p err %lu\n", (void *)h, h ? 0 : GetLastError());
    h = GetModuleHandleA("GLLAYER.DLL"); fprintf(o, "GLLAYER loaded: %p\n", (void *)h);
    fclose(o);
    return 0;
}
