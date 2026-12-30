/* d9pick: which d3d9.dll a program gets with KernelEx-NG's KexNG\D3D9Layer set (GfxEx's gfxd3d9.dll), and whether the
   layer works: bare name (A and W), SYSTEM path, data-file form; then Direct3DCreate9 through what was loaded, the
   HAL caps it reports (the layer says VS/PS 2.0) and whether the real SYSTEM\D3D9.DLL is loaded beside the layer
   (the layer's own load of it must not come back to the layer). Build as subsystem 5.0 (modern) and 4.0 (Windows 98
   program: never redirected). Appends to the file named on the command line (default d9pick.txt). */
#define COBJMACROS
#include <windows.h>
#include <d3d9.h>
#include <stdio.h>
typedef IDirect3D9 *(WINAPI *T_C9)(UINT);
static void line(FILE *o, const char *what, HMODULE h)
{
    char m[MAX_PATH] = ""; if (h) GetModuleFileNameA(h, m, MAX_PATH);
    fprintf(o, "  %-12s %p %s\n", what, (void *)h, m);
}
int main(int argc, char **argv)
{
    FILE *o = fopen(argc > 1 ? argv[1] : "d9pick.txt", "a"); char sys[MAX_PATH]; HMODULE h, hw, hs, hd;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)((BYTE *)GetModuleHandleA(NULL) + ((IMAGE_DOS_HEADER *)GetModuleHandleA(NULL))->e_lfanew);
    if (!o) return 1;
    fprintf(o, "== subsystem %d\n", nt->OptionalHeader.MajorSubsystemVersion);
    h = LoadLibraryA("d3d9.dll"); line(o, "A bare:", h);
    hw = LoadLibraryW(L"D3D9.dll"); line(o, "W bare:", hw);
    GetSystemDirectoryA(sys, MAX_PATH); lstrcatA(sys, "\\D3D9.DLL");
    hs = LoadLibraryA(sys); line(o, "SYSTEM path:", hs);
    hd = LoadLibraryExA("d3d9.dll", NULL, LOAD_LIBRARY_AS_DATAFILE);
    fprintf(o, "  datafile:    %p\n", (void *)hd);
    line(o, "gfxd3d9 in:", GetModuleHandleA("gfxd3d9.dll"));
    if (h) {
        T_C9 c = (T_C9)(void *)GetProcAddress(h, "Direct3DCreate9"); IDirect3D9 *d = c ? c(D3D_SDK_VERSION) : NULL; D3DCAPS9 cp;
        fprintf(o, "  Direct3DCreate9 via A-bare module: %p -> %p\n", (void *)c, (void *)d);
        if (d) {
            HRESULT hr = IDirect3D9_GetDeviceCaps(d, 0, D3DDEVTYPE_HAL, &cp);
            if (SUCCEEDED(hr)) fprintf(o, "  HAL caps: VS %lu.%lu PS %lu.%lu\n", (cp.VertexShaderVersion >> 8) & 255, cp.VertexShaderVersion & 255,
                                       (cp.PixelShaderVersion >> 8) & 255, cp.PixelShaderVersion & 255);
            else fprintf(o, "  HAL caps: hr %08lx (no 3D hardware here?)\n", hr);
            IDirect3D9_Release(d);
        }
    }
    {   /* the real d3d9 module loaded beside the layer? (Windows 98: one module per name; the layer's is gfxd3d9) */
        HMODULE r = GetModuleHandleA("D3D9.DLL"); line(o, "D3D9.DLL in:", r); }
    fclose(o);
    return 0;
}
