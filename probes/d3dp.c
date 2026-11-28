/* d3dp.c - probe: Direct3D 9 start-up (what WPF's wpfgfx does first) logged step by step, to compare a program in
 * Windows 98 mode with one KernelEx runs as Windows XP (WPF crashed in SoftGPU's MESA3D.DLL). D3DP.EXE > out.txt */
#include <windows.h>
#include <d3d9.h>
#include <stdio.h>
typedef IDirect3D9 *(WINAPI *T_C9)(UINT);
int main(void)
{
    HMODULE m; T_C9 c9; IDirect3D9 *d; IDirect3DDevice9 *dev = NULL; D3DADAPTER_IDENTIFIER9 id; D3DPRESENT_PARAMETERS pp; HWND w; HRESULT hr;
    OSVERSIONINFOA v; v.dwOSVersionInfoSize = sizeof(v); GetVersionExA(&v);
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("version %lu.%lu platform %lu\n", v.dwMajorVersion, v.dwMinorVersion, v.dwPlatformId);
    m = LoadLibraryA("d3d9.dll"); printf("d3d9 %p\n", (void *)m);
    c9 = m ? (T_C9)GetProcAddress(m, "Direct3DCreate9") : NULL; printf("Direct3DCreate9 %p\n", (void *)c9);
    d = c9 ? c9(D3D_SDK_VERSION) : NULL; printf("IDirect3D9 %p\n", (void *)d);
    if (!d) return 1;
    printf("adapters %u\n", IDirect3D9_GetAdapterCount(d));
    hr = IDirect3D9_GetAdapterIdentifier(d, 0, 0, &id); printf("identifier %08lx %s\n", hr, hr ? "" : id.Description);
    w = CreateWindowA("STATIC", "d3dp", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, NULL, NULL); printf("window %p\n", (void *)w);
    ZeroMemory(&pp, sizeof(pp)); pp.Windowed = TRUE; pp.SwapEffect = D3DSWAPEFFECT_DISCARD; pp.BackBufferFormat = D3DFMT_UNKNOWN; pp.hDeviceWindow = w;
    hr = IDirect3D9_CreateDevice(d, 0, D3DDEVTYPE_HAL, w, D3DCREATE_SOFTWARE_VERTEXPROCESSING | D3DCREATE_MULTITHREADED, &pp, &dev);
    printf("CreateDevice %08lx dev %p\n", hr, (void *)dev);
    if (dev) {
        hr = IDirect3DDevice9_Clear(dev, 0, NULL, D3DCLEAR_TARGET, 0xFF0000FF, 1.0f, 0); printf("Clear %08lx\n", hr);
        hr = IDirect3DDevice9_BeginScene(dev); printf("BeginScene %08lx\n", hr);
        hr = IDirect3DDevice9_EndScene(dev); printf("EndScene %08lx\n", hr);
        hr = IDirect3DDevice9_Present(dev, NULL, NULL, NULL, NULL); printf("Present %08lx\n", hr);
        IDirect3DDevice9_Release(dev);
    }
    IDirect3D9_Release(d);
    printf("done\n");
    return 0;
}
