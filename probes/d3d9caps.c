/* d3d9caps [out]: can this program load d3d9.dll and what does the adapter offer? Mypal 78's D3D9 compositor said
   "[D3D9] Failed to load symbols" even with DirectX 9.0c installed (Radeon 9000, Windows 98 SE). Prints the load error,
   Direct3DCreate9, the caps Gecko's DeviceManagerD3D9::VerifyCaps tests (texture size >= 1024, VS/PS >= 2.0, ...) and
   whether a HAL device can be created (hardware and software vertex processing). Build as subsystem 4.0 and 5.0. */
#define COBJMACROS
#include <windows.h>
#include <d3d9.h>
#include <stdio.h>
typedef IDirect3D9 *(WINAPI *T_C9)(UINT);
int main(int argc, char **argv)
{
    FILE *o = fopen(argc > 1 ? argv[1] : "d3d9caps.txt", "a"); HMODULE m; T_C9 c9; IDirect3D9 *d; D3DCAPS9 cp; HRESULT hr;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)((BYTE *)GetModuleHandleA(NULL) + ((IMAGE_DOS_HEADER *)GetModuleHandleA(NULL))->e_lfanew);
    if (!o) return 1;
    fprintf(o, "== subsystem %d\n", nt->OptionalHeader.MajorSubsystemVersion);
    SetLastError(0); m = LoadLibraryW(L"d3d9.dll");
    fprintf(o, "LoadLibraryW(d3d9.dll) = %p, error %lu\n", (void *)m, m ? 0 : GetLastError());
    if (!m) { SetLastError(0); m = LoadLibraryA("d3d9.dll"); fprintf(o, "LoadLibraryA(d3d9.dll) = %p, error %lu\n", (void *)m, m ? 0 : GetLastError()); }
    if (!m) { fclose(o); return 2; }
    { char p[MAX_PATH]; GetModuleFileNameA(m, p, MAX_PATH); fprintf(o, "  loaded from %s\n", p); }
    c9 = (T_C9)(void *)GetProcAddress(m, "Direct3DCreate9");
    fprintf(o, "Direct3DCreate9 %p, Direct3DCreate9Ex %p\n", (void *)c9, (void *)GetProcAddress(m, "Direct3DCreate9Ex"));
    if (!c9 || !(d = c9(D3D_SDK_VERSION))) { fprintf(o, "Direct3DCreate9 failed\n"); fclose(o); return 3; }
    fprintf(o, "adapters %u\n", IDirect3D9_GetAdapterCount(d));
    { D3DADAPTER_IDENTIFIER9 id; if (SUCCEEDED(IDirect3D9_GetAdapterIdentifier(d, 0, 0, &id))) fprintf(o, "adapter: %s / %s %u.%u.%u.%u\n", id.Description, id.Driver,
        HIWORD(id.DriverVersion.HighPart), LOWORD(id.DriverVersion.HighPart), HIWORD(id.DriverVersion.LowPart), LOWORD(id.DriverVersion.LowPart)); }
    hr = IDirect3D9_GetDeviceCaps(d, 0, D3DDEVTYPE_HAL, &cp);
    fprintf(o, "GetDeviceCaps hr %08lx\n", hr);
    if (SUCCEEDED(hr)) {
        fprintf(o, "  VS %lu.%lu  PS %lu.%lu  MaxTexture %lux%lu  MaxTextureAspect %lu  MaxSimultaneousTextures %lu  TextureStages %lu\n",
            (cp.VertexShaderVersion >> 8) & 255, cp.VertexShaderVersion & 255, (cp.PixelShaderVersion >> 8) & 255, cp.PixelShaderVersion & 255,
            cp.MaxTextureWidth, cp.MaxTextureHeight, cp.MaxTextureAspectRatio, cp.MaxSimultaneousTextures, cp.MaxTextureBlendStages);
        fprintf(o, "  Caps2 %08lx  DevCaps %08lx  DevCaps2 %08lx  PrimitiveMiscCaps %08lx  RasterCaps %08lx\n", cp.Caps2, cp.DevCaps, cp.DevCaps2, cp.PrimitiveMiscCaps, cp.RasterCaps);
        fprintf(o, "  SrcBlendCaps %08lx DestBlendCaps %08lx TextureCaps %08lx TextureFilterCaps %08lx TextureAddressCaps %08lx\n",
            cp.SrcBlendCaps, cp.DestBlendCaps, cp.TextureCaps, cp.TextureFilterCaps, cp.TextureAddressCaps);
        fprintf(o, "  MaxVertexShaderConst %lu  PixelShader1xMaxValue %g  MaxStreams %lu  NumSimultaneousRTs %lu  StretchRectFilterCaps %08lx\n",
            cp.MaxVertexShaderConst, cp.PixelShader1xMaxValue, cp.MaxStreams, cp.NumSimultaneousRTs, cp.StretchRectFilterCaps);
    }
    {   /* a device on a hidden window: hardware vertex processing, then software */
        HWND w = CreateWindowA("STATIC", "d3d9caps", WS_POPUP, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
        D3DPRESENT_PARAMETERS pp; IDirect3DDevice9 *dev = NULL; DWORD fl[2] = { D3DCREATE_HARDWARE_VERTEXPROCESSING, D3DCREATE_SOFTWARE_VERTEXPROCESSING }; int k;
        for (k = 0; k < 2; k++) {
            memset(&pp, 0, sizeof pp); pp.Windowed = TRUE; pp.SwapEffect = D3DSWAPEFFECT_COPY; pp.BackBufferFormat = D3DFMT_UNKNOWN; pp.hDeviceWindow = w;
            pp.BackBufferWidth = 64; pp.BackBufferHeight = 64;
            hr = IDirect3D9_CreateDevice(d, 0, D3DDEVTYPE_HAL, w, fl[k] | D3DCREATE_FPU_PRESERVE | D3DCREATE_MULTITHREADED, &pp, &dev);
            fprintf(o, "CreateDevice(%s) hr %08lx\n", k ? "software VP" : "hardware VP", hr);
            if (SUCCEEDED(hr)) { IDirect3DTexture9 *t = NULL;
                hr = IDirect3DDevice9_CreateTexture(dev, 256, 256, 1, D3DUSAGE_RENDERTARGET, D3DFMT_A8R8G8B8, D3DPOOL_DEFAULT, &t, NULL);
                fprintf(o, "  render-target texture A8R8G8B8 hr %08lx\n", hr); if (t) IDirect3DTexture9_Release(t);
                IDirect3DDevice9_Release(dev); dev = NULL; }
        }
        DestroyWindow(w);
    }
    IDirect3D9_Release(d);
    fclose(o); return 0;
}
