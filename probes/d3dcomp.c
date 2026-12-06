/* d3dcomp.c - D3DCompiler_47.dll (KernelEx-NG build from vkd3d-shader) smoke test: compiles a small HLSL file for
 * vs/ps 4_0, 5_0, ps_2_0 and vs_4_0_level_9_1, reflects the vs_4_0 result (ID3D11ShaderReflection, D3DCompiler 46+ IID)
 * and expects a clean error for a missing entry point. usage: d3dcomp [path\d3dcompiler_47.dll]; exit code = failures.
 * Passed under Wine on the build host (2026-12-05); not yet run on Windows 98. */
#include <windows.h>
#include <stdio.h>
#include <d3dcompiler.h>
typedef HRESULT (WINAPI *C)(const void*,SIZE_T,const char*,const D3D_SHADER_MACRO*,ID3DInclude*,const char*,const char*,UINT,UINT,ID3DBlob**,ID3DBlob**);
typedef HRESULT (WINAPI *R)(const void*,SIZE_T,REFIID,void**);
static const GUID v46 = {0x8d536ca1,0x0cca,0x4956,{0xa8,0x37,0x78,0x69,0x63,0x75,0x55,0x84}};
static const char *src = "cbuffer cb { float4x4 m; float4 tint; };\nstruct VO { float4 p : SV_Position; float2 t : TEXCOORD0; };\n"
 "VO vs(float3 p : POSITION, float2 t : TEXCOORD0) { VO o; o.p = mul(float4(p,1), m); o.t = t; return o; }\n"
 "Texture2D tx; SamplerState sm;\nfloat4 ps(VO i) : SV_Target { return tx.Sample(sm, i.t) * tint; }\n"
 "float4 ps2(float2 t : TEXCOORD0) : COLOR { return float4(t, 0.5, 1) * 2; }\n";
int main(int argc, char **argv) {
  HMODULE h = LoadLibraryA(argc > 1 ? argv[1] : "d3dcompiler_47.dll"); C c; R r; int i; int fails = 0;
  const char *tg[][2] = {{"vs","vs_4_0"},{"ps","ps_4_0"},{"vs","vs_5_0"},{"ps","ps_5_0"},{"ps2","ps_2_0"},{"vs","vs_4_0_level_9_1"},{"nosuch","ps_4_0"}};
  if (!h) { printf("load failed %lu\n", GetLastError()); return 1; }
  c = (C)GetProcAddress(h, "D3DCompile"); r = (R)GetProcAddress(h, "D3DReflect");
  for (i = 0; i < 7; i++) {
    ID3DBlob *code = NULL, *err = NULL; HRESULT hr = c(src, strlen(src), "t.hlsl", NULL, NULL, tg[i][0], tg[i][1], 0, 0, &code, &err);
    printf("%-6s %-18s hr=%08lx size=%lu %s\n", tg[i][0], tg[i][1], hr, code ? (unsigned long)code->lpVtbl->GetBufferSize(code) : 0, err ? (char*)err->lpVtbl->GetBufferPointer(err) : "");
    if ((i < 6) != SUCCEEDED(hr)) fails++;
    if (code && i == 0) { ID3D11ShaderReflection *rf = NULL; D3D11_SHADER_DESC d; HRESULT h2 = r(code->lpVtbl->GetBufferPointer(code), code->lpVtbl->GetBufferSize(code), &v46, (void**)&rf);
      if (rf) { rf->lpVtbl->GetDesc(rf, &d); printf("reflect: hr=%08lx inputs=%u outputs=%u cbuffers=%u\n", h2, d.InputParameters, d.OutputParameters, d.ConstantBuffers); rf->lpVtbl->Release(rf); } else { printf("reflect failed %08lx\n", h2); fails++; } }
    if (code) code->lpVtbl->Release(code); if (err) err->lpVtbl->Release(err);
  }
  printf("fails=%d\n", fails); return fails;
}
