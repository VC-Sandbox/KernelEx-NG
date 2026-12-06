/* d3dcompiler_47.c - KernelEx-NG's D3DCompiler_47.dll: the HLSL compiler, assembler-free parts and reflection come
 * from vkd3d-utils / vkd3d-shader (LGPL-2.1+, ../libs, linked statically); this file adds the exports vkd3d-utils
 * does not have. Linker/module functions (shader linking, D3D11 function linking graph) are not implemented.
 * Built without SSE (-march=i686 -mno-sse); imports only functions Windows 98 KERNEL32/MSVCRT have. */
#include <windows.h>
#include <d3dcompiler.h>
HRESULT WINAPI D3DAssemble(const void *d, SIZE_T s, const char *n, const D3D_SHADER_MACRO *m, ID3DInclude *i, UINT f, ID3DBlob **sh, ID3DBlob **e) { if (sh) *sh = NULL; if (e) *e = NULL; return E_NOTIMPL; }
HRESULT WINAPI D3DCreateFunctionLinkingGraph(UINT f, void **g) { if (g) *g = NULL; return E_NOTIMPL; }
HRESULT WINAPI D3DCreateLinker(ID3D11Linker **l) { if (l) *l = NULL; return E_NOTIMPL; }
HRESULT WINAPI D3DLoadModule(const void *d, SIZE_T s, ID3D11Module **m) { if (m) *m = NULL; return E_NOTIMPL; }
HRESULT WINAPI D3DSetBlobPart(const void *d, SIZE_T s, D3D_BLOB_PART p, UINT f, const void *pd, SIZE_T ps, ID3DBlob **b) { if (b) *b = NULL; return E_NOTIMPL; }
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, void *p) { if (r == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(h); return TRUE; }
/* IID mingw-w64 only declares */
const GUID IID_ID3D12ShaderReflection = {0x5a58797d, 0xa72c, 0x478d, {0x8b, 0xa2, 0xef, 0xc6, 0xb0, 0xef, 0xe8, 0x8e}};

/* file helpers: ANSI file API (works on every Windows 98) after converting the name */
static HANDLE open_w(const WCHAR *name, DWORD access, DWORD disp, char *aname, int alen)
{
    if (!name || !WideCharToMultiByte(CP_ACP, 0, name, -1, aname, alen, NULL, NULL)) return INVALID_HANDLE_VALUE;
    return CreateFileA(aname, access, FILE_SHARE_READ, NULL, disp, FILE_ATTRIBUTE_NORMAL, NULL);
}
static HRESULT read_file(const WCHAR *name, char *aname, int alen, char **data, DWORD *size)
{
    HANDLE h = open_w(name, GENERIC_READ, OPEN_EXISTING, aname, alen); DWORD got = 0;
    *data = NULL; *size = 0;
    if (h == INVALID_HANDLE_VALUE) return HRESULT_FROM_WIN32(GetLastError() ? GetLastError() : ERROR_FILE_NOT_FOUND);
    *size = GetFileSize(h, NULL);
    if (*size == INVALID_FILE_SIZE || !(*data = HeapAlloc(GetProcessHeap(), 0, *size + 1))) { CloseHandle(h); return E_OUTOFMEMORY; }
    if (!ReadFile(h, *data, *size, &got, NULL) || got != *size) { CloseHandle(h); HeapFree(GetProcessHeap(), 0, *data); *data = NULL; return E_FAIL; }
    CloseHandle(h);
    return S_OK;
}
HRESULT WINAPI D3DCompileFromFile(const WCHAR *file, const D3D_SHADER_MACRO *defines, ID3DInclude *include, const char *entry,
        const char *target, UINT flags1, UINT flags2, ID3DBlob **code, ID3DBlob **errors)
{
    char aname[MAX_PATH], *data; DWORD size; HRESULT hr;
    if (code) *code = NULL;
    if (errors) *errors = NULL;
    if (FAILED(hr = read_file(file, aname, sizeof(aname), &data, &size))) return hr;
    hr = D3DCompile(data, size, aname, defines, include, entry, target, flags1, flags2, code, errors);
    HeapFree(GetProcessHeap(), 0, data);
    return hr;
}
HRESULT WINAPI D3DReadFileToBlob(const WCHAR *file, ID3DBlob **blob)
{
    char aname[MAX_PATH], *data; DWORD size; HRESULT hr;
    if (!blob) return E_INVALIDARG;
    *blob = NULL;
    if (FAILED(hr = read_file(file, aname, sizeof(aname), &data, &size))) return hr;
    if (SUCCEEDED(hr = D3DCreateBlob(size, blob))) memcpy((*blob)->lpVtbl->GetBufferPointer(*blob), data, size);
    HeapFree(GetProcessHeap(), 0, data);
    return hr;
}
HRESULT WINAPI D3DWriteBlobToFile(ID3DBlob *blob, const WCHAR *file, BOOL overwrite)
{
    char aname[MAX_PATH]; DWORD n = 0, len; HANDLE h; BOOL ok;
    if (!blob) return E_INVALIDARG;
    h = open_w(file, GENERIC_WRITE, overwrite ? CREATE_ALWAYS : CREATE_NEW, aname, sizeof(aname));
    if (h == INVALID_HANDLE_VALUE) return HRESULT_FROM_WIN32(GetLastError());
    len = (DWORD)blob->lpVtbl->GetBufferSize(blob);
    ok = WriteFile(h, blob->lpVtbl->GetBufferPointer(blob), len, &n, NULL) && n == len;
    CloseHandle(h);
    return ok ? S_OK : E_FAIL;
}

/* vkd3d-common/debug.c (thread naming, compiled with -DInitOnceExecuteOnce=kx_InitOnceExecuteOnce) would import
 * InitOnceExecuteOnce, which Windows 98's KERNEL32 lacks; this keeps the DLL's imports to plain Windows 98 ones. */
BOOL WINAPI kx_InitOnceExecuteOnce(INIT_ONCE *once, PINIT_ONCE_FN fn, void *param, void **ctx)
{
    volatile LONG *state = (volatile LONG *)&once->Ptr;   /* 0 = not run, 1 = running, 2 = done */
    if (InterlockedCompareExchange((LONG *)state, 1, 0) == 0) {
        BOOL ok = fn(once, param, ctx);
        InterlockedExchange((LONG *)state, ok ? 2 : 0);
        return ok;
    }
    while (*state != 2) { if (*state == 0) return kx_InitOnceExecuteOnce(once, fn, param, ctx); Sleep(1); }
    return TRUE;
}
