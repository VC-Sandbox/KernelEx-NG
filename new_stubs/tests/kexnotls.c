/* kexnotls.dll - a DLL WITHOUT static TLS, built at the same image base as kextls.dll. kextest loads and frees it
 * first, so kextls.dll then lands on an address a different, already-unloaded module used (build 45: Chromium's
 * vk_swiftshader.dll got no TLS because kexnt remembered modules by address). */
#include <windows.h>
__declspec(dllexport) int kexnotls_dummy(void) { return 1; }
/* build NEXT, kextest office2010net: task blocks freed while this DLL is unloaded, by the function given (kexnt's CoTaskMemFree), the first half twice */
__declspec(dllexport) void (WINAPI *kexnotls_free)(void *); __declspec(dllexport) LONG *kexnotls_blk[64]; __declspec(dllexport) int *kexnotls_moved;
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p)
{
    int i; (void)h; (void)p;
    if (r != DLL_PROCESS_DETACH || !kexnotls_free) return TRUE;
    for (i = 0; i < 64; i += 2) { kexnotls_free(kexnotls_blk[i]); if (kexnotls_blk[i][1]) ++*kexnotls_moved; }
    for (i = 0; i < 32; i += 2) kexnotls_free(kexnotls_blk[i]);
    for (i = 1; i < 64; i += 2) kexnotls_free(kexnotls_blk[i]);
    return TRUE;
}
