/* kexcpp60.c - KEXCPP60.DLL: the two functions of MSVCP60.DLL that Windows XP's ink component imports (cpp_pic.c tells when it
 * is used): std::_Lockit's constructor and destructor, called with the object in ECX. The object holds nothing; between the two
 * the process-wide lock of the C++ library is held, and it may be taken again by the same thread. */
#include <windows.h>
static CRITICAL_SECTION g_cs;
void *__attribute__((thiscall)) kx_lockit_ctor(void *self) { EnterCriticalSection(&g_cs); return self; }
void __attribute__((thiscall)) kx_lockit_dtor(void *self) { (void)self; LeaveCriticalSection(&g_cs); }
BOOL WINAPI DllMain(HINSTANCE i, DWORD why, LPVOID r)
{
    (void)r;
    if (why == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(i); InitializeCriticalSection(&g_cs); }
    return TRUE;
}
