/*
 * dataonly.c - entry point of the data-only DLLs in this folder (KernelEx-NG build 152): files that Windows XP keeps in
 * system32 and that XP programs read as data only, with no code of their own besides this empty entry point and no
 * imports. KEXSETUP installs each one into %windir%\SYSTEM only where no file of that name exists, and /u removes it
 * again only if it is still exactly ours. Windows 98 itself references neither name.
 *
 *   PIDGEN.DLL  pidgen.rc  the "BINK" resource the XP hotfix engine (update.exe 6.3: the WIC and XPS packages of the
 *                          .NET Framework 3.5 setup) reads the edition from. Without it: "GetGroupIdFromPidGenDll:
 *                          LoadLibrary failed", "CheckSystem_1203: Failed to get product build type", exit 1603.
 *   HAL.DLL     hal.rc     a version resource only: update.exe reads the InternalName of %system%\hal.dll to learn
 *                          which HAL is installed (it updates HAL files only for packages that carry them). Without
 *                          it: "GetInternalHalFileName ... Failed: 0xf00b", exit 1603.
 * (all measured 2026-12-06 with update.exe /log on a clean Windows 98 SE machine)
 */
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID reserved) { (void)h; (void)reason; (void)reserved; return TRUE; }
