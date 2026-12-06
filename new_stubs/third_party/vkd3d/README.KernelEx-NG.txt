vkd3d (shader compiler part) for KernelEx-NG's D3DCompiler_47.dll
=================================================================

What this is
  The HLSL compiler, DXBC/D3DBC tools and shader reflection of vkd3d (https://gitlab.winehq.org/wine/vkd3d),
  used to build a real D3DCompiler_47.dll for Windows 98 in place of the stub that only returned E_FAIL.
  Only vkd3d-common, vkd3d-shader and vkd3d-utils are built. The Direct3D 12 on Vulkan part (libs/vkd3d) is
  not included; Windows 98 has no Vulkan.

Origin
  Copied unchanged from the copy of vkd3d bundled with Wine (libs/vkd3d), Wine 12.0-rc1,
  commit 42c95e676ec8d00245af5839d39ba330dc6576d0 (vkd3d 2.2 as named by that tree's config.h).
  Files: COPYING, AUTHORS, include/, libs/vkd3d-common/, libs/vkd3d-shader/, libs/vkd3d-utils/.

KernelEx-NG additions (kx/, d3dcompiler_47/)
  kx/config.h            build configuration (no _strtof_l/_strtod_l: Windows 98's MSVCRT has neither)
  kx/kx_compat.h         interface IDs Wine's headers define and mingw-w64's do not
  kx/wine/list.h,
  kx/wine/rbtree.h       Wine's list/rbtree headers (LGPL-2.1+, unchanged)
  kx/wine/vulkan.h       the eight Vulkan names vkd3d.h mentions (replaces Wine's 1.2 MB vulkan.h)
  kx/generated/          hlsl/preproc parsers generated with GNU Bison 3.8.2 (--no-lines) and flex 2.6.4 (-L)
                         from libs/vkd3d-shader/*.y and *.l, so the build needs neither tool
  d3dcompiler_47/        DllMain, the exports vkd3d-utils lacks (D3DCompileFromFile, D3DReadFileToBlob,
                         D3DWriteBlobToFile; E_NOTIMPL for D3DAssemble, linker and module functions),
                         export list and version resource

Licence
  vkd3d and the Wine headers: GNU Lesser General Public License 2.1 or later (COPYING). The resulting
  D3DCompiler_47.dll is distributed under the same terms; this directory is its complete corresponding source.
  Our additions in kx/ and d3dcompiler_47/ are under the same licence.

Build
  make -C new_stubs d3dcompiler    ->  new_stubs/build/vkd3d/d3dcompiler_47.dll
  Compiled with -march=i486 (CPUFLAGS) and checked with check_cpu486.py. The DLL imports only Windows 98
  KERNEL32/MSVCRT functions (checked against Windows 98 SE's own DLLs), so it also loads without KernelEx.

Regenerating the parsers (after updating vkd3d)
  bison --no-lines -d -o kx/generated/hlsl.tab.c libs/vkd3d-shader/hlsl.y
  flex -L -o kx/generated/hlsl.yy.c libs/vkd3d-shader/hlsl.l
  (same for preproc)
