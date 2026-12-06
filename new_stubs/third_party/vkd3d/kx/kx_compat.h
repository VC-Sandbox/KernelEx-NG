/* kx_compat.h - names Wine's headers have and mingw-w64's lack (force-included for reflection.c):
 * older ID3D11ShaderReflection interface IDs (D3DCompiler 40/43/46) and an ID3D10ShaderReflection1 helper. */
#include <guiddef.h>
static const GUID IID_ID3D11ShaderReflection_v40 = {0x17f27486, 0xa342, 0x4d10, {0x88, 0x42, 0xab, 0x08, 0x74, 0xe7, 0xf6, 0x70}};
static const GUID IID_ID3D11ShaderReflection_v43 = {0x0a233719, 0x3960, 0x4578, {0x9d, 0x7c, 0x20, 0x3b, 0x8b, 0x1d, 0x9c, 0xc1}};
static const GUID IID_ID3D11ShaderReflection_v46 = {0x8d536ca1, 0x0cca, 0x4956, {0xa8, 0x37, 0x78, 0x69, 0x63, 0x75, 0x55, 0x84}};
#define ID3D10ShaderReflection1_AddRef(p) (p)->lpVtbl->AddRef(p)
