/* kxcompat.c - KernelEx-NG glue for Wine's gdiplus on Windows 98 (LGPL 2.1+ like the rest of this folder) */
#include <windows.h>
BOOL kx_GetTransform(HDC hdc, DWORD which, XFORM *x)
{
    XFORM w; SIZE we, ve; POINT wo, vo; float sx, sy;
    if (which != 0x204 || !x) return FALSE;
    if (!GetWorldTransform(hdc, &w)) { w.eM11 = 1; w.eM12 = 0; w.eM21 = 0; w.eM22 = 1; w.eDx = 0; w.eDy = 0; }
    if (!GetWindowExtEx(hdc, &we) || !GetViewportExtEx(hdc, &ve) || !GetWindowOrgEx(hdc, &wo) || !GetViewportOrgEx(hdc, &vo)) {
        *x = w; return TRUE;
    }
    sx = we.cx ? (float)ve.cx / we.cx : 1.0f; sy = we.cy ? (float)ve.cy / we.cy : 1.0f;
    /* device = page(world(p)); page(q) = (q - wo) * s + vo */
    x->eM11 = w.eM11 * sx; x->eM12 = w.eM12 * sy;
    x->eM21 = w.eM21 * sx; x->eM22 = w.eM22 * sy;
    x->eDx = (w.eDx - wo.x) * sx + vo.x; x->eDy = (w.eDy - wo.y) * sy + vo.y;
    return TRUE;
}

/* Windows Imaging Component: only when installed (Microsoft's WIC package; KEXSETUP can add it). Wine links
 * windowscodecs.dll as a delay import; MinGW has none, and a static import would keep gdiplus.dll from loading on a
 * Windows 98 without WIC. */
#include <wincodec.h>
static FARPROC wic(const char *name)
{
    static HMODULE h; static LONG tried;
    if (!h && !InterlockedExchange(&tried, 1)) h = LoadLibraryA("windowscodecs.dll");
    return h ? GetProcAddress(h, name) : NULL;
}
HRESULT WINAPI WICCreateImagingFactory_Proxy(UINT v, IWICImagingFactory **f)
{
    typedef HRESULT (WINAPI *T)(UINT, IWICImagingFactory **); T p = (T)(void *)wic("WICCreateImagingFactory_Proxy");
    if (f) *f = NULL;
    return p ? p(v, f) : REGDB_E_CLASSNOTREG;
}
HRESULT WINAPI WICConvertBitmapSource(REFWICPixelFormatGUID fmt, IWICBitmapSource *src, IWICBitmapSource **dst)
{
    typedef HRESULT (WINAPI *T)(REFWICPixelFormatGUID, IWICBitmapSource *, IWICBitmapSource **); T p = (T)(void *)wic("WICConvertBitmapSource");
    if (dst) *dst = NULL;
    return p ? p(fmt, src, dst) : REGDB_E_CLASSNOTREG;
}
/* GetFileSizeEx: not in Windows 98's KERNEL32 */
BOOL WINAPI kx_GetFileSizeEx(HANDLE h, PLARGE_INTEGER sz)
{
    DWORD hi = 0, lo = GetFileSize(h, &hi);
    if (lo == INVALID_FILE_SIZE && GetLastError() != NO_ERROR) return FALSE;
    sz->u.LowPart = lo; sz->u.HighPart = (LONG)hi;
    return TRUE;
}

/* KernelEx-NG's DLLs carry a ".buildid" section: KEXSETUP and kexnt's loader (loader_ext.c gdiplus_pick) tell them
 * from Microsoft's GDI+ by it */
__attribute__((section(".buildid"), used)) static const char kx_buildid[] = "KernelEx-NG gdiplus (Wine 9.0)";
