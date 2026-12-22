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
BOOL kx_has_wic(void) { return wic("WICCreateImagingFactory_Proxy") != NULL; }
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

/* Wine's TRACE/WARN/FIXME/ERR (include/wine/debug.h): appended to %WINDIR%\GDIPDBG.TXT when that file exists. */
#include <stdio.h>
#include <stdarg.h>
static volatile LONG kx_dbg_state = -1;
static char kx_dbg_path[MAX_PATH];
int kx_dbg_on(void)
{
    if (kx_dbg_state < 0) {
        UINT n = GetWindowsDirectoryA(kx_dbg_path, MAX_PATH - 16);
        if (n && kx_dbg_path[n - 1] != '\\') kx_dbg_path[n++] = '\\';
        lstrcpyA(kx_dbg_path + n, "GDIPDBG.TXT");
        kx_dbg_state = GetFileAttributesA(kx_dbg_path) != INVALID_FILE_ATTRIBUTES;
    }
    return kx_dbg_state;
}
void kx_dbg(const char *lvl, const char *fn, int line, const char *fmt, ...)
{
    char buf[1024]; int n; va_list ap; HANDLE h; DWORD w;
    n = _snprintf(buf, sizeof(buf) - 2, "%lx %s %s:%d ", GetCurrentThreadId(), lvl, fn, line);
    if (n < 0) n = 0;
    va_start(ap, fmt); _vsnprintf(buf + n, sizeof(buf) - 2 - n, fmt, ap); va_end(ap);
    buf[sizeof(buf) - 2] = 0; n = lstrlenA(buf);
    if (!n || buf[n - 1] != '\n') buf[n++] = '\n';
    h = CreateFileA(kx_dbg_path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    SetFilePointer(h, 0, NULL, FILE_END); WriteFile(h, buf, n, &w, NULL); CloseHandle(h);
}

/* PolyDraw: Windows 95/98/Me's GDI32 does not support it, and Wine's gdiplus builds every path and region with it.
 * The real one is tried first; when it fails the figure is drawn with MoveToEx/LineTo/PolyBezierTo/CloseFigure,
 * which 98 supports inside BeginPath/EndPath and outside it - except CloseFigure, which needs a path: drawn directly, a
 * rectangle lacked its last side (build NEXT, probes/gdipline.c), so the closing line is drawn with LineTo there. */
#undef PolyDraw
BOOL WINAPI kx_PolyDraw(HDC hdc, const POINT *pt, const BYTE *types, int n)
{
    static LONG noted;
    int i; POINT start = { 0, 0 };
    if (PolyDraw(hdc, pt, types, n)) return TRUE;
    if (!InterlockedExchange(&noted, 1) && kx_dbg_on())
        kx_dbg("note", "kx_PolyDraw", __LINE__, "system PolyDraw failed (error %lu): using MoveTo/LineTo/PolyBezierTo",
               GetLastError());
    for (i = 0; i < n; i++) {                    /* same validation as NT: a bezier needs three points */
        BYTE t = types[i] & ~PT_CLOSEFIGURE;
        if (t == PT_BEZIERTO) { if (i + 2 >= n || (types[i + 1] & ~PT_CLOSEFIGURE) != PT_BEZIERTO ||
                                    (types[i + 2] & ~PT_CLOSEFIGURE) != PT_BEZIERTO) return FALSE; i += 2; }
        else if (t != PT_MOVETO && t != PT_LINETO) return FALSE;
    }
    GetCurrentPositionEx(hdc, &start);
    for (i = 0; i < n; i++) {
        BYTE t = types[i] & ~PT_CLOSEFIGURE;
        if (t == PT_MOVETO) { MoveToEx(hdc, pt[i].x, pt[i].y, NULL); start = pt[i]; }
        else if (t == PT_LINETO) LineTo(hdc, pt[i].x, pt[i].y);
        else { PolyBezierTo(hdc, pt + i, 3); i += 2; }
        if ((types[i] & PT_CLOSEFIGURE) && !CloseFigure(hdc)) LineTo(hdc, start.x, start.y);
    }
    return TRUE;
}
