/* inkdraw.c - probe: the ink engine by itself: InkDisp -> CreateStroke(points) -> bounding box, InkRenderer.Draw into a bitmap (pixels
 * counted), Save + Load. Dispatch calls only (no ink headers needed). INKDRAW.EXE > out.txt */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
static HRESULT inv(IDispatch *d, const wchar_t *n, WORD how, VARIANT *res, int argc, VARIANT *a)   /* a = arguments in order */
{
    DISPID id, put = DISPID_PROPERTYPUT; DISPPARAMS p; VARIANT r[8]; EXCEPINFO e; UINT bad = 0; HRESULT h; int i; LPOLESTR nm = (LPOLESTR)n;
    h = IDispatch_GetIDsOfNames(d, &IID_NULL, &nm, 1, LOCALE_USER_DEFAULT, &id); if (h) { printf("   %ls: no such name %08lx\n", n, h); return h; }
    for (i = 0; i < argc; i++) r[argc - 1 - i] = a[i];
    p.rgvarg = r; p.cArgs = argc; p.rgdispidNamedArgs = how & DISPATCH_PROPERTYPUT ? &put : NULL; p.cNamedArgs = how & DISPATCH_PROPERTYPUT ? 1 : 0; memset(&e, 0, sizeof e);
    if (res) VariantInit(res);
    h = IDispatch_Invoke(d, id, &IID_NULL, LOCALE_USER_DEFAULT, how, &p, res, &e, &bad);
    printf("   %ls -> %08lx%s", n, h, h == DISP_E_EXCEPTION ? " exception" : ""); if (h == DISP_E_EXCEPTION) printf(" scode %08lx %ls", e.scode, e.bstrDescription ? e.bstrDescription : L""); printf("\n"); return h;
}
static VARIANT vd(IDispatch *d) { VARIANT v; VariantInit(&v); v.vt = VT_DISPATCH; v.pdispVal = d; return v; }
static VARIANT vl(long l) { VARIANT v; VariantInit(&v); v.vt = VT_I4; v.lVal = l; return v; }
static VARIANT vmiss(void) { VARIANT v; VariantInit(&v); v.vt = VT_ERROR; v.scode = DISP_E_PARAMNOTFOUND; return v; }
static IDispatch *mk(const wchar_t *g, const char *n) { CLSID c; IDispatch *d = NULL; HRESULT h; CLSIDFromString((LPOLESTR)g, &c); h = CoCreateInstance(&c, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&d); printf("%s: %08lx\n", n, h); return d; }
int main(void)
{
    IDispatch *ink, *ren, *st = NULL; VARIANT r, a[4]; SAFEARRAY *sa; SAFEARRAYBOUND b[2]; long ix[2], v; int i, x, y, k; HDC dc, sdc; HBITMAP bm; BITMAPINFO bi; DWORD *px = NULL, n;
    setvbuf(stdout, NULL, _IONBF, 0); CoInitialize(NULL);
    ink = mk(L"{937C1A34-151D-4610-9CA6-A8CC9BDB5D83}", "InkDisp"); ren = mk(L"{9C1CC6E4-D7EB-4EEB-9091-15A7C8791ED9}", "InkRenderer"); if (!ink) return 1;
    b[0].lLbound = 0; b[0].cElements = 20; b[1].lLbound = 0; b[1].cElements = 2; sa = SafeArrayCreate(VT_I4, 2, b);
    for (i = 0; i < 20; i++) { ix[0] = i; ix[1] = 0; v = 500 + i * 200; SafeArrayPutElement(sa, ix, &v); ix[1] = 1; v = 500 + i * 100; SafeArrayPutElement(sa, ix, &v); }
    VariantInit(&a[0]); a[0].vt = VT_ARRAY | VT_I4; a[0].parray = sa; a[1] = vmiss(); { VARIANT z; VariantInit(&z); a[1] = z; }
    if (!inv(ink, L"CreateStroke", DISPATCH_METHOD, &r, 2, a) && r.vt == VT_DISPATCH) st = r.pdispVal;
    if (!inv(ink, L"Strokes", DISPATCH_PROPERTYGET, &r, 0, NULL) && r.vt == VT_DISPATCH) { VARIANT c; if (!inv(r.pdispVal, L"Count", DISPATCH_PROPERTYGET, &c, 0, NULL)) printf("   strokes: %ld\n", c.lVal); }
    memset(&bi, 0, sizeof bi); bi.bmiHeader.biSize = 40; bi.bmiHeader.biWidth = 400; bi.bmiHeader.biHeight = -300; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    sdc = GetDC(NULL);
    for (k = 0; k < 2; k++) {
        dc = CreateCompatibleDC(sdc); bm = k ? CreateCompatibleBitmap(sdc, 400, 300) : CreateDIBSection(sdc, &bi, 0, (void **)&px, NULL, 0); SelectObject(dc, bm); PatBlt(dc, 0, 0, 400, 300, WHITENESS);
        if (ren && r.vt == VT_DISPATCH) { a[0] = vl((long)dc); a[1] = r; printf("%s:\n", k ? "Draw into a screen bitmap" : "Draw into a 32-bit DIB section"); inv(ren, L"Draw", DISPATCH_METHOD, NULL, 2, a);
            for (n = 0, y = 0; y < 300; y++) for (x = 0; x < 400; x++) if ((GetPixel(dc, x, y) & 0xFFFFFF) != 0xFFFFFF) { if (n++ < 12) printf("   (%d,%d)=%06lx", x, y, GetPixel(dc, x, y)); } printf("   pixels drawn: %lu\n", n); }
    }
    a[0] = vl(0); a[1] = vl(0); if (!inv(ink, L"Save", DISPATCH_METHOD, &r, 2, a) && (r.vt & VT_ARRAY)) { long u = 0; IDispatch *i2 = mk(L"{937C1A34-151D-4610-9CA6-A8CC9BDB5D83}", "second InkDisp"); SafeArrayGetUBound(r.parray, 1, &u); printf("   saved %ld bytes\n", u + 1); a[0] = r;
        if (i2 && !inv(i2, L"Load", DISPATCH_METHOD, NULL, 1, a) && !inv(i2, L"Strokes", DISPATCH_PROPERTYGET, &r, 0, NULL)) { VARIANT c; if (!inv(r.pdispVal, L"Count", DISPATCH_PROPERTYGET, &c, 0, NULL)) printf("   loaded strokes: %ld\n", c.lVal); } }
    (void)st; printf("done\n"); return 0;
}
