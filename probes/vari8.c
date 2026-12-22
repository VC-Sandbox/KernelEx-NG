/* vari8.c - which VARIANT types the system's OLEAUT32 handles (Windows 98: no 64-bit integers).
 * i686-w64-mingw32-gcc -O1 -s -o VARI8.EXE vari8.c -loleaut32 -lole32 */
#define COBJMACROS
#include <windows.h>
#include <oleauto.h>
#include <stdio.h>
int main(void)
{
    static const VARTYPE t[] = { VT_EMPTY, VT_NULL, VT_BOOL, VT_CY, VT_DATE, VT_R4, VT_I2, VT_I4, VT_R8, VT_BSTR, VT_DECIMAL, VT_I1, VT_UI1, VT_UI2, VT_UI4, VT_I8, VT_UI8, VT_INT, VT_UINT };
    unsigned i; freopen("C:\\V8.TXT", "w", stdout); setvbuf(stdout, NULL, _IONBF, 0);
    for (i = 0; i < sizeof(t) / sizeof(*t); i++) {
        VARIANT v, w, x; HRESULT c, cp, ci, clr; LONGLONG q = 0x123456789LL; SAFEARRAY *a; SAFEARRAYBOUND b = { 4, 0 };
        VariantInit(&v); VariantInit(&w); VariantInit(&x);
        V_I8(&v) = t[i] == VT_BSTR || t[i] == VT_RECORD ? 0 : 5; V_VT(&v) = t[i];
        cp = VariantCopy(&w, &v);
        V_VT(&x) = VT_BYREF | t[i]; V_BYREF(&x) = &q; if (t[i] == VT_BSTR || t[i] == VT_RECORD) q = 0; if (t[i] == VT_DECIMAL) V_VT(&x) = VT_EMPTY;
        VariantInit(&w); ci = VariantCopyInd(&w, &x);
        VariantInit(&w); c = VariantChangeType(&w, &v, 0, VT_BSTR); if (c == S_OK && V_VT(&w) == VT_BSTR) SysFreeString(V_BSTR(&w));
        V_VT(&v) = t[i]; clr = VariantClear(&v);
        printf("vt %2d clear %08lx copy %08lx copyind %08lx to-bstr %08lx", t[i], clr, cp, ci, c);
        VariantInit(&v); V_VT(&v) = VT_R8; V_R8(&v) = 5000000000.0; if (t[i] < 8 || t[i] > 14) { VariantInit(&w); printf(" from-r8 %08lx", VariantChangeType(&w, &v, 0, t[i])); if (V_VT(&w) == VT_BSTR) SysFreeString(V_BSTR(&w)); }
        a = SafeArrayCreate(t[i], 1, &b); printf(" array %d", a != NULL); if (a) SafeArrayDestroy(a);
        a = SafeArrayCreateVector(t[i], 0, 4); printf(" vector %d\n", a != NULL); if (a) SafeArrayDestroy(a);
    }
    {   /* values, as Windows XP converts them */
        static const struct { VARTYPE from; const char *s; double d; VARTYPE to; HRESULT hr; ULONGLONG want; } c[] = {
            { VT_BSTR, "-9223372036854775808", 0, VT_I8, S_OK, 0x8000000000000000ULL }, { VT_BSTR, "9223372036854775808", 0, VT_I8, 0x8002000A, 0 },
            { VT_BSTR, "18446744073709551615", 0, VT_UI8, S_OK, ~0ULL }, { VT_BSTR, "2.5", 0, VT_I8, S_OK, 2 }, { VT_BSTR, "3.5", 0, VT_I8, S_OK, 4 },
            { VT_BSTR, "2.51", 0, VT_I8, S_OK, 3 }, { VT_BSTR, "-1", 0, VT_UI8, 0x8002000A, 0 }, { VT_BSTR, "abc", 0, VT_I8, 0x80020005, 0 },
            { VT_R8, NULL, 5000000000.5, VT_I8, S_OK, 5000000000ULL }, { VT_R8, NULL, -1.5, VT_I8, S_OK, (ULONGLONG)-2LL },
            { VT_R8, NULL, 1.0e19, VT_UI8, S_OK, 10000000000000000000ULL }, { VT_R8, NULL, 1.0e19, VT_I8, 0x8002000A, 0 }, { VT_R8, NULL, 4503599627370497.0, VT_I8, S_OK, 4503599627370497ULL } };
        for (i = 0; i < sizeof(c) / sizeof(*c); i++) {
            VARIANT v, w; WCHAR b[40]; HRESULT r; VariantInit(&v); VariantInit(&w); V_VT(&v) = c[i].from;
            if (c[i].s) { MultiByteToWideChar(CP_ACP, 0, c[i].s, -1, b, 40); V_BSTR(&v) = SysAllocString(b); } else V_R8(&v) = c[i].d;
            r = VariantChangeType(&w, &v, 0, c[i].to);
            printf("%s %u: hr %08lx value %08lx%08lx\n", r == c[i].hr && (r || (V_VT(&w) == c[i].to && V_UI8(&w) == c[i].want)) ? "ok  " : "FAIL", i, r, (DWORD)(V_UI8(&w) >> 32), (DWORD)V_UI8(&w));
            VariantClear(&w); VariantClear(&v);
        }
        {   VARIANT v, w; char t[64]; VariantInit(&v); VariantInit(&w); V_VT(&v) = VT_I8; V_I8(&v) = -9007199254740993LL;
            VariantChangeType(&w, &v, 0, VT_BSTR); t[0] = 0; if (V_VT(&w) == VT_BSTR) WideCharToMultiByte(CP_ACP, 0, V_BSTR(&w), -1, t, 64, NULL, NULL);
            printf("%s to text: %s\n", lstrcmpA(t, "-9007199254740993") ? "FAIL" : "ok  ", t); VariantClear(&w);
            V_VT(&w) = VT_I4; printf("%s to I4: %08lx\n", VariantChangeType(&w, &v, 0, VT_I4) == 0x8002000A ? "ok  " : "FAIL", VariantChangeType(&w, &v, 0, VT_I4));
            V_I8(&v) = 77; VariantChangeType(&v, &v, 0, VT_I4); printf("%s in place to I4\n", V_VT(&v) == VT_I4 && V_I4(&v) == 77 ? "ok  " : "FAIL");
            {   SAFEARRAYBOUND b = { 3, 0 }; SAFEARRAY *a = SafeArrayCreate(VT_I8, 1, &b); LONG k = 2; LONGLONG q = 1LL << 40, z = 0; VARTYPE at = 0; HRESULT h1, h2;
                SafeArrayPutElement(a, &k, &q); SafeArrayGetElement(a, &k, &z); SafeArrayGetVartype(a, &at);
                VariantInit(&v); VariantInit(&w); V_VT(&v) = VT_ARRAY | VT_I8; V_ARRAY(&v) = a; h1 = VariantCopy(&w, &v); z = 0; if (h1 == S_OK) SafeArrayGetElement(V_ARRAY(&w), &k, &z);
                h2 = VariantClear(&v); VariantClear(&w); printf("%s array: type %u copy %08lx clear %08lx\n", z == q && at == VT_I8 && !h1 && !h2 ? "ok  " : "FAIL", at, h1, h2); } } }
    return 0;
}
