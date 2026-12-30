/* savt.c - does SafeArrayGetVartype know the type of an array made by SafeArrayCreate, CreateVector, Copy? (Windows XP: always)
 * i686-w64-mingw32-gcc -O1 -s -mwindows -o SAVT.EXE savt.c -loleaut32 -lole32 */
#include <windows.h>
#include <oleauto.h>
#include <stdio.h>
static void show(const char *n, SAFEARRAY *a)
{
    VARTYPE t = 0xFFFF; HRESULT h = a ? SafeArrayGetVartype(a, &t) : E_FAIL;
    printf("  %-12s array %d features %04x hr %08lx type %u\n", n, a != NULL, a ? a->fFeatures : 0, h, t);
}
int main(void)
{
    static const VARTYPE t[] = { VT_UI1, VT_I4, VT_I8, VT_BSTR, VT_VARIANT, VT_UNKNOWN }; unsigned i, z;
    freopen("C:\\V9.TXT", "w", stdout); setvbuf(stdout, NULL, _IONBF, 0);
    for (z = 0; z < 2; z++) for (i = 0; i < 6; i++) {
        SAFEARRAYBOUND b = { z ? 0 : 5, 0 }; SAFEARRAY *a = SafeArrayCreate(t[i], 1, &b), *v = SafeArrayCreateVector(t[i], 0, z ? 0 : 5), *c = NULL, *d = NULL; VARIANT x, y;
        printf("vt %u, %u elements\n", t[i], b.cElements); show("create", a); show("vector", v);
        if (a) SafeArrayCopy(a, &c); show("copy", c); if (v) SafeArrayCopy(v, &d); show("copy vector", d);
        VariantInit(&x); VariantInit(&y); V_VT(&x) = VT_ARRAY | t[i]; V_ARRAY(&x) = v; if (v && VariantCopy(&y, &x) == S_OK) show("variantcopy", V_ARRAY(&y));
    }
    return 0;
}
