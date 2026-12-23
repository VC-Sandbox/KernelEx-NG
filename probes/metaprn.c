/* metaprn.c - when is a printer's DC a metafile? Windows 98 records a LaserJet page as an EMF: GetObjectType says 12 (OBJ_ENHMETADC)
 * between StartPage and EndPage; a PostScript printer's stays 3 (OBJ_DC). With what GdiIsMetaPrintDC / GdiIsMetaFileDC answer.
 *   metaprn "printer name" out.prn      build with subsystem 5.1 to go through kexnt */
#include <windows.h>
#include <stdio.h>
typedef BOOL (WINAPI *T)(HDC);
static T a, b;
static void q(const char *n, HDC d) { printf("  %-22s type %2lu technology %d print %d meta %d\n", n, GetObjectType(d), GetDeviceCaps(d, TECHNOLOGY), a ? a(d) : -1, b ? b(d) : -1); }
int main(int c, char **v)
{
    HMODULE g = GetModuleHandleA("GDI32"); HDC m, d, ic; DOCINFOA di = { sizeof(di), "metaprn", c > 2 ? v[2] : NULL };
    if (c < 3) return 1;
    a = (T)(void *)GetProcAddress(g, "GdiIsMetaPrintDC"); b = (T)(void *)GetProcAddress(g, "GdiIsMetaFileDC");
    d = CreateDCA(NULL, v[1], NULL, NULL); ic = CreateICA(NULL, v[1], NULL, NULL); printf("%s\n", v[1]);
    q("dc", d); q("ic", ic); StartDocA(d, &di); q("after StartDoc", d); StartPage(d); q("in page", d);
    m = CreateEnhMetaFileA(d, NULL, NULL, NULL); q("own emf, ref printer", m); DeleteEnhMetaFile(CloseEnhMetaFile(m));
    EndPage(d); q("after EndPage", d); EndDoc(d); q("after EndDoc", d); DeleteDC(ic); DeleteDC(d); return 0;
}
