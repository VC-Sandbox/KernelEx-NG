/* prnw.c - probe: the printer calls a Windows XP program makes, for every installed printer: default printer (by name and
 * by Windows XP's WINSPOOL ordinals 201-204), GetPrinterW levels, driver, DocumentPropertiesW, DeviceCapabilitiesW, forms,
 * CreateICW/CreateDCW/ResetDCW. Build for subsystem 5.1 (a modern program). PRNW.EXE > out.txt; PRNW.EXE print FILE prints a page. */
#define UNICODE
#include <windows.h>
#include <winspool.h>
#include <stdio.h>
static const char *u(LPCWSTR w) { static char b[4][300]; static int i; char *r = b[i++ & 3]; if (!w) return "(null)";
    if (IsBadReadPtr(w, 2)) return "(bad pointer)"; r[0] = 0; WideCharToMultiByte(CP_ACP, 0, w, -1, r, 300, 0, 0); return r; }
static void dm(const char *t, const DEVMODEW *d, DWORD room) {
    if (!d) { printf("  %s: no DEVMODE\n", t); return; }
    printf("  %s: device [%s] spec %x drv %x size %u extra %u fields %lx orient %d paper %d copies %d bin %d quality %d color %d form [%s] room %lu\n", t, u(d->dmDeviceName),
        d->dmSpecVersion, d->dmDriverVersion, d->dmSize, d->dmDriverExtra, d->dmFields, d->dmOrientation, d->dmPaperSize, d->dmCopies, d->dmDefaultSource,
        d->dmPrintQuality, d->dmColor, d->dmSize >= 0x86 ? u(d->dmFormName) : "", room); }
static void one(LPWSTR name, LPWSTR port) {
    static BYTE b[65536], d2[32768]; HANDLE h = 0; BOOL r; DWORD n, k, i; LONG l; HDC dc; HMODULE ws = GetModuleHandleA("WINSPOOL.DRV");
    DEVMODEW *in = (DEVMODEW *)b, *out = (DEVMODEW *)d2;
    printf("== %s on %s\n", u(name), u(port));
    SetLastError(0); r = OpenPrinterW(name, &h, NULL); printf(" OpenPrinterW %d err %lu\n", r, GetLastError()); if (!r) return;
    for (i = 1; i <= 9; i++) { n = 0; SetLastError(0); r = GetPrinterW(h, i, NULL, 0, &n); k = GetLastError();
        printf(" GetPrinterW level %lu size: %d err %lu need %lu", i, r, k, n);
        if (n && n <= sizeof b) { SetLastError(0); r = GetPrinterW(h, i, b, n, &n); printf("; %d err %lu", r, GetLastError());
            if (r && i == 2) { PRINTER_INFO_2W *p = (void *)b; printf(" [%s][%s][%s][%s] attr %lx status %lx\n", u(p->pPrinterName), u(p->pPortName), u(p->pDriverName), u(p->pPrintProcessor), p->Attributes, p->Status); dm("info2", p->pDevMode, 0); }
            if (r && i == 4) printf(" [%s] attr %lx", u(((PRINTER_INFO_4W *)b)->pPrinterName), ((PRINTER_INFO_4W *)b)->Attributes);
            if (r && i == 5) printf(" [%s][%s]", u(((PRINTER_INFO_5W *)b)->pPrinterName), u(((PRINTER_INFO_5W *)b)->pPortName)); }
        printf("\n"); }
    for (i = 1; i <= 3; i++) { n = 0; SetLastError(0); r = GetPrinterDriverW(h, NULL, i, NULL, 0, &n); k = GetLastError();
        printf(" GetPrinterDriverW level %lu size: %d err %lu need %lu", i, r, k, n);
        if (n && n <= sizeof b) { SetLastError(0); r = GetPrinterDriverW(h, NULL, i, b, n, &n); printf("; %d err %lu", r, GetLastError());
            if (r && i == 1) printf(" [%s]", u(((DRIVER_INFO_1W *)b)->pName));
            if (r && i == 2) { DRIVER_INFO_2W *p = (void *)b; printf(" v%lu [%s][%s][%s][%s]", p->cVersion, u(p->pName), u(p->pEnvironment), u(p->pDriverPath), u(p->pConfigFile)); } }
        printf("\n"); }
    { DWORD t = 0; n = 0; SetLastError(0); l = GetPrinterDataW(h, L"PrinterDriverData", &t, b, sizeof b, &n); printf(" GetPrinterDataW %ld need %lu\n", l, n); }
    n = k = 0; SetLastError(0); r = EnumFormsW(h, 1, NULL, 0, &n, &k); printf(" EnumFormsW %d err %lu need %lu\n", r, GetLastError(), n);
    n = k = 0; SetLastError(0); r = EnumJobsW(h, 0, 99, 1, NULL, 0, &n, &k); printf(" EnumJobsW %d err %lu need %lu\n", r, GetLastError(), n);
    SetLastError(0); l = DocumentPropertiesW(NULL, h, name, NULL, NULL, 0); printf(" DocumentPropertiesW size %ld err %lu\n", l, GetLastError());
    if (l > 0 && l < (LONG)sizeof b) { ZeroMemory(b, l); SetLastError(0); printf(" DocumentPropertiesW out %ld err %lu\n", DocumentPropertiesW(NULL, h, name, in, NULL, DM_OUT_BUFFER), GetLastError()); dm("default", in, l);
        in->dmOrientation = DMORIENT_LANDSCAPE; in->dmFields = DM_ORIENTATION | DM_COPIES; in->dmCopies = 3; ZeroMemory(d2, l); SetLastError(0);
        printf(" DocumentPropertiesW in+out %ld err %lu\n", DocumentPropertiesW(NULL, h, name, out, in, DM_IN_BUFFER | DM_OUT_BUFFER), GetLastError()); dm("landscape", out, l); }
    { static const struct { WORD c; const char *n; int ch, sz; } q[] = {{DC_FIELDS, "FIELDS"}, {DC_PAPERS, "PAPERS", 0, 2}, {DC_PAPERSIZE, "PAPERSIZE", 0, 8}, {DC_PAPERNAMES, "PAPERNAMES", 64, 2},
        {DC_BINS, "BINS", 0, 2}, {DC_BINNAMES, "BINNAMES", 24, 2}, {DC_DUPLEX, "DUPLEX"}, {DC_SIZE, "SIZE"}, {DC_EXTRA, "EXTRA"}, {DC_VERSION, "VERSION"}, {DC_DRIVER, "DRIVER"}, {DC_ENUMRESOLUTIONS, "RESOLUTIONS", 0, 8},
        {DC_COPIES, "COPIES"}, {DC_ORIENTATION, "ORIENTATION"}, {DC_COLLATE, "COLLATE"}, {DC_COLORDEVICE, "COLORDEVICE"}, {DC_MINEXTENT, "MINEXTENT"}, {DC_MAXEXTENT, "MAXEXTENT"}, {DC_FILEDEPENDENCIES, "FILEDEP", 64, 2}, {DC_MEDIATYPES, "MEDIATYPES", 0, 4}, {DC_MEDIATYPENAMES, "MEDIATYPENAMES", 64, 2}, {DC_STAPLE, "STAPLE"}, {DC_NUP, "NUP", 0, 4}};
      for (i = 0; i < sizeof q / sizeof q[0]; i++) { SetLastError(0); k = DeviceCapabilitiesW(name, port, q[i].c, NULL, NULL); printf(" DC_%s %ld err %lu", q[i].n, (LONG)k, GetLastError());
        if (q[i].sz && (LONG)k > 0 && k * (q[i].ch ? q[i].ch : 1) * q[i].sz <= sizeof b) { ZeroMemory(b, sizeof b); l = DeviceCapabilitiesW(name, port, q[i].c, (LPWSTR)b, NULL); printf("; %ld:", l);
            for (n = 0; n < k && n < 4; n++) if (q[i].ch) printf(" [%s]", u((LPWSTR)b + n * q[i].ch)); else if (q[i].sz == 2) printf(" %u", ((WORD *)b)[n]); else if (q[i].sz == 8) printf(" %ldx%ld", ((LONG *)b)[2 * n], ((LONG *)b)[2 * n + 1]); }
        printf("\n"); } }
    SetLastError(0); dc = CreateICW(L"WINSPOOL", name, NULL, NULL); printf(" CreateICW(WINSPOOL) %p err %lu\n", dc, GetLastError()); if (dc) DeleteDC(dc);
    SetLastError(0); dc = CreateICW(NULL, name, NULL, NULL); printf(" CreateICW(NULL) %p err %lu\n", dc, GetLastError()); if (dc) DeleteDC(dc);
    SetLastError(0); dc = CreateDCW(L"WINSPOOL", name, NULL, out->dmSize ? out : NULL); printf(" CreateDCW(landscape) %p err %lu", dc, GetLastError());
    if (dc) { printf(" tech %d res %dx%d phys %dx%d dpi %d", GetDeviceCaps(dc, TECHNOLOGY), GetDeviceCaps(dc, HORZRES), GetDeviceCaps(dc, VERTRES), GetDeviceCaps(dc, PHYSICALWIDTH), GetDeviceCaps(dc, PHYSICALHEIGHT), GetDeviceCaps(dc, LOGPIXELSX));
        out->dmOrientation = DMORIENT_PORTRAIT; SetLastError(0); printf("; ResetDCW portrait %p err %lu", ResetDCW(dc, out), GetLastError()); printf(" res %dx%d", GetDeviceCaps(dc, HORZRES), GetDeviceCaps(dc, VERTRES)); DeleteDC(dc); }
    printf("\n"); ClosePrinter(h); (void)ws;
}
/* PRNW threads: two threads list the printers at the same time, 300 times each (Windows 98's WINSPOOL refuses an overlapping call) */
static DWORD WINAPI th(void *p) { LONG *c = p; int i; static BYTE b[2][32768]; BYTE *m = b[c[7]]; DWORD n, k;
    for (i = 0; i < 300; i++) { BOOL r; n = k = 0; SetLastError(0); r = EnumPrintersW(PRINTER_ENUM_LOCAL, NULL, 2, m, 32768, &n, &k); if (r) c[0]++; else if (GetLastError() == 87) c[1]++; else { c[2]++; c[3] = GetLastError(); } }
    return 0; }
static void threads(void) { LONG c[2][8] = {{0}}; HANDLE h[2]; DWORD id, t = GetTickCount(); int i; for (i = 0; i < 2; i++) { c[i][7] = i; h[i] = CreateThread(NULL, 0, th, c[i], 0, &id); }
    WaitForMultipleObjects(2, h, TRUE, 120000); for (i = 0; i < 2; i++) printf("thread %d: EnumPrintersW ok %ld, error 87 %ld, other %ld (%ld)\n", i, c[i][0], c[i][1], c[i][2], c[i][3]); printf("%lu ms\n", GetTickCount() - t); }
typedef BOOL (WINAPI *T_GD)(void *, LPDWORD); typedef BOOL (WINAPI *T_SD)(const void *);
static void defs(void) {
    HMODULE ws = LoadLibraryA("WINSPOOL.DRV"); static const char *nm[] = {"GetDefaultPrinterA", "GetDefaultPrinterW"}; int i, o; WCHAR b[300]; DWORD n;
    for (i = 0; i < 2; i++) for (o = 0; o < 2; o++) { FARPROC f = GetProcAddress(ws, o ? (LPCSTR)(201 + 2 * i) : nm[i]); BOOL r;
        printf("%s by %s: %p", nm[i], o ? "ordinal" : "name", f);
        if (f && !(o && f == GetProcAddress(ws, i ? "StartPagePrinter" : "StartDocPrinterA"))) { n = 0; SetLastError(0); r = ((T_GD)f)(NULL, &n); printf(" size %d err %lu need %lu", r, GetLastError(), n);
            n = 300; b[0] = 0; SetLastError(0); r = ((T_GD)f)(b, &n); printf("; %d err %lu n %lu [%s]", r, GetLastError(), n, i ? u(b) : (char *)b); }
        else if (f) printf(" = ANOTHER FUNCTION");
        printf("\n"); }
}
int main(int c, char **v) {
    static BYTE b[65536]; DWORD n = 0, k = 0, i; BOOL r; PRINTER_INFO_2W *p = (void *)b; static const DWORD lv[] = {1, 2, 4, 5};
    setvbuf(stdout, 0, _IONBF, 0);
    if (c > 1 && !strcmp(v[1], "threads")) { threads(); return 0; }
    if (c > 2 && !strcmp(v[1], "print")) { WCHAR d[300], f[300]; DOCINFOW di = {sizeof di}; HDC dc; n = 300; GetDefaultPrinterW(d, &n); MultiByteToWideChar(0, 0, v[2], -1, f, 300);
        dc = CreateDCW(NULL, d, NULL, NULL); di.lpszDocName = L"KernelEx page"; di.lpszOutput = f; printf("DC %p StartDocW %d", dc, StartDocW(dc, &di)); StartPage(dc); TextOutW(dc, 300, 300, L"KernelEx test", 13); printf(" EndPage %d", EndPage(dc)); printf(" EndDoc %d\n", EndDoc(dc)); DeleteDC(dc); return 0; }
    defs();
    for (i = 0; i < 4; i++) { n = k = 0; SetLastError(0); r = EnumPrintersW(PRINTER_ENUM_LOCAL | PRINTER_ENUM_CONNECTIONS, NULL, lv[i], b, sizeof b, &n, &k); printf("EnumPrintersW(6, level %lu) %d err %lu need %lu count %lu\n", lv[i], r, GetLastError(), n, k); }
    n = k = 0; EnumPrintersW(PRINTER_ENUM_LOCAL, NULL, 2, b, sizeof b, &n, &k); 
    { static WCHAR nm[16][100], pt[16][100]; for (i = 0; i < k && i < 16; i++) { lstrcpynW(nm[i], p[i].pPrinterName, 100); lstrcpynW(pt[i], p[i].pPortName, 100); } n = k; for (i = 0; i < n && i < 16; i++) one(nm[i], pt[i]); }
    printf("done\n"); return 0;
}
