/* prndm.c - probe: whose name is in a DEVMODE, and does Windows 98's driver care? For every printer: dmDeviceName from
 * DocumentPropertiesW / GetPrinterW / EnumPrintersW, then a landscape DEVMODE with the driver's, the printer's, another and
 * no name given back to DocumentPropertiesW, CreateDCW, CreateICW and ResetDCW. "L" = landscape arrived. Subsystem 5.1. */
#define UNICODE
#include <windows.h>
#include <winspool.h>
#include <stdio.h>
static char *u(LPCWSTR w) { static char b[8][99]; static int i; char *r = b[i++ & 7]; r[0] = 0; WideCharToMultiByte(0, 0, w, -1, r, 99, 0, 0); return r; }
static char ori(HDC d) { char c = !d ? '0' : GetDeviceCaps(d, HORZRES) > GetDeviceCaps(d, VERTRES) ? 'L' : 'p'; return c; }
int main(void)
{
    static BYTE b[65536], g[32768], a[32768], o[32768]; DWORD n = 0, k = 0, i, j; PRINTER_INFO_2W *p = (void *)b; DEVMODEW *m = (void *)a, *q = (void *)o; HANDLE h; HDC dc; LONG l;
    setvbuf(stdout, 0, _IONBF, 0); EnumPrintersW(2, NULL, 2, b, sizeof b, &n, &k);
    for (i = 0; i < k; i++) {
        printf("printer [%s] driver [%s]: EnumPrinters [%s]", u(p[i].pPrinterName), u(p[i].pDriverName), p[i].pDevMode ? u(p[i].pDevMode->dmDeviceName) : "-");
        if (!OpenPrinterW(p[i].pPrinterName, &h, NULL)) { printf(" OpenPrinter error %lu\n", GetLastError()); continue; }
        if (GetPrinterW(h, 2, g, sizeof g, &n)) printf(" GetPrinter [%s]", ((PRINTER_INFO_2W *)g)->pDevMode ? u(((PRINTER_INFO_2W *)g)->pDevMode->dmDeviceName) : "-");
        l = DocumentPropertiesW(NULL, h, p[i].pPrinterName, m, NULL, DM_OUT_BUFFER); printf(" DocumentProperties %ld [%s] size %u+%u\n", l, u(m->dmDeviceName), m->dmSize, m->dmDriverExtra);
        for (j = 0; j < 4; j++) {
            static const WCHAR other[] = L"Some Other Printer"; LPCWSTR nm = j == 0 ? p[i].pDriverName : j == 1 ? p[i].pPrinterName : j == 2 ? other : L"";
            DocumentPropertiesW(NULL, h, p[i].pPrinterName, m, NULL, DM_OUT_BUFFER);
            ZeroMemory(m->dmDeviceName, 64); lstrcpynW(m->dmDeviceName, nm, 32); m->dmOrientation = DMORIENT_LANDSCAPE; m->dmFields |= DM_ORIENTATION;
            ZeroMemory(o, sizeof o); l = DocumentPropertiesW(NULL, h, p[i].pPrinterName, q, m, DM_IN_BUFFER | DM_OUT_BUFFER);
            printf("  name [%s]: DocumentProperties %ld %c [%s]", u(nm), l, q->dmOrientation == DMORIENT_LANDSCAPE ? 'L' : 'p', u(q->dmDeviceName));
            dc = CreateDCW(L"WINSPOOL", p[i].pPrinterName, NULL, m); printf(" CreateDC %c", ori(dc)); if (dc) DeleteDC(dc);
            dc = CreateICW(NULL, p[i].pPrinterName, NULL, m); printf(" CreateIC %c", ori(dc)); if (dc) DeleteDC(dc);
            dc = CreateDCW(NULL, p[i].pPrinterName, NULL, NULL); printf(" ResetDC %c", dc ? (ResetDCW(dc, m), ori(dc)) : '0'); if (dc) DeleteDC(dc);
            printf(" DC_PAPERS %ld\n", (long)DeviceCapabilitiesW(p[i].pPrinterName, p[i].pPortName, DC_PAPERS, NULL, m));
        }
        { static BYTE x[2][32768]; DWORD bad = 0, kept = 0, sz = m->dmSize + m->dmDriverExtra, t;   /* the driver's own part: every byte changed once */
          for (j = m->dmSize; j < sz; j++) {
              for (t = 0; t < 2; t++) { DocumentPropertiesW(NULL, h, p[i].pPrinterName, m, NULL, DM_OUT_BUFFER); ZeroMemory(m->dmDeviceName, 64); lstrcpynW(m->dmDeviceName, t ? L"Other name" : p[i].pDriverName, 32);
                  a[j] ^= 1; ZeroMemory(x[t], sz); DocumentPropertiesW(NULL, h, p[i].pPrinterName, (void *)x[t], m, DM_IN_BUFFER | DM_OUT_BUFFER); }
              if (memcmp(x[0] + 64, x[1] + 64, sz - 64)) bad++;
              if (x[0][j] == a[j]) kept++;
          }
          printf("  private bytes %u: %lu kept by the driver, %lu answered differently for another name\n", m->dmDriverExtra, kept, bad); }
        ClosePrinter(h);
    }
    puts("done"); return 0;
}
