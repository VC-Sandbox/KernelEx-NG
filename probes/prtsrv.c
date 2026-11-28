/* prtsrv.c - probe: how Windows 98 SE's WINSPOOL answers the calls .NET's LocalPrintServer makes: OpenPrinter with
 * a NULL name (the local print server) and various PRINTER_DEFAULTS, then EnumPrinters with each flag and level. PRTSRV.EXE > out.txt */
#include <windows.h>
#include <winspool.h>
#include <stdio.h>
static void op(const char *what, int wide, DWORD acc, int nodef) {
    HANDLE h = 0; BOOL r; PRINTER_DEFAULTSA da = {0}; PRINTER_DEFAULTSW dw = {0};
    da.DesiredAccess = acc; dw.DesiredAccess = acc;
    SetLastError(0);
    r = wide ? OpenPrinterW(NULL, &h, nodef ? NULL : &dw) : OpenPrinterA(NULL, &h, nodef ? NULL : &da);
    printf("%s: %d err %lu h %p\n", what, r, GetLastError(), h);
    if (r) ClosePrinter(h);
}
int main(void) {
    DWORD need = 0, n = 0; BOOL r;
    op("OpenPrinterA(NULL, acc 0)", 0, 0, 0);
    op("OpenPrinterA(NULL, no defaults)", 0, 0, 1);
    op("OpenPrinterA(NULL, SERVER_ACCESS_ENUMERATE)", 0, SERVER_ACCESS_ENUMERATE, 0);
    op("OpenPrinterW(NULL, acc 0)", 1, 0, 0);
    op("OpenPrinterW(NULL, no defaults)", 1, 0, 1);
    op("OpenPrinterW(NULL, SERVER_ACCESS_ENUMERATE)", 1, SERVER_ACCESS_ENUMERATE, 0);
    op("OpenPrinterW(NULL, SERVER_ACCESS_ADMINISTER)", 1, SERVER_ACCESS_ADMINISTER, 0);
    SetLastError(0); r = EnumPrintersW(PRINTER_ENUM_LOCAL, NULL, 2, NULL, 0, &need, &n);
    printf("EnumPrintersW(LOCAL,2) size: %d err %lu need %lu\n", r, GetLastError(), need);
    SetLastError(0); r = EnumPrintersA(PRINTER_ENUM_LOCAL, NULL, 2, NULL, 0, &need, &n);
    printf("EnumPrintersA(LOCAL,2) size: %d err %lu need %lu\n", r, GetLastError(), need);
    { DWORD fl[] = {PRINTER_ENUM_LOCAL, PRINTER_ENUM_CONNECTIONS, PRINTER_ENUM_LOCAL|PRINTER_ENUM_CONNECTIONS,
                    PRINTER_ENUM_NAME, PRINTER_ENUM_DEFAULT}, lv[] = {1, 2, 4, 5}; int i, j;
      for (i = 0; i < 5; i++) for (j = 0; j < 4; j++) {
        need = n = 0; SetLastError(0); r = EnumPrintersA(fl[i], NULL, lv[j], NULL, 0, &need, &n);
        printf("EnumPrintersA(flags %lx, level %lu): %d err %lu need %lu\n", fl[i], lv[j], r, GetLastError(), need); } }
    { char srv[MAX_COMPUTERNAME_LENGTH + 3] = "\\\\"; DWORD cn = MAX_COMPUTERNAME_LENGTH + 1; int i;
      DWORD fl[] = {PRINTER_ENUM_LOCAL, PRINTER_ENUM_LOCAL|PRINTER_ENUM_NAME, PRINTER_ENUM_NAME};
      GetComputerNameA(srv + 2, &cn);
      for (i = 0; i < 3; i++) { need = n = 0; SetLastError(0); r = EnumPrintersA(fl[i], srv, 1, NULL, 0, &need, &n);
        printf("EnumPrintersA(flags %lx, \"%s\", 1): %d err %lu need %lu\n", fl[i], srv, r, GetLastError(), need); } }
    return 0;
}
