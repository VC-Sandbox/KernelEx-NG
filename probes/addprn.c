/* addprn.c - test helper: adds a "Generic / Text Only" printer "KexTest Text" printing to FILE:, so print-queue code
 * (.NET's LocalPrintServer.GetPrintQueues, EnumPrinters) has a real queue to list. TTY.DRV and TTY.HLP from the
 * Windows 98 CD must already be in the printer driver directory (C:\WINDOWS\SYSTEM). ADDPRN.EXE > out.txt */
#include <windows.h>
#include <winspool.h>
#include <stdio.h>
int main(void) {
    DRIVER_INFO_3A d = {0}; PRINTER_INFO_2A p = {0}; HANDLE h; char dir[MAX_PATH]; DWORD n = 0;
    GetPrinterDriverDirectoryA(NULL, NULL, 1, (LPBYTE)dir, sizeof dir, &n);
    printf("driver directory %s\n", dir);
    d.cVersion = 0; d.pName = "Generic / Text Only"; d.pEnvironment = NULL;
    d.pDriverPath = "TTY.DRV"; d.pDataFile = "TTY.DRV"; d.pConfigFile = "TTY.DRV"; d.pHelpFile = "TTY.HLP";
    d.pDependentFiles = "TTY.DRV\0TTY.HLP\0";
    SetLastError(0);
    printf("AddPrinterDriverA: %d err %lu\n", AddPrinterDriverA(NULL, 3, (LPBYTE)&d), GetLastError());
    p.pPrinterName = "KexTest Text"; p.pPortName = "FILE:"; p.pDriverName = "Generic / Text Only";
    p.pPrintProcessor = "WinPrint"; p.pDatatype = "RAW"; p.Attributes = PRINTER_ATTRIBUTE_LOCAL;
    SetLastError(0); h = AddPrinterA(NULL, 2, (LPBYTE)&p);
    printf("AddPrinterA: %p err %lu\n", h, GetLastError());
    if (h) ClosePrinter(h);
    return 0;
}
