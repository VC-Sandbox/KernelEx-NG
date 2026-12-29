/* vdhleak: does kexnt's change of IPCFGDLL.DLL's import (net_ext.c kex_dhcp_hook) stay in the modern program? Windows 98 shares a DLL's pages
 * between programs. Built twice: as a modern program (subsystem 6) and as a Windows 98 one (4.0).
 *   vdhleak <out> <seconds>   loads IPHLPAPI and writes, once a second, IPCFGDLL's import slot of DeviceIoControl; run both at the same time:
 *   the Windows 98 one must show KERNEL32's own address all the time, before, while and after the modern one runs. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
int main(int c, char **v)
{
    FILE *f = fopen(v[1], "w"); int s = c > 2 ? atoi(v[2]) : 5, i; BYTE *b; IMAGE_IMPORT_DESCRIPTOR *d; DWORD *n, *p, *slot = NULL, k = (DWORD)(ULONG_PTR)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"), "DeviceIoControl");
    LoadLibraryA("IPHLPAPI.DLL"); b = (BYTE *)GetModuleHandleA("IPCFGDLL.DLL"); if (!b) { fprintf(f, "no IPCFGDLL\n"); return 1; }
    d = (IMAGE_IMPORT_DESCRIPTOR *)(b + ((IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew))->OptionalHeader.DataDirectory[1].VirtualAddress);
    for (; d->Name; d++) if (!lstrcmpiA((char *)b + d->Name, "KERNEL32.dll")) for (n = (DWORD *)(b + d->OriginalFirstThunk), p = (DWORD *)(b + d->FirstThunk); *n; n++, p++) if (!lstrcmpA((char *)b + *n + 2, "DeviceIoControl")) slot = p;
    fprintf(f, "IPCFGDLL at %p, slot %p, GetProcAddress gives %08lx\n", b, slot, k);
    for (i = 0; i < s; i++) { fprintf(f, "%lu: %08lx\n", GetTickCount(), slot ? *slot : 0); fflush(f); Sleep(1000); }
    fprintf(f, "END\n"); fclose(f); return 0;
}
