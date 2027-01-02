/* pglock.c - PGLOCK test (THROWAWAY Windows 98 SE only: with KEXALIAS 9 it damages VMM's page list): a page of VMM's driver heap that came from kexnt's stock, and
 * one of Windows' own, are locked and unlocked four times the way NTKERN's MmProbeAndLockPages / MmUnlockPages do it. The lock count in the frame's entry has to
 * stay F188h for both. KEXALIAS 9: 1, then the frame is in the list of swappable pages and its links are counted down. Needs PGLOCK.VXD (pglock_vxd.c). */
#include <windows.h>
#include <stdio.h>
#include <io.h>
__declspec(dllexport) int KexNG_ModernProcess = 1;
int main(int c, char **v)
{
    FILE *o = fopen(v[1], "w"); HANDLE h; DWORD in[2], a[4] = {0}, b[36], n, i, k; Sleep(1500);
    h = CreateFileA("\\\\.\\C:\\PGLOCK.VXD", 0, 0, NULL, 0, FILE_FLAG_DELETE_ON_CLOSE, NULL); if (h == INVALID_HANDLE_VALUE) { fprintf(o, "no vxd %lu\n", GetLastError()); fclose(o); return 1; }
    for (k = 0; k < 2; k++) {
        in[0] = !k; in[1] = 4; memset(a, 0, sizeof a); DeviceIoControl(h, 1, in, 8, a, 16, &n, NULL);
        fprintf(o, "%s: page %lx entry %08lx after %lu blocks\n", !k ? "stock page (bit 800h)" : "Windows' own page", a[0], a[1], a[2]); fflush(o);
        if (!a[0]) continue;
        in[0] = a[0]; memset(b, 0, sizeof b); DeviceIoControl(h, 2, in, 8, b, sizeof b, &n, NULL);
        for (i = 0; i < 5; i++) { BYTE *q = (BYTE *)(b + 4 * i); fprintf(o, "  after %lu lock+unlock: owner %08lx +4 %08lx lock %04x map %04x state %02x next %05lx\n", i, b[4*i], b[4*i+1], *(WORD *)(q+8), *(WORD *)(q+10), q[12], *(DWORD *)(q+8) & 0xfffff); }
        fflush(o); _commit(_fileno(o));
    }
    fprintf(o, "end\n"); fclose(o); return 0;
}
