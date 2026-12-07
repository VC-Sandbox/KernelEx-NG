/* pollupd.c - poll, every ms, the pending update region of two windows and the position of the first:
 * POLLUPD <moving hwnd hex> <other hwnd hex> <seconds> <log>. One line per change (tick, rect, update boxes). */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static void box(HWND h, HRGN g, RECT *b, int *k) { *k = GetUpdateRgn(h, g, FALSE); GetRgnBox(g, b); }
int main(int argc, char **argv)
{
    HWND a, d; DWORD t0, s; FILE *o; HRGN ga, gd; RECT ra, ba, bd, pra = {0}, pba = {0}, pbd = {0}; int ka, kd, pka = -9, pkd = -9;
    if (argc < 5 || !(o = fopen(argv[4], "w"))) return 1;
    a = (HWND)(ULONG_PTR)strtoul(argv[1], NULL, 16); d = (HWND)(ULONG_PTR)strtoul(argv[2], NULL, 16); s = (DWORD)atoi(argv[3]);
    ga = CreateRectRgn(0, 0, 0, 0); gd = CreateRectRgn(0, 0, 0, 0); timeBeginPeriod(1);
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
    for (t0 = GetTickCount(); GetTickCount() - t0 < s * 1000; Sleep(1)) {
        GetWindowRect(a, &ra); box(a, ga, &ba, &ka); box(d, gd, &bd, &kd);
        if (memcmp(&ra, &pra, sizeof(RECT)) || memcmp(&ba, &pba, sizeof(RECT)) || memcmp(&bd, &pbd, sizeof(RECT)) || ka != pka || kd != pkd) {
            fprintf(o, "%6lu win (%ld,%ld)-(%ld,%ld) its upd %d (%ld,%ld)-(%ld,%ld)  other upd %d (%ld,%ld)-(%ld,%ld)\n", GetTickCount() - t0,
                    ra.left, ra.top, ra.right, ra.bottom, ka, ba.left, ba.top, ba.right, ba.bottom, kd, bd.left, bd.top, bd.right, bd.bottom);
            pra = ra; pba = ba; pbd = bd; pka = ka; pkd = kd;
        }
    }
    fclose(o); return 0;
}
