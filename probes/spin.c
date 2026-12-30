/* spin.c - CPU load for timing-dependent repaint tests: SPIN <seconds> (one busy thread, normal priority) */
#include <windows.h>
#include <stdlib.h>
int main(int argc, char **argv)
{
    DWORD t0 = GetTickCount(), s = argc > 1 ? (DWORD)atoi(argv[1]) : 60; volatile DWORD x = 0;
    while (GetTickCount() - t0 < s * 1000) x++;
    return 0;
}
